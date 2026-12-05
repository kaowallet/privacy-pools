//! Capability and freshness checks before proving or sending (pause, verifier
//! keys, roots, zkeys), and revert decoding.
//!
//! A proof-bearing flow is worth starting only if the deployment can accept
//! its proof, and worth sending only while the roots it proves against are
//! still accepted. The gates turn each way it would fail into a typed
//! [`FlowError`] *before* a proof is built or a transaction is broadcast (a
//! reverted transaction still publishes its calldata):
//!
//! | gate | read | refusal |
//! |---|---|---|
//! | [`Syncer::paused`] | `PoolVault.paused()` | [`FlowError::Paused`]: deposit and transact are `whenNotPaused`, ragequit is not (offer only ragequit) |
//! | [`Syncer::check_verifier`] | the circuit's verifier and its runtime code | [`FlowError::VerifierKeyMismatch`] (every Sepolia v9 verifier: they predate the ceremony keys) |
//! | [`require_zkey`] | the [`CircuitStore`] | [`FlowError::ZkeyMissing`] |
//! | [`Syncer::check_proof_roots`] | `isKnownRoot` ×2, `latestASPRoot()` | [`FlowError::StateRootStale`] / [`FlowError::KeystoreRootStale`] / [`FlowError::AspRootStale`] |
//! | [`Syncer::refresh_deployment`] | `poolVault()`, then that pool's `keystore()`, `aspRegistry()` | governance moved a contract: re-derive the [`Deployment`] |
//!
//! When something reverts anyway (a self-submitted [`Syncer::preflight`], a
//! relayer's simulation, a mined failure), [`decode_revert`] names the error
//! and [`Revert::flow_error`] maps it onto the same remedies, so a stale ASP
//! root is one `AspRootStale` whether it shows up as an RPC revert, a
//! relayer HTTP 400 (its message carries the error name:
//! [`Revert::from_message`], which `relayer::relay_rejection` maps through
//! this same table) or a gas-estimation failure
//! ([`revert_from_rpc_error`], which also reads helios's data-less
//! `"execution reverted: <payload>"` form). [`Revert::may_have_landed_for`]
//! says when a resend's revert means "reconcile the journal first".
//!
//! **Trust.** Every read here goes through the provider the wallet passes:
//! use the verifying (helios) one. Revert data comes from whoever executed
//! the call (an RPC, a relayer) and is untrusted: use it to pick a remedy,
//! never as evidence that something happened on-chain (`CommitmentAlreadyUsed`
//! means "reconcile the journal", not "landed").
//!
//! **Privacy.** The reads are generic — the same for every
//! wallet using the deployment — except [`Syncer::check_proof_roots`], whose
//! roots narrow down when the wallet synced, and [`Syncer::preflight`], which
//! hands the whole transaction to the RPC. Preflight only what you are about
//! to send through that same RPC yourself (deposit, ragequit, direct withdraw
//! or transfer, keystore operations); never a relayed spend, which would tie
//! your IP to the proof before the relayer broadcasts it.

use std::fmt;

use alloy::eips::BlockId;
use alloy::primitives::{keccak256, Address as AlloyAddress, U256};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;
use alloy::sol_types::{Panic as SolPanic, Revert as SolRevert, SolError};
use alloy::transports::TransportError;
use num_bigint::BigUint;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::account::code_has_selector;
use super::journal::PendingOp;
use super::{FlowError, FlowResult, TxRequest};
use crate::error::{Error, Result};
use crate::field::Field;
use crate::v2::abi::{verifier_key, IEntrypoint, IKeystore, IPoolVault};
use crate::v2::{Circuit, CircuitStore, Deployment, Syncer, MAX_TRANSACT_NOTES, STATE_MAX_DEPTH};

// --- deployment parameters ----------------------------------------------------

/// The deployment's limits that decide how long a proof stays valid and
/// whether an operation still fits ([`Syncer::params`]). All four are
/// admin-mutable; read them per session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentParams {
    /// `PoolVault.rootHistorySize()`: a transact may prove against any of
    /// the last this-many state roots (16 on Sepolia v9). Every deposit,
    /// transact and ragequit by anyone adds a root.
    pub root_history_size: u32,
    /// `PoolVault.maxStateTreeSize()` (4 194 304 on Sepolia v9); a larger
    /// on-chain value saturates at `u64::MAX`.
    pub max_state_tree_size: u64,
    /// `Keystore.keystoreRootLiveness()`: seconds a superseded keystore root
    /// stays valid (1200 on Sepolia v9); saturates at `u64::MAX`.
    pub keystore_root_liveness: u64,
    /// `Keystore.maxKeystoreTreeSize()` (262 144 on Sepolia v9); saturates at
    /// `u64::MAX`.
    pub max_keystore_tree_size: u64,
}

impl DeploymentParams {
    /// Registrations whose leaf the circuits can still prove:
    /// `min(maxKeystoreTreeSize, 2^18)` — [`crate::v2::keystore_capacity`],
    /// the one rule every capacity check uses. Governance may raise the
    /// contract cap above the circuits' keystore depth of 18; a leaf past
    /// `2^18` registers fine but can never spend or ragequit.
    pub fn keystore_capacity(&self) -> u64 {
        crate::v2::keystore_capacity(self.max_keystore_tree_size)
    }

    /// State leaves the circuits can prove: `min(maxStateTreeSize, 2^22)`.
    pub fn state_capacity(&self) -> u64 {
        self.max_state_tree_size.min(1 << STATE_MAX_DEPTH)
    }

    /// Whether an operation inserting `leaves` state leaves (a deposit or a
    /// ragequit 1, a `transact_NxM` `N + M`) fits a state tree of `size`
    /// leaves: the contract reverts `PoolVault_StateTreeFull` past
    /// `maxStateTreeSize`, and a commitment past the circuits' depth could
    /// never be spent.
    pub fn state_tree_has_room(&self, size: u64, leaves: u64) -> bool {
        size.checked_add(leaves)
            .is_some_and(|after| after <= self.state_capacity())
    }
}

// --- verifier keys --------------------------------------------------------------

/// The ceremony `groth16_vkey.json` of `circuit` that this crate proves
/// against, embedded in every `wallet-v2` build (all 27, ~212 KB; with
/// `partial-bundled-v2` the bundled copies are used) and checked against the
/// sha256 pinned in `artifacts/v2/manifest.json`.
pub fn ceremony_vkey(circuit: Circuit) -> Result<&'static [u8]> {
    let name = circuit.checked_name()?;
    let bytes = embedded_vkey(&name)
        .ok_or_else(|| Error::Artifact(format!("no embedded vkey for {name}")))?;
    let pinned = &crate::v2::catalog::entry(circuit)?.vkey.sha256;
    let got = hex::encode(Sha256::digest(bytes));
    if &got != pinned {
        return Err(Error::Artifact(format!(
            "embedded {name}.vkey.json has sha256 {got}, the manifest pins {pinned}"
        )));
    }
    Ok(bytes)
}

#[cfg(feature = "partial-bundled-v2")]
fn embedded_vkey(name: &str) -> Option<&'static [u8]> {
    crate::v2::bundled::vkey(name)
}

#[cfg(not(feature = "partial-bundled-v2"))]
macro_rules! embedded_vkeys {
    ($($name:literal),* $(,)?) => {
        fn embedded_vkey(name: &str) -> Option<&'static [u8]> {
            match name {
                $($name => Some(include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/artifacts/v2/",
                    $name,
                    ".vkey.json"
                )).as_slice()),)*
                _ => None,
            }
        }
    };
}

#[cfg(not(feature = "partial-bundled-v2"))]
embedded_vkeys!(
    "deposit",
    "ragequit",
    "transact_1x1",
    "transact_1x2",
    "transact_1x3",
    "transact_1x4",
    "transact_1x5",
    "transact_2x1",
    "transact_2x2",
    "transact_2x3",
    "transact_2x4",
    "transact_2x5",
    "transact_3x1",
    "transact_3x2",
    "transact_3x3",
    "transact_3x4",
    "transact_3x5",
    "transact_4x1",
    "transact_4x2",
    "transact_4x3",
    "transact_4x4",
    "transact_4x5",
    "transact_5x1",
    "transact_5x2",
    "transact_5x3",
    "transact_5x4",
    "transact_5x5",
);

/// The verification-key constants a snarkjs Solidity verifier for `circuit`
/// embeds, as 32-byte big-endian words: `alpha (x, y)`, `beta`, `gamma` and
/// `delta` (`x1, x0, y1, y0` as stored), then every `IC` point `(x, y)` —
/// `14 + 2 * (nPublic + 1)` words. The projective `z` coordinates are not
/// in a verifier and are skipped.
///
/// `alpha`, `beta` and `gamma` are shared by all 27 ceremony keys (one
/// phase-1 ptau; `gamma` is the G2 generator, in every snarkjs verifier);
/// `delta` and `IC` are per circuit.
pub fn vkey_constants(circuit: Circuit) -> Result<Vec<[u8; 32]>> {
    let vk: Value = serde_json::from_slice(ceremony_vkey(circuit)?)
        .map_err(|e| Error::Artifact(format!("{}.vkey.json: {e}", circuit.name())))?;
    let bad = |what: &str| Error::Artifact(format!("{}.vkey.json: bad {what}", circuit.name()));
    let word = |v: &Value, what: &str| -> Result<[u8; 32]> {
        let n = v
            .as_str()
            .and_then(|s| s.parse::<BigUint>().ok())
            .ok_or_else(|| bad(what))?;
        let be = n.to_bytes_be();
        if be.len() > 32 {
            return Err(bad(what));
        }
        let mut out = [0u8; 32];
        out[32 - be.len()..].copy_from_slice(&be);
        Ok(out)
    };
    let at = |v: &Value, path: &[usize], what: &str| -> Result<[u8; 32]> {
        let mut cur = v;
        for &i in path {
            cur = cur.get(i).ok_or_else(|| bad(what))?;
        }
        word(cur, what)
    };
    let mut out = Vec::new();
    let alpha = vk.get("vk_alpha_1").ok_or_else(|| bad("vk_alpha_1"))?;
    out.push(at(alpha, &[0], "vk_alpha_1")?);
    out.push(at(alpha, &[1], "vk_alpha_1")?);
    for key in ["vk_beta_2", "vk_gamma_2", "vk_delta_2"] {
        let g2 = vk.get(key).ok_or_else(|| bad(key))?;
        for path in [[0, 0], [0, 1], [1, 0], [1, 1]] {
            out.push(at(g2, &path, key)?);
        }
    }
    let ic = vk
        .get("IC")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("IC"))?;
    if ic.len() != circuit.num_public() + 1 {
        return Err(Error::Artifact(format!(
            "{}.vkey.json has {} IC points, the circuit has {} public signals",
            circuit.name(),
            ic.len(),
            circuit.num_public()
        )));
    }
    for p in ic {
        out.push(at(p, &[0], "IC")?);
        out.push(at(p, &[1], "IC")?);
    }
    Ok(out)
}

/// How many of `circuit`'s [`vkey_constants`] occur in `code` (a verifier's
/// runtime bytecode, from `eth_getCode`), out of how many.
///
/// A constant counts when its big-endian bytes without leading zeros — what
/// solc pushes as a `PUSHn` immediate — appear **anywhere** in the code,
/// not only after a `PUSH` opcode, so a verifier that keeps its
/// key in a data section still matches. Every ceremony constant is at least
/// 31 bytes long, so an accidental match is out of the question.
pub fn vkey_constants_in_code(code: &[u8], circuit: Circuit) -> Result<(usize, usize)> {
    let constants = vkey_constants(circuit)?;
    let present = constants
        .iter()
        .filter(|c| contains(code, minimal_be(c)))
        .count();
    Ok((present, constants.len()))
}

/// Whether every constant of `circuit`'s ceremony vkey (the key this crate
/// proves with) is embedded in `code`, a verifier's runtime bytecode. This
/// is the deployment-capability gate: `false` means a proof
/// from this crate would revert there (`Invalid*Proof`), so the flow should
/// refuse with [`FlowError::VerifierKeyMismatch`] instead of proving.
///
/// It checks presence, not semantics: a contract that embeds the constants
/// but verifies something else would pass. The verifier is the
/// deployment's to choose; the gate only answers "was it generated from the
/// ceremony keys". On Sepolia v9 it is `false` for all 27 circuits (only
/// the 4 `gamma` constants occur: they predate the ceremony keys).
pub fn vkey_in_code(code: &[u8], circuit: Circuit) -> Result<bool> {
    let (present, total) = vkey_constants_in_code(code, circuit)?;
    Ok(present == total)
}

/// The 4-byte selector of the snarkjs verifier function for `circuit`:
/// `verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[nPublic])`.
/// `PoolVault` calls deposit (`0x5fe8c13b`) and ragequit (`0xc894e757`)
/// verifiers through that fixed interface; a transact verifier is
/// registered with its selector (`transact_1x1` `0xc9219a7a`, shapes with the
/// same `N + M` share one).
pub fn verifier_selector(circuit: Circuit) -> Result<[u8; 4]> {
    circuit.checked_name()?;
    let signature = format!(
        "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[{}])",
        circuit.num_public()
    );
    let hash = keccak256(signature.as_bytes());
    Ok([hash[0], hash[1], hash[2], hash[3]])
}

/// [`FlowError::ZkeyMissing`] unless `store` can prove `circuit` now
/// (graph, vkey and zkey present). Only deposit, ragequit and
/// `transact_1x1` are bundled; fetch the others ahead of time, all at once
/// (see [`CircuitStore`] on why fetching one shape right before use leaks it).
pub fn require_zkey(store: &CircuitStore, circuit: Circuit) -> FlowResult<()> {
    if store.is_available(circuit)? {
        Ok(())
    } else {
        Err(FlowError::ZkeyMissing(circuit))
    }
}

fn minimal_be(word: &[u8; 32]) -> &[u8] {
    let first = word.iter().position(|&b| b != 0).unwrap_or(31);
    &word[first..]
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

// --- reverts --------------------------------------------------------------------

/// The custom errors of `PoolVault`, `Entrypoint`, `Keystore` (with its
/// LeanIMT library), `ASPRegistry`, `PrivacyPoolRelay` and their shared
/// dependencies (monorepo v1.0.2), plus Solidity's `Error(string)` /
/// `Panic(uint256)`: everything a wallet transaction can revert with.
/// Selectors are checked against `cast sig` and live Sepolia v9 reverts in
/// `tests/v2_flow_gates.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Revert {
    // PoolVault
    /// `PoolVault_InvalidProcessor()`: a transact sent by someone other than
    /// `params.processor`.
    InvalidProcessor,
    /// `PoolVault_ProofContextMismatch()`: the proof's context does not bind
    /// the submitted `TransactParams` / `NoteData` — they were changed after
    /// proving (never re-seal or re-hint a proven note: rebuild).
    ProofContextMismatch,
    /// `PoolVault_UnknownStateRoot()`: the state root left the last
    /// `rootHistorySize` roots (or is 0).
    UnknownStateRoot,
    /// `PoolVault_InvalidASPRoot()`: the ASP root is not `latestASPRoot()`.
    InvalidAspRoot,
    /// `PoolVault_UnknownKeystoreRoot()`: the keystore root is neither current
    /// nor superseded within `keystoreRootLiveness`: rescan the keystore and
    /// re-prove.
    UnknownKeystoreRoot,
    /// `PoolVault_InvalidTransactProof()`: the verifier rejected the proof.
    InvalidTransactProof,
    /// `PoolVault_InvalidDepositProof()`: the deposit verifier rejected it.
    InvalidDepositProof,
    /// `PoolVault_InvalidRagequitProof()`: the ragequit verifier rejected it.
    InvalidRagequitProof,
    /// `PoolVault_InvalidValue()`: `msg.value` differs from a native deposit's
    /// value (the Entrypoint never lets this through).
    InvalidValue,
    /// `PoolVault_UnexpectedETHAmount()`: ETH sent with an ERC-20 deposit, at
    /// the pool (the Entrypoint checks first).
    PoolVaultUnexpectedEthAmount,
    /// `PoolVault_NullifierAlreadySpent()`: an input note is already spent
    /// (or exited). On a resend: reconcile, the original may have landed.
    NullifierAlreadySpent,
    /// `PoolVault_CommitmentAlreadyUsed()`: an output commitment exists. This
    /// is what a resend of a landed transact reverts with (commitments are
    /// checked before nullifiers), and a resend of a landed deposit that got
    /// past the Entrypoint's payment check: reconcile. A deposit resend can
    /// revert before reaching it — [`InvalidEthAmount`](Self::InvalidEthAmount)
    /// (native, stale fee) or [`TransferFromFailed`](Self::TransferFromFailed)
    /// (ERC-20, exact allowance spent by the original) — see
    /// [`may_have_landed_for`](Self::may_have_landed_for).
    CommitmentAlreadyUsed,
    /// `PoolVault_InvalidOwnerAddress()`: a ragequit not sent by the owner.
    InvalidOwnerAddress,
    /// `PoolVault_ZeroValueRagequit()`.
    ZeroValueRagequit,
    /// `PoolVault_CommitmentNotFound()`: ragequit of a commitment never inserted.
    CommitmentNotFound,
    /// `PoolVault_StateTreeFull()`.
    StateTreeFull,
    /// `PoolVault_TokenIdMustBeZeroOnInternalTransfer()`: `amountOut == 0`
    /// with a non-zero `tokenIdOut`.
    TokenIdMustBeZeroOnInternalTransfer,
    // TransactVerifierRouter
    /// `TransactVerifierRouter_UnsupportedCircuitConfiguration(N, M)`: no
    /// verifier is registered for `transact_NxM`.
    UnsupportedCircuitConfiguration { nullifiers: U256, commitments: U256 },
    /// `TransactVerifierRouter_VerifierCallReverted(bytes)`: the registered
    /// verifier reverted (wrong selector or not a verifier), with its data.
    VerifierCallReverted(Vec<u8>),
    // ProofLibV2
    /// `ProofLib_TokenIdNotCanonical(uint256)`: a token id signal ≥ 2^160.
    TokenIdNotCanonical(U256),
    // Entrypoint
    /// `Entrypoint_AssetNotEnabled()`: deposits of this token are off.
    AssetNotEnabled,
    /// `Entrypoint_BelowMinAmount()`.
    BelowMinAmount,
    /// `Entrypoint_InvalidETHAmount()`: a native deposit's `msg.value` is not
    /// `value + fee` (the vetting fee changed since the deposit was priced):
    /// re-read `Entrypoint.assets`, apply it with
    /// `PreparedDeposit::refresh_cost` and resend the **same** prepared
    /// deposit — never re-prepare (new secrets make a second deposit). The
    /// Entrypoint checks `msg.value` before the vault checks the commitment,
    /// so on a resend after an unknown outcome this can also mean the
    /// original landed: reconcile first
    /// ([`may_have_landed_for`](Self::may_have_landed_for)).
    InvalidEthAmount,
    /// `Entrypoint_UnexpectedETHAmount()`: ETH sent with an ERC-20 deposit.
    EntrypointUnexpectedEthAmount,
    // Keystore
    /// `Keystore_AuthPolicyAlreadySet()`: the account is registered (by this
    /// registration, if it was resent: reconcile with the keystore status).
    AuthPolicyAlreadySet,
    /// `Keystore_AuthPolicyNotSet()`: rotation by an unregistered account.
    AuthPolicyNotSet,
    /// `Keystore_InvalidNullifyingKeyHash()`: a zero nullifying-key hash.
    InvalidNullifyingKeyHash,
    /// `Keystore_OutOfScalarField()`: a digest or hash ≥ p.
    OutOfScalarField,
    /// `Keystore_KeystoreTreeFull()`.
    KeystoreTreeFull,
    /// `Keystore_InvalidSignature()`: `setAuthPolicyWithSig` signature check failed.
    InvalidSignature,
    /// `Keystore_SignatureExpired()`: `setAuthPolicyWithSig` past its deadline.
    SignatureExpired,
    // LeanIMT (keystore rotation)
    /// `WrongSiblingNodes()`: the keystore tree moved since the rotation's
    /// siblings were built (anyone's registration or rotation does it):
    /// rescan the keystore, rebuild the rotation against the verified tree
    /// (`account::update_auth_policy_tx`, or `account::rotation_tx`) and
    /// resend. Nothing is re-proved: a rotation carries no proof.
    WrongSiblingNodes,
    /// `LeafGreaterThanSnarkScalarField()`.
    LeafGreaterThanSnarkScalarField,
    /// `LeafCannotBeZero()`.
    LeafCannotBeZero,
    /// `LeafAlreadyExists()`: a rotation to the current digest.
    LeafAlreadyExists,
    /// `LeafDoesNotExist()`: a rotation from a digest that is not the
    /// account's current one — what a resend of a landed rotation reverts with.
    LeafDoesNotExist,
    // ASPRegistry
    /// `ASPRegistry_EmptyAssociationSet()`: no ASP root published yet: no
    /// private spend until the ASP publishes one (ragequit needs none).
    EmptyAssociationSet,
    // PrivacyPoolRelay
    /// `PrivacyPoolRelay_ZeroWithdrawal()`: relayed with `amountOut == 0`.
    RelayZeroWithdrawal,
    /// `PrivacyPoolRelay_ZeroRecipient()`.
    RelayZeroRecipient,
    /// `PrivacyPoolRelay_NativeGasMismatch()`: `msg.value != nativeGas`.
    RelayNativeGasMismatch,
    /// `PrivacyPoolRelay_FeeExceedsMax()`: fee above the asset's `maxRelayFee`.
    RelayFeeExceedsMax,
    /// `PrivacyPoolRelay_FeeExceedsWithdrawal()`: fee above `amountOut`.
    RelayFeeExceedsWithdrawal,
    /// `PrivacyPoolRelay_OnlyPoolCanSendETH()`.
    RelayOnlyPoolCanSendEth,
    /// `PrivacyPoolRelay_EmptyBatch()`.
    RelayEmptyBatch,
    /// `PrivacyPoolRelay_BatchTooLarge()`: more than `MAX_BATCH` items.
    RelayBatchTooLarge,
    /// `PrivacyPoolRelay_BatchLengthMismatch()`.
    RelayBatchLengthMismatch,
    /// `PrivacyPoolRelay_InconsistentRecipient()`: batch items disagree.
    RelayInconsistentRecipient,
    /// `PrivacyPoolRelay_InconsistentAsset()`: batch items disagree.
    RelayInconsistentAsset,
    /// `PrivacyPoolRelay_AnnouncementRecipientMismatch()`.
    RelayAnnouncementRecipientMismatch,
    // OpenZeppelin, solady, Permissioned
    /// `EnforcedPause()`: the pool is paused (deposit and transact; ragequit
    /// still works).
    EnforcedPause,
    /// `ReentrancyGuardReentrantCall()`.
    ReentrantCall,
    /// `Permissioned_NotAuthorized()`: a role-gated call (e.g.
    /// `PoolVault.deposit` outside the Entrypoint).
    NotAuthorized,
    /// `FailedCall()` (OpenZeppelin `Address`).
    FailedCall,
    /// `TransferFromFailed()` (solady): an ERC-20 deposit without enough
    /// allowance or balance. The Entrypoint pulls `value + fee` before the
    /// vault checks the commitment, so on a resend of a deposit approved for
    /// exactly its cost this is also what a landed original leaves behind
    /// (its allowance is spent): reconcile before re-approving
    /// ([`may_have_landed_for`](Self::may_have_landed_for)).
    TransferFromFailed,
    /// `TransferFailed()` (solady): an ERC-20 payout failed.
    TransferFailed,
    /// `ETHTransferFailed()` (solady): the ETH recipient refused the payout.
    EthTransferFailed,
    // Solidity built-ins
    /// `Error(string)` (`require` with a message).
    Message(String),
    /// `Panic(uint256)` (assertion, overflow, ...): the code.
    Panic(U256),
    // Not a known error
    /// Revert data with a selector this crate does not know.
    Unknown([u8; 4]),
    /// Revert data that is not a well-formed error: shorter than a selector,
    /// or a known selector with arguments that do not decode canonically.
    Malformed(Vec<u8>),
    /// A revert without data: a payable mismatch on a non-payable function, a
    /// missing function (e.g. `setAuthPolicyWithSig` on Sepolia v9), running
    /// out of gas, or a failed precompile.
    Empty,
}

/// The `sol!` error definitions behind [`Revert`] (private: only their
/// selectors and signatures are used).
mod sol_errors {
    alloy::sol! {
        error PoolVault_InvalidProcessor();
        error PoolVault_ProofContextMismatch();
        error PoolVault_UnknownStateRoot();
        error PoolVault_InvalidASPRoot();
        error PoolVault_UnknownKeystoreRoot();
        error PoolVault_InvalidTransactProof();
        error PoolVault_InvalidDepositProof();
        error PoolVault_InvalidRagequitProof();
        error PoolVault_InvalidValue();
        error PoolVault_UnexpectedETHAmount();
        error PoolVault_NullifierAlreadySpent();
        error PoolVault_CommitmentAlreadyUsed();
        error PoolVault_InvalidOwnerAddress();
        error PoolVault_ZeroValueRagequit();
        error PoolVault_CommitmentNotFound();
        error PoolVault_StateTreeFull();
        error PoolVault_TokenIdMustBeZeroOnInternalTransfer();
        error TransactVerifierRouter_UnsupportedCircuitConfiguration(uint256 _nullifiersSpent, uint256 _commitmentsCreated);
        error TransactVerifierRouter_VerifierCallReverted(bytes _error);
        error ProofLib_TokenIdNotCanonical(uint256 _raw);
        error Entrypoint_AssetNotEnabled();
        error Entrypoint_BelowMinAmount();
        error Entrypoint_InvalidETHAmount();
        error Entrypoint_UnexpectedETHAmount();
        error Keystore_AuthPolicyAlreadySet();
        error Keystore_AuthPolicyNotSet();
        error Keystore_InvalidNullifyingKeyHash();
        error Keystore_OutOfScalarField();
        error Keystore_KeystoreTreeFull();
        error Keystore_InvalidSignature();
        error Keystore_SignatureExpired();
        error WrongSiblingNodes();
        error LeafGreaterThanSnarkScalarField();
        error LeafCannotBeZero();
        error LeafAlreadyExists();
        error LeafDoesNotExist();
        error ASPRegistry_EmptyAssociationSet();
        error PrivacyPoolRelay_ZeroWithdrawal();
        error PrivacyPoolRelay_ZeroRecipient();
        error PrivacyPoolRelay_NativeGasMismatch();
        error PrivacyPoolRelay_FeeExceedsMax();
        error PrivacyPoolRelay_FeeExceedsWithdrawal();
        error PrivacyPoolRelay_OnlyPoolCanSendETH();
        error PrivacyPoolRelay_EmptyBatch();
        error PrivacyPoolRelay_BatchTooLarge();
        error PrivacyPoolRelay_BatchLengthMismatch();
        error PrivacyPoolRelay_InconsistentRecipient();
        error PrivacyPoolRelay_InconsistentAsset();
        error PrivacyPoolRelay_AnnouncementRecipientMismatch();
        error EnforcedPause();
        error ReentrancyGuardReentrantCall();
        error Permissioned_NotAuthorized();
        error FailedCall();
        error TransferFromFailed();
        error TransferFailed();
        error ETHTransferFailed();
    }
}

/// One argument-free error: its variant, selector, Solidity signature
/// (`Name()`) and a short explanation.
type Simple = (Revert, [u8; 4], &'static str, &'static str);

macro_rules! simple {
    ($variant:ident, $sol:ident, $what:literal) => {
        (
            Revert::$variant,
            <sol_errors::$sol as SolError>::SELECTOR,
            <sol_errors::$sol as SolError>::SIGNATURE,
            $what,
        )
    };
}

#[rustfmt::skip]
const SIMPLE: &[Simple] = &[
    simple!(InvalidProcessor, PoolVault_InvalidProcessor, "transact not sent by its processor"),
    simple!(ProofContextMismatch, PoolVault_ProofContextMismatch, "note data or params changed after proving: rebuild"),
    simple!(UnknownStateRoot, PoolVault_UnknownStateRoot, "state root no longer known: re-prove"),
    simple!(InvalidAspRoot, PoolVault_InvalidASPRoot, "association-set root changed: re-prove"),
    simple!(UnknownKeystoreRoot, PoolVault_UnknownKeystoreRoot, "keystore root expired: re-prove"),
    simple!(InvalidTransactProof, PoolVault_InvalidTransactProof, "the transact verifier rejected the proof"),
    simple!(InvalidDepositProof, PoolVault_InvalidDepositProof, "the deposit verifier rejected the proof"),
    simple!(InvalidRagequitProof, PoolVault_InvalidRagequitProof, "the ragequit verifier rejected the proof"),
    simple!(InvalidValue, PoolVault_InvalidValue, "deposit msg.value differs from its value"),
    simple!(PoolVaultUnexpectedEthAmount, PoolVault_UnexpectedETHAmount, "ETH sent with an ERC-20 deposit"),
    simple!(NullifierAlreadySpent, PoolVault_NullifierAlreadySpent, "a note was already spent or exited: reconcile"),
    simple!(CommitmentAlreadyUsed, PoolVault_CommitmentAlreadyUsed, "an output commitment exists (a resend of a landed operation?): reconcile"),
    simple!(InvalidOwnerAddress, PoolVault_InvalidOwnerAddress, "ragequit not sent by the note's owner"),
    simple!(ZeroValueRagequit, PoolVault_ZeroValueRagequit, "ragequit of a zero-value note"),
    simple!(CommitmentNotFound, PoolVault_CommitmentNotFound, "ragequit of a commitment the pool never inserted"),
    simple!(StateTreeFull, PoolVault_StateTreeFull, "the state tree is full"),
    simple!(TokenIdMustBeZeroOnInternalTransfer, PoolVault_TokenIdMustBeZeroOnInternalTransfer, "tokenIdOut must be 0 when nothing is withdrawn"),
    simple!(AssetNotEnabled, Entrypoint_AssetNotEnabled, "deposits of this asset are disabled"),
    simple!(BelowMinAmount, Entrypoint_BelowMinAmount, "deposit below the asset's minimum"),
    simple!(InvalidEthAmount, Entrypoint_InvalidETHAmount, "msg.value is not value + vetting fee (the fee changed?): refresh the cost (PreparedDeposit::refresh_cost) and resend the same prepared deposit, never re-prepare; on a resend, reconcile first (the original may have landed)"),
    simple!(EntrypointUnexpectedEthAmount, Entrypoint_UnexpectedETHAmount, "ETH sent with an ERC-20 deposit"),
    simple!(AuthPolicyAlreadySet, Keystore_AuthPolicyAlreadySet, "the account is already registered: reconcile"),
    simple!(AuthPolicyNotSet, Keystore_AuthPolicyNotSet, "the account is not registered"),
    simple!(InvalidNullifyingKeyHash, Keystore_InvalidNullifyingKeyHash, "zero nullifying-key hash"),
    simple!(OutOfScalarField, Keystore_OutOfScalarField, "a keystore value is not below the field modulus"),
    simple!(KeystoreTreeFull, Keystore_KeystoreTreeFull, "the keystore tree is full"),
    simple!(InvalidSignature, Keystore_InvalidSignature, "the registration signature is invalid"),
    simple!(SignatureExpired, Keystore_SignatureExpired, "the registration signature expired"),
    simple!(WrongSiblingNodes, WrongSiblingNodes, "the keystore tree moved since the rotation was built: rescan, rebuild the rotation and resend"),
    simple!(LeafGreaterThanSnarkScalarField, LeafGreaterThanSnarkScalarField, "keystore leaf not below the field modulus"),
    simple!(LeafCannotBeZero, LeafCannotBeZero, "zero keystore leaf"),
    simple!(LeafAlreadyExists, LeafAlreadyExists, "the new keystore leaf already exists"),
    simple!(LeafDoesNotExist, LeafDoesNotExist, "the old keystore leaf is gone (rotation already landed?): reconcile"),
    simple!(EmptyAssociationSet, ASPRegistry_EmptyAssociationSet, "no association-set root has been published yet: no private spend until one is"),
    simple!(RelayZeroWithdrawal, PrivacyPoolRelay_ZeroWithdrawal, "relayed spend withdraws nothing"),
    simple!(RelayZeroRecipient, PrivacyPoolRelay_ZeroRecipient, "relayed payout to the zero address"),
    simple!(RelayNativeGasMismatch, PrivacyPoolRelay_NativeGasMismatch, "relay msg.value differs from the committed native gas"),
    simple!(RelayFeeExceedsMax, PrivacyPoolRelay_FeeExceedsMax, "relay fee above the asset's maximum"),
    simple!(RelayFeeExceedsWithdrawal, PrivacyPoolRelay_FeeExceedsWithdrawal, "relay fee above the withdrawn amount"),
    simple!(RelayOnlyPoolCanSendEth, PrivacyPoolRelay_OnlyPoolCanSendETH, "ETH sent to the relay by someone other than the pool"),
    simple!(RelayEmptyBatch, PrivacyPoolRelay_EmptyBatch, "empty relay batch"),
    simple!(RelayBatchTooLarge, PrivacyPoolRelay_BatchTooLarge, "relay batch above MAX_BATCH"),
    simple!(RelayBatchLengthMismatch, PrivacyPoolRelay_BatchLengthMismatch, "relay batch arrays differ in length"),
    simple!(RelayInconsistentRecipient, PrivacyPoolRelay_InconsistentRecipient, "relay batch items have different recipients"),
    simple!(RelayInconsistentAsset, PrivacyPoolRelay_InconsistentAsset, "relay batch items withdraw different assets"),
    simple!(RelayAnnouncementRecipientMismatch, PrivacyPoolRelay_AnnouncementRecipientMismatch, "stealth announcement does not name the payout recipient"),
    simple!(EnforcedPause, EnforcedPause, "the pool is paused (only ragequit works)"),
    simple!(ReentrantCall, ReentrancyGuardReentrantCall, "reentrant call"),
    simple!(NotAuthorized, Permissioned_NotAuthorized, "caller lacks the role"),
    simple!(FailedCall, FailedCall, "a low-level call failed"),
    simple!(TransferFromFailed, TransferFromFailed, "ERC-20 transferFrom failed (allowance or balance too low; on a deposit resend the original may have landed: reconcile before re-approving)"),
    simple!(TransferFailed, TransferFailed, "ERC-20 transfer failed"),
    simple!(EthTransferFailed, ETHTransferFailed, "ETH transfer failed"),
];

/// Name the error in revert data (an `eth_call` / `eth_estimateGas` error's
/// `data`, a trace, a relayer's simulation). Never fails: unknown or
/// malformed data comes back as [`Revert::Unknown`] / [`Revert::Malformed`].
///
/// Decoding is strict: a known error matches only if re-encoding it gives
/// back exactly `data` (no trailing bytes, canonical arguments).
pub fn decode_revert(data: &[u8]) -> Revert {
    if data.is_empty() {
        return Revert::Empty;
    }
    let Some(selector) = data.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return Revert::Malformed(data.to_vec());
    };
    if let Some((revert, ..)) = SIMPLE.iter().find(|(_, s, ..)| *s == selector) {
        return if data.len() == 4 {
            revert.clone()
        } else {
            Revert::Malformed(data.to_vec())
        };
    }
    fn exact<E: SolError>(data: &[u8]) -> Option<E> {
        E::abi_decode_validate(data)
            .ok()
            .filter(|e| e.abi_encode() == data)
    }
    let decoded = match selector {
        s if s == sol_errors::TransactVerifierRouter_UnsupportedCircuitConfiguration::SELECTOR => {
            exact::<sol_errors::TransactVerifierRouter_UnsupportedCircuitConfiguration>(data).map(
                |e| Revert::UnsupportedCircuitConfiguration {
                    nullifiers: e._nullifiersSpent,
                    commitments: e._commitmentsCreated,
                },
            )
        }
        s if s == sol_errors::TransactVerifierRouter_VerifierCallReverted::SELECTOR => {
            exact::<sol_errors::TransactVerifierRouter_VerifierCallReverted>(data)
                .map(|e| Revert::VerifierCallReverted(e._error.to_vec()))
        }
        s if s == sol_errors::ProofLib_TokenIdNotCanonical::SELECTOR => {
            exact::<sol_errors::ProofLib_TokenIdNotCanonical>(data)
                .map(|e| Revert::TokenIdNotCanonical(e._raw))
        }
        s if s == SolRevert::SELECTOR => {
            exact::<SolRevert>(data).map(|e| Revert::Message(e.reason))
        }
        s if s == SolPanic::SELECTOR => exact::<SolPanic>(data).map(|e| Revert::Panic(e.code)),
        _ => return Revert::Unknown(selector),
    };
    decoded.unwrap_or_else(|| Revert::Malformed(data.to_vec()))
}

/// The revert inside an RPC error (`eth_call`, `eth_estimateGas`,
/// `eth_sendRawTransaction`): `Some` when the node reports an execution
/// revert, `None` for every other failure (transport, rate limit,
/// insufficient funds, ...). A node reports a revert in one of three ways:
///
/// - its message mentions "revert" (any case) and `data` carries the revert
///   data (geth, reth, anvil, most gateways): the hex string in `data`, or
///   the first one inside a `data` object, decoded; [`Revert::Malformed`]
///   (holding the raw JSON) if there is no hex in it;
/// - `data` reads `"Reverted 0x…"` (Nethermind / OpenEthereum);
/// - its message mentions "revert" and there is no `data` (or `null`): the
///   data, if any, is in the message (see [`revert_from_rpc_message`]) — the
///   form **helios** answers in (`{code: 1, message: "execution reverted:
///   <payload>"}`), so this is what the verifying provider gives.
pub fn revert_from_rpc_error(error: &TransportError) -> Option<Revert> {
    let payload = error.as_error_resp()?;
    let data: Option<Value> = payload
        .data
        .as_ref()
        .and_then(|raw| serde_json::from_str(raw.get()).ok());
    if let Some(rest) = data
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("Reverted "))
    {
        return Some(match parse_hex(rest) {
            Some(bytes) => decode_revert(&bytes),
            None => Revert::Malformed(rest.as_bytes().to_vec()),
        });
    }
    if !payload.message.to_ascii_lowercase().contains("revert") {
        return None;
    }
    Some(match data {
        None | Some(Value::Null) => revert_from_rpc_message(&payload.message),
        Some(value) => match spelunk_revert(&value) {
            Some(bytes) => decode_revert(&bytes),
            None => Revert::Malformed(value.to_string().into_bytes()),
        },
    })
}

/// The revert a node reports **only in its error message**, after
/// `"reverted:"` (any case). This is helios's form: it renders the revert
/// output with alloy's `decode_revert_reason` and sends no `data`, so the
/// payload after `"execution reverted: "` is
///
/// | revert output | payload | decoded as |
/// |---|---|---|
/// | none (a halt: out of gas, invalid opcode) | `execution halted` | [`Revert::Empty`] |
/// | empty | `` | [`Revert::Empty`] |
/// | `Error(string)` | `revert: <reason>` (`revert: <empty>` for `""`) | [`Revert::Message`] |
/// | `Panic(uint256)` | `panic: <kind> (0x<code>)` | [`Revert::Panic`] |
/// | a custom error, not valid UTF-8 | its hex, no `0x` | [`decode_revert`] |
/// | a custom error that happens to be valid UTF-8 (`LeafDoesNotExist` = `"r\x04ul"`) | the bytes as text | [`decode_revert`] |
///
/// A `0x`-prefixed hex payload (as other nodes print it) is decoded as
/// hex. Any other payload is read both as bare hex and as its own bytes:
/// the reading that names a known error wins; failing that, the one shaped
/// like an ABI error (`4 + 32k` bytes), so an unknown custom error keeps
/// its selector ([`Revert::Unknown`]) whether it was printed as hex or as
/// text; failing that, the hex. Text
/// that is not hex and not ABI-shaped (a node's prose reason, `"execution
/// reverted: out of gas"`) is [`Revert::Malformed`] holding the text —
/// still a revert, with no remedy. A message with no payload (`"execution
/// reverted"`, `"VM Exception …: revert"`) is [`Revert::Empty`].
///
/// The message is the executing node's word (as revert data always is):
/// pick a remedy with it, nothing more. `Error(string)` and `Panic` come
/// back with their meaning, not their exact bytes (helios prints only the
/// decoded reason).
pub fn revert_from_rpc_message(message: &str) -> Revert {
    const MARKER: &str = "reverted:";
    // ASCII lowercasing keeps byte offsets, and the marker is ASCII.
    let Some(at) = message.to_ascii_lowercase().find(MARKER) else {
        return Revert::Empty;
    };
    let rest = &message[at + MARKER.len()..];
    let payload = rest.strip_prefix(' ').unwrap_or(rest);
    if payload.is_empty() || payload == "execution halted" {
        return Revert::Empty;
    }
    if let Some(reason) = payload.strip_prefix("revert: ") {
        // alloy renders an empty reason as "<empty>".
        let reason = if reason == "<empty>" { "" } else { reason };
        return Revert::Message(reason.to_owned());
    }
    if let Some(code) = panic_code(payload) {
        return Revert::Panic(code);
    }
    // `0x…` is hex for certain (helios never prefixes; text starting "0x"
    // would be a selector 0x3078…).
    if let Some(bytes) = payload.strip_prefix("0x").and_then(|h| hex::decode(h).ok()) {
        return decode_revert(&bytes);
    }
    let raw = payload.as_bytes();
    let hex = hex::decode(payload).ok();
    let named = |r: &Revert| r.name().is_some();
    if let Some(bytes) = &hex {
        let r = decode_revert(bytes);
        if named(&r) {
            return r;
        }
    }
    let from_raw = decode_revert(raw);
    if named(&from_raw) {
        return from_raw;
    }
    // Neither reading names a known error: keep the ABI-shaped one (at most
    // one is: `4 + 32k` bytes and half of that cannot both hold).
    let abi_shaped = |len: usize| len % 32 == 4;
    if abi_shaped(raw.len()) && !hex.as_ref().is_some_and(|b| abi_shaped(b.len())) {
        return from_raw;
    }
    match hex {
        Some(bytes) => decode_revert(&bytes),
        None => Revert::Malformed(raw.to_vec()),
    }
}

/// The code in a helios / alloy `Panic` rendering, `panic: <kind> (0x<code>)`.
fn panic_code(payload: &str) -> Option<U256> {
    let (_, code) = payload.strip_prefix("panic: ")?.rsplit_once(" (0x")?;
    let code = code.strip_suffix(')')?;
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    U256::from_str_radix(code, 16).ok()
}

/// The revert data in an RPC error's `data`: a hex string (`0x` optional),
/// or the first one found inside an object (alloy's / ethers' rule,
/// without its case-sensitive check of the message).
fn spelunk_revert(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::String(s) => hex::decode(s.strip_prefix("0x").unwrap_or(s)).ok(),
        Value::Object(o) => o.values().find_map(spelunk_revert),
        _ => None,
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("0x")?).ok()
}

/// The revert inside an alloy contract-call error (see
/// [`revert_from_rpc_error`]).
pub fn revert_from_contract_error(error: &alloy::contract::Error) -> Option<Revert> {
    match error {
        alloy::contract::Error::TransportError(e) => revert_from_rpc_error(e),
        _ => None,
    }
}

impl Revert {
    fn simple(&self) -> Option<&'static Simple> {
        SIMPLE.iter().find(|(r, ..)| r == self)
    }

    /// The Solidity error name (`"PoolVault_InvalidASPRoot"`, `"Error"`,
    /// `"Panic"`), as relayers and block explorers print it; `None` for
    /// [`Unknown`](Self::Unknown), [`Malformed`](Self::Malformed) and
    /// [`Empty`](Self::Empty).
    pub fn name(&self) -> Option<&'static str> {
        if let Some((_, _, signature, _)) = self.simple() {
            return signature.strip_suffix("()");
        }
        Some(match self {
            Revert::UnsupportedCircuitConfiguration { .. } => {
                "TransactVerifierRouter_UnsupportedCircuitConfiguration"
            }
            Revert::VerifierCallReverted(_) => "TransactVerifierRouter_VerifierCallReverted",
            Revert::TokenIdNotCanonical(_) => "ProofLib_TokenIdNotCanonical",
            Revert::Message(_) => "Error",
            Revert::Panic(_) => "Panic",
            _ => return None,
        })
    }

    /// The error's 4-byte selector (`None` for `Malformed` and `Empty`).
    pub fn selector(&self) -> Option<[u8; 4]> {
        if let Some((_, selector, ..)) = self.simple() {
            return Some(*selector);
        }
        Some(match self {
            Revert::UnsupportedCircuitConfiguration { .. } => {
                sol_errors::TransactVerifierRouter_UnsupportedCircuitConfiguration::SELECTOR
            }
            Revert::VerifierCallReverted(_) => {
                sol_errors::TransactVerifierRouter_VerifierCallReverted::SELECTOR
            }
            Revert::TokenIdNotCanonical(_) => sol_errors::ProofLib_TokenIdNotCanonical::SELECTOR,
            Revert::Message(_) => SolRevert::SELECTOR,
            Revert::Panic(_) => SolPanic::SELECTOR,
            Revert::Unknown(selector) => *selector,
            _ => return None,
        })
    }

    /// The revert data this error is ABI-encoded as (selector and arguments),
    /// so `decode_revert(&r.abi_encode()) == r` for every error decoded from
    /// well-formed data. [`Unknown`](Self::Unknown) gives its selector only,
    /// [`Malformed`](Self::Malformed) its bytes, [`Empty`](Self::Empty) none.
    pub fn abi_encode(&self) -> Vec<u8> {
        if let Some((_, selector, ..)) = self.simple() {
            return selector.to_vec();
        }
        match self {
            Revert::UnsupportedCircuitConfiguration {
                nullifiers,
                commitments,
            } => sol_errors::TransactVerifierRouter_UnsupportedCircuitConfiguration {
                _nullifiersSpent: *nullifiers,
                _commitmentsCreated: *commitments,
            }
            .abi_encode(),
            Revert::VerifierCallReverted(data) => {
                sol_errors::TransactVerifierRouter_VerifierCallReverted {
                    _error: data.clone().into(),
                }
                .abi_encode()
            }
            Revert::TokenIdNotCanonical(raw) => {
                sol_errors::ProofLib_TokenIdNotCanonical { _raw: *raw }.abi_encode()
            }
            Revert::Message(reason) => SolRevert {
                reason: reason.clone(),
            }
            .abi_encode(),
            Revert::Panic(code) => SolPanic { code: *code }.abi_encode(),
            Revert::Unknown(selector) => selector.to_vec(),
            Revert::Malformed(data) => data.clone(),
            _ => Vec::new(),
        }
    }

    /// The argument-free error called `name` (e.g. from a relayer's
    /// `"PoolVault transact failed: … (PoolVault_InvalidASPRoot)."`; the
    /// relayer decodes simulation reverts against the same ABIs). `None` for
    /// an unknown name or an error that carries arguments.
    pub fn from_name(name: &str) -> Option<Revert> {
        SIMPLE
            .iter()
            .find(|(_, _, signature, _)| signature.strip_suffix("()") == Some(name))
            .map(|(revert, ..)| revert.clone())
    }

    /// The first argument-free error named in parentheses in `message` — the
    /// form a relayer (packages/relayer `errors/redact.ts`) reports a failed
    /// simulation in, e.g. `PoolVault transact failed: The contract function
    /// "transact" reverted (PoolVault_InvalidASPRoot).` Other parenthesized
    /// text (`(RPC host)`, `(HTTP 500)`) is skipped. The message is the
    /// relayer's word, not chain evidence: use it to pick a remedy only.
    pub fn from_message(message: &str) -> Option<Revert> {
        message
            .split('(')
            .skip(1)
            .filter_map(|rest| rest.split_once(')'))
            .find_map(|(name, _)| Revert::from_name(name.trim()))
    }

    /// The typed remedy, where there is one:
    ///
    /// | revert | [`FlowError`] |
    /// |---|---|
    /// | `InvalidAspRoot` (the root moved), `EmptyAssociationSet` (none published yet) | `AspRootStale` |
    /// | `UnknownKeystoreRoot` (a proof's root expired), `WrongSiblingNodes` (a rotation's siblings: the tree moved) | `KeystoreRootStale` |
    /// | `UnknownStateRoot` | `StateRootStale` |
    /// | `EnforcedPause` | `Paused` |
    /// | `InvalidDepositProof` / `InvalidRagequitProof` | `VerifierKeyMismatch(Deposit / Ragequit)` |
    /// | `UnsupportedCircuitConfiguration { N, M }`, both in `1..=5` | `VerifierKeyMismatch(transact_NxM)` |
    /// | `UnsupportedCircuitConfiguration { N, M }`, otherwise | `Dimensions { N, M }` |
    /// | `AuthPolicyNotSet` | `NotRegistered` |
    /// | `RelayFeeExceedsMax`, `RelayFeeExceedsWithdrawal`, `RelayNativeGasMismatch` | `QuoteRejected` |
    ///
    /// An invalid proof maps to `VerifierKeyMismatch` on the premise that the
    /// wallet verified the proof locally under the ceremony vkey before
    /// sending it (`CircuitStore::verifier`), so only the deployment's key
    /// can disagree. The router raises `UnsupportedCircuitConfiguration`
    /// whenever no verifier is registered for the shape: for a real shape
    /// that is the deployment lacking it — what [`Syncer::check_verifier`]
    /// reports as `VerifierKeyMismatch` — and only a shape outside `1..=5`
    /// is `Dimensions`. `InvalidTransactProof` names no shape: use
    /// [`flow_error_for`](Self::flow_error_for). Everything else is `None`:
    /// show the revert (`Display`) — and for
    /// [`may_have_landed_for`](Self::may_have_landed_for) errors, reconcile
    /// the journal first.
    ///
    /// The two shared remedies read as both their causes: `AspRootStale`
    /// ("root changed or none is published: refresh the set and rebuild the
    /// proof") — with `EmptyAssociationSet` there is nothing to rebuild
    /// against until the ASP publishes a root; `KeystoreRootStale` ("tree
    /// changed or its root expired: rescan the keystore and rebuild") — for
    /// `WrongSiblingNodes` the rebuild is the rotation's siblings
    /// (`account::update_auth_policy_tx`), with no proof involved.
    pub fn flow_error(&self) -> Option<FlowError> {
        Some(match self {
            Revert::InvalidAspRoot | Revert::EmptyAssociationSet => FlowError::AspRootStale,
            Revert::UnknownKeystoreRoot | Revert::WrongSiblingNodes => FlowError::KeystoreRootStale,
            Revert::UnknownStateRoot => FlowError::StateRootStale,
            Revert::EnforcedPause => FlowError::Paused,
            Revert::InvalidDepositProof => FlowError::VerifierKeyMismatch(Circuit::Deposit),
            Revert::InvalidRagequitProof => FlowError::VerifierKeyMismatch(Circuit::Ragequit),
            Revert::UnsupportedCircuitConfiguration {
                nullifiers,
                commitments,
            } => {
                let shape = |n: &U256| {
                    u8::try_from(*n)
                        .ok()
                        .filter(|n| (1..=MAX_TRANSACT_NOTES).contains(n))
                };
                match (shape(nullifiers), shape(commitments)) {
                    (Some(inputs), Some(outputs)) => {
                        FlowError::VerifierKeyMismatch(Circuit::Transact { inputs, outputs })
                    }
                    _ => FlowError::Dimensions {
                        inputs: nullifiers.saturating_to::<usize>(),
                        outputs: commitments.saturating_to::<usize>(),
                    },
                }
            }
            Revert::AuthPolicyNotSet => FlowError::NotRegistered,
            Revert::RelayFeeExceedsMax
            | Revert::RelayFeeExceedsWithdrawal
            | Revert::RelayNativeGasMismatch => FlowError::QuoteRejected(self.to_string()),
            _ => return None,
        })
    }

    /// [`flow_error`](Self::flow_error) for a transaction proving `circuit`:
    /// additionally maps `InvalidTransactProof` and `VerifierCallReverted` of
    /// a transact to `VerifierKeyMismatch(circuit)`.
    pub fn flow_error_for(&self, circuit: Circuit) -> Option<FlowError> {
        match (self, circuit) {
            (
                Revert::InvalidTransactProof | Revert::VerifierCallReverted(_),
                Circuit::Transact { .. },
            ) => Some(FlowError::VerifierKeyMismatch(circuit)),
            _ => self.flow_error(),
        }
    }

    /// Whether this is what a **resend of an operation that already landed**
    /// reverts with, whatever the operation: `CommitmentAlreadyUsed`
    /// (deposit, transact), `NullifierAlreadySpent` (ragequit, or inputs
    /// spent elsewhere), `AuthPolicyAlreadySet` (registration),
    /// `LeafDoesNotExist` (rotation). Reconcile the pending operation against
    /// verified chain facts (`journal::reconcile`) before reporting a
    /// failure.
    ///
    /// A deposit resend can also revert **before** the vault's commitment
    /// check, in the Entrypoint: `InvalidEthAmount` (native, sent at a stale
    /// cost) or `TransferFromFailed` (ERC-20 approved for exactly its cost,
    /// which the original consumed). Those are not in this list because they
    /// are ordinary failures of a first send: when the operation is known,
    /// ask [`may_have_landed_for`](Self::may_have_landed_for).
    pub fn may_have_landed(&self) -> bool {
        matches!(
            self,
            Revert::CommitmentAlreadyUsed
                | Revert::NullifierAlreadySpent
                | Revert::AuthPolicyAlreadySet
                | Revert::LeafDoesNotExist
        )
    }

    /// [`may_have_landed`](Self::may_have_landed) for a resend of `op`: also
    /// `true` for `InvalidEthAmount` and `TransferFromFailed` on a
    /// [`PendingOp::Deposit`] — the Entrypoint checks `msg.value` / pulls
    /// `value + fee` before the vault checks the commitment
    /// (`Entrypoint.sol:72-84`, `PoolVault.sol:119`), so a resend of a landed
    /// native deposit at a stale cost, or of a landed ERC-20 deposit whose
    /// exact allowance the original consumed, reverts there. Reconcile
    /// (`journal::reconcile` after a verified rescan) before refreshing the
    /// cost, re-approving or resending.
    pub fn may_have_landed_for(&self, op: &PendingOp) -> bool {
        self.may_have_landed()
            || (matches!(op, PendingOp::Deposit { .. })
                && matches!(self, Revert::InvalidEthAmount | Revert::TransferFromFailed))
    }
}

impl fmt::Display for Revert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((_, _, signature, what)) = self.simple() {
            let name = signature.strip_suffix("()").unwrap_or(signature);
            return write!(f, "{name}: {what}");
        }
        match self {
            Revert::UnsupportedCircuitConfiguration {
                nullifiers,
                commitments,
            } => write!(
                f,
                "TransactVerifierRouter_UnsupportedCircuitConfiguration({nullifiers}, {commitments}): \
                 no transact_{nullifiers}x{commitments} verifier on this deployment"
            ),
            Revert::VerifierCallReverted(data) => write!(
                f,
                "TransactVerifierRouter_VerifierCallReverted(0x{}): the verifier call reverted",
                hex::encode(data)
            ),
            Revert::TokenIdNotCanonical(raw) => {
                write!(f, "ProofLib_TokenIdNotCanonical({raw}): token id has bits above 160")
            }
            Revert::Message(m) => write!(f, "Error({m:?})"),
            Revert::Panic(code) => write!(f, "Panic({code:#x})"),
            Revert::Unknown(selector) => write!(f, "unknown error 0x{}", hex::encode(selector)),
            Revert::Malformed(data) => write!(f, "malformed revert data 0x{}", hex::encode(data)),
            Revert::Empty => write!(f, "reverted without data"),
            _ => write!(f, "{self:?}"),
        }
    }
}

// --- chain reads -------------------------------------------------------------------

impl Syncer {
    /// `PoolVault.paused()`. While paused, `deposit` and `transact` revert
    /// `EnforcedPause` and only `ragequit` works (it is not `whenNotPaused`): offer the
    /// exit, refuse the rest with [`FlowError::Paused`].
    pub async fn paused<P: Provider>(&self, provider: &P) -> Result<bool> {
        IPoolVault::new(self.deployment.pool_vault, provider)
            .paused()
            .call()
            .await
            .map_err(chain("PoolVault.paused"))
    }

    /// The deployment's root-window and capacity parameters (four
    /// `eth_call`s: `rootHistorySize`, `maxStateTreeSize`,
    /// `keystoreRootLiveness`, `maxKeystoreTreeSize`).
    pub async fn params<P: Provider>(&self, provider: &P) -> Result<DeploymentParams> {
        let pool = IPoolVault::new(self.deployment.pool_vault, provider);
        let keystore = IKeystore::new(self.deployment.keystore, provider);
        let root_history_size = pool
            .rootHistorySize()
            .call()
            .await
            .map_err(chain("PoolVault.rootHistorySize"))?;
        let max_state_tree_size = pool
            .maxStateTreeSize()
            .call()
            .await
            .map_err(chain("PoolVault.maxStateTreeSize"))?;
        let keystore_root_liveness = keystore
            .keystoreRootLiveness()
            .call()
            .await
            .map_err(chain("Keystore.keystoreRootLiveness"))?;
        let max_keystore_tree_size = keystore
            .maxKeystoreTreeSize()
            .call()
            .await
            .map_err(chain("Keystore.maxKeystoreTreeSize"))?;
        Ok(DeploymentParams {
            root_history_size,
            max_state_tree_size: max_state_tree_size.saturating_to(),
            keystore_root_liveness: keystore_root_liveness.saturating_to(),
            max_keystore_tree_size: max_keystore_tree_size.saturating_to(),
        })
    }

    /// The verifier `PoolVault` calls for `circuit` and the selector it calls
    /// it with: `depositVerifier()` / `ragequitVerifier()` (with the fixed
    /// interface selector, [`verifier_selector`]) or `verifiers(keccak(N, M))`
    /// for `transact_NxM` (`None` if no verifier is registered for the shape,
    /// or the address is zero). Errors for a shape outside `1..=5`.
    pub async fn verifier<P: Provider>(
        &self,
        provider: &P,
        circuit: Circuit,
    ) -> Result<Option<(AlloyAddress, [u8; 4])>> {
        let pool = IPoolVault::new(self.deployment.pool_vault, provider);
        let (address, selector) = match circuit {
            Circuit::Deposit => (
                pool.depositVerifier()
                    .call()
                    .await
                    .map_err(chain("PoolVault.depositVerifier"))?,
                verifier_selector(circuit)?,
            ),
            Circuit::Ragequit => (
                pool.ragequitVerifier()
                    .call()
                    .await
                    .map_err(chain("PoolVault.ragequitVerifier"))?,
                verifier_selector(circuit)?,
            ),
            Circuit::Transact { inputs, outputs } => {
                circuit.checked_name()?;
                let v = pool
                    .verifiers(verifier_key(inputs, outputs))
                    .call()
                    .await
                    .map_err(chain("PoolVault.verifiers"))?;
                (v.addr, v.selector.0)
            }
        };
        Ok((address != AlloyAddress::ZERO).then_some((address, selector)))
    }

    /// Whether the deployment can verify this crate's proofs for `circuit`:
    /// a verifier is configured, `PoolVault` calls it with
    /// the selector of a `nPublic`-signal snarkjs verifier, its runtime code
    /// dispatches that selector (a `PUSH4 selector` / `EQ` dispatcher entry,
    /// [`account::code_has_selector`](super::account::code_has_selector): the
    /// four bytes merely occurring as data do not count), and it embeds every
    /// constant of the ceremony vkey ([`vkey_in_code`]). `false` for all 27
    /// circuits on Sepolia v9.
    ///
    /// Reads: the verifier (one `eth_call`) and its code (`eth_getCode`).
    /// Re-run it when governance may have changed verifiers
    /// (`VerifierConfigured`, `*VerifierSet`; once per session is the
    /// simple rule).
    pub async fn verifier_accepts_bundled_keys<P: Provider>(
        &self,
        provider: &P,
        circuit: Circuit,
    ) -> Result<bool> {
        let Some((address, selector)) = self.verifier(provider, circuit).await? else {
            return Ok(false);
        };
        if selector != verifier_selector(circuit)? {
            return Ok(false);
        }
        let code = provider
            .get_code_at(address)
            .await
            .map_err(chain("eth_getCode"))?;
        Ok(code_has_selector(&code, selector) && vkey_in_code(&code, circuit)?)
    }

    /// [`verifier_accepts_bundled_keys`](Self::verifier_accepts_bundled_keys)
    /// as a gate: [`FlowError::VerifierKeyMismatch`] when it is `false`.
    pub async fn check_verifier<P: Provider>(
        &self,
        provider: &P,
        circuit: Circuit,
    ) -> FlowResult<()> {
        if self
            .verifier_accepts_bundled_keys(provider, circuit)
            .await?
        {
            Ok(())
        } else {
            Err(FlowError::VerifierKeyMismatch(circuit))
        }
    }

    /// Whether a transact proof's roots are still accepted, in the order
    /// `PoolVault` checks them: the state root among the last
    /// `rootHistorySize` roots ([`FlowError::StateRootStale`]), the keystore
    /// root current or superseded within `keystoreRootLiveness`
    /// ([`FlowError::KeystoreRootStale`]), and the ASP root exactly
    /// `latestASPRoot()` ([`FlowError::AspRootStale`], also while no root is
    /// published). Run it right before broadcasting or handing a proof to a
    /// relayer, and on an unseen pending transact before rebroadcasting it
    /// unchanged. The ASP root has no history window and can move at any
    /// time; any `*Stale` means re-prove (the roots are public inputs).
    pub async fn check_proof_roots<P: Provider>(
        &self,
        provider: &P,
        state_root: Field,
        keystore_root: Field,
        asp_root: Field,
    ) -> FlowResult<()> {
        if !self.is_known_state_root(provider, state_root, None).await? {
            return Err(FlowError::StateRootStale);
        }
        self.check_keystore_root(provider, keystore_root).await?;
        // The one reader of the published root (`Syncer::latest_asp_root`,
        // which recognises the empty-set revert in every form a node reports
        // it), so this gate and the ASP flow never disagree on it.
        match self.latest_asp_root(provider, None).await? {
            Some(latest) if latest == asp_root => Ok(()),
            _ => Err(FlowError::AspRootStale),
        }
    }

    /// Whether a ragequit proof's keystore root is still accepted
    /// (`Keystore.isKnownRoot`), else [`FlowError::KeystoreRootStale`].
    /// Ragequit checks no state or ASP root.
    pub async fn check_keystore_root<P: Provider>(
        &self,
        provider: &P,
        keystore_root: Field,
    ) -> FlowResult<()> {
        if self
            .is_known_keystore_root(provider, keystore_root, None)
            .await?
        {
            Ok(())
        } else {
            Err(FlowError::KeystoreRootStale)
        }
    }

    /// Re-read the contracts the deployment's entrypoint and pool point at
    /// (`Entrypoint.poolVault()`, then **that** pool's `keystore()` and
    /// `aspRegistry()`) and return the updated [`Deployment`] if governance
    /// moved any of them (`Syncer::scan` does not follow `KeystoreSet` /
    /// `AspRegistrySet` / `PoolVaultSet`), `None` if nothing changed. Each
    /// pool has its own keystore and ASP registry, so a moved pool comes
    /// back with the new pool's, never the old one's. `deploy_block` and
    /// `chain_id` are kept (governance moves postdate the original
    /// deployment, so a scan from the old start block still covers the new
    /// contracts).
    ///
    /// A changed deployment invalidates the synced trees: rescan before the
    /// next proof. An entrypoint that now forwards to a different pool is
    /// reported in `pool_vault`; do not deposit through it until the new
    /// pool is vetted.
    pub async fn refresh_deployment<P: Provider>(
        &self,
        provider: &P,
    ) -> Result<Option<Deployment>> {
        let d = self.deployment;
        let pool_vault = IEntrypoint::new(d.entrypoint, provider)
            .poolVault()
            .call()
            .await
            .map_err(chain("Entrypoint.poolVault"))?;
        let pool = IPoolVault::new(pool_vault, provider);
        let keystore = pool
            .keystore()
            .call()
            .await
            .map_err(chain("PoolVault.keystore"))?;
        let asp_registry = pool
            .aspRegistry()
            .call()
            .await
            .map_err(chain("PoolVault.aspRegistry"))?;
        let now = Deployment {
            pool_vault,
            keystore,
            asp_registry,
            ..d
        };
        Ok((now != d).then_some(now))
    }

    /// Simulate `tx` from `from` at the latest block (`eth_call`): `None` if
    /// it would succeed, the decoded [`Revert`] if it would revert, an error
    /// if the call itself failed. The only way to catch a doomed self-sent
    /// transaction (e.g. the Sepolia v9 key mismatch) before it publishes
    /// its calldata in a failed transaction.
    ///
    /// The call is pinned to `latest` (alloy's `Provider::call` defaults to
    /// `pending`, which helios cannot execute against: every preflight
    /// would fail with "block not found"). Reverts are decoded from `data`
    /// or, as helios reports them, from the message
    /// ([`revert_from_rpc_error`]).
    ///
    /// **Only for transactions you will send through this same RPC
    /// yourself** (deposit, ragequit, direct withdraw / transfer, keystore
    /// operations). Never preflight a relayed spend: it would hand the proof
    /// to your RPC, linked to your IP, before the relayer broadcasts it.
    /// A preflight is not a guarantee — state can change
    /// before inclusion.
    pub async fn preflight<P: Provider>(
        &self,
        provider: &P,
        from: AlloyAddress,
        tx: &TxRequest,
    ) -> Result<Option<Revert>> {
        let request = TransactionRequest::default()
            .from(from)
            .to(tx.to)
            .value(tx.value)
            .input(tx.data.clone().into());
        match provider.call(request).block(BlockId::latest()).await {
            Ok(_) => Ok(None),
            Err(e) => match revert_from_rpc_error(&e) {
                Some(revert) => Ok(Some(revert)),
                None => Err(Error::Chain(format!("eth_call preflight: {e}"))),
            },
        }
    }
}

fn chain<E: fmt::Display>(what: &'static str) -> impl Fn(E) -> Error {
    move |e| Error::Chain(format!("{what}: {e}"))
}
