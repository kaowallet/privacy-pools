//! Deposits: asset checks, secrets, note ciphertexts, ASP ciphertext, ERC-20
//! approvals and the `Entrypoint.deposit` call (monorepo v1.0.2,
//! `Entrypoint.sol:57-92`, `PoolVault.sol:97-134`).
//!
//! A deposit is one call from the depositor's EOA,
//! `Entrypoint.deposit(DepositProof, NoteData, aspCiphertext)`. The note's
//! value is the proof's `value`; the vetting fee is charged **on top**
//! (`fee = floor(value * vettingFeeBPS / 10000)`): native deposits send
//! `value + fee` as `msg.value` (strict equality), ERC-20 deposits send no
//! value and first `approve(Entrypoint, value + fee)`.
//!
//! The flow, all pure except the reads the wallet does itself:
//!
//! 1. read `Syncer::asset_config(token)` through the verifying provider and
//!    [`prepare_deposit`] with it ([`validate_deposit`] runs inside), fresh
//!    OS-RNG [`DepositEntropy`] and the **pinned** ASP public key (never
//!    fetched at deposit time);
//! 2. prove `prepared.inputs` with `CircuitStore::prove`;
//! 3. persist the [`PreparedDeposit`] **and** the proof, sealed at rest,
//!    before broadcasting: the deposit secret is not discoverable;
//! 4. ERC-20 only: [`Syncer::erc20_allowance`] of the depositor, then send
//!    [`PreparedDeposit::approvals`] in order, each mined before the next;
//! 5. **right before signing the deposit**, read `Syncer::asset_config(token)`
//!    again and apply it with [`PreparedDeposit::refresh_cost`] and the total
//!    the user approved (critique X16): the Entrypoint charges the fee of its
//!    config at inclusion (`Entrypoint.sol:72-84`), so a stale cost reverts —
//!    native `Entrypoint_InvalidETHAmount()` (`0xadd8ac22`, `msg.value` must
//!    be exact), ERC-20 `TransferFromFailed()` (`0x7939f424`, the allowance
//!    is short). A cost above the approved total is refused: show it and
//!    re-confirm with the user first. When it reports a change, persist the
//!    new cost and, for an ERC-20, go back to step 4 (a higher cost over a
//!    mined approval needs `[approve(0), approve(new cost)]`). No new proof
//!    is needed: the fee is not a public signal (`[commitment, token, value,
//!    context]`);
//! 6. preflight [`PreparedDeposit::tx`] with `eth_call` from the depositor
//!    (it catches the Sepolia v9 verifier-key mismatch, critique X5/X8),
//!    then send it;
//! 7. [`match_deposit`] on the receipt for a quick confirmation; the note
//!    counts only once a verified scan's `discover` finds it.
//!
//! A deposit needs no keystore registration, but every exit does (ragequit
//! included), so the wallet should register as part of the first deposit
//! (critique R-b). On an unknown outcome, rebroadcast the **same** prepared
//! deposit after steps 5–6 — re-preparing draws new secrets and makes a
//! second deposit; a resend of a landed deposit reverts
//! `PoolVault_CommitmentAlreadyUsed()` (`0xd5c4014d`), which means
//! "reconcile", not "failed" (critique D-a, X14). The Entrypoint checks the
//! `msg.value` (native) or pulls the cost (ERC-20) before the vault checks
//! the commitment: only a refreshed cost lets that revert surface for a
//! native deposit, and a landed ERC-20 deposit has consumed its allowance,
//! so reconcile (the receipt, or a verified scan finding the commitment)
//! before re-approving one. A deposit that was mined and reverted with one
//! of the fee selectors above did not land: don't re-prepare it or resend
//! it as is — refresh its cost (step 5), re-plan its approvals and send it
//! again.
//!
//! **SDK parity** (`@0xbow/privacy-pools-v2-sdk@1.0.2`,
//! `PoolSessionDeposit.prepareDeposit`): secrets, label, commitment, the v2
//! FULL note payload with a **minimal** value width (the dapp's form; every
//! live deposit since block 12,000,000), the sealed `NoteData` with a random
//! hint, the context, the witness, `msg.value`, the approval plan and the
//! calldata are byte-identical given the same random draws. Deliberate
//! differences, none visible on-chain:
//! - the ASP JSON always spells the token in EIP-55 and the value in minimal
//!   hex (the SDK copies the caller's spelling; same ciphertext length);
//! - Kao refuses value 0, the zero token, a zero owner, an invalid fee
//!   config and degenerate (all-zero or repeated) entropy, which the SDK
//!   would pass on to a doomed or fingerprintable transaction;
//! - the fee is re-applied from a config read right before signing
//!   ([`PreparedDeposit::refresh_cost`]), never above the total the user
//!   approved; the SDK bakes its prepare-time fee into `msg.value` and the
//!   approval (the result is the transaction the SDK would prepare under
//!   the new config);
//! - no blind (`noteAddressHash`-only) or out-of-band deposit API: those
//!   strand funds unless the secret is delivered, and their zero hint is
//!   rare on-chain (deposit spec §5.3).

use std::fmt;

use alloy::primitives::{Address as AlloyAddress, Bytes, U256};
use alloy::providers::Provider;
use alloy::sol;
use alloy::sol_types::SolCall;

use super::{FlowError, FlowResult, TxRequest};
use crate::context::Address;
use crate::error::Error;
use crate::field::Field;
use crate::onchain::{field_to_u256, to_alloy_address};
use crate::proof::Groth16Proof;
use crate::v2::abi::{self, AssetConfig, IEntrypoint};
use crate::v2::{
    asp_ciphertext, deposit_context, note, ChainEvent, CircuitInputs, DepositInputs, Event, Keys,
    LogMeta, Note, NoteData, NotePayload, SealEntropy, Syncer, ValueWidth, NATIVE_ASSET,
};

sol! {
    /// The ERC-20 calls a deposit needs (`approve` before an ERC-20 deposit,
    /// `allowance` / `balanceOf` to plan it).
    #[sol(rpc)]
    interface IERC20 {
        function allowance(address owner, address spender) external view returns (uint256);
        function approve(address spender, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
    }
}

/// `Entrypoint.sol:114`: the vetting fee is below 100%.
const MAX_FEE_BPS: u64 = 10_000;

// --- asset config --------------------------------------------------------------

/// Check `value` against the asset's `Entrypoint.assets(token)` config and
/// return what the depositor pays: `value + floor(value * vettingFeeBPS /
/// 10000)` (native: the `msg.value`; ERC-20: the approval amount).
///
/// Mirrors the SDK's `validateAssetConfig` (`enabled`, then `value >=
/// minAmount`) and the Entrypoint's checks (`Entrypoint.sol:68-69`), plus two
/// Kao checks the contract enforces only through config invariants: value 0
/// is refused (an enabled asset has `minAmount >= 1`, `Entrypoint.sol:116`)
/// and so is a fee of 100% or more (`Entrypoint.sol:114`).
///
/// **Trust:** `cfg` must be `Syncer::asset_config(token)` for the deposit's
/// own token, read through the verifying provider. The native `msg.value`
/// must equal the cost exactly and an ERC-20 deposit pulls exactly the cost,
/// so a fee change after this check reverts the deposit: re-read the config
/// right before signing and apply it with [`PreparedDeposit::refresh_cost`]
/// (critique X16).
pub fn validate_deposit(cfg: &AssetConfig, value: u128) -> FlowResult<U256> {
    if !cfg.enabled {
        return Err(FlowError::Invalid(
            "asset not enabled for deposits (SDK AssetNotEnabled, Entrypoint_AssetNotEnabled)"
                .into(),
        ));
    }
    if U256::from(value) < cfg.minAmount {
        return Err(FlowError::Invalid(format!(
            "below minimum amount: value {value} is below minimum {} \
             (SDK BelowMinimumAmount, Entrypoint_BelowMinAmount)",
            cfg.minAmount
        )));
    }
    if value == 0 {
        return Err(FlowError::Invalid(
            "a deposit must have a non-zero value".into(),
        ));
    }
    if cfg.vettingFeeBPS >= U256::from(MAX_FEE_BPS) {
        return Err(FlowError::Invalid(format!(
            "vetting fee {} bps is not below {MAX_FEE_BPS}: not a valid Entrypoint config",
            cfg.vettingFeeBPS
        )));
    }
    Ok(abi::deposit_cost(value, cfg.vettingFeeBPS))
}

// --- entropy -------------------------------------------------------------------

/// Fresh randomness for one deposit, from the OS RNG — the SDK's seven
/// `crypto.getRandomValues` draws ([`DepositEntropy::from_bytes`] takes them
/// in the SDK's order).
///
/// Never reuse or derive any of it: equal secrets give an equal commitment
/// (the second deposit reverts `CommitmentAlreadyUsed`), and a reused
/// ephemeral key or hint links ciphertexts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DepositEntropy {
    /// 48 bytes, reduced mod p into the note secret (`generateSecret`).
    pub note_secret: [u8; 48],
    /// 48 bytes, reduced mod p into the deposit secret (fixes the label).
    pub deposit_secret: [u8; 48],
    /// The note ciphertext's ephemeral X25519 key, nonce and on-chain hint.
    pub seal: SealEntropy,
    /// The ASP ciphertext's ephemeral X25519 key (never the viewing key).
    pub asp_ephemeral_secret: [u8; 32],
    /// The ASP ciphertext's XChaCha20 nonce.
    pub asp_nonce: [u8; 24],
}

impl DepositEntropy {
    /// Total bytes of entropy a deposit draws.
    pub const LEN: usize = 48 + 48 + 32 + 24 + 32 + 32 + 24;

    /// Split `LEN` random bytes in the SDK's draw order: note secret (48),
    /// deposit secret (48), note ephemeral key (32), note nonce (24), hint
    /// (32), ASP ephemeral key (32), ASP nonce (24).
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let mut at = 0usize;
        let mut take = |n: usize| {
            let s = &bytes[at..at + n];
            at += n;
            s
        };
        let mut e = DepositEntropy {
            note_secret: [0; 48],
            deposit_secret: [0; 48],
            seal: SealEntropy {
                ephemeral_secret: [0; 32],
                nonce: [0; 24],
                hint: [0; 32],
            },
            asp_ephemeral_secret: [0; 32],
            asp_nonce: [0; 24],
        };
        e.note_secret.copy_from_slice(take(48));
        e.deposit_secret.copy_from_slice(take(48));
        e.seal.ephemeral_secret.copy_from_slice(take(32));
        e.seal.nonce.copy_from_slice(take(24));
        e.seal.hint.copy_from_slice(take(32));
        e.asp_ephemeral_secret.copy_from_slice(take(32));
        e.asp_nonce.copy_from_slice(take(24));
        e
    }

    /// Refuse what an RNG never produces in practice but a bug does: an
    /// all-zero draw (a zero hint is the rare blind-deposit fingerprint) or
    /// two secrets that should be independent being equal.
    fn check(&self) -> FlowResult<()> {
        let parts: [(&str, &[u8]); 7] = [
            ("note secret", &self.note_secret),
            ("deposit secret", &self.deposit_secret),
            ("note ephemeral key", &self.seal.ephemeral_secret),
            ("note nonce", &self.seal.nonce),
            ("hint", &self.seal.hint),
            ("ASP ephemeral key", &self.asp_ephemeral_secret),
            ("ASP nonce", &self.asp_nonce),
        ];
        if let Some((what, _)) = parts.iter().find(|(_, b)| b.iter().all(|&x| x == 0)) {
            return Err(FlowError::Invalid(format!(
                "deposit entropy: the {what} is all zero (use an OS RNG)"
            )));
        }
        if self.note_secret == self.deposit_secret
            || self.seal.ephemeral_secret == self.asp_ephemeral_secret
        {
            return Err(FlowError::Invalid(
                "deposit entropy: independent draws are equal (use an OS RNG)".into(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for DepositEntropy {
    /// Redacted: these bytes are secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DepositEntropy { .. }")
    }
}

// --- prepare -------------------------------------------------------------------

/// Everything a deposit sends, ready to prove: keep it (sealed at rest),
/// together with the proof, until the deposit is final **and** its note is
/// in the wallet's records. Discovery reads the note back from a `Note` log,
/// and no root covers a `Note`'s bytes: if a verified scan shows the
/// commitment inserted but `discover` does not return the note, record it
/// from here (`note`, and the insertion from
/// `StateActivity::commitments`) instead of dropping it.
///
/// The proof binds `note_data` through `inputs.context`, so `note_data`
/// must never be re-sealed or re-hinted after proving (the vault would
/// revert `PoolVault_ProofContextMismatch()`, `0x59dfbba8`);
/// [`tx`](Self::tx) re-checks it. `deposit_secret` is not in the note
/// payload, so discovery can't recover it; it is only needed to re-create
/// the ASP ciphertext or prove the deposit's origin.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedDeposit {
    /// The new note (owner, secret, token, value, label).
    pub note: Note,
    /// The secret behind the label (`label = P(precommitment, depositSecret)`).
    pub deposit_secret: Field,
    /// The sealed note announcement sent with the deposit.
    pub note_data: NoteData,
    /// `ephPub(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(JSON)` for the ASP.
    pub asp_ciphertext: Vec<u8>,
    /// The deposit circuit's inputs (prove these).
    pub inputs: DepositInputs,
    /// `value + fee` under the asset config last applied — at prepare time,
    /// then by [`refresh_cost`](Self::refresh_cost) right before signing
    /// (see [`validate_deposit`]). Set it only through those two.
    pub cost: U256,
}

impl fmt::Debug for PreparedDeposit {
    /// The public parts only: the note secret and deposit secret stay out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedDeposit")
            .field("token", &self.note.token.to_checksum())
            .field("value", &self.note.value)
            .field("cost", &self.cost)
            .field("hint", &hex::encode(self.note_data.hint))
            .finish_non_exhaustive()
    }
}

/// Prepare a self-deposit of `value` of `token` into a note owned by
/// `owner`, announced to the account's own viewing key (the SDK's
/// `prepareDeposit`).
///
/// - `keys` / `owner`: the account and the address its keys were derived
///   for (they can't be checked against each other here — a mismatch makes
///   a note nobody can spend). The depositor (who sends the transaction and
///   pays) may be a different, funding EOA (critique D-b); only `owner` can
///   ever ragequit the note.
/// - `cfg`: the token's live asset config ([`validate_deposit`]); re-read it
///   right before signing and apply it with
///   [`PreparedDeposit::refresh_cost`].
/// - `asp_public_key`: the ASP's X25519 key, pinned in the wallet config.
/// - `entropy`: fresh OS-RNG bytes ([`DepositEntropy`]).
///
/// The note is sealed with [`ValueWidth::Minimal`] (what the dapp writes)
/// and the random hint from `entropy`. Prove `inputs`, then (after
/// [`PreparedDeposit::refresh_cost`]) build the transaction with
/// [`PreparedDeposit::tx`].
pub fn prepare_deposit(
    keys: &Keys,
    owner: Address,
    token: Address,
    value: u128,
    cfg: &AssetConfig,
    asp_public_key: &[u8; 32],
    entropy: &DepositEntropy,
) -> FlowResult<PreparedDeposit> {
    prepare(
        owner,
        &keys.viewing_public_key(),
        token,
        value,
        cfg,
        asp_public_key,
        entropy,
    )
}

/// Prepare a deposit from `depositor` into a note owned by `recipient` and
/// announced to `recipient_viewing_key` (the SDK's
/// `prepareDepositFor({discoveryData: {evmAddress}})`).
///
/// `recipient_viewing_key` must be `Syncer::viewing_key(recipient)` read
/// through the verifying provider (a swapped key hands the note to whoever
/// holds it; the log hint `ChainLogs::viewing_key` is not enough). Only the
/// recipient can ever spend or ragequit the note — the depositor cannot get
/// the funds back. Like the SDK, refuses `recipient == depositor` (use
/// [`prepare_deposit`]) and an unset (zero) viewing key
/// (`DepositRecipientViewingKeyUnregistered`); there is no out-of-band
/// fallback. The wallet should also warn when the recipient has code or no
/// keystore registration (critique R-c).
#[allow(clippy::too_many_arguments)]
pub fn prepare_deposit_for(
    depositor: Address,
    recipient: Address,
    recipient_viewing_key: &[u8; 32],
    token: Address,
    value: u128,
    cfg: &AssetConfig,
    asp_public_key: &[u8; 32],
    entropy: &DepositEntropy,
) -> FlowResult<PreparedDeposit> {
    if recipient == depositor {
        return Err(FlowError::Invalid(
            "depositFor to the depositor's own address: use prepare_deposit".into(),
        ));
    }
    if recipient_viewing_key.iter().all(|&b| b == 0) {
        return Err(FlowError::Invalid(
            "recipient has no viewing key (SDK DepositRecipientViewingKeyUnregistered)".into(),
        ));
    }
    prepare(
        recipient,
        recipient_viewing_key,
        token,
        value,
        cfg,
        asp_public_key,
        entropy,
    )
}

fn prepare(
    owner: Address,
    viewing_key: &[u8; 32],
    token: Address,
    value: u128,
    cfg: &AssetConfig,
    asp_public_key: &[u8; 32],
    entropy: &DepositEntropy,
) -> FlowResult<PreparedDeposit> {
    let cost = validate_deposit(cfg, value)?;
    if owner == Address::ZERO {
        return Err(FlowError::Invalid(
            "the note owner is the zero address (nobody could spend or ragequit it)".into(),
        ));
    }
    if token == Address::ZERO {
        return Err(FlowError::Invalid(
            "token is the zero address (native ETH is NATIVE_ASSET)".into(),
        ));
    }
    entropy.check()?;

    let note_secret = crate::v2::secret_from_entropy(&entropy.note_secret);
    let deposit_secret = crate::v2::secret_from_entropy(&entropy.deposit_secret);
    let note = Note::deposit(owner, token, value, note_secret, deposit_secret)?;
    let note_data =
        NotePayload::full(&note).seal(ValueWidth::Minimal, viewing_key, &entropy.seal)?;
    let inputs = DepositInputs::new(&note, deposit_secret, deposit_context(&note_data))?;
    let asp_ciphertext = asp_ciphertext(
        note.note_address_hash()?,
        token,
        value,
        deposit_secret,
        asp_public_key,
        &entropy.asp_ephemeral_secret,
        &entropy.asp_nonce,
    )?;
    let prepared = PreparedDeposit {
        note,
        deposit_secret,
        note_data,
        asp_ciphertext,
        inputs,
        cost,
    };
    prepared.check()?;
    Ok(prepared)
}

impl PreparedDeposit {
    /// The commitment the deposit inserts (the proof's first public signal).
    pub fn commitment(&self) -> FlowResult<Field> {
        Ok(self.inputs.commitment()?)
    }

    /// Whether the deposit is native ETH ([`NATIVE_ASSET`]).
    pub fn is_native(&self) -> bool {
        self.note.token == NATIVE_ASSET
    }

    /// The deposit's `msg.value`: the cost for native ETH, 0 for an ERC-20.
    pub fn msg_value(&self) -> U256 {
        if self.is_native() {
            self.cost
        } else {
            U256::ZERO
        }
    }

    /// Apply the asset config read right before signing the deposit
    /// (`Syncer::asset_config(token)` through the verifying provider):
    /// re-run [`validate_deposit`] for the note's value and replace
    /// [`cost`](Self::cost), but never above `max_cost`, the total the user
    /// approved (what the wallet showed and the user confirmed: usually the
    /// prepare-time [`cost`](Self::cost)). Returns whether the cost changed
    /// — then persist it and, for an ERC-20, re-read the allowance and
    /// re-plan [`approvals`](Self::approvals) before sending.
    ///
    /// **A higher cost needs the user again.** When the new cost exceeds
    /// `max_cost` (the vetting fee was raised, up to the contract's 99.99%),
    /// this fails with [`FlowError::Invalid`] naming both amounts and
    /// changes nothing: show the new cost, and only once the user re-confirms
    /// call it again with the newly approved total as `max_cost`. A lower or
    /// equal cost is applied without asking (the native `msg.value` must be
    /// exact either way). Kao rule: every value-moving action is gated on a
    /// user decision, so a fee raise between prepare and signing is never
    /// adopted silently.
    ///
    /// The proof stays valid: the fee is not one of its public signals, so
    /// a fee change needs neither re-proving nor re-preparing (which would
    /// draw new secrets). On any error (asset disabled, minimum raised above
    /// the value, invalid fee config, cost above `max_cost`) nothing
    /// changes, and the deposit must not be sent under that config. The SDK
    /// has no equivalent: it reads the config once, at prepare time (deposit
    /// spec, verification missed 5; critique X16).
    pub fn refresh_cost(&mut self, cfg: &AssetConfig, max_cost: U256) -> FlowResult<bool> {
        let cost = validate_deposit(cfg, self.note.value)?;
        if cost > max_cost {
            return Err(FlowError::Invalid(format!(
                "the deposit now costs {cost} (value {} plus a {} bps vetting fee), above the \
                 {max_cost} the user approved: re-confirm the new cost with the user before \
                 sending",
                self.note.value, cfg.vettingFeeBPS
            )));
        }
        let changed = cost != self.cost;
        self.cost = cost;
        Ok(changed)
    }

    /// The ERC-20 approvals to send (in order, each mined before the next)
    /// before the deposit, given the depositor's `current_allowance` for
    /// `entrypoint` ([`Syncer::erc20_allowance`]); none for native ETH. See
    /// [`plan_approvals`]. The amount is [`cost`](Self::cost): re-plan after
    /// [`refresh_cost`](Self::refresh_cost) reports a change.
    pub fn approvals(&self, entrypoint: AlloyAddress, current_allowance: U256) -> Vec<TxRequest> {
        if self.is_native() {
            return Vec::new();
        }
        plan_approvals(
            to_alloy_address(self.note.token),
            entrypoint,
            current_allowance,
            self.cost,
        )
    }

    /// The `Entrypoint.deposit` transaction for `proof`, sent by the
    /// depositor to `entrypoint` with [`msg_value`](Self::msg_value).
    /// Call [`refresh_cost`](Self::refresh_cost) with the config read right
    /// before signing first: the value is the cost last applied.
    ///
    /// Refuses a proof whose public signals are not exactly
    /// `[commitment, token, value, context]` of these inputs, and a prepared
    /// deposit whose parts no longer agree (e.g. `note_data` changed after
    /// proving, which would revert `PoolVault_ProofContextMismatch()`). It
    /// does not verify the proof itself: do that with
    /// `CircuitStore::verifier(Circuit::Deposit)` after proving.
    pub fn tx(&self, entrypoint: AlloyAddress, proof: &Groth16Proof) -> FlowResult<TxRequest> {
        if entrypoint == AlloyAddress::ZERO {
            return Err(FlowError::Invalid("entrypoint is the zero address".into()));
        }
        self.check()?;
        let expected = self.inputs.public_signals()?;
        check_signals(proof, &expected, "deposit")?;
        let data = abi::deposit_calldata(proof, &self.note_data, &self.asp_ciphertext)?;
        // Decode what we built, as the SDK's prepared-tx verifier does.
        let call = IEntrypoint::depositCall::abi_decode(&data)
            .map_err(|e| FlowError::Invalid(format!("deposit calldata does not decode: {e}")))?;
        let signals: Vec<U256> = expected.iter().map(|&f| field_to_u256(f)).collect();
        if call._proof.pubSignals.as_slice() != signals.as_slice()
            || call._noteData.hint.0 != self.note_data.hint
            || call._noteData.data.as_ref() != self.note_data.data.as_slice()
            || call._aspCiphertext.as_ref() != self.asp_ciphertext.as_slice()
        {
            return Err(FlowError::Invalid(
                "deposit calldata does not round-trip".into(),
            ));
        }
        Ok(TxRequest {
            to: entrypoint,
            value: self.msg_value(),
            data,
        })
    }

    /// The parts must still describe one deposit: inputs from the note and
    /// deposit secret, context over `note_data`, a cost of value plus a fee
    /// below 100%, and an ASP ciphertext.
    fn check(&self) -> FlowResult<()> {
        let i = &self.inputs;
        let n = &self.note;
        if i.token != n.token
            || i.value != n.value
            || i.deposit_secret != self.deposit_secret
            || i.note_address_hash != n.note_address_hash()?
            || i.label()? != n.label
        {
            return Err(FlowError::Invalid(
                "prepared deposit inputs do not match its note".into(),
            ));
        }
        if i.context != deposit_context(&self.note_data) {
            return Err(FlowError::Invalid(
                "note data changed after the context was fixed (the deposit would revert \
                 PoolVault_ProofContextMismatch): re-prepare and re-prove"
                    .into(),
            ));
        }
        let value = U256::from(n.value);
        if n.value == 0 || self.cost < value || self.cost - value >= value {
            return Err(FlowError::Invalid(
                "prepared deposit cost is not value plus a fee below 100%".into(),
            ));
        }
        // ephPub(32) ‖ nonce(24) ‖ tag(16) at least; the SDK always sends one.
        if self.asp_ciphertext.len() < 72 {
            return Err(FlowError::Invalid(
                "prepared deposit has no ASP ciphertext".into(),
            ));
        }
        Ok(())
    }
}

/// `proof`'s public signals must be exactly `expected`.
pub(super) fn check_signals(
    proof: &Groth16Proof,
    expected: &[Field],
    what: &str,
) -> FlowResult<()> {
    if proof.public_signals.len() != expected.len() {
        return Err(FlowError::Invalid(format!(
            "{what} proof has {} public signals, expected {}",
            proof.public_signals.len(),
            expected.len()
        )));
    }
    if let Some(i) = proof
        .public_signals
        .iter()
        .zip(expected)
        .position(|(&got, &want)| Field::from(got) != want)
    {
        return Err(FlowError::Invalid(format!(
            "{what} proof public signal {i} does not match the prepared inputs \
             (a proof of other inputs)"
        )));
    }
    Ok(())
}

// --- ERC-20 approvals ----------------------------------------------------------

/// `approve(spender, amount)` calldata (selector `0x095ea7b3`).
pub fn erc20_approve_calldata(spender: AlloyAddress, amount: U256) -> Bytes {
    IERC20::approveCall { spender, amount }.abi_encode().into()
}

/// The `approve(spender, ·)` transactions to `token` needed before a
/// deposit that pulls `needed`, in submission order — exactly the SDK's
/// `planApprovals` (`Erc20Approval.ts:17-24`): none when `current >=
/// needed`, `[approve(needed)]` from a zero allowance, and `[approve(0),
/// approve(needed)]` on a non-zero residual (USDT-style tokens revert a
/// non-zero to non-zero approve). Exact amounts, never unlimited, no permit.
///
/// `current` is the depositor's allowance for `spender` (the Entrypoint),
/// read right before sending ([`Syncer::erc20_allowance`]). Native ETH
/// ([`NATIVE_ASSET`] as `token`) needs no approval: returns none.
pub fn plan_approvals(
    token: AlloyAddress,
    spender: AlloyAddress,
    current: U256,
    needed: U256,
) -> Vec<TxRequest> {
    if token == to_alloy_address(NATIVE_ASSET) || current >= needed {
        return Vec::new();
    }
    let approve = |amount: U256| TxRequest {
        to: token,
        value: U256::ZERO,
        data: erc20_approve_calldata(spender, amount),
    };
    if current.is_zero() {
        vec![approve(needed)]
    } else {
        vec![approve(U256::ZERO), approve(needed)]
    }
}

// --- receipt -------------------------------------------------------------------

/// The `PoolVault.Deposited` log of `commitment` among `events` — a
/// deposit receipt's logs decoded with `Syncer::decode`, which keeps only
/// the deployment's own contracts, so token `Transfer`/`Approval` logs and
/// the chain's native-transfer logs are ignored whatever their position
/// (critique D-c).
///
/// The `Deposited` must follow its transaction's `LeavesInserted` with
/// exactly one leaf, `P(COMMITMENT_TAG, commitment, block.timestamp)` when
/// the logs carry the timestamp. `None` when there is no such log, when the
/// pairing is wrong, or when two different logs claim the commitment.
///
/// **Trust:** a receipt comes from the RPC; this is a quick confirmation for
/// the UI and the journal. The note counts as deposited once a verified scan
/// (`ChainLogs::state_activity` over the anchored tree, then `discover`)
/// has it.
pub fn match_deposit(events: &[ChainEvent], commitment: Field) -> Option<LogMeta> {
    let mut found: Option<LogMeta> = None;
    for (i, e) in events.iter().enumerate() {
        let Event::Deposited { commitment: c, .. } = &e.event else {
            continue;
        };
        if *c != commitment {
            continue;
        }
        let (leaves, ts) = opening_leaves(events, i)?;
        if leaves.len() != 1 {
            return None;
        }
        if let Some(ts) = ts {
            if note::commitment_leaf(commitment, ts).ok()? != leaves[0] {
                return None;
            }
        }
        match found {
            Some(prev) if prev.position == e.meta.position => {}
            Some(_) => return None,
            None => found = Some(e.meta),
        }
    }
    found
}

/// For the pool event at `events[i]`, the leaves of the `LeavesInserted`
/// that opened it: the latest earlier pool event of the same transaction,
/// which must be a `LeavesInserted` (no other `Deposited` / `Transacted` /
/// `Ragequit` in between). Also the block timestamp, if any log has it.
pub(super) fn opening_leaves(events: &[ChainEvent], i: usize) -> Option<(&[Field], Option<u64>)> {
    let body = events.get(i)?;
    let opener = events
        .iter()
        .filter(|e| {
            e.meta.tx_hash == body.meta.tx_hash
                && e.meta.position.block == body.meta.position.block
                && e.meta.position < body.meta.position
                && matches!(
                    e.event,
                    Event::LeavesInserted { .. }
                        | Event::Deposited { .. }
                        | Event::Transacted { .. }
                        | Event::Ragequit { .. }
                )
        })
        .max_by_key(|e| e.meta.position)?;
    match &opener.event {
        Event::LeavesInserted { leaves, .. } => Some((
            leaves.as_slice(),
            body.meta.block_timestamp.or(opener.meta.block_timestamp),
        )),
        _ => None,
    }
}

// --- chain reads ---------------------------------------------------------------

impl Syncer {
    /// `IERC20(token).allowance(owner, spender)` — the depositor's current
    /// allowance for the Entrypoint, for [`plan_approvals`]. Read it through
    /// the provider that will receive the deposit, right before sending (it
    /// names the depositor, as the deposit itself will). Errors for
    /// [`NATIVE_ASSET`], which has no allowance.
    pub async fn erc20_allowance<P: Provider>(
        &self,
        p: &P,
        token: AlloyAddress,
        owner: AlloyAddress,
        spender: AlloyAddress,
    ) -> crate::Result<U256> {
        if token == to_alloy_address(NATIVE_ASSET) {
            return Err(Error::Input("native ETH has no ERC-20 allowance".into()));
        }
        IERC20::new(token, p)
            .allowance(owner, spender)
            .call()
            .await
            .map_err(|e| Error::Chain(format!("ERC20.allowance: {e}")))
    }
}
