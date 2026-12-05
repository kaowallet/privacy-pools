//! Privacy Pools v2 on-chain ABI (`onchain`): `sol!` bindings for `PoolVault`,
//! `Entrypoint`, `Keystore`, `ASPRegistry` and `PrivacyPoolRelay` (monorepo
//! v1.0.2), the proof structs, and calldata builders.
//!
//! The bindings follow the v1.0.2 sources. The Sepolia v9 deployment
//! predates part of them: its event topics and the selectors the wallet flows
//! use match, but its Keystore has no `setAuthPolicyWithSig` (that call
//! reverts there — register with `setAuthPolicy` from the account).
//!
//! Who calls what, and with which `msg.value`:
//!
//! | call | sender | `msg.value` |
//! |---|---|---|
//! | `Entrypoint.deposit` | depositor | native: [`deposit_cost`]; ERC20: 0 after `approve(Entrypoint, deposit_cost)` |
//! | `PoolVault.transact` | `TransactParams.processor` | 0 |
//! | `PrivacyPoolRelay.relay` | anyone (a relayer) | the payout's `nativeGas` |
//! | `PoolVault.ragequit` | the note's owner | 0 |
//! | `Keystore.*` | the account (`setAuthPolicyWithSig`: a relayer, where deployed) | 0 |
//!
//! The Sepolia v9 verifiers use pre-ceremony keys, not the ceremony keys this
//! crate proves with: gate submissions with `flow::gates`
//! (`Syncer::check_verifier`).

// `sol!` generates one argument per Solidity parameter (registerAndRelay has 8).
#![allow(clippy::too_many_arguments)]

use alloy::primitives::{keccak256, Address, Bytes, FixedBytes, U256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue};

use super::eip712::SetAuthPolicy;
use super::{context, Circuit, KEYSTORE_MAX_DEPTH};
use crate::error::{Error, Result};
use crate::field::Field;
use crate::onchain::{field_to_u256, proof_parts, to_alloy_address};
use crate::proof::Groth16Proof;

sol! {
    #[derive(Debug)]
    struct DepositProof {
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
        uint256[4] pubSignals;
    }
    /// `pubSignals = [nullifiers(N), commitments(M), [stateRoot], [keystoreRoot],
    /// [aspRoot], [amountOut], [tokenIdOut], [context]]`.
    #[derive(Debug)]
    struct TransactProof {
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
        uint256[][] pubSignals;
    }
    #[derive(Debug)]
    struct RagequitProof {
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
        uint256[7] pubSignals;
    }
    #[derive(Debug)]
    struct TransactParams {
        address processor;
        bytes data;
    }
    #[derive(Debug)]
    struct NoteData {
        bytes32 hint;
        bytes data;
    }
    /// The relay's `TransactParams.data`.
    #[derive(Debug)]
    struct PayoutRouting {
        address recipient;
        address feeRecipient;
        uint256 feeAmount;
        uint256 nativeGas;
    }
    #[derive(Debug)]
    struct Announcement {
        uint256 schemeId;
        address stealthAddress;
        bytes ephemeralPubKey;
        bytes metadata;
    }
    #[derive(Debug)]
    struct AssetConfig {
        bool enabled;
        uint256 minAmount;
        uint256 vettingFeeBPS;
        uint256 maxRelayFee;
    }
    #[derive(Debug)]
    struct AssociationSetData {
        uint256 root;
        bytes ipfsCID;
    }
    #[derive(Debug)]
    struct Verifier {
        address addr;
        bytes4 selector;
    }

    #[sol(rpc)]
    interface IPoolVault {
        function transact(TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData) external;
        function ragequit(RagequitProof _proof) external;

        function isKnownRoot(uint256 _root) external view returns (bool);
        function roots(uint256 _index) external view returns (uint256);
        function currentRootIndex() external view returns (uint32);
        function rootHistorySize() external view returns (uint32);
        function commitments(uint256 _commitmentHash) external view returns (uint256);
        function spentNullifiers(uint256 _nullifierHash) external view returns (uint256);
        function keystore() external view returns (address);
        function aspRegistry() external view returns (address);
        function depositVerifier() external view returns (address);
        function ragequitVerifier() external view returns (address);
        function verifiers(bytes32 _key) external view returns (Verifier);
        function paused() external view returns (bool);
        function maxStateTreeSize() external view returns (uint256);

        event LeavesInserted(uint256[] _newLeaves, uint256 _root, uint256 _startIndex);
        event Note(bytes32 indexed hint, bytes data);
        event Deposited(uint256 outputCommitment, address indexed asset, uint256 depositedValue, address indexed caller);
        event Transacted(uint256[] outputCommitments, uint256[] nullifierHashes, address indexed asset, uint256 withdrawnValue, address indexed caller);
        event Ragequit(address indexed ragequitter, address indexed asset, uint256 value, uint256 commitment, uint256 nullifierHash, uint256 label);
    }

    #[sol(rpc)]
    interface IEntrypoint {
        function deposit(DepositProof _proof, NoteData _noteData, bytes _aspCiphertext) external payable;
        function assets(address _asset) external view returns (AssetConfig);
        function poolVault() external view returns (address);

        event Deposited(address indexed _asset, address indexed _depositor, uint256 _value, uint256 _fee);
    }

    #[sol(rpc)]
    interface IKeystore {
        function setAuthPolicy(uint256 _authDigest, uint256 _nullifyingKeyHash) external;
        function setAuthPolicyWithSig(address _account, uint256 _authDigest, uint256 _nullifyingKeyHash, uint256 _deadline, bytes _signature) external;
        function updateAuthPolicy(uint256 _oldAuthDigest, uint256 _updatedAuthDigest, uint256[] _siblingNodes) external;
        function setViewingKey(bytes32 _viewingKey) external;

        function currentRoot() external view returns (uint256);
        function previousRoots(uint256 _root) external view returns (uint256);
        function keystoreRootLiveness() external view returns (uint256);
        function maxKeystoreTreeSize() external view returns (uint256);
        function isKnownRoot(uint256 _root) external view returns (bool);
        function nullifyingKeys(address _account) external view returns (uint256);
        function viewingKeys(address _account) external view returns (bytes32);

        event LeafInserted(uint256 _newLeaf, uint256 _root, uint256 _leafIndex);
        event LeafUpdated(uint256 _newLeaf, uint256 _root, uint256 _leafIndex);
        event RootSuperseded(uint256 indexed _oldRoot, uint256 indexed _newRoot, uint256 _oldRootValidUntil);
        event AuthPolicySet(address indexed _account, uint256 _nullifyingKeyHash, uint256 _authDigest);
        event AuthPolicyUpdated(address indexed _account, uint256 _oldAuthDigest, uint256 _authDigest);
        event ViewingKeySet(address indexed _account, bytes32 _oldViewingKey, bytes32 _newViewingKey);
    }

    #[sol(rpc)]
    interface IASPRegistry {
        function registerLabel(bytes _ciphertext) external;
        function latestASPRoot() external view returns (uint256);
        function latestIPFSCID() external view returns (bytes);
        function associationSets(uint256 _index) external view returns (AssociationSetData);

        event ASPRootUpdated(uint256 indexed _root, bytes _ipfsCID);
        event LabelRegistered(bytes _ciphertext);

        error ASPRegistry_EmptyAssociationSet();
    }

    #[sol(rpc)]
    interface IPrivacyPoolRelay {
        function relay(TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData) external payable;
        function relayBatch(TransactProof[] _proofs, TransactParams[] _transactParams, NoteData[][] _noteData) external payable;
        function registerAndRelay(address _account, uint256 _authDigest, uint256 _nullifyingKeyHash, uint256 _deadline, bytes _signature, TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData) external payable;
        function relayAndAnnounce(TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData, Announcement _announcement) external payable;
        function POOL() external view returns (address);
        function ENTRYPOINT() external view returns (address);

        function MAX_BATCH() external pure returns (uint256);
        function ANNOUNCER() external view returns (address);

        event Relayed(address indexed _asset, address indexed _recipient, uint256 _recipientAmount, address indexed _feeRecipient, uint256 _fee, uint256 _gasFunding);
        event RelayedBatch(address indexed _asset, address indexed _recipient, uint256 _recipientAmount, address indexed _feeRecipient, uint256 _fee, uint256 _gasFunding, uint256 _count);
    }
}

sol! {
    /// The ERC-5564 announcer.
    interface IERC5564Announcer {
        function announce(uint256 schemeId, address stealthAddress, bytes ephemeralPubKey, bytes metadata) external;

        event Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes ephemeralPubKey, bytes metadata);
    }
}

// --- conversions -------------------------------------------------------------

impl From<&context::NoteData> for NoteData {
    fn from(nd: &context::NoteData) -> Self {
        NoteData {
            hint: FixedBytes(nd.hint),
            data: Bytes::copy_from_slice(&nd.data),
        }
    }
}

impl From<&context::TransactParams> for TransactParams {
    fn from(tp: &context::TransactParams) -> Self {
        TransactParams {
            processor: to_alloy_address(tp.processor),
            data: Bytes::copy_from_slice(&tp.data),
        }
    }
}

fn note_data_list(notes: &[context::NoteData]) -> Vec<NoteData> {
    notes.iter().map(NoteData::from).collect()
}

/// The deposit circuit's proof as `DepositProof` (`[commitment, tokenId, value, context]`).
pub fn deposit_proof(proof: &Groth16Proof) -> Result<DepositProof> {
    let (pa, pb, pc, signals) = proof_parts(proof)?;
    Ok(DepositProof {
        pA: pa,
        pB: pb,
        pC: pc,
        pubSignals: fixed_signals(signals, "deposit")?,
    })
}

/// The ragequit circuit's proof as `RagequitProof` (7 public signals).
pub fn ragequit_proof(proof: &Groth16Proof) -> Result<RagequitProof> {
    let (pa, pb, pc, signals) = proof_parts(proof)?;
    Ok(RagequitProof {
        pA: pa,
        pB: pb,
        pC: pc,
        pubSignals: fixed_signals(signals, "ragequit")?,
    })
}

/// A `transact_NxM` proof as `TransactProof`, regrouping its `N + M + 6` flat
/// public signals into the contract's 8 arrays.
pub fn transact_proof(proof: &Groth16Proof, inputs: u8, outputs: u8) -> Result<TransactProof> {
    Circuit::Transact { inputs, outputs }.checked_name()?;
    let (inputs, outputs) = (inputs as usize, outputs as usize);
    let (pa, pb, pc, signals) = proof_parts(proof)?;
    if signals.len() != inputs + outputs + 6 {
        return Err(Error::Input(format!(
            "transact_{inputs}x{outputs} proof needs {} public signals, got {}",
            inputs + outputs + 6,
            signals.len()
        )));
    }
    let mut grouped = vec![
        signals[..inputs].to_vec(),
        signals[inputs..inputs + outputs].to_vec(),
    ];
    grouped.extend(signals[inputs + outputs..].iter().map(|&s| vec![s]));
    Ok(TransactProof {
        pA: pa,
        pB: pb,
        pC: pc,
        pubSignals: grouped,
    })
}

fn fixed_signals<const N: usize>(signals: Vec<U256>, what: &str) -> Result<[U256; N]> {
    signals.try_into().map_err(|v: Vec<U256>| {
        Error::Input(format!(
            "{what} proof needs {N} public signals, got {}",
            v.len()
        ))
    })
}

// --- calldata ------------------------------------------------------------------

/// What a depositor pays for `value`: `value + floor(value · vettingFeeBPS /
/// 10000)` (the fee is on top). Native deposits send it as `msg.value`; ERC20
/// deposits `approve` the Entrypoint for it.
pub fn deposit_cost(value: u128, vetting_fee_bps: U256) -> U256 {
    let value = U256::from(value);
    value + value * vetting_fee_bps / U256::from(10_000)
}

/// `Entrypoint.deposit(proof, noteData, aspCiphertext)`.
pub fn deposit_calldata(
    proof: &Groth16Proof,
    note_data: &context::NoteData,
    asp_ciphertext: &[u8],
) -> Result<Bytes> {
    Ok(IEntrypoint::depositCall {
        _proof: deposit_proof(proof)?,
        _noteData: note_data.into(),
        _aspCiphertext: Bytes::copy_from_slice(asp_ciphertext),
    }
    .abi_encode()
    .into())
}

/// `PoolVault.transact(proof, params, noteData)` — sent by `params.processor`.
pub fn transact_calldata(
    proof: &Groth16Proof,
    inputs: u8,
    outputs: u8,
    params: &context::TransactParams,
    note_data: &[context::NoteData],
) -> Result<Bytes> {
    Ok(IPoolVault::transactCall {
        _proof: transact_proof(proof, inputs, outputs)?,
        _transactParams: params.into(),
        _noteData: note_data_list(note_data),
    }
    .abi_encode()
    .into())
}

/// `PrivacyPoolRelay.relay(proof, params, noteData)`. `params.processor` must
/// be the relay and `params.data` its [`payout_routing_data`](super::payout_routing_data);
/// a zero recipient is refused here, since the Sepolia v9 relay lacks that guard.
pub fn relay_calldata(
    proof: &Groth16Proof,
    inputs: u8,
    outputs: u8,
    params: &context::TransactParams,
    note_data: &[context::NoteData],
) -> Result<Bytes> {
    let routing = PayoutRouting::abi_decode(&params.data)
        .map_err(|e| Error::Input(format!("relay params.data is not a PayoutRouting: {e}")))?;
    if routing.recipient == Address::ZERO {
        return Err(Error::Input(
            "relay payout recipient is the zero address".into(),
        ));
    }
    Ok(IPrivacyPoolRelay::relayCall {
        _proof: transact_proof(proof, inputs, outputs)?,
        _transactParams: params.into(),
        _noteData: note_data_list(note_data),
    }
    .abi_encode()
    .into())
}

/// One transact of a [`relay_batch_calldata`] call.
#[derive(Clone, Copy)]
pub struct RelayBatchItem<'a> {
    pub proof: &'a Groth16Proof,
    pub inputs: u8,
    pub outputs: u8,
    pub params: &'a context::TransactParams,
    pub note_data: &'a [context::NoteData],
}

/// `PrivacyPoolRelay.relayBatch(proofs, params, noteData)`: the array form of
/// [`relay_calldata`], one entry per item in order. Encoding only: the
/// batch rules (1..=`MAX_BATCH` items, one asset, one recipient) are checked
/// by `flow::batch`.
pub fn relay_batch_calldata(items: &[RelayBatchItem<'_>]) -> Result<Bytes> {
    Ok(IPrivacyPoolRelay::relayBatchCall {
        _proofs: items
            .iter()
            .map(|i| transact_proof(i.proof, i.inputs, i.outputs))
            .collect::<Result<_>>()?,
        _transactParams: items.iter().map(|i| i.params.into()).collect(),
        _noteData: items.iter().map(|i| note_data_list(i.note_data)).collect(),
    }
    .abi_encode()
    .into())
}

/// `PoolVault.ragequit(proof)` — sent by the note's owner.
pub fn ragequit_calldata(proof: &Groth16Proof) -> Result<Bytes> {
    Ok(IPoolVault::ragequitCall {
        _proof: ragequit_proof(proof)?,
    }
    .abi_encode()
    .into())
}

/// `Keystore.setAuthPolicy(authDigest, nullifyingKeyHash)` — registration by
/// the account itself.
pub fn set_auth_policy_calldata(auth_digest: Field, nullifying_key_hash: Field) -> Bytes {
    IKeystore::setAuthPolicyCall {
        _authDigest: field_to_u256(auth_digest),
        _nullifyingKeyHash: field_to_u256(nullifying_key_hash),
    }
    .abi_encode()
    .into()
}

/// `Keystore.setAuthPolicyWithSig(...)` — registration by a relayer, with the
/// account's signature over [`SetAuthPolicy::digest`]. Not deployed on
/// Sepolia v9 (the call reverts there): check the target Keystore has it.
pub fn set_auth_policy_with_sig_calldata(policy: &SetAuthPolicy, signature: &[u8]) -> Bytes {
    IKeystore::setAuthPolicyWithSigCall {
        _account: to_alloy_address(policy.account),
        _authDigest: field_to_u256(policy.auth_digest),
        _nullifyingKeyHash: field_to_u256(policy.nullifying_key_hash),
        _deadline: U256::from(policy.deadline),
        _signature: Bytes::copy_from_slice(signature),
    }
    .abi_encode()
    .into()
}

/// `Keystore.updateAuthPolicy(old, new, siblings)` — rotate the revocable key;
/// `siblings` is the account leaf's LeanIMT proof (zero-padded to 18).
pub fn update_auth_policy_calldata(
    old_auth_digest: Field,
    new_auth_digest: Field,
    siblings: &[Field],
) -> Result<Bytes> {
    if siblings.len() > KEYSTORE_MAX_DEPTH {
        return Err(Error::Input(format!(
            "{} keystore siblings exceed depth {KEYSTORE_MAX_DEPTH}",
            siblings.len()
        )));
    }
    let mut padded: Vec<U256> = siblings.iter().map(|&s| field_to_u256(s)).collect();
    padded.resize(KEYSTORE_MAX_DEPTH, U256::ZERO);
    Ok(IKeystore::updateAuthPolicyCall {
        _oldAuthDigest: field_to_u256(old_auth_digest),
        _updatedAuthDigest: field_to_u256(new_auth_digest),
        _siblingNodes: padded,
    }
    .abi_encode()
    .into())
}

/// `Keystore.setViewingKey(pub)` — publish the X25519 viewing public key.
pub fn set_viewing_key_calldata(viewing_public_key: &[u8; 32]) -> Bytes {
    IKeystore::setViewingKeyCall {
        _viewingKey: FixedBytes(*viewing_public_key),
    }
    .abi_encode()
    .into()
}

/// `PoolVault.verifiers` key of the `transact_NxM` verifier:
/// `keccak256(abi.encode(uint256 N, uint256 M))`.
pub fn verifier_key(inputs: u8, outputs: u8) -> FixedBytes<32> {
    keccak256((U256::from(inputs), U256::from(outputs)).abi_encode())
}
