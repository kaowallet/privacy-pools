//! Revert data of the v1.0.2 contracts: the custom errors the negative controls expect, by
//! signature (the selector is `keccak256(signature)[..4]`, as `cast sig` computes it).
//!
//! The table is a harness-local copy, independent of the crate's
//! `v2::flow::gates::decode_revert`: the pre-flow lifecycle decodes with it, and the flow
//! scenarios require both to name the same error (`Flow::expect_revert`). The offline tests pin
//! its selectors to the values `local-chain.md` §4.2 lists.

use alloy::primitives::{keccak256, U256};
use alloy::sol_types::{Panic, Revert as ErrorString, SolError};

/// Every custom error the harness may see, as Solidity signatures (sources: monorepo v1.0.2
/// `src/interfaces/*.sol`, `src/libraries/ProofLibV2.sol`, zk-kit `InternalLeanIMT`, OpenZeppelin 5.4 `Pausable`,
/// `ReentrancyGuard`, `AccessControl`, `ERC20`, solady 0.1.26 `SafeTransferLib`).
pub const ERRORS: &[&str] = &[
    // PoolVault
    "PoolVault_InvalidProcessor()",
    "PoolVault_ProofContextMismatch()",
    "PoolVault_UnknownStateRoot()",
    "PoolVault_InvalidASPRoot()",
    "PoolVault_UnknownKeystoreRoot()",
    "PoolVault_InvalidTransactProof()",
    "PoolVault_InvalidDepositProof()",
    "PoolVault_InvalidValue()",
    "PoolVault_UnexpectedETHAmount()",
    "PoolVault_NullifierAlreadySpent()",
    "PoolVault_CommitmentAlreadyUsed()",
    "PoolVault_InvalidOwnerAddress()",
    "PoolVault_ZeroValueRagequit()",
    "PoolVault_InvalidRagequitProof()",
    "PoolVault_CommitmentNotFound()",
    "PoolVault_StateTreeFull()",
    "PoolVault_InvalidMaxTreeSize()",
    "PoolVault_TokenIdMustBeZeroOnInternalTransfer()",
    // Entrypoint
    "Entrypoint_AssetNotEnabled()",
    "Entrypoint_BelowMinAmount()",
    "Entrypoint_InvalidETHAmount()",
    "Entrypoint_UnexpectedETHAmount()",
    "Entrypoint_InvalidFeeBPS()",
    "Entrypoint_InvalidMinAmount()",
    // Keystore
    "Keystore_AuthPolicyAlreadySet()",
    "Keystore_AuthPolicyNotSet()",
    "Keystore_InvalidNullifyingKeyHash()",
    "Keystore_OutOfScalarField()",
    "Keystore_KeystoreTreeFull()",
    "Keystore_InvalidMaxTreeSize()",
    "Keystore_InvalidSignature()",
    "Keystore_SignatureExpired()",
    // ASPRegistry
    "ASPRegistry_EmptyASPRoot()",
    "ASPRegistry_EmptyIPFSCID()",
    "ASPRegistry_RootOutOfField()",
    "ASPRegistry_EmptyAssociationSet()",
    // PrivacyPoolRelay
    "PrivacyPoolRelay_ZeroPool()",
    "PrivacyPoolRelay_ZeroEntrypoint()",
    "PrivacyPoolRelay_ZeroAnnouncer()",
    "PrivacyPoolRelay_AnnouncementRecipientMismatch()",
    "PrivacyPoolRelay_FeeExceedsMax()",
    "PrivacyPoolRelay_FeeExceedsWithdrawal()",
    "PrivacyPoolRelay_ZeroWithdrawal()",
    "PrivacyPoolRelay_NativeGasMismatch()",
    "PrivacyPoolRelay_OnlyPoolCanSendETH()",
    "PrivacyPoolRelay_BatchLengthMismatch()",
    "PrivacyPoolRelay_EmptyBatch()",
    "PrivacyPoolRelay_BatchTooLarge()",
    "PrivacyPoolRelay_InconsistentRecipient()",
    "PrivacyPoolRelay_InconsistentAsset()",
    "PrivacyPoolRelay_ZeroRecipient()",
    "PrivacyPoolRelay_RootHistoryTooSmall()",
    // TransactVerifierRouter, ProofLib, Permissioned, RootBuffer
    "TransactVerifierRouter_UnsupportedCircuitConfiguration(uint256,uint256)",
    "TransactVerifierRouter_VerifierCallReverted(bytes)",
    "TransactVerifierRouter_InvalidZeroParameter()",
    "ProofLib_TokenIdNotCanonical(uint256)",
    "Permissioned_NotAuthorized()",
    "Permissioned_InvalidAccessRouter()",
    "RootBuffer_InvalidSize()",
    // zk-kit lean-imt.sol 2.0.1 `InternalLeanIMT` (keystore insert / rotation)
    "WrongSiblingNodes()",
    "LeafGreaterThanSnarkScalarField()",
    "LeafCannotBeZero()",
    "LeafAlreadyExists()",
    "LeafDoesNotExist()",
    // OpenZeppelin 5.4
    "EnforcedPause()",
    "ExpectedPause()",
    "ReentrancyGuardReentrantCall()",
    "AccessControlUnauthorizedAccount(address,bytes32)",
    "ERC20InsufficientAllowance(address,uint256,uint256)",
    "ERC20InsufficientBalance(address,uint256,uint256)",
    // solady SafeTransferLib (swallows the token's own revert data)
    "TransferFromFailed()",
    "TransferFailed()",
    "ETHTransferFailed()",
    "ApproveFailed()",
];

/// `keccak256(signature)[..4]`.
pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// The error name (signature up to `(`) for a known selector.
pub fn name_of(sel: [u8; 4]) -> Option<&'static str> {
    ERRORS
        .iter()
        .find(|sig| selector(sig) == sel)
        .map(|sig| &sig[..sig.find('(').unwrap_or(sig.len())])
}

/// Decoded revert data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Revert {
    /// A custom error of [`ERRORS`]; `args` is the ABI-encoded argument data.
    Named { name: &'static str, args: Vec<u8> },
    /// `Error(string)` (a `require` with a message).
    Message(String),
    /// `Panic(uint256)`.
    Panic(U256),
    /// An unknown 4-byte selector.
    Unknown([u8; 4]),
    /// No data (`revert()`, a failed precompile, out of gas…).
    Empty,
    /// 1–3 bytes: not an ABI error.
    Malformed(Vec<u8>),
}

impl Revert {
    /// The error name for a [`Revert::Named`].
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Revert::Named { name, .. } => Some(name),
            _ => None,
        }
    }
}

impl std::fmt::Display for Revert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Revert::Named { name, args } if args.is_empty() => write!(f, "{name}()"),
            Revert::Named { name, args } => write!(f, "{name}(0x{})", hex::encode(args)),
            Revert::Message(m) => write!(f, "Error({m:?})"),
            Revert::Panic(code) => write!(f, "Panic({code:#x})"),
            Revert::Unknown(sel) => write!(f, "unknown error 0x{}", hex::encode(sel)),
            Revert::Empty => write!(f, "empty revert"),
            Revert::Malformed(d) => write!(f, "malformed revert 0x{}", hex::encode(d)),
        }
    }
}

/// Decode revert data.
pub fn decode(data: &[u8]) -> Revert {
    if data.is_empty() {
        return Revert::Empty;
    }
    let Some(sel) = data.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return Revert::Malformed(data.to_vec());
    };
    if sel == ErrorString::SELECTOR {
        if let Ok(e) = ErrorString::abi_decode(data) {
            return Revert::Message(e.reason);
        }
    }
    if sel == Panic::SELECTOR {
        if let Ok(p) = Panic::abi_decode(data) {
            return Revert::Panic(p.code);
        }
    }
    match name_of(sel) {
        Some(name) => Revert::Named {
            name,
            args: data[4..].to_vec(),
        },
        None => Revert::Unknown(sel),
    }
}
