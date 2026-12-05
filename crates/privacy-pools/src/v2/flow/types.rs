//! Types shared by the v2 wallet flows.

use std::fmt;

use alloy::primitives::{Address as AlloyAddress, Bytes, U256};

use crate::context::Address;
use crate::field::Field;
use crate::v2::discovery::DiscoveredNote;
use crate::v2::events::Insertion;
use crate::v2::inputs::SpendNote;
use crate::v2::note::{LabelPrefix, Note};
use crate::v2::Circuit;

/// A transaction for the wallet to sign and send from the account the flow
/// names. This crate never sends anything itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxRequest {
    pub to: AlloyAddress,
    /// `msg.value` in wei.
    pub value: U256,
    pub data: Bytes,
}

/// Why a flow refused or failed, typed so the wallet can show the right
/// remedy. Anything else from the crate arrives as [`FlowError::Crate`].
///
/// `Display` and `Debug` are safe to log: a label shows only as its first 4
/// bytes.
#[non_exhaustive]
pub enum FlowError {
    /// The notes don't cover `needed` (amount + fee).
    InsufficientValue { needed: u128, available: u128 },
    /// The spendable notes cover the amount in total, but no single
    /// transaction (at most 5 inputs and 5 outputs) can: consolidate first.
    /// `max_single_spend` is the largest amount one transaction can move.
    NeedsConsolidation { max_single_spend: u128 },
    /// The plan needs a circuit shape that doesn't exist (N or M outside 1..=5).
    Dimensions { inputs: usize, outputs: usize },
    /// A note's label is not in the current association set. `Display` and
    /// `Debug` show the label as its first 4 bytes (`0x1a2b3c4d…`): a logged
    /// label points at the note's deposit lineage (`P(label)` is a public ASP
    /// leaf). Match on `label` to find the note.
    LabelNotApproved { label: Field },
    /// The account has no keystore leaf for these keys.
    NotRegistered,
    /// The account is registered with these keys, but at another
    /// revocable-key index (a rotation landed that the wallet hasn't committed,
    /// or the wallet's index is behind): continue with
    /// `keys.with_revocable_key_index(registered)` and persist it.
    StaleKeyIndex { keys: u64, registered: u64 },
    /// The account registered a different nullifying key; these keys can
    /// never be registered for it.
    ForeignKeys,
    /// The note's status doesn't allow the action.
    NoteNotUsable { status: NoteStatus },
    /// A relayer quote failed validation (the reason is for the log/UI).
    QuoteRejected(String),
    /// The association-set root moved since the inputs were built (or no
    /// root is published yet): refresh the set and rebuild the proof.
    AspRootStale,
    /// The keystore tree the transaction was built against changed (a
    /// rotation's sibling path) or its root expired (a proof): rescan the
    /// keystore and rebuild.
    KeystoreRootStale,
    /// The state root left the pool's root history: rebuild and re-prove.
    StateRootStale,
    /// The circuit's proving key isn't installed (see `CircuitStore`).
    ZkeyMissing(Circuit),
    /// The pool is paused: only ragequit works.
    Paused,
    /// The deployment's verifier for this circuit doesn't use the ceremony
    /// keys this crate proves with; a proof would revert.
    VerifierKeyMismatch(Circuit),
    /// The payment request's deadline passed: its recipient may no longer be
    /// scanning for it. Ask for a new request.
    PaymentRequestExpired { expires_at_ms: u64, now_ms: u64 },
    /// An account export was made for another owner or chain (`field` says
    /// which): it must not be imported into this account.
    ExportMismatch { field: &'static str },
    /// A sealed export did not open: the passphrase is wrong, or the file was
    /// changed.
    SealedOpenFailed,
    /// A full-balance batch withdrawal needs more transacts than one
    /// `relayBatch` takes: merge notes of a label first, or withdraw in
    /// several batches.
    BatchTooLarge { groups: usize, max: usize },
    /// An input the flow was given is invalid (the message says which).
    Invalid(String),
    /// A crate error (field, proving, chain, ...).
    Crate(crate::Error),
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowError::InsufficientValue { needed, available } => {
                write!(f, "insufficient value: need {needed}, have {available}")
            }
            FlowError::NeedsConsolidation { max_single_spend } => write!(
                f,
                "no single transaction can move this amount (at most {max_single_spend}): \
                 consolidate notes first"
            ),
            FlowError::Dimensions { inputs, outputs } => {
                write!(f, "no transact_{inputs}x{outputs} circuit (1..=5 each)")
            }
            FlowError::LabelNotApproved { label } => write!(
                f,
                "label {} is not in the current association set",
                LabelPrefix(*label)
            ),
            FlowError::NotRegistered => write!(f, "account is not registered in the keystore"),
            FlowError::ForeignKeys => {
                write!(f, "account is registered with a different nullifying key")
            }
            FlowError::NoteNotUsable { status } => {
                write!(f, "note is {} and cannot be used", status.as_str())
            }
            FlowError::QuoteRejected(m) => write!(f, "relayer quote rejected: {m}"),
            FlowError::AspRootStale => write!(
                f,
                "association-set root changed or none is published: refresh the set and \
                 rebuild the proof"
            ),
            FlowError::KeystoreRootStale => write!(
                f,
                "keystore tree changed or its root expired: rescan the keystore and rebuild"
            ),
            FlowError::StaleKeyIndex { keys, registered } => write!(
                f,
                "keys are at revocable-key index {keys}, but the account's registered leaf is \
                 index {registered}: continue with the keys at index {registered}"
            ),
            FlowError::StateRootStale => write!(f, "state root no longer known: re-prove"),
            FlowError::ZkeyMissing(c) => write!(f, "proving key for {} not installed", c.name()),
            FlowError::Paused => write!(f, "pool is paused (only ragequit is possible)"),
            FlowError::VerifierKeyMismatch(c) => write!(
                f,
                "the deployment's {} verifier does not use the ceremony keys",
                c.name()
            ),
            FlowError::PaymentRequestExpired {
                expires_at_ms,
                now_ms,
            } => write!(
                f,
                "payment request expired at {expires_at_ms} ms (now {now_ms} ms): ask the \
                 recipient for a new one"
            ),
            FlowError::ExportMismatch { field } => write!(
                f,
                "the account export was made for another {field}: it does not belong to this \
                 account"
            ),
            FlowError::SealedOpenFailed => write!(
                f,
                "the sealed export did not open: wrong passphrase, or the file was changed"
            ),
            FlowError::BatchTooLarge { groups, max } => write!(
                f,
                "the withdrawal needs {groups} transacts, one batch takes {max}: merge notes \
                 first, or withdraw in several batches"
            ),
            FlowError::Invalid(m) => write!(f, "invalid: {m}"),
            FlowError::Crate(e) => write!(f, "{e}"),
        }
    }
}

impl fmt::Debug for FlowError {
    /// As derived, except that a label shows as its first 4 bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowError::InsufficientValue { needed, available } => f
                .debug_struct("InsufficientValue")
                .field("needed", needed)
                .field("available", available)
                .finish(),
            FlowError::NeedsConsolidation { max_single_spend } => f
                .debug_struct("NeedsConsolidation")
                .field("max_single_spend", max_single_spend)
                .finish(),
            FlowError::Dimensions { inputs, outputs } => f
                .debug_struct("Dimensions")
                .field("inputs", inputs)
                .field("outputs", outputs)
                .finish(),
            FlowError::LabelNotApproved { label } => f
                .debug_struct("LabelNotApproved")
                .field("label", &LabelPrefix(*label))
                .finish(),
            FlowError::NotRegistered => f.write_str("NotRegistered"),
            FlowError::StaleKeyIndex { keys, registered } => f
                .debug_struct("StaleKeyIndex")
                .field("keys", keys)
                .field("registered", registered)
                .finish(),
            FlowError::ForeignKeys => f.write_str("ForeignKeys"),
            FlowError::NoteNotUsable { status } => f
                .debug_struct("NoteNotUsable")
                .field("status", status)
                .finish(),
            FlowError::QuoteRejected(m) => f.debug_tuple("QuoteRejected").field(m).finish(),
            FlowError::AspRootStale => f.write_str("AspRootStale"),
            FlowError::KeystoreRootStale => f.write_str("KeystoreRootStale"),
            FlowError::StateRootStale => f.write_str("StateRootStale"),
            FlowError::ZkeyMissing(c) => f.debug_tuple("ZkeyMissing").field(c).finish(),
            FlowError::Paused => f.write_str("Paused"),
            FlowError::VerifierKeyMismatch(c) => {
                f.debug_tuple("VerifierKeyMismatch").field(c).finish()
            }
            FlowError::PaymentRequestExpired {
                expires_at_ms,
                now_ms,
            } => f
                .debug_struct("PaymentRequestExpired")
                .field("expires_at_ms", expires_at_ms)
                .field("now_ms", now_ms)
                .finish(),
            FlowError::ExportMismatch { field } => f
                .debug_struct("ExportMismatch")
                .field("field", field)
                .finish(),
            FlowError::SealedOpenFailed => f.write_str("SealedOpenFailed"),
            FlowError::BatchTooLarge { groups, max } => f
                .debug_struct("BatchTooLarge")
                .field("groups", groups)
                .field("max", max)
                .finish(),
            FlowError::Invalid(m) => f.debug_tuple("Invalid").field(m).finish(),
            FlowError::Crate(e) => f.debug_tuple("Crate").field(e).finish(),
        }
    }
}

impl std::error::Error for FlowError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FlowError::Crate(e) => Some(e),
            _ => None,
        }
    }
}

impl From<crate::Error> for FlowError {
    fn from(e: crate::Error) -> Self {
        FlowError::Crate(e)
    }
}

/// Flow result alias.
pub type FlowResult<T> = std::result::Result<T, FlowError>;

/// An account's keystore registration, judged against the **verified**
/// keystore tree (see `account::keystore_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeystoreStatus {
    /// No registration for the account.
    Unregistered,
    /// Our leaf for revocable-key index `index` is at `position`.
    Registered { index: u64, position: usize },
    /// The account registered a different nullifying key (unfixable: the
    /// registration is write-once). `nullifying_key_hash` is `Some` whenever
    /// the verdict comes from `account::keystore_status` /
    /// `account::confirm_keystore_status`.
    ForeignKeys { nullifying_key_hash: Option<Field> },
    /// Registered with our nullifying key, but no revocable-key index below
    /// the gap limit matches: search further.
    IndexBeyondGap,
}

/// The account's published viewing key compared with ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewingKeyStatus {
    /// Zero / never set: nobody can address discoverable notes to us.
    Unset,
    /// Our X25519 viewing public key.
    Matches,
    /// Someone set a different key (never overwrite it silently).
    Other([u8; 32]),
}

/// A note's lifecycle status, using the SDK's names (`as_str`) so exports
/// interoperate. Computed from verified facts by `notes::note_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoteStatus {
    /// Import-only; never produced.
    Inactive,
    /// Inserted, label not (yet) in the association set: ragequit only.
    Pending,
    /// Inserted, label approved, unspent: spendable.
    Active,
    /// Spent by a transact.
    Spent,
    /// Ragequit mined but not final.
    ExitPending,
    /// Ragequit final.
    Exited,
    /// Was approved, label no longer in the set: ragequit only (may return
    /// to `Active` if re-approved).
    Rejected,
}

impl NoteStatus {
    /// The SDK's string (`NoteStatus` enum values).
    pub fn as_str(self) -> &'static str {
        match self {
            NoteStatus::Inactive => "INACTIVE",
            NoteStatus::Pending => "PENDING",
            NoteStatus::Active => "ACTIVE",
            NoteStatus::Spent => "SPENT",
            NoteStatus::ExitPending => "EXIT_PENDING",
            NoteStatus::Exited => "EXITED",
            NoteStatus::Rejected => "REJECTED",
        }
    }

    /// Parse the SDK's string.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "INACTIVE" => NoteStatus::Inactive,
            "PENDING" => NoteStatus::Pending,
            "ACTIVE" => NoteStatus::Active,
            "SPENT" => NoteStatus::Spent,
            "EXIT_PENDING" => NoteStatus::ExitPending,
            "EXITED" => NoteStatus::Exited,
            "REJECTED" => NoteStatus::Rejected,
            _ => return None,
        })
    }
}

/// What the wallet persists per owned note: the note, where its commitment
/// leaf is, its spend once seen, and the two facts status needs. `Debug` is
/// safe to log ([`Note`]'s never prints the secret).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteRecord {
    pub note: Note,
    pub commitment: Field,
    /// `P(nullifyingKey, commitment)`.
    pub nullifier: Field,
    /// Its commitment leaf (`kind` is `Deposit` or `Transact`).
    pub inserted: Insertion,
    /// Its nullifier leaf once a verified scan saw it (`kind` is `Transact`
    /// or `Ragequit`). Cleared only when a reorg removes it.
    pub spent: Option<Insertion>,
    /// The last computed status (an input to the next computation).
    pub status: NoteStatus,
    /// Block of this wallet's own mined ragequit of the note, until it settles.
    pub own_exit: Option<u64>,
}

impl NoteRecord {
    /// A record for a newly discovered note (status `Pending` until the
    /// association set is checked).
    pub fn from_discovered(d: &DiscoveredNote) -> Self {
        NoteRecord {
            note: d.note,
            commitment: d.commitment,
            nullifier: d.nullifier,
            inserted: d.inserted,
            spent: d.spent,
            status: NoteStatus::Pending,
            own_exit: None,
        }
    }

    /// The note as a transact input.
    pub fn spend_note(&self) -> SpendNote {
        SpendNote {
            note: self.note,
            timestamp: self.inserted.timestamp,
        }
    }

    /// The note's owner.
    pub fn owner(&self) -> Address {
        self.note.owner
    }
}
