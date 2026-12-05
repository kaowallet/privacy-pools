//! Ragequit: the public, full-value exit of a note to its owner
//! (`PoolVault.ragequit`, monorepo v1.0.2 `PoolVault.sol:206-244`).
//!
//! A ragequit needs no ASP approval, no state-tree proof and no relayer, and
//! it works while the pool is paused (`IPoolVault.sol:236,305`). The proof
//! shows the owner's keystore leaf `P(owner, P(nk), P(0, rk))` is in the
//! keystore tree; the contract then checks, in this order (live-confirmed,
//! ragequit spec §2.1): `msg.sender == owner` (`0x7db3fe30`), `value != 0`
//! (`0x70a5f342`), the commitment exists (`0x5f1ecd03`), the nullifier is
//! unspent (`0x66f527f1`), the keystore root is known (`0x67837531`), the
//! proof (`0xfdd2f81e`). It pays `value` of the token to the owner and emits
//! `LeavesInserted([P(NULLIFIER_TAG, n, ts)])` then
//! `Ragequit(owner, asset, value, commitment, nullifier, label)`.
//!
//! The flow:
//!
//! 1. sync to a verified head; recompute the note's status
//!    (`notes::refresh_statuses`) and the account's keystore status
//!    (`account::keystore_status`) against the verified keystore tree;
//! 2. check the journal: no in-flight transact or ragequit of the note
//!    (`journal::locked`; whichever lands second reverts
//!    `NullifierAlreadySpent`, critique Q-b);
//! 3. [`prepare_ragequit`] (it runs [`ragequit_eligibility`]), prove
//!    `prepared.inputs` with `CircuitStore::prove`, verify;
//! 4. warn the user — the exit publicly links the owner address to the
//!    note's commitment, value and **label** (its whole deposit lineage);
//! 5. preflight [`PreparedRagequit::tx`] with `eth_call` from the owner and
//!    `Syncer::is_known_keystore_root` (a reverted ragequit still publishes
//!    the same link); persist the exit, then sign and send from the owner;
//! 6. [`PreparedRagequit::match_receipt`]; the note shows `ExitPending`
//!    until the verified tree has the nullifier at a finalized block.
//!
//! **SDK parity** (`PoolSessionRagequit.prepareRageQuit`): the witness (the
//! current revocable key against the root of the full current keystore
//! tree, metadata 0, siblings padded to 18), the public signals and the
//! calldata (`0x769284c2`, `msg.value` 0) are byte-identical. Kao is
//! stricter than the SDK, which proves anything but an `EXITED` note: it
//! refuses spent, exiting and exited notes, a signer that is not the owner,
//! zero-value notes and unregistered / foreign / rotated keys, all of which
//! would only produce a reverting, publicly linking transaction (ragequit
//! spec §5 P3).

use std::fmt;

use alloy::primitives::{Address as AlloyAddress, U256};
use alloy::sol_types::SolCall;

use super::account;
use super::deposit::{check_signals, opening_leaves};
use super::{FlowError, FlowResult, KeystoreStatus, NoteRecord, NoteStatus, TxRequest};
use crate::context::Address;
use crate::field::Field;
use crate::onchain::field_to_u256;
use crate::proof::Groth16Proof;
use crate::v2::abi::{self, IPoolVault};
use crate::v2::{
    note, ChainEvent, CircuitInputs, Event, InsertKind, Keys, KeystoreTree, LogMeta, RagequitInputs,
};

/// Whether `signer` may ragequit the note of `record` now, with the account's
/// `keystore` status (`account::keystore_status` against the verified tree,
/// an `Unregistered` verdict settled with `account::confirm_keystore_status`).
///
/// Refused, with the remedy:
/// - a spend is recorded (`record.spent`: a transact → `Spent`, a ragequit →
///   `ExitPending` / `Exited`): [`FlowError::NoteNotUsable`];
/// - `record.status` other than `Pending`, `Active` or `Rejected`
///   ([`FlowError::NoteNotUsable`]; `Inactive` means "recompute the status
///   first"). An own exit in flight is `status == ExitPending`, so run
///   `notes::refresh_statuses` after recording `own_exit`; a final own exit
///   that a reorg removed keeps `own_exit` while the ASP set is unavailable
///   (status `Pending`) and may be retried;
/// - an addressless note (owner `0x0`), a signer that is not the note's
///   owner (`PoolVault_InvalidOwnerAddress`), a zero-value note
///   (`PoolVault_ZeroValueRagequit`): [`FlowError::Invalid`];
/// - `Unregistered` → [`FlowError::NotRegistered`] (register first),
///   `ForeignKeys` → [`FlowError::ForeignKeys`] (never fixable),
///   `IndexBeyondGap` → [`FlowError::Invalid`] (search further revocable-key
///   indices).
///
/// **SDK divergence (stricter):** the SDK refuses only `EXITED` (unless
/// `allowUnconfirmedExit`), an addressless note and `nullifyingKeys(owner)
/// == 0`; it proves and encodes `SPENT` and `EXIT_PENDING` notes and leaves
/// a non-owner or a rotated key to fail later.
pub fn ragequit_eligibility(
    record: &NoteRecord,
    signer: Address,
    keystore: KeystoreStatus,
) -> FlowResult<()> {
    if !matches!(
        record.inserted.kind,
        InsertKind::Deposit | InsertKind::Transact
    ) {
        return Err(FlowError::Invalid(
            "note record's insertion is not a commitment (deposit or transact)".into(),
        ));
    }
    if let Some(spent) = record.spent {
        let status = match spent.kind {
            InsertKind::Transact => NoteStatus::Spent,
            InsertKind::Ragequit if record.status == NoteStatus::Exited => NoteStatus::Exited,
            InsertKind::Ragequit => NoteStatus::ExitPending,
            InsertKind::Deposit => {
                return Err(FlowError::Invalid(
                    "note record's spend is not a nullifier (transact or ragequit)".into(),
                ))
            }
        };
        return Err(FlowError::NoteNotUsable { status });
    }
    match record.status {
        NoteStatus::Pending | NoteStatus::Active | NoteStatus::Rejected => {}
        status => return Err(FlowError::NoteNotUsable { status }),
    }
    let owner = record.note.owner;
    if owner == Address::ZERO {
        return Err(FlowError::Invalid(
            "addressless note (owner 0x0): nobody can ragequit it".into(),
        ));
    }
    if owner != signer {
        return Err(FlowError::Invalid(format!(
            "only the note's owner {} may ragequit it, not {} \
             (PoolVault_InvalidOwnerAddress)",
            owner.to_checksum(),
            signer.to_checksum()
        )));
    }
    if record.note.value == 0 {
        return Err(FlowError::Invalid(
            "a zero-value note cannot be ragequit (PoolVault_ZeroValueRagequit)".into(),
        ));
    }
    match keystore {
        KeystoreStatus::Registered { .. } => Ok(()),
        KeystoreStatus::Unregistered => Err(FlowError::NotRegistered),
        KeystoreStatus::ForeignKeys { .. } => Err(FlowError::ForeignKeys),
        KeystoreStatus::IndexBeyondGap => Err(FlowError::Invalid(
            "no revocable-key index below the gap limit matches the registered leaf: \
             search further indices before exiting"
                .into(),
        )),
    }
}

/// A ragequit ready to prove: the circuit inputs and the public values the
/// proof will expose. Send [`tx`](Self::tx) from `owner`.
///
/// `inputs` holds the note secret and the account's private nullifying and
/// revocable keys: keep it in memory only for proving (its `Debug` here
/// prints the public values only).
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedRagequit {
    /// The ragequit circuit's inputs (prove these).
    pub inputs: RagequitInputs,
    /// The note's commitment (public in the deposit or transact that made it).
    pub commitment: Field,
    /// `P(nullifyingKey, commitment)`, revealed by the exit.
    pub nullifier: Field,
    /// The note's owner: the only address that can send the transaction,
    /// and the one paid.
    pub owner: Address,
    /// The token paid out ([`NATIVE_ASSET`](crate::v2::NATIVE_ASSET) for ETH).
    pub token: Address,
    /// The full note value paid to `owner` (no partial exit, no fee).
    pub value: u128,
}

/// Prepare the ragequit of `record`'s note by `signer` with `keys` (at the
/// account's **current** revocable-key index) against the verified
/// `keystore` tree at the head the statuses were computed at.
///
/// Runs [`ragequit_eligibility`], then checks that the record is this
/// note's (commitment) and these keys' (nullifier), that `keystore_status`
/// is `Registered` at `keys.revocable_key_index()` and at the position of
/// our leaf in `keystore`, and builds [`RagequitInputs`] proving that leaf
/// under the root of the **whole** current tree — the root the SDK and
/// 290 of 291 live ragequits used (an older still-valid root would be a
/// rare fingerprint).
///
/// Keys at a stale revocable-key index (a rotation landed that the wallet
/// has not committed, or `keystore_status` names another index) are
/// [`FlowError::StaleKeyIndex`]` { keys, registered }`: continue with
/// `keys.with_revocable_key_index(registered)`. The leaf lookup is
/// `account::keystore_leaf_position`, the check `transact::transact_inputs`
/// and `account::rotation_tx` share, so the three agree on the remedy
/// ([`FlowError::NotRegistered`] only when no leaf of these keys is in
/// `keystore`).
///
/// The root must still be known when the transaction lands (current, or
/// superseded less than `keystoreRootLiveness` ago): check
/// `Syncer::is_known_keystore_root(prepared.inputs.keystore_root)` before
/// sending, and re-prepare after a rotation.
pub fn prepare_ragequit(
    keys: &Keys,
    record: &NoteRecord,
    signer: Address,
    keystore_status: KeystoreStatus,
    keystore: &KeystoreTree,
) -> FlowResult<PreparedRagequit> {
    ragequit_eligibility(record, signer, keystore_status)?;
    let note = record.note;
    let commitment = note.commitment()?;
    if commitment != record.commitment {
        return Err(FlowError::Invalid(
            "note record's commitment is not its note's commitment".into(),
        ));
    }
    let nullifier = note.nullifier_hash(keys.nullifying_key())?;
    if nullifier != record.nullifier {
        return Err(FlowError::Invalid(
            "note record's nullifier was derived with another nullifying key: \
             these keys are not the note owner's"
                .into(),
        ));
    }
    // `ragequit_eligibility` accepts only `Registered`.
    let KeystoreStatus::Registered { index, position } = keystore_status else {
        return Err(FlowError::NotRegistered);
    };
    if index != keys.revocable_key_index() {
        return Err(FlowError::StaleKeyIndex {
            keys: keys.revocable_key_index(),
            registered: index,
        });
    }
    if account::keystore_leaf_position(keys, signer, keystore.tree())? != position {
        return Err(FlowError::Invalid(
            "keystore status was computed against another keystore tree: recompute it".into(),
        ));
    }
    let inputs = RagequitInputs::from_trees(
        &note,
        keys.nullifying_key(),
        keys.revocable_key(),
        keystore.tree(),
    )?;
    inputs.validate()?;
    let prepared = PreparedRagequit {
        inputs,
        commitment,
        nullifier,
        owner: signer,
        token: note.token,
        value: note.value,
    };
    prepared.check()?;
    Ok(prepared)
}

impl fmt::Debug for PreparedRagequit {
    /// The public values only: the private keys and note secret in `inputs`
    /// stay out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedRagequit")
            .field("commitment", &self.commitment)
            .field("nullifier", &self.nullifier)
            .field("owner", &self.owner.to_checksum())
            .field("token", &self.token.to_checksum())
            .field("value", &self.value)
            .field("keystore_root", &self.inputs.keystore_root)
            .finish_non_exhaustive()
    }
}

impl PreparedRagequit {
    /// The proof's public signals, in verifier order: `[nullifierHash,
    /// commitment, keystoreRoot, ownerAddress, value, tokenId, label]`.
    pub fn public_signals(&self) -> FlowResult<Vec<Field>> {
        Ok(self.inputs.public_signals()?)
    }

    /// The `PoolVault.ragequit` transaction for `proof`: to `pool_vault`,
    /// `msg.value` 0, to be sent **from [`owner`](Self::owner)** (any other
    /// sender reverts `PoolVault_InvalidOwnerAddress`).
    ///
    /// Refuses a proof whose public signals are not exactly this ragequit's,
    /// and checks the calldata decodes back to them (the SDK's
    /// prepared-tx verifier). It does not verify the proof itself: do that
    /// with `CircuitStore::verifier(Circuit::Ragequit)` after proving.
    pub fn tx(&self, pool_vault: AlloyAddress, proof: &Groth16Proof) -> FlowResult<TxRequest> {
        if pool_vault == AlloyAddress::ZERO {
            return Err(FlowError::Invalid("pool vault is the zero address".into()));
        }
        self.check()?;
        let expected = self.public_signals()?;
        check_signals(proof, &expected, "ragequit")?;
        let data = abi::ragequit_calldata(proof)?;
        let call = IPoolVault::ragequitCall::abi_decode(&data)
            .map_err(|e| FlowError::Invalid(format!("ragequit calldata does not decode: {e}")))?;
        let signals: Vec<U256> = expected.iter().map(|&f| field_to_u256(f)).collect();
        if call._proof.pubSignals.as_slice() != signals.as_slice() {
            return Err(FlowError::Invalid(
                "ragequit calldata does not round-trip".into(),
            ));
        }
        Ok(TxRequest {
            to: pool_vault,
            value: U256::ZERO,
            data,
        })
    }

    /// The `PoolVault.Ragequit` log of this exit in a receipt's decoded logs
    /// (`Syncer::decode`), with every field equal to ours (ragequitter =
    /// owner, asset, value, commitment, nullifier, label); see
    /// [`match_ragequit`]. On a match the wallet records the exit as
    /// `NoteRecord::own_exit = Some(meta.position.block)` until a verified
    /// scan settles it.
    pub fn match_receipt(&self, events: &[ChainEvent]) -> Option<LogMeta> {
        let meta = match_ragequit(events, self.commitment, self.nullifier)?;
        let label = self.inputs.label;
        events
            .iter()
            .any(|e| {
                e.meta.position == meta.position
                    && matches!(
                        e.event,
                        Event::Ragequit { ragequitter, asset, value, label: l, .. }
                            if ragequitter == self.owner
                                && asset == self.token
                                && value == self.value
                                && l == label
                    )
            })
            .then_some(meta)
    }

    /// The fields must still describe the inputs' ragequit, and the inputs
    /// must be provable (keystore proof within depth 18, of our leaf).
    fn check(&self) -> FlowResult<()> {
        self.inputs.validate()?;
        let s = self.public_signals()?;
        let want = [
            self.nullifier,
            self.commitment,
            self.inputs.keystore_root,
            self.owner.to_field(),
            Field::from(self.value),
            self.token.to_field(),
            self.inputs.label,
        ];
        if s.as_slice() != want.as_slice()
            || self.inputs.owner != self.owner
            || self.inputs.token != self.token
            || self.inputs.value != self.value
        {
            return Err(FlowError::Invalid(
                "prepared ragequit fields do not match its inputs".into(),
            ));
        }
        if self.value == 0 || self.owner == Address::ZERO {
            return Err(FlowError::Invalid(
                "prepared ragequit has a zero value or owner".into(),
            ));
        }
        Ok(())
    }
}

/// The `PoolVault.Ragequit` log spending `nullifier` of `commitment` among
/// `events` (a receipt's logs decoded with `Syncer::decode`; foreign
/// emitters such as Sepolia's native-transfer system log are already
/// dropped, and positions need not be contiguous).
///
/// It must follow its transaction's `LeavesInserted` with exactly one leaf,
/// `P(NULLIFIER_TAG, nullifier, block.timestamp)` when the logs carry the
/// timestamp. `None` when absent, mispaired, or claimed by two logs.
///
/// **Trust:** receipt logs come from the RPC; this is a quick confirmation
/// for the UI and the journal. The exit is settled (`Exited`) only once a
/// verified scan's `StateActivity` holds the nullifier at a finalized block.
pub fn match_ragequit(
    events: &[ChainEvent],
    commitment: Field,
    nullifier: Field,
) -> Option<LogMeta> {
    let mut found: Option<LogMeta> = None;
    for (i, e) in events.iter().enumerate() {
        let Event::Ragequit {
            commitment: c,
            nullifier: n,
            ..
        } = &e.event
        else {
            continue;
        };
        if *c != commitment || *n != nullifier {
            continue;
        }
        let (leaves, ts) = opening_leaves(events, i)?;
        if leaves.len() != 1 {
            return None;
        }
        if let Some(ts) = ts {
            if note::nullifier_leaf(nullifier, ts).ok()? != leaves[0] {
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
