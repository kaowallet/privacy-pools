//! Per-note records, status, spendability and balances.
//!
//! The wallet persists one [`NoteRecord`] per owned note and keeps it up to
//! date from **verified** facts only.
//!
//! **One record list per account.** Every function here takes the records
//! of **one** account (one owner, one key family — what that account's
//! `discover` finds), as the SDK keeps one `NoteManager` per session. A
//! multi-account wallet keeps a list per account: [`spendable`] does not
//! filter by owner (one transact spends one account's notes, so mixed
//! owners make `transact::select_inputs` refuse the candidates; debug
//! builds assert it), and [`balances`] would add the accounts together.
//!
//! Per account:
//!
//! 1. after each scan, [`merge_discovered`] the notes `discover` found and
//!    [`apply_activity`] the scan's [`StateActivity`] (spends are cumulative:
//!    a single scan window does not show older spends);
//! 2. [`refresh_statuses`] with the root-verified [`AssociationSet`] (or
//!    `None` when it could not be fetched or verified) and the finalized
//!    block. A label **in** the set is approved. A label missing from it is
//!    "not approved" only if the set is
//!    [complete](AssociationSet::is_complete); missing from a list that
//!    merely matched the root, it is treated like an unavailable set (the
//!    list may have left it out);
//! 3. read [`spendable`] notes for a spend and [`balances`] for display.
//!
//! **After a reorg** from block `from`: `ChainLogs::truncate_from(from)` and
//! [`rewind`]`(records, from)`, which forgets the spends of the orphaned
//! blocks and takes out (returning them) the records whose commitment they
//! inserted, so nothing outside the verified tree stays spendable or counted.
//! Re-scan from `from`, rebuild and anchor the trees, [`readmit`] the orphans
//! the new chain inserted again, then steps 1–3. Keep the orphans that are
//! not readmitted (a note received out of band cannot be rediscovered).
//!
//! Status is **computed** from those facts plus two persisted ones (the
//! previous status and the wallet's own mined exit), not kept as an
//! irreversible state machine, so a reorg that removes a spend undoes it.
//! Status strings are the SDK's ([`NoteStatus::as_str`]) so exports
//! interoperate.
//!
//! **Approval evidence.** `Rejected` means "was approved, label no longer in
//! the (complete) set"; a note whose label was never seen approved and is
//! absent stays `Pending` ("absence is not a decision"). The evidence is: a previous
//! `Active` / `Rejected`; a previous `Spent` (the transact that spent it
//! proved `P(label)` in the set); a transact output (its transact proved its
//! label); a restored own exit (it re-enters as `Active`, as in the SDK, so
//! a restored exit whose label is absent shows `Rejected` as the SDK does).
//! An `ExitPending` reached through a chain ragequit (D1) is **not**
//! evidence: most ragequits exit notes that were never approved.
//!
//! **Spendable is not the same as `Active`.** A note is spendable (critique
//! X6) when it is inserted in the verified state tree, its nullifier is
//! absent from cumulative verified activity, `P(label)` is in the *current*
//! root-verified association set, its value is > 0, and the journal does not
//! lock it. [`spendable`] checks exactly that against the set it is given;
//! the status label is for display.
//!
//! **SDK divergences** (local presentation only; nothing on-chain or sent to
//! infrastructure depends on them; each is asserted against the real SDK in
//! `tests/v2_flow_notes.rs`):
//! - **D1** A ragequit (the chain's or the wallet's own) that is mined but not
//!   final shows `ExitPending`. The SDK keeps the prior status (and even
//!   promotes `PENDING` → `ACTIVE`) while holding its sync cursor. Finality
//!   comes from the wallet's verifying client; there is no 64-block fallback.
//!   If a reorg then removes a chain ragequit the wallet did not record as
//!   its own exit, the earlier status is gone: Kao shows `Active` if the set
//!   has the label, else `Pending`, where the SDK (which never left it) shows
//!   the earlier status again (`ACTIVE`, or `REJECTED` for an approved label
//!   now absent). Never more permissive than the SDK.
//! - **D2** `Spent` / `Exited` are recomputed each time, so a reorg that
//!   removes the spend undoes them, and one that removes the insertion takes
//!   the record out ([`rewind`]); the SDK treats them as terminal (and
//!   throws `StateInvariantViolation` on a ragequit bound to a `SPENT` note,
//!   where Kao shows `Exited`). A note whose transact spend was undone is
//!   live again with the status it had when spent: `Active` (the transact
//!   proved its label), or `Rejected` if the verified set no longer has it.
//! - **D3** No `PoolVault.spentNullifiers(n)` reads: a spend is known only
//!   from cumulative verified activity (complete from deployment).
//! - **D4** `Inactive` is never produced; an imported `Inactive` note is
//!   recomputed like `Pending`.
//! - **D5** A transact output (a received note or own change) stays `Pending`
//!   while the association set is unavailable; the SDK promotes it to
//!   `ACTIVE` with no ASP evidence. With a verified set Kao matches the SDK:
//!   in the set → `Active`, absent from a complete set → `Rejected` (its
//!   label was in the set when the transact landed).
//! - **D8** A label missing from a set that only matched the root (not
//!   [complete](AssociationSet::is_complete)) changes nothing: the status is
//!   kept as if the set were unavailable. The SDK turns such a note
//!   `REJECTED`, which lets whoever serves the leaves fake a de-approval by
//!   leaving leaves out (`asp` module docs). The note is still not
//!   [`spendable`] with that set.
//! - **D6** A restored exit (own ragequit final but absent from the verified
//!   chain) with the set unavailable becomes `Pending`, and the record keeps
//!   `own_exit` until a verified set decides (`Active` / `Rejected`, as the
//!   SDK); the SDK restores `ACTIVE` with no ASP evidence.
//! - **D7** ASP event snapshots and ragequit claims are never used; only the
//!   verified chain (a full snapshot that omits or moves a ragequit leaves
//!   the SDK at `ACTIVE`).

use std::collections::{BTreeMap, HashMap, HashSet};

use super::asp::AssociationSet;
use super::types::{FlowResult, NoteRecord, NoteStatus};
use crate::context::Address;
use crate::field::Field;
use crate::v2::{DiscoveredNote, InsertKind, Insertion, SpendNote, StateActivity, StateTree};

/// The facts one note's status is computed from (ragequit-notes.md §4.2,
/// with the transact-origin rule of critique X6 / D5).
///
/// Every fact must come from **verified** sources: insertions and spends from
/// [`StateActivity`] over a state tree anchored on-chain, approval from a
/// root-verified [`AssociationSet`], finality from the wallet's verifying
/// client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusInputs<'a> {
    /// The commitment's insertion (its `kind` is the origin: `Deposit` or
    /// `Transact`), or `None` while it is not in the verified tree (a
    /// broadcast-but-unmined note). [`for_record`](Self::for_record) always
    /// passes `Some`: a [`NoteRecord`] exists only for an inserted note
    /// ([`rewind`] takes out the records a reorg orphans).
    pub inserted: Option<&'a Insertion>,
    /// The nullifier's insertion from **cumulative** verified activity (every
    /// spend since deployment, not one scan window): `kind` `Transact` or
    /// `Ragequit`, `meta.position.block` its block.
    pub spend: Option<&'a Insertion>,
    /// The finalized block, **capped at the last block the verified activity
    /// covers** (the SDK's `min(finalized, to)`); `None` when unknown, which
    /// keeps every ragequit `ExitPending`.
    pub finalized: Option<u64>,
    /// [`AssociationSet::label_approval`] from a root-verified association
    /// set: `Some(true)` in the set, `Some(false)` missing from a complete
    /// set; `None` when the set could not be fetched or verified, or when the
    /// label is missing from a set that is not known to be complete (no
    /// ASP-driven change).
    pub approved: Option<bool>,
    /// The last computed status (persisted). Besides the status to keep
    /// while the set is unavailable, it is the note's approval evidence
    /// (module docs).
    pub previous: NoteStatus,
    /// Block of the wallet's own mined ragequit of this note (from its
    /// receipt; persisted until the exit settles, or, once found reorged
    /// out, until a verified set re-judged the note).
    pub own_exit: Option<u64>,
}

impl<'a> StatusInputs<'a> {
    /// The inputs for a record (always inserted), with `set` and
    /// `finalized` as in [`refresh_statuses`].
    pub fn for_record(
        record: &'a NoteRecord,
        set: Option<&AssociationSet>,
        finalized: Option<u64>,
    ) -> Self {
        StatusInputs {
            inserted: Some(&record.inserted),
            spend: record.spent.as_ref(),
            finalized,
            // label_approval only fails if Poseidon does, which a valid field
            // element cannot make it do; treat a failure as "no ASP evidence".
            approved: set.and_then(|s| s.label_approval(record.note.label).ok().flatten()),
            previous: record.status,
            own_exit: record.own_exit,
        }
    }
}

/// A note's status from verified facts (ragequit-notes.md §4.2, critique X6).
///
/// In order:
/// 1. a verified spend wins: `Transact` → `Spent` (no finality gate, as in the
///    SDK); `Ragequit` → `Exited` once final, else `ExitPending` (D1);
/// 2. the wallet's own mined exit not (yet) in the verified chain: not final →
///    `ExitPending`; final → it was reorged out, the note is live again and
///    the exit counts as approval evidence (the SDK re-enters it as `ACTIVE`
///    before its ASP pass); [`refresh_statuses`] forgets `own_exit` once a
///    verified set judged it;
/// 3. not inserted → `Pending` (unconfirmed);
/// 4. the association set: label in it → `Active`; absent → `Rejected` if
///    there is approval evidence (previously `Active`, `Rejected` or `Spent`
///    — the transact proved the label —, a restored own exit, or a transact
///    output), else `Pending` ("absence is not a decision"; a previous
///    chain-ragequit `ExitPending` is no evidence); set unavailable → no
///    ASP-driven change (`Active` / `Rejected` kept, a transact spend undone
///    by a reorg back to `Active` (D2), anything else `Pending`: D5, D6).
///
/// See the module docs for every divergence from the SDK.
pub fn note_status(i: &StatusInputs<'_>) -> NoteStatus {
    use NoteStatus::*;
    let is_final = |block: u64| i.finalized.is_some_and(|f| block <= f);
    if let Some(spend) = i.spend {
        return match spend.kind {
            InsertKind::Ragequit if is_final(spend.meta.position.block) => Exited,
            InsertKind::Ragequit => ExitPending,
            // A deposit never inserts a nullifier; fail closed.
            InsertKind::Transact | InsertKind::Deposit => Spent,
        };
    }
    if let Some(block) = i.own_exit {
        if !is_final(block) {
            return ExitPending;
        }
    }
    let Some(inserted) = i.inserted else {
        return Pending;
    };
    // Here an own exit can only be final and absent from the chain: restored.
    let restored_own_exit = i.own_exit.is_some();
    let was_approved = matches!(i.previous, Active | Rejected | Spent)
        || inserted.kind == InsertKind::Transact
        || restored_own_exit;
    match i.approved {
        Some(true) => Active,
        Some(false) if was_approved => Rejected,
        Some(false) => Pending,
        None => match i.previous {
            Active | Rejected => i.previous,
            // The undone transact proved the label in the set (D2).
            Spent => Active,
            Pending | ExitPending | Exited | Inactive => Pending,
        },
    }
}

/// Whether the SDK's `NoteManager.updateNoteStatus` allows `from` → `to`
/// (`VALID_STATUS_TRANSITIONS`, `constant/NoteManager.ts:27-73`). Kao
/// computes statuses instead of applying transitions; this is for importing
/// SDK state and for checking that Kao's changes stay explainable (see the
/// module's divergences).
pub fn sdk_transition_allowed(from: NoteStatus, to: NoteStatus) -> bool {
    use NoteStatus::*;
    match from {
        Inactive => matches!(to, Inactive | Pending | ExitPending | Exited),
        Pending => matches!(to, Pending | Active | ExitPending | Exited | Rejected),
        Active => matches!(to, Active | Spent | ExitPending | Exited | Rejected),
        Spent => to == Spent,
        ExitPending => matches!(to, ExitPending | Exited | Active | Spent),
        Exited => to == Exited,
        Rejected => matches!(to, Rejected | Active | Spent | ExitPending | Exited),
    }
}

/// Add the notes `discover` found as records (`Pending` until
/// [`refresh_statuses`]); a note already held (same commitment) only has its
/// insertion and spend refreshed. Returns how many records were added.
pub fn merge_discovered(records: &mut Vec<NoteRecord>, found: &[DiscoveredNote]) -> usize {
    let mut index: HashMap<Field, usize> = HashMap::with_capacity(records.len());
    for (i, r) in records.iter().enumerate() {
        index.entry(r.commitment).or_insert(i);
    }
    let before = records.len();
    for d in found {
        match index.get(&d.commitment) {
            Some(&i) => {
                let r = &mut records[i];
                r.inserted = d.inserted;
                if d.spent.is_some() {
                    r.spent = d.spent;
                }
            }
            None => {
                index.insert(d.commitment, records.len());
                records.push(NoteRecord::from_discovered(d));
            }
        }
    }
    records.len() - before
}

/// Record every spend `activity` shows for `records`, and refresh their
/// commitment insertions from it.
///
/// Spends are cumulative: an activity that does not mention a nullifier
/// never clears a recorded spend (one scan window cannot see older spends);
/// only [`rewind`] does, after a reorg. A fact `activity` does show replaces
/// the recorded one, so pass activities in scan order (a nullifier or a
/// commitment is inserted once per chain; two different insertions mean a
/// reorg, and the latest verified scan wins).
///
/// `activity` must come from `ChainLogs::state_activity` over the state tree
/// anchored on-chain (`Syncer::verify_trees`).
pub fn apply_activity(records: &mut [NoteRecord], activity: &StateActivity) {
    for r in records.iter_mut() {
        if let Some(inserted) = activity.commitments.get(&r.commitment) {
            r.inserted = *inserted;
        }
        if let Some(spent) = activity.nullifiers.get(&r.nullifier) {
            r.spent = Some(*spent);
        }
    }
}

/// Reorg recovery, alongside `ChainLogs::truncate_from(from)`: forget every
/// recorded spend at or after block `from`, and take out of `records` every
/// record whose commitment was inserted at or after `from`, returning them
/// (the **orphans**, records order). The orphaned blocks may not exist on
/// the new chain, so until a re-scan shows those notes inserted again they
/// are not in the verified tree: they must not be spendable, counted in
/// [`balances`], or offered for ragequit.
///
/// Then re-scan from `from`, rebuild and anchor the trees, [`readmit`] the
/// orphans against the new verified activity, [`merge_discovered`] what
/// `discover` finds, [`apply_activity`] and [`refresh_statuses`]. Persist the
/// orphans `readmit` leaves (a note received out of band cannot be
/// rediscovered from the chain) and pass them to `readmit` after later
/// scans, until the wallet gives up on the transaction that created them.
#[must_use = "orphaned records may be re-inserted by the new chain: keep them for `readmit`"]
pub fn rewind(records: &mut Vec<NoteRecord>, from: u64) -> Vec<NoteRecord> {
    let mut orphans = Vec::new();
    records.retain_mut(|r| {
        if r.spent.is_some_and(|s| s.meta.position.block >= from) {
            r.spent = None;
        }
        if r.inserted.meta.position.block >= from {
            orphans.push(*r);
            false
        } else {
            true
        }
    });
    orphans
}

/// Put back the [`rewind`] orphans whose commitment `activity` shows
/// inserted again, with their new insertion (and their spend, if `activity`
/// shows one), keeping their persisted status and own exit. A commitment
/// `records` already holds (rediscovered) is not added twice; it is dropped
/// from `orphans` like every readmitted one. Returns how many records were
/// added; the orphans still missing stay in `orphans`.
///
/// `activity` must be verified (`ChainLogs::state_activity` over the state
/// tree anchored on-chain), covering at least the re-scanned blocks.
pub fn readmit(
    records: &mut Vec<NoteRecord>,
    orphans: &mut Vec<NoteRecord>,
    activity: &StateActivity,
) -> usize {
    let mut held: HashSet<Field> = records.iter().map(|r| r.commitment).collect();
    let before = records.len();
    orphans.retain_mut(|o| {
        let Some(inserted) = activity.commitments.get(&o.commitment) else {
            return true;
        };
        if held.insert(o.commitment) {
            o.inserted = *inserted;
            if let Some(spent) = activity.nullifiers.get(&o.nullifier) {
                o.spent = Some(*spent);
            }
            records.push(*o);
        }
        false
    });
    records.len() - before
}

/// Whether the record's commitment leaf, `P(TAG, commitment, timestamp)`, is
/// the leaf at its recorded position of `state` (a tree anchored on-chain):
/// a check for records restored from storage or a backup.
pub fn is_anchored(record: &NoteRecord, state: &StateTree) -> FlowResult<bool> {
    let leaf = crate::v2::note::commitment_leaf(record.commitment, record.inserted.timestamp)?;
    Ok(usize::try_from(record.inserted.leaf_index)
        .ok()
        .and_then(|i| state.tree().leaves().get(i))
        == Some(&leaf))
}

/// Recompute every record's status ([`note_status`]).
///
/// `set` is the root-verified association set, or `None` when the latest
/// fetch failed or did not verify (statuses then keep their last ASP-driven
/// value — show them as stale, and do not plan a spend until the set is
/// refreshed). A label missing from a set that is not
/// [complete](AssociationSet::is_complete) is handled the same way, note by
/// note: only a complete set can turn a note `Rejected`. `finalized` is the
/// verified finalized block capped at the last block the applied activity
/// covers.
///
/// A record's `own_exit` is forgotten once the exit settled or the note
/// was spent another way (a recorded spend), or once the exit, found
/// reorged out, was re-judged against a verified set. While `set` is `None`
/// a reorged-out exit keeps `own_exit` (usually status `Pending`, D6): it is
/// the approval evidence the next verified set is judged with, so the
/// outcome does not depend on whether the ASP was reachable at that refresh.
/// An exit in flight is `status == ExitPending`, not `own_exit.is_some()`.
pub fn refresh_statuses(
    records: &mut [NoteRecord],
    set: Option<&AssociationSet>,
    finalized: Option<u64>,
) {
    for r in records.iter_mut() {
        let inputs = StatusInputs::for_record(r, set, finalized);
        let status = note_status(&inputs);
        let awaiting_set = inputs.spend.is_none() && inputs.approved.is_none();
        r.status = status;
        if status != NoteStatus::ExitPending && !awaiting_set {
            r.own_exit = None;
        }
    }
}

/// The notes of `token` that a transact can spend right now (critique X6):
/// inserted (a commitment insertion), nullifier not in recorded activity, no
/// own exit recorded, `P(label)` in `set`, value > 0, and not in `locked`
/// (the journal's in-flight commitments). Records order, one entry per
/// commitment.
///
/// `records` must be **one account's** (module docs): there is no owner
/// filter, and one transact spends one owner's notes, so mixed owners would
/// only make `transact::select_inputs` refuse the result. Debug builds
/// assert that every record has one owner.
///
/// `set` must be the **current** root-verified set: every input proves its
/// label against it, and the pool accepts only the latest root. Records
/// must be up to date: [`apply_activity`] after every scan, [`rewind`] after
/// a reorg (a record is trusted to be in the verified tree), and
/// [`refresh_statuses`] with this set (which forgets the `own_exit` of an
/// exit found reorged out). Statuses are not consulted. Zero-value notes are
/// never returned.
pub fn spendable(
    records: &[NoteRecord],
    set: &AssociationSet,
    token: Address,
    locked: &HashSet<Field>,
) -> Vec<SpendNote> {
    debug_assert!(
        records
            .iter()
            .all(|r| r.note.owner == records[0].note.owner),
        "notes::spendable: records of more than one account (keep one record list per account)"
    );
    let mut seen = HashSet::new();
    records
        .iter()
        .filter(|r| {
            r.note.token == token
                && r.note.value > 0
                && matches!(r.inserted.kind, InsertKind::Deposit | InsertKind::Transact)
                && r.spent.is_none()
                && r.own_exit.is_none()
                && !locked.contains(&r.commitment)
                && set.contains_label(r.note.label).unwrap_or(false)
                && seen.insert(r.commitment)
        })
        .map(NoteRecord::spend_note)
        .collect()
}

/// One token's balance buckets (critique §2.5), in the token's base units.
///
/// - `spendable` — `Active`, not locked (the SDK's lineage `totalValue`);
/// - `pending` — `Pending` (awaiting ASP approval: ragequit only for now);
/// - `rejected` — `Rejected` (no longer approved: ragequit only, may return);
/// - `exiting` — `ExitPending` (a ragequit mined, not final);
/// - `locked` — `Pending` / `Active` / `Rejected` notes the journal locks
///   (an outgoing spend or ragequit in flight).
///
/// `Spent` and `Exited` notes are history and count nowhere; zero-value
/// notes add nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    /// `Active`, not locked.
    pub spendable: u128,
    /// `Pending` (and an imported `Inactive`), not locked.
    pub pending: u128,
    /// `Rejected`, not locked.
    pub rejected: u128,
    /// `ExitPending` (locked or not).
    pub exiting: u128,
    /// Live notes the journal locks.
    pub locked: u128,
}

/// Per-token [`Balance`]s of `records` (never mixing tokens), from their
/// last computed statuses — call [`refresh_statuses`] first. A recorded
/// spend overrides a stale status: a transact-spent note counts nowhere and a
/// ragequit-spent one counts as `exiting` until `Exited`, so spent funds are
/// never shown as spendable. Sums saturate at `u128::MAX` (unreachable for
/// real token supplies). Only tokens with a counted note — live and of
/// non-zero value — appear (the zero-value change note a full withdrawal
/// leaves lists nothing); a commitment held twice counts once.
///
/// `records` must be **one account's** (module docs): two accounts' records
/// in one list would be added together per token.
pub fn balances(records: &[NoteRecord], locked: &HashSet<Field>) -> BTreeMap<Address, Balance> {
    use NoteStatus::*;
    let mut out: BTreeMap<Address, Balance> = BTreeMap::new();
    let mut seen = HashSet::new();
    for r in records {
        if r.note.value == 0 || !seen.insert(r.commitment) {
            continue;
        }
        let status = match r.spent.map(|s| s.kind) {
            Some(InsertKind::Ragequit) if r.status != Exited => ExitPending,
            Some(InsertKind::Ragequit) => Exited,
            Some(InsertKind::Transact | InsertKind::Deposit) => Spent,
            None => r.status,
        };
        if matches!(status, Spent | Exited) {
            continue;
        }
        let b = out.entry(r.note.token).or_default();
        let slot = match status {
            ExitPending => &mut b.exiting,
            _ if locked.contains(&r.commitment) => &mut b.locked,
            Active => &mut b.spendable,
            Rejected => &mut b.rejected,
            // Pending, and an imported Inactive (recomputed like Pending).
            _ => &mut b.pending,
        };
        *slot = slot.saturating_add(r.note.value);
    }
    out
}
