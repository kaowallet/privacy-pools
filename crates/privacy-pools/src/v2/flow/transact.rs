//! Withdraw and transfer: input selection, the SDK's `N x M` output plan,
//! note ciphertexts, routing and receipt checks.
//!
//! A spend runs, in order (critique §2.3 W-a):
//!
//! 1. [`select_inputs`] with `fee_bound` = the user's fee ceiling (Kao policy;
//!    the SDK has none) — the shape `N x M` is fixed here, before any quote,
//!    since `M` does not depend on the fee;
//! 2. the route's [`TransactParams`]: [`direct_params`] for a self-submitted
//!    withdraw or transfer, or the relayer module's validated quote;
//! 3. [`plan_transact`] — an exact port of the SDK planner
//!    (`TransactOrchestrator.getTransactOutputNotes`): one change note per
//!    input label (even of value 0), then one recipient note per label the
//!    amount reaches, never padded;
//! 4. [`transact_note_data`] — change payloads sealed to the sender, then the
//!    recipient payloads the [`Delivery`] announces, all 196 bytes;
//! 5. [`transact_inputs`] — binds params and note data into the proof context
//!    and builds the witness against the verified trees;
//! 6. prove (`CircuitStore::prove`), then [`transact_tx`] for a self-submitted
//!    spend (relayed spends go through the relayer module);
//! 7. after inclusion, [`verify_spend`] on the receipt's decoded logs before
//!    marking anything spent.
//!
//! When no single transact can move the amount
//! ([`FlowError::NeedsConsolidation`]), [`select_merge`] picks a same-label
//! merge (an `amount = 0` transfer, `kx1`) to run through the same steps
//! first.
//!
//! Everything here is pure: randomness comes in as closures (OS-RNG bytes),
//! and nothing reads the chain. What is visible on-chain — the input order the
//! caller chose, `N x M`, output order and values, `NoteData` count, size and
//! hints, the routing bytes — matches `@0xbow/privacy-pools-v2-sdk@1.0.2`
//! (`TransactOrchestrator.ts:156-275, 443-499, 514-575, 612-714`), so Kao
//! spends look like everyone else's. Where Kao is stricter (shape and
//! duplicate checks before any witness work, a non-zero processor, a
//! mandatory receipt match, plan and note-data consistency checks), each item
//! says so.

use std::collections::HashSet;
use std::fmt;

use alloy::primitives::{Address as AlloyAddress, U256};

use super::account;
use super::types::{FlowError, FlowResult, TxRequest};
use crate::context::Address;
use crate::field::Field;
use crate::proof::Groth16Proof;
use crate::tree::LeanImt;
use crate::v2::{
    abi, note, payout_routing_data, secret_from_entropy, transact_context, ChainEvent, Circuit,
    CircuitInputs, Event, Keys, LogMeta, Note, NoteData, NotePayload, OutputNote, PayoutRouting,
    SealEntropy, SpendNote, StateTree, TransactInputs, TransactParams, ValueWidth,
    MAX_TRANSACT_NOTES,
};

/// The most notes a transact spends or creates (`transact_NxM`, `N, M ∈ 1..=5`).
const MAX_NOTES: usize = MAX_TRANSACT_NOTES as usize;

/// Size of every transact `Note` payload on-chain: `ephemeralPub(32) ‖
/// nonce(24) ‖ ciphertext(124) ‖ tag(16)` with the value as a 32-byte word.
pub const TRANSACT_NOTE_DATA_LEN: usize = 196;

// --- plan types ----------------------------------------------------------------

/// What a transact does with the spent value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransactKind {
    /// `amount + fee` leave the pool (`amountOut = amount + fee`, paid to the
    /// processor — the relay splits it per its `PayoutRouting`); no recipient
    /// note.
    Withdraw,
    /// `amount` moves to recipient notes inside the pool; only `fee` leaves
    /// (`amountOut = fee`, paid to the processor — the relayer for a relayed
    /// transfer, the sender for a self-submitted one).
    Transfer,
}

/// Where the recipient notes' `noteAddressHash`es come from (the planner's
/// input; how each recipient note is announced is [`Delivery`]). Mirrors the
/// SDK's `resolveHashByLabel` (`TransactOrchestrator.ts:678-714`). Its `Debug`
/// prints labels as short prefixes (a full label points at a deposit).
#[derive(Clone, PartialEq, Eq)]
pub enum RecipientSlots {
    /// No recipient notes: a withdrawal, or a transfer of `amount = 0` (a
    /// same-label merge that only pays `fee`).
    None,
    /// A transfer to an address: each reached label gets a fresh secret `s`
    /// and `noteAddressHash = P(owner, s)`. The secrets are returned in the
    /// plan (deliver them out of band, or seal them with
    /// [`Delivery::Discoverable`]).
    ///
    /// SDK divergence (unobservable): the SDK draws one secret per *input*
    /// note up front and uses the first `L` positionally, plus one burned draw
    /// per recipient note (`PoolSessionTransfer.ts:617-631`,
    /// `TransactOrchestrator.ts:723`); Kao draws exactly one per recipient note.
    Address { owner: Address },
    /// Pre-committed hashes zipped onto the labels in first-occurrence order
    /// (a payment request's slots, or the SDK's deprecated blind
    /// `recipientNoteAddressHash[]`). Needs at least one hash per label;
    /// extra hashes are unused (`TransactOrchestrator.ts:705-713`). Kao also
    /// requires no more input notes than hashes — the SDK's payment-request
    /// rule (`schemas/PaymentRequest.ts:95-98`), applied to every positional
    /// list and checked before sufficiency, as `prepareFulfillPaymentRequest`
    /// does. (The SDK's deprecated blind `prepareTransfer` has no such rule and
    /// checks sufficiency first, so for a list that both exceeds the slots and
    /// lacks value the error class differs on that path only.)
    Positional(Vec<Field>),
    /// `(label, noteAddressHash)` pairs whose labels must be exactly the input
    /// label set (`recipientNoteAddressHashByLabel`,
    /// `TransactOrchestrator.ts:686-702`).
    ByLabel(Vec<(Field, Field)>),
}

impl std::fmt::Debug for RecipientSlots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::v2::note::LabelPrefix;
        match self {
            RecipientSlots::None => f.write_str("None"),
            RecipientSlots::Address { owner } => {
                f.debug_struct("Address").field("owner", owner).finish()
            }
            RecipientSlots::Positional(hashes) => {
                f.debug_tuple("Positional").field(&hashes.len()).finish()
            }
            RecipientSlots::ByLabel(pairs) => f
                .debug_list()
                .entries(pairs.iter().map(|(label, _)| LabelPrefix(*label)))
                .finish(),
        }
    }
}

/// Whether a planned output is the sender's change or the recipient's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Owned by the sender (one per input label, value possibly 0).
    Change,
    /// The recipient's note for one reached label.
    Recipient,
}

/// One output of a [`TransactPlan`].
///
/// Its `Debug` is redacted: `secret` (with the owner's keys, enough to spend
/// the note) never reaches logs; it prints the role, value and
/// `noteAddressHash`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlannedOutput {
    /// What the circuit sees (`noteAddressHash`, value, inherited label).
    pub output: OutputNote,
    pub role: Role,
    /// The note secret, when this wallet chose it: every change note, and
    /// recipient notes for [`RecipientSlots::Address`]. `None` for recipient
    /// notes whose hash was supplied (the recipient holds the secret).
    pub secret: Option<Field>,
    /// The note's owner when known (alongside `secret`).
    pub owner: Option<Address>,
}

impl PlannedOutput {
    /// The complete note (owner, secret, token, value, label), when the
    /// secret is known — what a change note is tracked as, or what an
    /// out-of-band recipient must receive to find and spend theirs.
    pub fn note(&self, token: Address) -> Option<Note> {
        Some(Note {
            owner: self.owner?,
            secret: self.secret?,
            token,
            value: self.output.value,
            label: self.output.label,
        })
    }
}

impl fmt::Debug for PlannedOutput {
    /// The public parts only: the note secret (and the label, which names
    /// the deposit lineage) stay out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlannedOutput")
            .field("role", &self.role)
            .field("value", &self.output.value)
            .field("note_address_hash", &self.output.note_address_hash)
            .field("secret", &self.secret.map(|_| Redacted))
            .field("owner", &self.owner.map(|o| o.to_checksum()))
            .finish_non_exhaustive()
    }
}

/// Prints `<redacted>` in place of a secret.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// A planned withdraw or transfer: the inputs in the order they will be
/// proven, and the outputs as `change ++ recipient` (the SDK's
/// `[...changeNotes, ...recipientNotes]`, `WitnessPreparationService.ts:132`).
///
/// It holds the input notes' secrets and the change secrets: keep it in
/// memory (or sealed at rest) only. Its `Debug` is redacted — the inputs
/// print as their commitments, the outputs as [`PlannedOutput`]'s redacted
/// form.
#[derive(Clone, PartialEq, Eq)]
pub struct TransactPlan {
    pub kind: TransactKind,
    /// The one token of every input and output.
    pub token: Address,
    /// Input notes, in the caller's order (it decides the label order and
    /// the nullifier order on-chain).
    pub inputs: Vec<SpendNote>,
    pub outputs: Vec<PlannedOutput>,
    /// Sent to recipient notes (transfer) or withdrawn net of the fee.
    pub amount: u128,
    /// The relayer's fee (0 when self-submitted).
    pub fee: u128,
    /// `amount + fee` for a withdrawal, `fee` for a transfer.
    pub amount_out: u128,
    /// `transact_{N}x{M}`, `N = inputs.len()`, `M = outputs.len()`.
    pub circuit: Circuit,
}

impl fmt::Debug for TransactPlan {
    /// The public parts only: input notes print as their commitments (their
    /// secrets stay out of logs), outputs as [`PlannedOutput`]'s redacted
    /// form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inputs: Vec<Option<Field>> = self
            .inputs
            .iter()
            .map(|s| s.note.commitment().ok())
            .collect();
        f.debug_struct("TransactPlan")
            .field("kind", &self.kind)
            .field("token", &self.token.to_checksum())
            .field("input_commitments", &inputs)
            .field("outputs", &self.outputs)
            .field("amount", &self.amount)
            .field("fee", &self.fee)
            .field("amount_out", &self.amount_out)
            .field("circuit", &self.circuit.name())
            .finish()
    }
}

impl TransactPlan {
    /// The spending account (owner of every input note).
    pub fn owner(&self) -> FlowResult<Address> {
        self.inputs
            .first()
            .map(|s| s.note.owner)
            .ok_or_else(|| invalid("the plan has no input notes"))
    }

    /// The outputs as the circuit takes them, in plan order.
    pub fn output_notes(&self) -> Vec<OutputNote> {
        self.outputs.iter().map(|o| o.output).collect()
    }

    /// The change outputs (first in `outputs`).
    pub fn change(&self) -> impl Iterator<Item = &PlannedOutput> {
        self.outputs.iter().filter(|o| o.role == Role::Change)
    }

    /// The recipient outputs (after the change outputs).
    pub fn recipients(&self) -> impl Iterator<Item = &PlannedOutput> {
        self.outputs.iter().filter(|o| o.role == Role::Recipient)
    }

    /// The change notes, to track as owned once the transact lands (zero-value
    /// ones too — they are announced, but never selectable).
    pub fn change_notes(&self) -> Vec<Note> {
        self.change().filter_map(|o| o.note(self.token)).collect()
    }

    /// The recipient notes whose secrets this wallet chose
    /// ([`RecipientSlots::Address`]): for [`Delivery::OutOfBand`] these must
    /// reach the recipient (persist them before broadcasting), or the funds
    /// are lost.
    pub fn recipient_notes(&self) -> Vec<Note> {
        self.recipients()
            .filter_map(|o| o.note(self.token))
            .collect()
    }

    /// `tokenIdOut`: the token when value leaves the pool, the zero address
    /// otherwise (`PoolVault` requires it).
    pub fn token_out(&self) -> Address {
        if self.amount_out == 0 {
            Address::ZERO
        } else {
            self.token
        }
    }

    /// The output commitments the proof creates, in order (the `Transacted`
    /// log's `outputCommitments`).
    pub fn commitments(&self) -> FlowResult<Vec<Field>> {
        self.outputs
            .iter()
            .map(|o| Ok(o.output.commitment(self.token)?))
            .collect()
    }

    /// The nullifiers the proof reveals, in input order (the `Transacted`
    /// log's `nullifierHashes`).
    pub fn nullifiers(&self, nullifying_key: Field) -> FlowResult<Vec<Field>> {
        self.inputs
            .iter()
            .map(|s| Ok(s.note.nullifier_hash(nullifying_key)?))
            .collect()
    }
}

// --- planning ------------------------------------------------------------------

/// Plan the outputs of spending `inputs`: the exact port of the SDK's
/// validation and output planner (`TransactOrchestrator.ts:514-575`,
/// `612-663`), with the shape checked before any witness work.
///
/// Checks, in the SDK's order (SDK error → Kao error):
/// 1. `1..=5` inputs (`InvalidTransactParams` → [`FlowError::Invalid`]);
/// 2. with [`RecipientSlots::Positional`] (a payment request's slots): at
///    least one hash and no more input notes than hashes — the SDK's
///    `FulfillPaymentRequestParamsSchema` (`schemas/PaymentRequest.ts:87-98`),
///    which `prepareFulfillPaymentRequest` runs before any orchestrator check
///    (`InvalidTransactParams` → `Invalid`);
/// 3. no repeated commitment (`InvalidTransactParams` → `Invalid`);
/// 4. one token (`InvalidTransactParams` → `Invalid`) — before sufficiency,
///    as the SDK does;
/// 5. `Σ inputs ≥ amount + fee` (`InsufficientTransactValue` →
///    [`FlowError::InsufficientValue`]);
/// 6. the recipient hashes cover the labels (`InvalidTransactParams` →
///    `Invalid`).
///
/// Then, per distinct input label in first-occurrence order (`groupByLabel`,
/// keyed by the label *field* — the SDK keys on its hex string, which only
/// differs for non-canonical spellings, critique K3):
/// `deduct = min(remainingTotal, T)`, `sent = min(remainingSent, T)`, one
/// change note of `T − deduct` (always, even 0), and a recipient note of
/// `sent` when recipient hashes exist and `remainingSent > 0` — so a 0-value
/// input label still gets a 0-value recipient note (critique X11b; use
/// [`select_inputs`], which never picks 0-value notes). `amount_out` is
/// `amount + fee` (withdraw) or `fee` (transfer).
///
/// Kao additions, all refusing what could never prove or land:
/// - `M > 5` → [`FlowError::Dimensions`] here (the SDK builds the witness and
///   fails in `proveTransact` with `InvalidTransactDimensions`);
/// - all inputs share one owner (the SDK spends one session's notes);
/// - `Withdraw` takes [`RecipientSlots::None`]; a `Transfer` with
///   `amount > 0` needs recipient slots; the `Positional` rule (check 2) is
///   applied to every positional list, not only payment requests; `ByLabel`
///   may not repeat a label; no recipient is the zero address and no
///   recipient hash is zero (such a note could never be spent);
/// - every 48-byte draw of `entropy48` is fresh: an all-zero draw, or one
///   equal to an earlier draw of this plan, is refused (`Invalid`, "check
///   the RNG") — as `deposit::DepositEntropy` refuses for deposits. A
///   constant or zeroed source would give every chosen note one secret, so
///   a recipient told its secret could recompute the sender's change
///   commitment for that label;
/// - the outputs' commitments are distinct and differ from the inputs'
///   (`PoolVault` reverts `CommitmentAlreadyUsed` otherwise — only a broken
///   entropy source could cause it);
/// - every output value and `amount_out` is below 2^128 (the circuit's range).
///
/// `entropy48` is called once per secret this wallet chooses (fresh OS-RNG
/// bytes, `secret_from_entropy`), in this order: for each label group, its
/// change secret, then — with [`RecipientSlots::Address`] and a recipient
/// note for that label — the recipient secret. Every check above runs before
/// the first draw, so a refused plan draws nothing — except the entropy and
/// commitment-collision checks, which need the drawn secrets (each draw is
/// checked as it is drawn; the collision check runs after the last).
pub fn plan_transact(
    inputs: &[SpendNote],
    amount: u128,
    fee: u128,
    kind: TransactKind,
    slots: &RecipientSlots,
    entropy48: &mut dyn FnMut() -> [u8; 48],
) -> FlowResult<TransactPlan> {
    let n = inputs.len();
    if !(1..=MAX_NOTES).contains(&n) {
        return Err(invalid(format!(
            "a transact spends 1..={MAX_NOTES} notes, got {n}"
        )));
    }
    if let RecipientSlots::Positional(hashes) = slots {
        check_slot_count(hashes, n)?;
    }
    let input_commitments = inputs
        .iter()
        .map(|s| s.note.commitment())
        .collect::<crate::Result<Vec<_>>>()?;
    if has_duplicate(&input_commitments) {
        return Err(invalid(
            "the same note is listed twice (its nullifier would repeat and revert)",
        ));
    }
    let owner = inputs[0].note.owner;
    let token = inputs[0].note.token;
    if inputs.iter().any(|s| s.note.owner != owner) {
        return Err(invalid("all input notes must belong to one account"));
    }
    if inputs.iter().any(|s| s.note.token != token) {
        return Err(invalid("all input notes must hold the same token"));
    }
    let needed = U256::from(amount) + U256::from(fee);
    let available: U256 = inputs.iter().map(|s| U256::from(s.note.value)).sum();
    if available < needed {
        return Err(FlowError::InsufficientValue {
            needed: amount.saturating_add(fee),
            available: u128::try_from(available).unwrap_or(u128::MAX),
        });
    }
    let amount_out = match kind {
        TransactKind::Withdraw => amount
            .checked_add(fee)
            .ok_or_else(|| invalid("amount + fee must be below 2^128"))?,
        TransactKind::Transfer => fee,
    };
    match (kind, slots) {
        (TransactKind::Withdraw, RecipientSlots::None) => {}
        (TransactKind::Withdraw, _) => {
            return Err(invalid(
                "a withdrawal has no recipient notes (use RecipientSlots::None)",
            ))
        }
        (TransactKind::Transfer, RecipientSlots::None) if amount > 0 => {
            return Err(invalid(
                "a transfer of a non-zero amount needs recipient slots",
            ))
        }
        _ => {}
    }

    let groups = group_by_label(inputs);
    let hashes = resolve_slots(slots, &groups, n)?;
    let allocation = allocate(&groups, amount, fee, !matches!(hashes, Slots::None));
    let recipients = allocation.iter().filter(|a| a.sent.is_some()).count();
    let m = groups.len() + recipients;
    if m > MAX_NOTES {
        return Err(FlowError::Dimensions {
            inputs: n,
            outputs: m,
        });
    }

    // Every group's values and recipient hash, validated before the first draw.
    let planned = groups
        .iter()
        .zip(&allocation)
        .enumerate()
        .map(|(i, (group, alloc))| {
            let change = u128::try_from(alloc.change)
                .map_err(|_| invalid("a change note would hold 2^128 or more"))?;
            let recipient = match (alloc.sent, &hashes) {
                (None, _) => None,
                (Some(sent), Slots::Address(to)) => Some((sent, RecipientHash::Fresh(*to))),
                (Some(sent), Slots::Fixed(per_label)) => {
                    let hash = per_label
                        .get(i)
                        .copied()
                        .ok_or_else(|| invalid("no recipient hash for an input label"))?;
                    Some((sent, RecipientHash::Fixed(hash)))
                }
                (Some(_), Slots::None) => {
                    return Err(invalid("recipient notes need recipient slots"))
                }
            };
            Ok(GroupOutputs {
                label: group.label,
                change,
                recipient,
            })
        })
        .collect::<FlowResult<Vec<_>>>()?;

    // Every draw is checked as it is drawn: a broken RNG must not give two
    // notes one secret (or secret 0).
    let mut draws: Vec<[u8; 48]> = Vec::with_capacity(m);
    let mut draw = || -> FlowResult<Field> {
        let e = entropy48();
        if e == [0u8; 48] {
            return Err(invalid(
                "transact entropy: a secret draw is all zero (use an OS RNG)",
            ));
        }
        if draws.contains(&e) {
            return Err(invalid(
                "transact entropy: a secret draw repeats an earlier one (use an OS RNG)",
            ));
        }
        draws.push(e);
        Ok(secret_from_entropy(&e))
    };
    let mut change = Vec::with_capacity(groups.len());
    let mut recipient = Vec::with_capacity(recipients);
    for group in &planned {
        let secret = draw()?;
        change.push(PlannedOutput {
            output: OutputNote {
                note_address_hash: note::note_address_hash(owner, secret)?,
                value: group.change,
                label: group.label,
            },
            role: Role::Change,
            secret: Some(secret),
            owner: Some(owner),
        });
        let Some((sent, hash)) = group.recipient else {
            continue;
        };
        let (note_address_hash, secret, recipient_owner) = match hash {
            RecipientHash::Fresh(to) => {
                let s = draw()?;
                (note::note_address_hash(to, s)?, Some(s), Some(to))
            }
            RecipientHash::Fixed(h) => (h, None, None),
        };
        recipient.push(PlannedOutput {
            output: OutputNote {
                note_address_hash,
                value: sent,
                label: group.label,
            },
            role: Role::Recipient,
            secret,
            owner: recipient_owner,
        });
    }

    let plan = TransactPlan {
        kind,
        token,
        inputs: inputs.to_vec(),
        outputs: change.into_iter().chain(recipient).collect(),
        amount,
        fee,
        amount_out,
        circuit: Circuit::Transact {
            inputs: n as u8,
            outputs: m as u8,
        },
    };
    let output_commitments = plan.commitments()?;
    if has_duplicate(&output_commitments)
        || output_commitments
            .iter()
            .any(|c| input_commitments.contains(c))
    {
        return Err(invalid(
            "two notes would share a commitment (PoolVault reverts CommitmentAlreadyUsed): \
             check the entropy source",
        ));
    }
    Ok(plan)
}

/// One label group's outputs, checked, before any secret is drawn.
struct GroupOutputs {
    label: Field,
    change: u128,
    /// The recipient note's value and hash source, when it gets one.
    recipient: Option<(u128, RecipientHash)>,
}

/// Where one recipient note's `noteAddressHash` comes from.
#[derive(Clone, Copy)]
enum RecipientHash {
    /// `P(owner, s)` with a fresh secret `s` drawn for it.
    Fresh(Address),
    /// Supplied by the caller (the recipient holds the secret).
    Fixed(Field),
}

/// One label's inputs.
struct Group {
    label: Field,
    total: U256,
}

/// `groupByLabel`: distinct labels in first-occurrence order, with their totals.
fn group_by_label(inputs: &[SpendNote]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for s in inputs {
        let value = U256::from(s.note.value);
        match groups.iter_mut().find(|g| g.label == s.note.label) {
            Some(g) => g.total += value,
            None => groups.push(Group {
                label: s.note.label,
                total: value,
            }),
        }
    }
    groups
}

/// What one label group gives: its change, and the recipient's share when
/// it gets a recipient note.
struct Allocation {
    change: U256,
    sent: Option<u128>,
}

/// The SDK's `deduct` / `sent` loop over label totals (`TransactOrchestrator.ts:625-652`).
/// `amount ≤ Σ totals` is the caller's precondition only for transfers that
/// must not truncate; the loop itself never underflows.
fn allocate(groups: &[Group], amount: u128, fee: u128, recipients: bool) -> Vec<Allocation> {
    let mut remaining_sent = U256::from(amount);
    let mut remaining_total = U256::from(amount) + U256::from(fee);
    groups
        .iter()
        .map(|g| {
            let deduct = remaining_total.min(g.total);
            let sent = remaining_sent.min(g.total);
            remaining_total -= deduct;
            let sent = (recipients && remaining_sent > U256::ZERO).then(|| {
                remaining_sent -= sent;
                // sent ≤ amount < 2^128
                u128::try_from(sent).unwrap_or(u128::MAX)
            });
            Allocation {
                change: g.total - deduct,
                sent,
            }
        })
        .collect()
}

/// Recipient hashes per label group, resolved from the slots.
enum Slots {
    None,
    Address(Address),
    /// One hash per label group, in group order.
    Fixed(Vec<Field>),
}

/// The payment-request slot rule (`FulfillPaymentRequestParamsSchema`,
/// `schemas/PaymentRequest.ts:87-98`): at least one hash, and no more input
/// notes than hashes.
fn check_slot_count(hashes: &[Field], inputs: usize) -> FlowResult<()> {
    if hashes.is_empty() {
        return Err(invalid("positional recipient slots need at least one hash"));
    }
    if inputs > hashes.len() {
        return Err(invalid(format!(
            "{inputs} input notes exceed the {} recipient slots",
            hashes.len()
        )));
    }
    Ok(())
}

fn resolve_slots(slots: &RecipientSlots, groups: &[Group], inputs: usize) -> FlowResult<Slots> {
    match slots {
        RecipientSlots::None => Ok(Slots::None),
        RecipientSlots::Address { owner } => {
            if *owner == Address::ZERO {
                return Err(invalid("a note for the zero address can never be spent"));
            }
            Ok(Slots::Address(*owner))
        }
        RecipientSlots::Positional(hashes) => {
            if hashes.contains(&Field::ZERO) {
                return Err(invalid("a recipient note hash is zero (unspendable)"));
            }
            // plan_transact ran this first, in the SDK's order; labels never
            // outnumber inputs, so after it every label has a hash.
            check_slot_count(hashes, inputs)?;
            if hashes.len() < groups.len() {
                return Err(invalid(format!(
                    "too few recipient hashes: {} labels, {} hashes",
                    groups.len(),
                    hashes.len()
                )));
            }
            Ok(Slots::Fixed(hashes[..groups.len()].to_vec()))
        }
        RecipientSlots::ByLabel(pairs) => {
            let labels: Vec<Field> = pairs.iter().map(|(l, _)| *l).collect();
            if pairs.iter().any(|(_, h)| *h == Field::ZERO) {
                return Err(invalid("a recipient note hash is zero (unspendable)"));
            }
            if has_duplicate(&labels) {
                return Err(invalid("recipient hashes list a label twice"));
            }
            if let Some(g) = groups.iter().find(|g| !labels.contains(&g.label)) {
                return Err(invalid(format!(
                    "no recipient hash for the input label with ASP leaf {}",
                    label_ref(g.label)
                )));
            }
            if let Some(l) = labels
                .iter()
                .find(|l| !groups.iter().any(|g| g.label == **l))
            {
                return Err(invalid(format!(
                    "recipient hash for the label with ASP leaf {}, which no input note has",
                    label_ref(*l)
                )));
            }
            Ok(Slots::Fixed(
                groups
                    .iter()
                    .map(|g| {
                        pairs
                            .iter()
                            .find(|(l, _)| *l == g.label)
                            .map(|(_, h)| *h)
                            .unwrap_or_default()
                    })
                    .collect(),
            ))
        }
    }
}

// --- input selection -------------------------------------------------------------

/// Kao's input selection (the SDK has none for partial spends: callers pass
/// commitments; its sample apps spend one note). Policy, from transact.md
/// §4.2, in order of preference:
///
/// 1. one note: the smallest note covering `amount + fee_bound` (ties by
///    commitment) — `1x1` withdraw, `1x2` transfer, the dominant live shapes;
/// 2. one label: the fewest of its largest notes covering it (then the
///    smallest excess, then the lowest label) — `kx1` / `kx2`;
/// 3. several labels: the fewest notes, then the fewest outputs, then the
///    smallest total, among combinations of each label's largest notes drawn
///    from the best-funded labels — a search that finds a spend whenever any
///    `≤ 5`-note, `≤ 5`-output one exists. Labels are ordered by their
///    selected total, largest first, so a transfer reaches as few labels as
///    possible.
///
/// Zero-value notes are never selected (they stay tracked, but spending one
/// only adds a 0-value output, critique X11b). The returned order is the
/// order to pass to [`plan_transact`] (it fixes the label order). Errors:
/// [`FlowError::InsufficientValue`] when all candidates together fall short,
/// [`FlowError::NeedsConsolidation`] when they suffice but no single
/// transact (≤ 5 inputs, ≤ 5 outputs) can — merge notes with
/// [`select_merge`] (one transact per merge, each landed before the next
/// selection), then select again —, `Invalid` for mixed tokens or owners, a
/// repeated note, or nothing to spend (`amount + fee_bound = 0`: a merge is
/// [`select_merge`]'s, not this function's).
///
/// `fee_bound` is the most the fee can be (critique W-a: select with the
/// user's ceiling, quote, then re-select only if the quote exceeds it); the
/// shape does not depend on the fee. `candidates` should be the spendable
/// notes of one token (`notes::spendable`).
pub fn select_inputs(
    candidates: &[SpendNote],
    amount: u128,
    fee_bound: u128,
    kind: TransactKind,
) -> FlowResult<Vec<SpendNote>> {
    select_inputs_within(candidates, amount, fee_bound, kind, MAX_NOTES)
}

/// [`select_inputs`] spending at most `max_inputs` notes (≤ 5) — e.g. the
/// slot count of a payment request, which may not be exceeded
/// (`schemas/PaymentRequest.ts:95-98`).
pub fn select_inputs_within(
    candidates: &[SpendNote],
    amount: u128,
    fee_bound: u128,
    kind: TransactKind,
    max_inputs: usize,
) -> FlowResult<Vec<SpendNote>> {
    let target = amount
        .checked_add(fee_bound)
        .ok_or_else(|| invalid("amount + fee must be below 2^128"))?;
    if target == 0 {
        return Err(invalid("nothing to spend: amount and fee are zero"));
    }
    let max_inputs = max_inputs.min(MAX_NOTES);
    if max_inputs == 0 {
        return Err(invalid("at least one input note must be allowed"));
    }
    let labels = candidate_labels(candidates, true)?;
    let available = labels
        .iter()
        .flat_map(|l| &l.notes)
        .fold(0u128, |acc, c| acc.saturating_add(c.value));
    if available < target {
        return Err(FlowError::InsufficientValue {
            needed: target,
            available,
        });
    }

    // 1. one note: the smallest that covers the target.
    if let Some(best) = labels
        .iter()
        .flat_map(|l| &l.notes)
        .filter(|c| c.value >= target)
        .min_by(|a, b| (a.value, a.key).cmp(&(b.value, b.key)))
    {
        return Ok(vec![best.spend]);
    }

    // 2. one label: its k largest notes, k minimal.
    let single = labels
        .iter()
        .filter_map(|l| {
            (2..=max_inputs.min(l.notes.len()))
                .find(|&k| l.prefix(k) >= target)
                .map(|k| ((k, l.prefix(k) - target, l.key), l))
        })
        .min_by(|(a, _), (b, _)| a.cmp(b));
    if let Some(((k, _, _), l)) = single {
        return Ok(l.notes[..k].iter().map(|c| c.spend).collect());
    }

    // 3. several labels: the minimum (N, M, total, labels) over feasible combinations.
    type Key = (usize, usize, u128, Vec<[u8; 32]>);
    let mut best: Option<(Key, Vec<Pick<'_>>)> = None;
    for_each_combination(&labels, max_inputs, &mut |picks, n| {
        let total = picks_total(picks);
        if total < target {
            return;
        }
        let m = outputs_for(picks, amount, fee_bound, kind);
        if m > MAX_NOTES {
            return;
        }
        let key: Key = (n, m, total, picks.iter().map(|(l, _)| l.key).collect());
        if best.as_ref().map_or(true, |(b, _)| key < *b) {
            best = Some((key, picks.to_vec()));
        }
    });
    match best {
        Some((_, picks)) => Ok(picks
            .iter()
            .flat_map(|(l, k)| l.notes[..*k].iter().map(|c| c.spend))
            .collect()),
        None => Err(FlowError::NeedsConsolidation {
            max_single_spend: max_spend(&labels, kind, max_inputs),
        }),
    }
}

/// The largest `amount + fee` one transact is guaranteed to move from
/// `candidates` (zero-value notes ignored, a repeated commitment counted
/// once): for a withdrawal the 5 largest notes (`M` = labels ≤ 5); for a
/// transfer the best ≤ 5 notes of at most 2 labels, since moving all of `L`
/// labels makes `M = 2L` (critique W-b). Any `amount + fee` up to this is
/// found by [`select_inputs`]; a transfer whose fee is paid from a third
/// label can occasionally move a little more. `candidates` should be one
/// token's spendable notes.
pub fn max_single_spend(candidates: &[SpendNote], kind: TransactKind) -> u128 {
    match candidate_labels(candidates, false) {
        Ok(labels) => max_spend(&labels, kind, MAX_NOTES),
        Err(_) => 0,
    }
}

/// The notes to merge into one — the remedy for
/// [`FlowError::NeedsConsolidation`] (critique W-b): a transfer of
/// `amount = 0` with [`RecipientSlots::None`] spending notes of **one**
/// label, `transact_kx1`, whose only output is the change note of their
/// total less the fee. (Notes of different labels never merge: every input
/// label keeps its own change note.)
///
/// Takes `label`'s non-zero candidates, largest first (ties by commitment),
/// at most `max_inputs` (capped at 5) — the merge that makes the largest
/// note. With `label = None` it merges the label whose merge makes the
/// largest note (ties by the lowest label), among labels with at least two
/// non-zero notes. Plan the result with
/// `plan_transact(&notes, 0, fee, TransactKind::Transfer,
/// &RecipientSlots::None, ..)`, `fee` being 0 when self-submitted
/// ([`direct_params`]) or the relayer's quoted fee (at most `fee_bound`, the
/// user's ceiling, as in [`select_inputs`]); after it lands and a verified
/// scan shows the merged note, select again.
///
/// Errors: `Invalid` for mixed tokens or owners, a repeated note,
/// `max_inputs < 2`, or fewer than two non-zero notes of the label (nothing
/// to merge); [`FlowError::InsufficientValue`] when the picked notes do not
/// cover `fee_bound`. `candidates` should be one account's spendable notes
/// of one token (`notes::spendable`).
///
/// The SDK has no merge planner (it does no input selection); the shape is
/// what its planner, ported by [`plan_transact`], makes of an `amount = 0`
/// transfer (`TransactOrchestrator.ts:638` adds no recipient note), and a
/// relayed merge is accepted by the relayer's transfer check `amountOut ==
/// feeAmount != 0` (critique W-b).
pub fn select_merge(
    candidates: &[SpendNote],
    label: Option<Field>,
    fee_bound: u128,
    max_inputs: usize,
) -> FlowResult<Vec<SpendNote>> {
    let max_inputs = max_inputs.min(MAX_NOTES);
    if max_inputs < 2 {
        return Err(invalid("a merge spends at least two notes"));
    }
    let labels = candidate_labels(candidates, true)?;
    let merged = |l: &LabelNotes| l.prefix(max_inputs.min(l.notes.len()));
    let chosen = match label {
        Some(label) => {
            let key = label.to_bytes_be();
            labels.iter().find(|l| l.key == key && l.notes.len() >= 2)
        }
        // Largest merged note first, then the lowest label (labels are
        // sorted by key, and `max_by_key` keeps the last maximum).
        None => labels
            .iter()
            .rev()
            .filter(|l| l.notes.len() >= 2)
            .max_by_key(|l| merged(l)),
    };
    let Some(l) = chosen else {
        return Err(invalid(if label.is_some() {
            "the label has fewer than two non-zero spendable notes: nothing to merge"
        } else {
            "no label has two or more non-zero spendable notes: nothing to merge"
        }));
    };
    let total = merged(l);
    if total < fee_bound {
        return Err(FlowError::InsufficientValue {
            needed: fee_bound,
            available: total,
        });
    }
    let k = max_inputs.min(l.notes.len());
    Ok(l.notes[..k].iter().map(|c| c.spend).collect())
}

/// One candidate note.
#[derive(Clone, Copy)]
struct Candidate {
    spend: SpendNote,
    value: u128,
    /// The commitment, big-endian (ordering ties).
    key: [u8; 32],
}

/// A label and how many of its largest notes to spend.
type Pick<'a> = (&'a LabelNotes, usize);

/// One label's non-zero candidates, largest first (ties by commitment).
struct LabelNotes {
    /// The label, big-endian (ordering ties).
    key: [u8; 32],
    notes: Vec<Candidate>,
}

impl LabelNotes {
    /// Sum of the `k` largest notes (saturating).
    fn prefix(&self, k: usize) -> u128 {
        self.notes[..k]
            .iter()
            .fold(0u128, |acc, c| acc.saturating_add(c.value))
    }
}

/// Non-zero candidates grouped by label. `strict`: refuse a repeated note,
/// mixed owners or tokens (otherwise repeats are dropped and mixing ignored).
fn candidate_labels(candidates: &[SpendNote], strict: bool) -> FlowResult<Vec<LabelNotes>> {
    if strict {
        if let Some(first) = candidates.first() {
            if candidates
                .iter()
                .any(|s| s.note.owner != first.note.owner || s.note.token != first.note.token)
            {
                return Err(invalid(
                    "candidates must be one account's notes of one token",
                ));
            }
        }
    }
    let mut seen = HashSet::new();
    let mut labels: Vec<LabelNotes> = Vec::new();
    for s in candidates {
        let commitment = s.note.commitment()?;
        if !seen.insert(commitment) {
            if strict {
                return Err(invalid("a candidate note is listed twice"));
            }
            continue;
        }
        if s.note.value == 0 {
            continue;
        }
        let candidate = Candidate {
            spend: *s,
            value: s.note.value,
            key: commitment.to_bytes_be(),
        };
        let key = s.note.label.to_bytes_be();
        match labels.iter_mut().find(|l| l.key == key) {
            Some(l) => l.notes.push(candidate),
            None => labels.push(LabelNotes {
                key,
                notes: vec![candidate],
            }),
        }
    }
    for l in &mut labels {
        l.notes
            .sort_by(|a, b| b.value.cmp(&a.value).then(a.key.cmp(&b.key)));
    }
    labels.sort_by_key(|l| l.key);
    Ok(labels)
}

/// `M` of planning `picks` (in this order) for `amount` + `fee`.
fn outputs_for(picks: &[Pick<'_>], amount: u128, fee: u128, kind: TransactKind) -> usize {
    let groups: Vec<Group> = picks
        .iter()
        .map(|(l, k)| Group {
            label: Field::ZERO,
            total: l.notes[..*k].iter().map(|c| U256::from(c.value)).sum(),
        })
        .collect();
    let recipients = kind == TransactKind::Transfer && amount > 0;
    groups.len()
        + allocate(&groups, amount, fee, recipients)
            .iter()
            .filter(|a| a.sent.is_some())
            .count()
}

/// Calls `f(picks, N)` for every multi-label combination worth considering:
/// `(label, k)` picks taking each label's `k` largest notes, at least two
/// labels, `N = Σk ≤ max_inputs`, ordered by selected total (largest first,
/// ties by label) — the order that makes a transfer reach the fewest labels.
///
/// For each partition of `N` into parts it tries only the `L` labels with
/// the largest `k`-note sums for each part size `k` (`L` = number of parts).
/// That loses no feasible combination and no maximum: swapping a part's label
/// for an unused one with a larger sum only raises totals (so `Σ` grows and a
/// transfer reaches no more labels).
fn for_each_combination<'a>(
    labels: &'a [LabelNotes],
    max_inputs: usize,
    f: &mut dyn FnMut(&[Pick<'a>], usize),
) {
    for n in 2..=max_inputs {
        for parts in partitions(n, n) {
            if parts.len() < 2 {
                continue;
            }
            let pools: Vec<Vec<&LabelNotes>> = parts
                .iter()
                .map(|&k| top_labels(labels, k, parts.len()))
                .collect();
            let mut chosen: Vec<usize> = Vec::with_capacity(parts.len());
            assign(&parts, &pools, &mut chosen, &mut |picked| {
                let mut picks: Vec<Pick<'_>> = picked
                    .iter()
                    .zip(&parts)
                    .zip(&pools)
                    .map(|((&i, &k), pool)| (pool[i], k))
                    .collect();
                if has_duplicate(&picks.iter().map(|(l, _)| l.key).collect::<Vec<_>>()) {
                    return;
                }
                picks.sort_by(|(a, ka), (b, kb)| {
                    b.prefix(*kb).cmp(&a.prefix(*ka)).then(a.key.cmp(&b.key))
                });
                f(&picks, n);
            });
        }
    }
}

/// Total value of `picks` (saturating).
fn picks_total(picks: &[Pick<'_>]) -> u128 {
    picks
        .iter()
        .fold(0u128, |acc, (l, k)| acc.saturating_add(l.prefix(*k)))
}

/// Calls `f` with every choice of one pool index per part; parts of equal
/// size take strictly increasing indices (their order doesn't matter).
fn assign(
    parts: &[usize],
    pools: &[Vec<&LabelNotes>],
    chosen: &mut Vec<usize>,
    f: &mut dyn FnMut(&[usize]),
) {
    let i = chosen.len();
    if i == parts.len() {
        f(chosen);
        return;
    }
    let start = match chosen.last() {
        Some(&prev) if parts[i - 1] == parts[i] => prev + 1,
        _ => 0,
    };
    for j in start..pools[i].len() {
        chosen.push(j);
        assign(parts, pools, chosen, f);
        chosen.pop();
    }
}

/// The `count` labels with the largest `k`-note sums (ties by label).
fn top_labels(labels: &[LabelNotes], k: usize, count: usize) -> Vec<&LabelNotes> {
    let mut ranked: Vec<&LabelNotes> = labels.iter().filter(|l| l.notes.len() >= k).collect();
    ranked.sort_by(|a, b| b.prefix(k).cmp(&a.prefix(k)).then(a.key.cmp(&b.key)));
    ranked.truncate(count);
    ranked
}

/// Partitions of `n` into non-increasing parts, each at most `max_part`.
fn partitions(n: usize, max_part: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for first in (1..=max_part.min(n)).rev() {
        for mut rest in partitions(n - first, first) {
            rest.insert(0, first);
            out.push(rest);
        }
    }
    out
}

/// [`max_single_spend`] over grouped candidates.
fn max_spend(labels: &[LabelNotes], kind: TransactKind, max_inputs: usize) -> u128 {
    match kind {
        TransactKind::Withdraw => {
            let mut values: Vec<u128> = labels
                .iter()
                .flat_map(|l| l.notes.iter().map(|c| c.value))
                .collect();
            values.sort_unstable_by(|a, b| b.cmp(a));
            values
                .iter()
                .take(max_inputs)
                .fold(0u128, |acc, &v| acc.saturating_add(v))
        }
        TransactKind::Transfer => {
            let single = labels
                .iter()
                .map(|l| l.prefix(max_inputs.min(l.notes.len())))
                .max()
                .unwrap_or(0);
            let mut pair = 0u128;
            for_each_combination(labels, max_inputs, &mut |picks, _| {
                if picks.len() == 2 {
                    pair = pair.max(picks_total(picks));
                }
            });
            single.max(pair)
        }
    }
}

// --- note data -------------------------------------------------------------------

/// How the recipient notes of a transfer are announced (the `NoteData` input;
/// where their hashes come from is [`RecipientSlots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Full payloads (with the secrets [`RecipientSlots::Address`] chose)
    /// sealed to the recipient's on-chain viewing key, random hints — the
    /// SDK's `recipientDiscoveryData: {evmAddress}`. Read the key through the
    /// verifying provider (`Syncer::viewing_key`): a swapped key hands the
    /// note to whoever holds it. Hints are always random (SDK divergence: the
    /// SDK also accepts a caller hint for `{publicViewingKey, noteSecretsMap,
    /// hint}`, which would put one fixed topic on every such note).
    Discoverable { viewing_key: [u8; 32] },
    /// Blind payloads (`noteAddressHash`, no secret) sealed to a payment
    /// request's `paymentPubKey`, every one with the request's `tag` as hint
    /// (`PoolSessionTransfer.ts:331-335`; a 2-label payment shares the tag) —
    /// needs recipient hashes from the request ([`RecipientSlots::Positional`]).
    PaymentRequest { public_key: [u8; 32], tag: [u8; 32] },
    /// No recipient `NoteData` (`noteData.length < M`, as the SDK's
    /// out-of-band fallback and blind hashes): the recipient learns of the
    /// notes some other way. With [`RecipientSlots::Address`], persist and
    /// hand over [`TransactPlan::recipient_notes`] — they are not
    /// recoverable from the chain.
    OutOfBand,
}

/// The transact's `NoteData`, exactly as the SDK builds it
/// (`TransactOrchestrator.ts:443-499`): one Full payload per change note,
/// sealed to `own_viewing_key` (every change note, value 0 included), then
/// the recipient payloads `delivery` announces, in output order; values as
/// 32-byte words (`ValueWidth::Word`), so every entry is 196 bytes.
///
/// `entropy` is called once per payload, in that order (fresh ephemeral
/// X25519 secret, nonce and hint from the OS RNG). Its hint is used for
/// change and discoverable payloads; for [`Delivery::PaymentRequest`] the
/// tag replaces it (the ephemeral key and nonce are still used).
///
/// Kao checks the SDK doesn't make: the plan's outputs are consistent (change
/// first, `noteAddressHash = P(owner, secret)` wherever the secret is known);
/// discoverable recipients have secrets and payment-request recipients have
/// none; keys and the tag are non-zero; no random hint is zero, and no two
/// payloads share an ephemeral secret, a nonce or a random hint, nor does a
/// random hint equal the tag (a broken RNG would link or expose notes). When
/// `own_viewing_key` is the viewing key of the `keys` later passed to
/// [`transact_inputs`] (`keys.viewing_public_key()`), the result always
/// passes its note-data checks (it opens each change payload with those
/// keys).
pub fn transact_note_data(
    plan: &TransactPlan,
    own_viewing_key: &[u8; 32],
    delivery: &Delivery,
    entropy: &mut dyn FnMut() -> SealEntropy,
) -> FlowResult<Vec<NoteData>> {
    check_plan(plan)?;
    if *own_viewing_key == [0; 32] {
        return Err(invalid("own viewing key is zero"));
    }
    let mut seals: Vec<SealEntropy> = Vec::new();
    let mut out = Vec::with_capacity(plan.outputs.len());
    for o in plan.change() {
        let e = random_seal(entropy, &mut seals)?;
        out.push(full_payload(o, plan.token)?.seal(ValueWidth::Word, own_viewing_key, &e)?);
    }
    let recipients: Vec<&PlannedOutput> = plan.recipients().collect();
    if !recipients.is_empty() {
        match delivery {
            Delivery::Discoverable { viewing_key } => {
                if *viewing_key == [0; 32] {
                    return Err(invalid(
                        "the recipient has no viewing key: deliver out of band",
                    ));
                }
                for o in recipients {
                    if o.secret.is_none() {
                        return Err(invalid(
                            "a discoverable recipient note needs its secret (use RecipientSlots::Address)",
                        ));
                    }
                    let e = random_seal(entropy, &mut seals)?;
                    out.push(full_payload(o, plan.token)?.seal(
                        ValueWidth::Word,
                        viewing_key,
                        &e,
                    )?);
                }
            }
            Delivery::PaymentRequest { public_key, tag } => {
                if *public_key == [0; 32] || *tag == [0; 32] {
                    return Err(invalid("payment request key and tag must be non-zero"));
                }
                if out.iter().any(|nd| nd.hint == *tag) {
                    return Err(invalid(
                        "a random change hint equals the payment request's tag: check the RNG",
                    ));
                }
                for o in recipients {
                    if o.secret.is_some() {
                        return Err(invalid(
                            "payment-request notes carry the request's hashes, not secrets \
                             (use RecipientSlots::Positional)",
                        ));
                    }
                    let mut e = entropy();
                    check_fresh(&e, &seals, false)?;
                    seals.push(e);
                    e.hint = *tag;
                    let payload = NotePayload::Blind {
                        note_address_hash: o.output.note_address_hash,
                        value: o.output.value,
                        token: plan.token,
                        label: o.output.label,
                    };
                    out.push(payload.seal(ValueWidth::Word, public_key, &e)?);
                }
            }
            Delivery::OutOfBand => {}
        }
    }
    if out.iter().any(|nd| nd.data.len() != TRANSACT_NOTE_DATA_LEN) {
        return Err(invalid("a note payload is not 196 bytes"));
    }
    Ok(out)
}

fn full_payload(o: &PlannedOutput, token: Address) -> FlowResult<NotePayload> {
    let secret = o
        .secret
        .ok_or_else(|| invalid("output has no secret to announce"))?;
    Ok(NotePayload::Full {
        note_secret: secret,
        value: o.output.value,
        token,
        label: o.output.label,
    })
}

/// One seal's entropy with a random hint, checked fresh.
fn random_seal(
    entropy: &mut dyn FnMut() -> SealEntropy,
    seals: &mut Vec<SealEntropy>,
) -> FlowResult<SealEntropy> {
    let e = entropy();
    check_fresh(&e, seals, true)?;
    seals.push(e);
    Ok(e)
}

fn check_fresh(e: &SealEntropy, seen: &[SealEntropy], random_hint: bool) -> FlowResult<()> {
    if random_hint && e.hint == [0; 32] {
        return Err(invalid(
            "entropy gave a zero hint (a zero hint marks the note)",
        ));
    }
    if seen.iter().any(|s| {
        s.ephemeral_secret == e.ephemeral_secret
            || s.nonce == e.nonce
            || (random_hint && s.hint == e.hint)
    }) {
        return Err(invalid(
            "entropy repeated an ephemeral secret, nonce or hint: check the RNG",
        ));
    }
    Ok(())
}

/// The plan is internally consistent: dimensions, `amount_out`, change
/// before recipients, one change note per label, secrets matching hashes.
fn check_plan(plan: &TransactPlan) -> FlowResult<()> {
    let owner = plan.owner()?;
    let (n, m) = (plan.inputs.len(), plan.outputs.len());
    if !(1..=MAX_NOTES).contains(&n) || !(1..=MAX_NOTES).contains(&m) {
        return Err(FlowError::Dimensions {
            inputs: n,
            outputs: m,
        });
    }
    if plan.circuit
        != (Circuit::Transact {
            inputs: n as u8,
            outputs: m as u8,
        })
    {
        return Err(invalid(
            "plan circuit does not match its inputs and outputs",
        ));
    }
    if plan
        .inputs
        .iter()
        .any(|s| s.note.owner != owner || s.note.token != plan.token)
    {
        return Err(invalid("plan inputs must share the owner and the token"));
    }
    let expected_out = match plan.kind {
        TransactKind::Withdraw => plan.amount.checked_add(plan.fee),
        TransactKind::Transfer => Some(plan.fee),
    };
    if expected_out != Some(plan.amount_out) {
        return Err(invalid(
            "plan amount_out does not match its kind, amount and fee",
        ));
    }
    let changes = plan.change().count();
    if plan.outputs[..changes]
        .iter()
        .any(|o| o.role != Role::Change)
    {
        return Err(invalid(
            "plan change outputs must come before recipient outputs",
        ));
    }
    let labels: Vec<Field> = group_by_label(&plan.inputs)
        .iter()
        .map(|g| g.label)
        .collect();
    if plan
        .change()
        .map(|o| o.output.label)
        .ne(labels.iter().copied())
    {
        return Err(invalid(
            "plan needs one change note per input label, in label order",
        ));
    }
    for o in &plan.outputs {
        match (o.role, o.secret, o.owner) {
            (Role::Change, Some(s), Some(who)) if who == owner => {
                if note::note_address_hash(who, s)? != o.output.note_address_hash {
                    return Err(invalid("change note hash is not P(owner, secret)"));
                }
            }
            (Role::Change, ..) => {
                return Err(invalid("change notes need the owner's secret"));
            }
            (Role::Recipient, Some(s), Some(who)) => {
                if note::note_address_hash(who, s)? != o.output.note_address_hash {
                    return Err(invalid("recipient note hash is not P(owner, secret)"));
                }
            }
            (Role::Recipient, None, None) => {}
            (Role::Recipient, ..) => {
                return Err(invalid("recipient secret and owner go together"));
            }
        }
    }
    Ok(())
}

// --- binding, witness, transaction ------------------------------------------------

/// The `TransactParams` of a self-submitted withdraw or transfer sent from
/// `sender`: `processor = sender` and `PayoutRouting(sender, sender, 0, 0)`
/// (critique X3: all 13 live self-withdrawals and 18 self-transfers use
/// `feeRecipient = EOA`, as the SDK sample does). `PoolVault` pays
/// `amountOut` to the processor and ignores `data`, which is only bound into
/// the proof context. `sender` need not be the note owner (critique W-c: a
/// fresh, separately funded EOA keeps the owner out of `Transacted.caller`).
/// A zero `sender` (the SDK's default processor) is refused when binding, by
/// [`transact_inputs`] and [`transact_tx`]: nobody can send from it.
pub fn direct_params(sender: Address) -> TransactParams {
    TransactParams {
        processor: sender,
        data: payout_routing_data(sender, sender, 0, 0),
    }
}

/// Bind `params` and `note_data` (the exact ones to send) into the proof
/// context and build the circuit inputs from the verified trees.
///
/// `state` is the anchored state tree, `keystore` the verified keystore tree
/// (or `KeystoreTree::with_pending_registration` for `registerAndRelay`) and
/// `asp_tree` the association set whose root equals `latestASPRoot()` (read
/// it again right before sending: a moved root means re-proving).
///
/// Checks before any witness work, with typed errors:
/// - the plan is consistent and its circuit exists ([`FlowError::Dimensions`]);
/// - `params.processor` is not the zero address: `PoolVault.transact`
///   requires `msg.sender == processor`, so such a proof could never be sent
///   (Kao addition — the SDK's self-submit default is processor `0x0`,
///   `types/PoolTransact.ts:15-26`, which always reverts);
/// - `note_data` holds the change payloads first — each opening, with
///   `keys`' viewing key, to exactly its change note, so change is always
///   recoverable from the chain — then nothing or one entry per recipient;
/// - every entry is what the SDK emits (Kao addition, since the context binds
///   these bytes): [`TRANSACT_NOTE_DATA_LEN`] bytes (no short-width or legacy
///   payload) with a non-zero hint, and no change entry's hint is shared with
///   any other entry (change hints are random; only a payment request's
///   recipient entries share one, its tag);
/// - a withdrawal's `params.data` is a canonical `PayoutRouting` whose fee is
///   the plan's (the relay pays exactly that fee out of `amountOut`) and whose
///   recipient is not the zero address (Kao additions; a transfer's `data` is
///   the relayer's, bound verbatim);
/// - the account's keystore leaf for `keys` is in `keystore`
///   (`account::keystore_leaf_position`, the check `account::rotation_tx`
///   and `ragequit::prepare_ragequit` share): [`FlowError::StaleKeyIndex`]
///   when the leaf is there at another revocable-key index (a rotation
///   landed that the wallet has not committed: continue with the keys at
///   `registered`), [`FlowError::NotRegistered`] when no leaf of these keys
///   is;
/// - every input label is approved ([`FlowError::LabelNotApproved`]) and every
///   input is in `state` at its timestamp.
///
/// Then `TransactInputs::from_trees` + `validate` (value conservation, label
/// inheritance, Merkle paths). The result's `circuit()` is the plan's.
pub fn transact_inputs(
    plan: &TransactPlan,
    params: &TransactParams,
    note_data: &[NoteData],
    keys: &Keys,
    state: &StateTree,
    keystore: &LeanImt,
    asp_tree: &LeanImt,
) -> FlowResult<TransactInputs> {
    check_plan(plan)?;
    check_processor(params)?;
    let owner = plan.owner()?;
    let changes: Vec<&PlannedOutput> = plan.change().collect();
    let recipients = plan.outputs.len() - changes.len();
    if note_data.len() != changes.len() && note_data.len() != changes.len() + recipients {
        return Err(invalid(format!(
            "note data has {} entries; this plan announces {} change notes (+ {} recipient notes)",
            note_data.len(),
            changes.len(),
            recipients
        )));
    }
    for (i, nd) in note_data.iter().enumerate() {
        if nd.data.len() != TRANSACT_NOTE_DATA_LEN {
            return Err(invalid(format!(
                "note data {i} is {} bytes; every transact payload is {TRANSACT_NOTE_DATA_LEN}",
                nd.data.len()
            )));
        }
        if nd.hint == [0; 32] {
            return Err(invalid(format!(
                "note data {i} has a zero hint (a zero hint marks the note)"
            )));
        }
    }
    for (i, nd) in note_data.iter().enumerate().take(changes.len()) {
        if note_data
            .iter()
            .enumerate()
            .any(|(j, other)| j != i && other.hint == nd.hint)
        {
            return Err(invalid(format!(
                "note data {i} shares its hint with another entry (change hints are random)"
            )));
        }
    }
    for (i, (o, nd)) in changes.iter().zip(note_data).enumerate() {
        let expected = full_payload(o, plan.token)?;
        if keys.open_note(&nd.data) != Some(expected) {
            return Err(invalid(format!(
                "note data {i} does not announce change note {i} to this account"
            )));
        }
    }
    if plan.kind == TransactKind::Withdraw {
        let routing = PayoutRouting::decode_strict(&params.data)
            .map_err(|e| invalid(format!("withdrawal params: {e}")))?;
        if routing.fee_amount != plan.fee {
            return Err(invalid(format!(
                "routing fee {} differs from the planned fee {}",
                routing.fee_amount, plan.fee
            )));
        }
        if routing.recipient == Address::ZERO {
            // The Sepolia v9 relay 0x762665… has no ZeroRecipient guard.
            return Err(invalid("withdrawal routing pays the zero address"));
        }
    }
    account::keystore_leaf_position(keys, owner, keystore)?;
    for s in &plan.inputs {
        if !asp_tree.leaves().contains(&s.note.asp_leaf()?) {
            return Err(FlowError::LabelNotApproved {
                label: s.note.label,
            });
        }
        if state
            .position(s.note.commitment_leaf(s.timestamp)?)
            .is_none()
        {
            return Err(invalid(
                "an input note is not in the state tree at its timestamp (rescan)",
            ));
        }
    }
    let inputs = TransactInputs::from_trees(
        &plan.inputs,
        plan.output_notes(),
        plan.amount_out,
        transact_context(params, note_data),
        keys.nullifying_key(),
        keys.revocable_key(),
        state.tree(),
        keystore,
        asp_tree,
    )?;
    inputs.validate()?;
    if inputs.circuit() != plan.circuit {
        return Err(invalid("built inputs do not have the plan's shape"));
    }
    Ok(inputs)
}

/// `PoolVault.transact(proof, params, noteData)` for a self-submitted spend:
/// send it from `params.processor` (`PoolVault` requires `msg.sender ==
/// processor`), with no value.
///
/// Checks the proof is this plan's before encoding — `N + M + 6` signals, the
/// planned output commitments, `amountOut`, `tokenIdOut`, and a context equal
/// to `transact_context(params, note_data)` — so a mismatch fails here instead
/// of as a public revert (`ProofContextMismatch`). Refuses a zero
/// `params.processor`, which no sender can match (Kao addition, as in
/// [`transact_inputs`]). Roots and nullifiers are the proof's own
/// (`transact_inputs` built them); preflight the roots with the gates before
/// sending.
pub fn transact_tx(
    pool_vault: AlloyAddress,
    proof: &Groth16Proof,
    plan: &TransactPlan,
    params: &TransactParams,
    note_data: &[NoteData],
) -> FlowResult<TxRequest> {
    check_plan(plan)?;
    check_processor(params)?;
    let (n, m) = (plan.inputs.len(), plan.outputs.len());
    let signals: Vec<Field> = proof
        .public_signals
        .iter()
        .map(|&s| Field::new(s))
        .collect();
    if signals.len() != n + m + 6 {
        return Err(invalid(format!(
            "proof has {} public signals, transact_{n}x{m} has {}",
            signals.len(),
            n + m + 6
        )));
    }
    if signals[n..n + m] != plan.commitments()?[..] {
        return Err(invalid("proof output commitments are not the plan's"));
    }
    if signals[n + m + 3] != Field::from(plan.amount_out)
        || signals[n + m + 4] != plan.token_out().to_field()
    {
        return Err(invalid("proof amountOut / tokenIdOut are not the plan's"));
    }
    if signals[n + m + 5] != transact_context(params, note_data) {
        return Err(invalid(
            "proof context does not bind these params and note data",
        ));
    }
    let data = abi::transact_calldata(proof, n as u8, m as u8, params, note_data)?;
    Ok(TxRequest {
        to: pool_vault,
        value: U256::ZERO,
        data,
    })
}

/// Confirm a spend from its receipt before marking anything spent: one
/// `PoolVault.Transacted` among `events` (the receipt's logs through
/// `Syncer::decode`, which keeps only the deployment's own `PoolVault` logs)
/// must reveal every expected nullifier and create exactly `commitments`, in
/// order. Returns that log's metadata.
///
/// Stricter than the SDK, which accepts the nullifiers spread over any
/// `Transacted` logs of the receipt and never checks the outputs
/// (`TransactOrchestrator.ts:411-436`): here a receipt of someone else's
/// transaction (a lying relayer's `txHash`) or of a different proof of the
/// same notes fails. On failure mark nothing and let the next verified scan
/// decide.
pub fn verify_spend(
    events: &[ChainEvent],
    nullifiers: &[Field],
    commitments: &[Field],
) -> FlowResult<LogMeta> {
    if nullifiers.is_empty() || commitments.is_empty() {
        return Err(invalid(
            "a spend reveals nullifiers and creates commitments",
        ));
    }
    let mut partial = false;
    for e in events {
        let Event::Transacted {
            commitments: created,
            nullifiers: spent,
            ..
        } = &e.event
        else {
            continue;
        };
        let all_spent = nullifiers.iter().all(|x| spent.contains(x));
        if all_spent && created.as_slice() == commitments {
            return Ok(e.meta);
        }
        partial |= all_spent || nullifiers.iter().any(|x| spent.contains(x));
    }
    Err(invalid(if partial {
        "the receipt's Transacted log spends these notes but not into the planned outputs"
    } else {
        "the receipt has no Transacted log spending these notes"
    }))
}

// --- helpers -----------------------------------------------------------------------

/// `PoolVault.transact` requires `msg.sender == processor` (`PoolVault.sol:143`):
/// a zero processor can never send it, so refuse before proving.
fn check_processor(params: &TransactParams) -> FlowResult<()> {
    if params.processor == Address::ZERO {
        return Err(invalid(
            "processor 0x0 can never send PoolVault.transact (msg.sender == processor)",
        ));
    }
    Ok(())
}

/// A label as error text names it: its public ASP leaf `P(label)`, never the
/// label itself (a logged label points to the deposit lineage, review SEC-1).
fn label_ref(label: Field) -> String {
    note::asp_leaf(label).map_or_else(|_| "?".into(), |leaf| leaf.to_decimal())
}

fn invalid(message: impl Into<String>) -> FlowError {
    FlowError::Invalid(message.into())
}

fn has_duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, x)| items[i + 1..].contains(x))
}
