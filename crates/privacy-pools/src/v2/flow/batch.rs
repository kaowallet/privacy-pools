//! Batch withdrawal: a token's whole balance out of the pool in one
//! `PrivacyPoolRelay.relayBatch`, relayed or self-submitted.
//!
//! One transact spends at most 5 notes of any labels; a batch is up to
//! [`MAX_BATCH`] transacts that the relay runs atomically and pays out as one
//! transfer to one recipient. It runs, in order:
//!
//! 1. [`full_withdraw_groups`] — the SDK's partition
//!    (`selectNotesForFullWithdraw`): notes grouped by label, each label cut
//!    into chunks of 5, one transact per chunk withdrawing the chunk's whole
//!    value (`amountOut = Σ inputs`), so every change note is worth 0;
//! 2. the route. **Relayed:** [`batch_quote_request`] → the relayer's
//!    [`BatchQuote`] → [`validate_batch_quote`], which returns each item's
//!    `TransactParams` and fee. **Self-submitted:** [`self_batch_params`] for
//!    every item (no fee, the sender pays gas);
//! 3. per item, the ordinary transact steps: [`BatchGroup::plan`],
//!    `transact::transact_note_data`, `transact::transact_inputs`, prove;
//! 4. [`batch_body`] to post to the relayer, or [`relay_batch_tx`] to send;
//! 5. on the receipt: `transact::verify_spend` for every item and
//!    [`verify_relayed_batch`] for the payout, before marking anything spent.
//!
//! The fee is the relayer's, and the SDK only checks it is self-consistent:
//! every item pays what a single withdrawal of its value would
//! ([`BatchFeeTerms::item_fee`], the SDK's `computeBatchItemFee`), from terms
//! the relayer itself states. What bounds it is the user's ceiling, which is
//! mandatory here.
//!
//! Everything is pure and synchronous, as in [`relayer`](super::relayer), and
//! matches `@0xbow/privacy-pools-v2-sdk@1.0.2` (`BatchWithdrawOrchestrator`,
//! `PoolSessionBatchWithdraw`, `computeBatchFees`, `EvmRelayBatchCodec`) in
//! what reaches the chain or the relayer: the partition and its order, each
//! item's amounts and routing bytes, the request and relay bodies, the
//! `relayBatch` calldata.
//!
//! **Kao is stricter than the SDK:**
//! - the total fee is capped by the user (`user_max_fee`; the SDK has no cap)
//!   and each item's by the asset's on-chain `maxRelayFee`;
//! - `totalFee` (both copies) must be the sum of the routings' fees and
//!   `maxRelayFee` (both copies) must agree; the SDK reads neither;
//! - no item may carry a gas top-up (the request never asks for one; the SDK
//!   binds whatever `nativeGas` the relayer wrote);
//! - the commitment must be for the withdrawn token and outlive
//!   `now + margin_ms`; the recipient is not the zero address or the relay;
//! - `feeCommitment.data` must be the canonical `PayoutRouting[]` encoding;
//! - before a body or a transaction is built, every item's proof is checked
//!   against its plan and its binding, and the batch against the contract's
//!   own rules (one asset, one recipient, one fee recipient, no fee above its
//!   item, no nullifier or commitment twice), so what could only revert or
//!   be refused is never shown to the relayer or sent;
//! - the receipt must carry the batch's `RelayedBatch` (the SDK checks only
//!   the nullifiers).

use alloy::primitives::{Address as AlloyAddress, U256};
use alloy::rpc::types::Log;
use alloy::sol_types::SolEvent;
use serde::{Deserialize, Serialize};

use super::relayer::{
    amount, check_live, check_relay_binding, reject, to_json, NoteDataJson, ProofJson,
    RelayBinding, RelayerInfo, WireAddress, WireBytes, WireUint,
};
use super::transact::{plan_transact, RecipientSlots, TransactKind, TransactPlan};
use super::types::{FlowError, FlowResult, TxRequest};
use crate::context::Address;
use crate::field::Field;
use crate::onchain::{from_alloy_address, to_alloy_address};
use crate::proof::Groth16Proof;
use crate::v2::abi::{self, IPrivacyPoolRelay};
use crate::v2::events::{LogMeta, LogPosition};
use crate::v2::{
    CircuitInputs, NoteData, PayoutRouting, SpendNote, TransactInputs, TransactParams,
    MAX_TRANSACT_NOTES,
};

/// The most transacts one `relayBatch` takes: the relay contract's
/// `MAX_BATCH()` (and the SDK's constant). It is below the pool's root history
/// size, so every item's state root is still known when the batch lands.
pub const MAX_BATCH: usize = 10;

fn invalid(m: impl Into<String>) -> FlowError {
    FlowError::Invalid(m.into())
}

// --- partition ---------------------------------------------------------------------

/// One transact of a full-balance batch: up to 5 notes of one label, all of
/// whose value is withdrawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchGroup {
    /// The deposit lineage every note of the group shares.
    pub label: Field,
    /// The notes this transact spends, in commitment order.
    pub inputs: Vec<SpendNote>,
    /// The sum of their values: this transact's `amountOut`.
    pub amount_out: u128,
}

impl BatchGroup {
    /// The group's transact plan for a fee of `fee` (its routing's
    /// `feeAmount`; 0 when self-submitted): a withdrawal of `amount_out − fee`
    /// plus `fee`, leaving one change note of value 0. `entropy48` as in
    /// [`plan_transact`] (one draw).
    pub fn plan(
        &self,
        fee: u128,
        entropy48: &mut dyn FnMut() -> [u8; 48],
    ) -> FlowResult<TransactPlan> {
        let net = self.amount_out.checked_sub(fee).ok_or_else(|| {
            invalid(format!(
                "fee {fee} exceeds the item's value {}",
                self.amount_out
            ))
        })?;
        plan_transact(
            &self.inputs,
            net,
            fee,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            entropy48,
        )
    }
}

/// Partition `candidates` into the transacts of a full-balance withdrawal,
/// as the SDK's `selectNotesForFullWithdraw` does: notes of value 0 are left
/// out, the rest are grouped by label, labels in ascending order, each
/// label's notes in ascending commitment order and cut into chunks of 5.
/// The same balance always gives the same batch.
///
/// `candidates` are the token's spendable notes (active and approved), as
/// for `transact::select_inputs`. The SDK takes every active note and fails
/// while proving when a label is not approved; leave such notes out and they
/// stay in the pool.
///
/// The SDK orders by the hex strings it stores; here the order is numeric,
/// which is the same for its canonical (padded, lowercase) spelling.
///
/// Refused: no note with value ([`FlowError::Invalid`]; the SDK's
/// `EmptyBatchSelection`); more than [`MAX_BATCH`] groups
/// ([`FlowError::BatchTooLarge`]; the SDK's `BatchTooLarge`) — merge the
/// notes of a label first (`transact::select_merge`) or withdraw in several
/// batches. Kao additions: notes of more than one token, or of more than one
/// owner, a note listed twice, a total above 2^128.
pub fn full_withdraw_groups(candidates: &[SpendNote]) -> FlowResult<Vec<BatchGroup>> {
    let mut notes = Vec::with_capacity(candidates.len());
    for s in candidates.iter().filter(|s| s.note.value > 0) {
        notes.push((s.note.label, s.note.commitment()?, s));
    }
    let Some(first) = notes.first().map(|(_, _, s)| s.note) else {
        return Err(invalid("no note with value to withdraw"));
    };
    if notes
        .iter()
        .any(|(_, _, s)| s.note.token != first.token || s.note.owner != first.owner)
    {
        return Err(invalid(
            "a batch withdraws the notes of one token and one owner",
        ));
    }
    notes.sort_by_key(|n| (n.0 .0, n.1 .0));
    if notes.windows(2).any(|w| w[0].1 == w[1].1) {
        return Err(invalid("the same note is listed twice"));
    }
    let mut groups: Vec<BatchGroup> = Vec::new();
    let mut total = 0u128;
    for (label, _, s) in notes {
        total = total
            .checked_add(s.note.value)
            .ok_or_else(|| invalid("the notes' total exceeds 2^128"))?;
        match groups.last_mut() {
            Some(g) if g.label == label && g.inputs.len() < usize::from(MAX_TRANSACT_NOTES) => {
                g.inputs.push(*s);
                g.amount_out += s.note.value;
            }
            _ => groups.push(BatchGroup {
                label,
                inputs: vec![*s],
                amount_out: s.note.value,
            }),
        }
    }
    if groups.len() > MAX_BATCH {
        return Err(FlowError::BatchTooLarge {
            groups: groups.len(),
            max: MAX_BATCH,
        });
    }
    Ok(groups)
}

// --- fee split ---------------------------------------------------------------------

/// The fee model a batch commitment states (all in token units).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchFeeTerms {
    /// One relay's gas cost, the same for every item.
    pub relay_cost: U256,
    /// The proportional rate in basis points; 0 selects [`Self::flat_fee`].
    pub fee_bps: U256,
    pub flat_fee: U256,
    /// The per-item cap; 0 means none.
    pub max_relay_fee: U256,
}

impl BatchFeeTerms {
    /// What an item withdrawing `amount_out` pays: the fee of a standalone
    /// withdrawal of that value, the SDK's `computeBatchItemFee` (and the
    /// relayer's single-relay math):
    ///
    /// ```text
    /// min(maxRelayFee, relayCost + (feeBps > 0 ? ⌊amountOut · feeBps / 10000⌋ : flatFee))
    /// ```
    ///
    /// with `maxRelayFee = 0` meaning no cap. So a relayer that submits one
    /// item of the batch alone earns that item's fee, never the batch's.
    ///
    /// [`FlowError::QuoteRejected`] when a non-zero cap is below `relayCost`
    /// (the SDK's `AssetNotRelayable`) or the fee exceeds `amount_out` (its
    /// `InfeasibleBatchFee`: the item is dust at this fee). Sums that pass
    /// 2^256 saturate, which the SDK's unbounded integers answer the same way.
    pub fn item_fee(&self, amount_out: u128) -> FlowResult<u128> {
        let variable = if self.fee_bps.is_zero() {
            self.flat_fee
        } else {
            U256::from(amount_out).saturating_mul(self.fee_bps) / U256::from(10_000)
        };
        let raw = self.relay_cost.saturating_add(variable);
        let fee = if self.max_relay_fee.is_zero() {
            raw
        } else if self.max_relay_fee < self.relay_cost {
            return Err(reject(format!(
                "maxRelayFee {} is below the relay cost {}: the asset is not relayable",
                self.max_relay_fee, self.relay_cost
            )));
        } else {
            raw.min(self.max_relay_fee)
        };
        match u128::try_from(fee) {
            Ok(fee) if fee <= amount_out => Ok(fee),
            _ => Err(reject(format!(
                "an item's fee {fee} exceeds its value {amount_out}"
            ))),
        }
    }

    /// [`Self::item_fee`] for every item, in order (the SDK's
    /// `computeBatchFees`).
    pub fn fees(&self, amounts_out: &[u128]) -> FlowResult<Vec<u128>> {
        amounts_out.iter().map(|&a| self.item_fee(a)).collect()
    }
}

// --- routing arrays ----------------------------------------------------------------

/// `abi.encode(PayoutRouting[])`: a batch commitment's `data`.
pub fn encode_routings(routings: &[PayoutRouting]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[31] = 32;
    out[32..64].copy_from_slice(&U256::from(routings.len()).to_be_bytes::<32>());
    for r in routings {
        out.extend_from_slice(&r.encode());
    }
    out
}

/// Decode exactly one canonical `abi.encode(PayoutRouting[])` of `1..=`
/// [`MAX_BATCH`] routings: offset 32, the length, then 128 bytes per routing
/// (each as `PayoutRouting::decode_strict`), and nothing else. Stricter than
/// the SDK's viem decode, which follows any offset and ignores trailing
/// bytes.
pub fn decode_routings(data: &[u8]) -> FlowResult<Vec<PayoutRouting>> {
    let bad = |m: String| reject(format!("fee commitment data: {m}"));
    if data.len() < 64 {
        return Err(bad(format!(
            "{} bytes is not a PayoutRouting[]",
            data.len()
        )));
    }
    let word = |i: usize| U256::from_be_slice(&data[32 * i..32 * (i + 1)]);
    if word(0) != U256::from(32) {
        return Err(bad("not a canonical PayoutRouting[] (offset)".into()));
    }
    let count = word(1);
    if count.is_zero() || count > U256::from(MAX_BATCH) {
        return Err(bad(format!(
            "{count} routings, a batch has 1..={MAX_BATCH}"
        )));
    }
    let count = count.to::<usize>();
    if data.len() != 64 + 128 * count {
        return Err(bad(format!(
            "{} bytes for {count} routings, expected {}",
            data.len(),
            64 + 128 * count
        )));
    }
    data[64..]
        .chunks_exact(128)
        .map(|c| PayoutRouting::decode_strict(c).map_err(|e| bad(e.to_string())))
        .collect()
}

// --- quote -------------------------------------------------------------------------

/// A batch fee commitment (the SDK's `BatchFeeCommitmentSchema`). Serialises
/// in the SDK's order with the strings as received, which is how
/// [`batch_body`] passes it back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchFeeCommitment {
    /// `abi.encode(PayoutRouting[])`: one routing per item, in the order of
    /// the request's `amounts`.
    pub data: WireBytes,
    pub asset: WireAddress,
    /// Unix **milliseconds**; the relayer refuses to relay after it.
    pub expiration: u64,
    pub total_fee: WireUint,
    pub max_relay_fee: WireUint,
    pub relay_cost: WireUint,
    #[serde(rename = "feeBps")]
    pub fee_bps: WireUint,
    pub flat_fee: WireUint,
    /// The relayer's signature (not verified here; the proofs bind the
    /// routings either way).
    pub signed_relayer_commitment: WireBytes,
}

impl BatchFeeCommitment {
    /// The routings `data` encodes ([`decode_routings`]).
    pub fn routings(&self) -> FlowResult<Vec<PayoutRouting>> {
        decode_routings(self.data.bytes())
    }

    /// The fee model the commitment states.
    pub fn terms(&self) -> BatchFeeTerms {
        BatchFeeTerms {
            relay_cost: self.relay_cost.value(),
            fee_bps: self.fee_bps.value(),
            flat_fee: self.flat_fee.value(),
            max_relay_fee: self.max_relay_fee.value(),
        }
    }
}

/// `POST /v1/quote/evm/{id}/batch` response (the SDK's
/// `BatchWithdrawalRelayerQuoteSchema`). Untrusted until
/// [`validate_batch_quote`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchQuote {
    pub tx_cost: WireUint,
    pub gas_price: WireUint,
    pub total_fee: WireUint,
    pub max_relay_fee: WireUint,
    pub fee_commitment: BatchFeeCommitment,
}

impl BatchQuote {
    /// Parse a batch quote response body (a missing or malformed
    /// `feeCommitment` is refused, as in the SDK).
    pub fn parse(body: &[u8]) -> FlowResult<Self> {
        serde_json::from_slice(body)
            .map_err(|e| FlowError::QuoteRejected(format!("malformed batch quote: {e}")))
    }
}

/// What the user asked for: the whole balance of `token` to `recipient`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchIntent {
    pub token: Address,
    /// Receives every item's value net of its fee, in one transfer.
    pub recipient: Address,
    /// The most the user agreed to pay over the whole batch (mandatory; the
    /// SDK has no cap).
    pub user_max_fee: u128,
}

/// The `POST /v1/quote/evm/{id}/batch` body: `{asset, commit, recipient,
/// extraGas, amounts}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchQuoteRequest {
    pub asset: WireAddress,
    /// Always `true`.
    pub commit: bool,
    pub recipient: WireAddress,
    /// Always `false` (as the SDK sends).
    pub extra_gas: bool,
    /// Each group's `amount_out`, decimal, in group order.
    pub amounts: Vec<WireUint>,
}

impl BatchQuoteRequest {
    /// The JSON text the SDK would post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }
}

/// The committed batch quote request for `groups` (the SDK's
/// `prepareBatchWithdraw`: `commit: true`, `extraGas: false`, `amounts` =
/// each group's whole value — the fee comes out of it). It tells the relayer
/// the asset, the recipient and every item's value, and starts the
/// commitment's expiry clock: send it only right before proving, with the
/// trees already synced. Addresses are EIP-55.
///
/// Refuses an empty or oversized batch and a zero-value item before anything
/// is revealed.
pub fn batch_quote_request(
    intent: &BatchIntent,
    groups: &[BatchGroup],
) -> FlowResult<BatchQuoteRequest> {
    check_count(groups.len())?;
    if groups.iter().any(|g| g.amount_out == 0) {
        return Err(invalid("a batch item withdraws nothing"));
    }
    Ok(BatchQuoteRequest {
        asset: WireAddress::checksummed(intent.token),
        commit: true,
        recipient: WireAddress::checksummed(intent.recipient),
        extra_gas: false,
        amounts: groups
            .iter()
            .map(|g| WireUint::from(g.amount_out))
            .collect(),
    })
}

fn check_count(count: usize) -> FlowResult<()> {
    match count {
        0 => Err(invalid("a batch needs at least one item")),
        n if n > MAX_BATCH => Err(FlowError::BatchTooLarge {
            groups: n,
            max: MAX_BATCH,
        }),
        _ => Ok(()),
    }
}

/// What a validated batch quote binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchBinding {
    /// Each item's `TransactParams`: `{processor: info.relay, data: its
    /// routing}`, in group order.
    pub params: Vec<TransactParams>,
    /// Each item's fee (its routing's `feeAmount`): plan item `i` with
    /// [`BatchGroup::plan`]`(fees[i], …)`.
    pub fees: Vec<u128>,
    pub total_fee: u128,
    /// Who the routings pay the fee to (zero: whoever submits). It cannot
    /// take more than the fee; show it.
    pub fee_recipient: Address,
}

/// Validate a batch quote before proving and return what each item binds.
///
/// The SDK's checks (`BatchWithdrawOrchestrator.prepareBatchWithdraw`,
/// `PoolSessionBatchWithdraw`), each refused here too: an empty or oversized
/// batch; expired; a routing count that is not the group count; a routing
/// whose recipient is not the requested one, whose fee recipient differs
/// from the first item's, or whose fee is not
/// [`BatchFeeTerms::item_fee`] of its group's value under the commitment's
/// own terms.
///
/// Kao additions: a non-zero recipient that is not the relay; `expiration >
/// now_ms + margin_ms`; `feeCommitment.asset` is the token; `data` is the
/// canonical encoding ([`decode_routings`]); no routing carries native gas;
/// `totalFee` and `maxRelayFee` agree between the quote and its commitment,
/// and `totalFee` is the sum of the routings' fees; every fee is within
/// `max_relay_fee` (the asset's on-chain cap, see
/// [`relay_fee_cap`](super::relayer::relay_fee_cap); `None` skips it — the
/// contract enforces it anyway); the total is within `intent.user_max_fee`.
/// The last one is what bounds the fee: the terms are the relayer's word.
///
/// `info` must come from [`relayer_info`](super::relayer::relayer_info).
pub fn validate_batch_quote(
    q: &BatchQuote,
    intent: &BatchIntent,
    groups: &[BatchGroup],
    info: &RelayerInfo,
    max_relay_fee: Option<u128>,
    now_ms: u64,
    margin_ms: u64,
) -> FlowResult<BatchBinding> {
    check_count(groups.len())?;
    if intent.recipient == Address::ZERO {
        return Err(invalid("withdrawal recipient is the zero address"));
    }
    if to_alloy_address(intent.recipient) == info.relay {
        return Err(invalid("withdrawal recipient is the relay contract"));
    }
    let fc = &q.fee_commitment;
    check_live(fc.expiration, now_ms, margin_ms)?;
    if fc.asset.address() != intent.token {
        return Err(reject(format!(
            "feeCommitment.asset {} is not the withdrawn token {}",
            fc.asset.as_str(),
            intent.token.to_checksum()
        )));
    }
    for (what, copy, top) in [
        ("totalFee", &fc.total_fee, &q.total_fee),
        ("maxRelayFee", &fc.max_relay_fee, &q.max_relay_fee),
    ] {
        if copy.value() != top.value() {
            return Err(reject(format!(
                "feeCommitment.{what} {} differs from the quote's {}",
                copy.as_str(),
                top.as_str()
            )));
        }
    }
    let routings = fc.routings()?;
    if routings.len() != groups.len() {
        return Err(reject(format!(
            "{} routings for {} items",
            routings.len(),
            groups.len()
        )));
    }
    let terms = fc.terms();
    let fee_recipient = routings[0].fee_recipient;
    let mut total_fee = 0u128;
    for (i, (r, g)) in routings.iter().zip(groups).enumerate() {
        if r.recipient != intent.recipient {
            return Err(reject(format!(
                "routing {i} pays {}, not the recipient {}",
                r.recipient.to_checksum(),
                intent.recipient.to_checksum()
            )));
        }
        if r.fee_recipient != fee_recipient {
            return Err(reject(format!(
                "routing {i} pays its fee to {}, item 0 to {}",
                r.fee_recipient.to_checksum(),
                fee_recipient.to_checksum()
            )));
        }
        let expected = terms.item_fee(g.amount_out)?;
        if r.fee_amount != expected {
            return Err(reject(format!(
                "routing {i} charges {}, the commitment's terms give {expected}",
                r.fee_amount
            )));
        }
        if r.native_gas != 0 {
            return Err(reject(format!(
                "routing {i} carries native gas {} but none was requested",
                r.native_gas
            )));
        }
        if let Some(cap) = max_relay_fee.filter(|&c| c != 0) {
            if r.fee_amount > cap {
                return Err(reject(format!(
                    "routing {i} charges {}, above maxRelayFee {cap}",
                    r.fee_amount
                )));
            }
        }
        // Each fee is at most its item's value, and the values sum below 2^128.
        total_fee = total_fee
            .checked_add(r.fee_amount)
            .ok_or_else(|| reject("the fees' total exceeds 2^128"))?;
    }
    if amount(&fc.total_fee, "totalFee")? != total_fee {
        return Err(reject(format!(
            "totalFee {} is not the sum of the routings' fees {total_fee}",
            fc.total_fee.as_str()
        )));
    }
    if total_fee > intent.user_max_fee {
        return Err(reject(format!(
            "total fee {total_fee} exceeds the user's maximum {}",
            intent.user_max_fee
        )));
    }
    Ok(BatchBinding {
        params: routings
            .iter()
            .map(|r| TransactParams {
                processor: from_alloy_address(info.relay),
                data: r.encode(),
            })
            .collect(),
        fees: routings.iter().map(|r| r.fee_amount).collect(),
        total_fee,
        fee_recipient,
    })
}

// --- items -------------------------------------------------------------------------

/// One proven transact of a batch.
#[derive(Clone, Copy)]
pub struct BatchItem<'a> {
    pub proof: &'a Groth16Proof,
    /// The exact note data bound into the proof's context.
    pub note_data: &'a [NoteData],
    /// The inputs the proof was made from (`transact::transact_inputs`).
    pub proved: &'a TransactInputs,
}

struct Checked {
    shapes: Vec<(u8, u8, Vec<NoteDataJson>)>,
    native_gas: u128,
}

/// The relay contract's batch rules and each item's binding, before anything
/// is posted or sent: `1..=MAX_BATCH` items; every `data` a canonical routing
/// with the first item's recipient (non-zero) and fee recipient and a fee no
/// larger than its item's `amountOut > 0`; every proof exactly its plan's,
/// of `token`, with a context binding `{relay, data}` and its note data
/// ([`check_relay_binding`]); no nullifier and no output commitment twice.
fn check_items(
    relay: AlloyAddress,
    other: (AlloyAddress, &'static str),
    items: &[BatchItem<'_>],
    data: &[Vec<u8>],
    token: Address,
) -> FlowResult<Checked> {
    check_count(items.len())?;
    if data.len() != items.len() {
        return Err(invalid(format!(
            "{} routings for {} items",
            data.len(),
            items.len()
        )));
    }
    let mut shapes = Vec::with_capacity(items.len());
    let mut seen: Vec<Field> = Vec::new();
    let mut first: Option<PayoutRouting> = None;
    let mut native_gas = 0u128;
    for (i, (item, data)) in items.iter().zip(data).enumerate() {
        let bad = |m: String| invalid(format!("batch item {i}: {m}"));
        let r = PayoutRouting::decode_strict(data).map_err(|e| bad(e.to_string()))?;
        let reference = *first.get_or_insert(r);
        if r.recipient == Address::ZERO {
            return Err(bad("the routing pays the zero address".into()));
        }
        if r.recipient != reference.recipient || r.fee_recipient != reference.fee_recipient {
            return Err(bad(
                "its recipient or fee recipient differs from item 0's".into()
            ));
        }
        let amount_out = item.proved.amount_out;
        if amount_out == 0 {
            return Err(bad("amountOut is 0".into()));
        }
        if r.fee_amount > amount_out {
            return Err(bad(format!(
                "fee {} exceeds its amountOut {amount_out}",
                r.fee_amount
            )));
        }
        native_gas = native_gas
            .checked_add(r.native_gas)
            .ok_or_else(|| bad("native gas total exceeds 2^128".into()))?;
        let shape = check_relay_binding(
            item.proof,
            item.proved,
            item.note_data,
            &RelayBinding {
                processor: relay,
                other_processor: other.0,
                role: "relay",
                other_role: other.1,
                data,
                amount_out,
                token,
            },
        )
        .map_err(|e| match e {
            FlowError::Invalid(m) => bad(m),
            e => e,
        })?;
        let (n, m) = (usize::from(shape.0), usize::from(shape.1));
        for s in &item.proved.public_signals()?[..n + m] {
            if seen.contains(s) {
                return Err(bad(
                    "a nullifier or output commitment repeats within the batch".into(),
                ));
            }
            seen.push(*s);
        }
        shapes.push(shape);
    }
    Ok(Checked { shapes, native_gas })
}

// --- relay body --------------------------------------------------------------------

/// One item of a [`BatchBody`], field order as the SDK posts it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchBodyItem {
    pub proof: ProofJson,
    pub note_data: Vec<NoteDataJson>,
    pub input_nullifier_number: u8,
    pub output_commitment_number: u8,
}

/// `POST /v1/relay/evm/{id}/batch` body, field order as the SDK posts it.
/// Send [`BatchBody::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchBody {
    pub items: Vec<BatchBodyItem>,
    pub signed_batch_fee_commitment: BatchFeeCommitment,
}

impl BatchBody {
    /// The exact JSON text (`JSON.stringify` order) to post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }

    /// As a `serde_json::Value` (key order is lost: post [`Self::to_json`]).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialising a relayer body cannot fail")
    }
}

/// The relayed-batch body, byte-compatible with the SDK's
/// `RelayerInteractor.relayBatchWithdrawal`: per item the hex proof, its note
/// data and its `N` / `M`, then the fee commitment echoed as received.
///
/// `items` are in group order, item `i` proven with
/// [`validate_batch_quote`]'s `params[i]`. Checked before building, so a
/// mis-bound batch is never shown to the relayer (the SDK posts what it
/// proved): the commitment is still live (`expiration > now_ms`, as the SDK
/// rechecks); it has one routing per item; every item is its plan's proof of
/// the commitment's asset, bound to `{info.relay, routing i}` and its note
/// data; its routing's fee is the terms' fee for its `amountOut`; and the
/// batch passes the relay contract's own rules (one recipient, one fee
/// recipient, no fee above its item, no nullifier or commitment twice).
pub fn batch_body(
    info: &RelayerInfo,
    items: &[BatchItem<'_>],
    fee_commitment: &BatchFeeCommitment,
    now_ms: u64,
) -> FlowResult<BatchBody> {
    check_live(fee_commitment.expiration, now_ms, 0)?;
    check_count(items.len())?;
    let routings = fee_commitment.routings()?;
    if routings.len() != items.len() {
        return Err(invalid(format!(
            "relay body: {} items for the commitment's {} routings",
            items.len(),
            routings.len()
        )));
    }
    let terms = fee_commitment.terms();
    for (i, (r, item)) in routings.iter().zip(items).enumerate() {
        if terms.item_fee(item.proved.amount_out)? != r.fee_amount {
            return Err(invalid(format!(
                "relay body: item {i} withdraws {}, which is not what routing {i} was quoted for",
                item.proved.amount_out
            )));
        }
    }
    let data: Vec<Vec<u8>> = routings.iter().map(PayoutRouting::encode).collect();
    let checked = check_items(
        info.relay,
        (info.signer, "signer"),
        items,
        &data,
        fee_commitment.asset.address(),
    )?;
    Ok(BatchBody {
        items: items
            .iter()
            .zip(checked.shapes)
            .map(|(item, (n, m, note_data))| BatchBodyItem {
                proof: ProofJson::from_proof(item.proof),
                note_data,
                input_nullifier_number: n,
                output_commitment_number: m,
            })
            .collect(),
        signed_batch_fee_commitment: fee_commitment.clone(),
    })
}

// --- self-submit -------------------------------------------------------------------

/// The `TransactParams` of every item of a self-submitted batch, as the
/// SDK's `prepareSelfSubmitBatch` binds them: `processor = relay` and
/// `PayoutRouting(recipient, 0x0, 0, 0)` — no fee, no fee recipient, no gas
/// top-up. Plan each group with a fee of 0.
///
/// `relay` receives every item's `amountOut` and pays the recipient: use only
/// a relay that passed [`check_relay_contract`](super::relayer::check_relay_contract).
pub fn self_batch_params(relay: AlloyAddress, recipient: Address) -> TransactParams {
    TransactParams {
        processor: from_alloy_address(relay),
        data: PayoutRouting {
            recipient,
            fee_recipient: Address::ZERO,
            fee_amount: 0,
            native_gas: 0,
        }
        .encode(),
    }
}

/// `PrivacyPoolRelay.relayBatch(proofs, params, noteData)` for `items`, each
/// proven with `params[i]` (all [`self_batch_params`] for a self-submitted
/// batch): anyone may send it; `value` is the routings' total native gas (0
/// for a self-submitted batch). Byte-identical to the SDK's
/// `EvmRelayBatchCodec.encodeRelayBatch`.
///
/// Checked before encoding, so a batch that could only revert is not sent:
/// every `params[i].processor` is `relay`; every item is its plan's proof of
/// `token`, bound to `params[i]` and its note data; and the relay contract's
/// rules hold (`1..=MAX_BATCH` items, `amountOut > 0`, one non-zero recipient
/// and one fee recipient, no fee above its item, no nullifier or commitment
/// twice). The asset's `maxRelayFee` is not known here; a self-submitted
/// batch pays no fee.
pub fn relay_batch_tx(
    relay: AlloyAddress,
    items: &[BatchItem<'_>],
    params: &[TransactParams],
    token: Address,
) -> FlowResult<TxRequest> {
    if relay == AlloyAddress::ZERO {
        return Err(invalid("the relay is the zero address"));
    }
    if let Some(i) = params
        .iter()
        .position(|p| to_alloy_address(p.processor) != relay)
    {
        return Err(invalid(format!(
            "batch item {i}: its processor is not the relay {relay}"
        )));
    }
    let data: Vec<Vec<u8>> = params.iter().map(|p| p.data.clone()).collect();
    let checked = check_items(relay, (relay, "relay"), items, &data, token)?;
    let calls: Vec<abi::RelayBatchItem<'_>> = items
        .iter()
        .zip(params)
        .zip(&checked.shapes)
        .map(
            |((item, params), &(inputs, outputs, _))| abi::RelayBatchItem {
                proof: item.proof,
                inputs,
                outputs,
                params,
                note_data: item.note_data,
            },
        )
        .collect();
    Ok(TxRequest {
        to: relay,
        value: U256::from(checked.native_gas),
        data: abi::relay_batch_calldata(&calls)?,
    })
}

// --- receipt -----------------------------------------------------------------------

/// `PrivacyPoolRelay.RelayedBatch(asset, recipient, recipientAmount,
/// feeRecipient, fee, gasFunding, count)`, decoded from a receipt log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayBatchEvent {
    /// The relay that emitted it.
    pub relay: AlloyAddress,
    pub asset: Address,
    pub recipient: Address,
    /// What the recipient was paid: every item's `amountOut` minus its fee.
    pub recipient_amount: U256,
    pub fee_recipient: Address,
    pub fee: U256,
    /// `msg.value` forwarded to the recipient.
    pub gas_funding: U256,
    /// The number of transacts.
    pub count: U256,
    /// Where the log is (when the receipt gives block number and log index).
    pub meta: Option<LogMeta>,
}

/// Decode `log` as a `RelayedBatch` event emitted by `relay`; `None` for any
/// other log.
pub fn decode_relay_batch_log(
    log: &Log,
    relay: AlloyAddress,
) -> FlowResult<Option<RelayBatchEvent>> {
    if log.address() != relay
        || log.topics().first() != Some(&IPrivacyPoolRelay::RelayedBatch::SIGNATURE_HASH)
    {
        return Ok(None);
    }
    let e = log
        .log_decode::<IPrivacyPoolRelay::RelayedBatch>()
        .map_err(|e| {
            FlowError::Crate(crate::Error::Chain(format!("RelayedBatch log decode: {e}")))
        })?
        .inner
        .data;
    let meta = match (log.block_number, log.log_index) {
        (Some(block), Some(log_index)) => Some(LogMeta {
            position: LogPosition { block, log_index },
            tx_hash: log.transaction_hash.map(|h| h.0).unwrap_or_default(),
            block_timestamp: log.block_timestamp,
        }),
        _ => None,
    };
    Ok(Some(RelayBatchEvent {
        relay,
        asset: from_alloy_address(e._asset),
        recipient: from_alloy_address(e._recipient),
        recipient_amount: e._recipientAmount,
        fee_recipient: from_alloy_address(e._feeRecipient),
        fee: e._fee,
        gas_funding: e._gasFunding,
        count: e._count,
        meta,
    }))
}

/// Check a batch's receipt logs for its payout (a Kao addition, the batch
/// form of [`verify_relayed`](super::relayer::verify_relayed)): exactly one
/// `RelayedBatch` from the relay (`params[0].processor`) with `asset ==
/// token`, the routings' recipient, `count` items, `recipientAmount = Σ
/// (amountOut − fee)`, `fee` and `gasFunding` equal to the routings' totals,
/// and `feeRecipient` equal to the routings' when that is non-zero (zero
/// means the submitter).
///
/// `params` are what the items were proven with and `amounts_out` their
/// `amountOut`s, in order. Run it with `transact::verify_spend` for every
/// item on the same receipt (each item has its own `Transacted` log); this
/// one shows the money reached the recipient. Removed logs are ignored.
///
/// A receipt that is not the expected payout is [`FlowError::Invalid`]: mark
/// nothing and let the next verified scan decide.
pub fn verify_relayed_batch(
    logs: &[Log],
    params: &[TransactParams],
    amounts_out: &[u128],
    token: Address,
) -> FlowResult<RelayBatchEvent> {
    check_count(params.len())?;
    if amounts_out.len() != params.len() {
        return Err(invalid(format!(
            "{} amounts for {} items",
            amounts_out.len(),
            params.len()
        )));
    }
    let relay = to_alloy_address(params[0].processor);
    let (mut paid, mut fee, mut gas) = (U256::ZERO, U256::ZERO, U256::ZERO);
    let mut reference = None;
    for (i, (p, &amount_out)) in params.iter().zip(amounts_out).enumerate() {
        let bad = |m: String| invalid(format!("batch item {i}: {m}"));
        let r = PayoutRouting::decode_strict(&p.data)
            .map_err(|e| bad(format!("params.data is not a payout routing: {e}")))?;
        let first = *reference.get_or_insert(r);
        if to_alloy_address(p.processor) != relay
            || r.recipient != first.recipient
            || r.fee_recipient != first.fee_recipient
        {
            return Err(bad(
                "its relay, recipient or fee recipient differs from item 0's".into(),
            ));
        }
        let net = amount_out
            .checked_sub(r.fee_amount)
            .ok_or_else(|| bad("its fee exceeds its amountOut".into()))?;
        paid += U256::from(net);
        fee += U256::from(r.fee_amount);
        gas += U256::from(r.native_gas);
    }
    let r = reference.expect("at least one item");
    let mut found = Vec::new();
    for log in logs.iter().filter(|l| !l.removed) {
        if let Some(e) = decode_relay_batch_log(log, relay)? {
            found.push(e);
        }
    }
    let e = match found.as_slice() {
        [e] => *e,
        _ => {
            return Err(invalid(format!(
                "the receipt has {} RelayedBatch logs from {relay}, expected one",
                found.len()
            )))
        }
    };
    let mismatch = |what: &str, got: String, want: String| {
        invalid(format!(
            "the receipt's RelayedBatch {what} is {got}, expected {want}"
        ))
    };
    if e.asset != token {
        return Err(mismatch(
            "asset",
            e.asset.to_checksum(),
            token.to_checksum(),
        ));
    }
    if e.recipient != r.recipient {
        return Err(mismatch(
            "recipient",
            e.recipient.to_checksum(),
            r.recipient.to_checksum(),
        ));
    }
    for (what, got, want) in [
        ("count", e.count, U256::from(params.len())),
        ("recipientAmount", e.recipient_amount, paid),
        ("fee", e.fee, fee),
        ("gasFunding", e.gas_funding, gas),
    ] {
        if got != want {
            return Err(mismatch(what, got.to_string(), want.to_string()));
        }
    }
    if r.fee_recipient != Address::ZERO && e.fee_recipient != r.fee_recipient {
        return Err(mismatch(
            "feeRecipient",
            e.fee_recipient.to_checksum(),
            r.fee_recipient.to_checksum(),
        ));
    }
    Ok(e)
}
