//! Payment requests: asking to be paid without revealing an address, and
//! finding the notes that pay one. Byte-compatible with the SDK's
//! `PaymentRequestService` and `NoteDiscoveryService.scanPaymentRequests`.
//!
//! ```text
//! paymentId        = 48 random bytes mod p
//! tag              = P(paymentId)                       the on-chain hint of every paying note
//! paymentKey       = Keys::payment_request_key(owner, paymentId)      (X25519, re-derivable)
//! slot_i           = (noteAddressHash_i = P(owner, secret_i), secret_i)
//! shared request   = {paymentId, noteAddressHashes, amount, tokenId, tag, paymentPubKey, expiresAt}
//! ```
//!
//! **Recipient.** [`generate`] makes a [`PaymentRequestRecord`]; persist it
//! ([`PaymentRequestRecord::to_json`]) *before* sharing
//! [`PaymentRequest::to_json`] — the slot secrets exist nowhere else, and a
//! note paid to a lost slot cannot be spent. After every verified scan, run
//! [`discover_payments`] over the [`scannable`] records, store the notes
//! (`notes::merge_discovered`), then [`apply_payments`], then
//! [`retire_expired`] with the scan head's time.
//!
//! **Sender.** [`PaymentRequest::parse`] the shared JSON, check
//! [`PaymentRequest::check_payable`], and plan the transfer with
//! [`PaymentRequest::recipient_slots`] and [`PaymentRequest::delivery`]: the
//! recipient notes carry the request's hashes (the sender never learns a
//! secret) and are announced as blind payloads under the request's tag.
//!
//! The shared request never carries a slot secret: `noteAddressHash =
//! P(owner, secret)`, so hash and secret together would let anyone holding
//! the request test a candidate owner address with one hash.
//!
//! Kao is stricter than the SDK where the SDK would let a payment go
//! missing: a parsed request must have `tag = P(paymentId)` (a note under any
//! other tag is never scanned for), distinct non-zero hashes and a non-zero
//! key; and a found note counts only once its commitment is in the verified
//! state tree.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::{json, Map, Value};

use super::transact::{Delivery, RecipientSlots};
use super::types::{FlowError, FlowResult};
use crate::context::Address;
use crate::field::Field;
use crate::poseidon::poseidon;
use crate::v2::discovery::{open, DiscoveredNote, NotePayload};
use crate::v2::events::{ChainLogs, StateActivity};
use crate::v2::keys::Keys;
use crate::v2::note::{self, Note};

/// The SDK's default request lifetime (7 days), stamped as `expiresAt` when
/// the request is made.
pub const DEFAULT_REQUEST_EXPIRY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// How long past `expiresAt` the recipient keeps scanning: a sender who
/// passes the deadline check still has to prove and be included.
pub const SCAN_EXPIRY_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// The SDK's default slot count.
pub const DEFAULT_SLOTS: usize = 5;

/// The most slots [`generate`] makes. One payment uses at most 5 (one per
/// input label); more only serve repeated payments of one request.
pub const MAX_SLOTS: usize = 64;

/// The shareable payment request (QR code / link). No secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    pub payment_id: Field,
    /// One `noteAddressHash` per recipient note a payment may create.
    pub note_address_hashes: Vec<Field>,
    /// The requested amount. Informational: nothing on-chain enforces it.
    pub amount: u128,
    pub token: Address,
    /// `P(payment_id)`: the `Note` hint of every paying note.
    pub tag: [u8; 32],
    /// The request's X25519 public key; paying notes are sealed to it.
    pub payment_pub_key: [u8; 32],
    /// Unix milliseconds after which the request must not be paid. `None`
    /// never expires.
    pub expires_at_ms: Option<u64>,
}

impl PaymentRequest {
    /// Parse the SDK's JSON (`serializePaymentRequest`): `0x`-hex strings,
    /// unknown keys ignored, `expiresAt` optional.
    ///
    /// Refuses a request that could not be paid safely: no hashes, a hash or
    /// payment id that is zero or not below the field modulus, a repeated
    /// hash, a zero key, an amount of 2^128 or more, or `tag ≠ P(paymentId)`.
    pub fn parse(json: &str) -> FlowResult<Self> {
        let value: Value = serde_json::from_str(json)
            .map_err(|e| invalid(format!("payment request is not JSON: {e}")))?;
        Self::from_json(&value)
    }

    /// [`parse`](Self::parse) over an already-parsed JSON value.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| invalid("payment request is not a JSON object"))?;
        let request = PaymentRequest {
            payment_id: hex_field(get(obj, "paymentId")?, "paymentId")?,
            note_address_hashes: hex_fields(get(obj, "noteAddressHashes")?, "noteAddressHashes")?,
            amount: hex_u128(get(obj, "amount")?, "amount")?,
            token: hex_address(get(obj, "tokenId")?, "tokenId")?,
            tag: hex_word(get(obj, "tag")?, "tag")?,
            payment_pub_key: hex_exact32(get(obj, "paymentPubKey")?, "paymentPubKey")?,
            expires_at_ms: match obj.get("expiresAt") {
                None => None,
                Some(v) => Some(hex_u64(v, "expiresAt")?),
            },
        };
        request.check()?;
        Ok(request)
    }

    /// The SDK's JSON, key for key (`serializePaymentRequest`): 32-byte
    /// padded hex, the token as an EIP-55 address.
    pub fn to_json(&self) -> String {
        let hashes: Vec<String> = self
            .note_address_hashes
            .iter()
            .map(|h| format!("\"{}\"", field_hex(*h)))
            .collect();
        let expires = match self.expires_at_ms {
            Some(ms) => format!(",\"expiresAt\":\"{}\"", word_hex(ms as u128)),
            None => String::new(),
        };
        format!(
            "{{\"paymentId\":\"{}\",\"noteAddressHashes\":[{}],\"amount\":\"{}\",\
             \"tokenId\":\"{}\",\"tag\":\"0x{}\",\"paymentPubKey\":\"0x{}\"{}}}",
            field_hex(self.payment_id),
            hashes.join(","),
            word_hex(self.amount),
            self.token.to_checksum(),
            hex::encode(self.tag),
            hex::encode(self.payment_pub_key),
            expires,
        )
    }

    /// Refuse a lapsed request before spending anything (the SDK's
    /// `prepareFulfillPaymentRequest` rule: payable through `expiresAt`
    /// itself). The recipient stops scanning for it soon after, so a late
    /// payment would be on-chain and never found.
    pub fn check_payable(&self, now_ms: u64) -> FlowResult<()> {
        match self.expires_at_ms {
            Some(expires_at_ms) if now_ms > expires_at_ms => {
                Err(FlowError::PaymentRequestExpired {
                    expires_at_ms,
                    now_ms,
                })
            }
            _ => Ok(()),
        }
    }

    /// The recipient hashes for `transact::plan_transact`: one per input
    /// label, in order (so no more input notes than slots).
    pub fn recipient_slots(&self) -> RecipientSlots {
        RecipientSlots::Positional(self.note_address_hashes.clone())
    }

    /// How the recipient notes are announced: blind payloads sealed to the
    /// request's key under its tag.
    pub fn delivery(&self) -> Delivery {
        Delivery::PaymentRequest {
            public_key: self.payment_pub_key,
            tag: self.tag,
        }
    }

    fn check(&self) -> FlowResult<()> {
        if self.payment_id == Field::ZERO {
            return Err(invalid("payment request: paymentId is zero"));
        }
        if self.note_address_hashes.is_empty() {
            return Err(invalid("payment request has no noteAddressHashes"));
        }
        let mut seen = HashSet::with_capacity(self.note_address_hashes.len());
        for hash in &self.note_address_hashes {
            if *hash == Field::ZERO {
                return Err(invalid("payment request: a noteAddressHash is zero"));
            }
            if !seen.insert(*hash) {
                return Err(invalid("payment request repeats a noteAddressHash"));
            }
        }
        if self.payment_pub_key == [0; 32] {
            return Err(invalid("payment request: paymentPubKey is zero"));
        }
        if self.tag != tag_of(self.payment_id)? {
            return Err(invalid(
                "payment request: tag is not Poseidon(paymentId), so its recipient would never \
                 find the payment",
            ));
        }
        Ok(())
    }
}

/// `P(paymentId)` as the 32-byte `Note` hint.
pub fn tag_of(payment_id: Field) -> FlowResult<[u8; 32]> {
    Ok(poseidon(&[payment_id])?.to_bytes_be())
}

/// A request's lifecycle on the recipient side, with the SDK's names.
/// Display state only: it never decides what is scanned ([`scannable`]),
/// except that an archived request is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaymentRequestStatus {
    /// No slot consumed yet.
    Open,
    /// At least one slot consumed by a genuine payment. Still scanned: a
    /// later payment may use another slot.
    Fulfilled,
    /// Put away by the user; no longer scanned.
    Archived,
}

impl PaymentRequestStatus {
    /// The SDK's string.
    pub fn as_str(self) -> &'static str {
        match self {
            PaymentRequestStatus::Open => "OPEN",
            PaymentRequestStatus::Fulfilled => "FULFILLED",
            PaymentRequestStatus::Archived => "ARCHIVED",
        }
    }

    /// Parse the SDK's string.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "OPEN" => PaymentRequestStatus::Open,
            "FULFILLED" => PaymentRequestStatus::Fulfilled,
            "ARCHIVED" => PaymentRequestStatus::Archived,
            _ => return None,
        })
    }
}

/// What the recipient keeps for a request it made: the request, its slot
/// secrets and its bookkeeping. `Debug` never prints a slot secret.
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentRequestRecord {
    pub request: PaymentRequest,
    /// `(noteAddressHash, noteSecret)` per slot, in the request's order.
    slots: Vec<(Field, Field)>,
    /// The owner the slot hashes were made for.
    pub recipient: Address,
    pub status: PaymentRequestStatus,
    pub created_at_ms: u64,
    /// Every commitment found against the request, in discovery order — an
    /// audit trail that includes zero-value and repeated-slot notes.
    pub fulfilled_by: Vec<Field>,
    /// The slots consumed by a genuine payment (see
    /// [`mark_fulfilled`](Self::mark_fulfilled)).
    pub consumed_slots: Vec<Field>,
    /// Set once a scan covered the request's deadline plus grace
    /// ([`retire_expired`]); the request is not scanned for afterwards.
    pub scan_retired_at_ms: Option<u64>,
}

impl fmt::Debug for PaymentRequestRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentRequestRecord")
            .field("request", &self.request)
            .field(
                "slots",
                &format_args!("{} (secrets redacted)", self.slots.len()),
            )
            .field("recipient", &self.recipient)
            .field("status", &self.status)
            .field("created_at_ms", &self.created_at_ms)
            .field("fulfilled_by", &self.fulfilled_by.len())
            .field("consumed_slots", &self.consumed_slots.len())
            .field("scan_retired_at_ms", &self.scan_retired_at_ms)
            .finish()
    }
}

/// The randomness of one payment request: fresh OS-RNG bytes, in the SDK's
/// `generateSecret` draw order. `Debug` prints only the slot count.
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentEntropy {
    /// 48 bytes, reduced mod p into the payment id.
    pub payment_id: [u8; 48],
    /// 48 bytes per slot, each reduced mod p into that slot's note secret.
    pub slots: Vec<[u8; 48]>,
}

impl PaymentEntropy {
    /// Split `48 * (1 + slots)` random bytes: the payment id, then one draw
    /// per slot ([`DEFAULT_SLOTS`] is the SDK's default count).
    pub fn from_bytes(bytes: &[u8]) -> FlowResult<Self> {
        if bytes.len() < 96 || bytes.len() % 48 != 0 {
            return Err(invalid(
                "payment request entropy is 48 bytes for the id plus 48 per slot",
            ));
        }
        let mut draws = bytes
            .chunks_exact(48)
            .map(|c| <[u8; 48]>::try_from(c).expect("48-byte chunks"));
        Ok(PaymentEntropy {
            payment_id: draws.next().expect("at least two draws"),
            slots: draws.collect(),
        })
    }
}

impl fmt::Debug for PaymentEntropy {
    /// Redacted: these bytes are the request's secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentEntropy")
            .field("slots", &self.slots.len())
            .finish_non_exhaustive()
    }
}

/// Make a payment request for `amount` of `token`, payable to `owner` (the
/// account `keys` belong to) until `now_ms + expiry_ms`
/// ([`DEFAULT_REQUEST_EXPIRY_MS`] is the SDK's lifetime).
///
/// One slot is made per `entropy.slots` entry. A payment uses one slot per
/// input label it spends, so a one-slot request can only be paid from notes
/// of one deposit lineage.
///
/// Persist the record before sharing `record.request`.
pub fn generate(
    keys: &Keys,
    owner: Address,
    amount: u128,
    token: Address,
    entropy: &PaymentEntropy,
    now_ms: u64,
    expiry_ms: u64,
) -> FlowResult<PaymentRequestRecord> {
    let (payment_id_entropy, slot_entropy) = (&entropy.payment_id, &entropy.slots);
    if slot_entropy.is_empty() || slot_entropy.len() > MAX_SLOTS {
        return Err(invalid(format!(
            "a payment request has 1 to {MAX_SLOTS} slots, not {}",
            slot_entropy.len()
        )));
    }
    if expiry_ms == 0 {
        return Err(invalid("payment request lifetime must be positive"));
    }
    let expires_at_ms = now_ms
        .checked_add(expiry_ms)
        .ok_or_else(|| invalid("payment request expiry overflows"))?;
    let mut seen = HashSet::with_capacity(slot_entropy.len() + 1);
    for draw in std::iter::once(payment_id_entropy).chain(slot_entropy) {
        if draw.iter().all(|&b| b == 0) || !seen.insert(*draw) {
            return Err(invalid(
                "payment request entropy: a draw is all zero or repeated (use an OS RNG)",
            ));
        }
    }

    let payment_id = note::secret_from_entropy(payment_id_entropy);
    let (_, payment_pub_key) = keys.payment_request_key(owner, payment_id);
    let mut slots = Vec::with_capacity(slot_entropy.len());
    for entropy in slot_entropy {
        let secret = note::secret_from_entropy(entropy);
        slots.push((note::note_address_hash(owner, secret)?, secret));
    }
    let request = PaymentRequest {
        payment_id,
        note_address_hashes: slots.iter().map(|(hash, _)| *hash).collect(),
        amount,
        token,
        tag: tag_of(payment_id)?,
        payment_pub_key,
        expires_at_ms: Some(expires_at_ms),
    };
    request.check()?;
    Ok(PaymentRequestRecord {
        request,
        slots,
        recipient: owner,
        status: PaymentRequestStatus::Open,
        created_at_ms: now_ms,
        fulfilled_by: Vec::new(),
        consumed_slots: Vec::new(),
        scan_retired_at_ms: None,
    })
}

impl PaymentRequestRecord {
    /// The secret of the slot `note_address_hash`, if it is one of ours.
    pub fn slot_secret(&self, note_address_hash: Field) -> Option<Field> {
        self.slots
            .iter()
            .find(|(hash, _)| *hash == note_address_hash)
            .map(|(_, secret)| *secret)
    }

    /// The slots no genuine payment has used yet.
    pub fn open_slots(&self) -> impl Iterator<Item = Field> + '_ {
        self.slots
            .iter()
            .map(|(hash, _)| *hash)
            .filter(|hash| !self.consumed_slots.contains(hash))
    }

    /// Whether discovery still looks for this request: not archived and not
    /// retired. `Fulfilled` does not stop the scan — nothing a sender (or an
    /// attacker) can put on-chain removes a request from the scan set.
    pub fn is_scannable(&self) -> bool {
        self.status != PaymentRequestStatus::Archived && self.scan_retired_at_ms.is_none()
    }

    /// Record a note found against the request (the SDK's `markFulfilled`).
    /// Returns whether it consumed a slot.
    ///
    /// Every new commitment joins `fulfilled_by`. A slot is consumed — and an
    /// open request becomes `Fulfilled` — only by a note of non-zero value on
    /// one of the request's slots that no earlier note consumed: a zero-value
    /// or repeated-slot note (anyone holding the request can send one) never
    /// advances it. An archived request stays archived.
    pub fn mark_fulfilled(
        &mut self,
        commitment: Field,
        note_address_hash: Field,
        value: u128,
    ) -> bool {
        if self.fulfilled_by.contains(&commitment) {
            return false;
        }
        self.fulfilled_by.push(commitment);
        let genuine = value > 0
            && self.slot_secret(note_address_hash).is_some()
            && !self.consumed_slots.contains(&note_address_hash);
        if genuine {
            self.consumed_slots.push(note_address_hash);
            if self.status == PaymentRequestStatus::Open {
                self.status = PaymentRequestStatus::Fulfilled;
            }
        }
        genuine
    }

    /// Stop scanning for the request (terminal, the user's choice).
    pub fn archive(&mut self) {
        self.status = PaymentRequestStatus::Archived;
    }

    /// Retire the request from the scan set if a scan has covered chain time
    /// `covered_through_ms` past `expiresAt` + [`SCAN_EXPIRY_GRACE_MS`]
    /// (the SDK's `markScanRetired`). Returns whether it was retired now.
    ///
    /// Pass the timestamp of the last block a verified scan reached, not the
    /// wall clock: the clock passing says nothing about whether a payment
    /// made before the deadline was looked for. A request without `expiresAt`
    /// is never retired.
    pub fn retire_if_covered(&mut self, covered_through_ms: u64) -> bool {
        if self.scan_retired_at_ms.is_some() {
            return false;
        }
        let Some(expires_at_ms) = self.request.expires_at_ms else {
            return false;
        };
        if covered_through_ms <= expires_at_ms.saturating_add(SCAN_EXPIRY_GRACE_MS) {
            return false;
        }
        self.scan_retired_at_ms = Some(covered_through_ms);
        true
    }

    /// Check the record against `keys`: its slots were made for
    /// `self.recipient`, and its key is the one `keys` derive for it. A record
    /// that fails cannot find or spend its payments with these keys.
    pub fn check_keys(&self, keys: &Keys) -> FlowResult<()> {
        let (_, public) = keys.payment_request_key(self.recipient, self.request.payment_id);
        if public != self.request.payment_pub_key {
            return Err(invalid(
                "payment request record: paymentPubKey is not the key these keys derive for it",
            ));
        }
        Ok(())
    }

    /// The SDK's stored form (`SerializedPaymentRequestRecord`, as in its
    /// account export): the request's fields plus `noteSecretsMap` as
    /// `[hash, secret]` pairs and the bookkeeping. **Contains the slot
    /// secrets**: encrypt it at rest.
    pub fn to_json(&self) -> Value {
        let hexes = |fs: &[Field]| -> Value { fs.iter().map(|f| field_hex(*f)).collect() };
        let mut out = json!({
            "paymentId": field_hex(self.request.payment_id),
            "noteAddressHashes": hexes(&self.request.note_address_hashes),
            "noteSecretsMap": self.slots.iter()
                .map(|(hash, secret)| json!([field_hex(*hash), field_hex(*secret)]))
                .collect::<Vec<_>>(),
            "amount": word_hex(self.request.amount),
            "tokenId": self.request.token.to_checksum(),
            "tag": format!("0x{}", hex::encode(self.request.tag)),
            "paymentPubKey": format!("0x{}", hex::encode(self.request.payment_pub_key)),
            "recipientAddress": self.recipient.to_checksum(),
            "status": self.status.as_str(),
            "createdAt": word_hex(self.created_at_ms as u128),
            "fulfilledByCommitments": hexes(&self.fulfilled_by),
            "consumedSlots": hexes(&self.consumed_slots),
        });
        let obj = out.as_object_mut().expect("a JSON object");
        if let Some(ms) = self.request.expires_at_ms {
            obj.insert("expiresAt".into(), word_hex(ms as u128).into());
        }
        if let Some(ms) = self.scan_retired_at_ms {
            obj.insert("scanRetiredAt".into(), word_hex(ms as u128).into());
        }
        out
    }

    /// Parse the SDK's stored form: `noteSecretsMap` as `[hash, secret]`
    /// pairs or as an object, `consumedSlots` optional (older exports),
    /// unknown keys ignored.
    ///
    /// Beyond [`PaymentRequest::parse`]'s checks, every slot must satisfy
    /// `hash = P(recipientAddress, secret)` and the slots must be exactly the
    /// request's `noteAddressHashes` — a record that fails could not spend
    /// what it finds. Run [`check_keys`](Self::check_keys) on an imported
    /// record too.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let request = PaymentRequest::from_json(value)?;
        let obj = value
            .as_object()
            .expect("checked by PaymentRequest::from_json");
        let recipient = hex_address(get(obj, "recipientAddress")?, "recipientAddress")?;

        let pairs: Vec<(Field, Field)> = match get(obj, "noteSecretsMap")? {
            Value::Array(entries) => entries
                .iter()
                .map(|entry| match entry.as_array().map(Vec::as_slice) {
                    Some([hash, secret]) => Ok((
                        hex_field(hash, "noteSecretsMap hash")?,
                        hex_field(secret, "noteSecretsMap secret")?,
                    )),
                    _ => Err(invalid("noteSecretsMap entry is not a [hash, secret] pair")),
                })
                .collect::<FlowResult<_>>()?,
            Value::Object(map) => map
                .iter()
                .map(|(hash, secret)| {
                    Ok((
                        hex_field(&Value::String(hash.clone()), "noteSecretsMap hash")?,
                        hex_field(secret, "noteSecretsMap secret")?,
                    ))
                })
                .collect::<FlowResult<_>>()?,
            _ => return Err(invalid("noteSecretsMap is neither an array nor an object")),
        };
        let by_hash: HashMap<Field, Field> = pairs.iter().copied().collect();
        if by_hash.len() != pairs.len() || by_hash.len() != request.note_address_hashes.len() {
            return Err(invalid(
                "noteSecretsMap does not have exactly one secret per noteAddressHash",
            ));
        }
        let mut slots = Vec::with_capacity(pairs.len());
        for hash in &request.note_address_hashes {
            let secret = *by_hash
                .get(hash)
                .ok_or_else(|| invalid("noteSecretsMap has no secret for a noteAddressHash"))?;
            if note::note_address_hash(recipient, secret)? != *hash {
                return Err(invalid(
                    "noteSecretsMap: a secret does not hash to its slot for recipientAddress",
                ));
            }
            slots.push((*hash, secret));
        }

        let status = get(obj, "status")?
            .as_str()
            .and_then(PaymentRequestStatus::parse)
            .ok_or_else(|| invalid("status is not OPEN, FULFILLED or ARCHIVED"))?;
        Ok(PaymentRequestRecord {
            request,
            slots,
            recipient,
            status,
            created_at_ms: hex_u64(get(obj, "createdAt")?, "createdAt")?,
            fulfilled_by: hex_fields(
                get(obj, "fulfilledByCommitments")?,
                "fulfilledByCommitments",
            )?,
            consumed_slots: match obj.get("consumedSlots") {
                None => Vec::new(),
                Some(v) => hex_fields(v, "consumedSlots")?,
            },
            scan_retired_at_ms: match obj.get("scanRetiredAt") {
                None => None,
                Some(v) => Some(hex_u64(v, "scanRetiredAt")?),
            },
        })
    }
}

/// The records discovery should scan for (see
/// [`PaymentRequestRecord::is_scannable`]).
pub fn scannable(records: &[PaymentRequestRecord]) -> Vec<&PaymentRequestRecord> {
    records.iter().filter(|r| r.is_scannable()).collect()
}

/// A note that pays a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentNote {
    pub payment_id: Field,
    /// The slot it landed on.
    pub note_address_hash: Field,
    /// The spendable note, as [`discover`](crate::v2::discover) reports one.
    pub found: DiscoveredNote,
}

/// Every note in `logs` that pays one of `records` (the SDK's
/// `scanPaymentRequests`): a `Note` log whose hint is a record's tag, that
/// opens with the record's key to a blind payload naming one of its slots,
/// and whose commitment `activity` shows inserted. The note's secret comes
/// from the record; it never was on-chain.
///
/// Everything else is skipped silently — anyone holding the request can post
/// logs under its tag. A commitment announced twice is reported once.
/// Zero-value and repeated-slot notes are reported (they are real notes);
/// [`PaymentRequestRecord::mark_fulfilled`] is what tells them apart.
///
/// Scans every record given: pass [`scannable`] records for a routine scan,
/// all of them when rebuilding from scratch. `activity` is
/// `ChainLogs::state_activity` of the same logs against the verified state
/// tree, as for [`discover`](crate::v2::discover). Records must belong to
/// `keys` ([`PaymentRequestRecord::check_keys`]).
pub fn discover_payments<'a>(
    keys: &Keys,
    records: impl IntoIterator<Item = &'a PaymentRequestRecord>,
    logs: &ChainLogs,
    activity: &StateActivity,
) -> FlowResult<Vec<PaymentNote>> {
    // tag -> (record, its private key). A later record with the same tag
    // replaces an earlier one, as in the SDK (a tag is one payment id).
    let mut by_tag: HashMap<[u8; 32], (&PaymentRequestRecord, [u8; 32])> = HashMap::new();
    for record in records {
        let (private, _) = keys.payment_request_key(record.recipient, record.request.payment_id);
        by_tag.insert(record.request.tag, (record, private));
    }
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    if by_tag.is_empty() {
        return Ok(found);
    }
    for (meta, hint, data) in logs.notes() {
        let Some((record, private)) = by_tag.get(hint) else {
            continue;
        };
        let Some(Ok(NotePayload::Blind {
            note_address_hash,
            value,
            token,
            label,
        })) = open(data, private).map(|plain| NotePayload::decode(&plain))
        else {
            continue;
        };
        let Some(secret) = record.slot_secret(note_address_hash) else {
            continue;
        };
        let note = Note {
            owner: record.recipient,
            secret,
            token,
            value,
            label,
        };
        let commitment = note.commitment()?;
        let Some(&inserted) = activity.commitments.get(&commitment) else {
            continue;
        };
        if !seen.insert(commitment) {
            continue;
        }
        let nullifier = note::nullifier_hash(keys.nullifying_key(), commitment)?;
        found.push(PaymentNote {
            payment_id: record.request.payment_id,
            note_address_hash,
            found: DiscoveredNote {
                note,
                commitment,
                nullifier,
                announced: *meta,
                inserted,
                spent: activity.nullifiers.get(&nullifier).copied(),
            },
        });
    }
    Ok(found)
}

/// Record `found` on the requests they pay
/// ([`PaymentRequestRecord::mark_fulfilled`]). Returns how many slots were
/// consumed.
///
/// Store the notes first (`notes::merge_discovered` over
/// `found.iter().map(|p| p.found)`), then persist the records: a crash in
/// between leaves a request open with its note already kept, never fulfilled
/// with no note.
pub fn apply_payments(records: &mut [PaymentRequestRecord], found: &[PaymentNote]) -> usize {
    let mut consumed = 0;
    for payment in found {
        if let Some(record) = records
            .iter_mut()
            .find(|r| r.request.payment_id == payment.payment_id)
        {
            consumed += usize::from(record.mark_fulfilled(
                payment.found.commitment,
                payment.note_address_hash,
                payment.found.note.value,
            ));
        }
    }
    consumed
}

/// [`PaymentRequestRecord::retire_if_covered`] over every record. Returns
/// how many were retired; persist the records when it is not zero.
pub fn retire_expired(records: &mut [PaymentRequestRecord], covered_through_ms: u64) -> usize {
    records
        .iter_mut()
        .map(|r| usize::from(r.retire_if_covered(covered_through_ms)))
        .sum()
}

// --- JSON helpers ----------------------------------------------------------------

pub(super) fn invalid(message: impl Into<String>) -> FlowError {
    FlowError::Invalid(message.into())
}

pub(super) fn get<'a>(obj: &'a Map<String, Value>, key: &str) -> FlowResult<&'a Value> {
    obj.get(key)
        .ok_or_else(|| invalid(format!("missing {key:?}")))
}

/// The digits of a `0x`-hex integer string (the SDK's `HexSchema`: at least
/// one digit, either case), at most 32 bytes, left-padded to 64.
fn hex_digits(v: &Value, what: &str) -> FlowResult<String> {
    let digits = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|h| !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| invalid(format!("{what} is not 0x-hex of at most 32 bytes")))?;
    Ok(format!("{digits:0>64}"))
}

pub(super) fn hex_word(v: &Value, what: &str) -> FlowResult<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_digits(v, what)?, &mut out)
        .map_err(|_| invalid(format!("{what} is not hex")))?;
    Ok(out)
}

fn hex_exact32(v: &Value, what: &str) -> FlowResult<[u8; 32]> {
    if v.as_str().map(str::len) != Some(66) {
        return Err(invalid(format!("{what} is not 0x + 32 bytes of hex")));
    }
    hex_word(v, what)
}

/// A field element: below the modulus (never reduced silently).
pub(super) fn hex_field(v: &Value, what: &str) -> FlowResult<Field> {
    let word = hex_word(v, what)?;
    let field = Field::from_bytes_be(&word);
    if field.to_bytes_be() != word {
        return Err(invalid(format!("{what} is not below the field modulus")));
    }
    Ok(field)
}

pub(super) fn hex_fields(v: &Value, what: &str) -> FlowResult<Vec<Field>> {
    v.as_array()
        .ok_or_else(|| invalid(format!("{what} is not an array")))?
        .iter()
        .map(|item| hex_field(item, what))
        .collect()
}

pub(super) fn hex_u128(v: &Value, what: &str) -> FlowResult<u128> {
    let word = hex_word(v, what)?;
    if word[..16].iter().any(|&b| b != 0) {
        return Err(invalid(format!("{what} is not below 2^128")));
    }
    Ok(u128::from_be_bytes(
        word[16..].try_into().expect("16 bytes"),
    ))
}

pub(super) fn hex_u64(v: &Value, what: &str) -> FlowResult<u64> {
    u64::try_from(hex_u128(v, what)?).map_err(|_| invalid(format!("{what} is not below 2^64")))
}

pub(super) fn hex_address(v: &Value, what: &str) -> FlowResult<Address> {
    v.as_str()
        .filter(|s| s.len() == 42 && s.starts_with("0x"))
        .and_then(|s| Address::from_hex(s).ok())
        .ok_or_else(|| invalid(format!("{what} is not a 20-byte 0x address")))
}

pub(super) fn field_hex(f: Field) -> String {
    format!("0x{}", hex::encode(f.to_bytes_be()))
}

/// The SDK's `bigintToHex`: 32 bytes, zero-padded.
pub(super) fn word_hex(x: u128) -> String {
    format!("0x{x:064x}")
}
