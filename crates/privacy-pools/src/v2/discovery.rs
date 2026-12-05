//! v2 note encryption and discovery (`keys-v2`), byte-compatible with the
//! SDK's `NoteComputationService` / `NoteDiscoveryService`.
//!
//! ```text
//! NoteData.data = ephemeralPub(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(key, payload) ‖ tag(16)
//! key           = SHA-256(X25519(ephemeral, recipientViewingPub))     (no AAD)
//! payload       = RLP([0x02, 0x01, noteSecret, value, tokenId, label])          full
//!               | RLP([0x02, 0x02, noteAddressHash, value, tokenId, label])     blind (payment request)
//!               | RLP([0x01, noteSecret, value, tokenId, label])                legacy v1 (decode only)
//! ```
//! Discovery is catch-all trial decryption with the account's viewing key:
//! hints are random, so every `Note` log is tried. A decrypted note counts only
//! once its recomputed commitment is a leaf of the verified state tree
//! ([`discover`] over [`StateActivity`]) — a ciphertext alone proves nothing.
//!
//! Randomness (ephemeral key, nonce, hint) is the caller's — pass OS-RNG bytes.
//!
//! `Debug` of [`NotePayload`], [`SealEntropy`] and [`DiscoveredNote`] is safe
//! to log: no note secret or ephemeral secret, labels as a 4-byte prefix.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::{Digest, Sha256};

use super::context::NoteData;
use super::events::{ChainLogs, Insertion, LogMeta, StateActivity};
use super::keys::Keys;
use super::note::{self, LabelPrefix, Note};
use crate::context::Address;
use crate::error::{Error, Result};
use crate::field::Field;

/// The decrypted contents of a `Note` announcement. `Debug` never prints
/// `note_secret`, and shows the label as its first 4 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NotePayload {
    /// A note the recipient can spend: everything needed to rebuild it.
    Full {
        note_secret: Field,
        value: u128,
        token: Address,
        label: Field,
    },
    /// A payment-request note: the recipient already holds the secret behind
    /// `note_address_hash` (one of the request's slots).
    Blind {
        note_address_hash: Field,
        value: u128,
        token: Address,
        label: Field,
    },
}

/// How `value` is written in the payload. The SDK writes a deposit's value
/// minimally and a transact output's as a full word, so the ciphertext length
/// — visible on-chain — matches what other wallets produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueWidth {
    /// Big-endian without leading zeros (zero is one `0x00` byte): deposits.
    Minimal,
    /// 32 bytes: transact outputs.
    Word,
}

/// Fresh randomness for one sealed note: an X25519 ephemeral secret, the
/// XChaCha20 nonce and the on-chain hint (random, or a payment-request tag).
/// `Debug` prints the hint only: the ephemeral secret opens the sealed note.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealEntropy {
    pub ephemeral_secret: [u8; 32],
    pub nonce: [u8; 24],
    pub hint: [u8; 32],
}

impl fmt::Debug for SealEntropy {
    /// The public hint only: the ephemeral secret never reaches logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealEntropy")
            .field("hint", &hex::encode(self.hint))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for NotePayload {
    /// The note secret of a full payload never reaches logs; labels show as
    /// their first 4 bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            NotePayload::Full {
                note_secret: _,
                value,
                token,
                label,
            } => f
                .debug_struct("Full")
                .field("value", &value)
                .field("token", &token.to_checksum())
                .field("label", &LabelPrefix(label))
                .finish_non_exhaustive(),
            NotePayload::Blind {
                note_address_hash,
                value,
                token,
                label,
            } => f
                .debug_struct("Blind")
                .field("note_address_hash", &note_address_hash)
                .field("value", &value)
                .field("token", &token.to_checksum())
                .field("label", &LabelPrefix(label))
                .finish(),
        }
    }
}

impl NotePayload {
    /// The full payload of `note` (what its owner needs to spend it).
    pub fn full(note: &Note) -> Self {
        NotePayload::Full {
            note_secret: note.secret,
            value: note.value,
            token: note.token,
            label: note.label,
        }
    }

    /// The RLP encoding.
    pub fn encode(&self, width: ValueWidth) -> Vec<u8> {
        let (kind, first, value, token, label) = match *self {
            NotePayload::Full {
                note_secret,
                value,
                token,
                label,
            } => (1u8, note_secret, value, token, label),
            NotePayload::Blind {
                note_address_hash,
                value,
                token,
                label,
            } => (2u8, note_address_hash, value, token, label),
        };
        let value = match width {
            ValueWidth::Word => Field::from(value).to_bytes_be().to_vec(),
            ValueWidth::Minimal => {
                let be = value.to_be_bytes();
                let skip = be.iter().take_while(|&&b| b == 0).count().min(15);
                be[skip..].to_vec()
            }
        };
        rlp_list(&[
            &[2],
            &[kind],
            &first.to_bytes_be(),
            &value,
            &token.0,
            &label.to_bytes_be(),
        ])
    }

    /// Decode a full (v2 kind 1, or legacy v1) or blind (v2 kind 2) payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let items = rlp_decode_list(bytes)?;
        let version = small_int(items.first().copied())?;
        let fields: [&[u8]; 4] = match (version, items.len()) {
            (1, 5) => [items[1], items[2], items[3], items[4]],
            (2, 6) => [items[2], items[3], items[4], items[5]],
            _ => {
                return Err(Error::Input(format!(
                    "unsupported note payload: version {version} with {} items",
                    items.len()
                )))
            }
        };
        let kind = if version == 1 {
            1
        } else {
            small_int(Some(items[1]))?
        };
        // The full decoder reads version/kind numerically (so `0x0002` passes);
        // the blind (payment-request) decoder wants the exact bytes `02 02`.
        if kind == 2 && (items[0] != [2] || items[1] != [2]) {
            return Err(Error::Input(
                "blind note payload must start with exactly 0x02, 0x02".into(),
            ));
        }
        let first = exact_field(fields[0], "note secret / address hash")?;
        let value = payload_value(fields[1])?;
        let token = Address(
            fields[2]
                .try_into()
                .map_err(|_| Error::Input("note token must be 20 bytes".into()))?,
        );
        let label = exact_field(fields[3], "label")?;
        match kind {
            1 => Ok(NotePayload::Full {
                note_secret: first,
                value,
                token,
                label,
            }),
            2 => Ok(NotePayload::Blind {
                note_address_hash: first,
                value,
                token,
                label,
            }),
            k => Err(Error::Input(format!("unknown note payload kind {k}"))),
        }
    }

    /// Seal this payload for `recipient_viewing_key` as on-chain `NoteData`.
    pub fn seal(
        &self,
        width: ValueWidth,
        recipient_viewing_key: &[u8; 32],
        entropy: &SealEntropy,
    ) -> Result<NoteData> {
        let ciphertext = seal(
            &self.encode(width),
            recipient_viewing_key,
            &entropy.ephemeral_secret,
            &entropy.nonce,
        )?;
        Ok(NoteData {
            hint: entropy.hint,
            data: ciphertext,
        })
    }
}

/// `ephemeralPub ‖ nonce ‖ XChaCha20-Poly1305(SHA-256(X25519(eph, pub)), pt)`.
pub fn seal(
    plaintext: &[u8],
    recipient_public_key: &[u8; 32],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Vec<u8>> {
    let key = shared_key(ephemeral_secret, recipient_public_key)?;
    let ciphertext = XChaCha20Poly1305::new(&key.into())
        .encrypt(XNonce::from_slice(nonce), plaintext)
        .map_err(|_| Error::Input("note encryption failed".into()))?;
    let mut out = MontgomeryPoint::mul_base_clamped(*ephemeral_secret)
        .to_bytes()
        .to_vec();
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open `ephemeralPub ‖ nonce ‖ ciphertext ‖ tag` with `private_key`; `None`
/// if it is not for this key (or malformed).
pub fn open(data: &[u8], private_key: &[u8; 32]) -> Option<Vec<u8>> {
    if data.len() < 32 + 24 + 16 {
        return None;
    }
    let ephemeral: &[u8; 32] = data[..32].try_into().ok()?;
    let key = shared_key(private_key, ephemeral).ok()?;
    XChaCha20Poly1305::new(&key.into())
        .decrypt(XNonce::from_slice(&data[32..56]), &data[56..])
        .ok()
}

/// SHA-256 of the X25519 shared secret; rejects an all-zero public key and a
/// non-contributory (all-zero) result, as the SDK does.
fn shared_key(private_key: &[u8; 32], public_key: &[u8; 32]) -> Result<[u8; 32]> {
    if public_key.iter().all(|&b| b == 0) {
        return Err(Error::Input("X25519 public key is zero".into()));
    }
    let shared = MontgomeryPoint(*public_key)
        .mul_clamped(*private_key)
        .to_bytes();
    if shared.iter().all(|&b| b == 0) {
        return Err(Error::Input(
            "X25519 shared secret is zero (low-order key)".into(),
        ));
    }
    Ok(Sha256::digest(shared).into())
}

impl Keys {
    /// Try to open a `Note` log's data with this account's viewing key.
    pub fn open_note(&self, data: &[u8]) -> Option<NotePayload> {
        NotePayload::decode(&open(data, &self.viewing_private_key())?).ok()
    }
}

/// A note of this account, announced in the logs and inserted into the
/// state tree. `Debug` is safe to log ([`Note`]'s never prints the secret).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredNote {
    pub note: Note,
    pub commitment: Field,
    /// `P(nullifyingKey, commitment)` — look it up in later scans'
    /// [`StateActivity::nullifiers`] to see the note spent.
    pub nullifier: Field,
    /// The `Note` log that announced it.
    pub announced: LogMeta,
    /// Its commitment leaf: insertion time and position in the state tree
    /// (the leaf is `note.commitment_leaf(inserted.timestamp)`).
    pub inserted: Insertion,
    /// Its nullifier leaf, if these logs spent it (transact or ragequit).
    pub spent: Option<Insertion>,
}

/// Every note in `logs` that `keys` (owned by `owner`) can open and whose
/// commitment `activity` shows inserted, with its spend if `activity` has
/// one. Blind payloads (payment requests) are skipped, and a commitment
/// announced twice is reported once.
///
/// `activity` is [`ChainLogs::state_activity`] of the same logs against the
/// verified state tree, so every note returned is in the tree at the
/// recorded timestamp, and `spent` is complete for these logs. A note found
/// in an earlier scan is spent once a later scan's
/// `activity.nullifiers` contains its [`nullifier`](DiscoveredNote::nullifier).
pub fn discover(
    keys: &Keys,
    owner: Address,
    logs: &ChainLogs,
    activity: &StateActivity,
) -> Result<Vec<DiscoveredNote>> {
    let mut seen = std::collections::HashSet::new();
    let mut found: Vec<DiscoveredNote> = Vec::new();
    for (meta, _hint, data) in logs.notes() {
        let Some(NotePayload::Full {
            note_secret,
            value,
            token,
            label,
        }) = keys.open_note(data)
        else {
            continue;
        };
        let note = Note {
            owner,
            secret: note_secret,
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
        found.push(DiscoveredNote {
            note,
            commitment,
            nullifier,
            announced: *meta,
            inserted,
            spent: activity.nullifiers.get(&nullifier).copied(),
        });
    }
    Ok(found)
}

/// The deposit's ASP ciphertext (`Entrypoint.deposit`'s `_aspCiphertext`):
/// the ASP decrypts it to link the label to the deposit. Same sealing as a
/// note, over the JSON `{noteAddressHash, tokenId, value, depositSecret,
/// metadata}` the SDK sends.
pub fn asp_ciphertext(
    note_address_hash: Field,
    token: Address,
    value: u128,
    deposit_secret: Field,
    asp_public_key: &[u8; 32],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Vec<u8>> {
    let json = format!(
        r#"{{"noteAddressHash":"0x{}","tokenId":"{}","value":"0x{value:x}","depositSecret":"0x{}","metadata":"0x0"}}"#,
        hex::encode(note_address_hash.to_bytes_be()),
        token.to_checksum(),
        hex::encode(deposit_secret.to_bytes_be()),
    );
    seal(json.as_bytes(), asp_public_key, ephemeral_secret, nonce)
}

// --- RLP (strict: a flat list of byte strings, canonical lengths) ---------------

fn rlp_list(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        match item.len() {
            1 if item[0] < 0x80 => body.push(item[0]),
            n => {
                rlp_header(&mut body, 0x80, n);
                body.extend_from_slice(item);
            }
        }
    }
    let mut out = Vec::with_capacity(body.len() + 3);
    rlp_header(&mut out, 0xc0, body.len());
    out.extend(body);
    out
}

fn rlp_header(out: &mut Vec<u8>, offset: u8, len: usize) {
    if len <= 55 {
        out.push(offset + len as u8);
    } else {
        let be = len.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        out.push(offset + 55 + (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

/// Decode an RLP list of byte strings, rejecting nested lists, non-canonical
/// headers and trailing bytes.
fn rlp_decode_list(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    let bad = |why: &str| Error::Input(format!("invalid RLP note payload: {why}"));
    let (is_list, body, rest) = rlp_item(bytes).ok_or_else(|| bad("malformed header"))?;
    if !is_list || !rest.is_empty() {
        return Err(bad("expected exactly one list"));
    }
    let mut items = Vec::new();
    let mut cursor = body;
    while !cursor.is_empty() {
        let (is_list, item, rest) = rlp_item(cursor).ok_or_else(|| bad("malformed item"))?;
        if is_list {
            return Err(bad("nested list"));
        }
        items.push(item);
        cursor = rest;
    }
    Ok(items)
}

/// `(is_list, payload, rest)` of the first RLP item, canonical forms only.
fn rlp_item(bytes: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let (&first, tail) = bytes.split_first()?;
    let (is_list, len, header) = match first {
        0x00..=0x7f => return Some((false, &bytes[..1], tail)),
        0x80..=0xb7 => (false, (first - 0x80) as usize, 1),
        0xb8..=0xbf => (
            false,
            long_len(tail, (first - 0xb7) as usize)?,
            1 + (first - 0xb7) as usize,
        ),
        0xc0..=0xf7 => (true, (first - 0xc0) as usize, 1),
        0xf8..=0xff => (
            true,
            long_len(tail, (first - 0xf7) as usize)?,
            1 + (first - 0xf7) as usize,
        ),
    };
    let end = header.checked_add(len)?;
    let payload = bytes.get(header..end)?;
    // A single byte below 0x80 must be written as itself.
    if !is_list && len == 1 && payload[0] < 0x80 {
        return None;
    }
    Some((is_list, payload, &bytes[end..]))
}

/// A long-form length: no leading zero byte, and above 55.
fn long_len(bytes: &[u8], n: usize) -> Option<usize> {
    let be = bytes.get(..n)?;
    if n > std::mem::size_of::<usize>() || be.first() == Some(&0) {
        return None;
    }
    let len = be.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
    (len > 55).then_some(len)
}

/// A version / kind byte string as a small integer (the SDK's `Number(hex)`,
/// which also accepts non-minimal forms like `0x0002`).
fn small_int(item: Option<&[u8]>) -> Result<u64> {
    let item = item
        .filter(|i| !i.is_empty())
        .ok_or_else(|| Error::Input("note payload version/kind missing".into()))?;
    // Leading zeros don't change the number (`0x0000…0001` is 1).
    let digits = &item[item.iter().take_while(|&&b| b == 0).count()..];
    if digits.len() > 8 {
        return Err(Error::Input(
            "note payload version/kind out of range".into(),
        ));
    }
    Ok(digits.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
}

fn exact_field(item: &[u8], what: &str) -> Result<Field> {
    if item.len() != 32 {
        return Err(Error::Input(format!("note {what} must be 32 bytes")));
    }
    Ok(Field::from_bytes_be(item))
}

/// The payload value: any non-empty big-endian length, reduced mod p, and it
/// must be below 2^128 (the circuit's range).
fn payload_value(item: &[u8]) -> Result<u128> {
    if item.is_empty() {
        return Err(Error::Input("note value is empty".into()));
    }
    let be = Field::from_bytes_be(item).to_bytes_be();
    if be[..16].iter().any(|&b| b != 0) {
        return Err(Error::Input("note value is not below 2^128".into()));
    }
    Ok(u128::from_be_bytes(be[16..].try_into().expect("16 bytes")))
}
