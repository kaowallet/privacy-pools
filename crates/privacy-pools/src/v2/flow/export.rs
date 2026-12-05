//! Account export and import in the SDK's format (`PoolSessionExport`), so a
//! wallet's notes and payment requests move between Kao and SDK-based
//! wallets, and a backup can be kept.
//!
//! ```text
//! AccountExport = { notes: Note[], syncCursor, owner?, chainId?, paymentRequests? }      (JSON)
//! SealedEnvelope = { v: 1, kdf: {name: "scrypt", N, r, p, dkLen: 32}, salt, ciphertext }
//! ciphertext     = nonce(24) ‖ XChaCha20-Poly1305(scrypt(passphrase, salt), JSON, aad)
//! aad            = "ppv2-at-rest-envelope|vundefined"      (sic: see ENVELOPE_AAD)
//! ```
//!
//! **An export holds every note secret in cleartext.** Never write
//! [`AccountExport::to_json`] to disk or a log: use [`AccountExport::seal`].
//! Keys are not part of an export; they come from the wallet signature.
//!
//! **Exporting.** [`AccountExport::new`] over the wallet's records, then
//! `seal`.
//!
//! **Importing.** [`AccountExport::open`] (or `from_json`), then
//! [`AccountExport::check_matches`], then [`admit`] against a verified scan.
//! An import is a list of *claims*: nothing in it is trusted beyond the note
//! secrets themselves. Each note must be internally consistent
//! (`noteAddressHash = P(owner, secret)`, and the commitment binds its
//! fields) or the whole export is refused; a note becomes a record only once
//! its commitment is in the verified state tree, with the insertion and spend
//! the chain shows, and its status is recomputed (`notes::refresh_statuses`)
//! rather than taken from the file. The SDK instead restores an export as
//! trusted state. The export's sync cursor is likewise only a hint: scan from
//! wherever the wallet's own verified scan stands.
//!
//! A note received out of band (`Delivery::OutOfBand` on the sender's side)
//! comes in the same way: [`received_note`], then [`admit`].

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{json, Map, Value};

use super::notes::merge_discovered;
use super::payment::{
    field_hex, get, hex_address, hex_field, hex_u128, hex_u64, hex_word, invalid, word_hex,
    PaymentRequestRecord,
};
use super::types::{FlowError, FlowResult, NoteRecord, NoteStatus};
use crate::context::Address;
use crate::field::Field;
use crate::v2::discovery::DiscoveredNote;
use crate::v2::events::StateActivity;
use crate::v2::keys::Keys;
use crate::v2::note::{self, Note};

/// The sealed envelope's format version.
pub const ENVELOPE_VERSION: u64 = 1;

/// The associated data a sealed envelope is bound to, **as the published SDK
/// writes it**: an envelope does not open as anything else, and nothing else
/// opens as an envelope.
///
/// The SDK's source says `ppv2-at-rest-envelope|v1`, but in the published
/// `@0xbow/privacy-pools-v2-sdk@1.0.2` bundle (ESM and CJS) the constant is
/// evaluated before the version it interpolates is assigned, so every
/// envelope that SDK seals or opens is bound to `…|vundefined`. Kao seals
/// with these bytes, the only ones a released SDK opens, and opens both
/// (see [`ENVELOPE_AAD_SOURCE`]).
pub const ENVELOPE_AAD: &[u8] = b"ppv2-at-rest-envelope|vundefined";

/// The associated data the SDK's source intends. No released SDK writes it;
/// [`SealedEnvelope::open`] accepts it so that envelopes from a fixed SDK
/// still open.
pub const ENVELOPE_AAD_SOURCE: &[u8] = b"ppv2-at-rest-envelope|v1";

/// Bytes of scrypt salt in a new envelope.
pub const SALT_LEN: usize = 16;

/// The most memory (`128 * N * r` bytes) an envelope may ask scrypt for
/// before [`SealedEnvelope::open`] refuses it: 1 GiB. The SDK's bounds allow
/// up to 4 GiB (`N = 2^20, r = 32`), which a hostile file could use to
/// exhaust a phone; the SDK itself writes 128 MiB.
pub const MAX_SCRYPT_MEMORY: u64 = 1 << 30;

/// A note as the SDK exports it. `Debug` never prints a secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportedNote {
    pub note: Note,
    pub commitment: Field,
    /// The exporter's last status for the note. A claim: [`admit`] does not
    /// use it.
    pub status: NoteStatus,
    /// Whether the exporter owned the note.
    pub is_owned: bool,
    /// The deposit secret behind the label, on the note that began its
    /// lineage in an SDK wallet. Kao records do not keep it.
    pub deposit_secret: Option<Field>,
    /// `block.timestamp` (unix seconds) of the commitment's insertion — the
    /// SDK's `createdAtBlock`, which is a time despite its name.
    pub created_at: u64,
    /// The block of the spend or exit, if the exporter saw one.
    pub spent_at_block: Option<u64>,
    /// The transaction that created the note.
    pub tx_hash: [u8; 32],
}

impl fmt::Debug for ExportedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedNote")
            .field("note", &self.note)
            .field("status", &self.status)
            .field("is_owned", &self.is_owned)
            .field("deposit_secret", &self.deposit_secret.map(|_| "redacted"))
            .field("created_at", &self.created_at)
            .field("spent_at_block", &self.spent_at_block)
            .finish_non_exhaustive()
    }
}

impl ExportedNote {
    /// The export form of a wallet record.
    pub fn from_record(record: &NoteRecord) -> Self {
        ExportedNote {
            note: record.note,
            commitment: record.commitment,
            status: record.status,
            is_owned: true,
            deposit_secret: None,
            created_at: record.inserted.timestamp,
            spent_at_block: record.spent.map(|s| s.meta.position.block),
            tx_hash: record.inserted.meta.tx_hash,
        }
    }

    /// The SDK's `Note` JSON. **Contains the note secret.**
    pub fn to_json(&self) -> FlowResult<Value> {
        let mut out = json!({
            "noteAddressHash": field_hex(self.note.note_address_hash()?),
            "commitment": field_hex(self.commitment),
            "value": word_hex(self.note.value),
            "tokenId": self.note.token.to_checksum(),
            "label": field_hex(self.note.label),
            "status": self.status.as_str(),
            "ownerAddress": self.note.owner.to_checksum(),
            "noteSecret": field_hex(self.note.secret),
            "isOwned": self.is_owned,
            "createdAtBlock": word_hex(self.created_at as u128),
            "spentAtBlock": self.spent_at_block.map(|b| word_hex(b as u128)),
            "txHash": format!("0x{}", hex::encode(self.tx_hash)),
        });
        if let Some(secret) = self.deposit_secret {
            out["depositSecret"] = field_hex(secret).into();
        }
        Ok(out)
    }

    /// Parse the SDK's `Note` JSON (its `NoteSchema`: `0x`-hex of any
    /// padding, unknown keys ignored) and check that the note is internally
    /// consistent: `noteAddressHash = P(ownerAddress, noteSecret)` and the
    /// commitment binds hash, token, value and label. A note that fails
    /// could never be spent.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| invalid("exported note is not a JSON object"))?;
        let note = Note {
            owner: hex_address(get(obj, "ownerAddress")?, "ownerAddress")?,
            secret: hex_field(get(obj, "noteSecret")?, "noteSecret")?,
            token: hex_address(get(obj, "tokenId")?, "tokenId")?,
            value: hex_u128(get(obj, "value")?, "value")?,
            label: hex_field(get(obj, "label")?, "label")?,
        };
        let exported = ExportedNote {
            note,
            commitment: hex_field(get(obj, "commitment")?, "commitment")?,
            status: get(obj, "status")?
                .as_str()
                .and_then(NoteStatus::parse)
                .ok_or_else(|| invalid("exported note has an unknown status"))?,
            is_owned: get(obj, "isOwned")?
                .as_bool()
                .ok_or_else(|| invalid("isOwned is not a boolean"))?,
            deposit_secret: match obj.get("depositSecret") {
                None => None,
                Some(v) => Some(hex_field(v, "depositSecret")?),
            },
            created_at: hex_u64(get(obj, "createdAtBlock")?, "createdAtBlock")?,
            spent_at_block: match get(obj, "spentAtBlock")? {
                Value::Null => None,
                v => Some(hex_u64(v, "spentAtBlock")?),
            },
            tx_hash: hex_word(get(obj, "txHash")?, "txHash")?,
        };
        let hash = get(obj, "noteAddressHash")?;
        if hash.as_str().map(str::len) != Some(66) {
            return Err(invalid("noteAddressHash is not 0x + 32 bytes of hex"));
        }
        if hex_field(hash, "noteAddressHash")? != note.note_address_hash()? {
            return Err(invalid(
                "exported note: noteAddressHash does not match its owner and secret",
            ));
        }
        if exported.commitment != note.commitment()? {
            return Err(invalid(
                "exported note: the commitment does not bind its fields",
            ));
        }
        Ok(exported)
    }
}

/// A whole account in the SDK's export format. `Debug` prints counts only.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountExport {
    /// The account the export was made for (absent in old SDK exports).
    pub owner: Option<Address>,
    /// The chain it was made on (absent in old SDK exports).
    pub chain_id: Option<u64>,
    pub notes: Vec<ExportedNote>,
    /// The last block the exporter had scanned. A hint, never trusted.
    pub sync_cursor: u64,
    /// The exporter's own payment requests, with their slot secrets (absent
    /// in old SDK exports).
    pub payment_requests: Option<Vec<PaymentRequestRecord>>,
}

impl fmt::Debug for AccountExport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountExport")
            .field("owner", &self.owner)
            .field("chain_id", &self.chain_id)
            .field("notes", &self.notes.len())
            .field("sync_cursor", &self.sync_cursor)
            .field(
                "payment_requests",
                &self.payment_requests.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl AccountExport {
    /// The export of `owner`'s wallet on `chain_id`: its note records, the
    /// last block its verified scan reached, and its payment requests.
    pub fn new(
        owner: Address,
        chain_id: u64,
        records: &[NoteRecord],
        sync_cursor: u64,
        payment_requests: &[PaymentRequestRecord],
    ) -> Self {
        AccountExport {
            owner: Some(owner),
            chain_id: Some(chain_id),
            notes: records.iter().map(ExportedNote::from_record).collect(),
            sync_cursor,
            payment_requests: Some(payment_requests.to_vec()),
        }
    }

    /// The SDK's `AccountExport` JSON. **Cleartext note and slot secrets**:
    /// for anything that leaves memory use [`seal`](Self::seal).
    pub fn to_json(&self) -> FlowResult<Value> {
        let notes: Vec<Value> = self
            .notes
            .iter()
            .map(ExportedNote::to_json)
            .collect::<FlowResult<_>>()?;
        let mut out = Map::new();
        out.insert("notes".into(), notes.into());
        out.insert(
            "syncCursor".into(),
            format!("0x{:x}", self.sync_cursor).into(),
        );
        if let Some(owner) = self.owner {
            out.insert("owner".into(), owner.to_checksum().into());
        }
        if let Some(chain_id) = self.chain_id {
            out.insert("chainId".into(), chain_id.into());
        }
        if let Some(requests) = &self.payment_requests {
            let requests: Vec<Value> = requests.iter().map(PaymentRequestRecord::to_json).collect();
            out.insert("paymentRequests".into(), requests.into());
        }
        Ok(Value::Object(out))
    }

    /// Parse the SDK's `AccountExport` JSON. Every note and payment request
    /// must parse and be internally consistent
    /// ([`ExportedNote::from_json`], [`PaymentRequestRecord::from_json`]), or
    /// the export is refused whole.
    ///
    /// As in the SDK, an old export without `notes` or without `syncCursor`
    /// reads as empty (cursor 0: rescan everything), and `owner`, `chainId`
    /// and `paymentRequests` may be absent.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| invalid("account export is not a JSON object"))?;
        let present = |key: &str| obj.get(key).filter(|v| !v.is_null());
        let (notes, sync_cursor) = match (present("notes"), present("syncCursor")) {
            (Some(Value::Array(notes)), Some(cursor)) => (
                notes
                    .iter()
                    .map(ExportedNote::from_json)
                    .collect::<FlowResult<Vec<_>>>()?,
                hex_u64(cursor, "syncCursor")?,
            ),
            (Some(_), Some(_)) => return Err(invalid("notes is not an array")),
            _ => (Vec::new(), 0),
        };
        let mut seen = std::collections::HashSet::with_capacity(notes.len());
        if notes.iter().any(|n| !seen.insert(n.commitment)) {
            return Err(invalid("account export holds a commitment twice"));
        }
        Ok(AccountExport {
            owner: match present("owner") {
                None => None,
                Some(v) => Some(hex_address(v, "owner")?),
            },
            chain_id: match present("chainId") {
                None => None,
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| invalid("chainId is not an unsigned integer"))?,
                ),
            },
            notes,
            sync_cursor,
            payment_requests: match present("paymentRequests") {
                None => None,
                Some(Value::Array(requests)) => Some(
                    requests
                        .iter()
                        .map(PaymentRequestRecord::from_json)
                        .collect::<FlowResult<_>>()?,
                ),
                Some(_) => return Err(invalid("paymentRequests is not an array")),
            },
        })
    }

    /// Refuse an export made for another account or chain (the SDK's
    /// import guard; a field an old export lacks is not checked).
    pub fn check_matches(&self, owner: Address, chain_id: u64) -> FlowResult<()> {
        if self.owner.is_some_and(|o| o != owner) {
            return Err(FlowError::ExportMismatch { field: "owner" });
        }
        if self.chain_id.is_some_and(|c| c != chain_id) {
            return Err(FlowError::ExportMismatch { field: "chain" });
        }
        Ok(())
    }

    /// Seal the export under `passphrase` (the SDK's `exportAccountSealed`).
    /// `salt` and `nonce` are fresh OS-RNG bytes; `ScryptParams::default()`
    /// is what the SDK uses.
    pub fn seal(
        &self,
        passphrase: &[u8],
        params: ScryptParams,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; 24],
    ) -> FlowResult<SealedEnvelope> {
        let plaintext = serde_json::to_vec(&self.to_json()?)
            .map_err(|e| invalid(format!("account export does not serialize: {e}")))?;
        SealedEnvelope::seal(&plaintext, passphrase, params, salt, nonce)
    }

    /// Open a sealed export (the SDK's `importAccountSealed`, up to the
    /// parse): [`SealedEnvelope::open`], then [`from_json`](Self::from_json).
    pub fn open(envelope: &SealedEnvelope, passphrase: &[u8]) -> FlowResult<Self> {
        let plaintext = envelope.open(passphrase)?;
        let value: Value = serde_json::from_slice(&plaintext)
            .map_err(|e| invalid(format!("sealed export is not JSON: {e}")))?;
        Self::from_json(&value)
    }
}

/// A note someone sent out of band (the SDK's `importReceivedNote`): parsed,
/// internally consistent, and owned by `owner`. Whatever status or spend it
/// claims is dropped; hand it to [`admit`], which keeps it only once the
/// chain shows its commitment.
pub fn received_note(value: &Value, owner: Address) -> FlowResult<ExportedNote> {
    let mut note = ExportedNote::from_json(value)?;
    if note.note.owner != owner {
        return Err(invalid(
            "received note is owned by another account: these keys cannot spend it",
        ));
    }
    note.status = NoteStatus::Pending;
    note.spent_at_block = None;
    note.is_owned = true;
    Ok(note)
}

/// Turn imported notes into wallet records, for those the verified chain
/// shows. Returns the notes that are not anchored yet: keep them and call
/// again after the next scan (a note whose commitment never appears was
/// never created, whatever the file says).
///
/// A note is admitted when it is `owner`'s and its commitment is in
/// `activity`. Its record takes the insertion and the spend from `activity`
/// and starts `Pending`, exactly like a discovered note
/// (`notes::merge_discovered`); a commitment already held is refreshed, not
/// duplicated. Notes of another owner, or marked not owned, are dropped.
///
/// `activity` is `ChainLogs::state_activity` against the verified state
/// tree, covering every block a note could have been created or spent in —
/// the whole history, unless the wallet knows better than the export's
/// cursor.
pub fn admit(
    records: &mut Vec<NoteRecord>,
    notes: &[ExportedNote],
    keys: &Keys,
    owner: Address,
    activity: &StateActivity,
) -> FlowResult<Vec<ExportedNote>> {
    let mut anchored = Vec::new();
    let mut waiting = Vec::new();
    for exported in notes {
        if !exported.is_owned || exported.note.owner != owner {
            continue;
        }
        let Some(&inserted) = activity.commitments.get(&exported.commitment) else {
            waiting.push(*exported);
            continue;
        };
        let nullifier = note::nullifier_hash(keys.nullifying_key(), exported.commitment)?;
        anchored.push(DiscoveredNote {
            note: exported.note,
            commitment: exported.commitment,
            nullifier,
            // an imported note has no announcement of its own
            announced: inserted.meta,
            inserted,
            spent: activity.nullifiers.get(&nullifier).copied(),
        });
    }
    merge_discovered(records, &anchored);
    Ok(waiting)
}

/// scrypt work parameters. The default is the SDK's: `N = 2^17, r = 8,
/// p = 1` (about 128 MiB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScryptParams {
    /// CPU/memory cost, a power of two.
    pub n: u32,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        ScryptParams {
            n: 1 << 17,
            r: 8,
            p: 1,
        }
    }
}

impl ScryptParams {
    /// The SDK's bounds (`N` a power of two in `[2^10, 2^20]`, `r` in
    /// `[1, 32]`, `p` in `[1, 16]`) and [`MAX_SCRYPT_MEMORY`].
    fn check(&self) -> FlowResult<scrypt::Params> {
        let in_bounds = self.n.is_power_of_two()
            && (1 << 10..=1 << 20).contains(&self.n)
            && (1..=32).contains(&self.r)
            && (1..=16).contains(&self.p)
            && 128 * u64::from(self.n) * u64::from(self.r) <= MAX_SCRYPT_MEMORY;
        if !in_bounds {
            return Err(invalid(
                "scrypt parameters are outside the allowed range (a hostile or damaged file?)",
            ));
        }
        scrypt::Params::new(self.n.trailing_zeros() as u8, self.r, self.p, 32)
            .map_err(|e| invalid(format!("scrypt parameters: {e}")))
    }
}

/// A passphrase-sealed blob in the SDK's `SealedEnvelope` format. Safe to
/// store or send: it holds no secret that the passphrase does not protect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub kdf: ScryptParams,
    pub salt: Vec<u8>,
    /// `nonce(24) ‖ ciphertext ‖ tag(16)`.
    pub ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Seal `plaintext` under `passphrase`: scrypt over `salt`, then
    /// XChaCha20-Poly1305 with `nonce` and [`ENVELOPE_AAD`].
    pub fn seal(
        plaintext: &[u8],
        passphrase: &[u8],
        params: ScryptParams,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; 24],
    ) -> FlowResult<Self> {
        let key = derive_key(passphrase, salt, params)?;
        let sealed = XChaCha20Poly1305::new(&key.into())
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad: ENVELOPE_AAD,
                },
            )
            .map_err(|_| invalid("sealing failed"))?;
        let mut ciphertext = nonce.to_vec();
        ciphertext.extend_from_slice(&sealed);
        Ok(SealedEnvelope {
            kdf: params,
            salt: salt.to_vec(),
            ciphertext,
        })
    }

    /// The plaintext, or [`FlowError::SealedOpenFailed`] when the passphrase
    /// is wrong or any byte of the envelope was changed. Opens envelopes bound
    /// to either [`ENVELOPE_AAD`] or [`ENVELOPE_AAD_SOURCE`].
    pub fn open(&self, passphrase: &[u8]) -> FlowResult<Vec<u8>> {
        let key = derive_key(passphrase, &self.salt, self.kdf)?;
        if self.ciphertext.len() < 24 + 16 {
            return Err(FlowError::SealedOpenFailed);
        }
        let (nonce, sealed) = self.ciphertext.split_at(24);
        let cipher = XChaCha20Poly1305::new(&key.into());
        [ENVELOPE_AAD, ENVELOPE_AAD_SOURCE]
            .into_iter()
            .find_map(|aad| {
                cipher
                    .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad })
                    .ok()
            })
            .ok_or(FlowError::SealedOpenFailed)
    }

    /// The SDK's JSON: `{v, kdf: {name, N, r, p, dkLen}, salt, ciphertext}`.
    pub fn to_json(&self) -> Value {
        json!({
            "v": ENVELOPE_VERSION,
            "kdf": {"name": "scrypt", "N": self.kdf.n, "r": self.kdf.r, "p": self.kdf.p, "dkLen": 32},
            "salt": format!("0x{}", hex::encode(&self.salt)),
            "ciphertext": format!("0x{}", hex::encode(&self.ciphertext)),
        })
    }

    /// Parse the SDK's JSON, bounding the scrypt parameters before anything
    /// is derived (a file must not be able to ask for gigabytes of memory).
    /// Stricter than the SDK: the version must be 1 and the KDF `scrypt`.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| invalid("sealed envelope is not a JSON object"))?;
        if get(obj, "v")?.as_u64() != Some(ENVELOPE_VERSION) {
            return Err(invalid("sealed envelope is not version 1"));
        }
        let kdf = get(obj, "kdf")?
            .as_object()
            .ok_or_else(|| invalid("sealed envelope: kdf is not an object"))?;
        if kdf.get("name").is_some_and(|n| n != "scrypt") {
            return Err(invalid("sealed envelope: the KDF is not scrypt"));
        }
        let number = |key: &str| -> FlowResult<u32> {
            get(kdf, key)?
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    invalid(format!("sealed envelope: kdf.{key} is not a small integer"))
                })
        };
        let params = ScryptParams {
            n: number("N")?,
            r: number("r")?,
            p: number("p")?,
        };
        if number("dkLen")? != 32 {
            return Err(invalid("sealed envelope: dkLen is not 32"));
        }
        params.check()?;
        let bytes = |key: &str| -> FlowResult<Vec<u8>> {
            get(obj, key)?
                .as_str()
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| hex::decode(h).ok())
                .ok_or_else(|| invalid(format!("sealed envelope: {key} is not 0x-hex")))
        };
        Ok(SealedEnvelope {
            kdf: params,
            salt: bytes("salt")?,
            ciphertext: bytes("ciphertext")?,
        })
    }
}

fn derive_key(passphrase: &[u8], salt: &[u8], params: ScryptParams) -> FlowResult<[u8; 32]> {
    if passphrase.is_empty() {
        return Err(invalid("the passphrase is empty"));
    }
    let params = params.check()?;
    let mut key = [0u8; 32];
    scrypt::scrypt(passphrase, salt, &params, &mut key)
        .map_err(|e| invalid(format!("scrypt: {e}")))?;
    Ok(key)
}
