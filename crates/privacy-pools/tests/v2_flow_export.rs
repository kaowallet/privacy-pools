//! `v2::flow::export` against `@0xbow/privacy-pools-v2-sdk@1.0.2`.
//!
//! `fixtures/v2/flow/export/sdk_vectors.json` comes from the SDK's real
//! `PoolSessionExport` (`validation/differential-v2/flow-vectors/export_sdk.ts`):
//! an account export with notes in every status and a payment request, the
//! same export sealed with a recorded salt and nonce, and the SDK's verdicts
//! on damaged envelopes, foreign exports and tampered received notes.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use privacy_pools::v2::flow::export::{
    admit, received_note, AccountExport, ExportedNote, ScryptParams, SealedEnvelope,
    MAX_SCRYPT_MEMORY,
};
use privacy_pools::v2::flow::export::{ENVELOPE_AAD, ENVELOPE_AAD_SOURCE};
use privacy_pools::v2::flow::notes::merge_discovered;
use privacy_pools::v2::flow::{FlowError, NoteRecord, NoteStatus};
use privacy_pools::v2::{ChainEvent, Event, Keys, LogMeta, LogPosition};
use privacy_pools::{Address, Field};
use serde_json::{json, Value};
use v2_common::anchored;

const VECTORS: &str = include_str!("fixtures/v2/flow/export/sdk_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn raw(v: &Value) -> Vec<u8> {
    hex::decode(s(v).trim_start_matches("0x")).unwrap()
}

fn owner(v: &Value) -> Address {
    Address::from_hex(s(&v["owner"])).unwrap()
}

fn keys(v: &Value) -> Keys {
    Keys::from_signature(&raw(&v["signature"]), owner(v), 0).unwrap()
}

/// JSON equality with `0x` strings compared as numbers (the SDK echoes the
/// caller's padding and address case) and absent keys equal to nulls.
fn same_json(a: &Value, b: &Value) -> bool {
    let number = |x: &str| {
        x.strip_prefix("0x")
            .map(|h| h.trim_start_matches('0').to_lowercase())
    };
    match (a, b) {
        (Value::String(x), Value::String(y)) => match (number(x), number(y)) {
            (Some(p), Some(q)) => p == q,
            _ => x == y,
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same_json(p, q))
        }
        (Value::Object(x), Value::Object(y)) => x.keys().chain(y.keys()).all(|k| {
            same_json(
                x.get(k).unwrap_or(&Value::Null),
                y.get(k).unwrap_or(&Value::Null),
            )
        }),
        _ => a == b,
    }
}

#[test]
fn the_sdk_export_round_trips() {
    let v = vectors();
    let account = AccountExport::from_json(&v["account"]).unwrap();
    assert_eq!(account.owner, Some(owner(&v)));
    assert_eq!(account.chain_id, v["chainId"].as_u64());
    assert_eq!(account.sync_cursor, 12_400_000);
    assert_eq!(account.notes.len(), 6);
    assert_eq!(account.payment_requests.as_ref().unwrap().len(), 1);
    account.payment_requests.as_ref().unwrap()[0]
        .check_keys(&keys(&v))
        .unwrap();
    let statuses: Vec<&str> = account.notes.iter().map(|n| n.status.as_str()).collect();
    assert_eq!(
        statuses,
        [
            "ACTIVE",
            "PENDING",
            "SPENT",
            "EXIT_PENDING",
            "EXITED",
            "REJECTED"
        ]
    );
    assert!(account.notes[0].deposit_secret.is_some());
    assert_eq!(account.notes[2].note.value, u128::MAX);
    assert_eq!(account.notes[2].spent_at_block, Some(12_345_678));

    let again = account.to_json().unwrap();
    assert!(same_json(&again, &v["account"]), "{again}");
    assert_eq!(AccountExport::from_json(&again).unwrap(), account);
    account.check_matches(owner(&v), 11155111).unwrap();

    // nothing secret in Debug
    let debug = format!("{account:?} {:?}", account.notes[0]);
    for secret in [
        account.notes[0].note.secret,
        account.notes[0].deposit_secret.unwrap(),
    ] {
        assert!(!debug.contains(&hex::encode(secret.to_bytes_be())));
        assert!(!debug.contains(&secret.to_decimal()));
    }
}

#[test]
fn import_guards_match_the_sdk() {
    let v = vectors();
    for case in v["imports"].as_array().unwrap() {
        let name = s(&case["name"]);
        let got = AccountExport::from_json(&case["data"]).and_then(|a| {
            a.check_matches(
                Address::from_hex(s(&case["owner"])).unwrap(),
                case["chainId"].as_u64().unwrap(),
            )
            .map(|()| a)
        });
        match s(&case["sdk"]) {
            "ok" => {
                got.unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            "AccountExportMismatch" => {
                assert!(
                    matches!(got, Err(FlowError::ExportMismatch { .. })),
                    "{name}: {got:?}"
                )
            }
            _ => assert!(matches!(got, Err(FlowError::Invalid(_))), "{name}: {got:?}"),
        }
    }
    let other = AccountExport::from_json(&v["account"]).unwrap();
    assert!(matches!(
        other.check_matches(Address([1; 20]), 11155111),
        Err(FlowError::ExportMismatch { field: "owner" })
    ));
    assert!(matches!(
        other.check_matches(owner(&v), 1),
        Err(FlowError::ExportMismatch { field: "chain" })
    ));

    // An old export without notes or without a cursor reads as empty.
    for legacy in [
        json!({}),
        json!({"notes": v["account"]["notes"]}),
        json!({"syncCursor": "0x10"}),
    ] {
        let a = AccountExport::from_json(&legacy).unwrap();
        assert!(a.notes.is_empty() && a.sync_cursor == 0 && a.payment_requests.is_none());
    }
}

#[test]
fn an_inconsistent_export_is_refused_whole() {
    let v = vectors();
    let good = &v["account"];
    let tamper = |edit: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        edit(&mut bad);
        AccountExport::from_json(&bad)
    };
    // The SDK restores these as trusted state; a note that does not bind
    // could never be spent, so Kao refuses the file.
    let other = good["notes"][1].clone();
    assert!(tamper(&|a| a["notes"][0]["value"] = json!("0x65")).is_err());
    assert!(tamper(&|a| a["notes"][0]["noteSecret"] = other["noteSecret"].clone()).is_err());
    assert!(tamper(&|a| a["notes"][0]["label"] = other["label"].clone()).is_err());
    assert!(tamper(&|a| a["notes"][0]["commitment"] = other["commitment"].clone()).is_err());
    assert!(tamper(&|a| a["notes"][0]["tokenId"] = other["ownerAddress"].clone()).is_err());
    assert!(tamper(&|a| a["notes"][0]["noteAddressHash"] = json!("0x01")).is_err());
    assert!(tamper(&|a| a["notes"][0]["isOwned"] = json!("yes")).is_err());
    assert!(tamper(&|a| a["notes"][0]["spentAtBlock"] = json!(5)).is_err());
    assert!(tamper(&|a| a["notes"][1] = a["notes"][0].clone()).is_err());
    assert!(tamper(&|a| a["notes"] = json!("none")).is_err());
    assert!(tamper(&|a| a["chainId"] = json!("1")).is_err());
    assert!(tamper(&|a| a["paymentRequests"] = json!({})).is_err());
    assert!(tamper(&|a| {
        let pairs = a["paymentRequests"][0]["noteSecretsMap"]
            .as_array_mut()
            .unwrap();
        pairs[0][1] = pairs[1][1].clone();
    })
    .is_err());
    assert!(AccountExport::from_json(&json!([])).is_err());
    tamper(&|a| a["note"] = json!("an unknown key is ignored")).unwrap();
}

#[test]
fn the_sealed_envelope_is_the_sdks_byte_for_byte() {
    let v = vectors();
    let pass = s(&v["passphrase"]).as_bytes();
    let sdk = SealedEnvelope::from_json(&v["sealed"]).unwrap();
    assert_eq!(sdk.kdf, ScryptParams::default());
    assert_eq!(sdk.to_json(), v["sealed"]);

    // SDK -> Kao
    let plaintext = sdk.open(pass).unwrap();
    assert_eq!(plaintext, s(&v["plaintext"]).as_bytes());
    let account = AccountExport::open(&sdk, pass).unwrap();
    assert_eq!(account, AccountExport::from_json(&v["account"]).unwrap());

    // Kao -> SDK: the same plaintext, salt and nonce give the SDK's bytes.
    let salt: [u8; 16] = raw(&v["sealDraws"][0]).try_into().unwrap();
    let nonce: [u8; 24] = raw(&v["sealDraws"][1]).try_into().unwrap();
    let ours =
        SealedEnvelope::seal(&plaintext, pass, ScryptParams::default(), &salt, &nonce).unwrap();
    assert_eq!(ours, sdk);

    // An envelope bound the way the SDK's source intends (no released SDK
    // writes one) opens too; other bindings do not.
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let mut key = [0u8; 32];
    let params = scrypt::Params::new(17, 8, 1, 32).unwrap();
    scrypt::scrypt(pass, &salt, &params, &mut key).unwrap();
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(&key.into());
    let seal_with = |aad: &[u8]| {
        let msg = &plaintext[..];
        let nonce = chacha20poly1305::XNonce::from_slice(&nonce);
        let sealed = cipher.encrypt(nonce, Payload { msg, aad }).unwrap();
        SealedEnvelope {
            ciphertext: [&nonce[..], &sealed[..]].concat(),
            ..sdk.clone()
        }
    };
    assert_eq!(seal_with(ENVELOPE_AAD), sdk);
    assert_eq!(
        seal_with(ENVELOPE_AAD_SOURCE).open(pass).unwrap(),
        plaintext
    );
    for other in [&b""[..], b"ppv2-enc|v1|k"] {
        assert!(matches!(
            seal_with(other).open(pass),
            Err(FlowError::SealedOpenFailed)
        ));
    }

    // and an export sealed here opens to itself
    let cheap = ScryptParams {
        n: 1 << 10,
        r: 8,
        p: 1,
    };
    let sealed = account.seal(b"pw", cheap, &[7; 16], &[9; 24]).unwrap();
    let reread = SealedEnvelope::from_json(&sealed.to_json()).unwrap();
    assert_eq!(AccountExport::open(&reread, b"pw").unwrap(), account);
    assert!(matches!(
        AccountExport::open(&reread, b"pW"),
        Err(FlowError::SealedOpenFailed)
    ));
    assert!(!String::from_utf8_lossy(&sealed.ciphertext).contains("noteSecret"));
    assert!(account.seal(b"", cheap, &[7; 16], &[9; 24]).is_err());
}

#[test]
fn damaged_envelopes_fail_as_in_the_sdk() {
    let v = vectors();
    for case in v["opens"].as_array().unwrap() {
        let name = s(&case["name"]);
        let got = SealedEnvelope::from_json(&case["envelope"])
            .and_then(|e| e.open(s(&case["passphrase"]).as_bytes()));
        match s(&case["sdk"]) {
            "ok" => {
                got.unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            "AtRestDecryptionError" => {
                assert!(
                    matches!(got, Err(FlowError::SealedOpenFailed)),
                    "{name}: {got:?}"
                )
            }
            _ => assert!(matches!(got, Err(FlowError::Invalid(_))), "{name}: {got:?}"),
        }
    }

    let good = &v["sealed"];
    let tamper = |edit: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        edit(&mut bad);
        SealedEnvelope::from_json(&bad)
    };
    // stricter than the SDK
    assert!(tamper(&|e| e["v"] = json!(2)).is_err());
    assert!(tamper(&|e| e["kdf"]["name"] = json!("argon2id")).is_err());
    // the SDK's bounds admit 4 GiB; Kao stops at 1 GiB
    assert!(tamper(&|e| {
        e["kdf"]["N"] = json!(1 << 20);
        e["kdf"]["r"] = json!(32);
    })
    .is_err());
    assert_eq!(128 * (1u64 << 20) * 8, MAX_SCRYPT_MEMORY);
    tamper(&|e| e["kdf"]["N"] = json!(1 << 20)).unwrap();
    assert!(tamper(&|e| e["kdf"]["N"] = json!(-1)).is_err());
    assert!(tamper(&|e| e["ciphertext"] = json!("0xzz")).is_err());
    assert!(tamper(&|e| e["ciphertext"] = json!("abcd")).is_err());
    // too short to hold a nonce and a tag
    let short = tamper(&|e| e["ciphertext"] = json!("0x00")).unwrap();
    assert!(matches!(short.open(b"x"), Err(FlowError::SealedOpenFailed)));
    // bound to its purpose: the same key without the envelope's AAD does not open it
    let truncated = tamper(&|e| {
        let c = s(&e["ciphertext"]).to_string();
        e["ciphertext"] = json!(c[..c.len() - 2]);
    })
    .unwrap();
    assert!(matches!(
        truncated.open(s(&v["passphrase"]).as_bytes()),
        Err(FlowError::SealedOpenFailed)
    ));
}

#[test]
fn received_notes_are_judged_as_in_the_sdk() {
    let v = vectors();
    for case in v["received"].as_array().unwrap() {
        let name = s(&case["name"]);
        let got = received_note(&case["note"], owner(&v));
        if case["sdk"] == "ok" {
            let note = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(note.status, NoteStatus::Pending, "{name}");
            assert!(
                same_json(&note.to_json().unwrap(), &case["stored"]),
                "{name}"
            );
        } else {
            assert!(matches!(got, Err(FlowError::Invalid(_))), "{name}: {got:?}");
        }
    }
}

fn ev(block: u64, event: Event) -> ChainEvent {
    let mut tx_hash = [0u8; 32];
    tx_hash[..8].copy_from_slice(&block.to_be_bytes());
    ChainEvent {
        meta: LogMeta {
            position: LogPosition {
                block,
                log_index: 0,
            },
            tx_hash,
            block_timestamp: Some(1_797_000_000 + block * 12),
        },
        event,
    }
}

fn transact(commitments: Vec<Field>, nullifiers: Vec<Field>) -> Event {
    Event::Transacted {
        commitments,
        nullifiers,
        asset: Address([0; 20]),
        withdrawn: 0,
        caller: Address([7; 20]),
    }
}

/// An import is a list of claims: only what the verified chain shows becomes
/// a record, with the chain's insertion and spend, whatever the file says.
#[test]
fn imported_notes_are_admitted_only_once_anchored() {
    let v = vectors();
    let (k, o) = (keys(&v), owner(&v));
    let account = AccountExport::from_json(&v["account"]).unwrap();
    let c: Vec<Field> = account.notes.iter().map(|n| n.commitment).collect();
    let nullifier_of_1 = account.notes[1]
        .note
        .nullifier_hash(k.nullifying_key())
        .unwrap();

    // Chain: notes 0, 1 and 2 exist; note 1 (exported PENDING) was spent
    // since; note 2 (exported SPENT) was never spent; 3..5 never existed.
    let (_logs, _tree, activity) = anchored([
        ev(10, transact(vec![c[0]], vec![Field::from(900u64)])),
        ev(11, transact(vec![c[1], c[2]], vec![Field::from(901u64)])),
        ev(12, transact(vec![Field::from(77u64)], vec![nullifier_of_1])),
    ]);
    let mut records: Vec<NoteRecord> = Vec::new();
    let waiting = admit(&mut records, &account.notes, &k, o, &activity).unwrap();
    assert_eq!(
        waiting.iter().map(|n| n.commitment).collect::<Vec<_>>(),
        &c[3..]
    );
    assert_eq!(
        records.iter().map(|r| r.commitment).collect::<Vec<_>>(),
        &c[..3]
    );
    for r in &records {
        assert_eq!(r.status, NoteStatus::Pending);
        assert_eq!(r.note.commitment().unwrap(), r.commitment);
        assert_eq!(
            r.nullifier,
            r.note.nullifier_hash(k.nullifying_key()).unwrap()
        );
    }
    assert_eq!(records[0].inserted.meta.position.block, 10);
    assert_eq!(records[1].spent.unwrap().meta.position.block, 12);
    assert!(
        records[2].spent.is_none(),
        "the file's SPENT claim is not a spend"
    );
    assert_eq!(records[2].inserted.timestamp, 1_797_000_000 + 11 * 12);

    // again: nothing is duplicated; a later scan admits the rest
    assert_eq!(
        admit(&mut records, &account.notes, &k, o, &activity)
            .unwrap()
            .len(),
        3
    );
    assert_eq!(records.len(), 3);
    let (_logs, _tree, later) =
        anchored([ev(20, transact(c[3..].to_vec(), vec![Field::from(902u64)]))]);
    assert!(admit(&mut records, &waiting, &k, o, &later)
        .unwrap()
        .is_empty());
    assert_eq!(records.len(), 6);

    // notes of another owner, or not owned, are never admitted
    let mut foreign = account.notes[0];
    foreign.is_owned = false;
    let mut none = Vec::new();
    assert!(admit(&mut none, &[foreign], &k, o, &activity)
        .unwrap()
        .is_empty());
    assert!(
        admit(&mut none, &account.notes, &k, Address([1; 20]), &activity)
            .unwrap()
            .is_empty()
    );
    assert!(none.is_empty());

    // and a record exports back to what was imported (status aside)
    let exported = AccountExport::new(o, 11155111, &records, 20, &[]);
    assert_eq!(exported.notes.len(), 6);
    assert_eq!(exported.notes[1].spent_at_block, Some(12));
    assert_eq!(exported.notes[0].created_at, 1_797_000_000 + 10 * 12);
    let reread = AccountExport::from_json(&exported.to_json().unwrap()).unwrap();
    assert_eq!(reread, exported);
    assert_eq!(
        ExportedNote::from_record(&records[0]).note,
        account.notes[0].note
    );
    let _ = merge_discovered; // admitted notes are ordinary records from here on
}
