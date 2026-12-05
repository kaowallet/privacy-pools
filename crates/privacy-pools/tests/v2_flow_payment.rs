//! `v2::flow::payment` against `@0xbow/privacy-pools-v2-sdk@1.0.2`.
//!
//! `fixtures/v2/flow/payment/sdk_vectors.json` comes from the SDK's real
//! `PaymentRequestService` and `NoteDiscoveryService.scanPaymentRequests`
//! with pinned randomness and clock
//! (`validation/differential-v2/flow-vectors/payment_sdk.ts`): request
//! generation, the shared and stored JSON, the scan over genuine and hostile
//! `Note` logs, and the fulfilment / retirement bookkeeping.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use privacy_pools::v2::flow::notes::merge_discovered;
use privacy_pools::v2::flow::payment::{
    apply_payments, discover_payments, generate, retire_expired, scannable, tag_of, PaymentEntropy,
    PaymentRequest, PaymentRequestRecord, PaymentRequestStatus, DEFAULT_REQUEST_EXPIRY_MS,
    DEFAULT_SLOTS, MAX_SLOTS, SCAN_EXPIRY_GRACE_MS,
};
use privacy_pools::v2::flow::transact::{Delivery, RecipientSlots};
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{
    ChainEvent, Event, Keys, LogMeta, LogPosition, NotePayload, SealEntropy, ValueWidth,
    NATIVE_ASSET,
};
use privacy_pools::{Address, Field};
use serde_json::{json, Value};
use v2_common::anchored;

const VECTORS: &str = include_str!("fixtures/v2/flow/payment/sdk_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(s(v).trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn fe(v: &Value) -> Field {
    Field::from_bytes_be(&bytes::<32>(v))
}

fn owner(v: &Value) -> Address {
    Address::from_hex(s(&v["owner"])).unwrap()
}

fn keys(v: &Value) -> Keys {
    let sig = hex::decode(s(&v["signature"]).trim_start_matches("0x")).unwrap();
    Keys::from_signature(&sig, owner(v), 0).unwrap()
}

/// Compare two JSON values, treating strings that are addresses
/// case-insensitively (the SDK echoes the caller's spelling of `tokenId`).
fn same_json(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) if x.len() == 42 => x.eq_ignore_ascii_case(y),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same_json(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, p)| y.get(k).is_some_and(|q| same_json(p, q)))
        }
        _ => a == b,
    }
}

/// The record the SDK made for generate case `name`, rebuilt by `generate`.
fn made(v: &Value, name: &str) -> PaymentRequestRecord {
    let case = v["generate"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap();
    let draws: Vec<[u8; 48]> = case["draws"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    generate(
        &keys(v),
        owner(v),
        s(&case["amount"]).parse().unwrap(),
        Address::from_hex(s(&case["token"])).unwrap(),
        &PaymentEntropy {
            payment_id: draws[0],
            slots: draws[1..].to_vec(),
        },
        case["nowMs"].as_u64().unwrap(),
        case["expiryMs"]
            .as_u64()
            .unwrap_or(DEFAULT_REQUEST_EXPIRY_MS),
    )
    .unwrap()
}

#[test]
fn constants_match_the_sdk() {
    let v = vectors();
    assert_eq!(v["defaultExpiryMs"], DEFAULT_REQUEST_EXPIRY_MS);
    assert_eq!(v["scanExpiryGraceMs"], SCAN_EXPIRY_GRACE_MS);
    assert_eq!(DEFAULT_SLOTS, 5);
    assert_eq!(
        hex::encode(keys(&v).viewing_private_key()),
        s(&v["viewingPrivateKey"]).trim_start_matches("0x")
    );
}

#[test]
fn generate_matches_the_sdk() {
    let v = vectors();
    let k = keys(&v);
    for case in v["generate"].as_array().unwrap() {
        let name = s(&case["name"]);
        let record = made(&v, name);
        let slots = case["slots"].as_u64().map_or(DEFAULT_SLOTS, |n| n as usize);
        assert_eq!(record.request.note_address_hashes.len(), slots, "{name}");

        // the derived key pair
        let (private, public) = k.payment_request_key(owner(&v), record.request.payment_id);
        assert_eq!(private, bytes::<32>(&case["paymentPrivKey"]), "{name}");
        assert_eq!(public, record.request.payment_pub_key, "{name}");
        record.check_keys(&k).unwrap();

        // the shared request: same JSON, and it parses back
        let shared: Value = serde_json::from_str(&record.request.to_json()).unwrap();
        assert!(same_json(&shared, &case["request"]), "{name}: {shared}");
        if s(&case["token"]) == Address::from_hex(s(&case["token"])).unwrap().to_checksum() {
            assert_eq!(record.request.to_json(), s(&case["requestJson"]), "{name}");
        }
        assert_eq!(
            PaymentRequest::parse(s(&case["requestJson"])).unwrap(),
            record.request,
            "{name}"
        );
        assert_eq!(
            tag_of(record.request.payment_id).unwrap(),
            record.request.tag
        );

        // the stored record: same JSON, and it parses back
        assert!(
            same_json(&record.to_json(), &case["stored"]),
            "{name}: {}",
            record.to_json()
        );
        assert_eq!(
            PaymentRequestRecord::from_json(&case["stored"]).unwrap(),
            record,
            "{name}"
        );
    }
}

fn ev(block: u64, i: u64, event: Event) -> ChainEvent {
    let mut tx_hash = [0u8; 32];
    tx_hash[..8].copy_from_slice(&block.to_be_bytes());
    ChainEvent {
        meta: LogMeta {
            position: LogPosition {
                block,
                log_index: i,
            },
            tx_hash,
            block_timestamp: Some(1_797_000_000 + block * 12),
        },
        event,
    }
}

fn transact(commitment: Field, nullifier: u64) -> Event {
    Event::Transacted {
        commitments: vec![commitment],
        nullifiers: vec![Field::from(nullifier)],
        asset: Address([0; 20]),
        withdrawn: 0,
        caller: Address([7; 20]),
    }
}

/// The fixture's `Note` logs, one per block from 100, each with the transact
/// that inserts the commitment the SDK computed for it (if it found one).
fn scan_chain(v: &Value, with_commitments: bool) -> Vec<ChainEvent> {
    let found = v["scan"]["found"].as_array().unwrap();
    let mut events = Vec::new();
    let mut inserted = std::collections::HashSet::new();
    for (i, e) in v["scan"]["events"].as_array().unwrap().iter().enumerate() {
        let block = 100 + i as u64;
        events.push(ev(
            block,
            1,
            Event::Note {
                hint: bytes(&e["hint"]),
                data: hex::decode(s(&e["data"]).trim_start_matches("0x")).unwrap(),
            },
        ));
        let commitment = found
            .iter()
            .find(|f| f["event"] == i as u64)
            .map(|f| fe(&f["commitment"]));
        // a filler commitment keeps the chain shape when the SDK found nothing
        let commitment = commitment
            .filter(|c| with_commitments && inserted.insert(*c))
            .unwrap_or(Field::from(5_000 + i as u64));
        events.push(ev(block, 0, transact(commitment, 9_000 + i as u64)));
    }
    events
}

#[test]
fn scan_matches_the_sdk() {
    let v = vectors();
    let k = keys(&v);
    let records = [made(&v, "default-5-slots"), made(&v, "three-slots")];
    let (logs, _tree, activity) = anchored(scan_chain(&v, true));
    let found = discover_payments(&k, &records, &logs, &activity).unwrap();

    // The SDK's finds, minus a commitment it reports a second time (a replayed
    // announcement of the same note).
    let mut expected: Vec<&Value> = Vec::new();
    for f in v["scan"]["found"].as_array().unwrap() {
        if !expected.iter().any(|e| e["commitment"] == f["commitment"]) {
            expected.push(f);
        }
    }
    assert!(expected.len() >= 5 && expected.len() < v["scan"]["found"].as_array().unwrap().len());
    assert_eq!(found.len(), expected.len());
    for (got, want) in found.iter().zip(&expected) {
        let what = &v["scan"]["events"][want["event"].as_u64().unwrap() as usize]["what"];
        assert_eq!(got.payment_id, fe(&want["paymentId"]), "{what}");
        assert_eq!(got.found.commitment, fe(&want["commitment"]), "{what}");
        assert_eq!(got.found.note.secret, fe(&want["noteSecret"]), "{what}");
        assert_eq!(
            got.found.note.value.to_string(),
            s(&want["value"]),
            "{what}"
        );
        assert_eq!(
            got.found.note.token,
            Address::from_hex(s(&want["tokenId"])).unwrap(),
            "{what}"
        );
        assert_eq!(got.found.note.label, fe(&want["label"]), "{what}");
        assert_eq!(got.found.note.owner, owner(&v), "{what}");
        assert_eq!(got.found.note.commitment().unwrap(), got.found.commitment);
        assert_eq!(
            got.found.announced.position.block,
            100 + want["event"].as_u64().unwrap()
        );
        assert_eq!(
            got.found.inserted.meta.position.block,
            got.found.announced.position.block
        );
        assert!(got.found.spent.is_none());
    }

    // Only the first record given: the second request's notes are not found.
    let only_a = discover_payments(&k, &records[..1], &logs, &activity).unwrap();
    assert!(only_a
        .iter()
        .all(|p| p.payment_id == records[0].request.payment_id));
    assert_eq!(
        only_a.len(),
        found
            .iter()
            .filter(|p| p.payment_id == records[0].request.payment_id)
            .count()
    );
    assert!(only_a.len() < found.len());

    // Other keys derive other payment keys: nothing opens.
    let other = Keys::from_signature(
        &[0x11; 65][..64]
            .iter()
            .copied()
            .chain([27])
            .collect::<Vec<_>>(),
        owner(&v),
        0,
    )
    .unwrap();
    assert!(discover_payments(&other, &records, &logs, &activity)
        .unwrap()
        .is_empty());
    assert!(records[0].check_keys(&other).is_err());
}

#[test]
fn an_announcement_without_its_commitment_is_not_a_note() {
    let v = vectors();
    let records = [made(&v, "default-5-slots"), made(&v, "three-slots")];
    let (logs, _tree, activity) = anchored(scan_chain(&v, false));
    assert!(discover_payments(&keys(&v), &records, &logs, &activity)
        .unwrap()
        .is_empty());
}

#[test]
fn bookkeeping_matches_the_sdk() {
    let v = vectors();
    let mut record = made(&v, "default-5-slots");
    let fields = |x: &Value| -> Vec<Field> { x.as_array().unwrap().iter().map(fe).collect() };
    for step in v["fulfil"].as_array().unwrap() {
        let what = s(&step["what"]);
        if what == "archive" {
            record.archive();
            assert!(!record.is_scannable());
        } else {
            let before = record.consumed_slots.len();
            let consumed = record.mark_fulfilled(
                fe(&step["commitment"]),
                fe(&step["noteAddressHash"]),
                s(&step["value"]).parse().unwrap(),
            );
            assert_eq!(consumed, record.consumed_slots.len() > before, "{what}");
        }
        let after = &step["after"];
        assert_eq!(record.status.as_str(), s(&after["status"]), "{what}");
        assert_eq!(
            record.fulfilled_by,
            fields(&after["fulfilledByCommitments"]),
            "{what}"
        );
        assert_eq!(
            record.consumed_slots,
            fields(&after["consumedSlots"]),
            "{what}"
        );
    }
    assert_eq!(record.status, PaymentRequestStatus::Archived);
    assert_eq!(record.open_slots().count(), 2);
    // the bookkeeping survives the stored form
    assert_eq!(
        PaymentRequestRecord::from_json(&record.to_json()).unwrap(),
        record
    );
}

#[test]
fn retirement_matches_the_sdk() {
    let v = vectors();
    let mut records = vec![made(&v, "one-slot-usdc")];
    for step in v["retire"].as_array().unwrap() {
        let name = s(&step["name"]);
        retire_expired(&mut records, step["coveredThroughMs"].as_u64().unwrap());
        let want = (!step["scanRetiredAt"].is_null()).then(|| {
            u64::from_str_radix(s(&step["scanRetiredAt"]).trim_start_matches("0x"), 16).unwrap()
        });
        assert_eq!(records[0].scan_retired_at_ms, want, "{name}");
        assert_eq!(
            scannable(&records).len() == 1,
            step["scannable"].as_bool().unwrap(),
            "{name}"
        );
    }
    assert!(same_json(&records[0].to_json(), &v["storedAfter"]));
    assert_eq!(
        PaymentRequestRecord::from_json(&v["storedAfter"]).unwrap(),
        records[0]
    );

    // No deadline: never retired.
    let mut legacy = made(&v, "one-slot-usdc");
    legacy.request.expires_at_ms = None;
    assert!(!legacy.retire_if_covered(u64::MAX));
    assert!(legacy.is_scannable());
    assert!(!legacy
        .to_json()
        .as_object()
        .unwrap()
        .contains_key("expiresAt"));
    assert_eq!(
        PaymentRequestRecord::from_json(&legacy.to_json()).unwrap(),
        legacy
    );
}

#[test]
fn a_request_is_payable_through_its_deadline() {
    let v = vectors();
    let request = made(&v, "one-slot-usdc").request;
    let deadline = request.expires_at_ms.unwrap();
    request.check_payable(0).unwrap();
    request.check_payable(deadline).unwrap();
    match request.check_payable(deadline + 1) {
        Err(FlowError::PaymentRequestExpired {
            expires_at_ms,
            now_ms,
        }) => {
            assert_eq!((expires_at_ms, now_ms), (deadline, deadline + 1));
        }
        other => panic!("{other:?}"),
    }
    let forever = PaymentRequest {
        expires_at_ms: None,
        ..request.clone()
    };
    forever.check_payable(u64::MAX).unwrap();
    assert!(!forever.to_json().contains("expiresAt"));
    assert_eq!(PaymentRequest::parse(&forever.to_json()).unwrap(), forever);

    // what the sender plans with
    assert_eq!(
        request.recipient_slots(),
        RecipientSlots::Positional(request.note_address_hashes.clone())
    );
    assert_eq!(
        request.delivery(),
        Delivery::PaymentRequest {
            public_key: request.payment_pub_key,
            tag: request.tag
        }
    );
}

#[test]
fn parse_refuses_what_could_lose_a_payment() {
    let v = vectors();
    let good: Value = v["generate"][0]["request"].clone();
    PaymentRequest::from_json(&good).unwrap();
    let p = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
    let hash0 = good["noteAddressHashes"][0].clone();
    let cases: Vec<(&str, Value)> = vec![
        ("tag", json!("0x01")),
        ("tag", good["paymentId"].clone()),
        ("paymentId", json!(p)),
        ("paymentId", json!("0x0")),
        ("paymentId", json!("0x")),
        ("paymentId", json!("12")),
        ("paymentId", json!(12)),
        ("noteAddressHashes", json!([])),
        ("noteAddressHashes", json!([hash0, hash0])),
        ("noteAddressHashes", json!(["0x00"])),
        ("noteAddressHashes", json!([p])),
        ("noteAddressHashes", json!("0x01")),
        ("amount", json!(format!("0x1{}", "0".repeat(32)))),
        ("amount", json!("0xzz")),
        ("tokenId", json!("0x1234")),
        ("paymentPubKey", json!(format!("0x{}", "0".repeat(64)))),
        ("paymentPubKey", json!("0x01")),
        ("expiresAt", json!(format!("0x1{}", "0".repeat(16)))),
        ("expiresAt", Value::Null),
    ];
    for (key, value) in cases {
        let mut bad = good.clone();
        bad[key] = value.clone();
        assert!(
            matches!(PaymentRequest::from_json(&bad), Err(FlowError::Invalid(_))),
            "{key} = {value}"
        );
    }
    for key in [
        "paymentId",
        "noteAddressHashes",
        "amount",
        "tokenId",
        "tag",
        "paymentPubKey",
    ] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(PaymentRequest::from_json(&bad).is_err(), "missing {key}");
    }
    assert!(PaymentRequest::parse("not json").is_err());
    assert!(PaymentRequest::parse("[]").is_err());

    // Tolerated, as the SDK's schema does: unknown keys, unpadded and
    // upper-case hex, a lower-case token.
    let mut loose = good.clone();
    loose["memo"] = json!("thanks");
    loose["amount"] = json!("0x19");
    loose["tokenId"] = json!(s(&good["tokenId"]).to_lowercase());
    loose["paymentId"] = json!(format!("0x{}", s(&good["paymentId"])[2..].to_uppercase()));
    assert_eq!(
        PaymentRequest::from_json(&loose).unwrap(),
        PaymentRequest::from_json(&good).unwrap()
    );
}

#[test]
fn a_stored_record_must_hold_its_own_slots() {
    let v = vectors();
    let good = v["generate"][0]["stored"].clone();
    PaymentRequestRecord::from_json(&good).unwrap();
    let pairs = good["noteSecretsMap"].as_array().unwrap().clone();

    // the object form the SDK's codec also accepts
    let mut object = good.clone();
    object["noteSecretsMap"] = Value::Object(
        pairs
            .iter()
            .map(|p| (s(&p[0]).to_string(), p[1].clone()))
            .collect(),
    );
    assert_eq!(
        PaymentRequestRecord::from_json(&object).unwrap(),
        PaymentRequestRecord::from_json(&good).unwrap()
    );
    // older exports have no consumedSlots
    let mut old = good.clone();
    old.as_object_mut().unwrap().remove("consumedSlots");
    PaymentRequestRecord::from_json(&old).unwrap();

    let mut swapped = pairs.clone();
    let (a, b) = (swapped[0][1].clone(), swapped[1][1].clone());
    swapped[0][1] = b;
    swapped[1][1] = a;
    let mut short = pairs.clone();
    short.pop();
    let mut doubled = pairs.clone();
    doubled[1] = doubled[0].clone();
    let mut bad: Vec<(&str, Value)> = vec![
        ("noteSecretsMap", Value::Array(swapped)),
        ("noteSecretsMap", Value::Array(short)),
        ("noteSecretsMap", Value::Array(doubled)),
        ("noteSecretsMap", json!([[pairs[0][0]]])),
        ("noteSecretsMap", json!("0x01")),
        (
            "recipientAddress",
            json!("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"),
        ),
        ("status", json!("PAID")),
        ("createdAt", json!("soon")),
        ("fulfilledByCommitments", json!("0x01")),
    ];
    for (key, value) in bad.drain(..) {
        let mut record = good.clone();
        record[key] = value.clone();
        assert!(
            matches!(
                PaymentRequestRecord::from_json(&record),
                Err(FlowError::Invalid(_))
            ),
            "{key} = {value}"
        );
    }
    for key in [
        "noteSecretsMap",
        "recipientAddress",
        "status",
        "createdAt",
        "fulfilledByCommitments",
    ] {
        let mut record = good.clone();
        record.as_object_mut().unwrap().remove(key);
        assert!(
            PaymentRequestRecord::from_json(&record).is_err(),
            "missing {key}"
        );
    }
}

#[test]
fn generate_refuses_bad_entropy_and_sizes() {
    let v = vectors();
    let (k, o) = (keys(&v), owner(&v));
    let id = [1u8; 48];
    let slot = |b: u8| [b; 48];
    let go = |id: &[u8; 48], slots: &[[u8; 48]], now: u64, expiry: u64| {
        generate(
            &k,
            o,
            1,
            NATIVE_ASSET,
            &PaymentEntropy {
                payment_id: *id,
                slots: slots.to_vec(),
            },
            now,
            expiry,
        )
    };
    go(&id, &[slot(2)], 5, 10).unwrap();
    assert!(go(&id, &[], 5, 10).is_err());
    assert!(go(&id, &vec![slot(2); MAX_SLOTS + 1], 5, 10).is_err());
    assert!(go(&id, &[slot(2), slot(2)], 5, 10).is_err());
    assert!(go(&id, &[slot(1)], 5, 10).is_err());
    assert!(go(&[0; 48], &[slot(2)], 5, 10).is_err());
    assert!(go(&id, &[slot(0)], 5, 10).is_err());
    assert!(go(&id, &[slot(2)], 5, 0).is_err());
    assert!(go(&id, &[slot(2)], u64::MAX, 1).is_err());
    let many: Vec<[u8; 48]> = (0..MAX_SLOTS as u8).map(|i| slot(i + 2)).collect();
    assert_eq!(
        go(&id, &many, 5, 10)
            .unwrap()
            .request
            .note_address_hashes
            .len(),
        MAX_SLOTS
    );

    // Debug never shows a slot secret
    let record = go(&id, &[slot(2)], 5, 10).unwrap();
    let secret = record
        .slot_secret(record.request.note_address_hashes[0])
        .unwrap();
    let debug = format!("{record:?}");
    assert!(!debug.contains(&hex::encode(secret.to_bytes_be())));
    assert!(!debug.contains(&secret.to_decimal()));
}

/// Recipient makes a request, a sender parses it and announces two notes on
/// its slots, the recipient finds, stores and accounts for them.
#[test]
fn request_to_spendable_note_round_trip() {
    let v = vectors();
    let (k, o) = (keys(&v), owner(&v));
    let random: Vec<u8> = (1..=4u8).flat_map(|i| [i; 48]).collect();
    let entropy = PaymentEntropy::from_bytes(&random).unwrap();
    assert_eq!(entropy.slots.len(), 3);
    assert!(PaymentEntropy::from_bytes(&random[..48]).is_err());
    assert!(PaymentEntropy::from_bytes(&random[..100]).is_err());
    assert!(!format!("{entropy:?}").contains("1, 1"));
    let mut records = vec![generate(&k, o, 30, NATIVE_ASSET, &entropy, 1_000, 60_000).unwrap()];

    // sender side: only the shared JSON
    let request = PaymentRequest::parse(&records[0].request.to_json()).unwrap();
    request.check_payable(1_500).unwrap();
    let Delivery::PaymentRequest { public_key, tag } = request.delivery() else {
        unreachable!()
    };
    let mut events = Vec::new();
    let mut commitments = Vec::new();
    for (i, (hash, value)) in request
        .note_address_hashes
        .iter()
        .zip([20u128, 10])
        .enumerate()
    {
        let label = Field::from(700 + i as u64);
        let payload = NotePayload::Blind {
            note_address_hash: *hash,
            value,
            token: request.token,
            label,
        };
        let entropy = SealEntropy {
            ephemeral_secret: [0x40 + i as u8; 32],
            nonce: [0x50 + i as u8; 24],
            hint: tag,
        };
        let note_data = payload
            .seal(ValueWidth::Word, &public_key, &entropy)
            .unwrap();
        let output = privacy_pools::v2::OutputNote {
            note_address_hash: *hash,
            value,
            label,
        };
        let commitment = output.commitment(request.token).unwrap();
        commitments.push(commitment);
        events.push(ev(
            10 + i as u64,
            1,
            Event::Note {
                hint: note_data.hint,
                data: note_data.data,
            },
        ));
        events.push(ev(10 + i as u64, 0, transact(commitment, 800 + i as u64)));
    }

    // recipient side
    let (logs, _tree, activity) = anchored(events);
    let found = discover_payments(&k, scannable(&records), &logs, &activity).unwrap();
    assert_eq!(
        found.iter().map(|p| p.found.commitment).collect::<Vec<_>>(),
        commitments
    );
    let mut notes = Vec::new();
    let discovered: Vec<_> = found.iter().map(|p| p.found).collect();
    assert_eq!(merge_discovered(&mut notes, &discovered), 2);
    assert_eq!(notes.iter().map(|n| n.note.value).sum::<u128>(), 30);
    assert_eq!(
        notes[0].nullifier,
        notes[0].note.nullifier_hash(k.nullifying_key()).unwrap()
    );

    assert_eq!(apply_payments(&mut records, &found), 2);
    assert_eq!(records[0].status, PaymentRequestStatus::Fulfilled);
    assert_eq!(records[0].open_slots().count(), 1);
    // a second pass over the same scan changes nothing
    assert_eq!(apply_payments(&mut records, &found), 0);
    assert_eq!(merge_discovered(&mut notes, &discovered), 0);
    assert_eq!(records[0].fulfilled_by, commitments);
    // still scanned until archived or retired
    assert_eq!(scannable(&records).len(), 1);
    assert_eq!(
        retire_expired(&mut records, 61_000 + SCAN_EXPIRY_GRACE_MS),
        0
    );
    assert_eq!(
        retire_expired(&mut records, 61_001 + SCAN_EXPIRY_GRACE_MS),
        1
    );
    assert!(scannable(&records).is_empty());
}
