//! Batch withdrawal (`v2::flow::batch`) against the real SDK
//! (`@0xbow/privacy-pools-v2-sdk@1.0.2`, vectors from
//! `validation/differential-v2/flow-vectors/batch_sdk.ts`) and a live Sepolia
//! `relayBatch` receipt: the note partition, the fee split, the quote guard,
//! the request and relay bodies, the `relayBatch` calldata and the
//! `RelayedBatch` receipt check.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::path::Path;
use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::{Address as AlloyAddress, LogData, B256, U256};
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::{SolCall, SolEvent};
use privacy_pools::v2::abi::{self, IPrivacyPoolRelay};
use privacy_pools::v2::flow::batch::*;
use privacy_pools::v2::flow::relayer::{ProofJson, RelayerInfo};
use privacy_pools::v2::flow::transact::TransactKind;
use privacy_pools::v2::flow::{FlowError, FlowResult};
use privacy_pools::v2::{
    transact_context, CircuitInputs, Note, NoteData, OutputNote, PayoutRouting, SpendNote,
    TransactInput, TransactInputs, TransactParams,
};
use privacy_pools::{from_alloy_address, poseidon, Address, Field, Groth16Proof, MerkleProof};
use serde_json::Value;

// --- fixtures ----------------------------------------------------------------------

fn fixture(path: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v2/flow")
        .join(path);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    serde_json::from_str(&text).unwrap()
}

fn sdk() -> Value {
    fixture("batch/sdk_vectors.json")
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn addr(hex: &str) -> Address {
    Address::from_hex(hex).unwrap()
}

fn alloy(hex: &str) -> AlloyAddress {
    hex.parse().unwrap()
}

fn unhex(h: &str) -> Vec<u8> {
    hex::decode(h.trim_start_matches("0x")).unwrap()
}

/// A decimal or `0x` number.
fn u256(v: &Value) -> U256 {
    U256::from_str(s(v)).unwrap_or_else(|e| panic!("{v}: {e}"))
}

fn u128_of(v: &Value) -> u128 {
    u256(v).to::<u128>()
}

fn field(v: &Value) -> Field {
    Field::from_hex(s(v)).unwrap()
}

const DEST: &str = "0x3333333333333333333333333333333333333333";
const BOB: &str = "0x2222222222222222222222222222222222222222";
const RELAY: &str = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const SIGNER: &str = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const ETH: &str = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const USDC: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
/// The generator's pinned clock; its live quotes expire at `NOW + 60 s`.
const NOW: u64 = 1_794_409_376_000;
const MARGIN: u64 = 10_000;

fn info() -> RelayerInfo {
    RelayerInfo {
        url: "https://relayer.example".into(),
        chain_id: 11_155_111,
        signer: alloy(SIGNER),
        relay: alloy(RELAY),
    }
}

fn spend_notes(v: &Value) -> Vec<SpendNote> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|n| {
            let note = Note {
                owner: addr(s(&n["owner"])),
                secret: field(&n["secret"]),
                token: addr(s(&n["token"])),
                value: u128_of(&n["value"]),
                label: field(&n["label"]),
            };
            assert_eq!(note.commitment().unwrap(), field(&n["commitment"]));
            SpendNote {
                note,
                timestamp: 1_797_000_000,
            }
        })
        .collect()
}

fn quote_groups(v: &Value) -> Vec<BatchGroup> {
    full_withdraw_groups(&spend_notes(&v["quoteNotes"])).unwrap()
}

fn is_refusal(e: &FlowError) -> bool {
    matches!(e, FlowError::QuoteRejected(_) | FlowError::Invalid(_))
}

fn invalid_message(r: FlowResult<impl std::fmt::Debug>) -> String {
    match r {
        Err(FlowError::Invalid(m)) => m,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

/// Distinct, non-zero 48-byte draws.
fn entropy() -> impl FnMut() -> [u8; 48] {
    let mut k = 0u8;
    move || {
        k += 1;
        [k; 48]
    }
}

// --- fee split ---------------------------------------------------------------------

#[test]
fn the_fee_split_is_the_sdks() {
    let v = sdk();
    let cases = v["fees"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    let (mut fees, mut errors) = (0, 0);
    for c in cases {
        let terms = BatchFeeTerms {
            relay_cost: u256(&c["relayCost"]),
            fee_bps: u256(&c["feeBps"]),
            flat_fee: u256(&c["flatFee"]),
            max_relay_fee: u256(&c["maxRelayFee"]),
        };
        let amount_out = u128_of(&c["amountOut"]);
        let got = terms.item_fee(amount_out);
        match c.get("fee") {
            Some(fee) => {
                assert_eq!(got.unwrap(), u128_of(fee), "{c}");
                assert_eq!(terms.fees(&[amount_out, amount_out]).unwrap().len(), 2);
                fees += 1;
            }
            None => {
                assert!(
                    matches!(got, Err(FlowError::QuoteRejected(_))),
                    "{c}: {got:?}"
                );
                assert!(terms.fees(&[amount_out]).is_err());
                errors += 1;
            }
        }
    }
    assert_eq!((fees, errors), (16, 8));
}

// --- partition ---------------------------------------------------------------------

#[test]
fn the_partition_is_the_sdks() {
    let v = sdk();
    assert_eq!(v["maxBatch"].as_u64().unwrap() as usize, MAX_BATCH);
    let cases = v["groups"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    let (mut ok, mut too_large, mut empty) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let notes = spend_notes(&c["notes"]);
        let mut reversed = notes.clone();
        reversed.reverse();
        let got = full_withdraw_groups(&notes);
        // The order of the candidates does not matter.
        assert_eq!(
            format!("{got:?}"),
            format!("{:?}", full_withdraw_groups(&reversed))
        );
        let Some(expected) = c.get("groups") else {
            assert!(matches!(got, Err(FlowError::Invalid(_))), "{name}");
            empty += 1;
            continue;
        };
        let expected = expected.as_array().unwrap();
        if c["tooLarge"].as_bool().unwrap() {
            assert!(
                matches!(got, Err(FlowError::BatchTooLarge { groups, max })
                    if groups == expected.len() && max == MAX_BATCH),
                "{name}: {got:?}"
            );
            too_large += 1;
            continue;
        }
        let got = got.unwrap();
        assert_eq!(got.len(), expected.len(), "{name}");
        for (g, e) in got.iter().zip(expected) {
            assert_eq!(g.label, field(&e["label"]), "{name}");
            assert_eq!(g.amount_out, u128_of(&e["amountOut"]), "{name}");
            let commitments: Vec<Field> = g
                .inputs
                .iter()
                .map(|i| i.note.commitment().unwrap())
                .collect();
            let wanted: Vec<Field> = e["inputCommitments"]
                .as_array()
                .unwrap()
                .iter()
                .map(field)
                .collect();
            assert_eq!(commitments, wanted, "{name}");
            assert!(g.inputs.iter().all(|i| i.note.value > 0));
        }
        ok += 1;
    }
    assert_eq!((ok, too_large, empty), (4, 2, 2));
}

#[test]
fn the_partition_refuses_mixed_or_repeated_notes() {
    let v = sdk();
    let notes = spend_notes(&v["quoteNotes"]);
    let mut twice = notes.clone();
    twice.push(notes[3]);
    assert!(invalid_message(full_withdraw_groups(&twice)).contains("twice"));
    for change in [
        |n: &mut Note| n.token = Address::from_hex(USDC).unwrap(),
        |n: &mut Note| n.owner = Address::from_hex(BOB).unwrap(),
    ] {
        let mut mixed = notes.clone();
        change(&mut mixed[2].note);
        assert!(invalid_message(full_withdraw_groups(&mixed)).contains("one token and one owner"));
    }
    // A zero-value note of another token is left out before the check
    // (label QX is left with 5 notes: one group instead of two).
    let mut dust = notes.clone();
    dust[2].note.value = 0;
    dust[2].note.token = addr(USDC);
    assert_eq!(full_withdraw_groups(&dust).unwrap().len(), 2);
    let mut big = notes;
    big[0].note.value = u128::MAX;
    assert!(invalid_message(full_withdraw_groups(&big)).contains("2^128"));
}

// --- quotes ------------------------------------------------------------------------

#[test]
fn quotes_match_the_sdk_guard_and_kao_is_stricter_where_marked() {
    let v = sdk();
    let groups = quote_groups(&v);
    assert_eq!(groups.len(), 3);
    let cases = v["quotes"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    let (mut accepted, mut stricter, mut both) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let kao_accepts = s(&c["kao"]) == "accept";
        let sdk_accepts = s(&c["sdk"]) == "accept";
        assert!(sdk_accepts || !kao_accepts, "{name}");
        let intent = BatchIntent {
            token: addr(s(&c["token"])),
            recipient: addr(s(&c["recipient"])),
            user_max_fee: c.get("userMaxFee").map_or(u128::MAX, u128_of),
        };
        let cap = c.get("onchainMaxRelayFee").map(u128_of);
        let got = BatchQuote::parse(&serde_json::to_vec(&c["response"]).unwrap())
            .and_then(|q| validate_batch_quote(&q, &intent, &groups, &info(), cap, NOW, MARGIN));
        if !kao_accepts {
            let e = got.expect_err(name);
            assert!(is_refusal(&e), "{name}: {e:?}");
            if sdk_accepts {
                stricter += 1;
            } else {
                both += 1;
            }
            continue;
        }
        let binding = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let items = c["sdkItems"].as_array().unwrap();
        assert_eq!(items.len(), groups.len(), "{name}");
        for (i, (item, group)) in items.iter().zip(&groups).enumerate() {
            let tp = &item["transactParams"];
            assert_eq!(
                binding.params[i].processor,
                addr(s(&tp["processor"])),
                "{name}"
            );
            assert_eq!(binding.params[i].data, unhex(s(&tp["data"])), "{name}");
            assert_eq!(binding.fees[i], u128_of(&item["feeAmount"]), "{name}");
            assert_eq!(group.amount_out, u128_of(&item["amountOut"]), "{name}");
            assert_eq!(u128_of(&item["nativeGas"]), 0, "{name}");
            // The plan the SDK proves: `amount = amountOut − fee`, all inputs,
            // one change note of value 0.
            let plan = group.plan(binding.fees[i], &mut entropy()).unwrap();
            assert_eq!(plan.kind, TransactKind::Withdraw);
            assert_eq!(plan.amount, u128_of(&item["amount"]), "{name}");
            assert_eq!(plan.amount_out, group.amount_out, "{name}");
            assert_eq!(plan.fee, binding.fees[i], "{name}");
            assert_eq!(
                plan.inputs.len(),
                item["inputCommitments"].as_array().unwrap().len()
            );
            assert_eq!(plan.outputs.len(), 1, "{name}");
            assert_eq!(plan.change_notes()[0].value, 0, "{name}");
        }
        assert_eq!(binding.total_fee, u128_of(&c["sdkTotalFee"]), "{name}");
        assert_eq!(binding.total_fee, binding.fees.iter().sum::<u128>());
        assert_eq!(
            groups.iter().map(|g| g.amount_out).sum::<u128>(),
            u128_of(&c["sdkTotalAmountOut"])
        );
        accepted += 1;
    }
    assert_eq!((accepted, both, stricter), (9, 14, 11));
}

#[test]
fn quote_edges() {
    let v = sdk();
    let groups = quote_groups(&v);
    let q = BatchQuote::parse(&serde_json::to_vec(&v["quotes"][0]["response"]).unwrap()).unwrap();
    let intent = BatchIntent {
        token: addr(ETH),
        recipient: addr(DEST),
        user_max_fee: u128::MAX,
    };
    let ok = validate_batch_quote(&q, &intent, &groups, &info(), None, NOW, MARGIN).unwrap();
    assert_eq!(ok.fee_recipient, addr(SIGNER));
    assert_eq!(
        ok.fees,
        q.fee_commitment
            .terms()
            .fees(&[400_000, 5_000_013, 1_000_002])
            .unwrap()
    );
    // The on-chain cap: 0 and None skip it, the exact largest fee passes.
    let largest = *ok.fees.iter().max().unwrap();
    for cap in [Some(0), Some(largest), Some(u128::MAX)] {
        validate_batch_quote(&q, &intent, &groups, &info(), cap, NOW, MARGIN).unwrap();
    }
    assert!(validate_batch_quote(
        &q,
        &intent,
        &groups,
        &info(),
        Some(largest - 1),
        NOW,
        MARGIN
    )
    .is_err());
    // The user cap is on the total.
    let capped = |max| BatchIntent {
        user_max_fee: max,
        ..intent
    };
    validate_batch_quote(
        &q,
        &capped(ok.total_fee),
        &groups,
        &info(),
        None,
        NOW,
        MARGIN,
    )
    .unwrap();
    assert!(matches!(
        validate_batch_quote(
            &q,
            &capped(ok.total_fee - 1),
            &groups,
            &info(),
            None,
            NOW,
            MARGIN
        ),
        Err(FlowError::QuoteRejected(_))
    ));
    // Another partition than the one quoted: count or amounts.
    assert!(validate_batch_quote(&q, &intent, &groups[..2], &info(), None, NOW, MARGIN).is_err());
    let mut reordered = groups.clone();
    reordered.swap(0, 1);
    assert!(validate_batch_quote(&q, &intent, &reordered, &info(), None, NOW, MARGIN).is_err());
    assert!(invalid_message(validate_batch_quote(
        &q,
        &intent,
        &[],
        &info(),
        None,
        NOW,
        MARGIN
    ))
    .contains("at least one"));
    let eleven: Vec<BatchGroup> = groups.iter().cycle().take(11).cloned().collect();
    assert!(matches!(
        validate_batch_quote(&q, &intent, &eleven, &info(), None, NOW, MARGIN),
        Err(FlowError::BatchTooLarge {
            groups: 11,
            max: 10
        })
    ));
    assert!(matches!(
        batch_quote_request(&intent, &eleven),
        Err(FlowError::BatchTooLarge { .. })
    ));
    assert!(batch_quote_request(&intent, &[]).is_err());
    // A group's fee above its value cannot be planned.
    assert!(invalid_message(groups[0].plan(400_001, &mut entropy())).contains("exceeds"));
    assert_eq!(groups[0].plan(400_000, &mut entropy()).unwrap().amount, 0);
}

#[test]
fn routing_arrays_are_canonical() {
    let r = |fee: u128| PayoutRouting {
        recipient: addr(DEST),
        fee_recipient: addr(SIGNER),
        fee_amount: fee,
        native_gas: 0,
    };
    for n in 1..=MAX_BATCH {
        let routings: Vec<PayoutRouting> = (0..n as u128).map(r).collect();
        let data = encode_routings(&routings);
        assert_eq!(data.len(), 64 + 128 * n);
        assert_eq!(decode_routings(&data).unwrap(), routings);
    }
    let good = encode_routings(&[r(1), r(2)]);
    let refused = |data: &[u8]| matches!(decode_routings(data), Err(FlowError::QuoteRejected(_)));
    assert!(refused(&[]));
    assert!(refused(&good[..63]));
    assert!(refused(&good[..good.len() - 1]));
    assert!(refused(&[&good[..], &[0u8; 32]].concat()));
    assert!(refused(&encode_routings(&[])));
    assert!(refused(&encode_routings(
        &(0..11).map(r).collect::<Vec<_>>()
    )));
    let mut offset = good.clone();
    offset[31] = 64;
    assert!(refused(&offset));
    let mut count = good.clone();
    count[63] = 1;
    assert!(refused(&count));
    let mut huge = good.clone();
    huge[32] = 1;
    assert!(refused(&huge));
    let mut dirty = good.clone();
    dirty[64] = 1; // the first routing's recipient word
    assert!(refused(&dirty));
    let mut fee = good;
    fee[64 + 64] = 1; // a fee above 2^128
    assert!(refused(&fee));
}

// --- stub proofs -------------------------------------------------------------------

fn rnd(i: u64) -> Field {
    poseidon(&[Field::from(0xba7c_u64), Field::from(i)]).unwrap()
}

fn stub_merkle(root: Field) -> MerkleProof {
    MerkleProof {
        root,
        leaf: Field::ZERO,
        index: 0,
        siblings: vec![],
    }
}

/// The `TransactInputs` of an `n x m` transact with the given public
/// `amountOut`, `tokenIdOut` and `context`; its notes, keys and roots are
/// arbitrary (from `seed`) and never proven — the builders compare public
/// signals only.
fn planned(
    n: usize,
    m: usize,
    amount_out: u128,
    token: Address,
    context: Field,
    seed: u64,
) -> TransactInputs {
    TransactInputs {
        state_root: rnd(seed + 1),
        keystore_root: rnd(seed + 2),
        asp_root: rnd(seed + 3),
        amount_out,
        token_out: token,
        context,
        owner: addr(BOB),
        nullifying_key: rnd(seed + 4),
        revocable_key: rnd(seed + 5),
        keystore_proof: stub_merkle(rnd(seed + 2)),
        token,
        inputs: (0..n as u64)
            .map(|i| TransactInput {
                note_secret: rnd(seed + 10 + i),
                value: 1,
                label: rnd(seed + 6),
                timestamp: 1_760_000_000,
                state_proof: stub_merkle(rnd(seed + 1)),
                asp_proof: stub_merkle(rnd(seed + 3)),
            })
            .collect(),
        outputs: (0..m as u64)
            .map(|j| OutputNote {
                note_address_hash: rnd(seed + 20 + j),
                value: 1,
                label: rnd(seed + 6),
            })
            .collect(),
    }
}

fn signals_of(planned: &TransactInputs) -> Vec<Fr> {
    planned
        .public_signals()
        .unwrap()
        .iter()
        .map(|f| f.0)
        .collect()
}

fn stub_proof(planned: &TransactInputs) -> Groth16Proof {
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(Fq::from(1u8), Fq::from(2u8)),
            b: G2Affine::new_unchecked(
                Fq2::new(Fq::from(3u8), Fq::from(4u8)),
                Fq2::new(Fq::from(5u8), Fq::from(6u8)),
            ),
            c: G1Affine::new_unchecked(Fq::from(7u8), Fq::from(8u8)),
        },
        public_signals: signals_of(planned),
    }
}

/// A proof object with the given snarkjs coordinates (serialisation only).
fn proof_from_decimal(p: &Value, signals: &Value) -> Groth16Proof {
    let fq = |v: &Value| Fq::from_str(s(v)).unwrap();
    let g1 = |a: &Value| G1Affine::new_unchecked(fq(&a[0]), fq(&a[1]));
    let b = &p["pi_b"];
    Groth16Proof {
        proof: Proof {
            a: g1(&p["pi_a"]),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&b[0][0]), fq(&b[0][1])),
                Fq2::new(fq(&b[1][0]), fq(&b[1][1])),
            ),
            c: g1(&p["pi_c"]),
        },
        public_signals: signals
            .as_array()
            .unwrap()
            .iter()
            .map(|x| Fr::from_str(s(x)).unwrap())
            .collect(),
    }
}

fn note_data_of(v: &Value) -> Vec<NoteData> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|nd| NoteData {
            hint: unhex(s(&nd["hint"])).try_into().unwrap(),
            data: unhex(s(&nd["data"])),
        })
        .collect()
}

/// One item of the SDK's body / calldata vectors.
struct SdkItem {
    n: usize,
    m: usize,
    note_data: Vec<NoteData>,
    params: TransactParams,
    /// The SDK's proof, with its placeholder public signals.
    sdk_proof: Groth16Proof,
    /// A plan of the same shape, amount, token and context.
    proved: TransactInputs,
    /// The SDK's proof points with `proved`'s public signals.
    proof: Groth16Proof,
}

fn sdk_items(items: &Value) -> Vec<SdkItem> {
    items
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let (n, m) = (
                c["n"].as_u64().unwrap() as usize,
                c["m"].as_u64().unwrap() as usize,
            );
            let note_data = note_data_of(&c["noteData"]);
            let params = TransactParams {
                processor: addr(s(&c["transactParams"]["processor"])),
                data: unhex(s(&c["transactParams"]["data"])),
            };
            let sdk_proof = proof_from_decimal(&c["proof"], &c["publicSignals"]);
            let tail = |k: usize| Field::from(sdk_proof.public_signals[n + m + k]);
            let amount_out = u128_of(&c["amountOut"]);
            // The SDK's signals are what the builders recompute.
            assert_eq!(tail(3), Field::from(amount_out));
            assert_eq!(tail(4), addr(ETH).to_field());
            assert_eq!(tail(5), transact_context(&params, &note_data));
            let proved = planned(n, m, amount_out, addr(ETH), tail(5), 1_000 + 100 * i as u64);
            let proof = Groth16Proof {
                proof: sdk_proof.proof.clone(),
                public_signals: signals_of(&proved),
            };
            SdkItem {
                n,
                m,
                note_data,
                params,
                sdk_proof,
                proved,
                proof,
            }
        })
        .collect()
}

fn batch_items(items: &[SdkItem]) -> Vec<BatchItem<'_>> {
    items
        .iter()
        .map(|i| BatchItem {
            proof: &i.proof,
            note_data: &i.note_data,
            proved: &i.proved,
        })
        .collect()
}

// --- request and relay body --------------------------------------------------------

#[test]
fn the_quote_request_is_byte_identical_to_the_sdk() {
    let v = sdk();
    let intent = BatchIntent {
        token: addr(ETH),
        recipient: addr(DEST),
        user_max_fee: 0,
    };
    let request = batch_quote_request(&intent, &quote_groups(&v)).unwrap();
    assert_eq!(request.to_json(), s(&v["request"]["json"]));
    assert_eq!(info().batch_quote_url(), s(&v["request"]["url"]));
    assert!(request.commit && !request.extra_gas);
}

fn spelled(p: &Groth16Proof) -> String {
    format!(
        "\"publicSignals\":{}",
        serde_json::to_string(&ProofJson::from_proof(p).public_signals).unwrap()
    )
}

/// The SDK's relay body through `batch_body`. The vector's nullifiers,
/// commitments and roots are placeholders with no preimage, so each item is
/// built for a plan of the same shape with the vector's `amountOut`,
/// `tokenIdOut` and `context`; the text must equal the SDK's with only each
/// `publicSignals` swapped for the plan's.
#[test]
fn the_relay_body_is_byte_identical_to_the_sdk() {
    let v = sdk();
    let c = &v["body"];
    let q = BatchQuote::parse(&serde_json::to_vec(&c["response"]).unwrap()).unwrap();
    let items = sdk_items(&c["items"]);
    assert_eq!(items.len(), 3);
    assert_eq!(
        items.iter().map(|i| (i.n, i.m)).collect::<Vec<_>>(),
        [(1, 1), (5, 1), (1, 1)]
    );
    // The items are bound to what the validated quote returns.
    let intent = BatchIntent {
        token: addr(ETH),
        recipient: addr(DEST),
        user_max_fee: u128::MAX,
    };
    let binding =
        validate_batch_quote(&q, &intent, &quote_groups(&v), &info(), None, NOW, MARGIN).unwrap();
    for (item, params) in items.iter().zip(&binding.params) {
        assert_eq!(&item.params, params);
    }
    let body = batch_body(&info(), &batch_items(&items), &q.fee_commitment, NOW).unwrap();
    let mut expected = s(&c["json"]).to_owned();
    for item in &items {
        assert_eq!(expected.matches(&spelled(&item.sdk_proof)).count(), 1);
        expected = expected.replace(&spelled(&item.sdk_proof), &spelled(&item.proof));
    }
    assert_eq!(body.to_json(), expected);
    assert_eq!(info().batch_relay_url(), s(&c["url"]));
    assert_eq!(body.to_value()["items"].as_array().unwrap().len(), 3);
}

#[test]
fn a_mis_bound_batch_is_never_built() {
    let v = sdk();
    let c = &v["body"];
    let q = BatchQuote::parse(&serde_json::to_vec(&c["response"]).unwrap()).unwrap();
    let fc = &q.fee_commitment;
    let items = sdk_items(&c["items"]);
    let all = batch_items(&items);
    let body = |items: &[BatchItem<'_>]| batch_body(&info(), items, fc, NOW);
    body(&all).unwrap();

    // Expired at relay time (the SDK rechecks too).
    assert!(matches!(
        batch_body(&info(), &all, fc, fc.expiration),
        Err(FlowError::QuoteRejected(_))
    ));
    // Not one item per routing.
    assert!(invalid_message(body(&all[..2])).contains("2 items for the commitment's 3 routings"));
    assert!(invalid_message(body(&[])).contains("at least one"));
    // Items in another order than the routings: amounts no longer match.
    let swapped = [all[1], all[0], all[2]];
    assert!(invalid_message(body(&swapped)).contains("not what routing 0 was quoted for"));
    // Items 0 and 2 would be interchangeable only if their routings were.
    let swapped = [all[2], all[1], all[0]];
    assert!(body(&swapped).is_err());
    // A proof that is not its plan's.
    let mut foreign = items[1].proof.clone();
    foreign.public_signals[0] += Fr::from(1u8);
    let mut with_foreign = all.clone();
    with_foreign[1].proof = &foreign;
    let m = invalid_message(body(&with_foreign));
    assert!(
        m.contains("batch item 1") && m.contains("nullifier 0"),
        "{m}"
    );
    // Other note data than the proof binds.
    let other = vec![NoteData {
        hint: [9; 32],
        data: vec![9; 196],
    }];
    let mut with_other = all.clone();
    with_other[2].note_data = &other;
    let m = invalid_message(body(&with_other));
    assert!(m.contains("batch item 2") && m.contains("context"), "{m}");
    // Bound to the signer instead of the relay.
    let swapped_info = RelayerInfo {
        relay: info().signer,
        signer: info().relay,
        ..info()
    };
    let m = invalid_message(batch_body(&swapped_info, &all, fc, NOW));
    assert!(m.contains("bound to the relayer's signer"), "{m}");
    // The same item twice: its routing is quoted for its amount, but the
    // nullifiers repeat. Items 0 and 2 have different amounts, so build a
    // commitment that quotes item 0 twice.
    let r = fc.routings().unwrap();
    let mut twice = fc.clone();
    twice.data = serde_json::from_value(Value::String(format!(
        "0x{}",
        hex::encode(encode_routings(&[r[0], r[0]]))
    )))
    .unwrap();
    let m = invalid_message(batch_body(&info(), &[all[0], all[0]], &twice, NOW));
    assert!(m.contains("batch item 1") && m.contains("repeats"), "{m}");
}

// --- calldata ----------------------------------------------------------------------

#[test]
fn relay_batch_calldata_is_byte_identical_to_the_sdk() {
    let v = sdk();
    let c = &v["calldata"];
    let items = sdk_items(&c["items"]);
    let calls: Vec<abi::RelayBatchItem<'_>> = items
        .iter()
        .map(|i| abi::RelayBatchItem {
            proof: &i.sdk_proof,
            inputs: i.n as u8,
            outputs: i.m as u8,
            params: &i.params,
            note_data: &i.note_data,
        })
        .collect();
    let data = abi::relay_batch_calldata(&calls).unwrap();
    assert_eq!(format!("0x{}", hex::encode(&data)), s(&c["tx"]["data"]));
    assert_eq!(alloy(RELAY), alloy(s(&c["tx"]["to"])));
    assert_eq!(s(&c["tx"]["value"]), "0x0");

    // The transaction builder encodes the same call for the planned proofs.
    let params: Vec<TransactParams> = items.iter().map(|i| i.params.clone()).collect();
    let tx = relay_batch_tx(alloy(RELAY), &batch_items(&items), &params, addr(ETH)).unwrap();
    let planned_calls: Vec<abi::RelayBatchItem<'_>> = calls
        .iter()
        .zip(&items)
        .map(|(c, i)| abi::RelayBatchItem {
            proof: &i.proof,
            ..*c
        })
        .collect();
    assert_eq!(tx.data, abi::relay_batch_calldata(&planned_calls).unwrap());
    assert_eq!(tx.to, alloy(RELAY));
    assert_eq!(tx.value, U256::ZERO);
    let decoded = IPrivacyPoolRelay::relayBatchCall::abi_decode(&tx.data).unwrap();
    assert_eq!(decoded._proofs.len(), 3);
    assert_eq!(decoded._noteData.len(), 3);
}

/// A self-submitted batch of `amounts`, each item a `1x1` bound to
/// `params(i)`: (note data, params, plans, proofs).
type SelfBatch = (
    Vec<Vec<NoteData>>,
    Vec<TransactParams>,
    Vec<TransactInputs>,
    Vec<Groth16Proof>,
);

fn self_batch(amounts: &[u128], params: impl Fn(usize) -> TransactParams) -> SelfBatch {
    let mut out: SelfBatch = Default::default();
    for (i, &amount_out) in amounts.iter().enumerate() {
        let nd = vec![NoteData {
            hint: [i as u8 + 1; 32],
            data: vec![i as u8 + 7; 196],
        }];
        let p = params(i);
        let proved = planned(
            1,
            1,
            amount_out,
            addr(ETH),
            transact_context(&p, &nd),
            5_000 + 100 * i as u64,
        );
        out.3.push(stub_proof(&proved));
        out.0.push(nd);
        out.1.push(p);
        out.2.push(proved);
    }
    out
}

fn items_of(b: &SelfBatch) -> Vec<BatchItem<'_>> {
    (0..b.0.len())
        .map(|i| BatchItem {
            proof: &b.3[i],
            note_data: &b.0[i],
            proved: &b.2[i],
        })
        .collect()
}

#[test]
fn the_self_submitted_binding_is_the_sdks() {
    let v = sdk();
    let c = &v["selfSubmit"];
    let params = self_batch_params(alloy(s(&c["relay"])), addr(s(&c["recipient"])));
    let groups = quote_groups(&v);
    let items = c["items"].as_array().unwrap();
    assert_eq!(items.len(), groups.len());
    for (item, group) in items.iter().zip(&groups) {
        let tp = &item["transactParams"];
        assert_eq!(params.processor, addr(s(&tp["processor"])));
        assert_eq!(params.data, unhex(s(&tp["data"])));
        assert_eq!(u128_of(&item["feeAmount"]), 0);
        assert_eq!(u128_of(&item["nativeGas"]), 0);
        assert_eq!(u128_of(&item["amount"]), group.amount_out);
        assert_eq!(u128_of(&item["amountOut"]), group.amount_out);
        let plan = group.plan(0, &mut entropy()).unwrap();
        assert_eq!((plan.amount, plan.fee), (group.amount_out, 0));
    }
    assert_eq!(
        PayoutRouting::decode_strict(&params.data).unwrap(),
        PayoutRouting {
            recipient: addr(DEST),
            fee_recipient: Address::ZERO,
            fee_amount: 0,
            native_gas: 0,
        }
    );

    // The whole batch as a transaction.
    let amounts: Vec<u128> = groups.iter().map(|g| g.amount_out).collect();
    let b = self_batch(&amounts, |_| params.clone());
    let tx = relay_batch_tx(alloy(RELAY), &items_of(&b), &b.1, addr(ETH)).unwrap();
    assert_eq!((tx.to, tx.value), (alloy(RELAY), U256::ZERO));
    let call = IPrivacyPoolRelay::relayBatchCall::abi_decode(&tx.data).unwrap();
    for (i, p) in call._transactParams.iter().enumerate() {
        assert_eq!(p.processor, alloy(RELAY));
        assert_eq!(p.data[..], params.data[..]);
        assert_eq!(call._proofs[i].pubSignals[5][0], U256::from(amounts[i]));
    }
}

#[test]
fn a_batch_that_would_revert_is_not_sent() {
    let relay = alloy(RELAY);
    let to = |recipient: &str, fee_recipient: &str, fee: u128, gas: u128| TransactParams {
        processor: from_alloy_address(relay),
        data: PayoutRouting {
            recipient: addr(recipient),
            fee_recipient: addr(fee_recipient),
            fee_amount: fee,
            native_gas: gas,
        }
        .encode(),
    };
    let zero = "0x0000000000000000000000000000000000000000";
    let send = |b: &SelfBatch| relay_batch_tx(relay, &items_of(b), &b.1, addr(ETH));

    // Fees and gas top-ups are allowed (anyone may submit a relayer's batch):
    // the value is the total native gas.
    let b = self_batch(&[10, 20, 30], |i| to(DEST, SIGNER, i as u128, 5));
    assert_eq!(send(&b).unwrap().value, U256::from(15));
    // A fee equal to the item's value is the contract's limit.
    send(&self_batch(&[10], |_| to(DEST, SIGNER, 10, 0))).unwrap();
    let m = invalid_message(send(&self_batch(&[10, 10], |i| {
        to(DEST, SIGNER, 10 + i as u128, 0)
    })));
    assert!(
        m.contains("batch item 1") && m.contains("exceeds its amountOut"),
        "{m}"
    );

    let m = invalid_message(send(&self_batch(&[10, 10], |i| {
        to(if i == 0 { DEST } else { BOB }, zero, 0, 0)
    })));
    assert!(m.contains("differs from item 0's"), "{m}");
    let m = invalid_message(send(&self_batch(&[10, 10], |i| {
        to(DEST, if i == 0 { zero } else { BOB }, 0, 0)
    })));
    assert!(m.contains("differs from item 0's"), "{m}");
    let m = invalid_message(send(&self_batch(&[10], |_| to(zero, zero, 0, 0))));
    assert!(m.contains("zero address"), "{m}");
    let m = invalid_message(send(&self_batch(&[10, 0], |_| to(DEST, zero, 0, 0))));
    assert!(
        m.contains("batch item 1") && m.contains("amountOut is 0"),
        "{m}"
    );

    // Counts.
    assert!(
        invalid_message(send(&self_batch(&[], |_| to(DEST, zero, 0, 0)))).contains("at least one")
    );
    assert!(matches!(
        send(&self_batch(&[1; 11], |_| to(DEST, zero, 0, 0))),
        Err(FlowError::BatchTooLarge {
            groups: 11,
            max: 10
        })
    ));
    send(&self_batch(&[1; 10], |_| to(DEST, zero, 0, 0))).unwrap();
    let b = self_batch(&[10, 20], |_| to(DEST, zero, 0, 0));
    assert!(
        invalid_message(relay_batch_tx(relay, &items_of(&b), &b.1[..1], addr(ETH)))
            .contains("1 routings for 2 items")
    );

    // Another processor, another token, another relay, a repeated item.
    let mut other = self_batch(&[10, 20], |_| to(DEST, zero, 0, 0));
    other.1[1].processor = addr(BOB);
    assert!(invalid_message(send(&other)).contains("its processor is not the relay"));
    let m = invalid_message(relay_batch_tx(relay, &items_of(&b), &b.1, addr(USDC)));
    assert!(m.contains("tokenIdOut"), "{m}");
    assert!(relay_batch_tx(alloy(BOB), &items_of(&b), &b.1, addr(ETH)).is_err());
    assert!(relay_batch_tx(AlloyAddress::ZERO, &items_of(&b), &b.1, addr(ETH)).is_err());
    let items = items_of(&b);
    let m = invalid_message(relay_batch_tx(
        relay,
        &[items[0], items[0]],
        &[b.1[0].clone(), b.1[0].clone()],
        addr(ETH),
    ));
    assert!(m.contains("repeats"), "{m}");
    // A proof made for other params.
    let mut rebound = self_batch(&[10, 20], |_| to(DEST, zero, 0, 0));
    rebound.1[0] = to(DEST, zero, 0, 0);
    rebound.1[1] = to(DEST, zero, 1, 0);
    let m = invalid_message(send(&rebound));
    assert!(m.contains("batch item 1") && m.contains("context"), "{m}");
}

// --- receipt -----------------------------------------------------------------------

fn batch_log(relay: AlloyAddress, e: IPrivacyPoolRelay::RelayedBatch) -> Log {
    Log {
        inner: privacy_pools::alloy::primitives::Log {
            address: relay,
            data: LogData::new_unchecked(
                vec![
                    IPrivacyPoolRelay::RelayedBatch::SIGNATURE_HASH,
                    e._asset.into_word(),
                    e._recipient.into_word(),
                    e._feeRecipient.into_word(),
                ],
                e.encode_data().into(),
            ),
        },
        block_number: Some(7),
        log_index: Some(3),
        transaction_hash: Some(B256::repeat_byte(0xaa)),
        ..Default::default()
    }
}

#[test]
fn the_receipt_must_carry_the_batchs_payout() {
    let relay = alloy(RELAY);
    let params: Vec<TransactParams> = [7u128, 9, 11]
        .iter()
        .map(|&fee| TransactParams {
            processor: from_alloy_address(relay),
            data: PayoutRouting {
                recipient: addr(DEST),
                fee_recipient: addr(SIGNER),
                fee_amount: fee,
                native_gas: 0,
            }
            .encode(),
        })
        .collect();
    let amounts = [100u128, 200, 300];
    let event = || IPrivacyPoolRelay::RelayedBatch {
        _asset: alloy(ETH),
        _recipient: alloy(DEST),
        _recipientAmount: U256::from(600 - 27),
        _feeRecipient: alloy(SIGNER),
        _fee: U256::from(27),
        _gasFunding: U256::ZERO,
        _count: U256::from(3),
    };
    let verify = |logs: &[Log]| verify_relayed_batch(logs, &params, &amounts, addr(ETH));
    let good = batch_log(relay, event());
    let e = verify(std::slice::from_ref(&good)).unwrap();
    assert_eq!(e.recipient_amount, U256::from(573));
    assert_eq!(e.count, U256::from(3));
    assert_eq!(e.meta.unwrap().position.block, 7);
    assert_eq!(decode_relay_batch_log(&good, alloy(BOB)).unwrap(), None);

    // None, two, removed, or from another contract.
    assert!(invalid_message(verify(&[])).contains("0 RelayedBatch logs"));
    assert!(invalid_message(verify(&[good.clone(), good.clone()])).contains("2 RelayedBatch"));
    let mut removed = good.clone();
    removed.removed = true;
    assert!(verify(&[removed]).is_err());
    assert!(verify(&[batch_log(alloy(BOB), event())]).is_err());

    // Every field.
    type Change = fn(&mut IPrivacyPoolRelay::RelayedBatch);
    let changes: [(&str, Change); 7] = [
        ("asset", |e| e._asset = USDC.parse().unwrap()),
        ("recipient", |e| e._recipient = BOB.parse().unwrap()),
        ("recipientAmount", |e| e._recipientAmount = U256::from(572)),
        ("feeRecipient", |e| e._feeRecipient = BOB.parse().unwrap()),
        ("fee", |e| e._fee = U256::from(28)),
        ("gasFunding", |e| e._gasFunding = U256::from(1)),
        ("count", |e| e._count = U256::from(2)),
    ];
    for (what, change) in changes {
        let mut e = event();
        change(&mut e);
        let m = invalid_message(verify(&[batch_log(relay, e)]));
        assert!(
            m.contains(&format!("RelayedBatch {what} is")),
            "{what}: {m}"
        );
    }

    // A zero fee recipient in the routings means the submitter: any is fine.
    let open: Vec<TransactParams> = params
        .iter()
        .map(|p| {
            let mut r = PayoutRouting::decode_strict(&p.data).unwrap();
            r.fee_recipient = Address::ZERO;
            TransactParams {
                data: r.encode(),
                ..p.clone()
            }
        })
        .collect();
    let mut by_bob = event();
    by_bob._feeRecipient = alloy(BOB);
    verify_relayed_batch(&[batch_log(relay, by_bob)], &open, &amounts, addr(ETH)).unwrap();

    // Inconsistent arguments.
    assert!(verify_relayed_batch(
        std::slice::from_ref(&good),
        &params,
        &amounts[..2],
        addr(ETH)
    )
    .is_err());
    assert!(verify_relayed_batch(std::slice::from_ref(&good), &[], &[], addr(ETH)).is_err());
    assert!(verify_relayed_batch(&[good], &params, &[100, 200, 10], addr(ETH)).is_err());
}

/// A live Sepolia `relayBatch` (3 items, tx `0x245e23…`): its calldata decodes
/// as `relayBatch`, its routings pass the batch rules, and its receipt
/// carries the payout they add up to.
#[test]
fn a_live_relayed_batch_passes_the_receipt_check() {
    let v = fixture("relayer/sepolia_relays.json");
    let tx = &v["txs"]["relayed_batch"];
    let relay = alloy(s(&tx["to"]));
    let call = IPrivacyPoolRelay::relayBatchCall::abi_decode(&unhex(s(&tx["input"]))).unwrap();
    assert_eq!(call._proofs.len(), 3);
    let params: Vec<TransactParams> = call
        ._transactParams
        .iter()
        .map(|p| TransactParams {
            processor: from_alloy_address(p.processor),
            data: p.data.to_vec(),
        })
        .collect();
    let amounts: Vec<u128> = call
        ._proofs
        .iter()
        .map(|p| p.pubSignals[5][0].to::<u128>())
        .collect();
    let token =
        Address(AlloyAddress::from_word(call._proofs[0].pubSignals[6][0].into()).into_array());
    assert_eq!(token, addr(ETH));
    let logs: Vec<Log> = serde_json::from_value(tx["logs"].clone()).unwrap();
    let e = verify_relayed_batch(&logs, &params, &amounts, token).unwrap();
    assert_eq!(e.relay, relay);
    assert_eq!(e.count, U256::from(3));
    assert_eq!(e.gas_funding, U256::ZERO);
    let routings: Vec<PayoutRouting> = params
        .iter()
        .map(|p| PayoutRouting::decode_strict(&p.data).unwrap())
        .collect();
    assert_eq!(
        e.fee,
        U256::from(routings.iter().map(|r| r.fee_amount).sum::<u128>())
    );
    assert_eq!(
        e.recipient_amount + e.fee,
        U256::from(amounts.iter().sum::<u128>())
    );
    // The live relayer's routings are a canonical array, as a quote carries them.
    assert_eq!(
        decode_routings(&encode_routings(&routings)).unwrap(),
        routings
    );
    // One amount off and the payout no longer adds up.
    let mut off = amounts.clone();
    off[1] += 1;
    assert!(verify_relayed_batch(&logs, &params, &off, token).is_err());
}
