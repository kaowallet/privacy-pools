//! `v2::flow::transact`: input selection, the SDK planner port, note data,
//! binding, the transact transaction and the receipt check.
//!
//! Vectors (all in `fixtures/v2/flow/transact/`, each recording its source):
//! - `transact_selection.json` — 35 real-SDK prepare runs (V1): every output
//!   (order, value, label, hash, commitment, secret), the error classes, and
//!   the full SDK witness, which the plan must reproduce;
//! - `flows_vectors.json`, `withdraw_relay_adversarial.json` — the session
//!   flows (withdraw, relayed withdraw, transfers, batch items) and V10/V11;
//! - `planner_edges.json` — the planner edges E1–E9 + extensions
//!   (`validation/differential-v2/flow-vectors/transact_planner_edges.ts`);
//! - `sealed.json` — V3: the real SDK prepare paths with pinned randomness
//!   (`flow-vectors/transact_sealed.ts`): byte-equal `NoteData`, context and
//!   witness, and two `transact_1x1` cases proven and verified here with the
//!   bundled ceremony zkey;
//! - `sepolia_spends.json` — live receipts (relayed / self withdraw and
//!   transfer, a 3-item relay batch) for `verify_spend`.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use privacy_pools::alloy::primitives::{address, Address as AAddress, U256};
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::SolCall;
use privacy_pools::v2::abi::{IPoolVault, IPrivacyPoolRelay};
use privacy_pools::v2::flow::transact::{
    direct_params, max_single_spend, plan_transact, select_inputs, select_inputs_within,
    select_merge, transact_inputs, transact_note_data, transact_tx, verify_spend, Delivery,
    PlannedOutput, RecipientSlots, Role, TransactKind, TransactPlan, TRANSACT_NOTE_DATA_LEN,
};
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{
    self, note, open, transact_context, ChainEvent, Circuit, CircuitInputs, CircuitStore,
    Deployment, Event, Keys, LogMeta, LogPosition, Note, NoteData, NotePayload, SealEntropy,
    SpendNote, StateTree, Syncer, TransactInputs, TransactParams, NATIVE_ASSET,
};
use privacy_pools::{Address, Field, LeanImt};
use proptest::prelude::*;
use serde_json::Value;

const SELECTION: &str = include_str!("fixtures/v2/flow/transact/transact_selection.json");
const FLOWS: &str = include_str!("fixtures/v2/flow/transact/flows_vectors.json");
const ADVERSARIAL: &str = include_str!("fixtures/v2/flow/transact/withdraw_relay_adversarial.json");
const EDGES: &str = include_str!("fixtures/v2/flow/transact/planner_edges.json");
const SEALED: &str = include_str!("fixtures/v2/flow/transact/sealed.json");
const SPENDS: &str = include_str!("fixtures/v2/flow/transact/sepolia_spends.json");

const POOL: AAddress = address!("09b94d3127019298757A6ceeB7911922085f7C01");
const TOKEN: Address = Address([0x44; 20]);

// --- helpers ---------------------------------------------------------------------

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

/// A hex (`0x…`) or decimal field.
fn fe(v: &Value) -> Field {
    let t = s(v);
    if t.starts_with("0x") || t.starts_with("0X") {
        Field::from_hex(t).unwrap()
    } else {
        Field::from_decimal(t).unwrap()
    }
}

/// A hex or decimal integer below 2^128.
fn num(v: &Value) -> u128 {
    let t = s(v);
    match t.strip_prefix("0x") {
        Some(h) => u128::from_str_radix(h, 16).unwrap(),
        None => t.parse().unwrap(),
    }
}

fn addr(v: &Value) -> Address {
    Address::from_hex(s(v)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(s(v).trim_start_matches("0x")).unwrap()
}

fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}

/// 48 bytes of entropy that reduce to `f` (`secret_from_entropy`).
fn entropy_of(f: Field) -> [u8; 48] {
    let mut e = [0u8; 48];
    e[16..].copy_from_slice(&f.to_bytes_be());
    e
}

/// Entropy handed out in order; panics if the code draws more than listed.
fn queue48(items: Vec<[u8; 48]>) -> impl FnMut() -> [u8; 48] {
    let mut q: VecDeque<[u8; 48]> = items.into();
    move || {
        q.pop_front()
            .expect("plan_transact drew more secrets than expected")
    }
}

/// Distinct entropy per call; `count` tracks the draws.
fn counter48(start: u64) -> impl FnMut() -> [u8; 48] {
    let mut k = start;
    move || {
        k += 1;
        let mut e = [0x5au8; 48];
        e[40..].copy_from_slice(&k.to_be_bytes());
        e
    }
}

/// Distinct seal entropy per call (non-zero hints, never a test tag).
fn seals(start: u8) -> impl FnMut() -> SealEntropy {
    let mut k = start;
    move || {
        k = k.wrapping_add(1);
        let mut e = SealEntropy {
            ephemeral_secret: [0xe1; 32],
            nonce: [0x0b; 24],
            hint: [0x11; 32],
        };
        e.ephemeral_secret[0] = k;
        e.nonce[0] = k;
        e.hint[0] = k;
        e
    }
}

fn signer() -> Address {
    Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap()
}

fn recipient() -> Address {
    Address::from_hex("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap()
}

fn sender_keys() -> Keys {
    let sig = hex::decode(format!("{}1b", "ab".repeat(64))).unwrap();
    Keys::from_signature(&sig, signer(), 0).unwrap()
}

fn recipient_keys() -> Keys {
    let sig = hex::decode(format!("{}1c", "cd".repeat(64))).unwrap();
    Keys::from_signature(&sig, recipient(), 0).unwrap()
}

/// A note of `owner` with a distinct secret.
fn note_of(owner: Address, label: u64, value: u128, i: u64) -> SpendNote {
    SpendNote {
        note: Note {
            owner,
            secret: Field::from(10_000 + i),
            token: TOKEN,
            value,
            label: Field::from(label),
        },
        timestamp: 1_700_000_000 + i,
    }
}

fn notes(spec: &[(u64, u128)]) -> Vec<SpendNote> {
    spec.iter()
        .enumerate()
        .map(|(i, &(l, v))| note_of(signer(), l, v, i as u64))
        .collect()
}

fn state_tree(leaves: &[Field]) -> StateTree {
    let root = LeanImt::from_leaves(leaves).unwrap().root().unwrap();
    let mut tree = StateTree::new();
    tree.apply_leaves_inserted(leaves, root, 0).unwrap();
    tree
}

fn fields(v: &Value) -> Vec<Field> {
    v.as_array().unwrap().iter().map(fe).collect()
}

/// The chain state a wallet holds after a verified sync.
struct World {
    keys: Keys,
    owner: Address,
    state: StateTree,
    keystore: LeanImt,
    asp: LeanImt,
}

impl World {
    /// `notes` inserted, the owner registered, every label approved.
    fn new(notes: &[SpendNote]) -> Self {
        let keys = sender_keys();
        let owner = signer();
        let mut leaves = vec![Field::from(7u64), Field::from(8u64)];
        leaves.extend(
            notes
                .iter()
                .map(|s| s.note.commitment_leaf(s.timestamp).unwrap()),
        );
        let mut labels: Vec<Field> = Vec::new();
        for s in notes {
            if !labels.contains(&s.note.label) {
                labels.push(s.note.label);
            }
        }
        let mut asp = vec![Field::from(99u64)];
        asp.extend(labels.iter().map(|&l| note::asp_leaf(l).unwrap()));
        World {
            state: state_tree(&leaves),
            keystore: LeanImt::from_leaves(&[
                Field::from(5u64),
                keys.keystore_leaf(owner).unwrap(),
            ])
            .unwrap(),
            asp: LeanImt::from_leaves(&asp).unwrap(),
            keys,
            owner,
        }
    }
}

fn is_invalid<T: std::fmt::Debug>(r: Result<T, FlowError>, needle: &str) {
    match r {
        Err(FlowError::Invalid(m)) => assert!(
            m.contains(needle),
            "expected Invalid containing {needle:?}, got {m:?}"
        ),
        other => panic!("expected Invalid({needle:?}), got {other:?}"),
    }
}

/// The SDK witness normalized: every scalar a `Field`, arrays kept.
fn normalize(v: &Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.iter().map(normalize).collect()),
        Value::String(_) => Value::String(fe(v).to_decimal()),
        Value::Number(n) => Value::String(n.to_string()),
        other => other.clone(),
    }
}

fn assert_witness(inputs: &TransactInputs, sdk: &Value, what: &str) {
    let ours = inputs.to_input_value().unwrap();
    let ours = ours.as_object().unwrap();
    let sdk = sdk.as_object().unwrap();
    let keys_ours: HashSet<&String> = ours.keys().collect();
    let keys_sdk: HashSet<&String> = sdk.keys().collect();
    assert_eq!(keys_ours, keys_sdk, "{what}: witness keys");
    for (k, v) in sdk {
        assert_eq!(normalize(&ours[k]), normalize(v), "{what}: witness {k}");
    }
}

// --- V1: transact_selection.json (real SDK planner runs) ---------------------------

/// What a `transact_selection` case asks for, in Kao terms.
struct SelectionCase {
    kind: TransactKind,
    amount: u128,
    fee: u128,
    slots: RecipientSlots,
    delivery: Delivery,
    /// The SDK drew per-input recipient secrets up front (evm-address recipients).
    sdk_input_secrets: bool,
}

fn selection_case(d: &Value, c: &Value) -> SelectionCase {
    let input = &c["input"];
    let constants = &d["constants"];
    let labels = &d["conventions"]["labels"];
    let flow = s(&input["flow"]);
    let amount = num(&input["amount"]);
    let fee = input.get("feeAmount").map(num).unwrap_or(0);
    let recipient_vk = b32(&input["recipientViewingKeyOnChain"]);
    let default_recipient = addr(&constants["RECIPIENT"]);
    let withdraw = |amount, fee| SelectionCase {
        kind: TransactKind::Withdraw,
        amount,
        fee,
        slots: RecipientSlots::None,
        delivery: Delivery::OutOfBand,
        sdk_input_secrets: false,
    };
    match flow {
        "withdraw.prepareWithdraw" => withdraw(amount, fee),
        "core.prepareTransact (as relayWithdraw)"
        | "core.prepareTransact (as prepareSelfSubmitBatch item)" => withdraw(amount, fee),
        "core.prepareTransact (as relayTransfer, blind recipient)" => {
            let rc = c["result"]["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["role"] == "recipient")
                .unwrap();
            SelectionCase {
                kind: TransactKind::Transfer,
                amount,
                fee,
                slots: RecipientSlots::Positional(vec![fe(&rc["noteAddressHash"])]),
                delivery: Delivery::OutOfBand,
                sdk_input_secrets: false,
            }
        }
        "transfer.prepareColdStartTransfer" => SelectionCase {
            kind: TransactKind::Transfer,
            amount,
            fee,
            slots: RecipientSlots::Address {
                owner: addr(&input["recipientEvmAddress"]),
            },
            delivery: Delivery::OutOfBand,
            sdk_input_secrets: true,
        },
        "transfer.prepareTransfer" => {
            let r = input.get("recipient").cloned().unwrap_or(Value::Null);
            if let Some(by) = r.get("noteAddressHashByLabel") {
                let pairs = by
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(name, h)| (fe(&labels[name.as_str()]), fe(h)))
                    .collect();
                SelectionCase {
                    kind: TransactKind::Transfer,
                    amount,
                    fee,
                    slots: RecipientSlots::ByLabel(pairs),
                    delivery: Delivery::OutOfBand,
                    sdk_input_secrets: false,
                }
            } else if let Some(hashes) = r.get("noteAddressHashes") {
                SelectionCase {
                    kind: TransactKind::Transfer,
                    amount,
                    fee,
                    slots: RecipientSlots::Positional(fields(hashes)),
                    delivery: Delivery::PaymentRequest {
                        public_key: b32(&r["publicViewingKey"]),
                        tag: b32(&r["hint"]),
                    },
                    sdk_input_secrets: false,
                }
            } else {
                // {evmAddress} (recorded or the harness default RECIPIENT)
                let to = r.get("evmAddress").map(addr).unwrap_or(default_recipient);
                let oob = r.get("allowOutOfBandFallback") == Some(&Value::Bool(true));
                SelectionCase {
                    kind: TransactKind::Transfer,
                    amount,
                    fee,
                    slots: RecipientSlots::Address { owner: to },
                    delivery: if oob {
                        Delivery::OutOfBand
                    } else {
                        Delivery::Discoverable {
                            viewing_key: recipient_vk,
                        }
                    },
                    sdk_input_secrets: true,
                }
            }
        }
        other => panic!("unknown flow {other}"),
    }
}

fn selection_inputs(c: &Value) -> Vec<SpendNote> {
    let input = &c["input"];
    let owner = addr(&input["owner"]);
    let by_name: HashMap<&str, SpendNote> = input["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            let spend = SpendNote {
                note: Note {
                    owner,
                    secret: fe(&n["noteSecret"]),
                    token: addr(&n["tokenId"]),
                    value: num(&n["value"]),
                    label: fe(&n["labelField"]),
                },
                timestamp: num(&n["timestamp"]) as u64,
            };
            assert_eq!(spend.note.commitment().unwrap(), fe(&n["commitment"]));
            (s(&n["name"]), spend)
        })
        .collect();
    input["inputCommitments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| by_name[s(n)])
        .collect()
}

/// The expected outputs' secrets in Kao's draw order: per label group, the
/// change secret, then the recipient secret when that label gets one.
fn kao_draws(outputs: &[Value], address_slots: bool) -> Vec<[u8; 48]> {
    let mut q = Vec::new();
    for ch in outputs.iter().filter(|o| o["role"] == "change") {
        q.push(entropy_of(fe(&ch["noteSecret"])));
        if address_slots {
            if let Some(rc) = outputs
                .iter()
                .find(|o| o["role"] == "recipient" && fe(&o["labelField"]) == fe(&ch["labelField"]))
            {
                q.push(entropy_of(fe(&rc["noteSecret"])));
            }
        }
    }
    q
}

#[test]
fn selection_vectors_match_the_sdk_planner() {
    let d = json(SELECTION);
    let sender_vk = b32(&d["constants"]["SENDER_VK"]);
    let mut checked = 0;
    for c in d["transact"].as_array().unwrap() {
        let id = s(&c["id"]);
        let case = selection_case(&d, c);
        let inputs = selection_inputs(c);
        let result = &c["result"];
        let address_slots = matches!(case.slots, RecipientSlots::Address { .. });
        let mut entropy: Box<dyn FnMut() -> [u8; 48]> = if result["ok"] == true {
            Box::new(queue48(kao_draws(
                result["outputs"].as_array().unwrap(),
                address_slots,
            )))
        } else {
            Box::new(counter48(0))
        };
        let plan = plan_transact(
            &inputs,
            case.amount,
            case.fee,
            case.kind,
            &case.slots,
            &mut *entropy,
        );
        if result["ok"] == false {
            match (s(&result["error"]), plan) {
                ("InvalidTransactParams", Err(FlowError::Invalid(_))) => {}
                (
                    "InsufficientTransactValue",
                    Err(FlowError::InsufficientValue { needed, available }),
                ) => {
                    assert_eq!(needed, case.amount + case.fee, "{id}");
                    assert_eq!(
                        available,
                        inputs.iter().map(|s| s.note.value).sum::<u128>(),
                        "{id}"
                    );
                }
                // The SDK finds out in proveTransact, after the witness; Kao before.
                (
                    "InvalidTransactDimensions",
                    Err(FlowError::Dimensions {
                        inputs: n,
                        outputs: m,
                    }),
                ) => {
                    assert_eq!((n, m), (3, 6), "{id}");
                    // (the SDK's prover-side check, after it built the witness, TO:592-596)
                    assert!(s(&result["message"]).contains("mOutputs=6"), "{id}");
                }
                // Not planner errors: note status is `notes::spendable`'s, registration is
                // `transact_inputs`' (NotRegistered), a missing viewing key is refused when
                // sealing (below).
                ("TransactNoteNotActive" | "KeystoreNotRegistered", Ok(_)) => {}
                ("RecipientViewingKeyUnregistered", Ok(plan)) => is_invalid(
                    transact_note_data(&plan, &sender_vk, &case.delivery, &mut seals(0)),
                    "no viewing key",
                ),
                (sdk, kao) => panic!("{id}: SDK {sdk}, Kao {kao:?}"),
            }
            checked += 1;
            continue;
        }
        let plan = plan.unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(plan.circuit.name(), s(&result["circuit"]), "{id}");
        let outputs = result["outputs"].as_array().unwrap();
        assert_eq!(plan.outputs.len(), outputs.len(), "{id}");
        for (i, (got, want)) in plan.outputs.iter().zip(outputs).enumerate() {
            let role = if want["role"] == "change" {
                Role::Change
            } else {
                Role::Recipient
            };
            assert_eq!(got.role, role, "{id} output {i}");
            assert_eq!(
                got.output.label,
                fe(&want["labelField"]),
                "{id} output {i} label"
            );
            assert_eq!(
                got.output.value,
                num(&want["value"]),
                "{id} output {i} value"
            );
            assert_eq!(
                got.output.note_address_hash,
                fe(&want["noteAddressHash"]),
                "{id} output {i} nah"
            );
            assert_eq!(
                got.output.commitment(plan.token).unwrap(),
                fe(&want["commitment"]),
                "{id} output {i} commitment"
            );
            let known = role == Role::Change || address_slots;
            assert_eq!(
                got.secret,
                known.then(|| fe(&want["noteSecret"])),
                "{id} output {i} secret"
            );
            assert_eq!(
                got.owner,
                known.then(|| addr(&want["ownerAddress"])),
                "{id} output {i} owner"
            );
        }
        assert_eq!(plan.amount_out, num(&result["amountOut"]), "{id}");
        assert_eq!(plan.token_out(), addr(&result["tokenIdOut"]), "{id}");
        let nk = fe(&c["input"]["nullifyingKey"]);
        assert_eq!(
            plan.nullifiers(nk).unwrap(),
            fields(&result["spentNullifiers"]),
            "{id}"
        );

        // The SDK's own draw order (documented divergence, unobservable): evm-address
        // recipients get one secret per input up front, then each label draws its change
        // secret plus one burned secret per recipient note.
        let seq = fields(&c["secretSequence"]);
        let base = if case.sdk_input_secrets {
            inputs.len()
        } else {
            0
        };
        let mut burned = 0;
        for (i, ch) in plan.change().enumerate() {
            assert_eq!(
                ch.secret,
                Some(seq[base + i + burned]),
                "{id}: SDK change draw {i}"
            );
            if let Some(rc) = plan
                .recipients()
                .find(|r| r.output.label == ch.output.label)
            {
                burned += 1;
                if case.sdk_input_secrets {
                    let k = plan
                        .change()
                        .position(|c| c.output.label == rc.output.label)
                        .unwrap();
                    assert_eq!(rc.secret, Some(seq[k]), "{id}: SDK recipient secret");
                }
            }
        }

        // NoteData: count, order of hint kinds, 196 bytes each.
        let nd = transact_note_data(&plan, &sender_vk, &case.delivery, &mut seals(0))
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            nd.len() as u64,
            result["noteDataCount"].as_u64().unwrap(),
            "{id}"
        );
        for (got, want) in nd.iter().zip(result["noteData"].as_array().unwrap()) {
            assert_eq!(got.data.len(), TRANSACT_NOTE_DATA_LEN, "{id}");
            if want["hintSource"] == "caller-supplied" {
                assert_eq!(got.hint, b32(&want["hint"]), "{id}: tag hint");
            } else {
                assert_ne!(got.hint, [0; 32], "{id}");
            }
        }

        // Self-submitted transfers bind direct_params(owner).
        let params = TransactParams {
            processor: addr(&result["transactParams"]["processor"]),
            data: bytes(&result["transactParams"]["data"]),
        };
        if s(&c["input"]["flow"]) == "transfer.prepareTransfer" && case.fee == 0 {
            assert_eq!(params, direct_params(addr(&c["input"]["owner"])), "{id}");
        }

        // The plan builds exactly the SDK's witness.
        let trees = &c["input"]["trees"];
        let context = fe(&result["context"]);
        assert_eq!(context, fe(&result["contextReducedDec"]), "{id}");
        let inputs = TransactInputs::from_trees(
            &plan.inputs,
            plan.output_notes(),
            plan.amount_out,
            context,
            nk,
            fe(&c["input"]["revocableKey"]),
            &LeanImt::from_leaves(&fields(&trees["stateLeaves"])).unwrap(),
            &LeanImt::from_leaves(&fields(&trees["keystoreLeaves"])).unwrap(),
            &LeanImt::from_leaves(&fields(&trees["aspLeaves"])).unwrap(),
        )
        .unwrap();
        inputs.validate().unwrap();
        assert_witness(&inputs, &result["witness"], id);
        checked += 1;
    }
    assert_eq!(checked, 35);
}

// --- V1: flows_vectors.json, V10 / V11 ---------------------------------------------

#[test]
fn flow_vectors_match_the_sdk_sessions() {
    let d = json(FLOWS);
    let (l1, l2) = (0x1aaa, 0x2bbb);
    let owner = addr(&d["owner"]);
    let bob = addr(&d["bob"]);
    let mk = |l, v, i| note_of(owner, l, v, i);
    let (a1, a2, b1) = (mk(l1, 100, 1), mk(l1, 50, 2), mk(l2, 70, 3));
    // (case prefix, inputs, amount, fee, kind, slots, delivery)
    let to_bob = || RecipientSlots::Address { owner: bob };
    let vk = Delivery::Discoverable {
        viewing_key: recipient_keys().viewing_public_key(),
    };
    let results = d["results"].as_array().unwrap();
    let find = |prefix: &str| -> &Value {
        results
            .iter()
            .find(|r| s(&r["case"]).starts_with(prefix))
            .unwrap_or_else(|| panic!("no case {prefix}"))
    };
    let payreq = &find("T7 ")["paymentRequest"];
    type Case = (
        &'static str,
        Vec<SpendNote>,
        u128,
        u128,
        TransactKind,
        RecipientSlots,
        Delivery,
    );
    let cases: Vec<Case> = vec![
        (
            "W1 ",
            vec![a1],
            60,
            0,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "W1b ",
            vec![a1],
            100,
            0,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "W2 ",
            vec![a1, b1],
            150,
            10,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "W3 ",
            vec![b1, a1, a2],
            100,
            0,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "R1 ",
            vec![a1],
            60,
            7,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "R11 ",
            vec![a1],
            60,
            7,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        (
            "W4 ",
            vec![a1],
            60,
            0,
            TransactKind::Withdraw,
            RecipientSlots::None,
            Delivery::OutOfBand,
        ),
        ("T1 ", vec![a1], 30, 0, TransactKind::Transfer, to_bob(), vk),
        (
            "T2 ",
            vec![a1, b1],
            150,
            0,
            TransactKind::Transfer,
            to_bob(),
            vk,
        ),
        (
            "T4 ",
            vec![a1],
            30,
            0,
            TransactKind::Transfer,
            to_bob(),
            Delivery::OutOfBand,
        ),
        (
            "T6 ",
            vec![a1, b1],
            30,
            0,
            TransactKind::Transfer,
            to_bob(),
            vk,
        ),
        (
            "T7 ",
            vec![a1],
            num(&payreq["amount"]),
            0,
            TransactKind::Transfer,
            RecipientSlots::Positional(fields(&payreq["noteAddressHashes"])),
            Delivery::PaymentRequest {
                public_key: b32(&payreq["paymentPubKey"]),
                tag: b32(&payreq["tag"]),
            },
        ),
        ("T5 ", vec![a1], 30, 9, TransactKind::Transfer, to_bob(), vk),
    ];
    let keys = sender_keys();
    for (prefix, inputs, amount, fee, kind, slots, delivery) in cases {
        let r = find(prefix);
        let mut entropy: Box<dyn FnMut() -> [u8; 48]> = match r.get("recipientNoteSecrets") {
            // change secret, then the recipient secret the SDK used
            Some(secrets) => Box::new(queue48(vec![
                entropy_of(Field::from(1u64)),
                entropy_of(fe(&secrets[0])),
            ])),
            None => Box::new(counter48(0)),
        };
        let plan = plan_transact(&inputs, amount, fee, kind, &slots, &mut *entropy).unwrap();
        assert_eq!(
            plan.circuit.name(),
            format!("transact_{}", s(&r["shape"])),
            "{prefix}"
        );
        assert_eq!(plan.amount_out, num(&r["amountOut"]), "{prefix}");
        assert_eq!(
            plan.token_out() == Address::ZERO,
            plan.amount_out == 0,
            "{prefix}"
        );
        let pick = |role: Role| -> Vec<(Field, u128)> {
            plan.outputs
                .iter()
                .filter(|o| o.role == role)
                .map(|o| (o.output.label, o.output.value))
                .collect()
        };
        let want = |k: &str| -> Vec<(Field, u128)> {
            r[k].as_array()
                .unwrap()
                .iter()
                .map(|o| (fe(&o["label"]), num(&o["value"])))
                .collect()
        };
        assert_eq!(pick(Role::Change), want("changeNotes"), "{prefix}");
        assert_eq!(pick(Role::Recipient), want("recipientNotes"), "{prefix}");
        if r.get("recipientNoteSecrets").is_some() || prefix == "T7 " {
            let nah: Vec<Field> = plan
                .recipients()
                .map(|o| o.output.note_address_hash)
                .collect();
            let want: Vec<Field> = r["recipientNotes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| fe(&o["nah"]))
                .collect();
            assert_eq!(nah, want, "{prefix}: recipient hashes");
        }
        let nd = transact_note_data(&plan, &keys.viewing_public_key(), &delivery, &mut seals(3))
            .unwrap();
        assert_eq!(
            nd.len(),
            r["noteData"].as_array().unwrap().len(),
            "{prefix}"
        );
        if prefix == "T7 " {
            assert_eq!(nd[1].hint, b32(&r["noteData"][1]["hint"]), "T7: hint = tag");
        }
    }
    // batch items: one label group, all of it out, fee from the item
    for (prefix, fees) in [("B1 ", [4u128, 3]), ("B4 ", [0, 0])] {
        let items = find(prefix)["items"].as_array().unwrap();
        for (item, (inputs, fee)) in items
            .iter()
            .zip([(vec![a2, a1], fees[0]), (vec![b1], fees[1])])
        {
            let total: u128 = inputs.iter().map(|s| s.note.value).sum();
            let plan = plan_transact(
                &inputs,
                total - fee,
                fee,
                TransactKind::Withdraw,
                &RecipientSlots::None,
                &mut counter48(0),
            )
            .unwrap();
            assert_eq!(
                plan.circuit.name(),
                format!("transact_{}", s(&item["shape"])),
                "{prefix}"
            );
            assert_eq!(plan.amount_out, num(&item["amountOut"]), "{prefix}");
            assert_eq!(plan.outputs.len(), 1);
            assert_eq!(
                plan.outputs[0].output.value, 0,
                "{prefix}: zero-value change"
            );
        }
    }
    // R9: the fee leaves too little.
    let e = d["errors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| s(&e["case"]).starts_with("R9"))
        .unwrap();
    assert_eq!(e["error"], "InsufficientTransactValue");
    assert!(matches!(
        plan_transact(
            &[a1],
            100,
            7,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut counter48(0)
        ),
        Err(FlowError::InsufficientValue {
            needed: 107,
            available: 100
        })
    ));
}

#[test]
fn adversarial_planner_edges_v10_v11() {
    let d = json(ADVERSARIAL);
    let results = d["results"].as_array().unwrap();
    let owner = signer();
    let a1 = note_of(owner, 0x1aaa, 100, 1);
    let b1 = note_of(owner, 0x2bbb, 70, 2);
    let d1 = note_of(owner, 0x3ccc, 40, 3);
    let c0 = note_of(owner, 0x2bbb, 0, 4);
    let bob = RecipientSlots::Address { owner: recipient() };

    // V10: the SDK plans 3x6 (and only its prover refuses); Kao refuses first, drawing nothing.
    assert_eq!(s(&results[0]["shape"]), "3x6");
    let mut draws = 0;
    let r = plan_transact(
        &[a1, b1, d1],
        200,
        0,
        TransactKind::Transfer,
        &bob,
        &mut || {
            draws += 1;
            [1; 48]
        },
    );
    assert!(
        matches!(
            r,
            Err(FlowError::Dimensions {
                inputs: 3,
                outputs: 6
            })
        ),
        "{r:?}"
    );
    assert_eq!(draws, 0);

    // V11: a zero-value input label first still gets a zero-value recipient note
    // (exact port), but select_inputs never offers c0.
    let v11 = &results[1];
    assert_eq!(s(&v11["shape"]), "2x4");
    let plan = plan_transact(
        &[c0, a1],
        30,
        0,
        TransactKind::Transfer,
        &bob,
        &mut counter48(0),
    )
    .unwrap();
    let values: Vec<(Role, u128)> = plan
        .outputs
        .iter()
        .map(|o| (o.role, o.output.value))
        .collect();
    let want: Vec<(Role, u128)> = ["changeNotes", "recipientNotes"]
        .iter()
        .flat_map(|k| {
            let role = if *k == "changeNotes" {
                Role::Change
            } else {
                Role::Recipient
            };
            v11[*k]
                .as_array()
                .unwrap()
                .iter()
                .map(move |o| (role, num(&o["value"])))
        })
        .collect();
    assert_eq!(values, want);
    assert_eq!(
        select_inputs(&[c0, a1], 30, 0, TransactKind::Transfer).unwrap(),
        vec![a1]
    );
}

// --- planner_edges.json -------------------------------------------------------------

#[test]
fn planner_edges_match_the_sdk() {
    let d = json(EDGES);
    let sender = sender_keys();
    let rcpt = recipient_keys();
    let owner = signer();
    let tag = [0xd4; 32];
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 26, "E1-E9 (no E2) + X1-X17");
    for c in cases {
        let id = s(&c["id"]);
        let inputs: Vec<SpendNote> = c["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, n)| SpendNote {
                note: Note {
                    owner,
                    // the harness' note identity: X13 lists one note twice
                    secret: fe(&n["commitment"]),
                    token: addr(&n["token"]),
                    value: num(&n["value"]),
                    // E8 spells one label in upper case: the same field.
                    label: fe(&n["labelField"]),
                },
                timestamp: 1_000 + i as u64,
            })
            .collect();
        let (amount, fee) = (num(&c["amount"]), num(&c["fee"]));
        let kind = if s(&c["recipientKind"]) == "none" {
            TransactKind::Withdraw
        } else {
            TransactKind::Transfer
        };
        let (slots, delivery) = match s(&c["recipientKind"]) {
            "none" => (RecipientSlots::None, Delivery::OutOfBand),
            "discoverable" => (
                RecipientSlots::Address { owner: recipient() },
                Delivery::Discoverable {
                    viewing_key: rcpt.viewing_public_key(),
                },
            ),
            "paymentRequest" => (
                RecipientSlots::Positional(fields(&c["recipientHashes"])),
                Delivery::PaymentRequest {
                    public_key: rcpt.viewing_public_key(),
                    tag,
                },
            ),
            "blind" => (
                RecipientSlots::Positional(fields(&c["recipientHashes"])),
                Delivery::OutOfBand,
            ),
            "byLabel" => (
                RecipientSlots::ByLabel(
                    c["byLabel"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| {
                            (
                                Field::from(s(&p["label"]).as_bytes()[0] as u64),
                                fe(&p["hash"]),
                            )
                        })
                        .collect(),
                ),
                Delivery::OutOfBand,
            ),
            other => panic!("{other}"),
        };
        let mut draws = 0usize;
        let mut entropy = counter48(1000);
        let plan = plan_transact(&inputs, amount, fee, kind, &slots, &mut || {
            draws += 1;
            entropy()
        });
        let result = &c["result"];
        if id == "E8" {
            // Divergence (critique K3): the SDK groups by label *string*, so one label
            // spelled in two cases gives two change notes (2x2); Kao groups by field.
            assert_eq!(s(&result["shape"]), "2x2");
            let plan = plan.unwrap();
            assert_eq!(plan.circuit.name(), "transact_2x1");
            assert_eq!(plan.outputs[0].output.value, 15);
            continue;
        }
        if result["ok"] == false {
            match (s(&result["error"]), &plan) {
                ("InvalidTransactParams", Err(FlowError::Invalid(_)))
                | ("InsufficientTransactValue", Err(FlowError::InsufficientValue { .. })) => {}
                (sdk, kao) => panic!("{id}: SDK {sdk}, Kao {kao:?}"),
            }
            assert_eq!(draws, 0, "{id}: no entropy drawn on refusal");
            continue;
        }
        let shape = s(&result["shape"]);
        let m: usize = shape.split('x').nth(1).unwrap().parse().unwrap();
        if m > 5 {
            assert!(
                matches!(plan, Err(FlowError::Dimensions { outputs, .. }) if outputs == m),
                "{id}: {plan:?}"
            );
            assert_eq!(draws, 0, "{id}");
            continue;
        }
        let plan = plan.unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(plan.circuit.name(), format!("transact_{shape}"), "{id}");
        let lv = |o: &PlannedOutput| (o.output.label, o.output.value);
        let want = |k: &str| -> Vec<(Field, u128)> {
            result[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| (fe(&o["labelField"]), num(&o["value"])))
                .collect()
        };
        assert_eq!(
            plan.change().map(lv).collect::<Vec<_>>(),
            want("change"),
            "{id}"
        );
        assert_eq!(
            plan.recipients().map(lv).collect::<Vec<_>>(),
            want("recipient"),
            "{id}"
        );
        if !matches!(slots, RecipientSlots::Address { .. }) {
            let nah: Vec<Field> = plan
                .recipients()
                .map(|o| o.output.note_address_hash)
                .collect();
            let want: Vec<Field> = result["recipient"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| fe(&o["noteAddressHash"]))
                .collect();
            assert_eq!(nah, want, "{id}: recipient hashes");
        }
        // Kao draws one secret per note it owns the secret of (the SDK also burns one per
        // recipient note and pre-draws per input): unobservable.
        let ours = plan.change().count()
            + if matches!(slots, RecipientSlots::Address { .. }) {
                plan.recipients().count()
            } else {
                0
            };
        assert_eq!(draws, ours, "{id}: draws");

        // NoteData: same count and kinds, each opening to its output for the right key.
        let nd = transact_note_data(
            &plan,
            &sender.viewing_public_key(),
            &delivery,
            &mut seals(9),
        )
        .unwrap();
        let want_nd = result["noteData"].as_array().unwrap();
        assert_eq!(nd.len(), want_nd.len(), "{id}");
        for (i, (got, want)) in nd.iter().zip(want_nd).enumerate() {
            let o = &plan.outputs[i];
            let (keys, payload) = match s(&want["key"]) {
                "sender" => (
                    &sender,
                    NotePayload::Full {
                        note_secret: o.secret.unwrap(),
                        value: o.output.value,
                        token: plan.token,
                        label: o.output.label,
                    },
                ),
                "recipient" => (
                    &rcpt,
                    NotePayload::Full {
                        note_secret: o.secret.unwrap(),
                        value: o.output.value,
                        token: plan.token,
                        label: o.output.label,
                    },
                ),
                "paymentRequest" => (
                    &rcpt,
                    NotePayload::Blind {
                        note_address_hash: o.output.note_address_hash,
                        value: o.output.value,
                        token: plan.token,
                        label: o.output.label,
                    },
                ),
                k => panic!("{k}"),
            };
            assert_eq!(
                keys.open_note(&got.data),
                Some(payload),
                "{id} note data {i}"
            );
            assert_eq!(
                s(&want["kind"]),
                if matches!(payload, NotePayload::Full { .. }) {
                    "full"
                } else {
                    "blind"
                }
            );
            if want["hint"].is_null() {
                assert_ne!(got.hint, tag, "{id}: random hint");
            } else {
                assert_eq!(got.hint, tag, "{id}: tag hint");
            }
        }
    }
}

// --- V3: sealed.json (byte-equal NoteData, context, witness; real proofs) ----------

fn sealed_slots(v: &Value) -> RecipientSlots {
    if *v == "none" {
        RecipientSlots::None
    } else if let Some(a) = v.get("address") {
        RecipientSlots::Address { owner: addr(a) }
    } else {
        RecipientSlots::Positional(fields(&v["positional"]))
    }
}

fn sealed_delivery(v: &Value) -> Delivery {
    if *v == "none" || *v == "outOfBand" {
        Delivery::OutOfBand
    } else if let Some(k) = v.get("discoverable") {
        Delivery::Discoverable {
            viewing_key: b32(k),
        }
    } else {
        let pr = &v["paymentRequest"];
        Delivery::PaymentRequest {
            public_key: b32(&pr["publicKey"]),
            tag: b32(&pr["tag"]),
        }
    }
}

/// Everything a sealed case needs, built through the flow API.
struct Sealed {
    plan: TransactPlan,
    params: TransactParams,
    note_data: Vec<NoteData>,
    inputs: TransactInputs,
}

fn run_sealed(d: &Value, c: &Value) -> Sealed {
    let id = s(&c["id"]);
    let keys = sender_keys();
    let k = &d["keys"];
    assert_eq!(keys.viewing_public_key(), b32(&k["viewingPublicKey"]));
    assert_eq!(keys.nullifying_key(), fe(&k["privateNullifyingKey"]));
    assert_eq!(keys.revocable_key(), fe(&k["privateRevocableKey"]));
    let input = &c["input"];
    let result = &c["result"];
    let draws: Vec<Vec<u8>> = c["randomness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| bytes(&r["bytes"]))
        .collect();
    let inputs: Vec<SpendNote> = c["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            let spend = SpendNote {
                note: Note {
                    owner: signer(),
                    secret: fe(&n["noteSecret"]),
                    token: addr(&n["token"]),
                    value: num(&n["value"]),
                    label: fe(&n["label"]),
                },
                timestamp: num(&n["timestamp"]) as u64,
            };
            assert_eq!(
                spend.note.commitment().unwrap(),
                fe(&n["commitment"]),
                "{id}"
            );
            spend
        })
        .collect();
    let slots = sealed_slots(&input["slots"]);
    let delivery = sealed_delivery(&input["delivery"]);
    let kind = if input["kind"] == "withdraw" {
        TransactKind::Withdraw
    } else {
        TransactKind::Transfer
    };

    // The SDK's own 48-byte draws, in Kao's order.
    let outputs = result["outputs"].as_array().unwrap();
    let draw48 = |o: &Value| -> [u8; 48] {
        draws[o["secretDraw"].as_u64().unwrap() as usize]
            .clone()
            .try_into()
            .unwrap()
    };
    let mut q = Vec::new();
    for ch in outputs.iter().filter(|o| o["role"] == "change") {
        q.push(draw48(ch));
        if let Some(rc) = outputs.iter().find(|o| {
            o["role"] == "recipient" && o["label"] == ch["label"] && !o["secretDraw"].is_null()
        }) {
            q.push(draw48(rc));
        }
    }
    let plan = plan_transact(
        &inputs,
        num(&input["amount"]),
        num(&input["fee"]),
        kind,
        &slots,
        &mut queue48(q),
    )
    .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert_eq!(plan.circuit.name(), s(&result["circuit"]), "{id}");
    assert_eq!(plan.outputs.len(), outputs.len(), "{id}");
    for (i, (got, want)) in plan.outputs.iter().zip(outputs).enumerate() {
        assert_eq!(
            got.role == Role::Change,
            want["role"] == "change",
            "{id} {i}"
        );
        assert_eq!(got.output.value, num(&want["value"]), "{id} {i}");
        assert_eq!(got.output.label, fe(&want["label"]), "{id} {i}");
        assert_eq!(
            got.output.note_address_hash,
            fe(&want["noteAddressHash"]),
            "{id} {i}"
        );
        assert_eq!(
            got.output.commitment(plan.token).unwrap(),
            fe(&want["commitment"]),
            "{id} {i}"
        );
        assert_eq!(
            got.secret,
            (!want["noteSecret"].is_null()).then(|| fe(&want["noteSecret"])),
            "{id} {i}"
        );
    }

    // Seal entropy: the SDK's ephemeral / nonce / hint draws per payload.
    let mut sq: VecDeque<SealEntropy> = result["noteData"]
        .as_array()
        .unwrap()
        .iter()
        .map(|nd| {
            let seal = &nd["seal"];
            let at = |k: &str| draws[seal[k].as_u64().unwrap() as usize].clone();
            SealEntropy {
                ephemeral_secret: at("ephemeral").try_into().unwrap(),
                nonce: at("nonce").try_into().unwrap(),
                // replaced by the tag for payment-request payloads
                hint: if seal["hint"].is_null() {
                    [0x77; 32]
                } else {
                    at("hint").try_into().unwrap()
                },
            }
        })
        .collect();
    let note_data = transact_note_data(&plan, &keys.viewing_public_key(), &delivery, &mut || {
        sq.pop_front().expect("one seal per payload")
    })
    .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert!(sq.is_empty(), "{id}: every SDK seal used");
    let want_nd = result["noteData"].as_array().unwrap();
    assert_eq!(note_data.len(), want_nd.len(), "{id}");
    for (i, (got, want)) in note_data.iter().zip(want_nd).enumerate() {
        assert_eq!(got.hint, b32(&want["hint"]), "{id}: NoteData {i} hint");
        assert_eq!(got.data, bytes(&want["data"]), "{id}: NoteData {i} data");
        assert_eq!(got.data.len(), TRANSACT_NOTE_DATA_LEN, "{id}");
    }

    let params = if input["params"] == "direct" {
        direct_params(signer())
    } else {
        TransactParams {
            processor: addr(&input["params"]["processor"]),
            data: bytes(&input["params"]["data"]),
        }
    };
    assert_eq!(
        params.processor,
        addr(&result["transactParams"]["processor"]),
        "{id}"
    );
    assert_eq!(
        params.data,
        bytes(&result["transactParams"]["data"]),
        "{id}"
    );
    assert_eq!(
        transact_context(&params, &note_data),
        fe(&result["contextModP"]),
        "{id}: context"
    );
    assert!(result["witnessContextEqualsRaw"] == true);

    let trees = &c["trees"];
    let state = state_tree(&fields(&trees["stateLeaves"]));
    let keystore = LeanImt::from_leaves(&fields(&trees["keystoreLeaves"])).unwrap();
    let asp = LeanImt::from_leaves(&fields(&trees["aspLeaves"])).unwrap();
    let inputs = transact_inputs(&plan, &params, &note_data, &keys, &state, &keystore, &asp)
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert_witness(&inputs, &result["witness"], id);
    let signals: Vec<Field> = result["pubSignals"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(fields)
        .collect();
    assert_eq!(
        inputs.public_signals().unwrap(),
        signals,
        "{id}: public signals"
    );
    assert_eq!(plan.amount_out, num(&result["amountOut"]), "{id}");
    assert_eq!(plan.token_out(), addr(&result["tokenIdOut"]), "{id}");
    Sealed {
        plan,
        params,
        note_data,
        inputs,
    }
}

#[test]
fn sealed_vectors_are_byte_equal_to_the_sdk() {
    let d = json(SEALED);
    let rcpt = recipient_keys();
    assert_eq!(
        rcpt.viewing_public_key(),
        b32(&d["keys"]["recipientViewingPublicKey"])
    );
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let id = s(&c["id"]);
        let Sealed {
            plan, note_data, ..
        } = run_sealed(&d, c);
        let sender = sender_keys();
        // Every change payload opens, for the sender, to its change note.
        for (o, nd) in plan.change().zip(&note_data) {
            assert_eq!(
                sender.open_note(&nd.data),
                Some(NotePayload::full(&o.note(plan.token).unwrap())),
                "{id}"
            );
        }
        // Recipient side.
        let recips: Vec<&PlannedOutput> = plan.recipients().collect();
        let after = &note_data[plan.change().count()..];
        match id {
            "b-transfer-discoverable-1x2" => {
                let note = recips[0].note(plan.token).unwrap();
                assert_eq!(note.owner, recipient());
                assert_eq!(
                    rcpt.open_note(&after[0].data),
                    Some(NotePayload::full(&note))
                );
                assert_eq!(
                    note.commitment().unwrap(),
                    recips[0].output.commitment(plan.token).unwrap()
                );
            }
            "d-transfer-out-of-band-1x2" => {
                assert!(after.is_empty(), "out of band: change only");
                let notes = plan.recipient_notes();
                assert_eq!(notes.len(), 1);
                assert_eq!(
                    notes[0].owner,
                    Address::from_hex(s(&d["keys"]["oobRecipient"])).unwrap()
                );
                assert_eq!(
                    notes[0].commitment().unwrap(),
                    recips[0].output.commitment(plan.token).unwrap()
                );
            }
            "c-payment-request-1x2" | "e-payment-request-2-labels" => {
                let pr = &c["paymentRequest"];
                let private: [u8; 32] = b32(&pr["paymentPrivKey"]);
                let tag = b32(&pr["request"]["tag"]);
                assert_eq!(after.len(), recips.len());
                for (i, (o, nd)) in recips.iter().zip(after).enumerate() {
                    assert_eq!(nd.hint, tag, "{id}: shared tag hint");
                    let payload = NotePayload::decode(&open(&nd.data, &private).unwrap()).unwrap();
                    assert_eq!(
                        payload,
                        NotePayload::Blind {
                            note_address_hash: o.output.note_address_hash,
                            value: o.output.value,
                            token: plan.token,
                            label: o.output.label
                        }
                    );
                    // The recipient's slot secret rebuilds the note.
                    let slot = fe(&pr["slotSecrets"][i]);
                    assert_eq!(
                        note::note_address_hash(recipient(), slot).unwrap(),
                        o.output.note_address_hash
                    );
                }
                assert!(
                    plan.recipient_notes().is_empty(),
                    "blind: the sender holds no secrets"
                );
            }
            _ => assert!(recips.is_empty(), "{id}"),
        }
    }
}

fn store() -> CircuitStore {
    CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"))
}

/// The SDK's two `transact_1x1` cases (relayed full withdraw, direct partial
/// ERC-20 withdraw), proven with the bundled ceremony zkey and turned into a
/// `PoolVault.transact` transaction.
#[test]
fn sealed_1x1_cases_prove_verify_and_encode() {
    let d = json(SEALED);
    for id in [
        "f-relayed-withdraw-1x1-full",
        "g-withdraw-1x1-partial-erc20",
    ] {
        let c = d["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        let Sealed {
            plan,
            params,
            note_data,
            inputs,
        } = run_sealed(&d, c);
        assert_eq!(
            plan.circuit,
            Circuit::Transact {
                inputs: 1,
                outputs: 1
            }
        );
        assert!(plan.circuit.is_bundled());
        let store = store();
        let proof = store.prove(&inputs).expect("prove transact_1x1");
        let signals: Vec<Field> = proof
            .public_signals
            .iter()
            .copied()
            .map(Field::from)
            .collect();
        assert_eq!(signals, inputs.public_signals().unwrap(), "{id}");
        assert!(
            store
                .verifier(plan.circuit)
                .unwrap()
                .verify(&proof)
                .unwrap(),
            "{id}: ceremony vkey"
        );

        let tx = transact_tx(POOL, &proof, &plan, &params, &note_data).unwrap();
        assert_eq!(tx.to, POOL);
        assert_eq!(tx.value, U256::ZERO);
        let call = IPoolVault::transactCall::abi_decode(&tx.data).unwrap();
        assert_eq!(call._transactParams.processor.0 .0, params.processor.0);
        assert_eq!(call._transactParams.data.to_vec(), params.data);
        assert_eq!(call._noteData.len(), note_data.len());
        for (got, want) in call._noteData.iter().zip(&note_data) {
            assert_eq!(got.hint.0, want.hint);
            assert_eq!(got.data.to_vec(), want.data);
        }
        let cd = proof.to_solidity_calldata();
        assert_eq!(
            call._proof.pB[0][0].to_string(),
            cd.b[0][0],
            "{id}: pB is G2-swapped"
        );
        assert_eq!(call._proof.pA[1].to_string(), cd.a[1]);
        let grouped: Vec<Vec<Field>> = call
            ._proof
            .pubSignals
            .iter()
            .map(|g| {
                g.iter()
                    .map(|x| Field::from_decimal(&x.to_string()).unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(grouped.len(), 8);
        assert_eq!(
            grouped[0],
            plan.nullifiers(sender_keys().nullifying_key()).unwrap()
        );
        assert_eq!(grouped[1], plan.commitments().unwrap());
        assert_eq!(grouped[7], vec![transact_context(&params, &note_data)]);

        // The proof binds params and note data: any other ones are refused before sending.
        let mut other = params.clone();
        other.data[127] ^= 1;
        is_invalid(
            transact_tx(POOL, &proof, &plan, &other, &note_data),
            "context",
        );
        let mut nd = note_data.clone();
        nd[0].hint[0] ^= 1;
        is_invalid(transact_tx(POOL, &proof, &plan, &params, &nd), "context");
        // Nobody can send from a zero processor (review F1).
        let mut zero = params.clone();
        zero.processor = Address::ZERO;
        is_invalid(
            transact_tx(POOL, &proof, &plan, &zero, &note_data),
            "processor 0x0",
        );
        let mut wrong = plan.clone();
        let other_secret = Field::from(123u64);
        wrong.outputs[0].secret = Some(other_secret);
        wrong.outputs[0].output.note_address_hash =
            note::note_address_hash(signer(), other_secret).unwrap();
        is_invalid(
            transact_tx(POOL, &proof, &wrong, &params, &note_data),
            "output commitments",
        );
        let mut short = plan.clone();
        short.circuit = Circuit::Transact {
            inputs: 1,
            outputs: 2,
        };
        short.outputs.push(short.outputs[0]);
        assert!(transact_tx(POOL, &proof, &short, &params, &note_data).is_err());

        // The receipt check against the Transacted log this tx would emit.
        let meta = LogMeta {
            position: LogPosition {
                block: 9,
                log_index: 3,
            },
            tx_hash: [0xab; 32],
            block_timestamp: Some(1),
        };
        let events = vec![ChainEvent {
            meta,
            event: Event::Transacted {
                commitments: plan.commitments().unwrap(),
                nullifiers: plan.nullifiers(sender_keys().nullifying_key()).unwrap(),
                asset: plan.token_out(),
                withdrawn: plan.amount_out,
                caller: params.processor,
            },
        }];
        let nullifiers = plan.nullifiers(sender_keys().nullifying_key()).unwrap();
        assert_eq!(
            verify_spend(&events, &nullifiers, &plan.commitments().unwrap()).unwrap(),
            meta
        );
    }
}

// --- the Kao pipeline end to end ----------------------------------------------------

/// select → plan → seal → bind → prove → transact tx → receipt, all through
/// the flow API, for a direct partial withdrawal from a wallet holding many
/// notes (the selector picks one note: the bundled `1x1`).
#[test]
fn kao_direct_withdraw_end_to_end() {
    let owner = signer();
    let wallet = notes(&[(1, 30), (2, 80), (1, 55), (3, 0), (2, 20)]);
    let world = World::new(&wallet);
    let picked = select_inputs(&wallet, 50, 0, TransactKind::Withdraw).unwrap();
    assert_eq!(
        picked,
        vec![wallet[2]],
        "the smallest single note covering 50"
    );
    let plan = plan_transact(
        &picked,
        50,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(7),
    )
    .unwrap();
    assert_eq!(
        plan.circuit,
        Circuit::Transact {
            inputs: 1,
            outputs: 1
        }
    );
    assert_eq!(plan.change_notes()[0].value, 5);
    let note_data = transact_note_data(
        &plan,
        &world.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(40),
    )
    .unwrap();
    let params = direct_params(owner);
    let inputs = transact_inputs(
        &plan,
        &params,
        &note_data,
        &world.keys,
        &world.state,
        &world.keystore,
        &world.asp,
    )
    .unwrap();
    let proof = store().prove(&inputs).expect("prove");
    assert!(store()
        .verifier(plan.circuit)
        .unwrap()
        .verify(&proof)
        .unwrap());
    let tx = transact_tx(POOL, &proof, &plan, &params, &note_data).unwrap();
    let call = IPoolVault::transactCall::abi_decode(&tx.data).unwrap();
    assert_eq!(
        call._transactParams.data.to_vec(),
        privacy_pools::v2::payout_routing_data(owner, owner, 0, 0)
    );

    // The change note is discoverable by the owner from the announced data.
    let change = plan.change_notes()[0];
    assert_eq!(
        world.keys.open_note(&note_data[0].data),
        Some(NotePayload::full(&change))
    );
}

// --- select_inputs / max_single_spend ------------------------------------------------

#[test]
fn selection_prefers_one_note_then_one_label() {
    let w = notes(&[(1, 40), (1, 25), (2, 60), (2, 35), (3, 10)]);
    // 1. the smallest single note covering amount + fee
    assert_eq!(
        select_inputs(&w, 30, 5, TransactKind::Withdraw).unwrap(),
        vec![w[3]]
    );
    assert_eq!(
        select_inputs(&w, 30, 5, TransactKind::Transfer).unwrap(),
        vec![w[3]]
    );
    assert_eq!(
        select_inputs(&w, 60, 0, TransactKind::Withdraw).unwrap(),
        vec![w[2]]
    );
    // 2. one label, fewest notes (label 2: 60+35 = 95 ≥ 90), largest first
    assert_eq!(
        select_inputs(&w, 85, 5, TransactKind::Withdraw).unwrap(),
        vec![w[2], w[3]]
    );
    // 3. several labels: 60+40+... ; 105 needs labels 2 (95) + one more note
    // (fewest notes, then fewest outputs, then the smallest total: 40+25 | 60 = 125)
    let picked = select_inputs(&w, 100, 5, TransactKind::Withdraw).unwrap();
    assert_eq!(picked.iter().map(|s| s.note.value).sum::<u128>(), 125);
    // ordered label by label, the label with the most selected value first
    assert_eq!(picked, vec![w[0], w[1], w[2]]);
    let plan = plan_transact(
        &picked,
        100,
        5,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(plan.circuit.name(), "transact_3x2");
    // everything: all five notes, 5x3
    let all = select_inputs(&w, 165, 5, TransactKind::Withdraw).unwrap();
    assert_eq!(all.len(), 5);
    assert!(matches!(
        select_inputs(&w, 166, 5, TransactKind::Withdraw),
        Err(FlowError::InsufficientValue {
            needed: 171,
            available: 170
        })
    ));
}

#[test]
fn selection_ties_break_on_commitment_and_skip_zero_values() {
    let w = notes(&[(1, 0), (1, 50), (2, 50), (3, 0)]);
    let picked = select_inputs(&w, 20, 0, TransactKind::Withdraw).unwrap();
    let lower = if w[1].note.commitment().unwrap().to_bytes_be()
        < w[2].note.commitment().unwrap().to_bytes_be()
    {
        w[1]
    } else {
        w[2]
    };
    assert_eq!(picked, vec![lower]);
    // zero-value notes never count, even when they are the only notes of a label
    assert!(matches!(
        select_inputs(&notes(&[(1, 0), (2, 0)]), 1, 0, TransactKind::Withdraw),
        Err(FlowError::InsufficientValue {
            needed: 1,
            available: 0
        })
    ));
    let both = select_inputs(&w, 100, 0, TransactKind::Withdraw).unwrap();
    assert_eq!(both.len(), 2);
    assert!(both.iter().all(|s| s.note.value > 0));
}

#[test]
fn selection_needs_consolidation_when_no_shape_fits() {
    // six notes of 10 in one label: 60 needs 6 inputs
    let w = notes(&[(1, 10), (1, 10), (1, 10), (1, 10), (1, 10), (1, 10)]);
    match select_inputs(&w, 60, 0, TransactKind::Withdraw) {
        Err(FlowError::NeedsConsolidation { max_single_spend }) => assert_eq!(max_single_spend, 50),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        select_inputs(&w, 50, 0, TransactKind::Withdraw)
            .unwrap()
            .len(),
        5
    );
    assert_eq!(max_single_spend(&w, TransactKind::Withdraw), 50);

    // A transfer reaching 3 labels needs M = 6: three labels of 10, amount 25.
    let t = notes(&[(1, 10), (2, 10), (3, 10)]);
    match select_inputs(&t, 25, 0, TransactKind::Transfer) {
        Err(FlowError::NeedsConsolidation { max_single_spend }) => assert_eq!(max_single_spend, 20),
        other => panic!("{other:?}"),
    }
    // ...but a fee paid from the third label fits (3x5): amount 20 + fee 5.
    let picked = select_inputs(&t, 20, 5, TransactKind::Transfer).unwrap();
    assert_eq!(picked.len(), 3);
    let plan = plan_transact(
        &picked,
        20,
        5,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: recipient() },
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(plan.circuit.name(), "transact_3x5");
    // A withdrawal of all three is fine (3x3).
    assert_eq!(
        select_inputs(&t, 30, 0, TransactKind::Withdraw)
            .unwrap()
            .len(),
        3
    );
    assert_eq!(max_single_spend(&t, TransactKind::Withdraw), 30);
    assert_eq!(max_single_spend(&t, TransactKind::Transfer), 20);
}

#[test]
fn selection_respects_max_inputs_and_rejects_bad_candidates() {
    let w = notes(&[(1, 10), (2, 10), (3, 10)]);
    // a 2-slot payment request
    assert!(matches!(
        select_inputs_within(&w, 25, 0, TransactKind::Withdraw, 2),
        Err(FlowError::NeedsConsolidation {
            max_single_spend: 20
        })
    ));
    assert_eq!(
        select_inputs_within(&w, 20, 0, TransactKind::Withdraw, 2)
            .unwrap()
            .len(),
        2
    );
    is_invalid(
        select_inputs_within(&w, 5, 0, TransactKind::Withdraw, 0),
        "at least one",
    );
    is_invalid(
        select_inputs(&w, 0, 0, TransactKind::Withdraw),
        "nothing to spend",
    );
    is_invalid(
        select_inputs(&w, u128::MAX, 1, TransactKind::Withdraw),
        "2^128",
    );
    let mut dup = w.clone();
    dup.push(w[0]);
    is_invalid(select_inputs(&dup, 5, 0, TransactKind::Withdraw), "twice");
    let mut mixed = w.clone();
    mixed[1].note.token = NATIVE_ASSET;
    is_invalid(
        select_inputs(&mixed, 5, 0, TransactKind::Withdraw),
        "one token",
    );
    let mut foreign = w.clone();
    foreign[2].note.owner = recipient();
    is_invalid(
        select_inputs(&foreign, 5, 0, TransactKind::Withdraw),
        "one account",
    );
    // max_single_spend never fails: repeats are counted once
    assert_eq!(max_single_spend(&dup, TransactKind::Withdraw), 30);
    assert_eq!(max_single_spend(&[], TransactKind::Transfer), 0);
}

#[test]
fn selection_handles_huge_values() {
    let big = u128::MAX / 2 + 1;
    let w = notes(&[(1, big), (2, big)]);
    assert_eq!(max_single_spend(&w, TransactKind::Withdraw), u128::MAX);
    let picked = select_inputs(&w, u128::MAX - 1, 0, TransactKind::Withdraw).unwrap();
    assert_eq!(picked.len(), 2);
    // Σ = 2^128: the planner refuses rather than wrap (amountOut < 2^128 in-circuit)
    let r = plan_transact(
        &picked,
        u128::MAX - 1,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(r.outputs.iter().map(|o| o.output.value).sum::<u128>(), 2);
    assert_eq!(r.amount_out, u128::MAX - 1);
    let same = notes(&[(1, big), (1, big)]);
    is_invalid(
        plan_transact(
            &same,
            0,
            0,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut counter48(0),
        ),
        "2^128",
    );
    // Σ = 2^128 covers amount 2^128 − 1 + fee 1, but amountOut would not fit the circuit
    is_invalid(
        plan_transact(
            &w,
            u128::MAX,
            1,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut counter48(0),
        ),
        "2^128",
    );
}

/// Reference planner math (independent of the crate): `M` for labels in this
/// order with these totals.
fn reference_outputs(totals: &[u128], amount: u128, fee: u128, transfer: bool) -> usize {
    let (mut sent, mut total) = (amount, amount + fee);
    let mut m = 0;
    for &t in totals {
        m += 1;
        let deduct = total.min(t);
        let s = sent.min(t);
        if transfer && sent > 0 {
            m += 1;
            sent -= s;
        }
        total -= deduct;
    }
    m
}

/// Every ordering of `0..n`.
fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for i in 0..=p.len() {
            let mut q = p.clone();
            q.insert(i, n - 1);
            out.push(q);
        }
    }
    out
}

/// Brute force over every subset of ≤ 5 non-zero notes and every label order.
fn brute_feasible(
    notes: &[SpendNote],
    amount: u128,
    fee: u128,
    kind: TransactKind,
    max_inputs: usize,
) -> (bool, u128) {
    let nz: Vec<&SpendNote> = notes.iter().filter(|s| s.note.value > 0).collect();
    let transfer = kind == TransactKind::Transfer;
    let mut feasible = false;
    let mut max_amount = 0u128; // largest Σ with amount = Σ, fee 0 that fits
    for mask in 1u32..(1 << nz.len()) {
        let set: Vec<&SpendNote> = (0..nz.len())
            .filter(|i| mask >> i & 1 == 1)
            .map(|i| nz[i])
            .collect();
        if set.len() > max_inputs {
            continue;
        }
        let mut labels: Vec<(Field, u128)> = Vec::new();
        for s in &set {
            match labels.iter_mut().find(|(l, _)| *l == s.note.label) {
                Some(e) => e.1 += s.note.value,
                None => labels.push((s.note.label, s.note.value)),
            }
        }
        let sum: u128 = labels.iter().map(|(_, t)| t).sum();
        for order in permutations(labels.len()) {
            let totals: Vec<u128> = order.iter().map(|&i| labels[i].1).collect();
            if sum >= amount + fee && reference_outputs(&totals, amount, fee, transfer) <= 5 {
                feasible = true;
            }
            if reference_outputs(&totals, sum, 0, transfer) <= 5 {
                max_amount = max_amount.max(sum);
            }
        }
    }
    (feasible, max_amount)
}

/// What the documented `select_inputs` policy must return.
#[derive(Debug, PartialEq)]
enum Policy {
    /// Stages 1 and 2: exactly these notes, in this order.
    Exact(Vec<SpendNote>),
    /// Stage 3: the minimal `(N, M)` over every subset and label order.
    Multi { n: usize, m: usize },
    /// No `≤ 5`-note, `≤ 5`-output spend exists.
    Infeasible,
}

/// The rustdoc's tie-break policy by brute force (independent of the
/// crate's search): 1. the smallest single note covering the target (ties by
/// commitment); 2. one label, the fewest of its largest notes (value desc,
/// commitment asc), then the smallest excess, then the lowest label; 3. the
/// lexicographic minimum `(N, M)` over every subset of `≤ max_inputs` notes
/// and every label order.
fn brute_policy(
    notes: &[SpendNote],
    amount: u128,
    fee: u128,
    kind: TransactKind,
    max_inputs: usize,
) -> Policy {
    let target = amount + fee;
    let key = |s: &SpendNote| s.note.commitment().unwrap().to_bytes_be();
    let nz: Vec<SpendNote> = notes.iter().filter(|s| s.note.value > 0).copied().collect();
    // 1. one note
    if let Some(best) = nz
        .iter()
        .filter(|s| s.note.value >= target)
        .min_by_key(|s| (s.note.value, key(s)))
    {
        return Policy::Exact(vec![*best]);
    }
    // 2. one label
    let mut labels: Vec<Field> = Vec::new();
    for s in &nz {
        if !labels.contains(&s.note.label) {
            labels.push(s.note.label);
        }
    }
    // (k, excess, label) and the pick
    type Best = ((usize, u128, [u8; 32]), Vec<SpendNote>);
    let mut best: Option<Best> = None;
    for &l in &labels {
        let mut of: Vec<SpendNote> = nz.iter().filter(|s| s.note.label == l).copied().collect();
        of.sort_by(|a, b| b.note.value.cmp(&a.note.value).then(key(a).cmp(&key(b))));
        for k in 2..=max_inputs.min(of.len()) {
            let sum: u128 = of[..k].iter().map(|s| s.note.value).sum();
            if sum >= target {
                let k3 = (k, sum - target, l.to_bytes_be());
                if best.as_ref().map_or(true, |(b, _)| k3 < *b) {
                    best = Some((k3, of[..k].to_vec()));
                }
                break;
            }
        }
    }
    if let Some((_, picked)) = best {
        return Policy::Exact(picked);
    }
    // 3. several labels: minimal (N, M) over every subset and label order
    let transfer = kind == TransactKind::Transfer;
    let mut min: Option<(usize, usize)> = None;
    for mask in 1u32..(1 << nz.len()) {
        let set: Vec<&SpendNote> = (0..nz.len())
            .filter(|i| mask >> i & 1 == 1)
            .map(|i| &nz[i])
            .collect();
        if set.len() > max_inputs {
            continue;
        }
        let mut totals: Vec<(Field, u128)> = Vec::new();
        for s in &set {
            match totals.iter_mut().find(|(l, _)| *l == s.note.label) {
                Some(e) => e.1 += s.note.value,
                None => totals.push((s.note.label, s.note.value)),
            }
        }
        if totals.iter().map(|(_, t)| t).sum::<u128>() < target {
            continue;
        }
        for order in permutations(totals.len()) {
            let t: Vec<u128> = order.iter().map(|&i| totals[i].1).collect();
            let m = reference_outputs(&t, amount, fee, transfer);
            if m <= 5 && min.map_or(true, |b| (set.len(), m) < b) {
                min = Some((set.len(), m));
            }
        }
    }
    match min {
        Some((n, m)) => Policy::Multi { n, m },
        None => Policy::Infeasible,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(160))]

    /// `select_inputs` finds a spend exactly when one exists (brute force over
    /// all subsets and label orders), and what it returns plans into an
    /// existing circuit without zero-value notes; `max_single_spend` is the
    /// brute-force maximum and always selectable.
    #[test]
    fn selection_is_complete_and_sound(
        spec in prop::collection::vec((1u64..5, 0u128..25), 1..8),
        amount in 0u128..80,
        fee in 0u128..10,
        transfer in any::<bool>(),
        max_inputs in 1usize..6,
    ) {
        let wallet = notes(&spec);
        let kind = if transfer { TransactKind::Transfer } else { TransactKind::Withdraw };
        let target = amount + fee;
        let total: u128 = wallet.iter().map(|s| s.note.value).sum();
        let (feasible, _) = brute_feasible(&wallet, amount, fee, kind, max_inputs);
        let got = select_inputs_within(&wallet, amount, fee, kind, max_inputs);
        if target == 0 {
            prop_assert!(matches!(got, Err(FlowError::Invalid(_))));
            return Ok(());
        }
        match got {
            Ok(picked) => {
                prop_assert!(feasible);
                prop_assert!(!picked.is_empty() && picked.len() <= max_inputs);
                prop_assert!(picked.iter().all(|s| s.note.value > 0));
                prop_assert!(picked.iter().map(|s| s.note.value).sum::<u128>() >= target);
                let slots = if transfer && amount > 0 { RecipientSlots::Address { owner: recipient() } } else { RecipientSlots::None };
                let plan = plan_transact(&picked, amount, fee, kind, &slots, &mut counter48(0));
                prop_assert!(plan.is_ok(), "{:?}", plan);
                let plan = plan.unwrap();
                // The documented tie-breaks (review F3: mutants S05, S09):
                // the exact pick in stages 1-2, the minimal (N, M) in stage 3.
                match brute_policy(&wallet, amount, fee, kind, max_inputs) {
                    Policy::Exact(want) => prop_assert_eq!(&picked, &want),
                    Policy::Multi { n, m } => {
                        prop_assert_eq!(picked.len(), n);
                        prop_assert_eq!(plan.outputs.len(), m);
                    }
                    Policy::Infeasible => prop_assert!(false, "picked an infeasible spend"),
                }
            }
            Err(FlowError::InsufficientValue { needed, available }) => {
                prop_assert_eq!(needed, target);
                prop_assert_eq!(available, total);
                prop_assert!(total < target);
            }
            Err(FlowError::NeedsConsolidation { max_single_spend }) => {
                prop_assert!(!feasible, "a feasible spend was missed");
                prop_assert_eq!(brute_policy(&wallet, amount, fee, kind, max_inputs), Policy::Infeasible);
                prop_assert!(total >= target);
                prop_assert!(max_single_spend < target);
            }
            Err(e) => prop_assert!(false, "{e}"),
        }
        if max_inputs == 5 {
            let max = max_single_spend(&wallet, kind);
            let (_, brute_max) = brute_feasible(&wallet, 0, 0, kind, 5);
            prop_assert_eq!(max, brute_max);
            if max > 0 {
                prop_assert!(select_inputs(&wallet, max, 0, kind).is_ok());
            }
        }
    }

    /// The documented tie-breaks on fragmented wallets (many small notes in a
    /// few labels, targets that need several notes), where the stage-3 order
    /// "fewest notes, then fewest outputs" decides (review F3, mutant S05).
    #[test]
    fn selection_tie_breaks_on_fragmented_wallets(
        spec in prop::collection::vec((1u64..5, 1u128..12), 6..11),
        amount in 15u128..70,
        fee in 0u128..4,
        transfer in any::<bool>(),
    ) {
        let wallet = notes(&spec);
        let kind = if transfer { TransactKind::Transfer } else { TransactKind::Withdraw };
        let want = brute_policy(&wallet, amount, fee, kind, 5);
        match select_inputs(&wallet, amount, fee, kind) {
            Ok(picked) => {
                let slots = if transfer { RecipientSlots::Address { owner: recipient() } } else { RecipientSlots::None };
                let plan = plan_transact(&picked, amount, fee, kind, &slots, &mut counter48(0)).unwrap();
                match want {
                    Policy::Exact(w) => prop_assert_eq!(picked, w),
                    Policy::Multi { n, m } => {
                        prop_assert_eq!((picked.len(), plan.outputs.len()), (n, m));
                    }
                    Policy::Infeasible => prop_assert!(false, "picked an infeasible spend"),
                }
            }
            Err(FlowError::NeedsConsolidation { .. }) => prop_assert_eq!(want, Policy::Infeasible),
            Err(FlowError::InsufficientValue { .. }) => {
                prop_assert!(wallet.iter().map(|s| s.note.value).sum::<u128>() < amount + fee);
            }
            Err(e) => prop_assert!(false, "{e}"),
        }
    }

    /// The plan always conserves value per label and globally, keeps the SDK's
    /// output order, and draws exactly one secret per known-secret output.
    #[test]
    fn plans_conserve_value(
        spec in prop::collection::vec((1u64..4, 0u128..50), 1..6),
        amount in 0u128..100,
        fee in 0u128..20,
        transfer in any::<bool>(),
    ) {
        let inputs = notes(&spec);
        let kind = if transfer { TransactKind::Transfer } else { TransactKind::Withdraw };
        let slots = if transfer { RecipientSlots::Address { owner: recipient() } } else { RecipientSlots::None };
        let mut draws = 0;
        let mut entropy = counter48(0);
        let r = plan_transact(&inputs, amount, fee, kind, &slots, &mut || { draws += 1; entropy() });
        let total: u128 = inputs.iter().map(|s| s.note.value).sum();
        match r {
            Ok(plan) => {
                let out: u128 = plan.outputs.iter().map(|o| o.output.value).sum();
                prop_assert_eq!(out + plan.amount_out, total);
                prop_assert_eq!(plan.amount_out, if transfer { fee } else { amount + fee });
                prop_assert_eq!(plan.recipients().map(|o| o.output.value).sum::<u128>(), if transfer { amount } else { 0 });
                prop_assert_eq!(draws, plan.outputs.len());
                let first_recipient = plan.outputs.iter().position(|o| o.role == Role::Recipient).unwrap_or(plan.outputs.len());
                prop_assert!(plan.outputs[first_recipient..].iter().all(|o| o.role == Role::Recipient));
                for o in &plan.outputs {
                    let label_in: u128 = inputs.iter().filter(|s| s.note.label == o.output.label).map(|s| s.note.value).sum();
                    let label_out: u128 = plan.outputs.iter().filter(|p| p.output.label == o.output.label).map(|p| p.output.value).sum();
                    prop_assert!(label_out <= label_in);
                }
            }
            Err(FlowError::InsufficientValue { .. }) => prop_assert!(total < amount + fee),
            Err(FlowError::Dimensions { outputs, .. }) => { prop_assert!(outputs > 5); prop_assert_eq!(draws, 0); }
            Err(e) => prop_assert!(false, "{e}"),
        }
    }
}

// --- plan_transact refusals and draw order ------------------------------------------

#[test]
fn plan_refuses_inconsistent_requests() {
    let w = notes(&[(1, 40), (2, 40)]);
    let none = RecipientSlots::None;
    let bob = RecipientSlots::Address { owner: recipient() };
    let mut e = counter48(0);
    is_invalid(
        plan_transact(&[], 1, 0, TransactKind::Withdraw, &none, &mut e),
        "1..=5",
    );
    is_invalid(
        plan_transact(
            &notes(&[(1, 1); 6]),
            1,
            0,
            TransactKind::Withdraw,
            &none,
            &mut e,
        ),
        "1..=5",
    );
    is_invalid(
        plan_transact(&[w[0], w[0]], 1, 0, TransactKind::Withdraw, &none, &mut e),
        "twice",
    );
    let mut foreign = w.clone();
    foreign[1].note.owner = recipient();
    is_invalid(
        plan_transact(&foreign, 1, 0, TransactKind::Withdraw, &none, &mut e),
        "one account",
    );
    // mixed token is reported before insufficiency, as the SDK does (E9)
    let mut mixed = w.clone();
    mixed[1].note.token = NATIVE_ASSET;
    is_invalid(
        plan_transact(&mixed, 1000, 0, TransactKind::Withdraw, &none, &mut e),
        "same token",
    );
    is_invalid(
        plan_transact(&w, 10, 0, TransactKind::Withdraw, &bob, &mut e),
        "withdrawal has no recipient",
    );
    is_invalid(
        plan_transact(&w, 10, 0, TransactKind::Transfer, &none, &mut e),
        "needs recipient slots",
    );
    // a fee-only transfer (same-label merge paying a relayer) needs no recipient
    let merge = plan_transact(
        &notes(&[(1, 30), (1, 12)]),
        0,
        2,
        TransactKind::Transfer,
        &none,
        &mut e,
    )
    .unwrap();
    assert_eq!(merge.circuit.name(), "transact_2x1");
    assert_eq!((merge.amount_out, merge.outputs[0].output.value), (2, 40));
    // amount + fee beyond u128: insufficient (needed saturates), never a wrap
    assert!(matches!(
        plan_transact(&w, u128::MAX, 1, TransactKind::Withdraw, &none, &mut e),
        Err(FlowError::InsufficientValue {
            needed: u128::MAX,
            available: 80
        })
    ));
}

#[test]
fn plan_refuses_bad_recipient_slots() {
    let w = notes(&[(1, 40), (2, 40)]);
    let mut e = counter48(0);
    let t = TransactKind::Transfer;
    is_invalid(
        plan_transact(&w, 50, 0, t, &RecipientSlots::Positional(vec![]), &mut e),
        "at least one hash",
    );
    // two inputs, one slot: the SDK's slot-count rule (labels never outnumber
    // inputs, so it also covers "fewer hashes than labels")
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::Positional(vec![Field::from(1u64)]),
            &mut e,
        ),
        "exceed the 1 recipient slots",
    );
    // payment-request slot bound: 3 inputs, 2 slots
    let three = notes(&[(1, 40), (1, 5), (2, 40)]);
    is_invalid(
        plan_transact(
            &three,
            50,
            0,
            t,
            &RecipientSlots::Positional(vec![Field::from(1u64), Field::from(2u64)]),
            &mut e,
        ),
        "exceed",
    );
    let (l1, l2, l3) = (Field::from(1u64), Field::from(2u64), Field::from(3u64));
    let h = Field::from(77u64);
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::ByLabel(vec![(l1, h), (l1, h), (l2, h)]),
            &mut e,
        ),
        "twice",
    );
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::ByLabel(vec![(l1, h)]),
            &mut e,
        ),
        "no recipient hash",
    );
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::ByLabel(vec![(l1, h), (l2, h), (l3, h)]),
            &mut e,
        ),
        "which no input",
    );
    // notes nobody can ever spend
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::Address {
                owner: Address::ZERO,
            },
            &mut e,
        ),
        "zero address",
    );
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::Positional(vec![Field::from(1u64), Field::ZERO]),
            &mut e,
        ),
        "hash is zero",
    );
    is_invalid(
        plan_transact(
            &w,
            50,
            0,
            t,
            &RecipientSlots::ByLabel(vec![(l1, h), (l2, Field::ZERO)]),
            &mut e,
        ),
        "hash is zero",
    );
    // ByLabel maps by label, not by position
    let plan = plan_transact(
        &w,
        50,
        0,
        t,
        &RecipientSlots::ByLabel(vec![(l2, Field::from(22u64)), (l1, Field::from(11u64))]),
        &mut e,
    )
    .unwrap();
    let rc: Vec<(Field, Field)> = plan
        .recipients()
        .map(|o| (o.output.label, o.output.note_address_hash))
        .collect();
    assert_eq!(rc, vec![(l1, Field::from(11u64)), (l2, Field::from(22u64))]);
    assert!(plan
        .recipients()
        .all(|o| o.secret.is_none() && o.owner.is_none()));
}

#[test]
fn plan_draws_secrets_in_the_documented_order() {
    let w = notes(&[(1, 40), (2, 40), (1, 10)]);
    let owner = signer();
    let to = recipient();
    let secret = |k: u64| Field::from(k);
    let q = (1..=6).map(|k| entropy_of(secret(k))).collect();
    let plan = plan_transact(
        &w,
        70,
        5,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: to },
        &mut queue48(q),
    )
    .unwrap();
    // labels in first-occurrence order: 1 (50), 2 (40); fee + amount drain label 1 first
    assert_eq!(plan.circuit.name(), "transact_3x4");
    type Row = (Role, Field, Option<Field>, Option<Address>, u128);
    let got: Vec<Row> = plan
        .outputs
        .iter()
        .map(|o| (o.role, o.output.label, o.secret, o.owner, o.output.value))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                Role::Change,
                Field::from(1u64),
                Some(secret(1)),
                Some(owner),
                0
            ),
            (
                Role::Change,
                Field::from(2u64),
                Some(secret(3)),
                Some(owner),
                15
            ),
            (
                Role::Recipient,
                Field::from(1u64),
                Some(secret(2)),
                Some(to),
                50
            ),
            (
                Role::Recipient,
                Field::from(2u64),
                Some(secret(4)),
                Some(to),
                20
            ),
        ]
    );
    for o in &plan.outputs {
        assert_eq!(
            o.output.note_address_hash,
            note::note_address_hash(o.owner.unwrap(), o.secret.unwrap()).unwrap()
        );
    }
    assert_eq!(plan.recipient_notes().len(), 2);
    assert_eq!(
        plan.change_notes()
            .iter()
            .map(|n| n.value)
            .collect::<Vec<_>>(),
        vec![0, 15]
    );
    // 48 bytes are reduced mod p like the SDK's generateSecret
    let wide = [0xffu8; 48];
    let plan = plan_transact(
        &w[..1],
        1,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || wide,
    )
    .unwrap();
    assert_eq!(plan.outputs[0].secret, Some(v2::secret_from_entropy(&wide)));
}

#[test]
fn plan_refuses_repeated_commitments_from_a_broken_rng() {
    // transfer to self, 60 -> change 30 + recipient 30. Two different draws
    // that reduce to the same secret (5 and 5 + p: the entropy check sees
    // distinct bytes) give the same commitment twice.
    let w = notes(&[(1, 60)]);
    let me = RecipientSlots::Address { owner: signer() };
    let five_plus_p: [u8; 48] = hex::decode(
        "0000000000000000000000000000000030644e72e131a029b85045b68181585d\
         2833e84879b9709143e1f593f0000006",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_eq!(
        v2::secret_from_entropy(&five_plus_p),
        v2::secret_from_entropy(&entropy_of(Field::from(5u64)))
    );
    is_invalid(
        plan_transact(
            &w,
            30,
            0,
            TransactKind::Transfer,
            &me,
            &mut queue48(vec![entropy_of(Field::from(5u64)), five_plus_p]),
        ),
        "share a commitment",
    );
    // The same bytes twice are refused as a repeated draw (see
    // review_sec6_plan_refuses_zero_and_repeated_draws).
    is_invalid(
        plan_transact(&w, 30, 0, TransactKind::Transfer, &me, &mut || [9; 48]),
        "repeats an earlier one",
    );
    // an output equal to the spent note
    let input_secret = w[0].note.secret;
    is_invalid(
        plan_transact(
            &w,
            0,
            0,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut || entropy_of(input_secret),
        ),
        "share a commitment",
    );
}

// --- transact_note_data ---------------------------------------------------------------

fn transfer_plan(slots: RecipientSlots) -> TransactPlan {
    plan_transact(
        &notes(&[(1, 60), (2, 40)]),
        80,
        0,
        TransactKind::Transfer,
        &slots,
        &mut counter48(50),
    )
    .unwrap()
}

#[test]
fn note_data_refuses_mismatched_delivery_and_bad_entropy() {
    let keys = sender_keys();
    let vk = keys.viewing_public_key();
    let rk = recipient_keys().viewing_public_key();
    let by_address = transfer_plan(RecipientSlots::Address { owner: recipient() });
    let positional = transfer_plan(RecipientSlots::Positional(vec![
        Field::from(3u64),
        Field::from(4u64),
    ]));
    let pr = Delivery::PaymentRequest {
        public_key: rk,
        tag: [0xd4; 32],
    };
    is_invalid(
        transact_note_data(
            &positional,
            &vk,
            &Delivery::Discoverable { viewing_key: rk },
            &mut seals(0),
        ),
        "needs its secret",
    );
    is_invalid(
        transact_note_data(&by_address, &vk, &pr, &mut seals(0)),
        "not secrets",
    );
    is_invalid(
        transact_note_data(
            &positional,
            &vk,
            &Delivery::PaymentRequest {
                public_key: rk,
                tag: [0; 32],
            },
            &mut seals(0),
        ),
        "non-zero",
    );
    is_invalid(
        transact_note_data(
            &positional,
            &vk,
            &Delivery::PaymentRequest {
                public_key: [0; 32],
                tag: [1; 32],
            },
            &mut seals(0),
        ),
        "non-zero",
    );
    is_invalid(
        transact_note_data(&by_address, &[0; 32], &Delivery::OutOfBand, &mut seals(0)),
        "own viewing key",
    );
    // zero or repeated randomness
    let zero_hint = || SealEntropy {
        ephemeral_secret: [1; 32],
        nonce: [2; 24],
        hint: [0; 32],
    };
    is_invalid(
        transact_note_data(&by_address, &vk, &Delivery::OutOfBand, &mut { zero_hint }),
        "zero hint",
    );
    let mut k = 0u8;
    let same_nonce = move || {
        k += 1;
        SealEntropy {
            ephemeral_secret: [k; 32],
            nonce: [2; 24],
            hint: [k; 32],
        }
    };
    is_invalid(
        transact_note_data(&by_address, &vk, &Delivery::OutOfBand, &mut { same_nonce }),
        "repeated",
    );
    let mut k = 0u8;
    let same_hint = move || {
        k += 1;
        SealEntropy {
            ephemeral_secret: [k; 32],
            nonce: [k; 24],
            hint: [7; 32],
        }
    };
    is_invalid(
        transact_note_data(
            &by_address,
            &vk,
            &Delivery::Discoverable { viewing_key: rk },
            &mut { same_hint },
        ),
        "repeated",
    );
    // The shared tag of a payment request is not a repeated random hint.
    let nd = transact_note_data(&positional, &vk, &pr, &mut seals(0)).unwrap();
    assert_eq!(nd.len(), 4);
    assert_eq!((nd[2].hint, nd[3].hint), ([0xd4; 32], [0xd4; 32]));
}

#[test]
fn note_data_counts_and_contents() {
    let keys = sender_keys();
    let rcpt = recipient_keys();
    let plan = transfer_plan(RecipientSlots::Address { owner: recipient() });
    assert_eq!(plan.circuit.name(), "transact_2x4");
    let oob = transact_note_data(
        &plan,
        &keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(0),
    )
    .unwrap();
    assert_eq!(oob.len(), 2, "out of band: change only");
    let disc = transact_note_data(
        &plan,
        &keys.viewing_public_key(),
        &Delivery::Discoverable {
            viewing_key: rcpt.viewing_public_key(),
        },
        &mut seals(0),
    )
    .unwrap();
    assert_eq!(disc.len(), 4);
    for (i, (o, nd)) in plan.outputs.iter().zip(&disc).enumerate() {
        assert_eq!(nd.data.len(), 196);
        let who = if o.role == Role::Change { &keys } else { &rcpt };
        assert_eq!(
            who.open_note(&nd.data),
            Some(NotePayload::full(&o.note(plan.token).unwrap())),
            "{i}"
        );
        // nobody else can open it
        let other = if o.role == Role::Change { &rcpt } else { &keys };
        assert_eq!(other.open_note(&nd.data), None);
    }
    // the change payloads are the same whatever the delivery (same entropy)
    assert_eq!(oob[..], disc[..2]);
    // a withdrawal ignores the delivery
    let w = plan_transact(
        &notes(&[(1, 60)]),
        10,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    for d in [
        Delivery::OutOfBand,
        Delivery::Discoverable {
            viewing_key: [0; 32],
        },
    ] {
        assert_eq!(
            transact_note_data(&w, &keys.viewing_public_key(), &d, &mut seals(0))
                .unwrap()
                .len(),
            1
        );
    }
}

#[test]
fn note_data_and_inputs_refuse_tampered_plans() {
    let keys = sender_keys();
    let vk = keys.viewing_public_key();
    let good = transfer_plan(RecipientSlots::Address { owner: recipient() });
    let mut tamper: Vec<(&str, TransactPlan)> = Vec::new();
    let mut p = good.clone();
    p.outputs[0].output.note_address_hash = Field::from(1u64);
    tamper.push(("not P(owner, secret)", p));
    let mut p = good.clone();
    p.outputs[2].owner = None;
    tamper.push(("go together", p));
    let mut p = good.clone();
    p.outputs.swap(1, 2);
    tamper.push(("before recipient", p));
    let mut p = good.clone();
    p.circuit = Circuit::Transact {
        inputs: 2,
        outputs: 3,
    };
    tamper.push(("circuit", p));
    let mut p = good.clone();
    p.amount_out = 1;
    tamper.push(("amount_out", p));
    let mut p = good.clone();
    p.outputs[0].owner = Some(recipient());
    tamper.push(("owner's secret", p));
    let mut p = good.clone();
    p.outputs.remove(1);
    p.circuit = Circuit::Transact {
        inputs: 2,
        outputs: 3,
    };
    tamper.push(("one change note per input label", p));
    let mut p = good.clone();
    p.inputs.clear();
    tamper.push(("no input notes", p));
    for (needle, plan) in tamper {
        is_invalid(
            transact_note_data(&plan, &vk, &Delivery::OutOfBand, &mut seals(0)),
            needle,
        );
    }
    let mut p = good.clone();
    p.outputs.extend(good.outputs.clone());
    p.circuit = Circuit::Transact {
        inputs: 2,
        outputs: 8,
    };
    assert!(matches!(
        transact_note_data(&p, &vk, &Delivery::OutOfBand, &mut seals(0)),
        Err(FlowError::Dimensions {
            inputs: 2,
            outputs: 8
        })
    ));
}

// --- transact_inputs -------------------------------------------------------------------

#[test]
fn inputs_check_note_data_routing_registration_and_approval() {
    let wallet = notes(&[(1, 60), (2, 40)]);
    let world = World::new(&wallet);
    let keys = &world.keys;
    let vk = keys.viewing_public_key();
    let plan = plan_transact(
        &wallet,
        70,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let nd = transact_note_data(&plan, &vk, &Delivery::OutOfBand, &mut seals(0)).unwrap();
    let params = direct_params(world.owner);
    let build = |plan: &TransactPlan,
                 params: &TransactParams,
                 nd: &[NoteData],
                 keystore: &LeanImt,
                 asp: &LeanImt,
                 state: &StateTree| {
        transact_inputs(plan, params, nd, keys, state, keystore, asp)
    };
    let ok = build(
        &plan,
        &params,
        &nd,
        &world.keystore,
        &world.asp,
        &world.state,
    )
    .unwrap();
    assert_eq!(ok.circuit(), plan.circuit);
    assert_eq!(ok.context, transact_context(&params, &nd));
    assert_eq!(
        ok.public_signals().unwrap()[..2],
        plan.nullifiers(keys.nullifying_key()).unwrap()[..]
    );

    // note data: wrong count, not ours, out of order
    is_invalid(
        build(
            &plan,
            &params,
            &nd[..1],
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "entries",
    );
    let foreign = transact_note_data(
        &plan,
        &recipient_keys().viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(0),
    )
    .unwrap();
    is_invalid(
        build(
            &plan,
            &params,
            &foreign,
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "does not announce",
    );
    let swapped = vec![nd[1].clone(), nd[0].clone()];
    is_invalid(
        build(
            &plan,
            &params,
            &swapped,
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "does not announce",
    );
    // a withdrawal's routing fee must be the planned fee, and canonical
    let fee7 = TransactParams {
        processor: world.owner,
        data: v2::payout_routing_data(world.owner, world.owner, 7, 0),
    };
    is_invalid(
        build(&plan, &fee7, &nd, &world.keystore, &world.asp, &world.state),
        "routing fee",
    );
    let to_zero = TransactParams {
        processor: world.owner,
        data: v2::payout_routing_data(Address::ZERO, world.owner, 0, 0),
    };
    is_invalid(
        build(
            &plan,
            &to_zero,
            &nd,
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "zero address",
    );
    let opaque = TransactParams {
        processor: world.owner,
        data: vec![0xee; 40],
    };
    is_invalid(
        build(
            &plan,
            &opaque,
            &nd,
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "128 bytes",
    );
    // not registered: the leaf of these keys is missing
    let empty_ks = LeanImt::from_leaves(&[Field::from(5u64)]).unwrap();
    assert!(matches!(
        build(&plan, &params, &nd, &empty_ks, &world.asp, &world.state),
        Err(FlowError::NotRegistered)
    ));
    // registered at another index (an uncommitted rotation): the same typed
    // remedy as rotation_tx and prepare_ragequit (review m4)
    let rotated = LeanImt::from_leaves(&[keys
        .with_revocable_key_index(1)
        .keystore_leaf(world.owner)
        .unwrap()])
    .unwrap();
    assert!(matches!(
        build(&plan, &params, &nd, &rotated, &world.asp, &world.state),
        Err(FlowError::StaleKeyIndex {
            keys: 0,
            registered: 1
        })
    ));
    // label 2 not approved
    let asp1 = LeanImt::from_leaves(&[note::asp_leaf(Field::from(1u64)).unwrap()]).unwrap();
    assert!(matches!(
        build(&plan, &params, &nd, &world.keystore, &asp1, &world.state),
        Err(FlowError::LabelNotApproved { label }) if label == Field::from(2u64)
    ));
    // an input missing from the state tree (or at another timestamp)
    let mut moved = plan.clone();
    moved.inputs[1].timestamp += 1;
    is_invalid(
        build(
            &moved,
            &params,
            &nd,
            &world.keystore,
            &world.asp,
            &world.state,
        ),
        "state tree",
    );

    // A transfer binds the relayer's opaque data verbatim.
    let tplan = plan_transact(
        &wallet,
        70,
        3,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: recipient() },
        &mut counter48(0),
    )
    .unwrap();
    let tnd = transact_note_data(
        &tplan,
        &vk,
        &Delivery::Discoverable {
            viewing_key: recipient_keys().viewing_public_key(),
        },
        &mut seals(0),
    )
    .unwrap();
    let relayer = TransactParams {
        processor: Address([0x33; 20]),
        data: vec![0xee; 40],
    };
    let t = build(
        &tplan,
        &relayer,
        &tnd,
        &world.keystore,
        &world.asp,
        &world.state,
    )
    .unwrap();
    assert_eq!(t.amount_out, 3);
    assert_eq!(t.token_out, TOKEN);
    assert_eq!(t.circuit().name(), "transact_2x4");
    // only the change part of the note data is required to be ours
    let tnd_oob = transact_note_data(&tplan, &vk, &Delivery::OutOfBand, &mut seals(0)).unwrap();
    assert!(build(
        &tplan,
        &relayer,
        &tnd_oob,
        &world.keystore,
        &world.asp,
        &world.state
    )
    .is_ok());
}

#[test]
fn inputs_against_a_predicted_registration_root() {
    let wallet = notes(&[(1, 60)]);
    let world = World::new(&wallet);
    let unregistered = v2::KeystoreTree::new();
    let predicted = unregistered
        .with_pending_registration(world.keys.keystore_leaf(world.owner).unwrap(), 1 << 18)
        .unwrap();
    let plan = plan_transact(
        &wallet,
        60,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let nd = transact_note_data(
        &plan,
        &world.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(0),
    )
    .unwrap();
    let inputs = transact_inputs(
        &plan,
        &direct_params(world.owner),
        &nd,
        &world.keys,
        &world.state,
        &predicted,
        &world.asp,
    )
    .unwrap();
    assert_eq!(inputs.keystore_root, predicted.root().unwrap());
}

// --- direct_params ---------------------------------------------------------------------

#[test]
fn direct_params_match_live_self_submissions() {
    // SDK T1 (prepareTransfer defaults): processor = relay = owner -> (owner, owner, 0, 0)
    let d = json(FLOWS);
    let t1 = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| s(&r["case"]).starts_with("T1 "))
        .unwrap();
    let p = direct_params(addr(&d["owner"]));
    assert_eq!(p.processor, addr(&t1["processor"]));
    assert_eq!(p.data, bytes(&t1["transactParamsData"]));
    assert_eq!(p.data.len(), 128);
    // and the live self-submitted transfer on Sepolia (critique X3)
    let spends = json(SPENDS);
    let tx = spends["txs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| s(&t["kind"]).starts_with("self-submitted transfer"))
        .unwrap();
    let call = IPoolVault::transactCall::abi_decode(&bytes(&tx["input"])).unwrap();
    let from = addr(&tx["from"]);
    assert_eq!(call._transactParams.data.to_vec(), direct_params(from).data);
    assert_eq!(call._transactParams.processor.0 .0, from.0);
}

// --- verify_spend ------------------------------------------------------------------------

fn meta(block: u64, log_index: u64, tx: u8) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [tx; 32],
        block_timestamp: None,
    }
}

fn transacted(c: &[u64], n: &[u64], tx: u8) -> ChainEvent {
    ChainEvent {
        meta: meta(5, tx as u64, tx),
        event: Event::Transacted {
            commitments: c.iter().map(|&x| Field::from(x)).collect(),
            nullifiers: n.iter().map(|&x| Field::from(x)).collect(),
            asset: TOKEN,
            withdrawn: 1,
            caller: Address([1; 20]),
        },
    }
}

#[test]
fn verify_spend_matches_one_transacted_log() {
    let f = |xs: &[u64]| xs.iter().map(|&x| Field::from(x)).collect::<Vec<_>>();
    let other = ChainEvent {
        meta: meta(5, 0, 1),
        event: Event::Deposited {
            commitment: Field::from(10u64),
            asset: TOKEN,
            value: 1,
        },
    };
    let events = vec![
        other,
        transacted(&[10, 11], &[20, 21], 2),
        transacted(&[12], &[22], 3),
    ];
    assert_eq!(
        verify_spend(&events, &f(&[20, 21]), &f(&[10, 11]))
            .unwrap()
            .tx_hash,
        [2; 32]
    );
    assert_eq!(
        verify_spend(&events, &f(&[21]), &f(&[10, 11]))
            .unwrap()
            .tx_hash,
        [2; 32],
        "a subset of nullifiers"
    );
    assert_eq!(
        verify_spend(&events, &f(&[22]), &f(&[12])).unwrap().tx_hash,
        [3; 32],
        "the right one of a batch"
    );
    is_invalid(
        verify_spend(&events, &f(&[20, 21]), &f(&[11, 10])),
        "not into the planned outputs",
    );
    is_invalid(
        verify_spend(&events, &f(&[20, 21]), &f(&[10])),
        "not into the planned outputs",
    );
    is_invalid(
        verify_spend(&events, &f(&[20, 21]), &f(&[10, 11, 12])),
        "not into the planned outputs",
    );
    is_invalid(
        verify_spend(&events, &f(&[20, 22]), &f(&[10, 11])),
        "not into the planned outputs",
    );
    is_invalid(
        verify_spend(&events, &f(&[99]), &f(&[10, 11])),
        "no Transacted",
    );
    is_invalid(verify_spend(&events, &[], &f(&[10])), "reveals");
    is_invalid(verify_spend(&events, &f(&[20]), &[]), "reveals");
    is_invalid(verify_spend(&[], &f(&[20]), &f(&[10])), "no Transacted");
    let ragequit = ChainEvent {
        meta: meta(6, 0, 4),
        event: Event::Ragequit {
            ragequitter: Address([1; 20]),
            asset: TOKEN,
            value: 1,
            commitment: Field::from(10u64),
            nullifier: Field::from(20u64),
            label: Field::ZERO,
        },
    };
    is_invalid(
        verify_spend(&[ragequit], &f(&[20]), &f(&[10])),
        "no Transacted",
    );
}

/// Live Sepolia receipts through `Syncer::decode`: the expected nullifiers and
/// commitments are the calldata proof's public signals.
#[test]
fn verify_spend_on_live_receipts() {
    let spends = json(SPENDS);
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let mut checked = 0;
    for tx in spends["txs"].as_array().unwrap() {
        let kind = s(&tx["kind"]);
        assert_eq!(tx["status"], "0x1");
        let input = bytes(&tx["input"]);
        let proofs: Vec<Vec<Vec<U256>>> = match &input[..4] {
            [0x85, 0xaf, 0xaf, 0xf4] => vec![
                IPoolVault::transactCall::abi_decode(&input)
                    .unwrap()
                    ._proof
                    .pubSignals,
            ],
            [0xac, 0xe9, 0x73, 0x42] => vec![
                IPrivacyPoolRelay::relayCall::abi_decode(&input)
                    .unwrap()
                    ._proof
                    .pubSignals,
            ],
            [0xc4, 0x05, 0x6d, 0x6b] => IPrivacyPoolRelay::relayBatchCall::abi_decode(&input)
                .unwrap()
                ._proofs
                .into_iter()
                .map(|p| p.pubSignals)
                .collect(),
            other => panic!("{kind}: selector {other:?}"),
        };
        let events: Vec<ChainEvent> = tx["logs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|l| {
                syncer
                    .decode(&serde_json::from_value::<Log>(l.clone()).unwrap())
                    .unwrap()
            })
            .collect();
        let hash: [u8; 32] = b32(&tx["hash"]);
        let to_fields = |v: &[U256]| {
            v.iter()
                .map(|x| Field::from_decimal(&x.to_string()).unwrap())
                .collect::<Vec<_>>()
        };
        let mut metas = Vec::new();
        for signals in &proofs {
            let (nullifiers, commitments) = (to_fields(&signals[0]), to_fields(&signals[1]));
            let m = verify_spend(&events, &nullifiers, &commitments)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_eq!(m.tx_hash, hash, "{kind}");
            assert_eq!(
                m.position.block,
                u64::from_str_radix(s(&tx["blockNumber"]).trim_start_matches("0x"), 16).unwrap()
            );
            metas.push(m.position);
            // reversed outputs or a foreign nullifier fail
            if commitments.len() > 1 {
                let mut rev = commitments.clone();
                rev.reverse();
                assert!(verify_spend(&events, &nullifiers, &rev).is_err(), "{kind}");
            }
            let mut extra = nullifiers.clone();
            extra.push(Field::from(1u64));
            assert!(
                verify_spend(&events, &extra, &commitments).is_err(),
                "{kind}"
            );
            checked += 1;
        }
        // each batch item matches its own Transacted log
        let distinct: HashSet<_> = metas.iter().collect();
        assert_eq!(distinct.len(), metas.len(), "{kind}");
        // logs of other contracts (ERC-20 Transfer, the relay's Relayed) were dropped
        assert!(events
            .iter()
            .all(|e| !matches!(e.event, Event::AuthPolicy { .. })));
    }
    assert_eq!(checked, 7, "4 single spends + 3 batch items");
}

// --- review findings (adversarial review; each reproduced one finding, now fixed) ----

/// F1: `PoolVault.transact` requires `msg.sender == processor`
/// (`PoolVault.sol:143`), so `processor = 0x0` can never be sent — the SDK's
/// own self-submit default, kept "so their self-submit calldata always
/// reverts" (`types/PoolTransact.ts:15-26`). Kao refuses it before any witness
/// work (`transact_inputs`) and before encoding (`transact_tx`), for a withdraw
/// with canonical routing and for a transfer built with `direct_params(0x0)`.
#[test]
fn review_f1_zero_processor_is_refused_before_proving() {
    let wallet = notes(&[(1, 60), (2, 40)]);
    let world = World::new(&wallet);
    let vk = world.keys.viewing_public_key();
    let refused = "processor 0x0";

    // A withdrawal: canonical routing paying the owner, processor 0x0.
    let plan = plan_transact(
        &wallet[..1],
        50,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let nd = transact_note_data(&plan, &vk, &Delivery::OutOfBand, &mut seals(0)).unwrap();
    let zero_processor = TransactParams {
        processor: Address::ZERO,
        data: v2::payout_routing_data(world.owner, world.owner, 0, 0),
    };
    let bind = |plan: &TransactPlan, params: &TransactParams, nd: &[NoteData]| {
        transact_inputs(
            plan,
            params,
            nd,
            &world.keys,
            &world.state,
            &world.keystore,
            &world.asp,
        )
    };
    is_invalid(bind(&plan, &zero_processor, &nd), refused);
    // The same spend with a real sender binds.
    let sender = TransactParams {
        processor: world.owner,
        ..zero_processor.clone()
    };
    bind(&plan, &sender, &nd).unwrap();

    // A self-submitted transfer built with direct_params(0x0).
    let tplan = plan_transact(
        &wallet,
        70,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: recipient() },
        &mut counter48(10),
    )
    .unwrap();
    let tnd = transact_note_data(&tplan, &vk, &Delivery::OutOfBand, &mut seals(20)).unwrap();
    is_invalid(bind(&tplan, &direct_params(Address::ZERO), &tnd), refused);
    bind(&tplan, &direct_params(world.owner), &tnd).unwrap();

    // transact_tx refuses it before looking at the proof (the real-proof
    // case is in sealed_1x1_cases_prove_verify_and_encode).
    let placeholder = privacy_pools::Groth16Proof {
        proof: Default::default(),
        public_signals: Vec::new(),
    };
    is_invalid(
        transact_tx(POOL, &placeholder, &plan, &zero_processor, &nd),
        refused,
    );
    is_invalid(
        transact_tx(
            POOL,
            &placeholder,
            &tplan,
            &direct_params(Address::ZERO),
            &tnd,
        ),
        refused,
    );
}

/// F2: `transact_inputs` is the last point before the proof binds the note
/// data (context = keccak(params, noteData)), so it refuses entries the SDK
/// never emits (rule 2: NoteData bytes and lengths match the SDK): a change
/// payload sealed with `ValueWidth::Minimal` (164 bytes for a change of 10 —
/// the short-width client fingerprint of transact.md K4), a zero hint, empty
/// recipient entries (a 0-byte `Note` event the recipient can never use), and
/// a change hint shared with another entry. Every transact `NoteData` is 196
/// bytes with a non-zero hint; only a payment request's recipient entries
/// share one (its tag — SDK case `e-payment-request-2-labels` binds).
#[test]
fn review_f2_inputs_bind_note_data_the_sdk_never_emits() {
    let wallet = notes(&[(1, 60), (2, 40)]);
    let world = World::new(&wallet);
    let vk = world.keys.viewing_public_key();
    let build = |plan: &TransactPlan, nd: &[NoteData]| {
        transact_inputs(
            plan,
            &direct_params(world.owner),
            nd,
            &world.keys,
            &world.state,
            &world.keystore,
            &world.asp,
        )
    };
    let seal_change = |change: &Note, width: v2::ValueWidth, hint: [u8; 32]| {
        NotePayload::full(change)
            .seal(
                width,
                &vk,
                &SealEntropy {
                    ephemeral_secret: [0xe1; 32],
                    nonce: [0x0b; 24],
                    hint,
                },
            )
            .unwrap()
    };

    // Withdraw 1x1: the change payload with a minimal-width value and a zero hint.
    let plan = plan_transact(
        &wallet[..1],
        50,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let change = plan.change_notes()[0];
    let short = seal_change(&change, v2::ValueWidth::Minimal, [0; 32]);
    assert_eq!(short.data.len(), 164);
    assert_ne!(short.data.len(), TRANSACT_NOTE_DATA_LEN);
    is_invalid(build(&plan, &[short]), "note data 0 is 164 bytes");
    // Full width but a zero hint.
    let zero_hint = seal_change(&change, v2::ValueWidth::Word, [0; 32]);
    assert_eq!(zero_hint.data.len(), TRANSACT_NOTE_DATA_LEN);
    is_invalid(build(&plan, &[zero_hint]), "note data 0 has a zero hint");
    // Full width, a random hint: binds (it opens to the change note).
    let good = seal_change(&change, v2::ValueWidth::Word, [0x42; 32]);
    build(&plan, &[good]).unwrap();

    // Transfer 2x4: correct change payloads, then empty zero-hint recipient entries.
    let tplan = plan_transact(
        &wallet,
        70,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: recipient() },
        &mut counter48(10),
    )
    .unwrap();
    let tnd = transact_note_data(&tplan, &vk, &Delivery::OutOfBand, &mut seals(20)).unwrap();
    assert_eq!((tnd.len(), tplan.recipients().count()), (2, 2));
    build(&tplan, &tnd).unwrap();
    let mut empty = tnd.clone();
    for _ in 0..2 {
        empty.push(NoteData {
            hint: [0; 32],
            data: Vec::new(),
        });
    }
    is_invalid(build(&tplan, &empty), "note data 2 is 0 bytes");
    // Well-formed recipient entries whose hint repeats a change entry's.
    let mut linked = transact_note_data(
        &tplan,
        &vk,
        &Delivery::Discoverable {
            viewing_key: recipient_keys().viewing_public_key(),
        },
        &mut seals(40),
    )
    .unwrap();
    build(&tplan, &linked).unwrap();
    linked[3].hint = linked[1].hint;
    is_invalid(build(&tplan, &linked), "note data 1 shares its hint");
}

/// F3: `plan_transact` validates every group (here the per-label `2^128`
/// change check: `2·(2^128−1) − 0` for label 2) before drawing the first
/// secret, so a refused plan draws nothing.
#[test]
fn review_f3_refused_plan_draws_no_entropy() {
    let inputs = vec![
        note_of(signer(), 1, 1, 1),
        note_of(signer(), 2, u128::MAX, 2),
        note_of(signer(), 2, u128::MAX - 1, 3),
    ];
    let mut draws = 0;
    let mut entropy = counter48(0);
    let r = plan_transact(
        &inputs,
        1,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || {
            draws += 1;
            entropy()
        },
    );
    is_invalid(r, "2^128");
    assert_eq!(draws, 0, "the refused plan drew {draws} secret(s)");
}

// --- stage-4 cross-module review (each test failed before its fix) --------------------

/// SEC-6: a constant or zeroed entropy source gave every chosen note one
/// secret (the recipient, told its secret, could recompute the sender's
/// change commitment) or secret 0. Every 48-byte draw must be non-zero and
/// fresh, as `DepositEntropy` requires for deposits.
#[test]
fn review_sec6_plan_refuses_zero_and_repeated_draws() {
    let w = notes(&[(1, 60), (2, 40)]);
    let bob = RecipientSlots::Address { owner: recipient() };
    // The reviewer's case: one constant draw for all four secrets.
    is_invalid(
        plan_transact(&w, 70, 0, TransactKind::Transfer, &bob, &mut || [9u8; 48]),
        "repeats an earlier one",
    );
    // All zero (secret 0), even for a single draw.
    is_invalid(
        plan_transact(
            &w[..1],
            10,
            0,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut || [0u8; 48],
        ),
        "all zero",
    );
    // A repeat that is not the previous draw (a stream reused mid-plan).
    let (a, b, c) = (
        entropy_of(Field::from(11u64)),
        entropy_of(Field::from(12u64)),
        entropy_of(Field::from(13u64)),
    );
    is_invalid(
        plan_transact(
            &w,
            70,
            0,
            TransactKind::Transfer,
            &bob,
            &mut queue48(vec![a, b, a, c]),
        ),
        "repeats an earlier one",
    );
    // A zero draw after good ones (the recipient's secret).
    is_invalid(
        plan_transact(
            &w[..1],
            30,
            0,
            TransactKind::Transfer,
            &bob,
            &mut queue48(vec![a, [0u8; 48]]),
        ),
        "all zero",
    );
    // Distinct non-zero draws plan as before: four distinct secrets.
    let plan = plan_transact(
        &w,
        70,
        0,
        TransactKind::Transfer,
        &bob,
        &mut queue48(vec![a, b, c, entropy_of(Field::from(14u64))]),
    )
    .unwrap();
    let secrets: HashSet<Field> = plan.outputs.iter().filter_map(|o| o.secret).collect();
    assert_eq!(secrets.len(), 4);
}

/// SC-1: the SDK's `prepareFulfillPaymentRequest` refuses more inputs than
/// slots (`InvalidTransactParams`) before any value check; Kao reported
/// `InsufficientValue` for a request that is also short of value (SDK
/// randomized case r11-124: 2 slots, 3 notes of one label, amount = total + 1).
#[test]
fn review_sc1_slot_count_is_checked_before_sufficiency() {
    let three = notes(&[
        (1, 949_876_771_794_357_730),
        (1, 339_747_508_356_604_185_638_061_689_876_243_381_192),
        (1, 1_023_150_816_293_117_372_239_855_894_298),
    ]);
    let total: u128 = three.iter().map(|s| s.note.value).sum();
    let two_slots = RecipientSlots::Positional(vec![Field::from(31u64), Field::from(32u64)]);
    let r = plan_transact(
        &three,
        total + 1,
        0,
        TransactKind::Transfer,
        &two_slots,
        &mut counter48(0),
    );
    is_invalid(r, "3 input notes exceed the 2 recipient slots");
    // An empty request is refused first too (the schema's min(1)).
    is_invalid(
        plan_transact(
            &three,
            total + 1,
            0,
            TransactKind::Transfer,
            &RecipientSlots::Positional(Vec::new()),
            &mut counter48(0),
        ),
        "at least one hash",
    );
    // Within the slot count, insufficiency is still InsufficientValue.
    assert!(matches!(
        plan_transact(
            &three[..2],
            total,
            0,
            TransactKind::Transfer,
            &two_slots,
            &mut counter48(0),
        ),
        Err(FlowError::InsufficientValue { .. })
    ));
}

/// SEC-1: `Debug` of a plan printed every input note secret and every
/// change / recipient secret — with the owner's keys, enough to spend them.
#[test]
fn review_sec1_plan_debug_never_prints_secrets() {
    let input_secret =
        Field::from_hex("0x2a7f9c3b5d1e4f60718293a4b5c6d7e8f9011223344556677889900aabbccdd")
            .unwrap();
    let mut w = notes(&[(1, 60), (2, 40)]);
    w[0].note.secret = input_secret;
    w[1].note.secret =
        Field::from_hex("0x1d0c5e8a9b7f6e5d4c3b2a1908f7e6d5c4b3a29180706f5e4d3c2b1a09f8e7d6")
            .unwrap();
    let plan = plan_transact(
        &w,
        70,
        3,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: recipient() },
        &mut counter48(77),
    )
    .unwrap();
    let mut secrets: Vec<Field> = plan.outputs.iter().filter_map(|o| o.secret).collect();
    assert_eq!(secrets.len(), 4);
    secrets.extend(w.iter().map(|s| s.note.secret));
    for dbg in [format!("{plan:?}"), format!("{plan:#?}")] {
        for secret in &secrets {
            assert!(!dbg.contains(&secret.to_decimal()), "{dbg}");
            assert!(!dbg.contains(&format!("{secret:?}")), "{dbg}");
        }
        assert!(dbg.contains("<redacted>"), "{dbg}");
        // The public parts are still there: input commitments, output hashes.
        let c0 = w[0].note.commitment().unwrap();
        assert!(dbg.contains(&c0.to_decimal()), "{dbg}");
        assert!(dbg.contains(&plan.outputs[0].output.note_address_hash.to_decimal()));
        assert!(dbg.contains("transact_2x4"), "{dbg}");
    }
    for o in &plan.outputs {
        let dbg = format!("{o:?}");
        let s = o.secret.unwrap();
        assert!(!dbg.contains(&s.to_decimal()) && !dbg.contains(&format!("{s:?}")));
        assert!(dbg.starts_with("PlannedOutput"), "{dbg}");
    }
    // A supplied hash has no secret to hide.
    let blind = plan_transact(
        &w[..1],
        10,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Positional(vec![Field::from(5u64)]),
        &mut counter48(90),
    )
    .unwrap();
    let r = blind.recipients().next().unwrap();
    assert!(format!("{r:?}").contains("secret: None"), "{r:?}");
}

/// F3 / S05: "several labels: the fewest notes, then the fewest outputs".
/// Two spends of 66: C+D+E (3 notes, `transact_3x3`) and A×4+C (5 notes,
/// `transact_5x2`); the documented order picks the 3 notes.
#[test]
fn gap_s05_multi_label_prefers_fewest_notes_over_fewest_outputs() {
    let wallet = notes(&[
        (1, 9),
        (1, 9),
        (1, 9),
        (1, 9),
        (2, 9),
        (2, 9),
        (2, 9),
        (2, 9),
        (3, 30),
        (4, 30),
        (5, 30),
    ]);
    let picked = select_inputs(&wallet, 66, 0, TransactKind::Withdraw).unwrap();
    assert_eq!(picked, vec![wallet[8], wallet[9], wallet[10]]);
    assert_eq!(
        brute_policy(&wallet, 66, 0, TransactKind::Withdraw, 5),
        Policy::Multi { n: 3, m: 3 }
    );
}

/// F3 / S09: "one label: the fewest of its largest notes covering it (then
/// the smallest excess, then the lowest label)". Target 15: label 1 = [10, 9]
/// (excess 4), label 2 = [8, 8] (excess 1) — label 2, though higher.
#[test]
fn gap_s09_one_label_ties_break_on_smallest_excess() {
    let wallet = notes(&[(1, 10), (1, 9), (2, 8), (2, 8)]);
    let picked = select_inputs(&wallet, 15, 0, TransactKind::Withdraw).unwrap();
    assert_eq!(picked.len(), 2);
    assert!(picked.iter().all(|s| s.note.label == Field::from(2u64)));
    assert_eq!(
        brute_policy(&wallet, 15, 0, TransactKind::Withdraw, 5),
        Policy::Exact(picked)
    );
    // Equal excess: the lowest label.
    let even = notes(&[(2, 8), (2, 8), (1, 9), (1, 7)]);
    let picked = select_inputs(&even, 15, 0, TransactKind::Withdraw).unwrap();
    assert!(picked.iter().all(|s| s.note.label == Field::from(1u64)));
}

/// F6 / T08: a transfer of 1 unit without recipient slots would silently drop
/// the unit from the plan; only `amount = 0` (a merge) may omit them.
#[test]
fn gap_t08_transfer_of_one_unit_needs_slots() {
    is_invalid(
        plan_transact(
            &notes(&[(1, 40)]),
            1,
            0,
            TransactKind::Transfer,
            &RecipientSlots::None,
            &mut counter48(0),
        ),
        "needs recipient slots",
    );
    plan_transact(
        &notes(&[(1, 40)]),
        0,
        1,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
}

/// A proof with arbitrary curve points and the given public signals (the
/// encoders never check the points; `CircuitStore::verifier` does).
fn stub_proof(signals: Vec<Field>) -> privacy_pools::Groth16Proof {
    use ark_bn254::{Fq, Fq2, G1Affine, G2Affine};
    let q = |x: u64| Fq::from(x);
    privacy_pools::Groth16Proof {
        proof: ark_groth16::Proof {
            a: G1Affine::new_unchecked(q(1), q(2)),
            b: G2Affine::new_unchecked(Fq2::new(q(3), q(4)), Fq2::new(q(5), q(6))),
            c: G1Affine::new_unchecked(q(7), q(8)),
        },
        public_signals: signals.iter().map(|f| f.into_fr()).collect(),
    }
}

/// F6 / T13: `transact_tx` "checks ... `tokenIdOut`": a proof that differs
/// from the plan's only in `tokenIdOut` is refused.
#[test]
fn gap_t13_transact_tx_refuses_a_foreign_token_id_out() {
    let keys = sender_keys();
    let plan = plan_transact(
        &notes(&[(1, 40)]),
        30,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let nd = transact_note_data(
        &plan,
        &keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(0),
    )
    .unwrap();
    let params = direct_params(signer());
    let mut signals = plan.nullifiers(keys.nullifying_key()).unwrap();
    signals.extend(plan.commitments().unwrap());
    signals.extend([Field::from(1u64), Field::from(2u64), Field::from(3u64)]);
    signals.push(Field::from(plan.amount_out));
    signals.push(plan.token_out().to_field());
    signals.push(transact_context(&params, &nd));
    transact_tx(POOL, &stub_proof(signals.clone()), &plan, &params, &nd).expect("the plan's proof");
    let n = signals.len();
    signals[n - 2] = NATIVE_ASSET.to_field();
    is_invalid(
        transact_tx(POOL, &stub_proof(signals), &plan, &params, &nd),
        "tokenIdOut",
    );
}

/// F6 / T18: `transact_inputs` takes the change payloads then "nothing or one
/// entry per recipient": one entry too many is refused.
#[test]
fn gap_t18_inputs_refuse_extra_note_data() {
    let wallet = notes(&[(1, 60)]);
    let world = World::new(&wallet);
    let plan = plan_transact(
        &wallet,
        50,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    let mut nd = transact_note_data(
        &plan,
        &world.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut seals(0),
    )
    .unwrap();
    let params = direct_params(world.owner);
    let build = |nd: &[NoteData]| {
        transact_inputs(
            &plan,
            &params,
            nd,
            &world.keys,
            &world.state,
            &world.keystore,
            &world.asp,
        )
    };
    build(&nd).expect("exactly the change payload");
    let mut extra = nd[0].clone();
    extra.hint[5] ^= 0x77;
    nd.push(extra);
    is_invalid(build(&nd), "note data has 2 entries");
}

/// F6 / T20: a broken RNG that hands out the payment request's tag as a
/// random change hint is refused (it would tie the change note to the
/// request's topic).
#[test]
fn gap_t20_change_hint_equal_to_payment_tag_is_refused() {
    let keys = sender_keys();
    let plan = plan_transact(
        &notes(&[(1, 60)]),
        50,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Positional(vec![Field::from(3u64)]),
        &mut counter48(0),
    )
    .unwrap();
    let tag = [0xd4; 32];
    let mut k = 0u8;
    let mut rng = move || {
        k += 1;
        SealEntropy {
            ephemeral_secret: [k; 32],
            nonce: [k; 24],
            hint: tag,
        }
    };
    let pr = Delivery::PaymentRequest {
        public_key: [0x21; 32],
        tag,
    };
    is_invalid(
        transact_note_data(&plan, &keys.viewing_public_key(), &pr, &mut rng),
        "equals the payment request's tag",
    );
    // With a random change hint the same request seals fine.
    transact_note_data(&plan, &keys.viewing_public_key(), &pr, &mut seals(0)).unwrap();
}

// --- select_merge (lifecycle F4) ------------------------------------------------------

/// A merge is a same-label `amount = 0` transfer (`kx1`), the remedy for
/// `NeedsConsolidation`; `select_inputs` keeps refusing a zero target.
#[test]
fn select_merge_picks_one_labels_largest_notes() {
    // label 1: 10, 7, 3, 0; label 2: 12, 1; label 3: 30 (one note)
    let w = notes(&[(1, 10), (2, 12), (1, 0), (1, 7), (3, 30), (2, 1), (1, 3)]);
    let l = |x: u64| Some(Field::from(x));
    let merge = select_merge(&w, l(1), 0, 5).unwrap();
    assert_eq!(merge, vec![w[0], w[3], w[6]], "non-zero, largest first");
    let plan = plan_transact(
        &merge,
        0,
        0,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(plan.circuit.name(), "transact_3x1");
    assert_eq!((plan.outputs[0].output.value, plan.amount_out), (20, 0));
    assert_eq!(plan.token_out(), Address::ZERO);
    // Relayed: the fee comes out of the merged note.
    let relayed = plan_transact(
        &merge,
        0,
        2,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(
        (relayed.outputs[0].output.value, relayed.amount_out),
        (18, 2)
    );
    // No label given: the label whose merge makes the largest note (20 > 13);
    // label 3 has a single note and is never merged.
    assert_eq!(select_merge(&w, None, 0, 5).unwrap(), merge);
    assert_eq!(select_merge(&w, l(2), 0, 5).unwrap(), vec![w[1], w[5]]);
    // At most max_inputs (capped at 5).
    assert_eq!(select_merge(&w, l(1), 0, 2).unwrap(), vec![w[0], w[3]]);
    let many = notes(&[(4, 1), (4, 2), (4, 3), (4, 4), (4, 5), (4, 6), (4, 7)]);
    let five = select_merge(&many, None, 0, 9).unwrap();
    assert_eq!(
        five.iter().map(|s| s.note.value).collect::<Vec<_>>(),
        vec![7, 6, 5, 4, 3]
    );
    // Equal merged values: the lowest label.
    let tie = notes(&[(6, 5), (5, 4), (6, 5), (5, 6)]);
    let picked = select_merge(&tie, None, 0, 5).unwrap();
    assert!(picked.iter().all(|s| s.note.label == Field::from(5u64)));
    // Refusals.
    is_invalid(select_merge(&w, l(1), 0, 1), "at least two");
    is_invalid(select_merge(&w, l(3), 0, 5), "nothing to merge");
    is_invalid(select_merge(&w, l(9), 0, 5), "nothing to merge");
    is_invalid(
        select_merge(&notes(&[(1, 5), (2, 5)]), None, 0, 5),
        "nothing to merge",
    );
    assert!(matches!(
        select_merge(&w, l(1), 25, 5),
        Err(FlowError::InsufficientValue {
            needed: 25,
            available: 20
        })
    ));
    let mut foreign = w.clone();
    foreign[1].note.owner = recipient();
    is_invalid(select_merge(&foreign, l(1), 0, 5), "one account");
    let mut dup = w.clone();
    dup.push(w[0]);
    is_invalid(select_merge(&dup, l(1), 0, 5), "twice");
    // select_inputs still has no zero target.
    is_invalid(
        select_inputs(&w, 0, 0, TransactKind::Transfer),
        "nothing to spend",
    );
}

/// The `NeedsConsolidation` round trip: six notes of 10 cannot move 60; one
/// merge of the five largest, then the spend fits.
#[test]
fn select_merge_resolves_needs_consolidation() {
    let w = notes(&[(1, 10), (1, 10), (1, 10), (1, 10), (1, 10), (1, 10)]);
    assert!(matches!(
        select_inputs(&w, 60, 0, TransactKind::Withdraw),
        Err(FlowError::NeedsConsolidation {
            max_single_spend: 50
        })
    ));
    let merge = select_merge(&w, None, 0, 5).unwrap();
    assert_eq!(merge.len(), 5);
    let plan = plan_transact(
        &merge,
        0,
        0,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut counter48(0),
    )
    .unwrap();
    assert_eq!(plan.circuit.name(), "transact_5x1");
    // After it lands: the merged change note and the unmerged one.
    let merged = plan.change_notes()[0];
    assert_eq!(merged.value, 50);
    let left: Vec<SpendNote> = w.iter().filter(|s| !merge.contains(s)).copied().collect();
    let after = [
        vec![SpendNote {
            note: merged,
            timestamp: 1_800_000_000,
        }],
        left,
    ]
    .concat();
    assert_eq!(
        select_inputs(&after, 60, 0, TransactKind::Withdraw)
            .unwrap()
            .len(),
        2
    );
}

/// Review SEC-1 (label leak): a logged label points to the account's deposit
/// lineage; recipient-slot errors name a label by its public ASP leaf.
#[test]
fn review_sec1_slot_errors_never_print_a_label() {
    let w = notes(&[(1, 40), (2, 40)]);
    let (l1, l2) = (Field::from(0x1234_5678_9abc_u64), Field::from(2u64));
    let mut w = w;
    w[0].note.label = l1;
    let h = Field::from(77u64);
    for slots in [
        RecipientSlots::ByLabel(vec![(l2, h)]),
        RecipientSlots::ByLabel(vec![
            (l1, h),
            (l2, h),
            (Field::from(0x9999_8888_7777_u64), h),
        ]),
    ] {
        let e = plan_transact(&w, 50, 0, TransactKind::Transfer, &slots, &mut counter48(0))
            .unwrap_err()
            .to_string();
        for label in [l1, Field::from(0x9999_8888_7777_u64)] {
            assert!(!e.contains(&label.to_decimal()), "{e}");
        }
        assert!(e.contains("ASP leaf"), "{e}");
    }
    let e = plan_transact(
        &w,
        50,
        0,
        TransactKind::Transfer,
        &RecipientSlots::ByLabel(vec![(l2, h)]),
        &mut counter48(0),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains(&note::asp_leaf(l1).unwrap().to_decimal()), "{e}");
}
