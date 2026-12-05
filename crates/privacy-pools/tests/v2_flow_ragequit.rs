//! `v2::flow::ragequit`: SDK parity (witness, signals, calldata), a real
//! ceremony proof, eligibility (stricter than the SDK, never weaker), the
//! live Sepolia receipt and the receipt matchers.
//!
//! Fixtures (`tests/fixtures/v2/flow/ragequit/`):
//! - `sdk_vectors.json` — the real `@0xbow/privacy-pools-v2-sdk@1.0.2`
//!   `PoolSessionRagequit` (`validation/differential-v2/flow-vectors/
//!   ragequit_sdk.ts`, a port of the stage-4 `ragequit_vectors.ts`;
//!   `account`, `keystoreLeaves`, `happyPath`, `prepareGating` equal
//!   `spec4/vectors/ragequit-notes.json`), plus `realProof`: the happy path
//!   encoded by the SDK around `real_proof.json`.
//! - `real_proof.json` — a ceremony-zkey proof of the happy path made by
//!   this crate (`regenerate_real_proof_fixture`, ignored).
//! - `live_receipt.json` — Sepolia v9 ragequit `0xfbd4…d806`: transaction,
//!   receipt (with the chain's `0xff…fe` native-transfer log between
//!   `LeavesInserted` and `Ragequit`) and block timestamp (read-only RPC).
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use std::path::Path;
use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::{Address as AAddress, U256};
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::SolCall;
use privacy_pools::v2::abi::IPoolVault;
use privacy_pools::v2::flow::ragequit::{
    match_ragequit, prepare_ragequit, ragequit_eligibility, PreparedRagequit,
};
use privacy_pools::v2::flow::{FlowError, KeystoreStatus, NoteRecord, NoteStatus};
use privacy_pools::v2::{
    discover, note, ChainEvent, Circuit, CircuitInputs, CircuitStore, Deployment, Event,
    InsertKind, Insertion, Keys, KeystoreTree, LogMeta, LogPosition, Note, Syncer, NATIVE_ASSET,
};
use privacy_pools::{Address, Field, Groth16Proof, LeanImt};
use serde_json::{json, Value};

const SDK: &str = include_str!("fixtures/v2/flow/ragequit/sdk_vectors.json");
const LIVE: &str = include_str!("fixtures/v2/flow/ragequit/live_receipt.json");
const REAL_PROOF: &str = "tests/fixtures/v2/flow/ragequit/real_proof.json";

const POOL: AAddress = Deployment::SEPOLIA.pool_vault;
const INSERTED_AT: u64 = 0x6a8d1c40;

// --- helpers -----------------------------------------------------------------------

fn sdk() -> Value {
    serde_json::from_str(SDK).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(h: &str) -> Vec<u8> {
    hex::decode(h.strip_prefix("0x").unwrap_or(h)).unwrap()
}

fn addr(h: &str) -> Address {
    Address::from_hex(h).unwrap()
}

fn hexfield(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

fn dec(v: &Value) -> Field {
    Field::from_decimal(s(v)).unwrap()
}

fn decs(v: &Value) -> Vec<Field> {
    v.as_array().unwrap().iter().map(dec).collect()
}

fn owner() -> Address {
    addr(s(&sdk()["account"]["owner"]))
}

/// The SDK account's keys (index 0), checked against the vector.
fn account_keys(v: &Value) -> Keys {
    let a = &v["account"];
    let keys = Keys::from_signature(&bytes(s(&a["signature"])), addr(s(&a["owner"])), 0).unwrap();
    assert_eq!(keys.nullifying_key(), dec(&a["privateNullifyingKey"]));
    assert_eq!(keys.revocable_key(), dec(&a["privateRevocableKey"]));
    assert_eq!(keys.auth_digest().unwrap(), dec(&a["authDigest"]));
    assert_eq!(
        keys.keystore_leaf(addr(s(&a["owner"]))).unwrap(),
        dec(&a["keystoreLeaf"])
    );
    keys
}

/// A verified-looking keystore tree from leaves in index order (each event
/// root recomputed, as `ChainLogs::keystore_tree` would check it).
fn keystore_tree(leaves: &[Field]) -> (KeystoreTree, LeanImt) {
    let mut imt = LeanImt::new();
    let mut tree = KeystoreTree::new();
    for (i, &leaf) in leaves.iter().enumerate() {
        imt.insert(leaf).unwrap();
        tree.apply_leaf_inserted(leaf, imt.root().unwrap(), i as u64)
            .unwrap();
    }
    (tree, imt)
}

/// The SDK's note JSON as a `Note`.
fn note_of(n: &Value) -> Note {
    Note {
        owner: addr(s(&n["ownerAddress"])),
        secret: hexfield(s(&n["noteSecret"])),
        token: addr(s(&n["tokenId"])),
        value: u128::from_str_radix(s(&n["value"]).trim_start_matches("0x"), 16).unwrap(),
        label: hexfield(s(&n["label"])),
    }
}

fn meta(block: u64, log_index: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [0xab; 32],
        block_timestamp: Some(INSERTED_AT),
    }
}

/// A wallet record of `note` (inserted by a deposit) with `status`.
fn record(note: Note, keys: &Keys, status: NoteStatus) -> NoteRecord {
    let commitment = note.commitment().unwrap();
    NoteRecord {
        note,
        commitment,
        nullifier: note::nullifier_hash(keys.nullifying_key(), commitment).unwrap(),
        inserted: Insertion {
            kind: InsertKind::Deposit,
            meta: meta(10, 3),
            timestamp: INSERTED_AT,
            leaf_index: 0,
        },
        spent: None,
        status,
        own_exit: None,
    }
}

struct Happy {
    v: Value,
    keys: Keys,
    tree: KeystoreTree,
    record: NoteRecord,
    status: KeystoreStatus,
}

/// The SDK happy path: a PENDING note of the owner, whose leaf is at
/// position 2 of a 5-leaf keystore.
fn happy() -> Happy {
    let v = sdk();
    let keys = account_keys(&v);
    let (tree, _) = keystore_tree(&decs(&v["keystoreLeaves"]));
    let note = note_of(&v["happyPath"]["note"]);
    let record = record(note, &keys, NoteStatus::Pending);
    assert_eq!(
        record.commitment,
        hexfield(s(&v["happyPath"]["note"]["commitment"]))
    );
    Happy {
        v,
        keys,
        tree,
        record,
        status: KeystoreStatus::Registered {
            index: 0,
            position: 2,
        },
    }
}

fn prepare(h: &Happy) -> PreparedRagequit {
    prepare_ragequit(&h.keys, &h.record, owner(), h.status, &h.tree).unwrap()
}

/// A proof with arbitrary curve coordinates: snarkjs `a = (1, 2)`,
/// `b = ((3, 4), (5, 6))`, `c = (7, 8)`, the SDK vectors' stub prover.
fn stub_proof(signals: &[Field]) -> Groth16Proof {
    let q = |x: u64| Fq::from(x);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(q(1), q(2)),
            b: G2Affine::new_unchecked(Fq2::new(q(3), q(4)), Fq2::new(q(5), q(6))),
            c: G1Affine::new_unchecked(q(7), q(8)),
        },
        public_signals: signals.iter().map(|f| f.into_fr()).collect(),
    }
}

/// A `Groth16Proof` from snarkjs `proof.json` form (`pi_b` is `[c0, c1]`).
fn proof_from_snarkjs(p: &Value, signals: &Value) -> Groth16Proof {
    let fq = |x: &Value| Fq::from_str(s(x)).unwrap();
    let (a, b, c) = (&p["pi_a"], &p["pi_b"], &p["pi_c"]);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(fq(&a[0]), fq(&a[1])),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&b[0][0]), fq(&b[0][1])),
                Fq2::new(fq(&b[1][0]), fq(&b[1][1])),
            ),
            c: G1Affine::new_unchecked(fq(&c[0]), fq(&c[1])),
        },
        public_signals: signals
            .as_array()
            .unwrap()
            .iter()
            .map(|x| Fr::from_str(s(x)).unwrap())
            .collect(),
    }
}

fn store() -> CircuitStore {
    CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"))
}

fn invalid(e: FlowError) -> String {
    match e {
        FlowError::Invalid(m) => m,
        other => panic!("expected FlowError::Invalid, got {other:?}"),
    }
}

// --- SDK parity --------------------------------------------------------------------

/// The happy path: witness (every field, siblings padded to 18), public
/// signals, nullifier and the encoded transaction around the SDK's stub
/// proof — byte-for-byte.
#[test]
fn sdk_happy_path_reproduces_byte_exact() {
    let h = happy();
    let hp = &h.v["happyPath"];
    let p = prepare(&h);
    assert_eq!(p.inputs.to_input_value().unwrap(), hp["witness"]);
    let signals = decs(&hp["publicSignals"]);
    assert_eq!(p.public_signals().unwrap(), signals);
    let prepared = &hp["prepared"];
    assert_eq!(p.commitment, hexfield(s(&prepared["commitment"])));
    assert_eq!(p.nullifier, hexfield(s(&prepared["nullifierHash"])));
    assert_eq!(p.owner, addr(s(&prepared["recipientAddress"])));
    assert_eq!(p.token, addr(s(&prepared["tokenId"])));
    assert_eq!(p.value, 10_000_000_000_000_000);
    let tx = p.tx(POOL, &stub_proof(&signals)).unwrap();
    let want = &prepared["ragequitTx"];
    assert_eq!(tx.to, s(&want["to"]).parse::<AAddress>().unwrap());
    assert_eq!(tx.value, U256::ZERO);
    assert_eq!(s(&want["value"]), "0x0");
    assert_eq!(
        hex::encode(&tx.data),
        s(&want["data"]).trim_start_matches("0x")
    );
    assert_eq!(&tx.data[..4], bytes(s(&hp["calldataSelector"])).as_slice());
    // The SDK then writes EXIT_PENDING at the receipt block; Kao's record
    // keeps `own_exit` until the verified tree settles it (notes module).
    assert_eq!(hp["statusAfterExecute"], "EXIT_PENDING");
}

/// Every SDK gating case: whatever the SDK refuses, Kao refuses too; Kao
/// additionally refuses INACTIVE (status not computed), SPENT, EXIT_PENDING
/// and EXITED (with `allowUnconfirmedExit`), which the SDK would prove into
/// a reverting, publicly linking transaction.
#[test]
fn sdk_prepare_gating_kao_is_never_weaker() {
    let v = sdk();
    let keys = account_keys(&v);
    let (tree, _) = keystore_tree(&decs(&v["keystoreLeaves"]));
    let gating = note_of(&v["gatingNote"]);
    let registered = KeystoreStatus::Registered {
        index: 0,
        position: 2,
    };
    let mut stricter = Vec::new();
    for c in v["prepareGating"].as_array().unwrap() {
        let sdk_ok = c["prepare"] == "ok";
        let (kao, label): (Result<_, FlowError>, String) =
            if c.get("allowUnconfirmedExit").is_some() {
                let status = NoteStatus::parse(s(&c["status"])).unwrap();
                let r = record(gating, &keys, status);
                (
                    prepare_ragequit(&keys, &r, owner(), registered, &tree),
                    format!("{} allow={}", s(&c["status"]), c["allowUnconfirmedExit"]),
                )
            } else if c.get("ownerAddress").is_some() {
                let mut n = gating;
                n.owner = addr(s(&c["ownerAddress"]));
                let r = record(n, &keys, NoteStatus::parse(s(&c["status"])).unwrap());
                (
                    prepare_ragequit(&keys, &r, owner(), registered, &tree),
                    format!("owner {}", s(&c["ownerAddress"])),
                )
            } else if c.get("keystoreRegistered").is_some() {
                let r = record(gating, &keys, NoteStatus::Pending);
                let (empty, _) = keystore_tree(&[]);
                (
                    prepare_ragequit(&keys, &r, owner(), KeystoreStatus::Unregistered, &empty),
                    "unregistered".into(),
                )
            } else {
                // Unknown / malformed commitment and the failed receipt are the
                // wallet's store and journal, not a prepare input.
                continue;
            };
        if !sdk_ok {
            assert!(
                kao.is_err(),
                "{label}: SDK refuses ({}), Kao must too",
                c["prepare"]
            );
        }
        match (&kao, sdk_ok) {
            (Ok(p), _) => {
                p.inputs.validate().unwrap();
                assert!(matches!(
                    NoteStatus::parse(s(&c["status"])).unwrap(),
                    NoteStatus::Pending | NoteStatus::Active | NoteStatus::Rejected
                ));
            }
            (Err(_), true) => stricter.push(label),
            (Err(_), false) => {}
        }
    }
    assert_eq!(
        stricter,
        [
            "INACTIVE allow=false",
            "INACTIVE allow=true",
            "SPENT allow=false",
            "SPENT allow=true",
            "EXIT_PENDING allow=false",
            "EXIT_PENDING allow=true",
            "EXITED allow=true",
        ]
    );
}

// --- real proof --------------------------------------------------------------------

/// The happy path proved with the bundled ceremony ragequit zkey: it
/// verifies, its signals are the SDK's, a bumped signal fails, and the
/// transaction decodes back to it.
#[test]
fn real_prove_verify_and_build_a_ragequit() {
    let h = happy();
    let p = prepare(&h);
    let store = store();
    let proof = store.prove(&p.inputs).unwrap();
    let verifier = store.verifier(Circuit::Ragequit).unwrap();
    assert!(verifier.verify(&proof).unwrap());
    assert_eq!(
        proof.public_signals_decimal(),
        h.v["happyPath"]["publicSignals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| s(x).to_string())
            .collect::<Vec<_>>()
    );
    let mut bumped = proof.clone();
    bumped.public_signals[4] += Fr::from(1u64);
    assert!(!verifier.verify(&bumped).unwrap());
    assert!(
        p.tx(POOL, &bumped).is_err(),
        "signals checked before encoding"
    );

    let tx = p.tx(POOL, &proof).unwrap();
    let call = IPoolVault::ragequitCall::abi_decode(&tx.data).unwrap();
    let cd = proof.to_solidity_calldata();
    assert_eq!(call._proof.pB[0][0].to_string(), cd.b[0][0]);
    assert_eq!(call._proof.pB[1][1].to_string(), cd.b[1][1]);
    assert_eq!(
        call._proof
            .pubSignals
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>(),
        proof.public_signals_decimal()
    );
}

/// The committed real proof (made by this crate) verifies under the
/// ceremony vkey, and `PreparedRagequit::tx` around it is byte-equal to the
/// SDK's `formatForChain` + `encodeRagequit` of the same proof — the `pB`
/// swap on a real proof (critique V7).
#[test]
fn real_proof_calldata_matches_the_sdk() {
    let h = happy();
    let real: Value = serde_json::from_str(
        &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(REAL_PROOF))
            .expect("real_proof.json (run regenerate_real_proof_fixture)"),
    )
    .unwrap();
    let proof = proof_from_snarkjs(&real["snarkjsProof"], &real["publicSignals"]);
    assert!(store()
        .verifier(Circuit::Ragequit)
        .unwrap()
        .verify(&proof)
        .unwrap());
    let sdk_real = &h.v["realProof"];
    assert_eq!(
        sdk_real["snarkjsProof"], real["snarkjsProof"],
        "rerun ragequit_sdk.ts"
    );
    let tx = prepare(&h).tx(POOL, &proof).unwrap();
    assert_eq!(
        hex::encode(&tx.data),
        s(&sdk_real["ragequitTx"]["data"]).trim_start_matches("0x")
    );
    assert_eq!(
        tx.to,
        s(&sdk_real["ragequitTx"]["to"])
            .parse::<AAddress>()
            .unwrap()
    );
    assert_eq!(s(&sdk_real["ragequitTx"]["value"]), "0x0");
}

/// Writes `real_proof.json`; then rerun `flow-vectors/ragequit_sdk.ts`.
#[test]
#[ignore = "regenerates tests/fixtures/v2/flow/ragequit/real_proof.json"]
fn regenerate_real_proof_fixture() {
    let h = happy();
    let p = prepare(&h);
    let proof = store().prove(&p.inputs).unwrap();
    assert!(store()
        .verifier(Circuit::Ragequit)
        .unwrap()
        .verify(&proof)
        .unwrap());
    let out = json!({
        "source": "privacy-pools tests/v2_flow_ragequit.rs regenerate_real_proof_fixture: the \
                   SDK happy-path ragequit (sdk_vectors.json happyPath) proved with the bundled \
                   ceremony ragequit zkey (CircuitStore::prove); verifies under \
                   artifacts/v2/ragequit.vkey.json",
        "snarkjsProof": proof.to_snarkjs_json(),
        "publicSignals": proof.public_signals_decimal(),
    });
    std::fs::write(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(REAL_PROOF),
        serde_json::to_string_pretty(&out).unwrap() + "\n",
    )
    .unwrap();
}

// --- eligibility -------------------------------------------------------------------

#[test]
fn eligibility_by_status_and_spend_facts() {
    let h = happy();
    let ok = h.status;
    let me = owner();
    use NoteStatus::*;
    for (status, allowed) in [
        (Inactive, false),
        (Pending, true),
        (Active, true),
        (Spent, false),
        (ExitPending, false),
        (Exited, false),
        (Rejected, true),
    ] {
        let mut r = h.record;
        r.status = status;
        let got = ragequit_eligibility(&r, me, ok);
        if allowed {
            got.unwrap();
        } else {
            match got.unwrap_err() {
                FlowError::NoteNotUsable { status: s } => assert_eq!(s, status),
                other => panic!("{status:?}: {other:?}"),
            }
        }
    }
    let spend = |kind| Insertion {
        kind,
        meta: meta(20, 1),
        timestamp: INSERTED_AT + 60,
        leaf_index: 7,
    };
    // A recorded spend wins over a stale status.
    for (kind, status, want) in [
        (InsertKind::Transact, Active, Spent),
        (InsertKind::Ragequit, Active, ExitPending),
        (InsertKind::Ragequit, ExitPending, ExitPending),
        (InsertKind::Ragequit, Exited, Exited),
    ] {
        let mut r = h.record;
        r.status = status;
        r.spent = Some(spend(kind));
        match ragequit_eligibility(&r, me, ok).unwrap_err() {
            FlowError::NoteNotUsable { status: s } => assert_eq!(s, want, "{kind:?}"),
            other => panic!("{other:?}"),
        }
    }
    let mut r = h.record;
    r.spent = Some(spend(InsertKind::Deposit));
    assert!(invalid(ragequit_eligibility(&r, me, ok).unwrap_err()).contains("nullifier"));
    // Our own exit in flight: refresh_statuses shows it as ExitPending.
    let mut r = h.record;
    r.own_exit = Some(123);
    r.status = ExitPending;
    assert!(matches!(
        ragequit_eligibility(&r, me, ok).unwrap_err(),
        FlowError::NoteNotUsable {
            status: ExitPending
        }
    ));
    // A final own exit a reorg removed, judged while the ASP set was
    // unavailable: own_exit is kept (as approval evidence), status Pending,
    // and the exit may be retried.
    let mut r = h.record;
    r.own_exit = Some(123);
    r.status = Pending;
    ragequit_eligibility(&r, me, ok).unwrap();
    // A record whose insertion is not a commitment.
    let mut r = h.record;
    r.inserted.kind = InsertKind::Ragequit;
    assert!(invalid(ragequit_eligibility(&r, me, ok).unwrap_err()).contains("commitment"));
    // Transact outputs (received notes) can exit too.
    let mut r = h.record;
    r.inserted.kind = InsertKind::Transact;
    ragequit_eligibility(&r, me, ok).unwrap();
}

#[test]
fn eligibility_by_owner_value_and_keystore() {
    let h = happy();
    let ok = h.status;
    let me = owner();
    // Addressless, foreign signer, zero value.
    let mut r = h.record;
    r.note.owner = Address::ZERO;
    assert!(invalid(ragequit_eligibility(&r, me, ok).unwrap_err()).contains("addressless"));
    let other = addr("0x2222222222222222222222222222222222222222");
    assert!(
        invalid(ragequit_eligibility(&h.record, other, ok).unwrap_err())
            .contains("InvalidOwnerAddress")
    );
    let mut r = h.record;
    r.note.value = 0;
    assert!(invalid(ragequit_eligibility(&r, me, ok).unwrap_err()).contains("ZeroValueRagequit"));
    // Keystore status.
    assert!(matches!(
        ragequit_eligibility(&h.record, me, KeystoreStatus::Unregistered).unwrap_err(),
        FlowError::NotRegistered
    ));
    assert!(matches!(
        ragequit_eligibility(
            &h.record,
            me,
            KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(Field::from(9u64))
            }
        )
        .unwrap_err(),
        FlowError::ForeignKeys
    ));
    assert!(invalid(
        ragequit_eligibility(&h.record, me, KeystoreStatus::IndexBeyondGap).unwrap_err()
    )
    .contains("gap"));
}

// --- prepare consistency -----------------------------------------------------------

#[test]
fn prepare_checks_record_keys_and_keystore_status() {
    let h = happy();
    let me = owner();
    // A record whose commitment or nullifier is not its note's / these keys'.
    let mut r = h.record;
    r.commitment = Field::from(1u64);
    assert!(
        invalid(prepare_ragequit(&h.keys, &r, me, h.status, &h.tree).unwrap_err())
            .contains("commitment")
    );
    let mut r = h.record;
    r.nullifier = Field::from(1u64);
    assert!(
        invalid(prepare_ragequit(&h.keys, &r, me, h.status, &h.tree).unwrap_err())
            .contains("nullifying key")
    );
    // Keys of another account: the record (derived with ours) does not match.
    let sig = [[0x33u8; 64].as_slice(), &[0x1b]].concat();
    let stranger = Keys::from_signature(&sig, me, 0).unwrap();
    assert!(prepare_ragequit(&stranger, &h.record, me, h.status, &h.tree).is_err());
    // Status from another tree (wrong position), or for another index.
    let wrong_pos = KeystoreStatus::Registered {
        index: 0,
        position: 1,
    };
    assert!(
        invalid(prepare_ragequit(&h.keys, &h.record, me, wrong_pos, &h.tree).unwrap_err())
            .contains("another keystore tree")
    );
    let (empty, _) = keystore_tree(&[]);
    assert!(prepare_ragequit(&h.keys, &h.record, me, h.status, &empty).is_err());
    // Keys at another index than the registered leaf: the typed remedy
    // every flow shares (review m4), naming the index to continue from.
    let rotated_keys = h.keys.with_revocable_key_index(1);
    assert!(matches!(
        prepare_ragequit(&rotated_keys, &h.record, me, h.status, &h.tree).unwrap_err(),
        FlowError::StaleKeyIndex {
            keys: 1,
            registered: 0
        }
    ));
}

/// After a rotation (`updateAuthPolicy` replaces the account's leaf in
/// place) the exit uses the new revocable key against the new root; the
/// old key no longer has a leaf in the current tree.
#[test]
fn prepare_after_a_rotation_uses_the_current_key_and_root() {
    let h = happy();
    let me = owner();
    let leaves = decs(&h.v["keystoreLeaves"]);
    let (mut tree, mut imt) = keystore_tree(&leaves);
    let old_root = tree.root().unwrap();
    let k1 = h.keys.with_revocable_key_index(1);
    let new_leaf = k1.keystore_leaf(me).unwrap();
    imt.update(2, new_leaf).unwrap();
    tree.apply_leaf_updated(new_leaf, imt.root().unwrap(), 2)
        .unwrap();
    let status = KeystoreStatus::Registered {
        index: 1,
        position: 2,
    };
    let p = prepare_ragequit(&k1, &h.record, me, status, &tree).unwrap();
    assert_eq!(p.inputs.keystore_root, tree.root().unwrap());
    assert_ne!(p.inputs.keystore_root, old_root);
    assert_eq!(p.inputs.revocable_key, k1.revocable_key());
    // The nullifier does not depend on the revocable key.
    assert_eq!(p.nullifier, prepare(&h).nullifier);
    p.inputs.validate().unwrap();
    // The index-0 keys against the rotated tree: their leaf is gone, the
    // index-1 leaf is there — a stale index (review m4: it was an untyped
    // `Invalid` here and `NotRegistered` in transact_inputs).
    assert!(matches!(
        prepare_ragequit(&h.keys, &h.record, me, h.status, &tree).unwrap_err(),
        FlowError::StaleKeyIndex {
            keys: 0,
            registered: 1
        }
    ));
    // Status computed against the rotated tree, keys not yet switched.
    assert!(matches!(
        prepare_ragequit(&h.keys, &h.record, me, status, &tree).unwrap_err(),
        FlowError::StaleKeyIndex {
            keys: 0,
            registered: 1
        }
    ));
    // An empty tree has no leaf of these keys at all.
    let (empty, _) = keystore_tree(&[]);
    assert!(matches!(
        prepare_ragequit(&h.keys, &h.record, me, h.status, &empty).unwrap_err(),
        FlowError::NotRegistered
    ));
}

#[test]
fn tx_refuses_tampered_fields_and_foreign_proofs() {
    let h = happy();
    let p = prepare(&h);
    let signals = p.public_signals().unwrap();
    let proof = stub_proof(&signals);
    assert!(p.tx(POOL, &proof).is_ok());
    assert!(p.tx(AAddress::ZERO, &proof).is_err());
    let tampered: [fn(&mut PreparedRagequit); 6] = [
        |p| p.value += 1,
        |p| p.owner = Address::from_hex("0x2222222222222222222222222222222222222222").unwrap(),
        |p| p.token = Address::ZERO,
        |p| p.commitment = Field::from(1u64),
        |p| p.nullifier = Field::from(1u64),
        |p| p.inputs.label = Field::from(1u64),
    ];
    for (i, t) in tampered.iter().enumerate() {
        let mut bad = p.clone();
        t(&mut bad);
        assert!(bad.tx(POOL, &proof).is_err(), "tamper {i}");
    }
    for i in 0..signals.len() {
        let mut bumped = signals.clone();
        bumped[i] = Field::from(5u64);
        let e = invalid(p.tx(POOL, &stub_proof(&bumped)).unwrap_err());
        assert!(e.contains(&format!("signal {i}")), "{e}");
    }
    assert!(invalid(p.tx(POOL, &stub_proof(&signals[..4])).unwrap_err()).contains("4 public"));
    // A keystore proof that no longer proves our leaf (or exceeds depth 18).
    let mut bad = p.clone();
    bad.inputs.keystore_proof.siblings[0] = Field::from(1u64);
    assert!(matches!(
        bad.tx(POOL, &proof).unwrap_err(),
        FlowError::Crate(privacy_pools::Error::Input(_))
    ));
    let mut deep = p.clone();
    deep.inputs.keystore_proof.siblings = vec![Field::ZERO; 19];
    assert!(deep.tx(POOL, &proof).is_err());
}

#[test]
fn debug_never_prints_private_keys_or_the_note_secret() {
    let h = happy();
    let p = prepare(&h);
    let dbg = format!("{p:?}");
    for secret in [
        h.keys.nullifying_key(),
        h.keys.revocable_key(),
        h.record.note.secret,
    ] {
        assert!(!dbg.contains(&secret.to_decimal()), "{dbg}");
        assert!(!dbg.contains(&format!("{secret:?}")), "{dbg}");
    }
    assert!(dbg.contains("PreparedRagequit"));
}

// --- receipts ----------------------------------------------------------------------

/// The live Sepolia ragequit: `LeavesInserted` (log 0xb3), the chain's
/// native-transfer log from `0xff…fe` (0xb4, dropped by `Syncer::decode`),
/// `Ragequit` (0xb5). The matcher pairs them across the gap; our
/// transaction has the live shape (to PoolVault, value 0, 484 bytes).
#[test]
fn match_ragequit_on_the_live_receipt() {
    let v: Value = serde_json::from_str(LIVE).unwrap();
    let d = &v["native"];
    let raw: Vec<Log> = d["receipt"]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_value(l.clone()).unwrap())
        .collect();
    assert_eq!(raw.len(), 3);
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let decode = |logs: &[Log]| -> Vec<ChainEvent> {
        logs.iter()
            .filter_map(|l| syncer.decode(l).unwrap())
            .collect()
    };
    let events = decode(&raw);
    assert_eq!(events.len(), 2, "the 0xff..fe log is not the deployment's");
    let Event::Ragequit {
        ragequitter,
        asset,
        value,
        commitment,
        nullifier,
        ..
    } = events[1].event
    else {
        panic!("second event is the Ragequit");
    };
    let from = s(&d["tx"]["from"]).parse::<AAddress>().unwrap();
    assert_eq!(privacy_pools::to_alloy_address(ragequitter), from);
    assert_eq!(asset, NATIVE_ASSET);
    let m = match_ragequit(&events, commitment, nullifier).unwrap();
    assert_eq!(m.position.log_index, 0xb5);
    assert_eq!(match_ragequit(&events, commitment, Field::from(1u64)), None);
    assert_eq!(match_ragequit(&events, Field::from(1u64), nullifier), None);
    // Without timestamps, and with only the body (no LeavesInserted).
    let bare: Vec<Log> = raw
        .iter()
        .cloned()
        .map(|mut l| {
            l.block_timestamp = None;
            l
        })
        .collect();
    assert_eq!(
        match_ragequit(&decode(&bare), commitment, nullifier).map(|m| m.position),
        Some(m.position)
    );
    assert_eq!(match_ragequit(&events[1..], commitment, nullifier), None);
    let mut shifted = events.clone();
    for e in &mut shifted {
        e.meta.block_timestamp = e.meta.block_timestamp.map(|t| t - 1);
    }
    assert_eq!(match_ragequit(&shifted, commitment, nullifier), None);

    // The live transaction's shape is what PreparedRagequit::tx builds.
    let input = bytes(s(&d["tx"]["input"]));
    let call = IPoolVault::ragequitCall::abi_decode(&input).unwrap();
    assert_eq!(
        call._proof.pubSignals[3],
        U256::from_be_slice(from.as_slice())
    );
    assert_eq!(call._proof.pubSignals[4], U256::from(value));
    assert_eq!(s(&d["tx"]["value"]), "0x0");
    assert_eq!(s(&d["tx"]["to"]).parse::<AAddress>().unwrap(), POOL);
    let h = happy();
    let ours = prepare(&h)
        .tx(POOL, &stub_proof(&prepare(&h).public_signals().unwrap()))
        .unwrap();
    assert_eq!(ours.data.len(), input.len());
    assert_eq!(ours.data[..4], input[..4]);
}

/// Deposit → discovery → ragequit on a synthetic chain: the exit's receipt
/// matches every field, a mismatching one does not, and once the verified
/// activity has the nullifier the note can't be exited again.
#[test]
fn match_receipt_and_the_settled_exit() {
    let h = happy();
    let me = owner();
    let p = prepare(&h);
    let note = h.record.note;
    // A chain: the deposit (Note + Deposited), then the ragequit.
    let nd = privacy_pools::v2::NotePayload::full(&note)
        .seal(
            privacy_pools::v2::ValueWidth::Minimal,
            &h.keys.viewing_public_key(),
            &privacy_pools::v2::SealEntropy {
                ephemeral_secret: [7; 32],
                nonce: [8; 24],
                hint: [9; 32],
            },
        )
        .unwrap();
    let at = |block: u64, log_index: u64, tx: u8, ts: u64| LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [tx; 32],
        block_timestamp: Some(ts),
    };
    let rq = |ragequitter: Address, value: u128, label: Field| ChainEvent {
        meta: at(20, 0, 2, INSERTED_AT + 100),
        event: Event::Ragequit {
            ragequitter,
            asset: note.token,
            value,
            commitment: p.commitment,
            nullifier: p.nullifier,
            label,
        },
    };
    let deposit = vec![
        ChainEvent {
            meta: at(10, 0, 1, INSERTED_AT),
            event: Event::Note {
                hint: nd.hint,
                data: nd.data.clone(),
            },
        },
        ChainEvent {
            meta: at(10, 1, 1, INSERTED_AT),
            event: Event::Deposited {
                commitment: p.commitment,
                asset: note.token,
                value: note.value,
            },
        },
    ];
    let mut chain = deposit.clone();
    chain.push(rq(me, note.value, note.label));
    let (logs, _tree, activity) = v2_common::anchored(chain);
    let receipt: Vec<ChainEvent> = logs
        .events()
        .iter()
        .filter(|e| e.meta.tx_hash == [2; 32])
        .cloned()
        .collect();
    assert_eq!(receipt.len(), 2);
    let m = p.match_receipt(&receipt).unwrap();
    assert_eq!(m.position.block, 20);
    assert_eq!(match_ragequit(&receipt, p.commitment, p.nullifier), Some(m));
    // Discovery sees the note spent by a ragequit; eligibility now refuses.
    let found = discover(&h.keys, me, &logs, &activity).unwrap();
    assert_eq!(found.len(), 1);
    let spent = found[0].spent.unwrap();
    assert_eq!(spent.kind, InsertKind::Ragequit);
    let mut r = NoteRecord::from_discovered(&found[0]);
    assert!(matches!(
        ragequit_eligibility(&r, me, h.status).unwrap_err(),
        FlowError::NoteNotUsable {
            status: NoteStatus::ExitPending
        }
    ));
    r.status = NoteStatus::Exited;
    assert!(matches!(
        ragequit_eligibility(&r, me, h.status).unwrap_err(),
        FlowError::NoteNotUsable {
            status: NoteStatus::Exited
        }
    ));

    // A Ragequit log with another ragequitter / value / label is not ours.
    for wrong in [
        rq(
            addr("0x2222222222222222222222222222222222222222"),
            note.value,
            note.label,
        ),
        rq(me, note.value - 1, note.label),
        rq(me, note.value, Field::from(3u64)),
    ] {
        let mut chain = deposit.clone();
        chain.push(wrong);
        let (logs, _, _) = v2_common::anchored(chain);
        let receipt: Vec<ChainEvent> = logs
            .events()
            .iter()
            .filter(|e| e.meta.tx_hash == [2; 32])
            .cloned()
            .collect();
        assert!(match_ragequit(&receipt, p.commitment, p.nullifier).is_some());
        assert_eq!(p.match_receipt(&receipt), None);
    }
}

// --- adversarial review (A4) ---------------------------------------------------------

/// Critique L1 (review finding A4-R2): the live ragequit's calldata
/// re-encodes byte-exact from its decoded parts (live dev-key proof, EVM
/// `pB` swapped back, re-encoded by the crate);
/// `match_ragequit_on_the_live_receipt` checks the receipt side.
#[test]
fn review_a4r2_live_ragequit_calldata_reencodes_byte_exact() {
    let v: Value = serde_json::from_str(LIVE).unwrap();
    let input = bytes(s(&v["native"]["tx"]["input"]));
    let call = IPoolVault::ragequitCall::abi_decode(&input).unwrap();
    let p = &call._proof;
    let fq = |x: &U256| Fq::from_str(&x.to_string()).unwrap();
    let proof = Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(fq(&p.pA[0]), fq(&p.pA[1])),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&p.pB[0][1]), fq(&p.pB[0][0])),
                Fq2::new(fq(&p.pB[1][1]), fq(&p.pB[1][0])),
            ),
            c: G1Affine::new_unchecked(fq(&p.pC[0]), fq(&p.pC[1])),
        },
        public_signals: p
            .pubSignals
            .iter()
            .map(|x| Fr::from_str(&x.to_string()).unwrap())
            .collect(),
    };
    let ours = privacy_pools::v2::abi::ragequit_calldata(&proof).unwrap();
    assert_eq!(hex::encode(&ours), hex::encode(&input));
}
