//! v2 typed circuit inputs without proving: [`DepositInputs`], [`RagequitInputs`]
//! and [`TransactInputs`] against the official SDK's witnesses, plus every
//! validation rule.
//!
//! - **SDK witnesses**: `WitnessPreparationService.build{Deposit,Ragequit,Transact}Witness`
//!   of `@0xbow/privacy-pools-v2-sdk@1.0.2` (real `MerkleService`), converted to
//!   reduced decimals. The SDK zero-pads siblings to the circuit's depth; the
//!   pinned copies below keep only the real ones (the padding was checked to be
//!   all zeros) and [`sdk_case`] pads them back. Public signals are the circuit's
//!   outputs and public inputs in verifier order, from the SDK's own
//!   `computeNullifier` / `computeFullCommitment`; V1, V5 and V6 also appear in
//!   the extracted witness spec.
//! - **Validation**: each rule `validate` enforces (the circuit's own
//!   constraints, plus the SDK's `amountOut == 0 ⇒ tokenIdOut == 0`) rejects a
//!   request that breaks it, with a reason, and `CircuitStore::prove` refuses
//!   before loading anything; valid edge cases are accepted.

use std::collections::BTreeSet;
use std::path::PathBuf;

use privacy_pools::v2::{
    self, binary_merkle_root, deposit_context, note, payout_routing_data, transact_context,
    CircuitInputs, CircuitStore, DepositInputs, Note, NoteData, OutputNote, RagequitInputs,
    SpendNote, TransactInputs, TransactParams, ASP_MAX_DEPTH, KEYSTORE_MAX_DEPTH, NATIVE_ASSET,
    STATE_MAX_DEPTH,
};
use privacy_pools::{Address, Error, Field, LeanImt, MerkleProof};
use serde_json::Value;

// --- helpers -----------------------------------------------------------------------

fn f(hex: &str) -> Field {
    Field::from_hex(hex).unwrap()
}

fn fdec(dec: &str) -> Field {
    Field::from_decimal(dec).unwrap()
}

fn b(x: u64) -> Field {
    Field::from(x)
}

fn addr(hex: &str) -> Address {
    Address::from_hex(hex).unwrap()
}

/// `x + 1`.
fn bump(x: Field) -> Field {
    Field::new(x.into_fr() + Field::from(1u8).into_fr())
}

fn tree(leaves: &[Field]) -> LeanImt {
    LeanImt::from_leaves(leaves).unwrap()
}

fn keystore_leaf(owner: Address, nk: Field, rk: Field) -> Field {
    note::keystore_leaf(
        owner,
        note::nullifying_key_hash(nk).unwrap(),
        note::auth_digest(rk).unwrap(),
    )
    .unwrap()
}

fn spend(note: Note, timestamp: u64) -> SpendNote {
    SpendNote { note, timestamp }
}

fn state_leaf(s: &SpendNote) -> Field {
    s.note.commitment_leaf(s.timestamp).unwrap()
}

fn asp_leaf(s: &SpendNote) -> Field {
    s.note.asp_leaf().unwrap()
}

/// An output note of `token` for `owner` under `label`.
fn out(owner: Address, secret: Field, token: Address, value: u128, label: Field) -> OutputNote {
    Note {
        owner,
        secret,
        token,
        value,
        label,
    }
    .as_output()
    .unwrap()
}

/// A path no store directory exists at.
fn no_store() -> CircuitStore {
    CircuitStore::new(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v2-inputs-no-store"))
}

/// The pinned SDK witness with its siblings zero-padded back to the circuit's
/// depths, and its public signals.
fn sdk_case(raw: &str) -> (Value, Vec<Field>) {
    let mut case: Value = serde_json::from_str(raw).unwrap();
    let signals = case["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| fdec(s.as_str().unwrap()))
        .collect();
    let mut witness = case["witness"].take();
    let pad = |v: &mut Value, depth: usize| {
        let siblings = v.as_array_mut().unwrap();
        assert!(siblings.len() <= depth);
        siblings.resize(depth, Value::String("0".into()));
    };
    if let Some(v) = witness.get_mut("keystoreSiblings") {
        pad(v, KEYSTORE_MAX_DEPTH);
    }
    for (key, depth) in [
        ("stateSiblings", STATE_MAX_DEPTH),
        ("associationSetSiblings", ASP_MAX_DEPTH),
    ] {
        if let Some(per_input) = witness.get_mut(key) {
            for v in per_input.as_array_mut().unwrap() {
                pad(v, depth);
            }
        }
    }
    (witness, signals)
}

/// `inputs` validate, serialize to exactly the SDK's witness and expose
/// exactly the SDK's public signals.
#[track_caller]
fn assert_matches_sdk(inputs: &impl CircuitInputs, raw: &str) {
    let (witness, signals) = sdk_case(raw);
    let name = inputs.circuit().name();
    inputs.validate().unwrap();

    let got = inputs.to_input_value().unwrap();
    let (got, want) = (got.as_object().unwrap(), witness.as_object().unwrap());
    assert_eq!(
        got.keys().collect::<BTreeSet<_>>(),
        want.keys().collect::<BTreeSet<_>>(),
        "{name}: witness keys"
    );
    for (key, value) in want {
        assert_eq!(&got[key], value, "{name}: witness {key}");
    }
    let json: Value = serde_json::from_str(&inputs.to_input_json().unwrap()).unwrap();
    assert_eq!(json, witness, "{name}: to_input_json");

    assert_eq!(inputs.public_signals().unwrap(), signals, "{name}: signals");
    assert_eq!(signals.len(), inputs.circuit().num_public(), "{name}");
}

/// `validate` (and so `to_input_json` and `CircuitStore::prove`) rejects
/// `inputs` with an input error mentioning `needle`.
#[track_caller]
fn assert_rejected(inputs: &impl CircuitInputs, needle: &str) {
    let msg = match inputs.validate() {
        Err(Error::Input(msg)) => msg,
        other => panic!("expected an input error mentioning {needle:?}, got {other:?}"),
    };
    assert!(msg.contains(needle), "{msg:?} does not mention {needle:?}");
    assert!(matches!(inputs.to_input_json(), Err(Error::Input(_))));
    // Validation comes first: nothing is loaded for an invalid request.
    assert!(matches!(no_store().prove(inputs), Err(Error::Input(_))));
}

#[track_caller]
fn assert_input_err<T: std::fmt::Debug>(result: privacy_pools::Result<T>, needle: &str) {
    match result {
        Err(Error::Input(msg)) => assert!(msg.contains(needle), "{msg:?} vs {needle:?}"),
        other => panic!("expected an input error mentioning {needle:?}, got {other:?}"),
    }
}

// --- LeanIMT proofs as the circuit takes them --------------------------------------

/// `MerkleService` vectors (witness spec V4) and `binary_merkle_root` over
/// every position of trees of 1..=9 leaves.
#[test]
fn lean_imt_proofs_match_sdk_merkle_service() {
    let one = tree(&[b(5)]).generate_proof(0).unwrap();
    assert_eq!((one.root, one.index, one.siblings.len()), (b(5), 0, 0));

    let two = tree(&[b(1), b(2)]).generate_proof(1).unwrap();
    assert_eq!(
        two.root,
        f("0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a")
    );
    assert_eq!((two.index, two.siblings), (1, vec![b(1)]));

    // 5 leaves: positions 0..=3 keep their index with 3 siblings; position 4
    // is promoted twice (index 1, 1 sibling).
    let five = tree(&[b(1), b(2), b(3), b(4), b(5)]);
    for pos in 0..4 {
        let p = five.generate_proof(pos).unwrap();
        assert_eq!((p.index, p.siblings.len()), (pos as u64, 3));
    }
    let p = five.generate_proof(4).unwrap();
    assert_eq!((p.index, p.siblings.len()), (1, 1));

    // A freshly appended leaf at position 2 / 0 / 4 / 6.
    for (size, index, depth) in [(3, 1, 1), (1, 0, 0), (5, 1, 1), (7, 3, 2)] {
        let leaves: Vec<Field> = (0..size).map(|i| b(100 + i)).collect();
        let p = tree(&leaves).generate_proof(size as usize - 1).unwrap();
        assert_eq!((p.index, p.siblings.len()), (index, depth), "size {size}");
    }

    for size in 1..=9u64 {
        let leaves: Vec<Field> = (0..size).map(|i| b(1000 + i)).collect();
        let t = tree(&leaves);
        for pos in 0..size as usize {
            let p = t.generate_proof(pos).unwrap();
            assert_eq!(
                binary_merkle_root(p.leaf, p.index, &p.siblings).unwrap(),
                t.root().unwrap(),
                "size {size}, position {pos}"
            );
        }
    }
}

// --- SDK witnesses -----------------------------------------------------------------

/// Witness spec V5 / V6 inputs.
struct V5 {
    owner: Address,
    token: Address,
    nk: Field,
    rk: Field,
    n1: SpendNote,
    n2: SpendNote,
    keystore: LeanImt,
    context: Field,
}

fn v5() -> V5 {
    let owner = addr("0x742d35cc6634c0532925a3b844bc9e7fe0c0f392");
    let token = addr("0x1c7d4b196cb0c7b01d743fbc6116a902379c7238");
    let (nk, rk) = (b(0x1111), b(0x2222));
    let n1 = spend(
        Note::deposit(owner, token, 100, b(0xa1), b(0xd1)).unwrap(),
        1_700_000_000,
    );
    let n2 = spend(
        Note::deposit(owner, token, 50, b(0xa2), b(0xd2)).unwrap(),
        1_700_000_100,
    );
    V5 {
        owner,
        token,
        nk,
        rk,
        n1,
        n2,
        keystore: tree(&[b(0x7001), keystore_leaf(owner, nk, rk)]),
        context: transact_context(
            &TransactParams {
                processor: addr("0x00000000000000000000000000000000000000aa"),
                data: vec![],
            },
            &[NoteData::EMPTY, NoteData::EMPTY],
        ),
    }
}

#[test]
fn sdk_v1_deposit() {
    let owner = addr("0x742d35cc6634c0532925a3b844bc9e7fe0c0f392");
    let token = addr("0x0000000000000000000000000000000000000001");
    // Both secrets are ≥ p; the SDK passes them through and the circuit reduces.
    let secret = f("0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789");
    let deposit_secret = f("0x9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba");
    let note = Note::deposit(owner, token, 100, secret, deposit_secret).unwrap();
    let inputs = DepositInputs::new(&note, deposit_secret, f("0xaaaaaaaaaaaaaaaa")).unwrap();
    assert_eq!(
        inputs.label().unwrap(),
        f("0x2f122f8dfd59f668691c033a1741d7b7a0dfdb82a83d010d022ccd9eec829c4e")
    );
    assert_eq!(
        inputs.commitment().unwrap(),
        f("0x176ff7fdfb208bb47a59734fe59fff6f92ff0acc506ce49eb09fa290d518611d")
    );
    assert_eq!(inputs.circuit(), v2::Circuit::Deposit);
    assert_matches_sdk(&inputs, SDK_V1_DEPOSIT);
}

#[test]
fn sdk_v5_transact_2x2() {
    let w = v5();
    // Note 2 sits at the last of 5 state leaves: promoted twice (index 1, 1 sibling).
    let state = tree(&[
        b(0x5001),
        state_leaf(&w.n1),
        b(0x5002),
        b(0x5003),
        state_leaf(&w.n2),
    ]);
    let asp = tree(&[asp_leaf(&w.n2), b(0x9001), asp_leaf(&w.n1)]);
    // 150 in = 0 (change, label 1) + 30 (change, label 2) + 120 withdrawn.
    let outputs = vec![
        out(w.owner, b(0xc1), w.token, 0, w.n1.note.label),
        out(w.owner, b(0xc2), w.token, 30, w.n2.note.label),
    ];
    let inputs = TransactInputs::from_trees(
        &[w.n1, w.n2],
        outputs,
        120,
        w.context,
        w.nk,
        w.rk,
        &state,
        &w.keystore,
        &asp,
    )
    .unwrap();
    assert_eq!(
        inputs.circuit(),
        v2::Circuit::Transact {
            inputs: 2,
            outputs: 2
        }
    );
    assert_eq!(inputs.token_out, w.token);
    assert_eq!(
        (
            inputs.inputs[1].state_proof.index,
            inputs.inputs[1].state_proof.siblings.len()
        ),
        (1, 1)
    );
    assert_matches_sdk(&inputs, SDK_V5_TRANSACT_2X2);
}

#[test]
fn sdk_v6_ragequit() {
    let w = v5();
    let inputs = RagequitInputs::from_trees(&w.n1.note, w.nk, w.rk, &w.keystore).unwrap();
    assert_eq!(inputs.circuit(), v2::Circuit::Ragequit);
    assert_eq!(inputs.metadata, Field::ZERO);
    assert_eq!(
        inputs.keystore_root,
        f("0x060f00ea2576002c1fe207b981755656d37fd121d382c41692fb98057380782b")
    );
    assert_matches_sdk(&inputs, SDK_V6_RAGEQUIT);
}

/// 1-leaf trees: depth-0 proofs with index 0 and no siblings; the whole note
/// withdrawn with the zero-value change note the SDK always emits.
#[test]
fn sdk_single_leaf_trees() {
    let w = v5();
    let inputs = TransactInputs::from_trees(
        &[w.n1],
        vec![out(w.owner, b(0xc3), w.token, 0, w.n1.note.label)],
        100,
        w.context,
        w.nk,
        w.rk,
        &tree(&[state_leaf(&w.n1)]),
        &tree(&[keystore_leaf(w.owner, w.nk, w.rk)]),
        &tree(&[asp_leaf(&w.n1)]),
    )
    .unwrap();
    for proof in [
        &inputs.keystore_proof,
        &inputs.inputs[0].state_proof,
        &inputs.inputs[0].asp_proof,
    ] {
        assert_eq!((proof.index, proof.siblings.len()), (0, 0));
        assert_eq!(proof.root, proof.leaf);
    }
    assert_eq!(inputs.state_root, state_leaf(&w.n1));
    assert_matches_sdk(&inputs, SDK_SINGLE_LEAF_1X1);
}

/// 5x5: notes at state positions 1, 3, 5, 7 and 10 of 11 (10 is promoted),
/// a nullifier leaf among them, ASP leaves out of order, the keystore leaf
/// last of 3; three change notes then two recipient notes.
#[test]
fn sdk_transact_5x5() {
    let owner = addr("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    let recipient = addr("0xa513E6E4b8f2a923D98304ec87F64353C4D5C853");
    let token = NATIVE_ASSET;
    let (nk, rk) = (b(0x3333), b(0x4444));
    let notes: Vec<SpendNote> = (0..5u64)
        .map(|i| {
            let value = (i as u128 + 1) * 10;
            let note = Note::deposit(owner, token, value, b(0x100 + i), b(0x200 + i)).unwrap();
            spend(note, 1_760_000_000 + 60 * i)
        })
        .collect();
    let mut state: Vec<Field> = (0..11).map(|i| b(0x6000 + i)).collect();
    for (pos, n) in [1, 3, 5, 7, 10].into_iter().zip(&notes) {
        state[pos] = state_leaf(n);
    }
    state[4] = note::nullifier_leaf(b(0xdead), 1_760_000_030).unwrap();
    let mut asp: Vec<Field> = (0..6).map(|i| b(0x8000 + i)).collect();
    for (pos, n) in [5, 0, 2, 4, 1].into_iter().zip(&notes) {
        asp[pos] = asp_leaf(n);
    }
    let keystore = tree(&[b(0x7001), b(0x7002), keystore_leaf(owner, nk, rk)]);
    let outputs = (0..5u64)
        .map(|j| {
            let to = if j < 3 { owner } else { recipient };
            let value = (j as u128 + 1) * 10 - j as u128;
            out(to, b(0x300 + j), token, value, notes[j as usize].note.label)
        })
        .collect();
    let context = transact_context(
        &TransactParams {
            processor: Address([0x88; 20]),
            data: vec![],
        },
        &[NoteData::EMPTY; 5],
    );
    let inputs = TransactInputs::from_trees(
        &notes,
        outputs,
        10,
        context,
        nk,
        rk,
        &tree(&state),
        &keystore,
        &tree(&asp),
    )
    .unwrap();
    assert_eq!(
        inputs.circuit(),
        v2::Circuit::Transact {
            inputs: 5,
            outputs: 5
        }
    );
    assert_matches_sdk(&inputs, SDK_TRANSACT_5X5);
}

/// Anvil #0's SDK-derived keys (`v2_keys.rs`), Sepolia USDC, a first note
/// whose secret is ≥ p, and real relay routing data in the context.
struct E2e {
    owner: Address,
    recipient: Address,
    token: Address,
    nk: Field,
    rk: Field,
    n1: SpendNote,
    n2: SpendNote,
    state: LeanImt,
    keystore: LeanImt,
    asp: LeanImt,
    context: Field,
}

fn e2e() -> E2e {
    const ETHER: u128 = 1_000_000_000_000_000_000;
    let owner = addr("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    let recipient = addr("0xa513E6E4b8f2a923D98304ec87F64353C4D5C853");
    let token = addr("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238");
    let nk = f("0x0a15aaf565245178ef1d964c6a732f90b65f4572a82f991e2df938c5adcc4a19");
    let rk = f("0x15f69b3bca3eb466d8c7596a323b04396d481b757753c0b8c175bb4a20a305df");
    let n1 = spend(
        Note::deposit(
            owner,
            token,
            3 * ETHER,
            f("0xa111111111111111111111111111111111111111111111111111111111111111"),
            Field::from_bytes_be(&[0x0b; 32]),
        )
        .unwrap(),
        1_760_000_000,
    );
    let n2 = spend(
        Note::deposit(
            owner,
            token,
            2 * ETHER,
            Field::from_bytes_be(&[0x0c; 32]),
            Field::from_bytes_be(&[0x0d; 32]),
        )
        .unwrap(),
        1_760_000_600,
    );
    let state = tree(&[
        b(5),
        state_leaf(&n1),
        note::nullifier_leaf(b(9), 1_759_999_000).unwrap(),
        b(7),
        state_leaf(&n2),
        b(8),
    ]);
    let keystore = tree(&[b(1), b(2), keystore_leaf(owner, nk, rk), b(3), b(4)]);
    let asp = tree(&[asp_leaf(&n2), b(11), b(12), b(13), asp_leaf(&n1)]);
    let context = transact_context(
        &TransactParams {
            processor: Address([0x88; 20]),
            data: payout_routing_data(
                recipient,
                addr("0x8ba1f109551bD432803012645Ac136ddd64DBA72"),
                2_500_000_000_000_000,
                1_000_000_000_000_000,
            ),
        },
        &[
            NoteData {
                hint: [0x01; 32],
                data: vec![0xaa; 100],
            },
            NoteData {
                hint: [0x02; 32],
                data: vec![0xbb; 100],
            },
        ],
    );
    E2e {
        owner,
        recipient,
        token,
        nk,
        rk,
        n1,
        n2,
        state,
        keystore,
        asp,
        context,
    }
}

#[test]
fn sdk_e2e_deposit_and_ragequit() {
    let w = e2e();
    let context = deposit_context(&NoteData {
        hint: [0xab; 32],
        data: vec![0xde, 0xad, 0xbe, 0xef],
    });
    let deposit =
        DepositInputs::new(&w.n1.note, Field::from_bytes_be(&[0x0b; 32]), context).unwrap();
    assert_matches_sdk(&deposit, SDK_E2E_DEPOSIT);

    let ragequit = RagequitInputs::from_trees(&w.n1.note, w.nk, w.rk, &w.keystore).unwrap();
    assert_matches_sdk(&ragequit, SDK_E2E_RAGEQUIT);
}

/// 5 = 1.5 (change, label 2) + 2.5 (recipient, label 1) + 1 withdrawn.
#[test]
fn sdk_e2e_transact_2x2() {
    const ETHER: u128 = 1_000_000_000_000_000_000;
    let w = e2e();
    let outputs = vec![
        out(
            w.owner,
            Field::from_bytes_be(&[0x0e; 32]),
            w.token,
            3 * ETHER / 2,
            w.n2.note.label,
        ),
        out(
            w.recipient,
            Field::from_bytes_be(&[0x0f; 32]),
            w.token,
            5 * ETHER / 2,
            w.n1.note.label,
        ),
    ];
    let inputs = TransactInputs::from_trees(
        &[w.n1, w.n2],
        outputs,
        ETHER,
        w.context,
        w.nk,
        w.rk,
        &w.state,
        &w.keystore,
        &w.asp,
    )
    .unwrap();
    assert_matches_sdk(&inputs, SDK_E2E_TRANSACT_2X2);
}

/// A private transfer: amountOut = 0 and tokenIdOut = 0.
#[test]
fn sdk_e2e_private_transfer_1x2() {
    const ETHER: u128 = 1_000_000_000_000_000_000;
    let w = e2e();
    let outputs = vec![
        out(
            w.owner,
            Field::from_bytes_be(&[0x1e; 32]),
            w.token,
            0,
            w.n2.note.label,
        ),
        out(
            w.recipient,
            Field::from_bytes_be(&[0x1f; 32]),
            w.token,
            2 * ETHER,
            w.n2.note.label,
        ),
    ];
    let inputs = TransactInputs::from_trees(
        &[w.n2],
        outputs,
        0,
        w.context,
        w.nk,
        w.rk,
        &w.state,
        &w.keystore,
        &w.asp,
    )
    .unwrap();
    assert_eq!(inputs.token_out, Address([0; 20]));
    assert_matches_sdk(&inputs, SDK_E2E_TRANSFER_1X2);
}

// --- a synthetic world for the validation rules ------------------------------------

const OWNER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const RECIPIENT: &str = "0xa513E6E4b8f2a923D98304ec87F64353C4D5C853";
const TOKEN: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";

/// `values.len()` notes of `TOKEN` owned by `OWNER`, each with its own label,
/// in the three trees among filler leaves.
struct World {
    owner: Address,
    token: Address,
    nk: Field,
    rk: Field,
    notes: Vec<SpendNote>,
    state: LeanImt,
    keystore: LeanImt,
    asp: LeanImt,
    context: Field,
}

fn world(values: &[u128]) -> World {
    let (owner, token) = (addr(OWNER), addr(TOKEN));
    world_of(
        values
            .iter()
            .enumerate()
            .map(|(i, &value)| {
                let i = i as u64;
                Note::deposit(owner, token, value, b(0x100 + i), b(0x200 + i)).unwrap()
            })
            .collect(),
    )
}

/// `notes` (one owner and token) in the three trees among filler leaves.
fn world_of(notes: Vec<Note>) -> World {
    let (owner, token) = (notes[0].owner, notes[0].token);
    let (nk, rk) = (b(0x3333), b(0x4444));
    let notes: Vec<SpendNote> = notes
        .into_iter()
        .enumerate()
        .map(|(i, note)| spend(note, 1_760_000_000 + 60 * i as u64))
        .collect();
    let mut state = Vec::new();
    for (i, n) in notes.iter().enumerate() {
        state.push(b(0x6000 + i as u64));
        state.push(state_leaf(n));
    }
    state.push(note::nullifier_leaf(b(0xdead), 1_760_000_030).unwrap());
    let mut asp = vec![b(0x8000)];
    asp.extend(notes.iter().rev().map(asp_leaf));
    World {
        owner,
        token,
        nk,
        rk,
        state: tree(&state),
        keystore: tree(&[b(0x7001), keystore_leaf(owner, nk, rk), b(0x7002)]),
        asp: tree(&asp),
        notes,
        context: transact_context(
            &TransactParams {
                processor: Address([0x88; 20]),
                data: vec![],
            },
            &[NoteData::EMPTY],
        ),
    }
}

impl World {
    fn label(&self, i: usize) -> Field {
        self.notes[i].note.label
    }

    /// A change note (to the owner) of `value` under note `i`'s label.
    fn change(&self, i: usize, value: u128) -> OutputNote {
        out(
            self.owner,
            b(0x300 + i as u64),
            self.token,
            value,
            self.label(i),
        )
    }

    /// A recipient note of `value` under note `i`'s label.
    fn pay(&self, i: usize, value: u128) -> OutputNote {
        out(
            addr(RECIPIENT),
            b(0x400 + i as u64),
            self.token,
            value,
            self.label(i),
        )
    }

    fn transact(
        &self,
        outputs: Vec<OutputNote>,
        amount_out: u128,
    ) -> privacy_pools::Result<TransactInputs> {
        TransactInputs::from_trees(
            &self.notes,
            outputs,
            amount_out,
            self.context,
            self.nk,
            self.rk,
            &self.state,
            &self.keystore,
            &self.asp,
        )
    }
}

/// 150 in = 0 (change, label 0) + 30 (to the recipient, label 1) + 120 out.
fn valid_2x2() -> (World, TransactInputs) {
    let w = world(&[100, 50]);
    let inputs = w.transact(vec![w.change(0, 0), w.pay(1, 30)], 120).unwrap();
    inputs.validate().unwrap();
    (w, inputs)
}

/// A named change to otherwise valid inputs.
type Mutation<T> = (&'static str, fn(&mut T));

/// Extend `proof` with filler siblings to `depth`, returning the root it now
/// proves (a well-formed proof, just deeper).
fn deepen(proof: &mut MerkleProof, depth: usize) -> Field {
    while proof.siblings.len() < depth {
        proof
            .siblings
            .push(b(0x9_0000 + proof.siblings.len() as u64));
    }
    proof.root = binary_merkle_root(proof.leaf, proof.index, &proof.siblings).unwrap();
    proof.root
}

// --- layout ------------------------------------------------------------------------

const TRANSACT_KEYS: [&str; 26] = [
    "stateRoot",
    "keystoreRoot",
    "associationSetRoot",
    "amountOut",
    "tokenIdOut",
    "context",
    "ownerAddress",
    "privateNullifyingKey",
    "privateRevocableKey",
    "keystoreLeafIndex",
    "keystoreSiblings",
    "keystoreTreeDepth",
    "noteSecret",
    "value",
    "tokenId",
    "label",
    "stateLeafIndex",
    "stateSiblings",
    "stateTreeDepth",
    "associationSetLeafIndex",
    "associationSetSiblings",
    "associationSetTreeDepth",
    "timestamp",
    "outputNoteAddressHash",
    "outputValue",
    "outputLabel",
];

/// For every published `NxM`: `circuit()` is that shape, the public signals
/// are `nullifierHashes(N) ‖ outputCommitments(M) ‖ stateRoot, keystoreRoot,
/// associationSetRoot, amountOut, tokenIdOut, context` (= `public_signal_names`),
/// and the witness arrays have the circuit's lengths.
#[test]
fn transact_layout_for_every_shape() {
    for n in 1..=v2::MAX_TRANSACT_NOTES as usize {
        let values: Vec<u128> = (0..n).map(|i| (i as u128 + 1) * 10).collect();
        let w = world(&values);
        for m in 1..=v2::MAX_TRANSACT_NOTES as usize {
            // Output j takes 1 of label j mod n and the rest is withdrawn,
            // except 1x4, which transfers the 10 as 1 + 2 + 3 + 4.
            let value = |j: usize| if (n, m) == (1, 4) { j as u128 + 1 } else { 1 };
            let outputs: Vec<OutputNote> = (0..m)
                .map(|j| {
                    let secret = b(0x500 + j as u64);
                    out(addr(RECIPIENT), secret, w.token, value(j), w.label(j % n))
                })
                .collect();
            let total_out: u128 = outputs.iter().map(|o| o.value).sum();
            let amount_out = values.iter().sum::<u128>() - total_out;
            let inputs = w.transact(outputs.clone(), amount_out).unwrap();
            inputs.validate().unwrap();

            let circuit = inputs.circuit();
            assert_eq!(
                circuit,
                v2::Circuit::Transact {
                    inputs: n as u8,
                    outputs: m as u8
                }
            );
            let signals = inputs.public_signals().unwrap();
            assert_eq!(signals.len(), n + m + 6, "{n}x{m}");
            assert_eq!(signals.len(), circuit.num_public());
            assert_eq!(signals.len(), circuit.public_signal_names().len());
            for (i, s) in w.notes.iter().enumerate() {
                assert_eq!(signals[i], s.note.nullifier_hash(w.nk).unwrap(), "{n}x{m}");
            }
            for (j, o) in outputs.iter().enumerate() {
                assert_eq!(signals[n + j], o.commitment(w.token).unwrap(), "{n}x{m}");
            }
            assert_eq!(
                signals[n + m..],
                [
                    w.state.root().unwrap(),
                    w.keystore.root().unwrap(),
                    w.asp.root().unwrap(),
                    Field::from(amount_out),
                    if amount_out == 0 {
                        Field::ZERO
                    } else {
                        w.token.to_field()
                    },
                    w.context,
                ]
            );

            let json = inputs.to_input_value().unwrap();
            let obj = json.as_object().unwrap();
            assert_eq!(
                obj.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                TRANSACT_KEYS.into_iter().collect()
            );
            let len = |key: &str| obj[key].as_array().unwrap().len();
            for key in [
                "noteSecret",
                "value",
                "label",
                "stateLeafIndex",
                "stateSiblings",
                "stateTreeDepth",
                "associationSetLeafIndex",
                "associationSetSiblings",
                "associationSetTreeDepth",
                "timestamp",
            ] {
                assert_eq!(len(key), n, "{n}x{m}: {key}");
            }
            for key in ["outputNoteAddressHash", "outputValue", "outputLabel"] {
                assert_eq!(len(key), m, "{n}x{m}: {key}");
            }
            assert_eq!(len("keystoreSiblings"), KEYSTORE_MAX_DEPTH);
            for i in 0..n {
                assert_eq!(
                    obj["stateSiblings"][i].as_array().unwrap().len(),
                    STATE_MAX_DEPTH
                );
                assert_eq!(
                    obj["associationSetSiblings"][i].as_array().unwrap().len(),
                    ASP_MAX_DEPTH
                );
            }
        }
    }
}

#[test]
fn deposit_and_ragequit_layout() {
    let w = world(&[100]);
    let note = w.notes[0].note;

    let deposit = DepositInputs::new(&note, b(0x200), b(42)).unwrap();
    assert_eq!(deposit.circuit(), v2::Circuit::Deposit);
    deposit.validate().unwrap();
    assert_eq!(
        deposit.public_signals().unwrap(),
        [
            note.commitment().unwrap(),
            w.token.to_field(),
            b(100),
            b(42)
        ]
    );
    assert_eq!(deposit.label().unwrap(), note.label);

    let ragequit = RagequitInputs::from_trees(&note, w.nk, w.rk, &w.keystore).unwrap();
    assert_eq!(ragequit.circuit(), v2::Circuit::Ragequit);
    ragequit.validate().unwrap();
    let signals = ragequit.public_signals().unwrap();
    assert_eq!(signals.len(), v2::Circuit::Ragequit.num_public());
    assert_eq!(
        signals,
        [
            note.nullifier_hash(w.nk).unwrap(),
            note.commitment().unwrap(),
            w.keystore.root().unwrap(),
            w.owner.to_field(),
            b(100),
            w.token.to_field(),
            note.label,
        ]
    );
    // The ragequit nullifier is the one a transact of the same note reveals.
    let transact = w.transact(vec![w.change(0, 0)], 100).unwrap();
    assert_eq!(transact.public_signals().unwrap()[0], signals[0]);
}

// --- transact rules ----------------------------------------------------------------

#[test]
fn rejects_value_not_conserved() {
    let (w, valid) = valid_2x2();
    for amount_out in [119, 121] {
        let mut inputs = valid.clone();
        inputs.amount_out = amount_out;
        assert_rejected(&inputs, "value not conserved");
    }
    let mut inputs = valid.clone();
    inputs.outputs[1] = w.pay(1, 31);
    assert_rejected(&inputs, "value not conserved");
    let mut inputs = valid;
    inputs.outputs[0] = w.change(0, 1);
    assert_rejected(&inputs, "value not conserved");
}

#[test]
fn rejects_output_label_not_spent() {
    let (w, mut inputs) = valid_2x2();
    // Totals still balance; the zero-value change note claims a foreign label.
    inputs.outputs[0] = out(w.owner, b(0x300), w.token, 0, b(0xbad));
    assert_rejected(
        &inputs,
        "every output label must be the label of a spent note",
    );
    // So does a note of another deposit of the same owner that is not spent here.
    let other = Note::deposit(w.owner, w.token, 7, b(0x777), b(0x778)).unwrap();
    inputs.outputs[0] = out(w.owner, b(0x300), w.token, 0, other.label);
    assert_rejected(&inputs, "every output label");
}

#[test]
fn rejects_per_label_overspend() {
    let w = world(&[100, 50]);
    // 150 = 0 + 60 + 90, but label 1 only holds 50.
    let inputs = w.transact(vec![w.change(0, 0), w.pay(1, 60)], 90).unwrap();
    assert_rejected(&inputs, "outputs take 60 from a label whose inputs hold 50");
    // Two outputs of one label that only together exceed it.
    let inputs = w.transact(vec![w.pay(1, 30), w.change(1, 30)], 90).unwrap();
    assert_rejected(&inputs, "outputs take 60 from a label whose inputs hold 50");
}

#[test]
fn value_sums_are_wide_like_the_circuit() {
    // Each value is < 2^128 (the type), but the circuit adds them in the
    // field: inputs totalling 2^128 balance fine.
    let w = world(&[u128::MAX, 1]);
    w.transact(vec![w.change(0, u128::MAX), w.change(1, 1)], 0)
        .unwrap()
        .validate()
        .unwrap();

    // Outputs plus amount_out exceeding the inputs are not conserved.
    let w = world(&[u128::MAX]);
    let inputs = w.transact(vec![w.change(0, u128::MAX)], 1).unwrap();
    assert_rejected(&inputs, "not conserved");
    let inputs = w
        .transact(vec![w.change(0, u128::MAX), w.pay(0, 1)], 0)
        .unwrap();
    assert_rejected(&inputs, "not conserved");

    // The largest note withdrawn in full is fine.
    w.transact(vec![w.change(0, 0)], u128::MAX)
        .unwrap()
        .validate()
        .unwrap();
}

/// The SDK refuses a duplicate input commitment (its nullifier would repeat)
/// and `PoolVault` reverts on a repeated output commitment.
#[test]
fn rejects_duplicate_inputs_and_outputs() {
    let w = world(&[100]);
    let note = w.notes[0];
    let twice = TransactInputs::from_trees(
        &[note, note],
        vec![w.change(0, 200)],
        0,
        w.context,
        w.nk,
        w.rk,
        &w.state,
        &w.keystore,
        &w.asp,
    )
    .unwrap();
    assert_rejected(&twice, "spent twice");

    let w = world(&[100]);
    let inputs = w.transact(vec![w.pay(0, 50), w.pay(0, 50)], 0).unwrap();
    assert_rejected(&inputs, "same commitment");
    let distinct = w.transact(vec![w.pay(0, 50), w.change(0, 50)], 0).unwrap();
    distinct.validate().unwrap();
}

/// `amountOut > 0 ⇒ tokenIdOut == tokenId` (circuit) and
/// `amountOut == 0 ⇒ tokenIdOut == 0` (SDK schema).
#[test]
fn rejects_token_out_rule_both_ways() {
    let (w, valid) = valid_2x2();
    assert_eq!(valid.token_out, w.token);
    for token_out in [Address([0; 20]), NATIVE_ASSET] {
        let mut inputs = valid.clone();
        inputs.token_out = token_out;
        assert_rejected(&inputs, "token_out must be the token");
    }

    let transfer = w.transact(vec![w.change(0, 100), w.pay(1, 50)], 0).unwrap();
    transfer.validate().unwrap();
    assert_eq!(transfer.token_out, Address([0; 20]));
    let mut inputs = transfer;
    inputs.token_out = w.token;
    assert_rejected(&inputs, "token_out must be the token");
}

#[test]
fn rejects_bad_keystore_proof() {
    let (w, valid) = valid_2x2();
    let mutations: [Mutation<TransactInputs>; 8] = [
        ("revocable key", |i| i.revocable_key = bump(i.revocable_key)),
        ("nullifying key", |i| {
            i.nullifying_key = bump(i.nullifying_key)
        }),
        ("owner", |i| i.owner = Address([0x12; 20])),
        ("root", |i| i.keystore_root = bump(i.keystore_root)),
        ("proof leaf", |i| {
            i.keystore_proof.leaf = bump(i.keystore_proof.leaf)
        }),
        ("sibling", |i| {
            i.keystore_proof.siblings[0] = bump(i.keystore_proof.siblings[0])
        }),
        ("index", |i| i.keystore_proof.index ^= 1),
        ("dropped sibling", |i| {
            i.keystore_proof.siblings.pop();
        }),
    ];
    for (what, mutate) in mutations {
        let mut inputs = valid.clone();
        mutate(&mut inputs);
        assert_ne!(inputs, valid, "{what}");
        assert_rejected(&inputs, "keystore proof does not prove the expected leaf");
    }
    // A valid proof of another leaf of the same keystore.
    let mut inputs = valid;
    inputs.keystore_proof = w.keystore.generate_proof(0).unwrap();
    assert_rejected(&inputs, "keystore proof does not prove the expected leaf");
}

#[test]
fn rejects_bad_state_proof() {
    let (_, valid) = valid_2x2();
    let mutations: [Mutation<TransactInputs>; 9] = [
        ("timestamp", |i| i.inputs[0].timestamp += 1),
        ("value", |i| i.inputs[1].value += 1),
        ("note secret", |i| {
            i.inputs[0].note_secret = bump(i.inputs[0].note_secret)
        }),
        ("label", |i| i.inputs[1].label = bump(i.inputs[1].label)),
        ("root", |i| i.state_root = bump(i.state_root)),
        ("proof leaf", |i| {
            i.inputs[0].state_proof.leaf = bump(i.inputs[0].state_proof.leaf)
        }),
        ("sibling", |i| {
            let p = &mut i.inputs[1].state_proof;
            p.siblings[0] = bump(p.siblings[0]);
        }),
        ("index", |i| i.inputs[0].state_proof.index ^= 1),
        ("swapped proofs", |i| {
            let p = i.inputs[0].state_proof.clone();
            i.inputs[0].state_proof = i.inputs[1].state_proof.clone();
            i.inputs[1].state_proof = p;
        }),
    ];
    for (what, mutate) in mutations {
        let mut inputs = valid.clone();
        mutate(&mut inputs);
        assert_ne!(inputs, valid, "{what}");
        assert_rejected(&inputs, "state proof does not prove the expected leaf");
    }
    // Another token changes every commitment (token_out moved along with it).
    let mut inputs = valid;
    inputs.token = NATIVE_ASSET;
    inputs.token_out = NATIVE_ASSET;
    assert_rejected(&inputs, "state proof");
}

#[test]
fn rejects_bad_asp_proof() {
    let (_, valid) = valid_2x2();
    let mutations: [Mutation<TransactInputs>; 6] = [
        ("root", |i| i.asp_root = bump(i.asp_root)),
        ("proof leaf", |i| {
            i.inputs[0].asp_proof.leaf = bump(i.inputs[0].asp_proof.leaf)
        }),
        ("sibling", |i| {
            let p = &mut i.inputs[1].asp_proof;
            p.siblings[0] = bump(p.siblings[0]);
        }),
        ("index", |i| i.inputs[0].asp_proof.index ^= 1),
        ("other label's proof", |i| {
            i.inputs[0].asp_proof = i.inputs[1].asp_proof.clone()
        }),
        ("dropped sibling", |i| {
            i.inputs[1].asp_proof.siblings.pop();
        }),
    ];
    for (what, mutate) in mutations {
        let mut inputs = valid.clone();
        mutate(&mut inputs);
        assert_ne!(inputs, valid, "{what}");
        assert_rejected(
            &inputs,
            "association set proof does not prove the expected leaf",
        );
    }
}

/// Well-formed proofs deeper than the circuit's arrays, or with an index that
/// does not fit them, are rejected; exactly the maximum depth is accepted.
#[test]
fn rejects_proofs_beyond_the_circuit_depth() {
    let w = world(&[100]);
    let valid = w.transact(vec![w.change(0, 40)], 60).unwrap();

    // state: 22 levels
    let mut inputs = valid.clone();
    inputs.state_root = deepen(&mut inputs.inputs[0].state_proof, STATE_MAX_DEPTH);
    inputs.validate().unwrap();
    let json = inputs.to_input_value().unwrap();
    assert_eq!(json["stateTreeDepth"][0], "22");
    assert!(json["stateSiblings"][0]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s != "0"));
    let mut deeper = valid.clone();
    deeper.state_root = deepen(&mut deeper.inputs[0].state_proof, STATE_MAX_DEPTH + 1);
    assert_rejected(&deeper, "state proof exceeds the circuit's depth 22");
    assert!(deeper.to_input_value().is_err());
    let mut wide = valid.clone();
    wide.inputs[0].state_proof.index |= 1 << STATE_MAX_DEPTH;
    assert_rejected(&wide, "state proof exceeds the circuit's depth 22");

    // association set: 18 levels
    let mut inputs = valid.clone();
    inputs.asp_root = deepen(&mut inputs.inputs[0].asp_proof, ASP_MAX_DEPTH);
    inputs.validate().unwrap();
    let mut deeper = valid.clone();
    deeper.asp_root = deepen(&mut deeper.inputs[0].asp_proof, ASP_MAX_DEPTH + 1);
    assert_rejected(
        &deeper,
        "association set proof exceeds the circuit's depth 18",
    );
    assert!(deeper.to_input_value().is_err());
    let mut wide = valid.clone();
    wide.inputs[0].asp_proof.index |= 1 << ASP_MAX_DEPTH;
    assert_rejected(
        &wide,
        "association set proof exceeds the circuit's depth 18",
    );

    // keystore: 18 levels
    let mut inputs = valid.clone();
    inputs.keystore_root = deepen(&mut inputs.keystore_proof, KEYSTORE_MAX_DEPTH);
    inputs.validate().unwrap();
    let mut deeper = valid.clone();
    deeper.keystore_root = deepen(&mut deeper.keystore_proof, KEYSTORE_MAX_DEPTH + 1);
    assert_rejected(&deeper, "keystore proof exceeds the circuit's depth 18");
    assert!(deeper.to_input_value().is_err());
    let mut wide = valid;
    wide.keystore_proof.index |= 1 << KEYSTORE_MAX_DEPTH;
    assert_rejected(&wide, "keystore proof exceeds the circuit's depth 18");
}

/// Only `transact_NxM` with `N, M ∈ 1..=5` exist.
#[test]
fn rejects_zero_or_six_inputs_or_outputs() {
    let (w, valid) = valid_2x2();
    let shape = "transact needs 1..=5 inputs and outputs";

    let mut none_in = valid.clone();
    none_in.inputs.clear();
    assert_eq!(
        none_in.circuit(),
        v2::Circuit::Transact {
            inputs: 0,
            outputs: 2
        }
    );
    assert_rejected(&none_in, shape);

    let mut none_out = valid.clone();
    none_out.outputs.clear();
    assert_rejected(&none_out, shape);

    let mut six_in = valid.clone();
    six_in.inputs = valid.inputs.iter().cycle().take(6).cloned().collect();
    assert_eq!(six_in.circuit().num_public(), 6 + 2 + 6);
    assert_rejected(&six_in, shape);

    let mut six_out = valid.clone();
    six_out.outputs.extend((0..4).map(|_| w.change(0, 0)));
    assert_eq!(six_out.outputs.len(), 6);
    assert_rejected(&six_out, shape);

    // from_trees needs a note, and builds (but will not validate) six.
    assert_input_err(
        TransactInputs::from_trees(
            &[],
            vec![w.change(0, 0)],
            0,
            w.context,
            w.nk,
            w.rk,
            &w.state,
            &w.keystore,
            &w.asp,
        ),
        "at least one input note",
    );
    let w6 = world(&[1, 2, 3, 4, 5, 6]);
    let six = w6.transact(vec![w6.change(0, 0)], 21).unwrap();
    assert_eq!(
        six.circuit(),
        v2::Circuit::Transact {
            inputs: 6,
            outputs: 1
        }
    );
    assert_rejected(&six, shape);

    // 5x5 is the largest that exists.
    let w5 = world(&[1, 2, 3, 4, 5]);
    let outputs = (0..5).map(|i| w5.change(i, 0)).collect();
    w5.transact(outputs, 15).unwrap().validate().unwrap();
}

#[test]
fn from_trees_rejects_mixed_owners_and_tokens() {
    let w = world(&[100, 50]);
    let mixed = "all input notes must share one owner and one token";
    let mut other_owner = w.notes.clone();
    other_owner[1].note.owner = addr(RECIPIENT);
    let mut other_token = w.notes.clone();
    other_token[0].note.token = NATIVE_ASSET;
    for notes in [other_owner, other_token] {
        assert_input_err(
            TransactInputs::from_trees(
                &notes,
                vec![w.change(0, 0)],
                150,
                w.context,
                w.nk,
                w.rk,
                &w.state,
                &w.keystore,
                &w.asp,
            ),
            mixed,
        );
    }
}

#[test]
fn from_trees_rejects_leaves_not_in_the_trees() {
    let w = world(&[100, 50]);
    let outputs = vec![w.change(0, 0)];
    let build = |notes: &[SpendNote], rk: Field, state: &LeanImt, asp: &LeanImt| {
        TransactInputs::from_trees(
            notes,
            outputs.clone(),
            150,
            w.context,
            w.nk,
            rk,
            state,
            &w.keystore,
            asp,
        )
    };

    // The note was inserted at another time (a different state leaf).
    let mut late = w.notes.clone();
    late[1].timestamp += 1;
    assert_input_err(
        build(&late, w.rk, &w.state, &w.asp),
        "leaf not found in the state tree",
    );
    // A label the ASP has not approved.
    let asp = tree(&[b(0x8000), asp_leaf(&w.notes[0])]);
    assert_input_err(
        build(&w.notes, w.rk, &w.state, &asp),
        "leaf not found in the association set tree",
    );
    // A revocable key whose leaf is not registered.
    assert_input_err(
        build(&w.notes, bump(w.rk), &w.state, &w.asp),
        "leaf not found in the keystore tree",
    );
    // Empty trees.
    assert_input_err(
        build(&w.notes, w.rk, &LeanImt::new(), &w.asp),
        "leaf not found in the state tree",
    );
    assert_input_err(
        RagequitInputs::from_trees(&w.notes[0].note, w.nk, w.rk, &LeanImt::new()),
        "leaf not found in the keystore tree",
    );
    assert_input_err(
        RagequitInputs::from_trees(&w.notes[0].note, bump(w.nk), w.rk, &w.keystore),
        "leaf not found in the keystore tree",
    );
}

// --- accepted edge cases -----------------------------------------------------------

#[test]
fn accepts_zero_value_change_and_full_withdrawal() {
    let w = world(&[100]);
    let inputs = w.transact(vec![w.change(0, 0)], 100).unwrap();
    inputs.validate().unwrap();
    let signals = inputs.public_signals().unwrap();
    assert_eq!(signals[1], w.change(0, 0).commitment(w.token).unwrap());
    assert_eq!(signals[2 + 3], b(100)); // amountOut
    assert_eq!(signals[2 + 4], w.token.to_field()); // tokenIdOut
}

#[test]
fn accepts_outputs_sharing_a_label_and_private_transfers() {
    let w = world(&[100, 50]);
    // Label 0 split exactly between two outputs; label 1 moved whole.
    w.transact(vec![w.pay(0, 60), w.change(0, 40), w.pay(1, 50)], 0)
        .unwrap()
        .validate()
        .unwrap();
    // A label left entirely unspent in outputs is withdrawn.
    w.transact(vec![w.change(1, 50)], 100)
        .unwrap()
        .validate()
        .unwrap();
}

/// Leaves promoted by LeanIMT (last of an odd level) prove with a compressed
/// index and fewer siblings, as the SDK and `BinaryMerkleRoot` expect.
#[test]
fn accepts_leaves_at_promoted_positions() {
    let w = world(&[100, 50]);
    // Notes at state positions 4 and 8 of 9, the keystore leaf last of 3,
    // the ASP leaves at 4 and 5 of 6.
    let state = tree(&[
        b(1),
        b(2),
        b(3),
        b(4),
        state_leaf(&w.notes[0]),
        b(5),
        b(6),
        b(7),
        state_leaf(&w.notes[1]),
    ]);
    let keystore = tree(&[b(1), b(2), keystore_leaf(w.owner, w.nk, w.rk)]);
    let asp = tree(&[
        b(1),
        b(2),
        b(3),
        b(4),
        asp_leaf(&w.notes[0]),
        asp_leaf(&w.notes[1]),
    ]);
    let inputs = TransactInputs::from_trees(
        &w.notes,
        vec![w.change(0, 0), w.pay(1, 30)],
        120,
        w.context,
        w.nk,
        w.rk,
        &state,
        &keystore,
        &asp,
    )
    .unwrap();
    inputs.validate().unwrap();
    // Position 8 of 9: promoted three times, one sibling.
    let p = &inputs.inputs[1].state_proof;
    assert_eq!((p.index, p.siblings.len()), (1, 1));
    // Position 2 of 3: one sibling, index 1.
    assert_eq!(
        (
            inputs.keystore_proof.index,
            inputs.keystore_proof.siblings.len()
        ),
        (1, 1)
    );
    // Positions 4 and 5 of 6: the pair is promoted once.
    let (a, c) = (&inputs.inputs[0].asp_proof, &inputs.inputs[1].asp_proof);
    assert_eq!((a.index, a.siblings.len()), (0b10, 2));
    assert_eq!((c.index, c.siblings.len()), (0b11, 2));

    let ragequit = RagequitInputs::from_trees(&w.notes[0].note, w.nk, w.rk, &keystore).unwrap();
    ragequit.validate().unwrap();
}

/// A leaf present twice proves its first occurrence (the SDK's `indexOf`).
#[test]
fn duplicate_leaves_prove_the_first_occurrence() {
    let w = world(&[100]);
    let leaf = state_leaf(&w.notes[0]);
    let state = tree(&[b(1), leaf, b(2), leaf]);
    let inputs = TransactInputs::from_trees(
        &w.notes,
        vec![w.change(0, 0)],
        100,
        w.context,
        w.nk,
        w.rk,
        &state,
        &w.keystore,
        &w.asp,
    )
    .unwrap();
    inputs.validate().unwrap();
    assert_eq!(
        inputs.inputs[0].state_proof,
        state.generate_proof(1).unwrap()
    );
}

// --- ragequit and deposit rules ----------------------------------------------------

#[test]
fn ragequit_rejects_bad_keystore_proofs() {
    let w = world(&[100]);
    let valid = RagequitInputs::from_trees(&w.notes[0].note, w.nk, w.rk, &w.keystore).unwrap();
    valid.validate().unwrap();
    let mutations: [Mutation<RagequitInputs>; 6] = [
        ("revocable key", |i| i.revocable_key = bump(i.revocable_key)),
        ("nullifying key", |i| {
            i.nullifying_key = bump(i.nullifying_key)
        }),
        ("owner", |i| i.owner = Address([0x12; 20])),
        ("root", |i| i.keystore_root = bump(i.keystore_root)),
        ("sibling", |i| {
            i.keystore_proof.siblings[0] = bump(i.keystore_proof.siblings[0])
        }),
        ("index", |i| i.keystore_proof.index ^= 1),
    ];
    for (what, mutate) in mutations {
        let mut inputs = valid.clone();
        mutate(&mut inputs);
        assert_ne!(inputs, valid, "{what}");
        assert_rejected(&inputs, "keystore proof does not prove the expected leaf");
    }
    let mut deep = valid.clone();
    deep.keystore_root = deepen(&mut deep.keystore_proof, KEYSTORE_MAX_DEPTH);
    deep.validate().unwrap();
    deep.keystore_root = deepen(&mut deep.keystore_proof, KEYSTORE_MAX_DEPTH + 1);
    assert_rejected(&deep, "keystore proof exceeds the circuit's depth 18");

    // A 1-leaf keystore proves at depth 0.
    let single = tree(&[keystore_leaf(w.owner, w.nk, w.rk)]);
    let inputs = RagequitInputs::from_trees(&w.notes[0].note, w.nk, w.rk, &single).unwrap();
    inputs.validate().unwrap();
    assert_eq!(inputs.to_input_value().unwrap()["keystoreTreeDepth"], "0");
}

#[test]
fn deposit_requires_the_notes_own_deposit_secret() {
    let w = world(&[100]);
    let note = w.notes[0].note;
    assert_input_err(
        DepositInputs::new(&note, b(0x201), b(1)),
        "note label is not P(precommitment, deposit_secret)",
    );
    let relabelled = Note {
        label: b(0xbad),
        ..note
    };
    assert_input_err(DepositInputs::new(&relabelled, b(0x200), b(1)), "label");
    DepositInputs::new(&note, b(0x200), b(1))
        .unwrap()
        .validate()
        .unwrap();
}

// --- pinned SDK witnesses ----------------------------------------------------------

/// `witness.md` V1 (upstream `ProofService.integration.test.ts` inputs).
const SDK_V1_DEPOSIT: &str = r#"{
  "signals": [
    "10601027120266465394070452966769111028755287312754257701401605200333032153373",
    "1",
    "100",
    "12297829382473034410"
  ],
  "witness": {
    "tokenId": "1",
    "value": "100",
    "context": "12297829382473034410",
    "noteAddressHash": "18083271131432081770430794430378385679846938155595300061813705675102866148268",
    "depositSecret": "3295893419262819385522852612997286453320491556255277569423061582089549700279"
  }
}"#;

/// `witness.md` V6: ragequit V5's first note.
const SDK_V6_RAGEQUIT: &str = r#"{
  "signals": [
    "7733167469738860687691544600487706946208180749162418913921773470997548393717",
    "6502381223731219459697501586066556482404810922556728093194508983331332016292",
    "2740386110043891661585241396726314279489616516520079005955643393117731715115",
    "663251149454111653834953623422353308329458070418",
    "100",
    "162645876805862407557836451532389263558424949304",
    "4474029274901109926860588497984887172918397769859464756673668776171356262508"
  ],
  "witness": {
    "keystoreRoot": "2740386110043891661585241396726314279489616516520079005955643393117731715115",
    "ownerAddress": "663251149454111653834953623422353308329458070418",
    "value": "100",
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": "4474029274901109926860588497984887172918397769859464756673668776171356262508",
    "noteSecret": "161",
    "metadata": "0",
    "privateNullifyingKey": "4369",
    "privateRevocableKey": "8738",
    "keystoreLeafIndex": "1",
    "keystoreSiblings": ["28673"],
    "keystoreTreeDepth": "1"
  }
}"#;

/// `witness.md` V5: 2x2 withdrawal, two labels, 5-leaf state tree.
const SDK_V5_TRANSACT_2X2: &str = r#"{
  "signals": [
    "7733167469738860687691544600487706946208180749162418913921773470997548393717",
    "14201477309604490703497563635279132929580612920914925215696905949256856320685",
    "9908522906094800876784737709744598300120031263649807779657982030873445644230",
    "20075137496702101492470003018104923413933033150830810519697760701529188502253",
    "15105897008423094756600763968444771199635849177997763390879685157983492601885",
    "2740386110043891661585241396726314279489616516520079005955643393117731715115",
    "4101398365854628905556344170027256475460512677765730950582564905592870298580",
    "120",
    "162645876805862407557836451532389263558424949304",
    "6182292264484621568803188844770815392719444270544943941651576966091739438263"
  ],
  "witness": {
    "stateRoot": "15105897008423094756600763968444771199635849177997763390879685157983492601885",
    "keystoreRoot": "2740386110043891661585241396726314279489616516520079005955643393117731715115",
    "associationSetRoot": "4101398365854628905556344170027256475460512677765730950582564905592870298580",
    "amountOut": "120",
    "tokenIdOut": "162645876805862407557836451532389263558424949304",
    "context": "6182292264484621568803188844770815392719444270544943941651576966091739438263",
    "ownerAddress": "663251149454111653834953623422353308329458070418",
    "privateNullifyingKey": "4369",
    "privateRevocableKey": "8738",
    "keystoreLeafIndex": "1",
    "keystoreSiblings": ["28673"],
    "keystoreTreeDepth": "1",
    "noteSecret": ["161", "162"],
    "value": ["100", "50"],
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": [
      "4474029274901109926860588497984887172918397769859464756673668776171356262508",
      "16451524656522001593647608942469419987800856180015437699254722397751128899139"
    ],
    "stateLeafIndex": ["1", "1"],
    "stateSiblings": [
      [
        "20481",
        "215930783920394864491577555592654897111916970887453835589786823925930205488",
        "536126010773691791101912483398289860074938551210161460048332660431350524351"
      ],
      ["21406994790207655787351786190094027143293496501631770207957832454339853277964"]
    ],
    "stateTreeDepth": ["3", "1"],
    "associationSetLeafIndex": ["1", "0"],
    "associationSetSiblings": [
      ["16465908365767956961955458090859600160313508255252512852990912073362472486621"],
      ["36865", "19281827604454620586331662051897020300099476099721702741536517102760873646187"]
    ],
    "associationSetTreeDepth": ["1", "2"],
    "timestamp": ["1700000000", "1700000100"],
    "outputNoteAddressHash": [
      "4353771643964430780251141416693774705070525285847632916992289261952257291997",
      "16039918560277666508421004329424873326477239874152025146361276560881920947762"
    ],
    "outputValue": ["0", "30"],
    "outputLabel": [
      "4474029274901109926860588497984887172918397769859464756673668776171356262508",
      "16451524656522001593647608942469419987800856180015437699254722397751128899139"
    ]
  }
}"#;

/// V5's first note alone in 1-leaf trees, withdrawn in full.
const SDK_SINGLE_LEAF_1X1: &str = r#"{
  "signals": [
    "7733167469738860687691544600487706946208180749162418913921773470997548393717",
    "6991223358952620680592663305823656538871730832103931520571107455532078816090",
    "2440012385188510436063775650847485287319132595664840027059178438296188212121",
    "12055292632831918230412296859771837412310746312159534873941456412163909046983",
    "19281827604454620586331662051897020300099476099721702741536517102760873646187",
    "100",
    "162645876805862407557836451532389263558424949304",
    "6182292264484621568803188844770815392719444270544943941651576966091739438263"
  ],
  "witness": {
    "stateRoot": "2440012385188510436063775650847485287319132595664840027059178438296188212121",
    "keystoreRoot": "12055292632831918230412296859771837412310746312159534873941456412163909046983",
    "associationSetRoot": "19281827604454620586331662051897020300099476099721702741536517102760873646187",
    "amountOut": "100",
    "tokenIdOut": "162645876805862407557836451532389263558424949304",
    "context": "6182292264484621568803188844770815392719444270544943941651576966091739438263",
    "ownerAddress": "663251149454111653834953623422353308329458070418",
    "privateNullifyingKey": "4369",
    "privateRevocableKey": "8738",
    "keystoreLeafIndex": "0",
    "keystoreSiblings": [],
    "keystoreTreeDepth": "0",
    "noteSecret": ["161"],
    "value": ["100"],
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": ["4474029274901109926860588497984887172918397769859464756673668776171356262508"],
    "stateLeafIndex": ["0"],
    "stateSiblings": [[]],
    "stateTreeDepth": ["0"],
    "associationSetLeafIndex": ["0"],
    "associationSetSiblings": [[]],
    "associationSetTreeDepth": ["0"],
    "timestamp": ["1700000000"],
    "outputNoteAddressHash": ["4766267690060984415865908261110965576318498319795704362955427120384599136495"],
    "outputValue": ["0"],
    "outputLabel": ["4474029274901109926860588497984887172918397769859464756673668776171356262508"]
  }
}"#;

/// 5x5: three change and two recipient notes, promoted state / keystore leaves.
const SDK_TRANSACT_5X5: &str = r#"{
  "signals": [
    "1930261678739295717345234383030601993241998198272163660042817215005950135592",
    "16373872562504148631793918882531895265415872653246294625967330406171208266379",
    "6293846675235701747360426112614414534979784032692850404732783829894078541717",
    "18983993857332640612797837716446540771002376641259207927210229724233590232268",
    "2181719833890643313449660236648873276776688699090027500582680630502090743682",
    "16418169465893907457773619434221052370127128023376966097298642577330554441258",
    "19249531094666428808299043309084734058828800423277799347087761314690860828979",
    "18218440300397488673899586216389474811246284000842150710892670465424258282981",
    "5841254571696364769177973375102131212017005145749863129188169149861923892819",
    "7829275241841813388310421602789768732165170736892705989243851025677678687172",
    "4574937816154308739313236287256219738945400976183055362827219268217759297997",
    "9252089021425599812143820522436584848651115765292534165931508625201435429498",
    "21430134000787971108293584115468892153802976560899891907643036086370505715268",
    "10",
    "1364068194842176056990105843868530818345537040110",
    "17575043611117115595236595648190440431316673175745651349804240868570714156068"
  ],
  "witness": {
    "stateRoot": "4574937816154308739313236287256219738945400976183055362827219268217759297997",
    "keystoreRoot": "9252089021425599812143820522436584848651115765292534165931508625201435429498",
    "associationSetRoot": "21430134000787971108293584115468892153802976560899891907643036086370505715268",
    "amountOut": "10",
    "tokenIdOut": "1364068194842176056990105843868530818345537040110",
    "context": "17575043611117115595236595648190440431316673175745651349804240868570714156068",
    "ownerAddress": "1390849295786071768276380950238675083608645509734",
    "privateNullifyingKey": "13107",
    "privateRevocableKey": "17476",
    "keystoreLeafIndex": "1",
    "keystoreSiblings": ["17086124828737505516964572398718471363416201687115365154091444388058012681532"],
    "keystoreTreeDepth": "1",
    "noteSecret": ["256", "257", "258", "259", "260"],
    "value": ["10", "20", "30", "40", "50"],
    "tokenId": "1364068194842176056990105843868530818345537040110",
    "label": [
      "10489530201037617150765617192225939906910451245905077274173767917442437890954",
      "5572973054378242527298664772200897734182519841949249799100417547186598994583",
      "18817932419713726521835140778533570395525958887418176894632883553935432912890",
      "1170024459948397254997137611664574124203072918490776951787646135194101263729",
      "11850593502585206710465208022051923180918017685229451489283898133165607016475"
    ],
    "stateLeafIndex": ["1", "3", "5", "7", "3"],
    "stateSiblings": [
      [
        "24576",
        "3799823564266716860097608215235313692765547568346524139010261686628459912373",
        "21212342087522953544442889677019567286153649835460819240411829349985161728530",
        "3118540603124485372938928030829022622748617538004835004785428920268101593388"
      ],
      [
        "24578",
        "19832606128911552501310464707049901717209978570290974128603572183353665965420",
        "21212342087522953544442889677019567286153649835460819240411829349985161728530",
        "3118540603124485372938928030829022622748617538004835004785428920268101593388"
      ],
      [
        "3859253849155883249385096277717978332122197128300959984707449314622587831854",
        "20909856403953177561018870799586282183976665266793616841962839282870126049125",
        "11462036620060617675858105835242255517196607821516998888527437657216773180819",
        "3118540603124485372938928030829022622748617538004835004785428920268101593388"
      ],
      [
        "24582",
        "15053784257597219853845745027764513404515191890196975210359878606847007311669",
        "11462036620060617675858105835242255517196607821516998888527437657216773180819",
        "3118540603124485372938928030829022622748617538004835004785428920268101593388"
      ],
      [
        "3679277888644658960105247120444011611465291267214430435814546440428885525674",
        "18613084487466263264750301718816766660901302349838719784346695073971172715423"
      ]
    ],
    "stateTreeDepth": ["4", "4", "4", "4", "2"],
    "associationSetLeafIndex": ["3", "0", "2", "2", "1"],
    "associationSetSiblings": [
      [
        "14235811207633576651707807994989052507030600488148983580690904640798977818811",
        "19099207205802554020279564483221933370730057090329334667363370641214047575514"
      ],
      [
        "19940052143490008899948461756730758628593540074616404175310981792789555677157",
        "9253219739331804900960878531109115005869107608965946004895280543988655878336",
        "4920658717091393628958310400829171860813164158288859180333427361826550509831"
      ],
      [
        "32771",
        "9245880047989743915919429593624273442828297115359339711591344187849839861121",
        "4920658717091393628958310400829171860813164158288859180333427361826550509831"
      ],
      [
        "16806736340870358828587285664507611028081686477718643699340642576234182486372",
        "19099207205802554020279564483221933370730057090329334667363370641214047575514"
      ],
      [
        "18523870525164956561441910067387794254777648490227824792806079287121854865072",
        "9253219739331804900960878531109115005869107608965946004895280543988655878336",
        "4920658717091393628958310400829171860813164158288859180333427361826550509831"
      ]
    ],
    "associationSetTreeDepth": ["2", "3", "3", "2", "3"],
    "timestamp": ["1760000000", "1760000060", "1760000120", "1760000180", "1760000240"],
    "outputNoteAddressHash": [
      "21571222367724724040644506497195636992260019790382893738805745177179843127547",
      "1727718332058476196369040723098406567457334625015411081558758216490803622613",
      "7908742945418616859403921522949928568816976900536055055090521192760538579021",
      "8919931817795222158055388695867480789739561087387632604653573139201895315620",
      "10999098215883272364642184028623172334685641670335512799460967884638439319444"
    ],
    "outputValue": ["10", "19", "28", "37", "46"],
    "outputLabel": [
      "10489530201037617150765617192225939906910451245905077274173767917442437890954",
      "5572973054378242527298664772200897734182519841949249799100417547186598994583",
      "18817932419713726521835140778533570395525958887418176894632883553935432912890",
      "1170024459948397254997137611664574124203072918490776951787646135194101263729",
      "11850593502585206710465208022051923180918017685229451489283898133165607016475"
    ]
  }
}"#;

/// Anvil #0's SDK-derived keys: 2x2 withdrawal (change + recipient note).
const SDK_E2E_TRANSACT_2X2: &str = r#"{
  "signals": [
    "14170692174936747876557439987395561482915218771240281125534926533541310205080",
    "3942642504936276986334002229535043087746717063870686881491320369898920619747",
    "17668217563688224088701658829310250007184548989816491974603270243755126198624",
    "16548103357113388384388563819210018837706751637622678889325481375721201655168",
    "19712095518914531003296799296391784028362465918454469005269583810978293537540",
    "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "21348695507141557983721562956018609743687855258527662013766147722959000082398",
    "1000000000000000000",
    "162645876805862407557836451532389263558424949304",
    "20402150599088716570934439850233343519654157684185852347447728644846820506098"
  ],
  "witness": {
    "stateRoot": "19712095518914531003296799296391784028362465918454469005269583810978293537540",
    "keystoreRoot": "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "associationSetRoot": "21348695507141557983721562956018609743687855258527662013766147722959000082398",
    "amountOut": "1000000000000000000",
    "tokenIdOut": "162645876805862407557836451532389263558424949304",
    "context": "20402150599088716570934439850233343519654157684185852347447728644846820506098",
    "ownerAddress": "1390849295786071768276380950238675083608645509734",
    "privateNullifyingKey": "4561412186910379723042161216599580294069554058674225042320697362510156417561",
    "privateRevocableKey": "9934285580803560732306871312594385589972144100096420045742822214480353756639",
    "keystoreLeafIndex": "2",
    "keystoreSiblings": ["3", "7853200120776062878684798364095072458815029376092732009249414926327459813530", "4"],
    "keystoreTreeDepth": "3",
    "noteSecret": [
      "7187794196293613953924194165527650092037272150884085177064117378584585244942",
      "5449039493520762137579811059232372134271528690147791248915651012137088453644"
    ],
    "value": ["3000000000000000000", "2000000000000000000"],
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": [
      "10881855834285832677910351770645616335855427218992294173171473229504358467133",
      "5860544267124355298981459545247909321680132977586381946419229451991017670466"
    ],
    "stateLeafIndex": ["1", "2"],
    "stateSiblings": [
      [
        "5",
        "4478917478273490148728327417573112079241470479792797314865228715575977066375",
        "15225237244476771661240323100724353912494491219015726261490497804409616662553"
      ],
      ["8", "6608882063772160524484770686089081152556944624692899506010078330616733333448"]
    ],
    "stateTreeDepth": ["3", "2"],
    "associationSetLeafIndex": ["1", "0"],
    "associationSetSiblings": [
      ["12789457593945344702277702309664978319892336850140222592069301648076944249721"],
      [
        "11",
        "11802277008484105992896121512422061602603290354228608023012281280482345424004",
        "408361042861262656984936918357476331566176230785616729948934748212390877858"
      ]
    ],
    "associationSetTreeDepth": ["1", "3"],
    "timestamp": ["1760000000", "1760000600"],
    "outputNoteAddressHash": [
      "16220958353590559838787397410219185592802440702956375321436550796642918220062",
      "21124057552247683318925606687393448348126230721563502768842603152259531238757"
    ],
    "outputValue": ["1500000000000000000", "2500000000000000000"],
    "outputLabel": [
      "5860544267124355298981459545247909321680132977586381946419229451991017670466",
      "10881855834285832677910351770645616335855427218992294173171473229504358467133"
    ]
  }
}"#;

/// Anvil #0: private transfer of a whole note (zero-value change first).
const SDK_E2E_TRANSFER_1X2: &str = r#"{
  "signals": [
    "3942642504936276986334002229535043087746717063870686881491320369898920619747",
    "17306632821290927428427053974608392784682695864352120599084447160728754920262",
    "20995578584143917189529407485060634953308910995644739550548515526238549970697",
    "19712095518914531003296799296391784028362465918454469005269583810978293537540",
    "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "21348695507141557983721562956018609743687855258527662013766147722959000082398",
    "0",
    "0",
    "20402150599088716570934439850233343519654157684185852347447728644846820506098"
  ],
  "witness": {
    "stateRoot": "19712095518914531003296799296391784028362465918454469005269583810978293537540",
    "keystoreRoot": "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "associationSetRoot": "21348695507141557983721562956018609743687855258527662013766147722959000082398",
    "amountOut": "0",
    "tokenIdOut": "0",
    "context": "20402150599088716570934439850233343519654157684185852347447728644846820506098",
    "ownerAddress": "1390849295786071768276380950238675083608645509734",
    "privateNullifyingKey": "4561412186910379723042161216599580294069554058674225042320697362510156417561",
    "privateRevocableKey": "9934285580803560732306871312594385589972144100096420045742822214480353756639",
    "keystoreLeafIndex": "2",
    "keystoreSiblings": ["3", "7853200120776062878684798364095072458815029376092732009249414926327459813530", "4"],
    "keystoreTreeDepth": "3",
    "noteSecret": ["5449039493520762137579811059232372134271528690147791248915651012137088453644"],
    "value": ["2000000000000000000"],
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": ["5860544267124355298981459545247909321680132977586381946419229451991017670466"],
    "stateLeafIndex": ["2"],
    "stateSiblings": [["8", "6608882063772160524484770686089081152556944624692899506010078330616733333448"]],
    "stateTreeDepth": ["2"],
    "associationSetLeafIndex": ["0"],
    "associationSetSiblings": [
      [
        "11",
        "11802277008484105992896121512422061602603290354228608023012281280482345424004",
        "408361042861262656984936918357476331566176230785616729948934748212390877858"
      ]
    ],
    "associationSetTreeDepth": ["3"],
    "timestamp": ["1760000600"],
    "outputNoteAddressHash": [
      "4201460416967182479370328110867490545006166732096791443217762678923190984226",
      "14010182069240761072360144536404696927541340572488351260878267743808739397040"
    ],
    "outputValue": ["0", "2000000000000000000"],
    "outputLabel": [
      "5860544267124355298981459545247909321680132977586381946419229451991017670466",
      "5860544267124355298981459545247909321680132977586381946419229451991017670466"
    ]
  }
}"#;

/// Anvil #0: ragequit (keystore leaf at position 2 of 5).
const SDK_E2E_RAGEQUIT: &str = r#"{
  "signals": [
    "14170692174936747876557439987395561482915218771240281125534926533541310205080",
    "20506540586156590566174188632926184023105282253104680205580156962227556236966",
    "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "1390849295786071768276380950238675083608645509734",
    "3000000000000000000",
    "162645876805862407557836451532389263558424949304",
    "10881855834285832677910351770645616335855427218992294173171473229504358467133"
  ],
  "witness": {
    "keystoreRoot": "17264208732440272391749341470143055447920794682211252431701528627689279825731",
    "ownerAddress": "1390849295786071768276380950238675083608645509734",
    "value": "3000000000000000000",
    "tokenId": "162645876805862407557836451532389263558424949304",
    "label": "10881855834285832677910351770645616335855427218992294173171473229504358467133",
    "noteSecret": "7187794196293613953924194165527650092037272150884085177064117378584585244942",
    "metadata": "0",
    "privateNullifyingKey": "4561412186910379723042161216599580294069554058674225042320697362510156417561",
    "privateRevocableKey": "9934285580803560732306871312594385589972144100096420045742822214480353756639",
    "keystoreLeafIndex": "2",
    "keystoreSiblings": ["3", "7853200120776062878684798364095072458815029376092732009249414926327459813530", "4"],
    "keystoreTreeDepth": "3"
  }
}"#;

/// Anvil #0: deposit of a note whose secret is ≥ p.
const SDK_E2E_DEPOSIT: &str = r#"{
  "signals": [
    "20506540586156590566174188632926184023105282253104680205580156962227556236966",
    "162645876805862407557836451532389263558424949304",
    "3000000000000000000",
    "14149424377040953209718993753394578815320495872074212937301238181853515673461"
  ],
  "witness": {
    "tokenId": "162645876805862407557836451532389263558424949304",
    "value": "3000000000000000000",
    "context": "14149424377040953209718993753394578815320495872074212937301238181853515673461",
    "noteAddressHash": "11296204853082493145169370117274257258236479527989042957412909097397979217387",
    "depositSecret": "4994952869060698626114826804296341123082234632635475311506013427792331082507"
  }
}"#;
