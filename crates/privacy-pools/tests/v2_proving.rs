//! Privacy Pools v2: the typed inputs proven against the v2 **ceremony** keys.
//!
//! `cargo xtask pull-circuits-v2` compiles the committed circomkit `main` files
//! with `build-circuit --O1` and stages the ppv2-ceremony zkeys/vkeys (sha256
//! pinned from upstream `CEREMONY.md`) under `artifacts/v2/`. Upstream warns
//! that recompiling a circuit can renumber its wires, after which proofs stop
//! verifying. These tests are what shows our graphs line up with the ceremony
//! keys, and that the typed API ([`DepositInputs`], [`RagequitInputs`],
//! [`TransactInputs`]) builds witnesses the circuits accept. Each one builds
//! valid inputs from notes and LeanIMT trees, proves them through a
//! [`CircuitStore`] (a cached `prover(..)` fed `to_input_json`, and
//! `CircuitStore::prove`), and asserts:
//!
//! - the proof's public signals equal `inputs.public_signals()` — the circuit
//!   and the library agree on every nullifier, commitment, root and binding;
//! - the proof verifies under the zkey's vk AND the standalone ceremony
//!   `groth16_vkey.json`;
//! - bumping any single public signal makes verification fail.
//!
//! The note math and witnesses themselves are pinned against the official SDK
//! in `v2_note.rs` and `v2_inputs.rs`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use privacy_pools::v2::{
    self, deposit_context, note, payout_routing_data, transact_context, CircuitInputs,
    CircuitStore, DepositInputs, Note, NoteData, OutputNote, RagequitInputs, SpendNote,
    TransactInputs, TransactParams,
};
use privacy_pools::{poseidon, Address, Error, Field, Groth16Proof, LeanImt, Prover, Verifier};

const OWNER: &str = "0x8ba1f109551bD432803012645Ac136ddd64DBA72";
const RECIPIENT: &str = "0xa513E6E4b8f2a923D98304ec87F64353C4D5C853";
/// Sepolia USDC; any 160-bit address works as a token id.
const TOKEN: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
/// Stand-in for the relay that submits transacts.
const PROCESSOR: &str = "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73";

const ETHER: u128 = 1_000_000_000_000_000_000;

// --- artifacts ---------------------------------------------------------------

struct V2Circuit {
    prover: Prover,
    verifier: Verifier,
}

/// The staged `pull-circuits-v2` output. With `partial-bundled-v2` the store
/// serves the embedded artifacts first, so that path is what gets exercised.
fn store() -> CircuitStore {
    CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"))
}

fn load_from(store: &CircuitStore, circuit: v2::Circuit) -> V2Circuit {
    let name = circuit.name();
    let hint = "run `cargo xtask pull-circuits-v2`";
    let prover = store
        .prover(circuit)
        .unwrap_or_else(|e| panic!("loading {name} prover: {e}; {hint}"));
    let verifier = store
        .verifier(circuit)
        .unwrap_or_else(|e| panic!("loading {name} vkey: {e}; {hint}"));
    assert_eq!(
        prover.num_public(),
        circuit.num_public(),
        "{name}: zkey nPublic"
    );
    assert_eq!(
        verifier.num_public(),
        circuit.num_public(),
        "{name}: vkey nPublic"
    );
    V2Circuit { prover, verifier }
}

/// Parsed once per circuit per test binary.
fn circuit(c: v2::Circuit) -> &'static V2Circuit {
    static CACHE: OnceLock<Mutex<HashMap<v2::Circuit, &'static V2Circuit>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    if let Some(&loaded) = cache.get(&c) {
        return loaded;
    }
    let loaded: &'static V2Circuit = Box::leak(Box::new(load_from(&store(), c)));
    cache.insert(c, loaded);
    loaded
}

fn transact(inputs: u8, outputs: u8) -> v2::Circuit {
    v2::Circuit::Transact { inputs, outputs }
}

impl V2Circuit {
    /// Prove `inputs` with this circuit's prover, then [`check`](Self::check).
    fn prove_and_check(&self, inputs: &impl CircuitInputs) -> Groth16Proof {
        let json = inputs.to_input_json().expect("valid inputs");
        let proof = self.prover.prove(&json).expect("prove");
        self.check(&proof, inputs);
        proof
    }

    /// The proof exposes `inputs.public_signals()`, verifies under both keys,
    /// and stops verifying when any public signal changes.
    fn check(&self, proof: &Groth16Proof, inputs: &impl CircuitInputs) {
        let name = inputs.circuit().name();
        let signals: Vec<Field> = proof
            .public_signals
            .iter()
            .copied()
            .map(Field::from)
            .collect();
        assert_eq!(
            signals,
            inputs.public_signals().unwrap(),
            "{name}: public signals"
        );

        assert!(
            self.prover.verify(proof).unwrap(),
            "{name}: zkey vk rejected the proof"
        );
        assert!(
            self.verifier.verify(proof).unwrap(),
            "{name}: ceremony vkey rejected the proof"
        );

        for i in 0..proof.public_signals.len() {
            let mut tampered = proof.clone();
            tampered.public_signals[i] += Field::from(1u8).into_fr();
            assert!(
                !self.verifier.verify(&tampered).unwrap(),
                "{name}: tampered public signal {i} still verified"
            );
        }
    }
}

// --- notes and trees -------------------------------------------------------------

/// Deterministic full-width field elements for secrets/keys/fillers.
fn rnd(i: u64) -> Field {
    poseidon(&[Field::from(0x5eed_u64), Field::from(i)]).expect("poseidon")
}

fn addr(hex: &str) -> Address {
    Address::from_hex(hex).expect("address")
}

/// The owner's keys (signature-derived in a wallet; arbitrary here).
fn keys() -> (Field, Field) {
    (rnd(21), rnd(22))
}

/// A LeanIMT holding `leaf` at position `pos` among `n - 1` filler leaves.
fn tree_with(leaf: Field, n: usize, pos: usize, seed: u64) -> LeanImt {
    let leaves: Vec<Field> = (0..n)
        .map(|i| if i == pos { leaf } else { rnd(seed + i as u64) })
        .collect();
    LeanImt::from_leaves(&leaves).unwrap()
}

/// A note owned by `OWNER`, as created by a deposit and inserted at `timestamp`.
fn input_note(value: u128, secret: Field, deposit_secret: Field, timestamp: u64) -> SpendNote {
    SpendNote {
        note: Note::deposit(addr(OWNER), addr(TOKEN), value, secret, deposit_secret).unwrap(),
        timestamp,
    }
}

/// An output note for `owner` under `label` (the circuit only sees its
/// `noteAddressHash`).
fn output(owner: &str, secret: Field, value: u128, label: Field) -> OutputNote {
    OutputNote {
        note_address_hash: note::note_address_hash(addr(owner), secret).unwrap(),
        value,
        label,
    }
}

/// One encrypted-note announcement per output, as the transact sends them.
fn note_data(outputs: usize) -> Vec<NoteData> {
    (0..outputs)
        .map(|j| NoteData {
            hint: [j as u8 + 1; 32],
            data: vec![0xc0 | j as u8; 32 + 24 + 64 + 16],
        })
        .collect()
}

/// Valid `transact_{n}x{m}` inputs spending `notes` into `outputs`, built by
/// `TransactInputs::from_trees` over trees holding the notes among fillers,
/// bound to a relay payout of `amount_out` (0 = private transfer).
fn transact_inputs(
    notes: &[SpendNote],
    outputs: Vec<OutputNote>,
    amount_out: u128,
) -> TransactInputs {
    let (nullifying_key, revocable_key) = keys();
    let owner = notes[0].note.owner;

    let keystore = tree_with(
        note::keystore_leaf(
            owner,
            note::nullifying_key_hash(nullifying_key).unwrap(),
            note::auth_digest(revocable_key).unwrap(),
        )
        .unwrap(),
        6,
        3,
        2000,
    );

    // State tree: each note's timestamped leaf at an odd position among fillers
    // (stand-ins for other commitment leaves) and a nullifier leaf; ASP tree:
    // each label's `P(label)` every third position.
    let mut state: Vec<Field> = (0..2 * notes.len() + 3)
        .map(|i| rnd(3000 + i as u64))
        .collect();
    for (i, s) in notes.iter().enumerate() {
        state[2 * i + 1] = s.note.commitment_leaf(s.timestamp).unwrap();
    }
    state[2 * notes.len() + 1] = note::nullifier_leaf(rnd(2999), 1_759_000_000).unwrap();
    let mut asp: Vec<Field> = (0..3 * notes.len() + 1)
        .map(|i| rnd(4000 + i as u64))
        .collect();
    for (i, s) in notes.iter().enumerate() {
        asp[3 * i] = s.note.asp_leaf().unwrap();
    }

    let fee = amount_out / 100;
    let context = transact_context(
        &TransactParams {
            processor: addr(PROCESSOR),
            data: payout_routing_data(addr(RECIPIENT), addr(PROCESSOR), fee, 0),
        },
        &note_data(outputs.len()),
    );
    let inputs = TransactInputs::from_trees(
        notes,
        outputs,
        amount_out,
        context,
        nullifying_key,
        revocable_key,
        &LeanImt::from_leaves(&state).unwrap(),
        &keystore,
        &LeanImt::from_leaves(&asp).unwrap(),
    )
    .unwrap();
    assert_eq!(
        inputs.circuit(),
        transact(notes.len() as u8, inputs.outputs.len() as u8)
    );
    inputs
}

/// A valid withdrawal for any `n x m` shape: `n` notes worth `i + 1` ETH, each
/// with its own label; output `j` takes label `j mod n` and an equal share of
/// that label's value (keeping a share back); everything left is withdrawn.
fn withdrawal(n: u8, m: u8) -> TransactInputs {
    let notes: Vec<SpendNote> = (0..n as u64)
        .map(|i| {
            input_note(
                (i as u128 + 1) * ETHER,
                rnd(100 + i),
                rnd(200 + i),
                1_760_000_000 + 60 * i,
            )
        })
        .collect();
    let per_label = |i: usize| (0..m as usize).filter(|j| j % n as usize == i).count() as u128;
    let share = |i: usize| (i as u128 + 1) * ETHER / (per_label(i) + 1);
    let outputs: Vec<OutputNote> = (0..m as usize)
        .map(|j| {
            let i = j % n as usize;
            output(
                RECIPIENT,
                rnd(300 + j as u64),
                share(i),
                notes[i].note.label,
            )
        })
        .collect();
    let total_in: u128 = (1..=n as u128).map(|v| v * ETHER).sum();
    let total_out: u128 = outputs.iter().map(|o| o.value).sum();
    transact_inputs(&notes, outputs, total_in - total_out)
}

// --- deposit -----------------------------------------------------------------

#[test]
fn v2_deposit_prove_and_verify() {
    let (secret, deposit_secret) = (rnd(1), rnd(2));
    let note = Note::deposit(addr(OWNER), addr(TOKEN), ETHER, secret, deposit_secret).unwrap();
    let context = deposit_context(&NoteData {
        hint: [0x5a; 32],
        data: vec![0xab; 136],
    });
    let inputs = DepositInputs::new(&note, deposit_secret, context).unwrap();
    assert_eq!(inputs.commitment().unwrap(), note.commitment().unwrap());

    let deposit = circuit(v2::Circuit::Deposit);
    deposit.prove_and_check(&inputs);

    // The one-call path: validate, load the prover, prove.
    let proof = store().prove(&inputs).expect("CircuitStore::prove");
    deposit.check(&proof, &inputs);
}

// --- ragequit ----------------------------------------------------------------

#[test]
fn v2_ragequit_prove_and_verify() {
    let (nullifying_key, revocable_key) = keys();
    let note = input_note(7 * ETHER / 4, rnd(12), rnd(13), 1_760_000_000).note;
    let leaf = note::keystore_leaf(
        note.owner,
        note::nullifying_key_hash(nullifying_key).unwrap(),
        note::auth_digest(revocable_key).unwrap(),
    )
    .unwrap();
    let ragequit = circuit(v2::Circuit::Ragequit);

    // (5, 4): last leaf of a 5-leaf tree, promoted twice (1 real sibling).
    // (7, 2): interior leaf with a full path. (1, 0): single-leaf tree, depth 0.
    for (n, pos) in [(5, 4), (7, 2), (1, 0)] {
        let keystore = tree_with(leaf, n, pos, 1000);
        let inputs =
            RagequitInputs::from_trees(&note, nullifying_key, revocable_key, &keystore).unwrap();
        assert_eq!(inputs.keystore_root, keystore.root().unwrap());
        ragequit.prove_and_check(&inputs);
        if n == 1 {
            let proof = store().prove(&inputs).expect("CircuitStore::prove");
            ragequit.check(&proof, &inputs);
        }
    }
}

// --- transact -----------------------------------------------------------------

/// The bundled transact shape, end to end against the ceremony keys.
#[test]
fn v2_transact_1x1_withdrawals_prove_and_verify() {
    assert!(transact(1, 1).is_bundled());
    let circuit = circuit(transact(1, 1));

    // Partial: a 1 ETH note -> 0.5 ETH change note + 0.5 ETH withdrawn.
    let inputs = withdrawal(1, 1);
    assert_eq!(inputs.amount_out, ETHER / 2);
    circuit.prove_and_check(&inputs);

    // Full: the whole note withdrawn plus the zero-value change note the
    // official SDK always emits, via `CircuitStore::prove`.
    let notes = [input_note(2 * ETHER, rnd(70), rnd(71), 1_760_000_000)];
    let outputs = vec![output(OWNER, rnd(72), 0, notes[0].note.label)];
    let inputs = transact_inputs(&notes, outputs, 2 * ETHER);
    let proof = store().prove(&inputs).expect("CircuitStore::prove");
    circuit.check(&proof, &inputs);
}

/// Value creation (out > in) is refused by the typed API before proving, and
/// the pipeline cannot be pushed into a verifying proof of it either: the
/// unvalidated witness must fail at witness time or at verification.
#[test]
fn v2_transact_rejects_value_creation() {
    let notes = [input_note(3 * ETHER, rnd(60), rnd(61), 1_760_000_000)];
    let outputs = vec![output(
        RECIPIENT,
        rnd(62),
        3 * ETHER + 1,
        notes[0].note.label,
    )];
    let inputs = transact_inputs(&notes, outputs, 0);

    assert!(matches!(inputs.validate(), Err(Error::Input(_))));
    assert!(matches!(store().prove(&inputs), Err(Error::Input(_))));

    let circuit = circuit(transact(1, 1));
    let unvalidated = inputs.to_input_value().unwrap().to_string();
    if let Ok(proof) = circuit.prover.prove(&unvalidated) {
        assert!(
            !circuit.verifier.verify(&proof).unwrap(),
            "value creation verified"
        );
    }
}

// --- every circuit, downloaded from GitHub ------------------------------------

/// Downloads the 24 non-bundled zkeys (~984 MB, kept in `target/tmp` across
/// runs) from GitHub and proves + verifies every `transact_NxM` against the
/// ceremony keys — the check that all 27 embedded graphs match — plus a
/// two-label withdrawal and a private transfer on `transact_2x2`.
///
/// `just test-v2-download`, i.e.
/// `cargo test --release --features download --test v2_proving -- --ignored`
#[cfg(feature = "download")]
#[test]
#[ignore = "downloads ~984 MB from GitHub"]
fn v2_all_circuits_download_prove_verify() {
    use std::ops::ControlFlow;

    let store = CircuitStore::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("v2-store"));
    let mut last = 0;
    store
        .download(v2::Circuit::all(), |p| {
            if p.done - last >= 50 << 20 || p.done == p.total {
                eprintln!("downloaded {} / {} MB", p.done >> 20, p.total >> 20);
                last = p.done;
            }
            ControlFlow::Continue(())
        })
        .expect("download");
    assert!(store.missing(v2::Circuit::all()).unwrap().is_empty());

    for n in 1..=v2::MAX_TRANSACT_NOTES {
        for m in 1..=v2::MAX_TRANSACT_NOTES {
            let inputs = withdrawal(n, m);
            assert_eq!(inputs.circuit(), transact(n, m));
            load_from(&store, inputs.circuit()).prove_and_check(&inputs);
            eprintln!("transact_{n}x{m} ✔");
        }
    }

    let transact_2x2 = load_from(&store, transact(2, 2));
    let notes = [
        input_note(3 * ETHER, rnd(30), rnd(31), 1_760_000_000),
        input_note(2 * ETHER, rnd(32), rnd(33), 1_760_000_600),
    ];
    let (label_a, label_b) = (notes[0].note.label, notes[1].note.label);

    // 5 ETH in = 1.5 (change, label B) + 2.5 (to RECIPIENT, label A) + 1 withdrawn.
    let outputs = vec![
        output(OWNER, rnd(41), 3 * ETHER / 2, label_b),
        output(RECIPIENT, rnd(40), 5 * ETHER / 2, label_a),
    ];
    let inputs = transact_inputs(&notes, outputs, ETHER);
    let proof = store.prove(&inputs).expect("CircuitStore::prove");
    transact_2x2.check(&proof, &inputs);

    // Pure transfer: amountOut = 0 and tokenIdOut = 0, values move label-for-label.
    let outputs = vec![
        output(RECIPIENT, rnd(50), 3 * ETHER, label_a),
        output(OWNER, rnd(51), 2 * ETHER, label_b),
    ];
    let inputs = transact_inputs(&notes, outputs, 0);
    assert_eq!(inputs.token_out, Address([0; 20]));
    transact_2x2.prove_and_check(&inputs);
    eprintln!("transact_2x2 withdrawal + private transfer ✔");
}
