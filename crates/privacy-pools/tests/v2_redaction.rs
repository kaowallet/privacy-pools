//! `Debug` of every v2 type that holds a spend secret prints none of it: the
//! note secret, the deposit secret, the private nullifying and revocable
//! keys, the viewing key and the X25519 ephemeral secret of a sealed note.
//! Those values (with public tree data) are enough to spend or open a note,
//! and wallets log `{:?}` freely. A label is shown only as a short prefix:
//! `P(label)` is a public ASP leaf, so a full label points at the deposit
//! lineage.
//!
//! Each value is built with known, high-entropy secrets, and its `Debug` is
//! searched for every printable form of each secret: decimal, hex (padded,
//! minimal, upper case, little-endian), its own `Debug`, its 64-bit limbs and
//! every 8-byte window of its hex.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use privacy_pools::alloy::primitives::U256;
use privacy_pools::v2::abi::AssetConfig;
use privacy_pools::v2::flow::deposit::{prepare_deposit, DepositEntropy};
use privacy_pools::v2::flow::ragequit::PreparedRagequit;
use privacy_pools::v2::flow::transact::{
    direct_params, plan_transact, transact_inputs, transact_note_data, Delivery, RecipientSlots,
    TransactKind,
};
use privacy_pools::v2::flow::{FlowError, NoteRecord};
use privacy_pools::v2::{
    secret_from_entropy, DepositInputs, DiscoveredNote, InsertKind, Insertion, Keys, LogMeta,
    LogPosition, Note, NotePayload, RagequitInputs, SealEntropy, SpendNote, StateTree,
    TransactInputs, ValueWidth,
};
use privacy_pools::{Address, Field, LeanImt};

const TOKEN: Address = Address([0x44; 20]);

fn owner() -> Address {
    Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap()
}

fn keys() -> Keys {
    let sig = hex::decode(format!("{}1b", "ab".repeat(64))).unwrap();
    Keys::from_signature(&sig, owner(), 0).unwrap()
}

/// A full-width secret (every limb non-trivial), distinct per `tag`.
fn secret(tag: u8) -> Field {
    let mut e = [0u8; 48];
    for (i, b) in e.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(97)
            .wrapping_add((i as u8).wrapping_mul(53))
            ^ 0xa5;
    }
    secret_from_entropy(&e)
}

/// 32 distinct-looking secret bytes.
fn secret_bytes(tag: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = tag
            .wrapping_mul(29)
            .wrapping_add((i as u8).wrapping_mul(71))
            ^ 0x3c;
    }
    b
}

/// Every way a byte string might be printed.
fn byte_forms(bytes: &[u8]) -> Vec<String> {
    let hex = hex::encode(bytes);
    let mut le = bytes.to_vec();
    le.reverse();
    let mut forms = vec![
        hex.clone(),
        hex.to_uppercase(),
        hex::encode(&le),
        format!("{bytes:?}"),
        format!("{le:?}"),
    ];
    // Any 8-byte run of it (a truncated or re-chunked print).
    for w in hex.as_bytes().windows(16).step_by(2) {
        forms.push(String::from_utf8(w.to_vec()).unwrap());
    }
    forms
}

/// Every way a secret field element might be printed.
fn field_forms(f: Field) -> Vec<String> {
    let be = f.to_bytes_be();
    let hex = hex::encode(be);
    let mut forms = byte_forms(&be);
    forms.extend([
        f.to_decimal(),
        hex.trim_start_matches('0').to_string(),
        format!("{f:?}"),
        format!("{:?}", f.0),
        format!("{}", f.0),
    ]);
    // The 64-bit limbs `Fr`'s Debug prints (little-endian limb order).
    for chunk in be.chunks(8) {
        let limb = u64::from_be_bytes(chunk.try_into().unwrap());
        forms.push(limb.to_string());
    }
    // 16-digit runs of the decimal form.
    let dec = f.to_decimal();
    for w in dec.as_bytes().windows(16).step_by(4) {
        forms.push(String::from_utf8(w.to_vec()).unwrap());
    }
    forms
}

/// A secret to look for, by name.
enum Secret {
    F(&'static str, Field),
    B(&'static str, [u8; 32]),
}

fn assert_redacted(what: &str, dbg: &str, secrets: &[Secret]) {
    for s in secrets {
        let (name, forms) = match s {
            Secret::F(name, f) => (*name, field_forms(*f)),
            Secret::B(name, b) => (*name, byte_forms(b)),
        };
        for form in forms {
            assert!(
                !dbg.contains(&form),
                "{what}: Debug prints the {name} (as {form:?}):\n{dbg}"
            );
        }
    }
}

/// The note (and its deposit secret) every case starts from.
struct Fixture {
    keys: Keys,
    note_secret: Field,
    deposit_secret: Field,
    note: Note,
    timestamp: u64,
}

fn fixture() -> Fixture {
    let note_secret = secret(1);
    let deposit_secret = secret(2);
    let note = Note::deposit(owner(), TOKEN, 80, note_secret, deposit_secret).unwrap();
    Fixture {
        keys: keys(),
        note_secret,
        deposit_secret,
        note,
        timestamp: 1_700_000_123,
    }
}

impl Fixture {
    /// Every secret the fixture holds.
    fn secrets(&self) -> Vec<Secret> {
        vec![
            Secret::F("note secret", self.note_secret),
            Secret::F("deposit secret", self.deposit_secret),
            Secret::F("nullifying key", self.keys.nullifying_key()),
            Secret::F("revocable key", self.keys.revocable_key()),
            Secret::B("viewing private key", self.keys.viewing_private_key()),
        ]
    }

    fn keystore(&self) -> LeanImt {
        LeanImt::from_leaves(&[Field::from(5u64), self.keys.keystore_leaf(owner()).unwrap()])
            .unwrap()
    }

    fn spend(&self) -> SpendNote {
        SpendNote {
            note: self.note,
            timestamp: self.timestamp,
        }
    }

    fn insertion(&self, kind: InsertKind, leaf_index: u64) -> Insertion {
        Insertion {
            kind,
            meta: LogMeta {
                position: LogPosition {
                    block: 12,
                    log_index: 3,
                },
                tx_hash: [0x77; 32],
                block_timestamp: Some(self.timestamp),
            },
            timestamp: self.timestamp,
            leaf_index,
        }
    }

    fn discovered(&self) -> DiscoveredNote {
        let commitment = self.note.commitment().unwrap();
        DiscoveredNote {
            note: self.note,
            commitment,
            nullifier: self
                .note
                .nullifier_hash(self.keys.nullifying_key())
                .unwrap(),
            announced: self.insertion(InsertKind::Deposit, 2).meta,
            inserted: self.insertion(InsertKind::Deposit, 2),
            spent: Some(self.insertion(InsertKind::Ragequit, 9)),
        }
    }
}

/// The label prefix the redacted output shows: `0x` and its first 4 bytes.
fn label_prefix(label: Field) -> String {
    format!("0x{}…", hex::encode(&label.to_bytes_be()[..4]))
}

// --- note.rs -------------------------------------------------------------------

#[test]
fn note_and_spend_note_hide_the_secret() {
    let fx = fixture();
    let dbg = format!("{:?}", fx.note);
    assert_redacted("Note", &dbg, &fx.secrets());
    assert_redacted("Note", &dbg, &[Secret::F("label", fx.note.label)]);
    // ... and still identify the note.
    assert!(dbg.starts_with("Note {"), "{dbg}");
    assert!(dbg.contains(&owner().to_checksum()), "{dbg}");
    assert!(dbg.contains(&TOKEN.to_checksum()), "{dbg}");
    assert!(dbg.contains("value: 80"), "{dbg}");
    assert!(dbg.contains(&label_prefix(fx.note.label)), "{dbg}");
    assert!(
        dbg.contains(&format!("{:?}", fx.note.commitment().unwrap())),
        "{dbg}"
    );

    let dbg = format!("{:?}", fx.spend());
    assert_redacted("SpendNote", &dbg, &fx.secrets());
    assert!(dbg.contains("timestamp: 1700000123"), "{dbg}");
}

#[test]
fn output_note_shows_a_label_prefix_only() {
    let fx = fixture();
    let out = fx.note.as_output().unwrap();
    let dbg = format!("{out:?}");
    assert_redacted("OutputNote", &dbg, &fx.secrets());
    assert_redacted("OutputNote", &dbg, &[Secret::F("label", out.label)]);
    assert!(dbg.contains(&label_prefix(out.label)), "{dbg}");
    assert!(
        dbg.contains(&format!("{:?}", out.note_address_hash)),
        "{dbg}"
    );
}

// --- discovery.rs ----------------------------------------------------------------

#[test]
fn note_payload_hides_the_note_secret() {
    let fx = fixture();
    let full = NotePayload::full(&fx.note);
    let dbg = format!("{full:?}");
    assert_redacted("NotePayload::Full", &dbg, &fx.secrets());
    assert_redacted(
        "NotePayload::Full",
        &dbg,
        &[Secret::F("label", fx.note.label)],
    );
    assert!(
        dbg.starts_with("Full {") && dbg.contains("value: 80"),
        "{dbg}"
    );

    // A blind payload carries no secret; its label is still shortened.
    let blind = NotePayload::Blind {
        note_address_hash: fx.note.note_address_hash().unwrap(),
        value: 80,
        token: TOKEN,
        label: fx.note.label,
    };
    let dbg = format!("{blind:?}");
    assert_redacted(
        "NotePayload::Blind",
        &dbg,
        &[Secret::F("label", fx.note.label)],
    );
    assert!(dbg.contains(&label_prefix(fx.note.label)), "{dbg}");
}

#[test]
fn seal_entropy_hides_the_ephemeral_secret() {
    let entropy = SealEntropy {
        ephemeral_secret: secret_bytes(9),
        nonce: [0x0b; 24],
        hint: [0x11; 32],
    };
    let dbg = format!("{entropy:?}");
    assert_redacted(
        "SealEntropy",
        &dbg,
        &[Secret::B("ephemeral secret", entropy.ephemeral_secret)],
    );
    // The hint is public (it is the log's topic).
    assert!(dbg.contains(&hex::encode(entropy.hint)), "{dbg}");

    // Sealing still works (Debug is all that changed).
    let fx = fixture();
    let nd = NotePayload::full(&fx.note)
        .seal(ValueWidth::Word, &fx.keys.viewing_public_key(), &entropy)
        .unwrap();
    assert_eq!(
        fx.keys.open_note(&nd.data),
        Some(NotePayload::full(&fx.note))
    );
}

#[test]
fn discovered_note_and_note_record_hide_the_secret() {
    let fx = fixture();
    let d = fx.discovered();
    let dbg = format!("{d:?}");
    assert_redacted("DiscoveredNote", &dbg, &fx.secrets());
    assert_redacted("DiscoveredNote", &dbg, &[Secret::F("label", fx.note.label)]);
    assert!(dbg.contains(&format!("{:?}", d.nullifier)), "{dbg}");

    let r = NoteRecord::from_discovered(&d);
    let dbg = format!("{r:?}");
    assert_redacted("NoteRecord", &dbg, &fx.secrets());
    assert_redacted("NoteRecord", &dbg, &[Secret::F("label", fx.note.label)]);
    assert!(dbg.contains(&format!("{:?}", r.commitment)), "{dbg}");
}

// --- inputs.rs -------------------------------------------------------------------

#[test]
fn deposit_inputs_hide_the_deposit_secret() {
    let fx = fixture();
    let inputs = DepositInputs::new(&fx.note, fx.deposit_secret, Field::from(42u64)).unwrap();
    let dbg = format!("{inputs:?}");
    assert_redacted("DepositInputs", &dbg, &fx.secrets());
    assert_redacted("DepositInputs", &dbg, &[Secret::F("label", fx.note.label)]);
    assert!(
        dbg.contains(&format!("{:?}", inputs.commitment().unwrap())),
        "{dbg}"
    );
}

#[test]
fn ragequit_inputs_hide_the_keys_and_note_secret() {
    let fx = fixture();
    let rq = RagequitInputs::from_trees(
        &fx.note,
        fx.keys.nullifying_key(),
        fx.keys.revocable_key(),
        &fx.keystore(),
    )
    .unwrap();
    let dbg = format!("{rq:?}");
    assert_redacted("RagequitInputs", &dbg, &fx.secrets());
    assert_redacted("RagequitInputs", &dbg, &[Secret::F("label", fx.note.label)]);
    let commitment = rq.commitment().unwrap();
    assert!(dbg.contains(&format!("{commitment:?}")), "{dbg}");
    let nullifier = fx.note.nullifier_hash(fx.keys.nullifying_key()).unwrap();
    assert!(dbg.contains(&format!("{nullifier:?}")), "{dbg}");

    // PreparedRagequit's own Debug was redacted; its pub `inputs` now is too.
    let prepared = PreparedRagequit {
        commitment,
        nullifier,
        owner: rq.owner,
        token: rq.token,
        value: rq.value,
        inputs: rq,
    };
    let dbg = format!("{prepared:?} {:?}", prepared.inputs);
    assert_redacted("PreparedRagequit", &dbg, &fx.secrets());
}

#[test]
fn transact_inputs_hide_the_keys_and_note_secrets() {
    let fx = fixture();
    let spend = fx.spend();
    let state = LeanImt::from_leaves(&[
        Field::from(7u64),
        fx.note.commitment_leaf(fx.timestamp).unwrap(),
    ])
    .unwrap();
    let asp = LeanImt::from_leaves(&[Field::from(99u64), fx.note.asp_leaf().unwrap()]).unwrap();
    let change = Note {
        secret: secret(3),
        value: 30,
        ..fx.note
    };
    let inputs = TransactInputs::from_trees(
        &[spend],
        vec![change.as_output().unwrap()],
        50,
        Field::from(42u64),
        fx.keys.nullifying_key(),
        fx.keys.revocable_key(),
        &state,
        &fx.keystore(),
        &asp,
    )
    .unwrap();
    let mut secrets = fx.secrets();
    secrets.push(Secret::F("change secret", change.secret));
    secrets.push(Secret::F("label", fx.note.label));

    let dbg = format!("{inputs:?}");
    assert_redacted("TransactInputs", &dbg, &secrets);
    let nullifier = fx.note.nullifier_hash(fx.keys.nullifying_key()).unwrap();
    assert!(dbg.contains(&format!("{nullifier:?}")), "{dbg}");
    assert!(dbg.contains("amount_out: 50"), "{dbg}");

    let dbg = format!("{:?}", inputs.inputs[0]);
    assert_redacted("TransactInput", &dbg, &secrets);
    assert!(
        dbg.contains(&format!(
            "{:?}",
            fx.note.commitment_leaf(fx.timestamp).unwrap()
        )),
        "{dbg}"
    );
}

// --- the flow values -------------------------------------------------------------

#[test]
fn prepared_deposit_hides_every_secret() {
    let fx = fixture();
    let cfg = AssetConfig {
        enabled: true,
        minAmount: U256::from(1u64),
        vettingFeeBPS: U256::from(100u64),
        maxRelayFee: U256::from(0u64),
    };
    let mut bytes = [0u8; DepositEntropy::LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37) ^ 0x5b;
    }
    let entropy = DepositEntropy::from_bytes(&bytes);
    let p = prepare_deposit(
        &fx.keys,
        owner(),
        TOKEN,
        80,
        &cfg,
        &secret_bytes(20),
        &entropy,
    )
    .unwrap();
    let mut secrets = fx.secrets();
    secrets.extend([
        Secret::F("prepared note secret", p.note.secret),
        Secret::F("prepared deposit secret", p.deposit_secret),
        Secret::B("note ephemeral secret", entropy.seal.ephemeral_secret),
        Secret::B("ASP ephemeral secret", entropy.asp_ephemeral_secret),
    ]);
    for (what, dbg) in [
        ("PreparedDeposit", format!("{p:?}")),
        ("PreparedDeposit.note", format!("{:?}", p.note)),
        ("PreparedDeposit.inputs", format!("{:?}", p.inputs)),
        ("DepositEntropy.seal", format!("{:?}", entropy.seal)),
    ] {
        assert_redacted(what, &dbg, &secrets);
    }
}

#[test]
fn keys_debug_hides_the_private_keys() {
    let fx = fixture();
    let dbg = format!("{:?}", fx.keys);
    assert_redacted("Keys", &dbg, &fx.secrets());
}

#[test]
fn label_not_approved_shows_a_label_prefix_only() {
    let label = secret(7);
    let e = FlowError::LabelNotApproved { label };
    for (what, text) in [("Display", e.to_string()), ("Debug", format!("{e:?}"))] {
        assert_redacted(what, &text, &[Secret::F("label", label)]);
        assert!(text.contains(&label_prefix(label)), "{what}: {text}");
    }
    assert!(e.to_string().contains("not in the current association set"));
    // The full label stays available to the wallet in the variant.
    assert!(matches!(e, FlowError::LabelNotApproved { label: l } if l == label));
}

/// Regression for the security review's F1: the values the transact flow
/// hands back used to print the private nullifying and revocable keys and
/// every input note secret in `Debug` — with public tree data, enough to
/// prove a transact that withdraws the note anywhere.
#[test]
fn f1_flow_values_no_longer_print_spend_keys_or_secrets() {
    let fx = fixture();
    let wallet = vec![fx.spend()];
    let mut leaves = vec![Field::from(7u64), Field::from(8u64)];
    leaves.push(fx.note.commitment_leaf(fx.timestamp).unwrap());
    let root = LeanImt::from_leaves(&leaves).unwrap().root().unwrap();
    let mut state = StateTree::new();
    state.apply_leaves_inserted(&leaves, root, 0).unwrap();
    let asp = LeanImt::from_leaves(&[Field::from(99u64), fx.note.asp_leaf().unwrap()]).unwrap();
    let keystore = fx.keystore();

    let mut k = 7u64;
    let mut entropy48 = move || {
        k += 1;
        let mut e = [0x5au8; 48];
        e[40..].copy_from_slice(&k.to_be_bytes());
        e
    };
    let plan = plan_transact(
        &wallet,
        50,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut entropy48,
    )
    .unwrap();
    let seal = SealEntropy {
        ephemeral_secret: secret_bytes(40),
        nonce: [0x0b; 24],
        hint: [0x11; 32],
    };
    let nd = transact_note_data(
        &plan,
        &fx.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal,
    )
    .unwrap();
    let params = direct_params(owner());
    let inputs = transact_inputs(&plan, &params, &nd, &fx.keys, &state, &keystore, &asp).unwrap();

    let nk = fx.keys.nullifying_key();
    let rk = fx.keys.revocable_key();
    let spend_secrets = [
        Secret::F("nullifying key", nk),
        Secret::F("revocable key", rk),
        Secret::F("input note secret", fx.note_secret),
    ];
    assert_redacted("transact_inputs()", &format!("{inputs:?}"), &spend_secrets);
    assert_redacted(
        "SealEntropy",
        &format!("{seal:?}"),
        &[Secret::B("ephemeral secret", seal.ephemeral_secret)],
    );
    let rq = RagequitInputs::from_trees(&fx.note, nk, rk, &keystore).unwrap();
    assert_redacted("RagequitInputs", &format!("{rq:?}"), &spend_secrets);
    // The plan's input notes are `SpendNote`s (its change outputs are
    // `transact::PlannedOutput`, outside this file's scope).
    assert_redacted(
        "TransactPlan inputs",
        &format!("{:?}", plan.inputs),
        &spend_secrets,
    );
    // The values themselves are unchanged (only Debug is redacted).
    assert_eq!(inputs.nullifying_key, nk);
    assert_eq!(inputs.inputs[0].note_secret, fx.note_secret);
}
