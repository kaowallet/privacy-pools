//! `v2::flow::journal`: reconciling pending operations against verified chain
//! facts, the locks they hold, admission of new operations, and the persisted
//! JSON form.
//!
//! Chains are built two ways:
//! - synthetic but consistent (`v2_common::anchored`: every pool event with the
//!   `LeavesInserted` it implies, the rebuilt state tree and its activity);
//! - live Sepolia v9: `fixtures/v2/flow/journal/sepolia_state_ops.json` (raw
//!   `eth_getLogs` of two deposits, two transacts and the first ragequit,
//!   recorded by `validation/differential-v2/flow-vectors/gates_rpc_probes.ts`)
//!   decoded by `Syncer::decode` and anchored to the first 405 state-tree
//!   updates (`fixtures/v2/sepolia_state_prefix.txt`); and the real keystore
//!   rotation `0x1049…3cab` (leaf 501) replayed from
//!   `fixtures/v2/sepolia_keystore_ops.txt`.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use std::collections::HashSet;

use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::v2::flow::journal::{check_new_op, locked, reconcile, OpOutcome, PendingOp};
use privacy_pools::v2::flow::{FlowError, NoteRecord, NoteStatus};
use privacy_pools::v2::{
    ChainEvent, ChainLogs, Deployment, Event, InsertKind, Insertion, KeystoreTree, LogMeta,
    LogPosition, Note, StateActivity, StateTree, Syncer, NATIVE_ASSET,
};
use privacy_pools::{Address, Field, LeanImt};
use proptest::prelude::*;
use serde_json::{json, Value};
use v2_common::{anchored, pos};

const STATE_OPS: &str = include_str!("fixtures/v2/flow/journal/sepolia_state_ops.json");
const STATE_PREFIX: &str = include_str!("fixtures/v2/sepolia_state_prefix.txt");
const KEYSTORE_OPS: &str = include_str!("fixtures/v2/sepolia_keystore_ops.txt");

// --- synthetic chain ---------------------------------------------------------------

fn f(x: u64) -> Field {
    Field::from(x)
}

fn tx(block: u64, i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&block.to_be_bytes());
    h[8..16].copy_from_slice(&i.to_be_bytes());
    h
}

fn ev(block: u64, i: u64, event: Event) -> ChainEvent {
    ChainEvent {
        meta: LogMeta {
            position: LogPosition {
                block,
                log_index: i,
            },
            tx_hash: tx(block, i),
            block_timestamp: Some(1_700_000_000 + block * 12),
        },
        event,
    }
}

fn deposit(c: u64) -> Event {
    Event::Deposited {
        commitment: f(c),
        asset: NATIVE_ASSET,
        value: 1,
    }
}

fn transact(commitments: &[u64], nullifiers: &[u64]) -> Event {
    Event::Transacted {
        commitments: commitments.iter().map(|&c| f(c)).collect(),
        nullifiers: nullifiers.iter().map(|&n| f(n)).collect(),
        asset: Address([0; 20]),
        withdrawn: 0,
        caller: Address([7; 20]),
    }
}

fn ragequit(c: u64, n: u64) -> Event {
    Event::Ragequit {
        ragequitter: Address([9; 20]),
        asset: NATIVE_ASSET,
        value: 1,
        commitment: f(c),
        nullifier: f(n),
        label: f(1),
    }
}

/// Deposits 101, 102 (blocks 10, 11); transact n201 -> [103, 104] (12);
/// ragequit of 102 with n202 (13); transact [n203, n204] -> [105] (14).
fn chain() -> Vec<ChainEvent> {
    vec![
        ev(10, 0, deposit(101)),
        ev(11, 0, deposit(102)),
        ev(12, 0, transact(&[103, 104], &[201])),
        ev(13, 0, ragequit(102, 202)),
        ev(14, 0, transact(&[105], &[203, 204])),
    ]
}

fn meta_of(logs: &ChainLogs, block: u64) -> LogMeta {
    logs.events()
        .iter()
        .find(|e| {
            e.meta.position.block == block
                && !matches!(e.event, Event::LeavesInserted { .. } | Event::Note { .. })
        })
        .unwrap()
        .meta
}

fn op_transact(nullifiers: &[u64], commitments: &[u64]) -> PendingOp {
    PendingOp::Transact {
        nullifiers: nullifiers.iter().map(|&n| f(n)).collect(),
        commitments: commitments.iter().map(|&c| f(c)).collect(),
        tx_hash: None,
    }
}

fn op_deposit(c: u64) -> PendingOp {
    PendingOp::Deposit {
        commitment: f(c),
        tx_hash: None,
    }
}

fn op_ragequit(c: u64, n: u64) -> PendingOp {
    PendingOp::Ragequit {
        commitment: f(c),
        nullifier: f(n),
    }
}

fn conflict(o: OpOutcome) -> String {
    match o {
        OpOutcome::Conflict(why) => why,
        other => panic!("expected a conflict, got {other:?}"),
    }
}

fn no_keystore() -> KeystoreTree {
    KeystoreTree::new()
}

#[test]
fn landed_operations_point_at_their_log() {
    let (logs, _, activity) = anchored(chain());
    let ks = no_keystore();
    for (block, op) in [
        (10, op_deposit(101)),
        (11, op_deposit(102)),
        (12, op_transact(&[201], &[103, 104])),
        (13, op_ragequit(102, 202)),
        (14, op_transact(&[203, 204], &[105])),
    ] {
        let at = meta_of(&logs, block);
        assert_eq!(at.position.log_index, pos(0));
        assert_eq!(
            reconcile(&op, &activity, &ks),
            OpOutcome::Landed { at },
            "{op:?}"
        );
    }
    // A deposit replaced by a higher-fee transaction (another hash) still landed.
    let replaced = PendingOp::Deposit {
        commitment: f(101),
        tx_hash: Some([0xaa; 32]),
    };
    assert_eq!(
        reconcile(&replaced, &activity, &ks),
        OpOutcome::Landed {
            at: meta_of(&logs, 10)
        }
    );
}

#[test]
fn unseen_operations_are_not_seen() {
    let (_, _, activity) = anchored(chain());
    let ks = no_keystore();
    for op in [
        op_deposit(999),
        op_transact(&[998], &[997]),
        op_transact(&[998, 996], &[997, 995]),
        op_ragequit(101, 999),
    ] {
        assert_eq!(reconcile(&op, &activity, &ks), OpOutcome::NotSeen, "{op:?}");
    }
    // Everything is unseen in an empty activity.
    let empty = StateActivity::default();
    for op in [
        op_deposit(101),
        op_transact(&[201], &[103, 104]),
        op_ragequit(102, 202),
    ] {
        assert_eq!(reconcile(&op, &empty, &ks), OpOutcome::NotSeen);
    }
}

#[test]
fn an_activity_that_misses_the_block_does_not_see_it() {
    // Activity of an incremental scan of blocks 13..: the tree holds
    // everything, the logs only the later operations.
    let (_, tree, _) = anchored(chain());
    let (all_logs, _, _) = anchored(chain());
    let mut later = ChainLogs::new();
    later.extend(
        all_logs
            .events()
            .iter()
            .filter(|e| e.meta.position.block >= 13)
            .cloned(),
    );
    let activity = later.state_activity(&tree).unwrap();
    let ks = no_keystore();
    assert_eq!(
        reconcile(&op_transact(&[201], &[103, 104]), &activity, &ks),
        OpOutcome::NotSeen
    );
    assert!(matches!(
        reconcile(&op_ragequit(102, 202), &activity, &ks),
        OpOutcome::Landed { .. }
    ));
}

#[test]
fn deposit_conflicts() {
    let (_, _, activity) = anchored(chain());
    // The commitment exists, but a transact created it.
    let why = conflict(reconcile(&op_deposit(103), &activity, &no_keystore()));
    assert!(why.contains("Transact"), "{why}");
}

#[test]
fn ragequit_conflicts() {
    let (_, _, activity) = anchored(chain());
    // The note was spent by a transact: the exit can never land.
    let why = conflict(reconcile(&op_ragequit(101, 201), &activity, &no_keystore()));
    assert!(why.contains("Transact"), "{why}");
}

#[test]
fn transact_conflicts() {
    let (_, _, activity) = anchored(chain());
    let ks = no_keystore();
    let cases: Vec<(PendingOp, &str)> = vec![
        // Another attempt with fresh outputs: inputs spent elsewhere.
        (
            op_transact(&[201], &[901, 902]),
            "did not create these outputs",
        ),
        // Our outputs plus one more that never appeared.
        (
            op_transact(&[201], &[103, 104, 903]),
            "did not create these outputs",
        ),
        // A subset of the real outputs: not exactly that transaction.
        (op_transact(&[201], &[103]), "not as recorded"),
        // Outputs in the wrong order.
        (op_transact(&[201], &[104, 103]), "not as recorded"),
        // Inputs in the wrong order.
        (op_transact(&[204, 203], &[105]), "not as recorded"),
        // Only some inputs spent.
        (
            op_transact(&[201, 904], &[103, 104]),
            "some inputs are spent",
        ),
        // Inputs spent by two different transactions.
        (
            op_transact(&[201, 203], &[103, 104]),
            "more than one transaction",
        ),
        // An input was ragequit.
        (op_transact(&[202], &[905]), "ragequit"),
        (op_transact(&[201, 202], &[103, 104]), "ragequit"),
        // An output collides with an existing deposit, nothing spent.
        (op_transact(&[906], &[101]), "already exists"),
        // An output of another transact, nothing spent.
        (op_transact(&[906], &[907, 105]), "already exists"),
        // Invalid by construction.
        (op_transact(&[], &[103]), "invalid pending op"),
        (op_transact(&[201], &[]), "invalid pending op"),
        (op_transact(&[201, 201], &[103, 104]), "listed twice"),
        (op_transact(&[201], &[103, 103]), "listed twice"),
    ];
    for (op, needle) in cases {
        let why = conflict(reconcile(&op, &activity, &ks));
        assert!(why.contains(needle), "{op:?}: {why}");
    }
}

#[test]
fn a_transaction_with_extra_leaves_is_not_ours() {
    // Same nullifier and outputs, but the transaction also spent another
    // input: the recorded op does not describe it.
    let (_, _, activity) = anchored(vec![ev(20, 0, transact(&[301, 302], &[401, 402]))]);
    let ks = no_keystore();
    assert!(matches!(
        reconcile(&op_transact(&[401, 402], &[301, 302]), &activity, &ks),
        OpOutcome::Landed { .. }
    ));
    let why = conflict(reconcile(&op_transact(&[401], &[301, 302]), &activity, &ks));
    assert!(why.contains("not as recorded"), "{why}");
}

// --- live Sepolia operations ------------------------------------------------------------

fn hex32(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

/// The state tree after the first 405 Sepolia v9 `LeavesInserted` (every root
/// checked).
fn sepolia_state_tree() -> StateTree {
    let mut tree = StateTree::new();
    for line in STATE_PREFIX.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let start: u64 = cols[2].parse().unwrap();
        let root = hex32(cols[3]);
        let leaves: Vec<Field> = cols[4..].iter().map(|h| hex32(h)).collect();
        tree.apply_leaves_inserted(&leaves, root, start).unwrap();
    }
    assert_eq!(tree.size(), 439);
    tree
}

fn sepolia_logs() -> ChainLogs {
    let fixture: Value = serde_json::from_str(STATE_OPS).unwrap();
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let mut logs = ChainLogs::new();
    for raw in fixture["logs"].as_array().unwrap() {
        let log: Log = serde_json::from_value(raw.clone()).unwrap();
        logs.extend(syncer.decode(&log).unwrap());
    }
    assert_eq!(logs.events().len(), 10);
    // The fixture keeps no Note logs; the chain has one per deposit.
    v2_common::restore_deposit_notes(&mut logs);
    assert_eq!(logs.events().len(), 12);
    logs
}

#[test]
fn live_sepolia_operations_reconcile_as_landed() {
    let tree = sepolia_state_tree();
    let logs = sepolia_logs();
    let activity = logs.state_activity(&tree).unwrap();
    let ks = no_keystore();
    let mut landed = 0;
    for e in logs.events() {
        let op = match &e.event {
            Event::Deposited { commitment, .. } => PendingOp::Deposit {
                commitment: *commitment,
                tx_hash: Some(e.meta.tx_hash),
            },
            Event::Transacted {
                commitments,
                nullifiers,
                ..
            } => PendingOp::Transact {
                nullifiers: nullifiers.clone(),
                commitments: commitments.clone(),
                tx_hash: Some(e.meta.tx_hash),
            },
            Event::Ragequit {
                commitment,
                nullifier,
                ..
            } => PendingOp::Ragequit {
                commitment: *commitment,
                nullifier: *nullifier,
            },
            _ => continue,
        };
        assert_eq!(
            reconcile(&op, &activity, &ks),
            OpOutcome::Landed { at: e.meta }
        );
        landed += 1;
    }
    assert_eq!(landed, 5);

    // The first ragequit (tx 0xf4f2f9b5…, block 11241000) and the first
    // transact (block 11024172, 2 outputs and 1 input).
    let rq = logs
        .events()
        .iter()
        .find_map(|e| match e.event {
            Event::Ragequit {
                commitment,
                nullifier,
                ..
            } => Some((e.meta, commitment, nullifier)),
            _ => None,
        })
        .unwrap();
    assert_eq!(rq.0.position.block, 11_241_000);
    assert_eq!(hex::encode(&rq.0.tx_hash[..4]), "f4f2f9b5");
    let (t_meta, t_c, t_n) = logs
        .events()
        .iter()
        .find_map(|e| match &e.event {
            Event::Transacted {
                commitments,
                nullifiers,
                ..
            } if e.meta.position.block == 11_024_172 => {
                Some((e.meta, commitments.clone(), nullifiers.clone()))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!((t_c.len(), t_n.len()), (2, 1));
    assert_eq!(activity.nullifiers[&t_n[0]].kind, InsertKind::Transact);
    assert_eq!(activity.nullifiers[&t_n[0]].meta, t_meta);

    // Crossed records conflict: exiting a spent note, spending an exited one.
    let why = conflict(reconcile(
        &PendingOp::Ragequit {
            commitment: rq.1,
            nullifier: t_n[0],
        },
        &activity,
        &ks,
    ));
    assert!(why.contains("Transact"), "{why}");
    let why = conflict(reconcile(
        &PendingOp::Transact {
            nullifiers: vec![rq.2],
            commitments: t_c.clone(),
            tx_hash: None,
        },
        &activity,
        &ks,
    ));
    assert!(why.contains("ragequit"), "{why}");
    // The real transact's outputs reversed: not that transaction.
    let why = conflict(reconcile(
        &PendingOp::Transact {
            nullifiers: t_n.clone(),
            commitments: vec![t_c[1], t_c[0]],
            tx_hash: None,
        },
        &activity,
        &ks,
    ));
    assert!(why.contains("not as recorded"), "{why}");
}

/// The Sepolia keystore tree replayed up to and including `last_block`.
fn keystore_until(last_block: u64) -> KeystoreTree {
    let mut tree = KeystoreTree::new();
    for line in KEYSTORE_OPS.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let block: u64 = cols[0].parse().unwrap();
        if block > last_block {
            break;
        }
        let index: u64 = cols[3].parse().unwrap();
        let (leaf, root) = (hex32(cols[4]), hex32(cols[5]));
        match cols[2] {
            "I" => tree.apply_leaf_inserted(leaf, root, index).unwrap(),
            "U" => tree.apply_leaf_updated(leaf, root, index).unwrap(),
            op => panic!("unknown keystore op {op}"),
        }
    }
    tree
}

#[test]
fn live_sepolia_rotation_reconciles() {
    // Rotation tx 0x104944a2…3cab (block 11675359): leaf 501 of account
    // 0xbbac37…bfdb from 0x11eb0729… to 0x16e534ca….
    let old_leaf = hex32("11eb072978c5d5b38a0fba5a33c67198e85da2e7bc3293d0ad3e4d6d69a67672");
    let new_leaf = hex32("16e534cadf3de83bb1ab625ae58e31e5ac6a6b74fb2fff931804c7047c6e422d");
    let op = PendingOp::Rotation {
        from_index: 0,
        to_index: 1,
        old_leaf,
        new_leaf,
    };
    let activity = StateActivity::default();
    let before = keystore_until(11_675_358);
    assert_eq!(before.position(old_leaf), Some(501));
    assert_eq!(reconcile(&op, &activity, &before), OpOutcome::NotSeen);
    let after = keystore_until(11_675_359);
    assert_eq!(
        reconcile(&op, &activity, &after),
        OpOutcome::Rotated { position: 501 }
    );
    // Still rotated at the end of the recorded history.
    let end = keystore_until(u64::MAX);
    assert_eq!(
        reconcile(&op, &activity, &end),
        OpOutcome::Rotated { position: 501 }
    );

    // Another device rotated the same leaf somewhere else first: neither our
    // old nor our new leaf is there any more.
    let mut elsewhere = before.clone();
    let mut imt: LeanImt = before.tree().clone();
    let third = f(424242);
    imt.update(501, third).unwrap();
    elsewhere
        .apply_leaf_updated(third, imt.root().unwrap(), 501)
        .unwrap();
    let why = conflict(reconcile(&op, &activity, &elsewhere));
    assert!(why.contains("keystore_status"), "{why}");
    // An empty tree has neither.
    assert!(matches!(
        reconcile(&op, &activity, &KeystoreTree::new()),
        OpOutcome::Conflict(_)
    ));
    // A rotation to the leaf it starts from would revert LeafAlreadyExists.
    let to_itself = PendingOp::Rotation {
        from_index: 0,
        to_index: 1,
        old_leaf: new_leaf,
        new_leaf,
    };
    let why = conflict(reconcile(&to_itself, &activity, &after));
    assert!(why.contains("LeafAlreadyExists"), "{why}");
    assert!(check_new_op(&to_itself, &[]).is_err());
}

// --- locks and admission ------------------------------------------------------------------

fn record(secret: u64, nullifying_key: Field) -> NoteRecord {
    let note = Note {
        owner: Address([1; 20]),
        secret: f(secret),
        token: NATIVE_ASSET,
        value: 1_000,
        label: f(77),
    };
    let commitment = note.commitment().unwrap();
    NoteRecord {
        note,
        commitment,
        nullifier: note.nullifier_hash(nullifying_key).unwrap(),
        inserted: Insertion {
            kind: InsertKind::Deposit,
            meta: LogMeta {
                position: LogPosition {
                    block: 1,
                    log_index: 0,
                },
                tx_hash: [0; 32],
                block_timestamp: Some(1),
            },
            timestamp: 1,
            leaf_index: 0,
        },
        spent: None,
        status: NoteStatus::Active,
        own_exit: None,
    }
}

#[test]
fn locks_cover_inputs_in_flight_and_exits() {
    let nk = f(31337);
    let records: Vec<NoteRecord> = (1..=5).map(|s| record(s, nk)).collect();
    let [a, b, c, d, e] = [0, 1, 2, 3, 4].map(|i| records[i]);
    let ops = vec![
        PendingOp::Transact {
            nullifiers: vec![a.nullifier, b.nullifier, f(55)],
            commitments: vec![f(66)],
            tx_hash: None,
        },
        PendingOp::Ragequit {
            commitment: c.commitment,
            nullifier: c.nullifier,
        },
        PendingOp::Deposit {
            commitment: d.commitment,
            tx_hash: None,
        },
        PendingOp::Rotation {
            from_index: 0,
            to_index: 1,
            old_leaf: f(1),
            new_leaf: f(2),
        },
    ];
    let got = locked(&ops, &records);
    let want: HashSet<Field> = [a.commitment, b.commitment, c.commitment].into();
    assert_eq!(got, want);
    // e is free; the foreign nullifier 55 locks nothing.
    assert!(!got.contains(&e.commitment));
    assert!(locked(&[], &records).is_empty());
    assert!(locked(&ops[..1], &[]).is_empty());
}

#[test]
fn one_note_is_never_in_two_operations() {
    let spend = op_transact(&[1, 2], &[10]);
    let exit = op_ragequit(50, 2);
    // Transact vs transact (shared input).
    assert!(matches!(
        check_new_op(&op_transact(&[2, 3], &[11]), std::slice::from_ref(&spend)),
        Err(FlowError::Invalid(m)) if m.contains("in flight")
    ));
    // Ragequit of a note being spent, and the reverse.
    assert!(check_new_op(&exit, std::slice::from_ref(&spend)).is_err());
    assert!(check_new_op(&spend, std::slice::from_ref(&exit)).is_err());
    // The identical op again: resend the pending one instead.
    assert!(check_new_op(&spend, std::slice::from_ref(&spend)).is_err());
    // Two ops creating the same commitment.
    assert!(check_new_op(&op_deposit(10), std::slice::from_ref(&spend)).is_err());
    assert!(check_new_op(&op_deposit(7), &[op_deposit(7)]).is_err());
    // A second rotation.
    let rot = PendingOp::Rotation {
        from_index: 3,
        to_index: 4,
        old_leaf: f(3),
        new_leaf: f(4),
    };
    let rot2 = PendingOp::Rotation {
        from_index: 4,
        to_index: 5,
        old_leaf: f(4),
        new_leaf: f(5),
    };
    assert!(check_new_op(&rot2, std::slice::from_ref(&rot)).is_err());
    // Ops that would revert by construction.
    assert!(check_new_op(&op_transact(&[], &[1]), &[]).is_err());
    assert!(check_new_op(&op_transact(&[1, 1], &[2]), &[]).is_err());
    assert!(check_new_op(&op_transact(&[1], &[2, 2]), &[]).is_err());
    // Independent operations are fine, including spends during a rotation.
    let pending = vec![spend.clone(), exit.clone(), rot.clone(), op_deposit(99)];
    check_new_op(&op_transact(&[3, 4], &[12, 13]), &pending).unwrap();
    check_new_op(&op_ragequit(60, 5), &pending).unwrap();
    check_new_op(&op_deposit(100), &pending).unwrap();
    check_new_op(&rot, &[spend, exit]).unwrap();
    check_new_op(&op_deposit(1), &[]).unwrap();
}

// --- persisted form -------------------------------------------------------------------------

fn sample_ops() -> Vec<PendingOp> {
    let p_minus_1 = Field::from_decimal(
        "21888242871839275222246405745257275088548364400416034343698204186575808495616",
    )
    .unwrap();
    vec![
        PendingOp::Deposit {
            commitment: f(0),
            tx_hash: None,
        },
        PendingOp::Deposit {
            commitment: p_minus_1,
            tx_hash: Some([0xab; 32]),
        },
        PendingOp::Transact {
            nullifiers: vec![f(1), f(2)],
            commitments: vec![f(3), f(4), f(5)],
            tx_hash: Some([0x01; 32]),
        },
        PendingOp::Rotation {
            from_index: 0,
            to_index: u64::MAX,
            old_leaf: f(8),
            new_leaf: p_minus_1,
        },
        PendingOp::Ragequit {
            commitment: f(9),
            nullifier: f(10),
        },
    ]
}

#[test]
fn json_round_trips() {
    for op in sample_ops() {
        let v = op.to_json();
        assert_eq!(PendingOp::from_json(&v).unwrap(), op, "{v}");
        // Through text as well.
        let text = serde_json::to_string(&v).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(PendingOp::from_json(&back).unwrap(), op);
    }
    assert_eq!(
        sample_ops()[2].to_json(),
        json!({
            "op": "transact",
            "nullifiers": ["1", "2"],
            "commitments": ["3", "4", "5"],
            "tx_hash": format!("0x{}", "01".repeat(32)),
        })
    );
}

#[test]
fn json_parsing_is_strict() {
    let p = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    let bad: Vec<Value> = vec![
        json!(null),
        json!([]),
        json!({}),
        json!({"op": "teleport"}),
        json!({"op": 1}),
        // Missing / extra keys.
        json!({"op": "deposit", "commitment": "1"}),
        json!({"op": "deposit", "commitment": "1", "tx_hash": null, "note": "x"}),
        json!({"op": "ragequit", "commitment": "1"}),
        // Non-canonical field elements.
        json!({"op": "deposit", "commitment": "01", "tx_hash": null}),
        json!({"op": "deposit", "commitment": "+1", "tx_hash": null}),
        json!({"op": "deposit", "commitment": " 1", "tx_hash": null}),
        json!({"op": "deposit", "commitment": "-1", "tx_hash": null}),
        json!({"op": "deposit", "commitment": "0x01", "tx_hash": null}),
        json!({"op": "deposit", "commitment": "", "tx_hash": null}),
        json!({"op": "deposit", "commitment": p, "tx_hash": null}),
        json!({"op": "deposit", "commitment": format!("{p}0"), "tx_hash": null}),
        json!({"op": "deposit", "commitment": 1, "tx_hash": null}),
        // Bad hashes.
        json!({"op": "deposit", "commitment": "1", "tx_hash": "0x1234"}),
        json!({"op": "deposit", "commitment": "1", "tx_hash": "ab".repeat(32)}),
        json!({"op": "deposit", "commitment": "1", "tx_hash": format!("0x{}", "zz".repeat(32))}),
        json!({"op": "deposit", "commitment": "1", "tx_hash": 5}),
        // Bad lists and indices.
        json!({"op": "transact", "nullifiers": "1", "commitments": ["2"], "tx_hash": null}),
        json!({"op": "transact", "nullifiers": ["1", 2], "commitments": ["2"], "tx_hash": null}),
        json!({"op": "rotation", "from_index": -1, "to_index": 1, "old_leaf": "1", "new_leaf": "2"}),
        json!({"op": "rotation", "from_index": 1.5, "to_index": 1, "old_leaf": "1", "new_leaf": "2"}),
        json!({"op": "rotation", "from_index": "1", "to_index": 1, "old_leaf": "1", "new_leaf": "2"}),
    ];
    for v in bad {
        assert!(
            matches!(PendingOp::from_json(&v), Err(FlowError::Invalid(_))),
            "accepted {v}"
        );
    }
    // Mixed-case hex hashes are fine.
    let ok =
        json!({"op": "deposit", "commitment": "1", "tx_hash": format!("0x{}", "aB".repeat(32))});
    assert_eq!(
        PendingOp::from_json(&ok).unwrap(),
        PendingOp::Deposit {
            commitment: f(1),
            tx_hash: Some([0xab; 32])
        }
    );
}

// --- properties -------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Kind {
    Deposit,
    Transact(usize, usize),
    Ragequit,
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Deposit),
        (1usize..=3, 1usize..=3).prop_map(|(n, m)| Kind::Transact(n, m)),
        Just(Kind::Ragequit),
    ]
}

/// A random consistent chain (fresh values everywhere) and, per pool
/// operation, the op that describes it exactly.
fn random_chain(kinds: &[Kind]) -> (Vec<ChainEvent>, Vec<(u64, PendingOp)>) {
    let mut next = 1_000u64;
    let mut fresh = || {
        next += 1;
        next
    };
    let mut events = Vec::new();
    let mut ops = Vec::new();
    for (i, k) in kinds.iter().enumerate() {
        let block = 100 + i as u64;
        let (event, op) = match k {
            Kind::Deposit => {
                let c = fresh();
                (deposit(c), op_deposit(c))
            }
            Kind::Transact(n, m) => {
                let ns: Vec<u64> = (0..*n).map(|_| fresh()).collect();
                let cs: Vec<u64> = (0..*m).map(|_| fresh()).collect();
                (transact(&cs, &ns), op_transact(&ns, &cs))
            }
            Kind::Ragequit => {
                let (c, n) = (fresh(), fresh());
                (ragequit(c, n), op_ragequit(c, n))
            }
        };
        events.push(ev(block, 0, event));
        ops.push((block, op));
    }
    (events, ops)
}

fn mutate(op: &PendingOp, how: u8, foreign: Field) -> Option<PendingOp> {
    let PendingOp::Transact {
        nullifiers,
        commitments,
        ..
    } = op
    else {
        return None;
    };
    let (mut n, mut c) = (nullifiers.clone(), commitments.clone());
    match how % 4 {
        0 if c.len() > 1 => c.swap(0, 1),
        0 if n.len() > 1 => n.swap(0, 1),
        1 => c.push(foreign),
        2 => n.push(foreign),
        3 if c.len() > 1 => {
            c.pop();
        }
        _ => c[0] = foreign,
    }
    Some(PendingOp::Transact {
        nullifiers: n,
        commitments: c,
        tx_hash: None,
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn every_operation_reconciles_exactly(
        kinds in prop::collection::vec(kind(), 1..10),
        how in any::<u8>(),
    ) {
        let (events, ops) = random_chain(&kinds);
        let (logs, _, activity) = anchored(events);
        let ks = KeystoreTree::new();
        for (block, op) in &ops {
            // Completeness: the exact op landed at its own log.
            let at = meta_of(&logs, *block);
            prop_assert_eq!(reconcile(op, &activity, &ks), OpOutcome::Landed { at });
            // Soundness: a transact op that is not exactly the transaction
            // never reads as landed.
            if let Some(wrong) = mutate(op, how, Field::from(7u64)) {
                let got = reconcile(&wrong, &activity, &ks);
                prop_assert!(!matches!(got, OpOutcome::Landed { .. }), "{:?} -> {:?}", wrong, got);
            }
        }
        // Landed always means every listed value is in that one transaction.
        for (_, op) in &ops {
            if let OpOutcome::Landed { at } = reconcile(op, &activity, &ks) {
                for n in op.nullifiers() {
                    prop_assert_eq!(activity.nullifiers[n].meta, at);
                }
                for c in op.commitments() {
                    prop_assert_eq!(activity.commitments[c].meta, at);
                }
            }
        }
    }

    #[test]
    fn reconcile_never_panics(
        kinds in prop::collection::vec(kind(), 0..6),
        ns in prop::collection::vec(990u64..1020, 0..5),
        cs in prop::collection::vec(990u64..1020, 0..5),
    ) {
        let (events, _) = random_chain(&kinds);
        let (_, _, activity) = anchored(events);
        let ks = KeystoreTree::new();
        let _ = reconcile(&op_transact(&ns, &cs), &activity, &ks);
        if let (Some(&c), Some(&n)) = (cs.first(), ns.first()) {
            let _ = reconcile(&op_deposit(c), &activity, &ks);
            let _ = reconcile(&op_ragequit(c, n), &activity, &ks);
        }
        let op = op_transact(&ns, &cs);
        let back = PendingOp::from_json(&op.to_json()).unwrap();
        prop_assert_eq!(back, op);
    }
}

// --- constructors (lifecycle F5) ------------------------------------------------------------------

use privacy_pools::alloy::primitives::U256;
use privacy_pools::v2::abi::AssetConfig;
use privacy_pools::v2::flow::deposit::{prepare_deposit, DepositEntropy};
use privacy_pools::v2::flow::gates::Revert;
use privacy_pools::v2::flow::ragequit::PreparedRagequit;
use privacy_pools::v2::flow::transact::{plan_transact, RecipientSlots, TransactKind};
use privacy_pools::v2::{Keys, RagequitInputs, SpendNote};

fn ctor_owner() -> Address {
    Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap()
}

fn ctor_keys() -> Keys {
    let sig = hex::decode(format!("{}1b", "cd".repeat(64))).unwrap();
    Keys::from_signature(&sig, ctor_owner(), 0).unwrap()
}

fn draws(start: u64) -> impl FnMut() -> [u8; 48] {
    let mut i = start;
    move || {
        i += 1;
        let mut b = [0x5a; 48];
        b[..8].copy_from_slice(&i.to_be_bytes());
        b
    }
}

/// Lifecycle F5: every caller assembled `PendingOp`s from plan and key
/// internals, and a slip (the change commitments only, `next` as the old
/// leaf) still passed `check_new_op` but reconciled `NotSeen` / `Conflict`
/// forever. The constructors build each op from what the flow produced; each
/// reconciles `Landed` / `Rotated` against the chain facts of its operation.
#[test]
fn constructors_build_ops_that_reconcile_against_their_operation() {
    let owner = ctor_owner();
    let keys = ctor_keys();
    let token = Address([0x44; 20]);

    // Transact: a 2-label withdrawal planned by plan_transact (change for both
    // labels; the circuit's commitments are change ++ recipient).
    let notes: Vec<SpendNote> = [(1u64, 60u128), (2, 40)]
        .iter()
        .enumerate()
        .map(|(i, &(label, value))| SpendNote {
            note: Note {
                owner,
                secret: f(9_000 + i as u64),
                token,
                value,
                label: f(label),
            },
            timestamp: 1_700_000_000,
        })
        .collect();
    let plan = plan_transact(
        &notes,
        70,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address {
            owner: Address([0x70; 20]),
        },
        &mut draws(1),
    )
    .unwrap();
    let op = PendingOp::transact(&plan, &keys, Some(tx(3, 0))).unwrap();
    let PendingOp::Transact {
        nullifiers,
        commitments,
        tx_hash,
    } = &op
    else {
        panic!("{op:?}")
    };
    assert_eq!(*nullifiers, plan.nullifiers(keys.nullifying_key()).unwrap());
    assert_eq!(*commitments, plan.commitments().unwrap());
    assert_eq!(commitments.len(), plan.outputs.len());
    assert_eq!(*tx_hash, Some(tx(3, 0)));
    // Any revocable-key index: nullifiers depend on the nullifying key only.
    assert_eq!(
        PendingOp::transact(&plan, &keys.with_revocable_key_index(7), Some(tx(3, 0))).unwrap(),
        op
    );
    check_new_op(&op, &[]).unwrap();

    // Deposit: the prepared note's commitment.
    let cfg = AssetConfig {
        enabled: true,
        minAmount: U256::from(1u64),
        vettingFeeBPS: U256::from(50u64),
        maxRelayFee: U256::MAX,
    };
    let mut bytes = [0u8; DepositEntropy::LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let prepared = prepare_deposit(
        &keys,
        owner,
        NATIVE_ASSET,
        1_000_000,
        &cfg,
        &[7; 32],
        &DepositEntropy::from_bytes(&bytes),
    )
    .unwrap();
    let dep = PendingOp::deposit(&prepared, None).unwrap();
    assert_eq!(
        dep,
        PendingOp::Deposit {
            commitment: prepared.commitment().unwrap(),
            tx_hash: None,
        }
    );

    // Ragequit: the prepared exit's commitment and nullifier (a third note).
    let exited = Note {
        owner,
        secret: f(9_100),
        token,
        value: 25,
        label: f(3),
    };
    let leaf = keys.keystore_leaf(owner).unwrap();
    let imt = LeanImt::from_leaves(&[f(5), leaf]).unwrap();
    let rq = PreparedRagequit {
        inputs: RagequitInputs::from_trees(
            &exited,
            keys.nullifying_key(),
            keys.revocable_key(),
            &imt,
        )
        .unwrap(),
        commitment: exited.commitment().unwrap(),
        nullifier: exited.nullifier_hash(keys.nullifying_key()).unwrap(),
        owner,
        token,
        value: exited.value,
    };
    assert_eq!(
        rq.public_signals().unwrap()[..2],
        [rq.nullifier, rq.commitment]
    );
    let exit = PendingOp::ragequit(&rq);
    assert_eq!(exit.nullifiers(), &[rq.nullifier]);
    assert_eq!(exit.commitments(), &[] as &[Field]);

    // All three land on a chain that carries exactly their operations.
    let n: Vec<Field> = nullifiers.clone();
    let c: Vec<Field> = commitments.clone();
    let events = vec![
        ev(
            2,
            0,
            Event::Deposited {
                commitment: prepared.commitment().unwrap(),
                asset: NATIVE_ASSET,
                value: 1_000_000,
            },
        ),
        ev(
            3,
            0,
            Event::Transacted {
                commitments: c.clone(),
                nullifiers: n.clone(),
                asset: Address([0; 20]),
                withdrawn: 0,
                caller: Address([7; 20]),
            },
        ),
        ev(
            4,
            0,
            Event::Ragequit {
                ragequitter: owner,
                asset: token,
                value: exited.value,
                commitment: rq.commitment,
                nullifier: rq.nullifier,
                label: exited.label,
            },
        ),
    ];
    let (logs, _tree, activity) = anchored(events);
    let ks = no_keystore();
    assert_eq!(
        reconcile(&dep, &activity, &ks),
        OpOutcome::Landed {
            at: meta_of(&logs, 2)
        }
    );
    assert_eq!(
        reconcile(&op, &activity, &ks),
        OpOutcome::Landed {
            at: meta_of(&logs, 3)
        }
    );
    assert_eq!(
        reconcile(&exit, &activity, &ks),
        OpOutcome::Landed {
            at: meta_of(&logs, 4)
        }
    );
    // The slip the constructor rules out: the change commitments only.
    let slip = PendingOp::Transact {
        nullifiers: n,
        commitments: plan
            .change()
            .map(|o| o.output.commitment(token).unwrap())
            .collect(),
        tx_hash: None,
    };
    assert!(
        !matches!(reconcile(&slip, &activity, &ks), OpOutcome::Landed { .. }),
        "a change-only entry does not describe the transaction"
    );
}

#[test]
fn rotation_constructor_reconciles_and_refuses_foreign_keys() {
    let owner = ctor_owner();
    let keys = ctor_keys();
    let next = keys.with_revocable_key_index(1);
    let op = PendingOp::rotation(&keys, &next, owner).unwrap();
    let old_leaf = keys.keystore_leaf(owner).unwrap();
    let new_leaf = next.keystore_leaf(owner).unwrap();
    assert_eq!(
        op,
        PendingOp::Rotation {
            from_index: 0,
            to_index: 1,
            old_leaf,
            new_leaf,
        }
    );
    check_new_op(&op, &[]).unwrap();
    // A keystore tree with our leaf at position 1, then rotated.
    let mut imt = LeanImt::from_leaves(&[f(5), old_leaf]).unwrap();
    let mut before = KeystoreTree::new();
    let mut seed = LeanImt::new();
    for (i, leaf) in [f(5), old_leaf].into_iter().enumerate() {
        seed.insert(leaf).unwrap();
        before
            .apply_leaf_inserted(leaf, seed.root().unwrap(), i as u64)
            .unwrap();
    }
    let activity = StateActivity::default();
    assert_eq!(reconcile(&op, &activity, &before), OpOutcome::NotSeen);
    imt.update(1, new_leaf).unwrap();
    let mut after = before.clone();
    after
        .apply_leaf_updated(new_leaf, imt.root().unwrap(), 1)
        .unwrap();
    assert_eq!(
        reconcile(&op, &activity, &after),
        OpOutcome::Rotated { position: 1 }
    );
    // The slip of swapping the two (`next` as the old leaf) never rotates.
    let swapped = PendingOp::rotation(&next, &keys, owner).unwrap();
    assert_ne!(
        reconcile(&swapped, &activity, &after),
        OpOutcome::Rotated { position: 1 }
    );
    // Another account's keys, or the same index, are refused.
    let other = Keys::from_signature(
        &hex::decode(format!("{}1c", "ef".repeat(64))).unwrap(),
        owner,
        0,
    )
    .unwrap();
    assert!(matches!(
        PendingOp::rotation(&keys, &other.with_revocable_key_index(1), owner),
        Err(FlowError::Invalid(_))
    ));
    assert!(matches!(
        PendingOp::rotation(&keys, &keys, owner),
        Err(FlowError::Invalid(_))
    ));
}

/// docs-tests F1: a deposit resend can revert in the Entrypoint before the
/// vault's commitment check (`InvalidETHAmount` native / `TransferFromFailed`
/// ERC-20) after the original landed; for a pending deposit those mean
/// "reconcile" too.
#[test]
fn a_pending_deposit_resend_revert_asks_for_a_reconcile() {
    let dep = op_deposit(101);
    let spend = op_transact(&[201], &[103, 104]);
    for r in [Revert::InvalidEthAmount, Revert::TransferFromFailed] {
        assert!(r.may_have_landed_for(&dep), "{r:?}");
        assert!(!r.may_have_landed_for(&spend), "{r:?}");
    }
    // And the reconcile then finds it landed (deposit 101 is in `chain()`).
    let (_, _, activity) = anchored(chain());
    assert!(matches!(
        reconcile(&dep, &activity, &no_keystore()),
        OpOutcome::Landed { .. }
    ));
}
