//! `v2::flow::notes`: note status from verified facts against the real SDK's
//! `syncNotesStatus` (every scenario, with each divergence asserted
//! explicitly), the SDK transition matrix, cumulative activity, spendability
//! and balances over a consistent synthetic chain.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use std::collections::{BTreeMap, HashSet};

use privacy_pools::v2::flow::asp::AssociationSet;
use privacy_pools::v2::flow::notes::{
    apply_activity, balances, is_anchored, merge_discovered, note_status, readmit,
    refresh_statuses, rewind, sdk_transition_allowed, spendable, Balance, StatusInputs,
};
use privacy_pools::v2::flow::{NoteRecord, NoteStatus};
use privacy_pools::v2::{
    note, ChainEvent, DiscoveredNote, Event, InsertKind, Insertion, LogMeta, LogPosition, Note,
    StateActivity, NATIVE_ASSET,
};
use privacy_pools::{Address, Field, LeanImt};
use serde_json::Value;
use v2_common::anchored;

use NoteStatus::*;

const ALL: [NoteStatus; 7] = [
    Inactive,
    Pending,
    Active,
    Spent,
    ExitPending,
    Exited,
    Rejected,
];

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/v2/flow/notes/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

fn status(s: &str) -> NoteStatus {
    NoteStatus::parse(s).unwrap_or_else(|| panic!("status {s}"))
}

fn block(hex: &str) -> u64 {
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap()
}

fn insertion(kind: InsertKind, at: u64) -> Insertion {
    Insertion {
        kind,
        meta: LogMeta {
            position: LogPosition {
                block: at,
                log_index: 0,
            },
            tx_hash: [0; 32],
            block_timestamp: None,
        },
        timestamp: 0,
        leaf_index: 0,
    }
}

// --- the SDK scenarios ----------------------------------------------------------------

/// A scenario's facts as Kao's verified inputs (the generator's schema:
/// `flow-vectors/notes_status_vectors.ts`).
struct Mapped {
    inserted: Option<Insertion>,
    spend: Option<Insertion>,
    finalized: Option<u64>,
    approved: Option<bool>,
    previous: NoteStatus,
    own_exit: Option<u64>,
}

fn map_facts(f: &Value, scan_to: u64) -> Mapped {
    let s = |k: &str| f.get(k).and_then(Value::as_str);
    let origin = s("origin").unwrap_or("deposit");
    let inserted = match origin {
        // A Deposited event at 0x10 unless the scenario says there is none.
        "deposit" if f.get("depositedOnChain") == Some(&Value::Bool(false)) => None,
        "deposit" => Some(insertion(InsertKind::Deposit, 0x10)),
        // A Transacted output; a snapshot-only output (X5, T8) is still on the
        // chain Kao verifies.
        "transact" => Some(insertion(
            InsertKind::Transact,
            block(s("outputAt").unwrap_or("0x40")),
        )),
        o => panic!("origin {o}"),
    };
    let spend = if let Some(b) = s("spendAt") {
        Some(insertion(InsertKind::Transact, block(b)))
    } else if let (Some(b), false) = (
        s("rqAt"),
        f.get("rqWrongNullifier") == Some(&Value::Bool(true)),
    ) {
        Some(insertion(InsertKind::Ragequit, block(b)))
    } else if f.get("nullifierSpentOnChain") == Some(&Value::Bool(true)) {
        // The SDK learns this from a spentNullifiers(n) read; Kao's cumulative
        // verified activity (from deployment) holds the spend itself (D3).
        Some(insertion(InsertKind::Transact, 0x30))
    } else {
        None
    };
    // No 64-block fallback and no RPC tag: finality is the wallet's, capped
    // at the scanned head (D1).
    let finalized = match s("finalized") {
        Some(h) if h.starts_with("0x") => Some(block(h).min(scan_to)),
        _ => None,
    };
    let approved = match f.get("label") {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(u)) if u == "unavailable" => None,
        other => panic!("label {other:?}"),
    };
    let previous = status(s("start").unwrap());
    let own_exit = (previous == ExitPending).then(|| block(s("spentAtBlock").unwrap()));
    Mapped {
        inserted,
        spend,
        finalized,
        approved,
        previous,
        own_exit,
    }
}

fn kao_status(m: &Mapped) -> NoteStatus {
    note_status(&StatusInputs {
        inserted: m.inserted.as_ref(),
        spend: m.spend.as_ref(),
        finalized: m.finalized,
        approved: m.approved,
        previous: m.previous,
        own_exit: m.own_exit,
    })
}

/// Every scenario where Kao deliberately differs from the SDK (module docs
/// D1–D7), with Kao's status. Every other scenario must match exactly.
const DIVERGENCES: &[(&str, NoteStatus, &str)] = &[
    (
        "S6",
        Spent,
        "D3: the spend is in cumulative verified activity",
    ),
    ("S15", ExitPending, "D1: unfinal ragequit"),
    ("S17", ExitPending, "D1: finality unknown"),
    ("S18", ExitPending, "D1: no 64-block fallback"),
    ("S19", ExitPending, "D1: unfinal ragequit"),
    ("S27", Exited, "D2: recomputed, no StateInvariantViolation"),
    ("X3", Pending, "D5: transact output, set unavailable"),
    ("X4", Pending, "D5: transact output, set unavailable"),
    ("X5", Pending, "D5: transact output, set unavailable"),
    ("X7", Pending, "D6: restored exit, set unavailable"),
    ("X8", ExitPending, "D7: verified chain has the moved exit"),
    ("X10", ExitPending, "D1: no 64-block fallback"),
    ("X12", Exited, "D7: verified chain has the ragequit"),
    ("X13", ExitPending, "D1: unfinal ragequit"),
    ("T6", ExitPending, "D1: unfinal ragequit"),
    (
        "T10",
        Pending,
        "D5/D6: restored exit of a transact output, set unavailable",
    ),
    ("I1", Active, "D4: Inactive is recomputed"),
];

#[test]
fn every_sdk_scenario_matches_or_is_a_listed_divergence() {
    let v = fixture("status_vectors.json");
    let scan_to = block(v["scanTo"].as_str().unwrap());
    let scenarios = v["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 27 + 13 + 11 + 1);
    let mut seen_divergences = HashSet::new();
    for sc in scenarios {
        let id = sc["id"].as_str().unwrap();
        let name = sc["name"].as_str().unwrap();
        let sdk = status(sc["sdk"]["status"].as_str().unwrap());
        let kao = kao_status(&map_facts(&sc["facts"], scan_to));
        match DIVERGENCES.iter().find(|(d, _, _)| *d == id) {
            Some((_, expected, why)) => {
                assert_ne!(
                    kao, sdk,
                    "{id} {name}: listed as a divergence ({why}) but agrees"
                );
                assert_eq!(kao, *expected, "{id} {name}: {why}");
                seen_divergences.insert(id);
            }
            None => assert_eq!(kao, sdk, "{id} {name}: Kao {kao:?}, SDK {sdk:?}"),
        }
    }
    assert_eq!(seen_divergences.len(), DIVERGENCES.len());
}

#[test]
fn transact_output_scenarios_cover_the_x6_rule() {
    // Critique X6 / V9: with a verified set, Kao and the SDK agree on every
    // transact output (in → Active, absent → Rejected); only "set
    // unavailable" differs, where Kao never shows Active without evidence.
    let v = fixture("status_vectors.json");
    let scan_to = block(v["scanTo"].as_str().unwrap());
    let mut agree = 0;
    for sc in v["scenarios"].as_array().unwrap() {
        let f = &sc["facts"];
        if f["origin"] != "transact" {
            continue;
        }
        let m = map_facts(f, scan_to);
        let kao = kao_status(&m);
        let sdk = status(sc["sdk"]["status"].as_str().unwrap());
        if m.approved.is_some() && m.spend.is_none() && m.own_exit.is_none() {
            assert_eq!(kao, sdk, "{}", sc["id"]);
            agree += 1;
        }
        if kao == Active {
            assert!(m.approved.unwrap_or(m.previous == Active), "{}", sc["id"]);
        }
    }
    assert!(agree >= 7, "{agree}");
}

#[test]
fn generator_reproduces_the_spec_vectors() {
    // flow-vectors/notes_status_vectors.ts re-ran spec4's 27 scenarios: same
    // SDK results, and the same Kao results under the original schema.
    let ours = fixture("status_vectors.json");
    let spec = fixture("note_status_sdk.json");
    let ours = ours["scenarios"].as_array().unwrap();
    for (i, sc) in spec["scenarios"].as_array().unwrap().iter().enumerate() {
        let mine = &ours[i];
        assert_eq!(mine["id"], format!("S{}", i + 1));
        assert_eq!(mine["name"], sc["name"]);
        assert_eq!(
            mine["sdk"]["status"], sc["result"]["status"],
            "{}",
            sc["name"]
        );
        assert_eq!(mine["sdk"]["spentAtBlock"], sc["result"]["spentAtBlock"]);
        assert_eq!(
            mine["sdk"]["deferredCursorBlocks"],
            sc["result"]["deferredCursorBlocks"]
        );
        // The original fact names, translated.
        let f = &sc["facts"];
        let mut t = serde_json::Map::new();
        t.insert("start".into(), f["start"].clone());
        t.insert("label".into(), f["labelInSet"].clone());
        for (from, to) in [
            ("transactSpendAt", "spendAt"),
            ("ragequitAt", "rqAt"),
            ("ragequitWrongNullifier", "rqWrongNullifier"),
            ("depositedOnChain", "depositedOnChain"),
            ("nullifierSpentOnChain", "nullifierSpentOnChain"),
            ("spentAtBlock", "spentAtBlock"),
            ("finalized", "finalized"),
        ] {
            if let Some(x) = f.get(from) {
                t.insert(to.into(), x.clone());
            }
        }
        let kao_spec = kao_status(&map_facts(&Value::Object(t), 0x200));
        let kao_ours = kao_status(&map_facts(&mine["facts"], 0x200));
        assert_eq!(kao_spec, kao_ours, "{}", sc["name"]);
    }
}

#[test]
fn transition_matrix_matches_the_sdk() {
    let gen = fixture("status_vectors.json");
    let spec = fixture("ragequit_notes_subset.json");
    for from in ALL {
        for to in ALL {
            let ours = sdk_transition_allowed(from, to);
            let generated = gen["transitionMatrix"][from.as_str()]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == to.as_str());
            let recorded = spec["transitionMatrix"][from.as_str()][to.as_str()] == "ok";
            assert_eq!(ours, generated, "{from:?} -> {to:?}");
            assert_eq!(ours, recorded, "{from:?} -> {to:?}");
        }
    }
}

/// Is `from -> to` something the SDK could do in one pass, or a listed
/// divergence? Each allowance names the facts it needs, so a rule change that
/// produces a transition for other facts fails.
fn explained(from: NoteStatus, to: NoteStatus, i: &StatusInputs<'_>) -> bool {
    let sdk = sdk_transition_allowed;
    // Rule 2 of note_status: an own exit that is final and not in the chain.
    let restored_own_exit = i.own_exit.is_some() && i.spend.is_none();
    sdk(from, to)
        // One SDK pass through ACTIVE, only where the SDK does it: a pending
        // note spent by a transact (S10: PENDING -> ACTIVE -> SPENT) ...
        || (from == Pending && to == Spent && i.spend.is_some())
        // ... and a restored own exit (T9: EXIT_PENDING -> ACTIVE -> REJECTED).
        || (from == ExitPending && to == Rejected && restored_own_exit)
        // D2: recomputed, a reorg undoes Spent / Exited / the insertion
        || matches!(from, Spent | Exited)
        || (to == Pending && i.inserted.is_none())
        // D6: a restored own exit without a set
        || (from == ExitPending && to == Pending && restored_own_exit && i.approved.is_none())
        // D1: a chain ragequit (not an own exit) that a reorg removed leaves
        // no approval evidence ...
        || (from == ExitPending && to == Pending && i.own_exit.is_none() && i.spend.is_none())
        // ... except a transact output's own: absent label -> Rejected, as the
        // SDK gives from any earlier live status (X2, X6, T1)
        || (from == ExitPending
            && to == Rejected
            && i.own_exit.is_none()
            && i.spend.is_none()
            && i.inserted.is_some_and(|x| x.kind == InsertKind::Transact))
        // D4: imported Inactive
        || from == Inactive
}

#[test]
fn every_kao_transition_is_explainable_and_safe() {
    let blocks = [None, Some(0x50u64), Some(0x150)];
    let insertions: Vec<Option<Insertion>> = vec![
        None,
        Some(insertion(InsertKind::Deposit, 0x10)),
        Some(insertion(InsertKind::Transact, 0x40)),
    ];
    let spends: Vec<Option<Insertion>> = std::iter::once(None)
        .chain(
            [
                InsertKind::Transact,
                InsertKind::Ragequit,
                InsertKind::Deposit,
            ]
            .into_iter()
            .flat_map(|k| [0x50u64, 0x150].map(move |b| Some(insertion(k, b)))),
        )
        .collect();
    let mut n = 0;
    for previous in ALL {
        for inserted in &insertions {
            for spend in &spends {
                for finalized in [None, Some(0x100u64)] {
                    for approved in [None, Some(true), Some(false)] {
                        for own_exit in blocks {
                            let i = StatusInputs {
                                inserted: inserted.as_ref(),
                                spend: spend.as_ref(),
                                finalized,
                                approved,
                                previous,
                                own_exit,
                            };
                            let to = note_status(&i);
                            n += 1;
                            assert!(explained(previous, to, &i), "{previous:?} -> {to:?}: {i:?}");
                            assert_ne!(to, Inactive);
                            // Never Active without ASP evidence (now, or kept:
                            // a previous Active, or a transact spend undone by a
                            // reorg, whose proof had the label in the set).
                            if to == Active {
                                assert!(
                                    approved == Some(true)
                                        || (approved.is_none()
                                            && matches!(previous, Active | Spent)),
                                    "{i:?}"
                                );
                                assert!(spend.is_none() && inserted.is_some());
                            }
                            // A verified spend always wins.
                            if let Some(s) = spend {
                                assert!(matches!(to, Spent | Exited | ExitPending), "{i:?}");
                                assert_eq!(s.kind == InsertKind::Ragequit, to != Spent);
                            }
                            // An unfinal own exit is never shown as live.
                            if own_exit.is_some_and(|b| finalized.map_or(true, |f| f < b))
                                && spend.is_none()
                            {
                                assert_eq!(to, ExitPending);
                            }
                            // Rejected only with approval evidence (module docs):
                            // a chain-ragequit ExitPending is none.
                            if to == Rejected {
                                assert!(
                                    matches!(previous, Active | Rejected | Spent)
                                        || inserted.is_some_and(|x| x.kind == InsertKind::Transact)
                                        || own_exit.is_some(),
                                    "{i:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(n, 7 * 3 * 7 * 2 * 3 * 3);
}

#[test]
fn an_unavailable_set_never_changes_the_outcome() {
    // N2: the status a verified set gives does not depend on whether
    // refreshes without a set (failed ASP fetches) came first, at the same
    // finality; and a second refresh with the same set changes nothing.
    let probe = record(1, NATIVE_ASSET, 5, InsertKind::Deposit, Pending);
    let approving = set_for(&[probe.note.label]);
    let revoking = set_for(&[]);
    let spends = [
        None,
        Some(insertion(InsertKind::Transact, 0x50)),
        Some(insertion(InsertKind::Ragequit, 0x50)),
        Some(insertion(InsertKind::Ragequit, 0x150)),
    ];
    let mut n = 0;
    for previous in ALL {
        for kind in [InsertKind::Deposit, InsertKind::Transact] {
            for spent in spends {
                for own_exit in [None, Some(0x50u64), Some(0x150)] {
                    for finalized in [None, Some(0x100u64)] {
                        for set in [&approving, &revoking] {
                            let r = NoteRecord {
                                spent,
                                own_exit,
                                ..record(1, NATIVE_ASSET, 5, kind, previous)
                            };
                            let mut direct = vec![r];
                            refresh_statuses(&mut direct, Some(set), finalized);
                            let mut delayed = vec![r];
                            refresh_statuses(&mut delayed, None, finalized);
                            refresh_statuses(&mut delayed, None, finalized);
                            refresh_statuses(&mut delayed, Some(set), finalized);
                            assert_eq!(delayed, direct, "{r:?}");
                            let once = direct.clone();
                            refresh_statuses(&mut direct, Some(set), finalized);
                            assert_eq!(direct, once, "{r:?}");
                            n += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(n, 7 * 2 * 4 * 3 * 2 * 2);
}

// --- balances against the SDK's lineage totals ----------------------------------------

fn record(seed: u64, token: Address, value: u128, kind: InsertKind, st: NoteStatus) -> NoteRecord {
    let note = Note {
        owner: Address([0x22; 20]),
        secret: Field::from(0x9000 + seed),
        token,
        value,
        label: Field::from(0x7700 + seed),
    };
    let commitment = note.commitment().unwrap();
    NoteRecord {
        note,
        commitment,
        nullifier: note.nullifier_hash(Field::from(0x123457u64)).unwrap(),
        inserted: Insertion {
            leaf_index: seed,
            ..insertion(kind, 0x10)
        },
        spent: None,
        status: st,
        own_exit: None,
    }
}

#[test]
fn spendable_balance_equals_the_sdk_lineage_total() {
    let fx = fixture("ragequit_notes_subset.json");
    let agg = &fx["lineageAggregates"];
    let records: Vec<NoteRecord> = agg["values"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let st = status(v[0].as_str().unwrap());
            let mut r = record(
                i as u64,
                NATIVE_ASSET,
                v[1].as_u64().unwrap() as u128,
                InsertKind::Deposit,
                st,
            );
            // Spent / Exited / ExitPending records carry their spend.
            r.spent = match st {
                Spent => Some(insertion(InsertKind::Transact, 0x20)),
                Exited | ExitPending => Some(insertion(InsertKind::Ragequit, 0x20)),
                _ => None,
            };
            r
        })
        .collect();
    let b = balances(&records, &HashSet::new());
    assert_eq!(b.len(), 1);
    let native = b[&NATIVE_ASSET];
    assert_eq!(
        native.spendable,
        u128::from_str_radix(
            agg["totalValue"].as_str().unwrap().trim_start_matches("0x"),
            16
        )
        .unwrap()
    );
    assert_eq!(
        native,
        Balance {
            spendable: 123,
            pending: 7,
            rejected: 19,
            exiting: 13,
            locked: 0
        }
    );
    // The SDK counts ACTIVE notes only; activeCount = 2.
    assert_eq!(
        records.iter().filter(|r| r.status == Active).count() as u64,
        agg["activeCount"].as_u64().unwrap()
    );
}

#[test]
fn balances_never_show_spent_funds_as_spendable() {
    let usdc = Address([0xa0; 20]);
    let mut stale_spent = record(1, NATIVE_ASSET, 1000, InsertKind::Deposit, Active);
    stale_spent.spent = Some(insertion(InsertKind::Transact, 0x30));
    let mut stale_exit = record(2, NATIVE_ASSET, 200, InsertKind::Deposit, Active);
    stale_exit.spent = Some(insertion(InsertKind::Ragequit, 0x30));
    let mut exited = record(3, NATIVE_ASSET, 300, InsertKind::Deposit, Exited);
    exited.spent = Some(insertion(InsertKind::Ragequit, 0x30));
    let locked_active = record(4, NATIVE_ASSET, 40, InsertKind::Transact, Active);
    let locked_pending = record(5, NATIVE_ASSET, 5, InsertKind::Deposit, Pending);
    let mut locked_exiting = record(6, NATIVE_ASSET, 6, InsertKind::Deposit, ExitPending);
    locked_exiting.own_exit = Some(0x30);
    let free = record(7, NATIVE_ASSET, 7, InsertKind::Deposit, Active);
    let zero = record(8, NATIVE_ASSET, 0, InsertKind::Deposit, Active);
    let other_token = record(9, usdc, 9, InsertKind::Deposit, Rejected);
    let inactive = record(10, usdc, 10, InsertKind::Deposit, Inactive);
    let history_only = record(11, Address([0xbb; 20]), 11, InsertKind::Deposit, Spent);
    let records = vec![
        stale_spent,
        stale_exit,
        exited,
        locked_active,
        locked_pending,
        locked_exiting,
        free,
        free, // the same commitment twice counts once
        zero,
        other_token,
        inactive,
        history_only,
    ];
    let locked: HashSet<Field> = [
        locked_active.commitment,
        locked_pending.commitment,
        locked_exiting.commitment,
    ]
    .into();
    let b = balances(&records, &locked);
    let mut expected = BTreeMap::new();
    expected.insert(
        NATIVE_ASSET,
        Balance {
            spendable: 7,
            pending: 0,
            rejected: 0,
            exiting: 200 + 6,
            locked: 40 + 5,
        },
    );
    expected.insert(
        usdc,
        Balance {
            spendable: 0,
            pending: 10,
            rejected: 9,
            exiting: 0,
            locked: 0,
        },
    );
    assert_eq!(b, expected, "tokens with only history notes are omitted");

    // Sums saturate instead of overflowing.
    let big = vec![
        record(20, NATIVE_ASSET, u128::MAX, InsertKind::Deposit, Active),
        record(21, NATIVE_ASSET, u128::MAX, InsertKind::Deposit, Active),
    ];
    assert_eq!(
        balances(&big, &HashSet::new())[&NATIVE_ASSET].spendable,
        u128::MAX
    );
}

// --- records over a consistent chain ----------------------------------------------------

const TOKEN_B: Address = Address([0xa0; 20]);

fn meta(block: u64, log_index: u64, ts: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [block as u8; 32],
        block_timestamp: Some(ts),
    }
}

fn owned(seed: u64, token: Address, value: u128, label: Field) -> Note {
    Note {
        owner: Address([0x22; 20]),
        secret: Field::from(0xabc0 + seed),
        token,
        value,
        label,
    }
}

const NK: u64 = 0x5eed;

fn discovered(note: Note, activity: &StateActivity) -> DiscoveredNote {
    let commitment = note.commitment().unwrap();
    let nullifier = note.nullifier_hash(Field::from(NK)).unwrap();
    DiscoveredNote {
        note,
        commitment,
        nullifier,
        announced: activity.commitments[&commitment].meta,
        inserted: activity.commitments[&commitment],
        spent: activity.nullifiers.get(&nullifier).copied(),
    }
}

struct Chain {
    a: Note,
    b: Note,
    c: Note,
    change: Note,
    events: Vec<ChainEvent>,
}

/// Deposits A (label LA), B (LB), C (other token, LC); a transact spending A
/// into own change (LA) at block 20; a ragequit of B at block 30.
fn chain() -> Chain {
    let (la, lb, lc) = (
        Field::from(0x11u64),
        Field::from(0x22u64),
        Field::from(0x33u64),
    );
    let a = owned(1, NATIVE_ASSET, 100, la);
    let b = owned(2, NATIVE_ASSET, 50, lb);
    let c = owned(3, TOKEN_B, 7, lc);
    let change = owned(4, NATIVE_ASSET, 60, la);
    let nk = Field::from(NK);
    let dep = |n: &Note, blk: u64| ChainEvent {
        meta: meta(blk, 0, 1_000 + blk),
        event: Event::Deposited {
            commitment: n.commitment().unwrap(),
            asset: n.token,
            value: n.value,
        },
    };
    let events = vec![
        dep(&a, 10),
        dep(&b, 11),
        dep(&c, 12),
        ChainEvent {
            meta: meta(20, 0, 1_020),
            event: Event::Transacted {
                commitments: vec![change.commitment().unwrap()],
                nullifiers: vec![a.nullifier_hash(nk).unwrap()],
                asset: NATIVE_ASSET,
                withdrawn: 40,
                caller: Address([0x22; 20]),
            },
        },
        ChainEvent {
            meta: meta(30, 0, 1_030),
            event: Event::Ragequit {
                ragequitter: Address([0x22; 20]),
                asset: NATIVE_ASSET,
                value: 50,
                commitment: b.commitment().unwrap(),
                nullifier: b.nullifier_hash(nk).unwrap(),
                label: lb,
            },
        },
    ];
    Chain {
        a,
        b,
        c,
        change,
        events,
    }
}

/// The whole set approving `labels` (and someone else's): known complete, so
/// a label missing from it is "not approved".
fn set_for(labels: &[Field]) -> AssociationSet {
    root_matched_set_for(labels).assume_complete()
}

/// The same leaves as a set that only matched the root (what a plain HTTP
/// fetch gives): inclusion is proven, absence is not.
fn root_matched_set_for(labels: &[Field]) -> AssociationSet {
    let mut leaves: Vec<Field> = labels.iter().map(|l| note::asp_leaf(*l).unwrap()).collect();
    leaves.push(Field::from(424242u64)); // someone else's
    let root = LeanImt::from_leaves(&leaves).unwrap().root().unwrap();
    AssociationSet::verify(leaves, root).unwrap()
}

fn find(records: &[NoteRecord], n: &Note) -> NoteRecord {
    let c = n.commitment().unwrap();
    *records.iter().find(|r| r.commitment == c).unwrap()
}

#[test]
fn records_follow_the_verified_chain() {
    let ch = chain();
    let (_, tree, activity) = anchored(ch.events.clone());
    let set = set_for(&[ch.a.label, ch.c.label]);

    // Discovery of the deposits and change, from the whole chain.
    let found: Vec<DiscoveredNote> = [ch.a, ch.b, ch.c, ch.change]
        .iter()
        .map(|n| discovered(*n, &activity))
        .collect();
    let mut records = Vec::new();
    assert_eq!(merge_discovered(&mut records, &found), 4);
    assert_eq!(merge_discovered(&mut records, &found), 0, "idempotent");
    let mut twice = Vec::new();
    assert_eq!(
        merge_discovered(&mut twice, &[found[0], found[0]]),
        1,
        "deduped"
    );
    assert!(records.iter().all(|r| r.status == Pending));
    for r in &records {
        assert!(is_anchored(r, &tree).unwrap());
    }
    apply_activity(&mut records, &activity);

    // Finalized below the ragequit: it is ExitPending (D1).
    refresh_statuses(&mut records, Some(&set), Some(25));
    assert_eq!(find(&records, &ch.a).status, Spent);
    assert_eq!(find(&records, &ch.b).status, ExitPending);
    assert_eq!(find(&records, &ch.c).status, Active);
    assert_eq!(find(&records, &ch.change).status, Active);
    assert_eq!(
        find(&records, &ch.change).inserted.kind,
        InsertKind::Transact
    );

    let none = HashSet::new();
    let spend_native = spendable(&records, &set, NATIVE_ASSET, &none);
    assert_eq!(spend_native.len(), 1);
    assert_eq!(spend_native[0].note, ch.change);
    assert_eq!(
        spend_native[0].timestamp,
        find(&records, &ch.change).inserted.timestamp
    );
    assert_eq!(spendable(&records, &set, TOKEN_B, &none)[0].note, ch.c);
    let locked: HashSet<Field> = [ch.change.commitment().unwrap()].into();
    assert!(spendable(&records, &set, NATIVE_ASSET, &locked).is_empty());

    let b = balances(&records, &none);
    assert_eq!(
        b[&NATIVE_ASSET],
        Balance {
            spendable: 60,
            exiting: 50,
            ..Balance::default()
        }
    );
    assert_eq!(
        b[&TOKEN_B],
        Balance {
            spendable: 7,
            ..Balance::default()
        }
    );
    assert_eq!(balances(&records, &locked)[&NATIVE_ASSET].locked, 60);

    // Final: the ragequit settles.
    refresh_statuses(&mut records, Some(&set), Some(30));
    assert_eq!(find(&records, &ch.b).status, Exited);
    assert_eq!(balances(&records, &none)[&NATIVE_ASSET].exiting, 0);

    // The set becomes unavailable: no ASP-driven change.
    refresh_statuses(&mut records, None, Some(30));
    assert_eq!(find(&records, &ch.c).status, Active);
    assert_eq!(find(&records, &ch.change).status, Active);

    // LA is revoked: the change note becomes Rejected and is no longer spendable.
    let revoked = set_for(&[ch.c.label]);
    refresh_statuses(&mut records, Some(&revoked), Some(30));
    assert_eq!(find(&records, &ch.change).status, Rejected);
    assert!(spendable(&records, &revoked, NATIVE_ASSET, &none).is_empty());
    assert_eq!(balances(&records, &none)[&NATIVE_ASSET].rejected, 60);
    // ...and returns.
    refresh_statuses(&mut records, Some(&set), Some(30));
    assert_eq!(find(&records, &ch.change).status, Active);

    // A reorg from block 30 drops the ragequit: B is live again (D2). Its
    // label was never approved, so it is Pending (ragequit only).
    assert!(
        rewind(&mut records, 30).is_empty(),
        "no commitment was inserted at or after block 30"
    );
    assert!(find(&records, &ch.b).spent.is_none());
    assert!(find(&records, &ch.a).spent.is_some(), "earlier spends stay");
    refresh_statuses(&mut records, Some(&set), Some(30));
    assert_eq!(find(&records, &ch.b).status, Pending);
    assert_eq!(balances(&records, &none)[&NATIVE_ASSET].pending, 50);
    // A rescan that sees it again re-applies it.
    apply_activity(&mut records, &activity);
    refresh_statuses(&mut records, Some(&set), Some(30));
    assert_eq!(find(&records, &ch.b).status, Exited);
}

#[test]
fn activity_is_cumulative_and_latest_wins() {
    let ch = chain();
    let (_, _, full) = anchored(ch.events.clone());
    let found = [discovered(ch.a, &full)];
    let mut records = Vec::new();
    merge_discovered(&mut records, &found);
    apply_activity(&mut records, &full);
    let spent = records[0].spent.unwrap();
    assert_eq!(spent.kind, InsertKind::Transact);

    // A later window that does not mention the nullifier never clears it.
    apply_activity(&mut records, &StateActivity::default());
    assert_eq!(records[0].spent, Some(spent));

    // A later verified activity with a different insertion (after a reorg)
    // replaces it, for the spend and for the commitment.
    let mut moved = StateActivity::default();
    let mut moved_spend = spent;
    moved_spend.meta.position.block = 99;
    moved.nullifiers.insert(records[0].nullifier, moved_spend);
    let mut moved_insert = records[0].inserted;
    moved_insert.leaf_index = 77;
    moved
        .commitments
        .insert(records[0].commitment, moved_insert);
    apply_activity(&mut records, &moved);
    assert_eq!(records[0].spent, Some(moved_spend));
    assert_eq!(records[0].inserted, moved_insert);

    // rewind only forgets spends at or after the block (the commitment, at
    // block 10, is not orphaned).
    assert!(rewind(&mut records, 100).is_empty());
    assert!(records[0].spent.is_some());
    assert!(rewind(&mut records, 99).is_empty());
    assert!(records[0].spent.is_none());
    assert_eq!(records.len(), 1);

    // merge_discovered refreshes a held note's facts.
    merge_discovered(&mut records, &found);
    assert_eq!(records[0].spent, Some(spent));
    assert_eq!(records[0].inserted, found[0].inserted);
}

#[test]
fn own_exit_lifecycle() {
    let ch = chain();
    let (_, tree, full) = anchored(ch.events[..3].to_vec()); // deposits only
    let set = set_for(&[ch.a.label]);
    let mut records = vec![NoteRecord::from_discovered(&discovered(ch.a, &full))];
    refresh_statuses(&mut records, Some(&set), Some(15));
    assert_eq!(records[0].status, Active);

    // Our ragequit is mined at block 40 (the receipt), not yet scanned.
    records[0].own_exit = Some(40);
    refresh_statuses(&mut records, Some(&set), Some(35));
    assert_eq!(records[0].status, ExitPending);
    assert_eq!(records[0].own_exit, Some(40), "kept until it settles");
    assert!(spendable(&records, &set, NATIVE_ASSET, &HashSet::new()).is_empty());
    assert_eq!(
        balances(&records, &HashSet::new())[&NATIVE_ASSET].exiting,
        100
    );

    // Finality passes block 40 and the verified chain has no such exit: it
    // was reorged out, the note is live again and own_exit is forgotten.
    refresh_statuses(&mut records, Some(&set), Some(45));
    assert_eq!(records[0].status, Active);
    assert_eq!(records[0].own_exit, None);
    assert_eq!(
        spendable(&records, &set, NATIVE_ASSET, &HashSet::new()).len(),
        1
    );

    // Same, but with the set unavailable: Pending (D6), never Active.
    records[0].own_exit = Some(40);
    refresh_statuses(&mut records, Some(&set), Some(35));
    refresh_statuses(&mut records, None, Some(45));
    assert_eq!(records[0].status, Pending);

    // The exit is in the verified chain: settles to Exited, own_exit cleared.
    records[0].own_exit = Some(40);
    let mut rq = StateActivity::default();
    rq.nullifiers
        .insert(records[0].nullifier, insertion(InsertKind::Ragequit, 40));
    apply_activity(&mut records, &rq);
    refresh_statuses(&mut records, Some(&set), Some(39));
    assert_eq!(records[0].status, ExitPending);
    refresh_statuses(&mut records, Some(&set), Some(40));
    assert_eq!(records[0].status, Exited);
    assert_eq!(records[0].own_exit, None);
    assert!(balances(&records, &HashSet::new()).is_empty());
    assert!(is_anchored(&records[0], &tree).unwrap());
}

#[test]
fn spendable_applies_every_x6_condition() {
    let ch = chain();
    let (_, tree, full) = anchored(ch.events[..3].to_vec());
    let set = set_for(&[ch.a.label, ch.b.label, ch.c.label]);
    let base = NoteRecord::from_discovered(&discovered(ch.a, &full));
    let none = HashSet::new();
    let only = |r: NoteRecord, locked: &HashSet<Field>| spendable(&[r], &set, NATIVE_ASSET, locked);

    assert_eq!(only(base, &none).len(), 1, "inserted, unspent, approved");
    // Status is not consulted: facts are.
    let mut stale = base;
    stale.status = Rejected;
    assert_eq!(only(stale, &none).len(), 1);

    let mut wrong_token = base;
    wrong_token.note.token = TOKEN_B;
    assert!(only(wrong_token, &none).is_empty());
    let mut zero = base;
    zero.note.value = 0;
    assert!(only(zero, &none).is_empty());
    let mut spent = base;
    spent.spent = Some(insertion(InsertKind::Transact, 50));
    assert!(only(spent, &none).is_empty());
    let mut exiting = base;
    exiting.own_exit = Some(50);
    assert!(only(exiting, &none).is_empty());
    assert!(only(base, &[base.commitment].into()).is_empty());
    let mut unapproved = base;
    unapproved.note.label = Field::from(0x99u64);
    assert!(only(unapproved, &none).is_empty());
    let mut nonsense = base;
    nonsense.inserted.kind = InsertKind::Ragequit;
    assert!(only(nonsense, &none).is_empty());
    // A commitment held twice is returned once.
    assert_eq!(spendable(&[base, base], &set, NATIVE_ASSET, &none).len(), 1);
    // Several notes keep records order.
    let b = NoteRecord::from_discovered(&discovered(ch.b, &full));
    let got = spendable(&[b, base], &set, NATIVE_ASSET, &none);
    assert_eq!(
        got.iter().map(|s| s.note).collect::<Vec<_>>(),
        vec![ch.b, ch.a]
    );

    // is_anchored catches a record pointing at the wrong leaf.
    assert!(is_anchored(&base, &tree).unwrap());
    let mut moved = base;
    moved.inserted.leaf_index += 1;
    assert!(!is_anchored(&moved, &tree).unwrap());
    moved.inserted.leaf_index = u64::MAX;
    assert!(!is_anchored(&moved, &tree).unwrap());
    let mut wrong_ts = base;
    wrong_ts.inserted.timestamp += 1;
    assert!(!is_anchored(&wrong_ts, &tree).unwrap());
}

#[test]
fn refresh_is_idempotent_and_statuses_roundtrip_sdk_strings() {
    let ch = chain();
    let (_, _, activity) = anchored(ch.events.clone());
    let set = set_for(&[ch.a.label]);
    let found: Vec<DiscoveredNote> = [ch.a, ch.b, ch.c, ch.change]
        .iter()
        .map(|n| discovered(*n, &activity))
        .collect();
    let mut records = Vec::new();
    merge_discovered(&mut records, &found);
    apply_activity(&mut records, &activity);
    refresh_statuses(&mut records, Some(&set), Some(25));
    let once = records.clone();
    refresh_statuses(&mut records, Some(&set), Some(25));
    assert_eq!(records, once);
    for s in ALL {
        assert_eq!(NoteStatus::parse(s.as_str()), Some(s));
    }
    assert_eq!(NoteStatus::parse("active"), None);
}

#[test]
fn spendable_notes_and_the_verified_set_build_valid_transact_inputs() {
    // Witness-level end to end: what `spendable` returns, proved against the
    // verified state tree and the root-verified association set, satisfies
    // every circuit rule `TransactInputs::validate` checks (state, keystore
    // and ASP membership at the circuit's depths, value conservation).
    use privacy_pools::v2::{CircuitInputs, OutputNote, TransactInputs};
    let ch = chain();
    let (_, tree, activity) = anchored(ch.events.clone());
    // A bigger set with duplicates and the label somewhere in the middle.
    let mut leaves: Vec<Field> = (0..37u64).map(|i| Field::from(1_000 + i)).collect();
    leaves.insert(20, note::asp_leaf(ch.a.label).unwrap());
    leaves.insert(30, note::asp_leaf(ch.c.label).unwrap());
    leaves.push(note::asp_leaf(ch.a.label).unwrap());
    let root = LeanImt::from_leaves(&leaves).unwrap().root().unwrap();
    let set = AssociationSet::verify(leaves, root).unwrap();

    let found: Vec<DiscoveredNote> = [ch.a, ch.b, ch.c, ch.change]
        .iter()
        .map(|n| discovered(*n, &activity))
        .collect();
    let mut records = Vec::new();
    merge_discovered(&mut records, &found);
    apply_activity(&mut records, &activity);
    refresh_statuses(&mut records, Some(&set), Some(40));
    let inputs = spendable(&records, &set, NATIVE_ASSET, &HashSet::new());
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].note, ch.change);

    let nk = Field::from(NK);
    let rk = Field::from(0x77u64);
    let owner = ch.change.owner;
    let keystore = LeanImt::from_leaves(&[
        Field::from(5u64),
        note::keystore_leaf_for_keys(owner, nk, rk).unwrap(),
    ])
    .unwrap();
    let out = OutputNote {
        note_address_hash: note::note_address_hash(owner, Field::from(0xfeedu64)).unwrap(),
        value: 40,
        label: ch.change.label,
    };
    let tx = TransactInputs::from_trees(
        &inputs,
        vec![out],
        20,
        Field::from(12345u64),
        nk,
        rk,
        tree.tree(),
        &keystore,
        set.tree(),
    )
    .unwrap();
    tx.validate().unwrap();
    assert_eq!(tx.asp_root, set.root());
    // First occurrence of the duplicated label, as the SDK's indexOf.
    let proof = set.proof_for_label(ch.change.label).unwrap().unwrap();
    assert_eq!(tx.inputs[0].asp_proof, proof);
    assert_eq!(set.position_of_label(ch.change.label).unwrap(), Some(20));

    // A note whose label the set does not hold cannot be proved: spendable
    // never offers it.
    let b = find(&records, &ch.b);
    assert!(!set.contains_label(b.note.label).unwrap());
    assert!(TransactInputs::from_trees(
        &[b.spend_note()],
        vec![],
        0,
        Field::ZERO,
        nk,
        rk,
        tree.tree(),
        &keystore,
        set.tree(),
    )
    .is_err());
}

// --- review findings (adversarial review; each reproduces one finding, now fixed) -------

/// N1: after a reorg that drops a transact, the orphaned change output once
/// stayed in the records (inserted, `Active`), so `spendable` returned it next
/// to its input and `Balance::spendable` counted both. `rewind` now takes the
/// orphans out and `readmit` puts them back when the new chain re-inserts
/// them.
#[test]
fn review_n1_rewind_keeps_orphaned_insertions_spendable() {
    let ch = chain();
    let (_, _, activity) = anchored(ch.events.clone());
    let set = set_for(&[ch.a.label, ch.c.label]);
    let found: Vec<DiscoveredNote> = [ch.a, ch.b, ch.c, ch.change]
        .iter()
        .map(|n| discovered(*n, &activity))
        .collect();
    let mut records = Vec::new();
    merge_discovered(&mut records, &found);
    apply_activity(&mut records, &activity);
    refresh_statuses(&mut records, Some(&set), Some(30));
    let none = HashSet::new();
    assert_eq!(balances(&records, &none)[&NATIVE_ASSET].spendable, 60);
    let change_before = find(&records, &ch.change);
    assert_eq!(change_before.status, Active);

    // A reorg from block 20 drops the transact (A -> change) and B's ragequit.
    // The wallet rewinds, rescans the new chain (the three deposits only),
    // applies its activity and refreshes, as the module docs describe.
    let mut orphans = rewind(&mut records, 20);
    assert_eq!(
        orphans,
        vec![change_before],
        "the change output is orphaned"
    );
    assert_eq!(records.len(), 3);
    let (_, new_tree, rescanned) = anchored(ch.events[..3].to_vec());
    assert_eq!(readmit(&mut records, &mut orphans, &rescanned), 0);
    assert_eq!(orphans.len(), 1, "kept: the new chain does not hold it");
    apply_activity(&mut records, &rescanned);
    refresh_statuses(&mut records, Some(&set), Some(30));

    // The change output is not in the verified tree any more, and no record
    // API sees it.
    assert!(!is_anchored(&orphans[0], &new_tree).unwrap());
    assert!(records.iter().all(|r| is_anchored(r, &new_tree).unwrap()));
    assert!(!records
        .iter()
        .any(|r| r.commitment == change_before.commitment));
    let natives: Vec<Note> = spendable(&records, &set, NATIVE_ASSET, &none)
        .iter()
        .map(|s| s.note)
        .collect();
    assert_eq!(
        natives,
        vec![ch.a],
        "the orphaned change output must not be spendable"
    );
    assert_eq!(
        balances(&records, &none)[&NATIVE_ASSET],
        Balance {
            spendable: 100,
            pending: 50,
            ..Balance::default()
        },
        "only A (100) and B (50, never approved, its ragequit gone) exist on the new chain"
    );
    assert_eq!(find(&records, &ch.a).status, Active);
    assert_eq!(find(&records, &ch.b).status, Pending);

    // The transact lands again, at block 25: the orphan is readmitted with its
    // new insertion (keeping its history), A is spent again.
    let mut moved = ch.events.clone();
    moved.truncate(4);
    moved[3].meta = meta(25, 0, 1_025);
    let (_, tree25, activity25) = anchored(moved);
    assert_eq!(readmit(&mut records, &mut orphans, &activity25), 1);
    assert!(orphans.is_empty());
    let change = find(&records, &ch.change);
    assert_eq!(change.inserted, activity25.commitments[&change.commitment]);
    assert_eq!(change.inserted.meta.position.block, 25);
    assert_eq!(change.status, Active, "persisted status kept");
    assert!(is_anchored(&change, &tree25).unwrap());
    // Discovery finding it too adds nothing.
    assert_eq!(
        merge_discovered(&mut records, &[discovered(ch.change, &activity25)]),
        0
    );
    apply_activity(&mut records, &activity25);
    refresh_statuses(&mut records, Some(&set), Some(30));
    assert_eq!(find(&records, &ch.a).status, Spent);
    let natives: Vec<Note> = spendable(&records, &set, NATIVE_ASSET, &none)
        .iter()
        .map(|s| s.note)
        .collect();
    assert_eq!(natives, vec![ch.change]);
    assert_eq!(balances(&records, &none)[&NATIVE_ASSET].spendable, 60);
}

#[test]
fn readmit_dedups_and_takes_the_new_spend() {
    let ch = chain();
    let (_, _, activity) = anchored(ch.events.clone());
    let a = NoteRecord::from_discovered(&discovered(ch.a, &activity));
    let change = NoteRecord::from_discovered(&discovered(ch.change, &activity));
    // Two copies of one orphan, plus one already rediscovered: added once.
    let mut records = vec![a];
    let mut orphans = vec![change, change];
    assert_eq!(readmit(&mut records, &mut orphans, &activity), 1);
    assert!(orphans.is_empty());
    assert_eq!(records.len(), 2);
    let mut orphans = vec![a];
    assert_eq!(readmit(&mut records, &mut orphans, &activity), 0);
    assert!(orphans.is_empty(), "already held: dropped");
    // A spend the new activity shows is taken.
    let mut spent_orphan = vec![NoteRecord { spent: None, ..a }];
    let mut fresh = Vec::new();
    assert_eq!(readmit(&mut fresh, &mut spent_orphan, &activity), 1);
    assert_eq!(
        fresh[0].spent,
        activity.nullifiers.get(&a.nullifier).copied()
    );
    assert!(fresh[0].spent.is_some());
    // An empty activity readmits nothing and keeps every orphan.
    let mut orphans = vec![change];
    let mut none = Vec::new();
    assert_eq!(
        readmit(&mut none, &mut orphans, &StateActivity::default()),
        0
    );
    assert_eq!(orphans, vec![change]);
}

/// N2 (a): a never-approved deposit whose chain ragequit lands at an unfinal
/// block is `ExitPending` (D1; the SDK keeps PENDING). When a reorg removes
/// the ragequit, Kao once showed it `Rejected` ("was approved"), although
/// its label was never in the set; a chain-ragequit `ExitPending` is no
/// approval evidence any more, so it is `Pending`, as in the SDK.
#[test]
fn review_n2_unapproved_note_after_reorged_chain_ragequit_is_not_rejected() {
    let dep = insertion(InsertKind::Deposit, 0x10);
    let rq = insertion(InsertKind::Ragequit, 0x150);
    let exiting = note_status(&StatusInputs {
        inserted: Some(&dep),
        spend: Some(&rq),
        finalized: Some(0x100),
        approved: Some(false),
        previous: Pending,
        own_exit: None,
    });
    assert_eq!(exiting, ExitPending);
    for (approved, expected) in [
        (Some(false), Pending),
        (None, Pending),
        (Some(true), Active),
    ] {
        let after_reorg = note_status(&StatusInputs {
            inserted: Some(&dep),
            spend: None,
            finalized: Some(0x100),
            approved,
            previous: exiting,
            own_exit: None,
        });
        assert_eq!(
            after_reorg, expected,
            "{approved:?}: the label was never approved: awaiting ASP, not revoked"
        );
    }
}

/// N2 (b): an `Active` deposit spent by a transact (which proved `P(label)`
/// in the set) whose spend a reorg removes (D2), with the label revoked
/// since, is `Rejected` (critique §2.5: "was spendable, label now absent"),
/// and `Active` again while the set is unavailable, whatever the order of the
/// refreshes.
#[test]
fn review_n2_reorged_spend_of_revoked_label_is_rejected() {
    let dep = insertion(InsertKind::Deposit, 0x10);
    let tx = insertion(InsertKind::Transact, 0x60);
    let spent = note_status(&StatusInputs {
        inserted: Some(&dep),
        spend: Some(&tx),
        finalized: Some(0x100),
        approved: Some(true),
        previous: Active,
        own_exit: None,
    });
    assert_eq!(spent, Spent);
    let undone = |approved, previous| {
        note_status(&StatusInputs {
            inserted: Some(&dep),
            spend: None,
            finalized: Some(0x100),
            approved,
            previous,
            own_exit: None,
        })
    };
    assert_eq!(
        undone(Some(false), spent),
        Rejected,
        "the note was approved when it was spent"
    );
    // The set unavailable at the first refresh: the evidence is kept.
    let first = undone(None, spent);
    assert_eq!(first, Active);
    assert_eq!(undone(Some(false), first), Rejected);
    assert_eq!(undone(Some(true), spent), Active);
}

/// N2 (c): same verified facts, same status. Two copies of an `Active` note
/// whose own ragequit (block 40) was reorged out: one wallet refreshes with
/// the set when the exit is restored, the other had a failed ASP fetch at
/// that moment (D6). Both then refresh with the same verified set, from
/// which the label was revoked: both end `Rejected` (as the SDK:
/// EXIT_PENDING -> ACTIVE -> REJECTED), because the second keeps `own_exit`
/// until a verified set judged the restored note.
#[test]
fn review_n2_restored_exit_status_depends_on_refresh_timing() {
    let ch = chain();
    let (_, _, full) = anchored(ch.events[..3].to_vec());
    let approved = set_for(&[ch.a.label]);
    let revoked = set_for(&[ch.c.label]);
    let mut records = vec![NoteRecord::from_discovered(&discovered(ch.a, &full))];
    refresh_statuses(&mut records, Some(&approved), Some(15));
    assert_eq!(records[0].status, Active);
    records[0].own_exit = Some(40);
    refresh_statuses(&mut records, Some(&approved), Some(35));
    assert_eq!(records[0].status, ExitPending);

    let mut with_set = records.clone();
    refresh_statuses(&mut with_set, Some(&revoked), Some(45));
    assert_eq!(with_set[0].own_exit, None, "judged: forgotten");
    let mut without_set = records.clone();
    refresh_statuses(&mut without_set, None, Some(45));
    assert_eq!(without_set[0].status, Pending, "D6");
    assert_eq!(
        without_set[0].own_exit,
        Some(40),
        "kept until a set judges it"
    );
    assert!(spendable(&without_set, &approved, NATIVE_ASSET, &HashSet::new()).is_empty());
    refresh_statuses(&mut without_set, None, Some(50));
    assert_eq!(without_set[0].own_exit, Some(40));
    refresh_statuses(&mut without_set, Some(&revoked), Some(45));
    assert_eq!(with_set[0].status, Rejected);
    assert_eq!(
        without_set[0].status, with_set[0].status,
        "identical verified facts must give the same status"
    );
    assert_eq!(without_set, with_set);

    // With the label still approved, both paths end Active and spendable.
    let mut a = records.clone();
    refresh_statuses(&mut a, Some(&approved), Some(45));
    let mut b = records.clone();
    refresh_statuses(&mut b, None, Some(45));
    refresh_statuses(&mut b, Some(&approved), Some(45));
    assert_eq!(a, b);
    assert_eq!(a[0].status, Active);
    assert_eq!(
        spendable(&b, &approved, NATIVE_ASSET, &HashSet::new()).len(),
        1
    );
}

// --- stage-4 cross-module review --------------------------------------------------------

/// Review F8: "only tokens with a counted note appear" — a token whose only
/// live note is zero-value (the change a full withdrawal leaves) was listed
/// with an all-zero `Balance`. Zero-value notes count nowhere, so the token
/// is absent; a non-zero note of it lists it again.
#[test]
fn balances_skip_zero_value_notes() {
    let usdc = Address([0xa0; 20]);
    let change = record(30, usdc, 0, InsertKind::Transact, Active);
    assert!(balances(&[change], &HashSet::new()).is_empty());
    let pending_zero = record(31, usdc, 0, InsertKind::Deposit, Pending);
    let locked_zero = record(32, usdc, 0, InsertKind::Transact, Active);
    let mut exiting_zero = record(33, usdc, 0, InsertKind::Deposit, ExitPending);
    exiting_zero.own_exit = Some(0x30);
    let zeros = [change, pending_zero, locked_zero, exiting_zero];
    let locked: HashSet<Field> = [locked_zero.commitment].into();
    assert!(balances(&zeros, &locked).is_empty());
    let live = record(34, usdc, 5, InsertKind::Deposit, Active);
    let b = balances(&[zeros.as_slice(), &[live]].concat(), &locked);
    assert_eq!(
        b,
        BTreeMap::from([(
            usdc,
            Balance {
                spendable: 5,
                ..Balance::default()
            }
        )])
    );
}

/// Review m5: a record list is one account's. `spendable` has no owner
/// filter (the design contract), so two accounts' records would only make
/// `select_inputs` refuse the result; debug builds assert one owner.
#[test]
#[cfg_attr(
    debug_assertions,
    should_panic(expected = "records of more than one account")
)]
fn spendable_takes_one_accounts_records() {
    let ch = chain();
    let (_, _, full) = anchored(ch.events[..3].to_vec());
    let set = set_for(&[ch.a.label, ch.b.label, ch.c.label]);
    let mine = NoteRecord::from_discovered(&discovered(ch.a, &full));
    let none = HashSet::new();
    // One account: fine in every build.
    assert_eq!(spendable(&[mine, mine], &set, NATIVE_ASSET, &none).len(), 1);
    let mut theirs = NoteRecord::from_discovered(&discovered(ch.b, &full));
    theirs.note.owner = Address([0x33; 20]);
    // Release builds: no owner filter (each list must be one account's).
    let got = spendable(&[mine, theirs], &set, NATIVE_ASSET, &none);
    assert_eq!(got.len(), 2);
}

/// D8: a label missing from a set that only matched the root is no evidence —
/// whoever serves the leaves can leave leaves out and still match the root
/// (`v2_flow_asp.rs`, `a_root_match_does_not_prove_the_list_is_whole`). The
/// status is kept as with an unavailable set; the note is still not spendable
/// with that set. Only a complete set turns it `Rejected`.
#[test]
fn absence_from_a_root_matched_set_does_not_reject() {
    let ch = chain();
    let (_, _, full) = anchored(ch.events[..3].to_vec());
    let none = HashSet::new();
    let approved = root_matched_set_for(&[ch.a.label]);
    let without = root_matched_set_for(&[ch.c.label]);
    assert!(!approved.is_complete() && !without.is_complete());

    // Inclusion needs no completeness: Pending -> Active.
    let mut records = vec![NoteRecord::from_discovered(&discovered(ch.a, &full))];
    refresh_statuses(&mut records, Some(&approved), Some(15));
    assert_eq!(records[0].status, Active);
    assert_eq!(spendable(&records, &approved, NATIVE_ASSET, &none).len(), 1);

    // The label is missing from a root-matched list: nothing changes, and the
    // note cannot be spent against that list.
    let inputs = StatusInputs::for_record(&records[0], Some(&without), Some(15));
    assert_eq!(inputs.approved, None);
    refresh_statuses(&mut records, Some(&without), Some(15));
    assert_eq!(records[0].status, Active);
    assert!(spendable(&records, &without, NATIVE_ASSET, &none).is_empty());
    assert_eq!(
        balances(&records, &none)[&NATIVE_ASSET].rejected,
        0,
        "no forged de-approval"
    );

    // A never-approved note stays Pending either way.
    let mut fresh = vec![NoteRecord::from_discovered(&discovered(ch.a, &full))];
    refresh_statuses(&mut fresh, Some(&without), Some(15));
    assert_eq!(fresh[0].status, Pending);

    // The same list, known complete: the de-approval is believed.
    let complete = without.clone().assume_complete();
    assert_eq!(
        StatusInputs::for_record(&records[0], Some(&complete), Some(15)).approved,
        Some(false)
    );
    refresh_statuses(&mut records, Some(&complete), Some(15));
    assert_eq!(records[0].status, Rejected);
}
