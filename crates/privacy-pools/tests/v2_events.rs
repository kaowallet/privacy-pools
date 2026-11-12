//! `v2::ChainLogs`: chain ordering, de-duplication and truncation of decoded
//! events, incremental state-tree continuation, and what it derives for a
//! wallet (the state activity anchored to the tree, notes, the latest auth
//! digest and viewing key per account). Source-independent: no RPC.

mod v2_common;

use privacy_pools::v2::{note, ChainEvent, ChainLogs, Event, LogMeta, LogPosition, StateTree};
use privacy_pools::{Address, Error, Field};
use v2_common::{anchored, pos, with_leaves};

const STATE_PREFIX: &str = include_str!("fixtures/v2/sepolia_state_prefix.txt");

const A: Address = Address([0xa1; 20]);
const B: Address = Address([0xb2; 20]);
const C: Address = Address([0xc3; 20]);
const ETH: Address = Address([0xee; 20]);

fn f(x: u64) -> Field {
    Field::from(x)
}

fn meta(block: u64, log_index: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [block as u8 ^ log_index as u8; 32],
        block_timestamp: Some(1_700_000_000 + 12 * block),
    }
}

fn ev(block: u64, log_index: u64, event: Event) -> ChainEvent {
    ChainEvent {
        meta: meta(block, log_index),
        event,
    }
}

fn positions(logs: &ChainLogs) -> Vec<(u64, u64)> {
    logs.events()
        .iter()
        .map(|e| (e.meta.position.block, e.meta.position.log_index))
        .collect()
}

/// The LIVE `LeavesInserted` prefix (405 events, 439 leaves).
fn state_events() -> Vec<ChainEvent> {
    STATE_PREFIX
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            ChainEvent {
                meta: meta(w[0].parse().unwrap(), w[1].parse().unwrap()),
                event: Event::LeavesInserted {
                    start_index: w[2].parse().unwrap(),
                    root: Field::from_hex(w[3]).unwrap(),
                    leaves: w[4..].iter().map(|h| Field::from_hex(h).unwrap()).collect(),
                },
            }
        })
        .collect()
}

fn logs_of(events: impl IntoIterator<Item = ChainEvent>) -> ChainLogs {
    let mut logs = ChainLogs::new();
    logs.extend(events);
    logs
}

fn leaves_inserted(start_index: u64, n: u64) -> Event {
    Event::LeavesInserted {
        leaves: (0..n).map(|k| f(1000 + start_index + k)).collect(),
        root: f(1),
        start_index,
    }
}

// --- ordering / dedup -----------------------------------------------------------------

#[test]
fn extend_orders_by_block_then_log_index() {
    let mut logs = ChainLogs::new();
    assert!(logs.events().is_empty());
    assert_eq!(logs.last_block(), None);
    // Out of order within a block, across blocks, and across extend calls;
    // block 100 must sort after block 9 (numeric, not lexicographic).
    logs.extend([
        ev(100, 0, leaves_inserted(0, 1)),
        ev(9, 7, leaves_inserted(0, 1)),
        ev(9, 2, leaves_inserted(0, 1)),
    ]);
    logs.extend([
        ev(10, 0, leaves_inserted(0, 1)),
        ev(9, 300, leaves_inserted(0, 1)),
    ]);
    assert_eq!(
        positions(&logs),
        [(9, 2), (9, 7), (9, 300), (10, 0), (100, 0)]
    );
    assert_eq!(logs.last_block(), Some(100));
}

#[test]
fn extend_keeps_each_log_once_across_overlapping_scans() {
    let scan = |range: std::ops::Range<u64>| -> Vec<ChainEvent> {
        range
            .flat_map(|b| {
                [
                    ev(b, 0, leaves_inserted(b, 1)),
                    ev(
                        b,
                        1,
                        Event::Deposited {
                            commitment: f(b),
                            asset: ETH,
                            value: b as u128,
                        },
                    ),
                ]
            })
            .collect()
    };
    let mut logs = ChainLogs::new();
    logs.extend(scan(0..6));
    logs.extend(scan(4..10)); // re-reads blocks 4 and 5
    logs.extend(scan(0..10)); // and everything again
    let mut once = ChainLogs::new();
    once.extend(scan(0..10));
    assert_eq!(logs.events(), once.events());
    assert_eq!(logs.events().len(), 20);
    // Duplicates inside one batch, too.
    let mut dup = scan(3..5);
    dup.extend(scan(3..5));
    assert_eq!(logs_of(dup).events().len(), 4);
}

#[test]
fn notes_iterate_in_chain_order() {
    let note = |hint: u8, data: &[u8]| Event::Note {
        hint: [hint; 32],
        data: data.to_vec(),
    };
    let logs = logs_of([
        ev(5, 3, note(3, b"third")),
        ev(5, 1, note(2, b"second")),
        ev(2, 9, note(1, b"first")),
        ev(4, 0, leaves_inserted(0, 1)),
        ev(6, 0, note(0, b"")), // an EMPTY_NOTE_DATA log is still listed
    ]);
    let got: Vec<_> = logs
        .notes()
        .map(|(m, hint, data)| (m.position.block, hint[0], data.to_vec()))
        .collect();
    assert_eq!(
        got,
        [
            (2, 1, b"first".to_vec()),
            (5, 2, b"second".to_vec()),
            (5, 3, b"third".to_vec()),
            (6, 0, vec![]),
        ]
    );
    let (m, _, _) = logs.notes().next().unwrap();
    assert_eq!(*m, meta(2, 9));
}

// --- state tree continuation / gaps ------------------------------------------------------

#[test]
fn apply_state_continues_an_incremental_scan() {
    let events = state_events();
    let full = logs_of(events.clone()).state_tree().unwrap();
    assert_eq!(full.size(), 439);

    // First scan: events 0..150; second scan overlaps it (100..300); third
    // re-reads the tail of the second (250..405).
    let mut tree = logs_of(events[..150].to_vec()).state_tree().unwrap();
    let size_150 = tree.size();
    logs_of(events[100..300].to_vec())
        .apply_state(&mut tree)
        .unwrap();
    logs_of(events[250..].to_vec())
        .apply_state(&mut tree)
        .unwrap();
    assert_eq!((tree.size(), tree.root()), (full.size(), full.root()));
    // Re-applying what the tree already has is a no-op.
    logs_of(events.clone()).apply_state(&mut tree).unwrap();
    assert_eq!((tree.size(), tree.root()), (full.size(), full.root()));
    // Applying into a fresh tree is a full rebuild.
    let mut fresh = StateTree::new();
    logs_of(events.clone()).apply_state(&mut fresh).unwrap();
    assert_eq!(fresh.root(), full.root());

    // A scan that starts past the tree's size (blocks were skipped) fails.
    let mut short = logs_of(events[..150].to_vec()).state_tree().unwrap();
    assert_eq!(short.size(), size_150);
    let err = logs_of(events[160..].to_vec()).apply_state(&mut short);
    assert!(matches!(err, Err(Error::Chain(_))));
}

#[test]
fn state_tree_fails_on_a_lost_or_forged_log() {
    let events = state_events();
    let mut lost = events.clone();
    lost.remove(200);
    assert!(matches!(logs_of(lost).state_tree(), Err(Error::Chain(_))));
    let mut forged = events;
    if let Event::LeavesInserted { leaves, .. } = &mut forged[300].event {
        leaves[0] = f(42);
    }
    assert!(matches!(logs_of(forged).state_tree(), Err(Error::Chain(_))));
}

#[test]
fn apply_state_rejects_held_events_that_conflict_with_the_tree() {
    let events = state_events();
    let mut tree = logs_of(events[..150].to_vec()).state_tree().unwrap();
    // An overlapping scan that disagrees about an insert the tree already
    // holds (a reorg, or a lying source) fails instead of being skipped.
    let mut conflicting = events[100..200].to_vec();
    if let Event::LeavesInserted { leaves, .. } = &mut conflicting[10].event {
        leaves[0] = f(42);
    }
    let err = logs_of(conflicting).apply_state(&mut tree).unwrap_err();
    assert!(err.to_string().contains("conflicts"), "{err}");
}

#[test]
fn extend_lets_a_rescan_replace_and_truncate_from_drops() {
    let mut logs = logs_of([
        ev(5, 0, deposit(1)),
        ev(6, 0, deposit(2)),
        ev(7, 0, deposit(3)),
    ]);
    // A re-scan sees a different event at (6, 0): the newer one wins.
    logs.extend([ev(6, 0, deposit(20))]);
    assert_eq!(logs.events()[1].event, deposit(20));
    // Within one batch, the later duplicate wins too.
    logs.extend([ev(7, 0, deposit(30)), ev(7, 0, deposit(31))]);
    assert_eq!(logs.events()[2].event, deposit(31));
    assert_eq!(positions(&logs), [(5, 0), (6, 0), (7, 0)]);

    // Reorg at block 6: drop it and everything after, keep the rest.
    logs.truncate_from(6);
    assert_eq!(positions(&logs), [(5, 0)]);
    logs.truncate_from(100);
    assert_eq!(positions(&logs), [(5, 0)]);
    logs.truncate_from(0);
    assert!(logs.events().is_empty());
}

// --- state activity ----------------------------------------------------------------------

fn transact(commitments: &[u64], nullifiers: &[u64]) -> Event {
    Event::Transacted {
        commitments: commitments.iter().map(|&c| f(c)).collect(),
        nullifiers: nullifiers.iter().map(|&n| f(n)).collect(),
        asset: ETH,
        withdrawn: 0,
        caller: B,
    }
}

fn ragequit(commitment: u64, nullifier: u64) -> Event {
    Event::Ragequit {
        ragequitter: A,
        asset: ETH,
        value: 5,
        commitment: f(commitment),
        nullifier: f(nullifier),
        label: f(77),
    }
}

fn deposit(commitment: u64) -> Event {
    Event::Deposited {
        commitment: f(commitment),
        asset: ETH,
        value: 5,
    }
}

fn at(e: &ChainEvent) -> (u64, u64) {
    (e.meta.position.block, e.meta.position.log_index)
}

#[test]
fn state_activity_ties_each_operation_to_its_leaves() {
    let (_, tree, act) = anchored([
        ev(3, 2, deposit(10)),
        ev(7, 4, transact(&[20, 21], &[90])),
        // A ragequit spends a note: its commitment is not inserted again.
        ev(8, 1, ragequit(30, 91)),
        // Two transacts batched in one tx (a relayBatch).
        ev(9, 1, transact(&[22], &[92, 93])),
        ev(9, 5, transact(&[], &[94])),
    ]);
    assert_eq!(tree.size(), 1 + 3 + 1 + 3 + 1);
    let leaves = tree.tree().leaves();

    let mut c: Vec<(Field, u64, u64)> = act
        .commitments
        .iter()
        .map(|(k, v)| (*k, v.leaf_index, v.meta.position.block))
        .collect();
    c.sort_by_key(|x| x.1);
    assert_eq!(
        c,
        [(f(10), 0, 3), (f(20), 1, 7), (f(21), 2, 7), (f(22), 5, 9)]
    );
    let mut n: Vec<(Field, u64)> = act
        .nullifiers
        .iter()
        .map(|(k, v)| (*k, v.leaf_index))
        .collect();
    n.sort_by_key(|x| x.1);
    assert_eq!(
        n,
        [(f(90), 3), (f(91), 4), (f(92), 6), (f(93), 7), (f(94), 8)]
    );

    // Each entry's timestamp and index name its leaf in the tree.
    let ins = act.commitments[&f(21)];
    let mut want = meta(7, 4);
    want.position.log_index = pos(4);
    assert_eq!(ins.meta, want);
    assert_eq!(ins.timestamp, 1_700_000_084);
    assert_eq!(
        leaves[2],
        note::commitment_leaf(f(21), ins.timestamp).unwrap()
    );
    let sp = act.nullifiers[&f(93)];
    assert_eq!(
        leaves[7],
        note::nullifier_leaf(f(93), sp.timestamp).unwrap()
    );
    assert!(!act.commitments.contains_key(&f(30)));
    assert!(!act.nullifiers.contains_key(&f(20)));

    // No pool operations: nothing to report.
    let act = ChainLogs::new().state_activity(&StateTree::new()).unwrap();
    assert!(act.commitments.is_empty() && act.nullifiers.is_empty());
}

#[test]
fn state_activity_works_on_an_incremental_scan() {
    let events = [
        ev(3, 2, deposit(10)),
        ev(7, 4, transact(&[20, 21], &[90])),
        ev(8, 1, ragequit(30, 91)),
    ];
    let all = with_leaves(events);
    let tree = all.state_tree().unwrap();
    // Only the logs of blocks 7.. against the full tree.
    let tail = logs_of(
        all.events()
            .iter()
            .filter(|e| e.meta.position.block >= 7)
            .cloned(),
    );
    let act = tail.state_activity(&tree).unwrap();
    assert_eq!(act.commitments[&f(20)].leaf_index, 1);
    assert_eq!(act.nullifiers[&f(91)].leaf_index, 4);
    assert!(!act.commitments.contains_key(&f(10)));
}

#[test]
fn state_activity_rejects_invented_hidden_or_altered_operations() {
    let (good, tree, _) = anchored([
        ev(3, 2, deposit(10)),
        ev(7, 4, transact(&[20, 21], &[90])),
        ev(8, 1, ragequit(30, 91)),
    ]);
    let fails = |logs: &ChainLogs, tree: &StateTree, why: &str| {
        let err = logs.state_activity(tree).unwrap_err();
        assert!(matches!(err, Error::Chain(_)), "{why}: {err}");
    };

    // An extra Deposited with no LeavesInserted (an invented note).
    let mut invented = good.clone();
    invented.extend([ev(7, 50, deposit(99))]);
    fails(&invented, &tree, "invented deposit");

    // A LeavesInserted whose Transacted / Ragequit was withheld (a hidden spend):
    // the tree still rebuilds to the same root, the activity does not.
    for hidden in [(7, pos(4)), (8, pos(1))] {
        let logs = logs_of(good.events().iter().filter(|e| at(e) != hidden).cloned());
        assert_eq!(logs.state_tree().unwrap().root(), tree.root());
        fails(&logs, &tree, "hidden body");
    }

    // A body whose values, timestamp or transaction don't match the leaves.
    let alter = |target: (u64, u64), change: &dyn Fn(&mut ChainEvent)| {
        let mut events = good.events().to_vec();
        change(events.iter_mut().find(|e| at(e) == target).unwrap());
        logs_of(events)
    };
    let swapped = alter((7, pos(4)), &|e| e.event = transact(&[21, 20], &[90]));
    fails(&swapped, &tree, "reordered outputs");
    let other_nullifier = alter((8, pos(1)), &|e| e.event = ragequit(30, 92));
    fails(&other_nullifier, &tree, "other nullifier");
    let shifted = alter((3, pos(2)), &|e| {
        e.meta.block_timestamp = e.meta.block_timestamp.map(|t| t + 1)
    });
    fails(&shifted, &tree, "wrong timestamp");
    let other_tx = alter((3, pos(2)), &|e| e.meta.tx_hash = [0xff; 32]);
    fails(&other_tx, &tree, "body in another tx");
    // The LeavesInserted's timestamp is used when the body has none.
    let no_ts = alter((3, pos(2)), &|e| e.meta.block_timestamp = None);
    no_ts.state_activity(&tree).unwrap();

    // Logs past the tree (not applied yet), or a tree that disagrees.
    fails(&good, &StateTree::new(), "tree without the leaves");
    let (_, other_tree, _) = anchored([ev(3, 2, deposit(11))]);
    fails(&good, &other_tree, "other tree");
}

#[test]
fn state_activity_needs_a_timestamp() {
    let logs = with_leaves([ev(3, 2, deposit(10))]);
    let tree = logs.state_tree().unwrap();
    let stripped = logs_of(logs.events().iter().cloned().map(|mut e| {
        e.meta.block_timestamp = None;
        e
    }));
    let err = stripped.state_activity(&tree).unwrap_err();
    assert!(err.to_string().contains("timestamp"), "{err}");
}

#[test]
fn auth_digest_is_the_latest_policy_including_rotations() {
    let policy = |account, d| Event::AuthPolicy {
        account,
        auth_digest: f(d),
        nullifying_key_hash: None,
    };
    // Added out of order; chain order decides. A registers at 10, rotates at
    // 50 and 50/7 (two rotations in one block), B registers at 30.
    let logs = logs_of([
        ev(50, 7, policy(A, 3)),
        ev(10, 1, policy(A, 1)),
        ev(30, 0, policy(B, 100)),
        ev(50, 2, policy(A, 2)),
        ev(60, 0, leaves_inserted(0, 1)),
    ]);
    assert_eq!(logs.auth_digest(A), Some(f(3)));
    assert_eq!(logs.auth_digest(B), Some(f(100)));
    assert_eq!(logs.auth_digest(C), None);
    // Before the rotations only the registration is known.
    let early = logs_of([ev(10, 1, policy(A, 1)), ev(30, 0, policy(B, 100))]);
    assert_eq!(early.auth_digest(A), Some(f(1)));
    // A later rotation arriving in a later scan wins.
    let mut logs = logs;
    logs.extend([ev(70, 0, policy(A, 4))]);
    assert_eq!(logs.auth_digest(A), Some(f(4)));
    assert_eq!(logs.auth_digest(B), Some(f(100)));
}

#[test]
fn viewing_key_is_the_latest_registration() {
    let vk = |account, k: u8| Event::ViewingKeySet {
        account,
        viewing_key: [k; 32],
    };
    let logs = logs_of([
        ev(9, 0, vk(A, 0)), // disabled again (the zero key)
        ev(2, 0, vk(A, 0x11)),
        ev(5, 3, vk(B, 0x22)),
        ev(5, 1, vk(A, 0x33)),
    ]);
    // Disabled (zero) reads as unset, like `Syncer::viewing_key`.
    assert_eq!(logs.viewing_key(A), None);
    assert_eq!(logs.viewing_key(B), Some([0x22; 32]));
    assert_eq!(logs.viewing_key(C), None);
    let logs = logs_of([ev(2, 0, vk(A, 0x11)), ev(5, 1, vk(A, 0x33))]);
    assert_eq!(logs.viewing_key(A), Some([0x33; 32]));
    // Auth policies and viewing keys do not mix.
    assert_eq!(logs.auth_digest(A), None);
}
