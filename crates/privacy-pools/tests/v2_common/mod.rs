//! Shared helpers for the v2 integration tests: consistent synthetic chains.
#![allow(dead_code)]

use privacy_pools::v2::{note, ChainEvent, ChainLogs, Event, StateActivity, StateTree};
use privacy_pools::{Field, LeanImt};

/// The leaves a pool event inserts at `ts`: deposit `[c]`, transact
/// `[c_1..c_M, n_1..n_N]`, ragequit `[n]`; `None` for other events.
pub fn leaves_of(event: &Event, ts: u64) -> Option<Vec<Field>> {
    let c = |x: &Field| note::commitment_leaf(*x, ts).unwrap();
    let n = |x: &Field| note::nullifier_leaf(*x, ts).unwrap();
    match event {
        Event::Deposited { commitment, .. } => Some(vec![c(commitment)]),
        Event::Transacted {
            commitments,
            nullifiers,
            ..
        } => Some(
            commitments
                .iter()
                .map(c)
                .chain(nullifiers.iter().map(n))
                .collect(),
        ),
        Event::Ragequit { nullifier, .. } => Some(vec![n(nullifier)]),
        _ => None,
    }
}

/// `events` as a chain would log them: every `Deposited` / `Transacted` /
/// `Ragequit` is preceded, in its transaction, by the `LeavesInserted` it
/// implies. To make room, an event's log index `i` becomes `2i + 1` and its
/// `LeavesInserted` sits at `2i` ([`pos`]).
pub fn with_leaves(events: impl IntoIterator<Item = ChainEvent>) -> ChainLogs {
    let mut events: Vec<ChainEvent> = events.into_iter().collect();
    events.sort_by_key(|e| e.meta.position);
    let mut tree = LeanImt::new();
    let mut out = Vec::with_capacity(events.len() * 2);
    for mut e in events {
        e.meta.position.log_index = pos(e.meta.position.log_index);
        let ts = e.meta.block_timestamp.unwrap_or(0);
        if let Some(leaves) = leaves_of(&e.event, ts) {
            let start_index = tree.size() as u64;
            tree.insert_many(&leaves).unwrap();
            let mut meta = e.meta;
            meta.position.log_index -= 1;
            out.push(ChainEvent {
                meta,
                event: Event::LeavesInserted {
                    leaves,
                    root: tree.root().unwrap(),
                    start_index,
                },
            });
        }
        out.push(e);
    }
    let mut logs = ChainLogs::new();
    logs.extend(out);
    logs
}

/// [`with_leaves`], its state tree and its state activity.
pub fn anchored(
    events: impl IntoIterator<Item = ChainEvent>,
) -> (ChainLogs, StateTree, StateActivity) {
    let logs = with_leaves(events);
    let tree = logs.state_tree().unwrap();
    let activity = logs.state_activity(&tree).unwrap();
    (logs, tree, activity)
}

/// Where [`with_leaves`] moves log index `i`.
pub const fn pos(i: u64) -> u64 {
    2 * i + 1
}
