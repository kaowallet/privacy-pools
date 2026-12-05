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
/// implies, and every `Deposited` also by the `Note` a deposit always emits
/// between the two (an empty placeholder: tests that need a real
/// announcement add their own `Note` event, wherever they like). To make
/// room, an event's log index `i` becomes `3i + 2`, its `LeavesInserted` sits
/// at `3i` and a deposit's placeholder `Note` at `3i + 1` ([`pos`]).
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
            meta.position.log_index -= 2;
            out.push(ChainEvent {
                meta,
                event: Event::LeavesInserted {
                    leaves,
                    root: tree.root().unwrap(),
                    start_index,
                },
            });
            if matches!(e.event, Event::Deposited { .. }) {
                meta.position.log_index += 1;
                out.push(ChainEvent {
                    meta,
                    event: Event::Note {
                        hint: [0; 32],
                        data: Vec::new(),
                    },
                });
            }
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
    3 * i + 2
}

/// Put back the `Note` of every `Deposited` in `logs` that lacks one.
///
/// The recorded Sepolia fixtures that keep only the tree-relevant PoolVault
/// events (`LeavesInserted`, `Deposited`, `Transacted`, `Ragequit`) leave the
/// `Note` logs out. On-chain a deposit's `Note` sits at the log index between
/// its `LeavesInserted` and its `Deposited`; this adds an empty stand-in
/// there, so the logs are complete the way `ChainLogs::state_activity`
/// requires (a real source that drops them is refused).
pub fn restore_deposit_notes(logs: &mut ChainLogs) {
    let missing: Vec<ChainEvent> =
        logs.events()
            .iter()
            .filter(|e| matches!(e.event, Event::Deposited { .. }))
            .filter_map(|e| {
                let mut meta = e.meta;
                meta.position.log_index = meta.position.log_index.checked_sub(1)?;
                let held = logs.events().iter().any(|x| {
                    x.meta.position == meta.position && matches!(x.event, Event::Note { .. })
                });
                (!held).then(|| ChainEvent {
                    meta,
                    event: Event::Note {
                        hint: [0; 32],
                        data: Vec::new(),
                    },
                })
            })
            .collect();
    logs.extend(missing);
}
