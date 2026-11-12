//! Decoded v2 contract events, independent of where the logs came from (an
//! RPC via the `onchain` syncer, an indexer, a cache).
//!
//! [`ChainLogs`] holds them in chain order and derives what a wallet needs:
//! the rebuilt [`StateTree`] / [`KeystoreTree`] (each event root checked) and
//! the [`StateActivity`]: which commitments were inserted and which nullifiers
//! spent, each tied to a leaf of the state tree.
//!
//! **Trust.** Logs are untrusted. What makes them safe to use is the chain of
//! checks: every event root is checked while rebuilding, the final roots are
//! anchored on-chain (`Syncer::verify_trees`, through a verifying provider),
//! and [`ChainLogs::state_activity`] accepts a deposit, transact or ragequit
//! only if the leaves it implies — `P(TAG, value, block.timestamp)` — are the
//! leaves its transaction inserted into that verified tree. A log source can
//! therefore not invent a note, hide a spend or lie about a timestamp, and
//! withholding a `LeavesInserted` or a body event fails the rebuild or the
//! anchor.
//!
//! What no root covers, and so stays the source's word:
//! - **`Note` logs.** A deposit always announces exactly one note, so a
//!   `Deposited` without a `Note` is refused; but a transact announces any
//!   number, and nothing binds a `Note`'s bytes. A source can drop a
//!   transact's `Note` or corrupt any `Note`, and discovery then silently
//!   misses that note (it can never be made to accept a wrong one: a note
//!   counts only if its recomputed commitment is in the verified activity).
//!   Keep the notes the wallet created itself from its own records rather
//!   than from rediscovery, and treat "nothing found" from one source as
//!   "nothing found by that source".
//! - **Which operation inserted a leaf, and where its log sits.** A leaf
//!   binds its value, its tag (commitment or nullifier) and the timestamp —
//!   not whether a commitment came from a deposit or a transact, or a
//!   nullifier from a transact or a ragequit, nor the block number, log index
//!   or transaction hash. Shapes the contracts cannot produce are refused (a
//!   `Transacted` without inputs or without outputs), but [`Insertion::kind`]
//!   and [`Insertion::meta`] are otherwise as reported.
//! - Values read straight from logs ([`ChainLogs::auth_digest`],
//!   [`ChainLogs::viewing_key`]) are hints, see their docs.

use std::collections::HashMap;

use super::note;
use super::trees::{KeystoreTree, StateTree};
use crate::context::Address;
use crate::error::{Error, Result};
use crate::field::Field;

/// Where a log sits in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogPosition {
    pub block: u64,
    pub log_index: u64,
}

/// Log metadata kept alongside each event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogMeta {
    pub position: LogPosition,
    pub tx_hash: [u8; 32],
    /// `block.timestamp`, when the log source provides it (`Syncer::scan`
    /// fills it in for state-tree events when the source does not).
    pub block_timestamp: Option<u64>,
}

/// A decoded v2 event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// `PoolVault.LeavesInserted(newLeaves, root, startIndex)`.
    LeavesInserted {
        leaves: Vec<Field>,
        root: Field,
        start_index: u64,
    },
    /// `PoolVault.Note(hint, data)` — an encrypted note announcement.
    Note { hint: [u8; 32], data: Vec<u8> },
    /// `PoolVault.Deposited(outputCommitment, asset, depositedValue, caller)`.
    Deposited {
        commitment: Field,
        asset: Address,
        value: u128,
    },
    /// `PoolVault.Transacted(outputCommitments, nullifierHashes, asset,
    /// withdrawnValue, caller)`.
    Transacted {
        commitments: Vec<Field>,
        nullifiers: Vec<Field>,
        asset: Address,
        withdrawn: u128,
        caller: Address,
    },
    /// `PoolVault.Ragequit(ragequitter, asset, value, commitment, nullifierHash, label)`.
    Ragequit {
        ragequitter: Address,
        asset: Address,
        value: u128,
        commitment: Field,
        nullifier: Field,
        label: Field,
    },
    /// `Keystore.LeafInserted(newLeaf, root, leafIndex)`.
    KeystoreLeafInserted {
        leaf: Field,
        root: Field,
        index: u64,
    },
    /// `Keystore.LeafUpdated(newLeaf, root, leafIndex)`.
    KeystoreLeafUpdated {
        leaf: Field,
        root: Field,
        index: u64,
    },
    /// `Keystore.AuthPolicySet(account, nullifyingKeyHash, authDigest)` or
    /// `AuthPolicyUpdated(account, oldAuthDigest, authDigest)`: the account's
    /// current authorizer digest, and its nullifying-key hash when this is the
    /// registration (`AuthPolicySet`; `None` for a rotation).
    AuthPolicy {
        account: Address,
        auth_digest: Field,
        nullifying_key_hash: Option<Field>,
    },
    /// `Keystore.RootSuperseded(oldRoot, newRoot, oldRootValidUntil)`: `old_root`
    /// stays a valid proof root until `valid_until` (unix seconds).
    KeystoreRootSuperseded {
        old_root: Field,
        new_root: Field,
        valid_until: u64,
    },
    /// `Keystore.ViewingKeySet(account, old, new)`.
    ViewingKeySet {
        account: Address,
        viewing_key: [u8; 32],
    },
    /// `ASPRegistry.ASPRootUpdated(root, ipfsCID)`.
    AspRootUpdated { root: Field, ipfs_cid: Vec<u8> },
}

/// One event with its log metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEvent {
    pub meta: LogMeta,
    pub event: Event,
}

/// Which pool operation inserted a state-tree leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InsertKind {
    /// `Entrypoint.deposit` (a commitment).
    Deposit,
    /// `PoolVault.transact` (output commitments and spent nullifiers).
    Transact,
    /// `PoolVault.ragequit` (a nullifier: the note left the pool publicly).
    Ragequit,
}

/// A value the state tree recorded: a commitment (deposit or transact output)
/// or a nullifier (transact input or ragequit), matched to its leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insertion {
    /// The operation that inserted it.
    pub kind: InsertKind,
    /// The `Deposited` / `Transacted` / `Ragequit` log.
    pub meta: LogMeta,
    /// `block.timestamp` of the insert, bound into the leaf
    /// (`P(TAG, value, timestamp)`), so it is as trustworthy as the tree.
    pub timestamp: u64,
    /// The leaf's array position in the state tree
    /// (`StateTree::tree().generate_proof(leaf_index)` proves it).
    pub leaf_index: u64,
}

/// What a [`ChainLogs`] did to the state tree, every entry tied to a leaf of
/// the tree it was checked against ([`ChainLogs::state_activity`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateActivity {
    /// Commitments inserted by deposits and transact outputs.
    pub commitments: HashMap<Field, Insertion>,
    /// Nullifiers spent by transacts and ragequits.
    pub nullifiers: HashMap<Field, Insertion>,
}

/// v2 events in chain order.
#[derive(Clone, Debug, Default)]
pub struct ChainLogs {
    events: Vec<ChainEvent>,
}

impl ChainLogs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add events (any order). They are kept sorted by chain position; when
    /// two share a position (overlapping scans) the one added last wins, so a
    /// re-scan replaces what an earlier scan saw there.
    ///
    /// After a reorg, re-scanning is not enough on its own — orphaned events
    /// at positions the new chain doesn't use would stay. Call
    /// [`truncate_from`](Self::truncate_from) with the first affected block,
    /// re-scan from it, and rebuild the trees.
    pub fn extend(&mut self, events: impl IntoIterator<Item = ChainEvent>) {
        let mut added: Vec<ChainEvent> = events.into_iter().collect();
        // Stable sorts: within one position, older events come first and the
        // newest (last of the run) is kept.
        added.sort_by_key(|e| e.meta.position);
        self.events.append(&mut added);
        self.events.sort_by_key(|e| e.meta.position);
        let mut kept: Vec<ChainEvent> = Vec::with_capacity(self.events.len());
        for e in self.events.drain(..) {
            match kept.last_mut() {
                Some(last) if last.meta.position == e.meta.position => *last = e,
                _ => kept.push(e),
            }
        }
        self.events = kept;
    }

    /// Drop every event at or after `block` (reorg recovery: truncate, then
    /// re-scan from `block`).
    pub fn truncate_from(&mut self, block: u64) {
        let keep = self
            .events
            .partition_point(|e| e.meta.position.block < block);
        self.events.truncate(keep);
    }

    pub fn events(&self) -> &[ChainEvent] {
        &self.events
    }

    /// The last block any held event is from.
    pub fn last_block(&self) -> Option<u64> {
        self.events.last().map(|e| e.meta.position.block)
    }

    /// Rebuild the state tree from every `LeavesInserted`, checking each root.
    pub fn state_tree(&self) -> Result<StateTree> {
        let mut tree = StateTree::new();
        self.apply_state(&mut tree)?;
        Ok(tree)
    }

    /// Continue `tree` with the `LeavesInserted` events past its size (e.g.
    /// after an incremental scan). Events it already holds must match its
    /// leaves; a gap or a conflicting event (a reorg, a lying source) fails.
    pub fn apply_state(&self, tree: &mut StateTree) -> Result<()> {
        for e in &self.events {
            if let Event::LeavesInserted {
                leaves,
                root,
                start_index,
            } = &e.event
            {
                if (*start_index as usize) < tree.size() {
                    check_held(tree, leaves, *start_index)?;
                    continue;
                }
                tree.apply_leaves_inserted(leaves, *root, *start_index)?;
            }
        }
        Ok(())
    }

    /// Rebuild the keystore tree from every `LeafInserted` / `LeafUpdated`,
    /// checking each root.
    pub fn keystore_tree(&self) -> Result<KeystoreTree> {
        let mut tree = KeystoreTree::new();
        for e in &self.events {
            match &e.event {
                Event::KeystoreLeafInserted { leaf, root, index } => {
                    tree.apply_leaf_inserted(*leaf, *root, *index)?
                }
                Event::KeystoreLeafUpdated { leaf, root, index } => {
                    tree.apply_leaf_updated(*leaf, *root, *index)?
                }
                _ => {}
            }
        }
        Ok(tree)
    }

    /// The commitments these logs inserted and the nullifiers they spent,
    /// each tied to its leaf of `state`.
    ///
    /// `state` must hold every `LeavesInserted` of these logs
    /// ([`apply_state`](Self::apply_state)) and should have been anchored
    /// on-chain (`Syncer::verify_trees`) — the result is exactly as
    /// trustworthy as `state`.
    ///
    /// Every pool operation emits `LeavesInserted` and then its
    /// `Deposited` / `Transacted` / `Ragequit` in the same transaction. Each
    /// pair must match: the body's leaves, recomputed from its values and the
    /// block timestamp, must equal the inserted leaves (deposit
    /// `[c]`, transact `[c_1..c_M, n_1..n_N]`, ragequit `[n]`), and those
    /// must be `state`'s leaves at `startIndex`. A `LeavesInserted` without
    /// its body (a source hiding a spend), a body without one (an invented
    /// deposit), or any mismatch fails the whole call.
    ///
    /// The pairs of one transaction nest: `PoolVault.transact` and `ragequit`
    /// pay out between their `LeavesInserted` and their body event, and a
    /// contract receiving native ETH can deposit from inside that payout
    /// (`deposit` has no reentrancy guard). The chain then logs
    /// `LeavesInserted_outer, LeavesInserted_deposit, Note, Deposited,
    /// …, Transacted | Ragequit`, so a body closes the **latest** open
    /// `LeavesInserted` of its transaction, and every one must be closed
    /// before the transaction's logs end.
    ///
    /// Two shapes the contracts always produce are required as well: a
    /// `Deposited` has a `Note` between its `LeavesInserted` and itself
    /// (`PoolVault.deposit` emits the three back to back), so a source that
    /// drops a deposit's announcement is caught; and a `Transacted` has at
    /// least one nullifier and one commitment (the verifier router registers
    /// no `0×M` or `N×0` circuit), so a deposit or a ragequit cannot be served
    /// as a transact. See the module docs for what stays unverified.
    pub fn state_activity(&self, state: &StateTree) -> Result<StateActivity> {
        /// A `LeavesInserted` waiting for its body.
        struct Open<'a> {
            inserted: &'a ChainEvent,
            leaves: &'a [Field],
            start: u64,
            /// `Note` logs seen since, while it was the innermost open one.
            notes: usize,
        }
        let mut out = StateActivity::default();
        // The `LeavesInserted` of the current transaction still waiting for
        // their body, innermost last.
        let mut open: Vec<Open> = Vec::new();
        for e in &self.events {
            let (kind, commitments, nullifiers): (InsertKind, &[Field], &[Field]) = match &e.event {
                Event::LeavesInserted {
                    leaves,
                    start_index,
                    ..
                } => {
                    // Operations only nest within one transaction.
                    if let Some(prev) = open.last() {
                        if !same_tx(&prev.inserted.meta, &e.meta) {
                            return Err(unmatched(prev.inserted));
                        }
                    }
                    open.push(Open {
                        inserted: e,
                        leaves: leaves.as_slice(),
                        start: *start_index,
                        notes: 0,
                    });
                    continue;
                }
                Event::Note { .. } => {
                    // Logs between a LeavesInserted and its body belong to
                    // that operation's transaction, so the position decides.
                    if let Some(op) = open.last_mut() {
                        op.notes += 1;
                    }
                    continue;
                }
                Event::Deposited { commitment, .. } => {
                    (InsertKind::Deposit, std::slice::from_ref(commitment), &[])
                }
                Event::Transacted {
                    commitments,
                    nullifiers,
                    ..
                } => (InsertKind::Transact, commitments, nullifiers),
                Event::Ragequit { nullifier, .. } => {
                    (InsertKind::Ragequit, &[], std::slice::from_ref(nullifier))
                }
                _ => continue,
            };
            let Some(Open {
                inserted,
                leaves,
                start,
                notes,
            }) = open.pop()
            else {
                return Err(Error::Chain(format!(
                    "pool event at {} has no LeavesInserted before it in its transaction \
                     (invented or reordered logs)",
                    at(&e.meta)
                )));
            };
            if !same_tx(&inserted.meta, &e.meta) {
                return Err(unmatched(inserted));
            }
            match kind {
                InsertKind::Deposit if notes == 0 => {
                    return Err(Error::Chain(format!(
                        "Deposited at {} has no Note after its LeavesInserted (incomplete \
                         logs: every deposit announces its note)",
                        at(&e.meta)
                    )));
                }
                InsertKind::Transact if commitments.is_empty() || nullifiers.is_empty() => {
                    return Err(Error::Chain(format!(
                        "Transacted at {} has {} nullifiers and {} commitments: a transact \
                         spends and creates at least one note (relabelled or forged logs)",
                        at(&e.meta),
                        nullifiers.len(),
                        commitments.len()
                    )));
                }
                _ => {}
            }
            let ts = e
                .meta
                .block_timestamp
                .or(inserted.meta.block_timestamp)
                .ok_or_else(|| {
                    Error::Chain(format!(
                        "pool event at {} has no block timestamp (needed for its leaves; \
                     Syncer::scan fills it in)",
                        at(&e.meta)
                    ))
                })?;
            let mut expected = Vec::with_capacity(commitments.len() + nullifiers.len());
            for &c in commitments {
                expected.push(note::commitment_leaf(c, ts)?);
            }
            for &n in nullifiers {
                expected.push(note::nullifier_leaf(n, ts)?);
            }
            if expected.as_slice() != leaves {
                return Err(Error::Chain(format!(
                    "pool event at {} does not match the leaves its transaction inserted \
                     (forged values or timestamp)",
                    at(&e.meta)
                )));
            }
            check_held(state, leaves, start)?;
            let entry = |i: usize| Insertion {
                kind,
                meta: e.meta,
                timestamp: ts,
                leaf_index: start + i as u64,
            };
            for (i, &c) in commitments.iter().enumerate() {
                out.commitments.entry(c).or_insert(entry(i));
            }
            for (j, &n) in nullifiers.iter().enumerate() {
                out.nullifiers
                    .entry(n)
                    .or_insert(entry(commitments.len() + j));
            }
        }
        match open.last() {
            Some(prev) => Err(unmatched(prev.inserted)),
            None => Ok(out),
        }
    }

    /// The `Note` announcements, in chain order.
    pub fn notes(&self) -> impl Iterator<Item = (&LogMeta, &[u8; 32], &[u8])> {
        self.events.iter().filter_map(|e| match &e.event {
            Event::Note { hint, data } => Some((&e.meta, hint, data.as_slice())),
            _ => None,
        })
    }

    /// The latest authorizer digest an account set (registration or rotation),
    /// **as the logs claim** — no root covers it. Use it as a hint only: a
    /// proof needs `P(account, nullifyingKeyHash, authDigest)` to be a leaf
    /// of the verified keystore tree, which catches a wrong digest.
    pub fn auth_digest(&self, account: Address) -> Option<Field> {
        self.events.iter().rev().find_map(|e| match &e.event {
            Event::AuthPolicy {
                account: a,
                auth_digest,
                ..
            } if *a == account => Some(*auth_digest),
            _ => None,
        })
    }

    /// The nullifying-key hash an account registered (`AuthPolicySet`), **as
    /// the logs claim** — a hint for telling "registered with other keys"
    /// apart from "not registered" when our leaf is not in the verified tree.
    pub fn nullifying_key_hash(&self, account: Address) -> Option<Field> {
        self.events.iter().rev().find_map(|e| match &e.event {
            Event::AuthPolicy {
                account: a,
                nullifying_key_hash: Some(h),
                ..
            } if *a == account => Some(*h),
            _ => None,
        })
    }

    /// The `RootSuperseded` validity of a keystore root, **as the logs claim**
    /// (`Keystore.previousRoots(root)` / `isKnownRoot` are the source of
    /// truth): `Some(valid_until)` once `root` was superseded.
    pub fn keystore_root_valid_until(&self, root: Field) -> Option<u64> {
        self.events.iter().rev().find_map(|e| match &e.event {
            Event::KeystoreRootSuperseded {
                old_root,
                valid_until,
                ..
            } if *old_root == root => Some(*valid_until),
            _ => None,
        })
    }

    /// The latest viewing key an account registered, `None` if it never set
    /// one or disabled it (zero) — **as the logs claim**, unverified. Before
    /// encrypting a note to someone, read the key on-chain through a
    /// verifying provider (`Syncer::viewing_key`): a swapped key sends the
    /// note's secret to whoever holds it.
    pub fn viewing_key(&self, account: Address) -> Option<[u8; 32]> {
        self.events
            .iter()
            .rev()
            .find_map(|e| match &e.event {
                Event::ViewingKeySet {
                    account: a,
                    viewing_key,
                } if *a == account => Some(*viewing_key),
                _ => None,
            })
            .filter(|k| *k != [0; 32])
    }
}

/// `leaves` (inserted at `start`) must be `tree`'s leaves there.
fn check_held(tree: &StateTree, leaves: &[Field], start: u64) -> Result<()> {
    let held = usize::try_from(start)
        .ok()
        .and_then(|s| tree.tree().leaves().get(s..s.checked_add(leaves.len())?));
    match held {
        Some(held) if held == leaves => Ok(()),
        Some(_) => Err(Error::Chain(format!(
            "LeavesInserted at index {start} conflicts with the state tree's leaves \
             (reorg or forged logs: truncate, re-scan and rebuild)"
        ))),
        None => Err(Error::Chain(format!(
            "LeavesInserted at index {start} (+{}) is past the state tree's {} leaves \
             (apply_state first)",
            leaves.len(),
            tree.size()
        ))),
    }
}

fn same_tx(a: &LogMeta, b: &LogMeta) -> bool {
    a.tx_hash == b.tx_hash && a.position.block == b.position.block
}

fn unmatched(e: &ChainEvent) -> Error {
    Error::Chain(format!(
        "LeavesInserted at {} has no Deposited / Transacted / Ragequit after it in its \
         transaction (incomplete logs)",
        at(&e.meta)
    ))
}

fn at(meta: &LogMeta) -> String {
    format!(
        "block {} log {}",
        meta.position.block, meta.position.log_index
    )
}
