//! The v2 state and keystore trees, rebuilt from their contract events.
//!
//! Both are canonical LeanIMTs (verified against every root of the Sepolia v9
//! deployment). Each event carries the post-operation root, so applying one
//! checks the index and the root and fails loudly on any mismatch — logs from
//! an untrusted source cannot silently corrupt a tree. A rejected keystore
//! event leaves the keystore tree unchanged (it is put back, without copying
//! the tree per event); after a state-tree error the state tree is no longer
//! usable: discard it and rescan. Anchor the final roots on-chain
//! with the `onchain` syncer's root checks.
//!
//! - **State tree** (`PoolVault`): every deposit, transact and ragequit emits one
//!   `LeavesInserted(newLeaves, root, startIndex)`; `startIndex` is the size
//!   before the insert (0-based). Leaves are commitment and nullifier leaves.
//! - **Keystore tree** (`Keystore`): `LeafInserted(leaf, root, index)` registers
//!   an account; `LeafUpdated(leaf, root, index)` rotates its revocable key in
//!   place.

use crate::error::{Error, Result};
use crate::field::Field;
use crate::tree::{LeanImt, MerkleProof};

/// The pool's state tree (commitment + nullifier leaves).
#[derive(Clone, Debug, Default)]
pub struct StateTree {
    tree: LeanImt,
}

impl StateTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply a `LeavesInserted(leaves, root, start_index)` event.
    pub fn apply_leaves_inserted(
        &mut self,
        leaves: &[Field],
        root: Field,
        start_index: u64,
    ) -> Result<()> {
        if start_index != self.size() as u64 {
            return Err(Error::Chain(format!(
                "state tree: LeavesInserted at index {start_index}, but the tree has {} leaves \
                 (missing or duplicated logs)",
                self.size()
            )));
        }
        self.tree.insert_many(leaves)?;
        check_root(&self.tree, root, "state")
    }

    pub fn size(&self) -> usize {
        self.tree.size()
    }

    /// The current root (`None` while empty).
    pub fn root(&self) -> Option<Field> {
        self.tree.root()
    }

    /// The underlying LeanIMT (for building circuit inputs).
    pub fn tree(&self) -> &LeanImt {
        &self.tree
    }

    /// Position of the first occurrence of `leaf`.
    pub fn position(&self, leaf: Field) -> Option<usize> {
        self.tree.leaves().iter().position(|&l| l == leaf)
    }

    /// A membership proof of `leaf`, if present.
    pub fn proof(&self, leaf: Field) -> Result<Option<MerkleProof>> {
        self.position(leaf)
            .map(|i| self.tree.generate_proof(i))
            .transpose()
    }
}

/// The keystore tree (one leaf per registered account).
#[derive(Clone, Debug, Default)]
pub struct KeystoreTree {
    tree: LeanImt,
}

impl KeystoreTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply a `LeafInserted(leaf, root, index)` event (a registration).
    pub fn apply_leaf_inserted(&mut self, leaf: Field, root: Field, index: u64) -> Result<()> {
        if index != self.size() as u64 {
            return Err(Error::Chain(format!(
                "keystore tree: LeafInserted at index {index}, but the tree has {} leaves",
                self.size()
            )));
        }
        // Apply in place (a copy per event makes a rebuild quadratic) and put
        // the tree back if the event is rejected: without its last leaf it is
        // exactly the tree before the insert.
        let applied = self
            .tree
            .insert(leaf)
            .and_then(|()| check_root(&self.tree, root, "keystore"));
        if applied.is_err() {
            let before = &self.tree.leaves()[..index as usize];
            self.tree = LeanImt::from_leaves(before)?;
        }
        applied
    }

    /// Apply a `LeafUpdated(leaf, root, index)` event (a key rotation).
    pub fn apply_leaf_updated(&mut self, leaf: Field, root: Field, index: u64) -> Result<()> {
        let position = usize::try_from(index)
            .ok()
            .filter(|&i| i < self.size())
            .ok_or_else(|| {
                Error::Chain(format!(
                    "keystore tree: LeafUpdated at index {index}, but the tree has {} leaves",
                    self.size()
                ))
            })?;
        // In place, as above; writing the old leaf back restores every node
        // on its path.
        let old = self.tree.leaves()[position];
        let applied = self
            .tree
            .update(position, leaf)
            .and_then(|()| check_root(&self.tree, root, "keystore"));
        if applied.is_err() {
            self.tree.update(position, old)?;
        }
        applied
    }

    pub fn size(&self) -> usize {
        self.tree.size()
    }

    /// The current root (`None` while empty).
    pub fn root(&self) -> Option<Field> {
        self.tree.root()
    }

    /// The underlying LeanIMT (for building circuit inputs).
    pub fn tree(&self) -> &LeanImt {
        &self.tree
    }

    /// Position of `leaf` (an account's leaf appears at most once).
    pub fn position(&self, leaf: Field) -> Option<usize> {
        self.tree.leaves().iter().position(|&l| l == leaf)
    }

    /// The tree as it will be once `leaf` is registered (`registerAndRelay`
    /// proves against this predicted root). `max_size` is
    /// `Keystore.maxKeystoreTreeSize()`; the circuit caps it at
    /// 2^[`KEYSTORE_MAX_DEPTH`](super::KEYSTORE_MAX_DEPTH) too. Fails if the
    /// leaf is already present or the tree is full. The prediction holds only
    /// while no other keystore leaf changes before inclusion.
    pub fn with_pending_registration(&self, leaf: Field, max_size: u64) -> Result<LeanImt> {
        if self.position(leaf).is_some() {
            return Err(Error::Input("keystore leaf is already registered".into()));
        }
        let cap = keystore_capacity(max_size);
        if self.size() as u64 + 1 > cap {
            return Err(Error::Input(format!(
                "keystore tree is full ({} of {cap} leaves)",
                self.size()
            )));
        }
        let mut tree = self.tree.clone();
        tree.insert(leaf)?;
        Ok(tree)
    }
}

/// How many accounts the keystore can hold: `Keystore.maxKeystoreTreeSize()`,
/// capped at 2^[`KEYSTORE_MAX_DEPTH`](super::KEYSTORE_MAX_DEPTH) leaves (the
/// deepest tree the circuits can prove membership in). The single source of
/// this rule for every capacity check.
pub fn keystore_capacity(max_keystore_tree_size: u64) -> u64 {
    max_keystore_tree_size.min(1 << super::KEYSTORE_MAX_DEPTH)
}

/// The ASP association set from leaves served off-chain (HTTP or IPFS),
/// accepted only if their LeanIMT root — in served order, never re-sorted —
/// equals the on-chain `ASPRegistry.latestASPRoot()`.
pub fn association_set(leaves: &[Field], onchain_root: Field) -> Result<LeanImt> {
    if leaves.len() > 1 << super::ASP_MAX_DEPTH {
        return Err(Error::Input(format!(
            "{} association-set leaves exceed the circuit's 2^{}",
            leaves.len(),
            super::ASP_MAX_DEPTH
        )));
    }
    let tree = LeanImt::from_leaves(leaves)?;
    check_root(&tree, onchain_root, "association set")?;
    Ok(tree)
}

fn check_root(tree: &LeanImt, expected: Field, what: &str) -> Result<()> {
    match tree.root() {
        Some(root) if root == expected => Ok(()),
        got => Err(Error::Chain(format!(
            "{what} tree root mismatch: rebuilt {}, expected {}",
            got.map(|r| r.to_decimal()).unwrap_or_else(|| "none".into()),
            expected.to_decimal()
        ))),
    }
}
