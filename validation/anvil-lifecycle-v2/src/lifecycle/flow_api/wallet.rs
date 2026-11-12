//! A minimal Kao wallet built only from `v2::flow`: keys derived the R-a way, note records kept
//! from verified scans (`notes::{merge_discovered, apply_activity, refresh_statuses}`), and a
//! pending-operation journal (`journal::{check_new_op, reconcile, locked}`).
//!
//! It holds exactly what a wallet persists (keys, records, journal); every fact it acts on comes
//! from a [`Synced`] scan (trees anchored with `Syncer::verify_trees`) and a root-verified
//! `AssociationSet`.

use std::collections::{BTreeMap, HashSet};

use alloy::primitives::Address as AlloyAddress;
use anyhow::{anyhow, ensure, Context, Result};
use privacy_pools::v2::flow::asp::AssociationSet;
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::notes::{self, Balance};
use privacy_pools::v2::flow::{account, NoteRecord, NoteStatus};
use privacy_pools::v2::{discover, Keys, SpendNote};
use privacy_pools::{Address, Field};

use super::check;
use crate::actors::Actor;
use crate::lifecycle::Synced;

/// One account's wallet state.
pub struct Wallet {
    pub actor: Actor,
    pub keys: Keys,
    pub records: Vec<NoteRecord>,
    pub journal: Vec<PendingOp>,
}

impl Wallet {
    /// Derive the account's keys as Kao does before the first registration: ask the signer
    /// twice, refuse unless `account::check_signature_reproducible` accepts both signatures (R-a),
    /// then `Keys::from_signature` at revocable-key index 0. Also checks the R-a refusals: a
    /// signature for another account and a non-reproducible pair.
    pub fn derive(actor: Actor) -> Result<Self> {
        let (first, second) = actor.secret_derivation_signatures()?;
        account::check_signature_reproducible(&first, &second, actor.addr()).map_err(|e| {
            anyhow!(
                "{}: R-a check refused a deterministic signer: {e}",
                actor.name
            )
        })?;
        check!(
            account::check_signature_reproducible(&first, &second, Address::ZERO).is_err(),
            "{}: R-a accepted a signature for another account",
            actor.name
        );
        let mut other = second;
        other[63] ^= 1; // a different (still well-formed) s
        check!(
            account::check_signature_reproducible(&first, &other, actor.addr()).is_err(),
            "{}: R-a accepted two different signatures",
            actor.name
        );
        let keys = Keys::from_signature(&first, actor.addr(), 0)?;
        check!(
            keys == actor.v2_keys()?,
            "{}: flow-derived keys differ from the harness actor's",
            actor.name
        );
        Ok(Self {
            actor,
            keys,
            records: Vec::new(),
            journal: Vec::new(),
        })
    }

    /// The owner address (crate form).
    pub fn owner(&self) -> Address {
        self.actor.addr()
    }

    /// The EOA (alloy form).
    pub fn address(&self) -> AlloyAddress {
        self.actor.address()
    }

    /// Apply a verified scan: `discover` the account's notes, `merge_discovered`,
    /// `apply_activity`, `refresh_statuses` with `set` (None = the ASP set is unavailable) and
    /// `finalized`; then require every record to be anchored in the verified state tree
    /// (`notes::is_anchored`). Returns how many records were added.
    pub fn scan(
        &mut self,
        s: &Synced,
        set: Option<&AssociationSet>,
        finalized: Option<u64>,
    ) -> Result<usize> {
        let found = discover(&self.keys, self.owner(), &s.logs, &s.activity)?;
        let added = notes::merge_discovered(&mut self.records, &found);
        notes::apply_activity(&mut self.records, &s.activity);
        notes::refresh_statuses(&mut self.records, set, finalized);
        for r in &self.records {
            check!(
                notes::is_anchored(r, &s.state)?,
                "{}: record {} is not anchored in the verified state tree",
                self.actor.name,
                r.commitment.to_decimal()
            );
        }
        Ok(added)
    }

    /// The commitments the journal locks (`journal::locked`).
    pub fn locked(&self) -> HashSet<Field> {
        journal::locked(&self.journal, &self.records)
    }

    /// `notes::spendable` of `token` against `set`, minus the journal's locks.
    pub fn spendable(&self, set: &AssociationSet, token: Address) -> Vec<SpendNote> {
        notes::spendable(&self.records, set, token, &self.locked())
    }

    /// `notes::balances` with the journal's locks.
    pub fn balances(&self) -> BTreeMap<Address, Balance> {
        notes::balances(&self.records, &self.locked())
    }

    /// The record of `commitment`.
    pub fn record(&self, commitment: Field) -> Result<&NoteRecord> {
        self.records
            .iter()
            .find(|r| r.commitment == commitment)
            .with_context(|| {
                format!(
                    "{}: no record of commitment {}",
                    self.actor.name,
                    commitment.to_decimal()
                )
            })
    }

    /// The record of `commitment`, mutably.
    pub fn record_mut(&mut self, commitment: Field) -> Result<&mut NoteRecord> {
        let name = self.actor.name;
        self.records
            .iter_mut()
            .find(|r| r.commitment == commitment)
            .with_context(|| {
                format!(
                    "{name}: no record of commitment {}",
                    commitment.to_decimal()
                )
            })
    }

    /// The status of `commitment`'s record.
    pub fn status(&self, commitment: Field) -> Result<NoteStatus> {
        Ok(self.record(commitment)?.status)
    }

    /// Persist `op` before broadcasting: `journal::check_new_op` against the ops in flight, a
    /// JSON round trip (`to_json` / `from_json`, the persisted form), then append.
    pub fn begin(&mut self, op: PendingOp) -> Result<()> {
        journal::check_new_op(&op, &self.journal)
            .map_err(|e| anyhow!("{}: journal refused {op:?}: {e}", self.actor.name))?;
        let back = PendingOp::from_json(&op.to_json())
            .map_err(|e| anyhow!("pending op JSON round trip: {e}"))?;
        check!(back == op, "pending op JSON round trip changed it");
        self.journal.push(op);
        Ok(())
    }

    /// `journal::reconcile` every pending op against `s`; ops that landed (or rotated) leave the
    /// journal. Returns every outcome, in journal order.
    pub fn reconcile(&mut self, s: &Synced) -> Vec<(PendingOp, OpOutcome)> {
        let outcomes: Vec<(PendingOp, OpOutcome)> = self
            .journal
            .iter()
            .map(|op| (op.clone(), journal::reconcile(op, &s.activity, &s.keystore)))
            .collect();
        self.journal.retain(|op| {
            !matches!(
                journal::reconcile(op, &s.activity, &s.keystore),
                OpOutcome::Landed { .. } | OpOutcome::Rotated { .. }
            )
        });
        outcomes
    }

    /// Reconcile, and require `op`'s outcome to be `Landed` in transaction `tx_hash`; returns the
    /// landing block.
    pub fn expect_landed(&mut self, s: &Synced, op: &PendingOp, tx_hash: [u8; 32]) -> Result<u64> {
        let outcomes = self.reconcile(s);
        let (_, outcome) = outcomes
            .iter()
            .find(|(o, _)| o == op)
            .ok_or_else(|| anyhow!("{}: op not in the journal", self.actor.name))?;
        match outcome {
            OpOutcome::Landed { at } => {
                check!(
                    at.tx_hash == tx_hash,
                    "reconcile: landed in another transaction"
                );
                check!(
                    !self.journal.contains(op),
                    "a landed op stayed in the journal"
                );
                Ok(at.position.block)
            }
            other => Err(anyhow!("reconcile: expected Landed, got {other:?}")),
        }
    }

    /// The records of `token` with value > 0 that are not spent (cross-checked on-chain by the
    /// caller).
    pub fn live(&self, token: Address) -> Vec<&NoteRecord> {
        self.records
            .iter()
            .filter(|r| r.note.token == token && r.spent.is_none() && r.note.value > 0)
            .collect()
    }

    /// Require `notes::spendable` (no locks) to return exactly `expected` commitments.
    pub fn expect_spendable(
        &self,
        set: &AssociationSet,
        token: Address,
        expected: &[Field],
    ) -> Result<()> {
        let got: Vec<Field> = self
            .spendable(set, token)
            .iter()
            .map(|s| s.note.commitment())
            .collect::<privacy_pools::Result<_>>()?;
        let mut a = got.clone();
        let mut b = expected.to_vec();
        a.sort_by_key(Field::to_bytes_be);
        b.sort_by_key(Field::to_bytes_be);
        ensure!(
            a == b,
            "{}: spendable {:?}, expected {:?}",
            self.actor.name,
            got.iter().map(|f| f.to_decimal()).collect::<Vec<_>>(),
            expected.iter().map(|f| f.to_decimal()).collect::<Vec<_>>()
        );
        super::count();
        Ok(())
    }
}
