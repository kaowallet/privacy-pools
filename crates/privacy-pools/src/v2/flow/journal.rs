//! Pending operations persisted before broadcast, and their reconciliation
//! against verified chain facts.
//!
//! A wallet that broadcasts and then crashes, loses its connection or hears
//! nothing back must not guess. The rule:
//!
//! 1. Before broadcasting (or handing a relayer a request), persist a
//!    [`PendingOp`] — built with its constructor from what the flow produced
//!    ([`PendingOp::deposit`], [`PendingOp::transact`],
//!    [`PendingOp::rotation`], [`PendingOp::ragequit`]), never by hand: an
//!    entry that does not describe the transaction reconciles as `NotSeen`
//!    or a `Conflict` forever — next to everything needed to resend it
//!    unchanged — the
//!    signed tx or relayer body, and the secrets the chain cannot give back
//!    (a deposit's `depositSecret`, out-of-band recipient note secrets). Check
//!    it against the operations already in flight first ([`check_new_op`]):
//!    one note must never be in two operations (transact vs transact, transact
//!    vs ragequit: whichever lands second reverts `NullifierAlreadySpent`).
//! 2. While it is pending, its notes are [`locked`]: not spendable, not
//!    offered for ragequit.
//! 3. After every verified sync, [`reconcile`] it against the anchored
//!    [`StateActivity`] and the verified [`KeystoreTree`]:
//!    - [`OpOutcome::Landed`] / [`OpOutcome::Rotated`]: done; drop the entry
//!      once the block is final (keep it, and the lock, until then) and, for
//!      an operation that created notes for this wallet (a deposit, a
//!      transact's change), once those notes are in its records — `discover`
//!      depends on `Note` logs, which a log source can corrupt or, for a
//!      transact, drop without failing any check, so a note it does not
//!      return must be recorded from this entry, not lost with it;
//!    - [`OpOutcome::NotSeen`]: rebroadcast the **same** transaction — never
//!      re-prepare a deposit (new secrets would make a second deposit) — after
//!      checking a transact's roots (`Syncer::check_proof_roots`) or a
//!      ragequit's keystore root (`Syncer::check_keystore_root`); if they
//!      went stale, re-plan with the same inputs and fresh output secrets;
//!    - [`OpOutcome::Conflict`]: the operation can never land as recorded
//!      (its notes went elsewhere): stop resending and resolve (rescan,
//!      `account::keystore_status`, user).
//!
//! A resend that reverts `CommitmentAlreadyUsed` / `NullifierAlreadySpent` /
//! `LeafDoesNotExist` ([`Revert::may_have_landed`](super::gates::Revert::may_have_landed))
//! means "reconcile", not "failed": the pool checks output commitments before
//! nullifiers, so a resend of a landed transact hits the former. A resend of
//! a landed **deposit** can revert earlier, in the Entrypoint's payment check:
//! `InvalidETHAmount` (native, sent at a stale cost) or `TransferFromFailed`
//! (ERC-20, the original consumed its exact allowance) — ask
//! [`Revert::may_have_landed_for`](super::gates::Revert::may_have_landed_for)
//! with the op, and reconcile before refreshing the cost or re-approving.
//!
//! Everything here is pure and uses only verified facts: `activity` from
//! `ChainLogs::state_activity` over a state tree anchored with
//! `Syncer::verify_trees`, and the keystore tree anchored the same way.
//! Receipts, relayer answers and revert data are hints that say *when* to
//! reconcile, never *what* happened.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};

use super::deposit::PreparedDeposit;
use super::ragequit::PreparedRagequit;
use super::transact::TransactPlan;
use super::{FlowError, FlowResult, NoteRecord};
use crate::context::Address;
use crate::field::Field;
use crate::v2::{InsertKind, Insertion, Keys, KeystoreTree, LogMeta, StateActivity};

/// An operation broadcast (or about to be) whose outcome is not yet known.
/// Persist it **before** broadcasting; [`to_json`](Self::to_json) gives a
/// stable encoding. Build it with [`deposit`](Self::deposit),
/// [`transact`](Self::transact), [`rotation`](Self::rotation) or
/// [`ragequit`](Self::ragequit) from the prepared operation: they fill every
/// field from it, in the order [`reconcile`] expects.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PendingOp {
    /// `Entrypoint.deposit` of the note with output `commitment`. Deposits
    /// are idempotent by commitment: a resend of a landed one never deposits
    /// twice — it reverts `CommitmentAlreadyUsed`, or earlier, in the
    /// Entrypoint, `InvalidETHAmount` (native, at a stale cost) or
    /// `TransferFromFailed` (ERC-20, the exact allowance spent by the
    /// original): all three mean "reconcile"
    /// ([`Revert::may_have_landed_for`](super::gates::Revert::may_have_landed_for)).
    /// Persist the whole `PreparedDeposit` with it (its `depositSecret` is not
    /// discoverable).
    Deposit {
        commitment: Field,
        /// The hash of the transaction as first broadcast, if known
        /// (informational: a replacement with higher fees lands under
        /// another hash and still counts).
        tx_hash: Option<[u8; 32]>,
    },
    /// `PoolVault.transact` (self-submitted or relayed): the input
    /// nullifiers and the planned output commitments, both in circuit order.
    Transact {
        nullifiers: Vec<Field>,
        commitments: Vec<Field>,
        /// The broadcast transaction's hash, if known (a relayer's answer).
        tx_hash: Option<[u8; 32]>,
    },
    /// `Keystore.updateAuthPolicy` from revocable-key index `from_index` to
    /// `to_index`, replacing the account's keystore leaf `old_leaf` with
    /// `new_leaf` (`Keys::keystore_leaf` before and after).
    ///
    /// A pending rotation locks no note: proofs built with the old key stay
    /// valid against the pre-rotation root for `keystoreRootLiveness` after
    /// it lands. Switch the wallet's keys only once it reconciles as
    /// [`OpOutcome::Rotated`].
    Rotation {
        from_index: u64,
        to_index: u64,
        old_leaf: Field,
        new_leaf: Field,
    },
    /// `PoolVault.ragequit` of the note with `commitment` and `nullifier`.
    Ragequit { commitment: Field, nullifier: Field },
}

/// What verified chain facts say about a [`PendingOp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpOutcome {
    /// A deposit, transact or ragequit landed, in the transaction whose
    /// `Deposited` / `Transacted` / `Ragequit` log is `at` (compare
    /// `at.position.block` with the finalized block before dropping the entry).
    Landed { at: LogMeta },
    /// A rotation landed: the new leaf is at `position` of the verified
    /// keystore tree. It is as final as the head that tree was verified at
    /// (a reorg can undo it; `account::keystore_status` re-derives the
    /// index from the tree either way).
    Rotated { position: usize },
    /// Nothing the operation would change is in the facts given: it has not
    /// landed (yet), or `activity` does not cover its block.
    NotSeen,
    /// The facts contradict the operation (its inputs were spent by another
    /// transaction, its outputs already exist, the account's leaf moved
    /// elsewhere, ...): it can never land as recorded. The message says what.
    Conflict(String),
}

impl PendingOp {
    /// The deposit `prepared` makes (its commitment), broadcast as `tx_hash`
    /// if known.
    pub fn deposit(prepared: &PreparedDeposit, tx_hash: Option<[u8; 32]>) -> FlowResult<Self> {
        Ok(PendingOp::Deposit {
            commitment: prepared.commitment()?,
            tx_hash,
        })
    }

    /// The transact `plan` makes with `keys` (the spending account's, at any
    /// revocable-key index: nullifiers depend only on the nullifying key):
    /// every input's nullifier and every planned output commitment, change
    /// and recipient alike, in circuit order — exactly what its `Transacted`
    /// log will carry. `tx_hash` as known (a relayer's answer).
    pub fn transact(
        plan: &TransactPlan,
        keys: &Keys,
        tx_hash: Option<[u8; 32]>,
    ) -> FlowResult<Self> {
        Ok(PendingOp::Transact {
            nullifiers: plan.nullifiers(keys.nullifying_key())?,
            commitments: plan.commitments()?,
            tx_hash,
        })
    }

    /// The rotation of `owner`'s keystore leaf from `keys` to `next` (what
    /// `account::rotation_tx(keys, owner, ..)` returns alongside its
    /// transaction): `keys`'s index and leaf before, `next`'s after.
    /// [`FlowError::Invalid`] unless `next` is the same account's keys
    /// (nullifying key) at another revocable-key index.
    pub fn rotation(keys: &Keys, next: &Keys, owner: Address) -> FlowResult<Self> {
        if next.nullifying_key() != keys.nullifying_key() {
            return Err(invalid(
                "a rotation keeps the nullifying key: `next` is another account's keys",
            ));
        }
        if next.revocable_key_index() == keys.revocable_key_index() {
            return Err(invalid(
                "a rotation moves to another revocable-key index: `next` is at the same one",
            ));
        }
        Ok(PendingOp::Rotation {
            from_index: keys.revocable_key_index(),
            to_index: next.revocable_key_index(),
            old_leaf: keys.keystore_leaf(owner)?,
            new_leaf: next.keystore_leaf(owner)?,
        })
    }

    /// The exit `prepared` makes (its commitment and nullifier).
    pub fn ragequit(prepared: &PreparedRagequit) -> Self {
        PendingOp::Ragequit {
            commitment: prepared.commitment,
            nullifier: prepared.nullifier,
        }
    }

    /// The nullifiers this operation spends (a transact's inputs, a
    /// ragequit's note); empty for a deposit or rotation.
    pub fn nullifiers(&self) -> &[Field] {
        match self {
            PendingOp::Transact { nullifiers, .. } => nullifiers,
            PendingOp::Ragequit { nullifier, .. } => std::slice::from_ref(nullifier),
            PendingOp::Deposit { .. } | PendingOp::Rotation { .. } => &[],
        }
    }

    /// The commitments this operation inserts (a deposit's note, a
    /// transact's outputs); empty for a ragequit or rotation.
    pub fn commitments(&self) -> &[Field] {
        match self {
            PendingOp::Deposit { commitment, .. } => std::slice::from_ref(commitment),
            PendingOp::Transact { commitments, .. } => commitments,
            PendingOp::Ragequit { .. } | PendingOp::Rotation { .. } => &[],
        }
    }

    /// The shape problems that would make the operation revert on-chain no
    /// matter what: a transact with no input or no output, a repeated
    /// nullifier or commitment (the pool checks each in turn, so the second
    /// occurrence reverts), a rotation to the leaf it starts from.
    fn invalid(&self) -> Option<String> {
        if let PendingOp::Transact {
            nullifiers,
            commitments,
            ..
        } = self
        {
            if nullifiers.is_empty() || commitments.is_empty() {
                return Some(format!(
                    "a transact spends at least one note and creates at least one commitment \
                     ({} nullifiers, {} commitments)",
                    nullifiers.len(),
                    commitments.len()
                ));
            }
            if let Some(f) = first_duplicate(nullifiers) {
                return Some(format!("nullifier {} is listed twice", f.to_decimal()));
            }
            if let Some(f) = first_duplicate(commitments) {
                return Some(format!("commitment {} is listed twice", f.to_decimal()));
            }
        }
        if let PendingOp::Rotation {
            old_leaf, new_leaf, ..
        } = self
        {
            if old_leaf == new_leaf {
                return Some("a rotation to the same keystore leaf (LeafAlreadyExists)".into());
            }
        }
        None
    }

    /// The stable JSON form, for persisting the journal: field elements as
    /// canonical decimal strings, the tx hash as `0x`-hex or `null`.
    ///
    /// ```json
    /// {"op": "deposit",  "commitment": "…", "tx_hash": "0x…" | null}
    /// {"op": "transact", "nullifiers": ["…"], "commitments": ["…"], "tx_hash": …}
    /// {"op": "rotation", "from_index": 3, "to_index": 4, "old_leaf": "…", "new_leaf": "…"}
    /// {"op": "ragequit", "commitment": "…", "nullifier": "…"}
    /// ```
    pub fn to_json(&self) -> Value {
        let dec = |f: &Field| Value::String(f.to_decimal());
        let decs = |fs: &[Field]| Value::Array(fs.iter().map(dec).collect());
        let hash = |h: &Option<[u8; 32]>| match h {
            Some(h) => Value::String(format!("0x{}", hex::encode(h))),
            None => Value::Null,
        };
        match self {
            PendingOp::Deposit {
                commitment,
                tx_hash,
            } => json!({"op": "deposit", "commitment": dec(commitment), "tx_hash": hash(tx_hash)}),
            PendingOp::Transact {
                nullifiers,
                commitments,
                tx_hash,
            } => json!({
                "op": "transact",
                "nullifiers": decs(nullifiers),
                "commitments": decs(commitments),
                "tx_hash": hash(tx_hash),
            }),
            PendingOp::Rotation {
                from_index,
                to_index,
                old_leaf,
                new_leaf,
            } => json!({
                "op": "rotation",
                "from_index": from_index,
                "to_index": to_index,
                "old_leaf": dec(old_leaf),
                "new_leaf": dec(new_leaf),
            }),
            PendingOp::Ragequit {
                commitment,
                nullifier,
            } => {
                json!({"op": "ragequit", "commitment": dec(commitment), "nullifier": dec(nullifier)})
            }
        }
    }

    /// Parse [`to_json`](Self::to_json)'s form, strictly: exactly the listed
    /// keys, canonical decimals below the field modulus (no sign, spaces,
    /// leading zeros or hex), 32-byte lowercase-or-mixed `0x` hashes, `u64`
    /// indices. A journal that does not parse is corrupt; never guess.
    pub fn from_json(value: &Value) -> FlowResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| invalid("pending op is not a JSON object"))?;
        let op = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("pending op has no \"op\" string"))?;
        let keys: &[&str] = match op {
            "deposit" => &["op", "commitment", "tx_hash"],
            "transact" => &["op", "nullifiers", "commitments", "tx_hash"],
            "rotation" => &["op", "from_index", "to_index", "old_leaf", "new_leaf"],
            "ragequit" => &["op", "commitment", "nullifier"],
            other => return Err(invalid(format!("unknown pending op {other:?}"))),
        };
        expect_keys(obj, keys)?;
        Ok(match op {
            "deposit" => PendingOp::Deposit {
                commitment: field(obj, "commitment")?,
                tx_hash: tx_hash(obj)?,
            },
            "transact" => PendingOp::Transact {
                nullifiers: fields(obj, "nullifiers")?,
                commitments: fields(obj, "commitments")?,
                tx_hash: tx_hash(obj)?,
            },
            "rotation" => PendingOp::Rotation {
                from_index: index(obj, "from_index")?,
                to_index: index(obj, "to_index")?,
                old_leaf: field(obj, "old_leaf")?,
                new_leaf: field(obj, "new_leaf")?,
            },
            _ => PendingOp::Ragequit {
                commitment: field(obj, "commitment")?,
                nullifier: field(obj, "nullifier")?,
            },
        })
    }
}

/// Where `op` stands according to verified facts: `activity` (the state
/// activity of an anchored sync, covering at least every block since the
/// operation was broadcast — a full-history activity works too) and
/// `keystore` (the verified keystore tree at the same head).
///
/// - **Deposit**: landed iff its commitment was inserted by a deposit; a
///   commitment inserted by a transact is a conflict.
/// - **Transact**: landed iff every nullifier and every planned commitment
///   was inserted by **one** transact, laid out exactly as the circuit
///   orders them (`[c_1..c_M, n_1..n_N]` at consecutive leaves) and nothing
///   else. Any input spent by another transaction or a ragequit, or an
///   output commitment that exists without our spend, is a conflict.
/// - **Ragequit**: landed iff its nullifier was spent by a ragequit; spent by
///   a transact is a conflict.
/// - **Rotation**: rotated iff the new leaf is in the tree; not seen while
///   the old leaf still is; a conflict when neither is (another rotation
///   moved the account's leaf: resolve with `account::keystore_status`).
pub fn reconcile(op: &PendingOp, activity: &StateActivity, keystore: &KeystoreTree) -> OpOutcome {
    if let Some(why) = op.invalid() {
        return OpOutcome::Conflict(format!("invalid pending op: {why}"));
    }
    match op {
        PendingOp::Deposit { commitment, .. } => match activity.commitments.get(commitment) {
            None => OpOutcome::NotSeen,
            Some(ins) if ins.kind == InsertKind::Deposit => OpOutcome::Landed { at: ins.meta },
            Some(ins) => OpOutcome::Conflict(format!(
                "commitment {} was inserted by a {:?} at block {}, not by this deposit",
                commitment.to_decimal(),
                ins.kind,
                ins.meta.position.block
            )),
        },
        PendingOp::Ragequit { nullifier, .. } => match activity.nullifiers.get(nullifier) {
            None => OpOutcome::NotSeen,
            Some(ins) if ins.kind == InsertKind::Ragequit => OpOutcome::Landed { at: ins.meta },
            Some(ins) => OpOutcome::Conflict(format!(
                "the note was spent by a {:?} at block {} (nullifier {}), not exited",
                ins.kind,
                ins.meta.position.block,
                nullifier.to_decimal()
            )),
        },
        PendingOp::Transact {
            nullifiers,
            commitments,
            ..
        } => reconcile_transact(nullifiers, commitments, activity),
        PendingOp::Rotation {
            old_leaf, new_leaf, ..
        } => match (keystore.position(*new_leaf), keystore.position(*old_leaf)) {
            (Some(position), _) => OpOutcome::Rotated { position },
            (None, Some(_)) => OpOutcome::NotSeen,
            (None, None) => OpOutcome::Conflict(
                "neither the old nor the new keystore leaf is in the verified tree: the \
                 account's leaf changed some other way (another rotation?); resolve with \
                 account::keystore_status"
                    .into(),
            ),
        },
    }
}

fn reconcile_transact(
    nullifiers: &[Field],
    commitments: &[Field],
    activity: &StateActivity,
) -> OpOutcome {
    let spent: Vec<Option<&Insertion>> = nullifiers
        .iter()
        .map(|n| activity.nullifiers.get(n))
        .collect();
    let created: Vec<Option<&Insertion>> = commitments
        .iter()
        .map(|c| activity.commitments.get(c))
        .collect();
    if spent.iter().chain(&created).all(Option::is_none) {
        return OpOutcome::NotSeen;
    }
    if let Some((n, ins)) = nullifiers
        .iter()
        .zip(&spent)
        .find_map(|(n, s)| s.filter(|i| i.kind == InsertKind::Ragequit).map(|i| (n, i)))
    {
        return OpOutcome::Conflict(format!(
            "input nullifier {} was spent by a ragequit at block {}",
            n.to_decimal(),
            ins.meta.position.block
        ));
    }
    // An output exists but no input is spent: the pool checks commitments
    // first, so this transact reverts `CommitmentAlreadyUsed` forever.
    let Some(at) = spent.iter().flatten().next().map(|i| i.meta) else {
        return OpOutcome::Conflict(
            "an output commitment already exists while no input is spent: this transact \
             can never land (re-plan with fresh output secrets)"
                .into(),
        );
    };
    // The transaction that spent the first input must have spent all of
    // them and created every planned output.
    let ours = |i: &Option<&Insertion>| {
        i.is_some_and(|i| {
            i.kind == InsertKind::Transact
                && i.meta.position == at.position
                && i.meta.tx_hash == at.tx_hash
        })
    };
    if !spent.iter().all(ours) {
        return OpOutcome::Conflict(if spent.iter().any(Option::is_none) {
            "some inputs are spent and others are not: the inputs went to different \
             transactions (an earlier attempt or another device)"
                .into()
        } else {
            "the inputs were spent by more than one transaction".into()
        });
    }
    if !created.iter().all(ours) {
        return OpOutcome::Conflict(
            "the inputs were spent by a transaction that did not create these outputs \
             (an earlier attempt or another device)"
                .into(),
        );
    }
    // Exact layout: commitments first, then nullifiers, at consecutive leaves,
    // and no other leaf in that transaction.
    let m = commitments.len() as u64;
    let start = created
        .first()
        .and_then(|c| c.map(|c| c.leaf_index))
        .unwrap_or_default();
    let laid_out = created
        .iter()
        .zip(0u64..)
        .all(|(c, i)| c.is_some_and(|c| c.leaf_index == start + i))
        && spent
            .iter()
            .zip(0u64..)
            .all(|(n, j)| n.is_some_and(|n| n.leaf_index == start + m + j));
    let in_tx = activity
        .commitments
        .values()
        .chain(activity.nullifiers.values())
        .filter(|i| i.meta.position == at.position && i.meta.tx_hash == at.tx_hash)
        .count();
    if !laid_out || in_tx != nullifiers.len() + commitments.len() {
        return OpOutcome::Conflict(format!(
            "the transact at block {} spent these inputs and created these outputs, but not \
             as recorded ({in_tx} leaves, expected {} in circuit order): the journal entry \
             does not describe that transaction",
            at.position.block,
            nullifiers.len() + commitments.len()
        ));
    }
    OpOutcome::Landed { at }
}

/// Commitments the journal locks: every input of a pending transact (its
/// nullifiers mapped back through `records`) and every pending ragequit's
/// note. Pass them to `notes::spendable` / `notes::balances` so a note in
/// flight is neither spent twice nor exited while being spent. A nullifier
/// with no record (not one of this wallet's notes) locks nothing; deposits
/// and rotations lock nothing.
pub fn locked(ops: &[PendingOp], records: &[NoteRecord]) -> HashSet<Field> {
    let by_nullifier: HashMap<Field, Field> = records
        .iter()
        .map(|r| (r.nullifier, r.commitment))
        .collect();
    let mut out = HashSet::new();
    for op in ops {
        match op {
            PendingOp::Transact { nullifiers, .. } => {
                out.extend(
                    nullifiers
                        .iter()
                        .filter_map(|n| by_nullifier.get(n))
                        .copied(),
                );
            }
            PendingOp::Ragequit { commitment, .. } => {
                out.insert(*commitment);
            }
            PendingOp::Deposit { .. } | PendingOp::Rotation { .. } => {}
        }
    }
    out
}

/// Whether `op` may join the journal next to `pending`: refuses
/// ([`FlowError::Invalid`]) an operation that would revert by construction
/// (a transact without inputs or outputs, a repeated nullifier or
/// commitment), one that spends a note another pending operation spends
/// (transact vs transact, transact vs ragequit: whichever lands second
/// reverts `NullifierAlreadySpent`), a second pending
/// operation inserting the same commitment, and a second rotation while one
/// is in flight. An identical operation already pending is also refused:
/// resend that one instead.
pub fn check_new_op(op: &PendingOp, pending: &[PendingOp]) -> FlowResult<()> {
    if let Some(why) = op.invalid() {
        return Err(invalid(format!("pending op would revert: {why}")));
    }
    let in_flight: HashSet<&Field> = pending.iter().flat_map(|p| p.nullifiers()).collect();
    if let Some(n) = op.nullifiers().iter().find(|n| in_flight.contains(n)) {
        return Err(invalid(format!(
            "the note with nullifier {} is already in an operation in flight: wait for it \
             to reconcile",
            n.to_decimal()
        )));
    }
    let created: HashSet<&Field> = pending.iter().flat_map(|p| p.commitments()).collect();
    if let Some(c) = op.commitments().iter().find(|c| created.contains(c)) {
        return Err(invalid(format!(
            "commitment {} is already in an operation in flight",
            c.to_decimal()
        )));
    }
    if matches!(op, PendingOp::Rotation { .. })
        && pending
            .iter()
            .any(|p| matches!(p, PendingOp::Rotation { .. }))
    {
        return Err(invalid(
            "a keystore rotation is already in flight: wait for it to reconcile",
        ));
    }
    Ok(())
}

fn first_duplicate(values: &[Field]) -> Option<Field> {
    let mut seen = HashSet::with_capacity(values.len());
    values.iter().copied().find(|v| !seen.insert(*v))
}

fn invalid(message: impl Into<String>) -> FlowError {
    FlowError::Invalid(message.into())
}

fn expect_keys(obj: &Map<String, Value>, keys: &[&str]) -> FlowResult<()> {
    if let Some(extra) = obj.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(invalid(format!("unexpected key {extra:?} in pending op")));
    }
    if let Some(missing) = keys.iter().find(|k| !obj.contains_key(**k)) {
        return Err(invalid(format!("pending op is missing {missing:?}")));
    }
    Ok(())
}

fn parse_field(v: &Value, what: &str) -> FlowResult<Field> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid(format!("{what} is not a decimal string")))?;
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    let f = canonical
        .then(|| Field::from_decimal(s).ok())
        .flatten()
        .filter(|f| f.to_decimal() == s)
        .ok_or_else(|| invalid(format!("{what} {s:?} is not a canonical field element")))?;
    Ok(f)
}

fn get<'a>(obj: &'a Map<String, Value>, key: &str) -> FlowResult<&'a Value> {
    obj.get(key)
        .ok_or_else(|| invalid(format!("pending op is missing {key:?}")))
}

fn field(obj: &Map<String, Value>, key: &str) -> FlowResult<Field> {
    parse_field(get(obj, key)?, key)
}

fn fields(obj: &Map<String, Value>, key: &str) -> FlowResult<Vec<Field>> {
    get(obj, key)?
        .as_array()
        .ok_or_else(|| invalid(format!("{key} is not an array")))?
        .iter()
        .map(|v| parse_field(v, key))
        .collect()
}

fn index(obj: &Map<String, Value>, key: &str) -> FlowResult<u64> {
    get(obj, key)?
        .as_u64()
        .ok_or_else(|| invalid(format!("{key} is not an unsigned 64-bit integer")))
}

fn tx_hash(obj: &Map<String, Value>) -> FlowResult<Option<[u8; 32]>> {
    match get(obj, "tx_hash")? {
        Value::Null => Ok(None),
        Value::String(s) => {
            let bytes = s
                .strip_prefix("0x")
                .filter(|h| h.len() == 64)
                .and_then(|h| hex::decode(h).ok())
                .ok_or_else(|| invalid(format!("tx_hash {s:?} is not 0x + 32 bytes of hex")))?;
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            Ok(Some(out))
        }
        _ => Err(invalid("tx_hash is neither a string nor null")),
    }
}
