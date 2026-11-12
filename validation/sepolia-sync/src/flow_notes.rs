//! Section 14 — Notes (live): note records built from every live ragequit (the only
//! notes whose commitment, nullifier, owner, value and label are all
//! public), checked against verified state activity and the live
//! association set without any keys — anchoring, spends, status and finality
//! (`Exited` / `ExitPending`), balances, spendability, reorg rewind /
//! readmit, journal reconciliation — plus transact spends (`Spent`, no
//! finality gate) and `match_ragequit` on live ragequit receipts.

use std::collections::{BTreeMap, HashMap, HashSet};

use alloy::primitives::{B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;
use anyhow::anyhow;
use privacy_pools::v2::flow::asp::AssociationSet;
use privacy_pools::v2::flow::journal::{reconcile, OpOutcome, PendingOp};
use privacy_pools::v2::flow::notes::{
    apply_activity, balances, is_anchored, note_status, readmit, refresh_statuses, rewind,
    spendable, StatusInputs,
};
use privacy_pools::v2::flow::ragequit::{match_ragequit, ragequit_eligibility};
use privacy_pools::v2::flow::{FlowError, KeystoreStatus, NoteRecord, NoteStatus};
use privacy_pools::v2::{note, Event, InsertKind, LogMeta, Note};
use privacy_pools::{Address, Field};

use crate::expect;
use crate::live::{fe, groth16, h, problems, spread, Ctx};
use crate::raw::{self, cd, u_at, view};
use crate::report::Report;

struct Rq {
    owner: Address,
    asset: Address,
    value: u128,
    commitment: Field,
    nullifier: Field,
    label: Field,
    meta: LogMeta,
    /// Which pool op inserted the commitment (independent pairing of the
    /// scan: the Deposited / Transacted event that names it).
    origin: Option<(InsertKind, LogMeta)>,
}

pub async fn run<P: Provider>(
    rep: &mut Report,
    c: &Ctx<'_, P>,
    set: Option<&AssociationSet>,
) -> anyhow::Result<()> {
    let (finalized_raw, _) = raw::block(c.p, "finalized").await?;
    let fin = finalized_raw.min(c.head);
    rep.info(format!(
        "finalized block {finalized_raw} (capped at head: {fin})"
    ));

    // --- independent facts from the scan ----------------------------------------------
    let mut origin: HashMap<Field, (InsertKind, LogMeta)> = HashMap::new();
    let mut rqs = Vec::new();
    let mut transact_nullifiers = Vec::new();
    for e in c.logs.events() {
        match &e.event {
            Event::Deposited { commitment, .. } => {
                origin.insert(*commitment, (InsertKind::Deposit, e.meta));
            }
            Event::Transacted {
                commitments,
                nullifiers,
                ..
            } => {
                for x in commitments {
                    origin.insert(*x, (InsertKind::Transact, e.meta));
                }
                transact_nullifiers.extend(nullifiers.iter().map(|n| (*n, e.meta)));
            }
            Event::Ragequit {
                ragequitter,
                asset,
                value,
                commitment,
                nullifier,
                label,
            } => rqs.push(Rq {
                owner: *ragequitter,
                asset: *asset,
                value: *value,
                commitment: *commitment,
                nullifier: *nullifier,
                label: *label,
                meta: e.meta,
                origin: origin.get(commitment).copied(),
            }),
            _ => {}
        }
    }
    // Every later check pairs `rqs[i]` with `records0[i]`: keep only the
    // ragequits that have a record (the count row fails if any is missing).
    let all_rqs = rqs.len();
    rqs.retain(|r| c.activity.commitments.contains_key(&r.commitment));
    let records0: Vec<NoteRecord> = rqs
        .iter()
        .filter_map(|r| {
            let inserted = *c.activity.commitments.get(&r.commitment)?;
            Some(NoteRecord {
                // The secret is private; nothing below recomputes the
                // commitment from it.
                note: Note {
                    owner: r.owner,
                    secret: Field::ZERO,
                    token: r.asset,
                    value: r.value,
                    label: r.label,
                },
                commitment: r.commitment,
                nullifier: r.nullifier,
                inserted,
                spent: None,
                status: NoteStatus::Pending,
                own_exit: None,
            })
        })
        .collect();
    rep.eq(
        "every live Ragequit's commitment is in state_activity(verified tree)",
        records0.len(),
        all_rqs,
    );
    if records0.is_empty() || records0.len() != rqs.len() {
        return Err(anyhow!("no ragequit records to check"));
    }
    // Insertion = the independent pairing: kind and log position, and before
    // the ragequit.
    let mut bad = Vec::new();
    for (r, rec) in rqs.iter().zip(&records0) {
        match r.origin {
            Some((kind, meta))
                if kind == rec.inserted.kind
                    && meta.position == rec.inserted.meta.position
                    && meta.position < r.meta.position => {}
            o => bad.push(format!(
                "{}: origin {o:?}, activity {:?}",
                h(B256::from(r.meta.tx_hash)),
                rec.inserted
            )),
        }
    }
    let from_transact = rqs
        .iter()
        .filter(|r| matches!(r.origin, Some((InsertKind::Transact, _))))
        .count();
    problems(
        rep,
        "  each ragequitted commitment's Insertion (kind, position) = the Deposited / Transacted naming it, earlier",
        &bad,
        format!(
            "{} ragequits: {} of deposits, {from_transact} of transact outputs",
            rqs.len(),
            rqs.len() - from_transact
        ),
    );
    let mut records = records0.clone();
    let anchored = records
        .iter()
        .filter(|r| is_anchored(r, c.state).unwrap_or(false))
        .count();
    let mut shifted = records[0];
    shifted.inserted.timestamp += 1;
    let mut moved = records[0];
    moved.inserted.leaf_index += 1;
    rep.eq(
        "is_anchored(record, verified state) for all; a shifted timestamp or leaf index is not",
        (
            anchored,
            is_anchored(&shifted, c.state).ok(),
            is_anchored(&moved, c.state).ok(),
        ),
        (records.len(), Some(false), Some(false)),
    );
    apply_activity(&mut records, c.activity);
    let bad: Vec<String> = records
        .iter()
        .zip(&rqs)
        .filter(|(rec, r)| {
            !rec.spent.is_some_and(|s| {
                s.kind == InsertKind::Ragequit
                    && s.meta.position == r.meta.position
                    && s.timestamp == r.meta.block_timestamp.unwrap_or(0)
            })
        })
        .map(|(_, r)| h(B256::from(r.meta.tx_hash)))
        .collect();
    problems(
        rep,
        "apply_activity: each record's spend = its Ragequit log (kind, position, timestamp)",
        &bad,
        String::new(),
    );
    // spentNullifiers(n) on-chain = the spend timestamp (sample).
    let mut bad = Vec::new();
    for rec in spread(&records, 6) {
        let ts = u_at(
            &view(
                c.p,
                c.d.pool_vault,
                cd("spentNullifiers(uint256)", &[rec.nullifier.to_bytes_be()]),
                Some(c.head),
            )
            .await?,
            0,
        )?;
        if Some(ts) != rec.spent.map(|s| U256::from(s.timestamp)) {
            bad.push(format!("{}: raw {ts}", rec.nullifier.to_decimal()));
        }
    }
    problems(
        rep,
        "  raw spentNullifiers(n) at head = the recorded spend timestamp (6 sampled)",
        &bad,
        String::new(),
    );

    // --- status and finality --------------------------------------------------------------
    let finals = records
        .iter()
        .filter(|r| r.spent.is_some_and(|s| s.meta.position.block <= fin))
        .count();
    let mut bad = Vec::new();
    for rec in &records {
        let block = rec.spent.map(|s| s.meta.position.block).unwrap_or(0);
        let st = |set: Option<&AssociationSet>, f: Option<u64>| {
            note_status(&StatusInputs::for_record(rec, set, f))
        };
        let want_final = if block <= fin {
            NoteStatus::Exited
        } else {
            NoteStatus::ExitPending
        };
        let got = (
            st(set, Some(fin)),
            st(None, Some(fin)),
            st(set, None),
            st(set, Some(block - 1)),
            st(set, Some(block)),
        );
        let want = (
            want_final,
            want_final,
            NoteStatus::ExitPending,
            NoteStatus::ExitPending,
            NoteStatus::Exited,
        );
        if got != want {
            bad.push(format!(
                "{}: {got:?}",
                h(B256::from(rec.spent.unwrap().meta.tx_hash))
            ));
        }
    }
    problems(
        rep,
        "note_status(ragequit spend): Exited iff final (finalized ≥ its block), else ExitPending; unknown finality → ExitPending; the set does not matter",
        &bad,
        format!("{finals} of {} final at {fin}", records.len()),
    );
    let mut refreshed = records.clone();
    refresh_statuses(&mut refreshed, set, Some(fin));
    let exited = refreshed
        .iter()
        .filter(|r| r.status == NoteStatus::Exited)
        .count();
    rep.eq(
        "refresh_statuses(set, finalized) → Exited for every final ragequit",
        exited,
        finals,
    );
    // Balances: Exited counts nowhere; with unknown finality every exit is
    // `exiting`, summed per token = the Ragequit values (independent sum).
    let mut bad = Vec::new();
    for rs in by_owner(&refreshed) {
        if !balances(&rs, &HashSet::new())
            .values()
            .all(|b| *b == Default::default())
        {
            bad.push(format!(
                "{}: final exits counted",
                rs[0].note.owner.to_checksum()
            ));
        }
    }
    let mut pending = records.clone();
    refresh_statuses(&mut pending, set, None);
    let mut want: BTreeMap<Address, u128> = BTreeMap::new();
    let mut got: BTreeMap<Address, u128> = BTreeMap::new();
    for rs in by_owner(&pending) {
        for (t, b) in balances(&rs, &HashSet::new()) {
            *got.entry(t).or_default() += b.exiting;
            if b.spendable + b.pending + b.rejected + b.locked != 0 {
                bad.push(format!(
                    "{}: exits counted outside `exiting`",
                    rs[0].note.owner.to_checksum()
                ));
            }
        }
    }
    for r in &rqs {
        *want.entry(r.asset).or_default() += r.value;
    }
    want.retain(|_, v| *v != 0);
    if got != want {
        bad.push(format!("exiting {got:?} != Ragequit sums {want:?}"));
    }
    problems(
        rep,
        "balances (per owner): final exits count nowhere; unfinalized every exit is `exiting`, per-token sums = the Ragequit values",
        &bad,
        format!("{} tokens", want.len()),
    );
    if let Some(set) = set {
        let mut bad = Vec::new();
        for rs in by_owner(&refreshed) {
            for token in rs.iter().map(|r| r.note.token).collect::<HashSet<_>>() {
                if !spendable(&rs, set, token, &HashSet::new()).is_empty() {
                    bad.push(format!("{}: spendable", rs[0].note.owner.to_checksum()));
                }
            }
        }
        problems(
            rep,
            "spendable(): no exited note is spendable",
            &bad,
            String::new(),
        );
    }
    let bad: Vec<String> = refreshed
        .iter()
        .filter(|r| {
            !matches!(
                ragequit_eligibility(
                    r,
                    r.note.owner,
                    KeystoreStatus::Registered {
                        index: 0,
                        position: 0
                    }
                ),
                Err(FlowError::NoteNotUsable {
                    status: NoteStatus::Exited | NoteStatus::ExitPending
                })
            )
        })
        .map(|r| r.commitment.to_decimal())
        .collect();
    problems(
        rep,
        "ragequit_eligibility(exited note, its owner, registered) → NoteNotUsable",
        &bad,
        String::new(),
    );

    // --- a reorg that undoes the exits ---------------------------------------------------------
    if let Some(set) = set {
        let mut bad = Vec::new();
        let (mut active, mut pend, mut rej) = (0, 0, 0);
        for (rec, r) in refreshed.iter().zip(&rqs) {
            let mut undone = *rec;
            undone.spent = None;
            undone.status = NoteStatus::Pending;
            let leaf = note::asp_leaf(r.label)?;
            let in_set = set.leaves().contains(&leaf);
            // Absence counts only from a complete set; the live HTTP set merely matches the
            // root (the Sepolia CID is a placeholder), so there an absent label changes nothing.
            let want = match (in_set, rec.inserted.kind) {
                (true, _) => NoteStatus::Active,
                (false, InsertKind::Transact) if set.is_complete() => NoteStatus::Rejected,
                (false, _) => NoteStatus::Pending,
            };
            match want {
                NoteStatus::Active => active += 1,
                NoteStatus::Rejected => rej += 1,
                _ => pend += 1,
            }
            let got = note_status(&StatusInputs::for_record(&undone, Some(set), Some(fin)));
            if got != want {
                bad.push(format!(
                    "{}: {got:?}, want {want:?}",
                    h(B256::from(r.meta.tx_hash))
                ));
            }
        }
        problems(
            rep,
            "spend undone (reorg): status from the live set — label in it → Active; absent → Pending (a root-matched set proves no absence; a complete one would make a transact output Rejected)",
            &bad,
            format!("{active} Active, {pend} Pending, {rej} Rejected"),
        );
    }
    let mid = rqs[rqs.len() / 2].meta.position.block;
    let mut rw = records.clone();
    let mut orphans = rewind(&mut rw, mid);
    let want_orphans: Vec<Field> = records
        .iter()
        .filter(|r| r.inserted.meta.position.block >= mid)
        .map(|r| r.commitment)
        .collect();
    let cleared = rw
        .iter()
        .all(|r| r.spent.is_none_or(|s| s.meta.position.block < mid));
    let orphan_ids: Vec<Field> = orphans.iter().map(|r| r.commitment).collect();
    let back = readmit(&mut rw, &mut orphans, c.activity);
    apply_activity(&mut rw, c.activity);
    let restored: HashSet<(Field, Option<u64>)> = rw
        .iter()
        .map(|r| (r.commitment, r.spent.map(|s| s.leaf_index)))
        .collect();
    let original: HashSet<(Field, Option<u64>)> = records
        .iter()
        .map(|r| (r.commitment, r.spent.map(|s| s.leaf_index)))
        .collect();
    rep.eq(
        format!("rewind(block {mid}): orphans = records inserted since; later spends forgotten; readmit + apply_activity restores all"),
        (orphan_ids == want_orphans, cleared, back, orphans.len(), restored == original),
        (true, true, want_orphans.len(), 0, true),
    );

    // --- journal reconciliation -----------------------------------------------------------------
    let mut bad = Vec::new();
    for (rec, r) in records.iter().zip(&rqs) {
        match reconcile(
            &PendingOp::Ragequit {
                commitment: r.commitment,
                nullifier: r.nullifier,
            },
            c.activity,
            c.keystore,
        ) {
            OpOutcome::Landed { at } if at.position == r.meta.position => {}
            o => bad.push(format!("ragequit {}: {o:?}", h(B256::from(r.meta.tx_hash)))),
        }
        let dep = reconcile(
            &PendingOp::Deposit {
                commitment: r.commitment,
                tx_hash: None,
            },
            c.activity,
            c.keystore,
        );
        let ok = match (rec.inserted.kind, &dep) {
            (InsertKind::Deposit, OpOutcome::Landed { at }) => {
                at.position == rec.inserted.meta.position
            }
            (InsertKind::Transact, OpOutcome::Conflict(_)) => true,
            _ => false,
        };
        if !ok {
            bad.push(format!(
                "deposit of {}: {dep:?}",
                h(B256::from(r.meta.tx_hash))
            ));
        }
    }
    if let Some((n, _)) = transact_nullifiers.first() {
        if !matches!(
            reconcile(
                &PendingOp::Ragequit {
                    commitment: rqs[0].commitment,
                    nullifier: *n
                },
                c.activity,
                c.keystore
            ),
            OpOutcome::Conflict(_)
        ) {
            bad.push("ragequit whose nullifier a transact spent: not a conflict".into());
        }
    }
    let random = Field::from_bytes_be(&rand::random::<[u8; 31]>());
    if reconcile(
        &PendingOp::Deposit {
            commitment: random,
            tx_hash: None,
        },
        c.activity,
        c.keystore,
    ) != OpOutcome::NotSeen
    {
        bad.push("random deposit: not NotSeen".into());
    }
    problems(
        rep,
        "journal::reconcile: Ragequit → Landed at its log; Deposit of a ragequitted commitment → Landed (deposit) / Conflict (transact output); transact-spent nullifier → Conflict; random → NotSeen",
        &bad,
        String::new(),
    );

    // --- transact spends: Spent, no finality gate ---------------------------------------------------
    let mut bad = Vec::new();
    let some_insert = records0[0].inserted;
    for (n, meta) in spread(&transact_nullifiers, 24) {
        let Some(sp) = c.activity.nullifiers.get(&n) else {
            bad.push(format!("{}: not in activity", n.to_decimal()));
            continue;
        };
        if sp.kind != InsertKind::Transact || sp.meta.position != meta.position {
            bad.push(format!("{}: {:?}", n.to_decimal(), sp.kind));
        }
        let st = note_status(&StatusInputs {
            inserted: Some(&some_insert),
            spend: Some(sp),
            finalized: None,
            approved: None,
            previous: NoteStatus::Active,
            own_exit: None,
        });
        if st != NoteStatus::Spent {
            bad.push(format!("{}: {st:?}", n.to_decimal()));
        }
    }
    problems(
        rep,
        "transact nullifiers (24 sampled): activity kind Transact at its Transacted; note_status → Spent with unknown finality",
        &bad,
        String::new(),
    );

    // --- match_ragequit on live receipts ----------------------------------------------------------------
    let mut hashes: Vec<B256> = vec![expect::RAGEQUIT_TX.parse()?];
    for r in rqs.iter().rev().take(2) {
        hashes.push(B256::from(r.meta.tx_hash));
    }
    let mut bad = Vec::new();
    let mut bad_enc = Vec::new();
    let mut foreign_logs = 0;
    let n_receipts = hashes.len();
    for hash in hashes {
        let t = c.fetch(hash).await?;
        // Spec L1: the crate's builder re-encodes the live ragequit byte-exact.
        let enc = (|| -> anyhow::Result<bool> {
            if t.to != c.d.pool_vault {
                anyhow::bail!("not sent to the PoolVault");
            }
            let call = raw::sol::ragequitCall::abi_decode(&t.input)?;
            let p = &call._proof;
            let (proof, on_curve) = groth16(&p.pA, &p.pB, &p.pC, &p.pubSignals)?;
            let got =
                privacy_pools::v2::abi::ragequit_calldata(&proof).map_err(|e| anyhow!("{e}"))?;
            Ok(on_curve && got.as_ref() == t.input.as_slice())
        })();
        if !matches!(enc, Ok(true)) {
            bad_enc.push(format!("{}: (on curve and byte-exact) {enc:?}", h(hash)));
        }
        let events = c.events(&t)?;
        let hand = t
            .raw
            .iter()
            .find(|l| l.address == c.d.pool_vault && l.topics.first() == Some(&c.topics.ragequit))
            .ok_or_else(|| anyhow!("{hash}: no Ragequit log"))?;
        let commitment = raw::field_u(u_at(&hand.data, 1)?)?;
        let nullifier = raw::field_u(u_at(&hand.data, 2)?)?;
        foreign_logs += t
            .raw
            .iter()
            .filter(|l| {
                ![
                    c.d.pool_vault,
                    c.d.entrypoint,
                    c.d.keystore,
                    c.d.asp_registry,
                ]
                .contains(&l.address)
            })
            .count();
        match match_ragequit(&events, commitment, nullifier) {
            Some(m) if m.position.log_index == hand.index && m.tx_hash == hash.0 => {}
            o => bad.push(format!("{}: {o:?}, want log {}", h(hash), hand.index)),
        }
        if match_ragequit(&events, commitment, Field::from(1u64)).is_some()
            || match_ragequit(&events, Field::from(1u64), nullifier).is_some()
        {
            bad.push(format!(
                "{}: matched a wrong commitment / nullifier",
                h(hash)
            ));
        }
        if events.iter().any(|e| c.scanned(e) != Some(e)) {
            bad.push(format!("{}: receipt event differs from the scan", h(hash)));
        }
    }
    problems(
        rep,
        "match_ragequit(live receipt, hand-decoded commitment + nullifier) = the Ragequit log; wrong values refused; foreign (system) logs ignored",
        &bad,
        format!("{n_receipts} receipts, {foreign_logs} non-deployment log(s) skipped"),
    );
    problems(
        rep,
        "  abi::ragequit_calldata(live proof) = the live tx input, byte-exact (points on BN254)",
        &bad_enc,
        format!("{n_receipts} ragequits"),
    );
    let _ = fe;
    Ok(())
}

/// Records grouped by owner (the notes API takes one account's records).
fn by_owner(records: &[NoteRecord]) -> Vec<Vec<NoteRecord>> {
    let mut m: BTreeMap<Address, Vec<NoteRecord>> = BTreeMap::new();
    for r in records {
        m.entry(r.note.owner).or_default().push(*r);
    }
    m.into_values().collect()
}
