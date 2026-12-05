//! Reorg recovery (critique §2.6 S-a) on a real chain: a direct withdraw lands, the wallet syncs
//! it incrementally, then anvil replaces that block with an empty one (`evm_snapshot` /
//! `evm_revert` / `evm_mine`). The wallet must notice (`Syncer::verify_trees` refuses the old
//! trees), recover with `ChainLogs::truncate_from` + a re-scan and `notes::rewind`, see the
//! journal entry as `NotSeen`, rebroadcast the **same** transaction after `check_proof_roots`,
//! and `notes::readmit` the orphaned change note with its new insertion.

use alloy::providers::Provider;
use anyhow::{anyhow, Result};
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::notes;
use privacy_pools::v2::flow::transact::{
    direct_params, plan_transact, select_inputs, transact_inputs, transact_note_data, transact_tx,
    Delivery, RecipientSlots, TransactKind,
};
use privacy_pools::v2::flow::NoteStatus;
use privacy_pools::v2::{ChainLogs, NATIVE_ASSET};

use super::{check, count, entropy, seal_entropy, sync, Flow, ETH};
use crate::chain::Chain;
use crate::lifecycle::{Ctx, Synced};

/// Extend `logs` with a scan of `from..=head`, rebuild both trees, anchor them at the head and
/// derive the activity: the incremental sync a wallet runs.
pub async fn incremental(ctx: &Ctx, logs: &mut ChainLogs, from: u64) -> Result<Synced> {
    let p = &ctx.chain.provider;
    let head = ctx.chain.head().await?;
    let new = ctx.syncer.scan(p, from, head).await?;
    logs.extend(new.events().iter().cloned());
    let state = logs.state_tree()?;
    let keystore = logs.keystore_tree()?;
    ctx.syncer.verify_trees(p, &state, &keystore, head).await?;
    let activity = logs.state_activity(&state)?;
    count();
    Ok(Synced {
        head,
        logs: logs.clone(),
        state,
        keystore,
        activity,
    })
}

pub async fn reorg_recovery(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let s0 = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s0, Some(&set), Some(s0.head))?;
    let mut logs = s0.logs.clone();
    let amount = ETH / 50;
    let inputs = select_inputs(
        &f.kao.spendable(&set, NATIVE_ASSET),
        amount,
        0,
        TransactKind::Withdraw,
    )?;
    let input = inputs[0].note.commitment()?;
    let plan = plan_transact(
        &inputs,
        amount,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let params = direct_params(f.kao.owner());
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s0.state,
        s0.keystore.tree(),
        set.tree(),
    )?;
    let proof = f.prover.prove(&tinputs)?;
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let op = PendingOp::Transact {
        nullifiers: plan.nullifiers(f.kao.keys.nullifying_key())?,
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    let change = plan.change_notes()[0].commitment()?;

    let snapshot: serde_json::Value = p.raw_request("evm_snapshot".into(), ()).await?;
    let r = f
        .send_tx(
            ctx,
            "withdraw 0.02 ETH (to be reorged out)",
            &f.kao.actor,
            &tx,
        )
        .await?;
    let b1 = r
        .block_number
        .ok_or_else(|| anyhow!("receipt without a block"))?;
    let s1 = incremental(ctx, &mut logs, s0.head + 1).await?;
    check!(
        s1.state.root() == sync(ctx).await?.state.root(),
        "incremental sync disagrees with a full rescan"
    );
    f.kao.scan(&s1, Some(&set), Some(s1.head))?;
    check!(
        f.kao.status(input)? == NoteStatus::Spent
            && f.kao.record(input)?.spent.map(|i| i.meta.position.block) == Some(b1)
            && f.kao.record(change)?.inserted.meta.position.block == b1,
        "the withdraw is not recorded before the reorg"
    );

    // The reorg: block b1 is replaced by an empty block at the same height.
    let reverted: bool = p.raw_request("evm_revert".into(), (snapshot,)).await?;
    let _: serde_json::Value = p
        .raw_request("evm_mine".into(), serde_json::json!([]))
        .await?;
    let head = ctx.chain.head().await?;
    let block = p
        .get_block_by_number(head.into())
        .await?
        .ok_or_else(|| anyhow!("no head block"))?;
    check!(
        reverted && head == b1 && Some(block.header.hash) != r.block_hash,
        "anvil did not replace block {b1}"
    );
    check!(
        ctx.syncer
            .verify_trees(&p, &s1.state, &s1.keystore, head)
            .await
            .is_err(),
        "verify_trees accepted trees from the orphaned block"
    );
    // Recovery: truncate from the first affected block, re-scan, rewind the records.
    logs.truncate_from(b1);
    let s2 = incremental(ctx, &mut logs, b1).await?;
    let mut orphans = notes::rewind(&mut f.kao.records, b1);
    check!(
        orphans.len() == 1
            && orphans[0].commitment == change
            && f.kao.record(input)?.spent.is_none(),
        "rewind did not take out the change and forget the spend"
    );
    f.kao.scan(&s2, Some(&set), Some(s2.head))?;
    check!(
        f.kao.status(input)? == NoteStatus::Active && f.kao.record(change).is_err(),
        "after the rewind the input is not Active again"
    );
    check!(
        notes::readmit(&mut f.kao.records, &mut orphans, &s2.activity) == 0 && orphans.len() == 1,
        "readmit brought back a note the new chain does not have"
    );
    check!(
        journal::reconcile(&op, &s2.activity, &s2.keystore) == OpOutcome::NotSeen
            && f.kao.locked().contains(&input),
        "the reorged-out withdraw is not NotSeen (and still locked)"
    );
    // NotSeen → roots still valid → rebroadcast the same transaction (same nonce).
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let fresh = Chain::connect(&ctx.rpc_url, &[&f.kao.actor])?;
    check!(
        ctx.syncer
            .preflight(&fresh.provider, f.kao.address(), &tx)
            .await?
            .is_none(),
        "the rebroadcast would revert"
    );
    let r2 = fresh
        .send(
            "rebroadcast",
            &f.kao.actor,
            tx.to,
            tx.data.clone(),
            tx.value,
        )
        .await?;
    let s3 = incremental(ctx, &mut logs, s2.head + 1).await?;
    check!(
        notes::readmit(&mut f.kao.records, &mut orphans, &s3.activity) == 1 && orphans.is_empty(),
        "readmit did not bring back the re-inserted change"
    );
    let ts = ctx.receipt_timestamp(&r2).await?;
    check!(
        f.kao.record(change)?.inserted.timestamp == ts
            && notes::is_anchored(f.kao.record(change)?, &s3.state)?,
        "the readmitted change does not carry its new insertion"
    );
    f.kao.expect_landed(&s3, &op, r2.transaction_hash.0)?;
    f.kao.scan(&s3, Some(&set), Some(s3.head))?;
    check!(
        f.kao.status(input)? == NoteStatus::Spent && f.kao.status(change)? == NoteStatus::Active,
        "statuses after the rebroadcast"
    );
    println!("  ✓ reorg: block {b1} replaced; verify_trees refuses the old trees; truncate_from + re-scan + rewind (change orphaned, input Active); journal NotSeen → same tx rebroadcast → readmit (new timestamp) → Landed");
    Ok(())
}
