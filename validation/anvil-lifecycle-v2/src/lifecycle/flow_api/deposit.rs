//! Scenario 2: Kao's deposits through `v2::flow::deposit` — N1 (0.8 ETH, journaled, resent) and
//! three mUSD deposits at the stack's 100 bps vetting fee covering the three approval plans:
//! E1 (300 mUSD) from a zero allowance (`[approve(x)]`, with the fee raised to 150 bps between
//! proving and signing: `refresh_cost`), E2 (120 mUSD) over a residual allowance
//! (`[approve(0), approve(x)]`), E3 (50 mUSD) over an allowance that already covers it (`[]`).

use alloy::primitives::{Address as AlloyAddress, U256};
use alloy::sol;
use alloy::sol_types::SolCall;
use anyhow::{anyhow, Result};
use privacy_pools::v2::flow::deposit::{
    erc20_approve_calldata, match_deposit, plan_approvals, prepare_deposit, validate_deposit,
    DepositEntropy, PreparedDeposit,
};
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::{FlowError, NoteRecord, NoteStatus, TxRequest};
use privacy_pools::v2::{discover, InsertKind, NATIVE_ASSET};
use privacy_pools::{from_alloy_address, to_alloy_address, Groth16Proof};

use super::{check, entropy, sync, u256, Flow, FlowDeposit, ETH, MUSD};
use crate::chain::logs;
use crate::checks::{IMockERC20, MOCK_ERC20_FEE_BPS};
use crate::lifecycle::ops::{self, DepositPlan};
use crate::lifecycle::{label_registered, Ctx};

sol! {
    /// `Entrypoint.setAssetConfiguration` (ENTRYPOINT_MANAGER; the harness's deployer).
    interface IEntrypointAdmin {
        struct AssetConfig { bool enabled; uint256 minAmount; uint256 vettingFeeBPS; uint256 maxRelayFee; }
        function setAssetConfiguration(address _asset, AssetConfig _config) external;
    }
}

/// The old harness's receipt checker takes its own plan type: the same facts.
fn as_plan(p: &PreparedDeposit, proof: &Groth16Proof, tx: &TxRequest) -> DepositPlan {
    DepositPlan {
        note: p.note,
        deposit_secret: p.deposit_secret,
        note_data: p.note_data.clone(),
        asp_ciphertext: p.asp_ciphertext.clone(),
        inputs: p.inputs,
        proof: proof.clone(),
        calldata: tx.data.clone(),
        cost: p.cost,
        fee: p.cost - U256::from(p.note.value),
    }
}

/// Set the token's vetting fee (the deployer is the entrypoint manager).
async fn set_fee_bps(ctx: &Ctx, f: &Flow, token: AlloyAddress, bps: u64) -> Result<()> {
    let data = IEntrypointAdmin::setAssetConfigurationCall {
        _asset: token,
        _config: IEntrypointAdmin::AssetConfig {
            enabled: true,
            minAmount: U256::from(1),
            vettingFeeBPS: U256::from(bps),
            maxRelayFee: U256::ZERO,
        },
    }
    .abi_encode();
    f.chain
        .send(
            "setAssetConfiguration",
            &ctx.deployer,
            ctx.deployed.entrypoint,
            data,
            U256::ZERO,
        )
        .await?;
    Ok(())
}

/// Send `prepared`'s deposit with `proof` (after the approvals, if any), check the receipt
/// exactly and `match_deposit`; returns the recorded deposit.
pub(super) async fn send_deposit(
    ctx: &Ctx,
    f: &Flow,
    name: &'static str,
    prepared: &PreparedDeposit,
    proof: &Groth16Proof,
) -> Result<(
    FlowDeposit,
    TxRequest,
    alloy::rpc::types::TransactionReceipt,
)> {
    let d = &ctx.deployed;
    let tx = prepared.tx(d.entrypoint, proof)?;
    check!(
        tx.to == d.entrypoint && tx.value == prepared.msg_value(),
        "{name}: deposit tx to / value"
    );
    let size = sync(ctx).await?.state.size() as u64;
    let r = f
        .send_tx(ctx, &format!("deposit {name}"), &f.kao.actor, &tx)
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_deposit_receipt(
        ctx,
        &as_plan(prepared, proof, &tx),
        &r,
        f.kao.address(),
        size,
        ts,
    )?;
    super::count();
    let c = prepared.commitment()?;
    let meta = match_deposit(&Flow::events(ctx, &r)?, c)
        .ok_or_else(|| anyhow!("{name}: match_deposit found no Deposited"))?;
    check!(
        meta.tx_hash == r.transaction_hash.0 && Some(meta.position.block) == r.block_number,
        "{name}: match_deposit points elsewhere"
    );
    // anvil's receipt logs carry `blockTimestamp`, so match_deposit also checked the leaf
    // P(TAG, commitment, ts) of the opening LeavesInserted (it skips that check without one).
    check!(
        meta.block_timestamp == Some(ts),
        "{name}: receipt logs lack blockTimestamp ({:?}): match_deposit's leaf check did not run",
        meta.block_timestamp
    );
    check!(
        match_deposit(&Flow::events(ctx, &r)?, prepared.note.label).is_none(),
        "match_deposit matched another commitment"
    );
    check!(
        ctx.syncer
            .commitment_timestamp(&f.chain.provider, c)
            .await?
            == Some(ts),
        "{name}: PoolVault.commitments(c) is not the block timestamp"
    );
    Ok((
        FlowDeposit {
            name,
            prepared: prepared.clone(),
            ciphertext: label_registered(&r)?,
            block: r.block_number.unwrap_or_default(),
        },
        tx,
        r,
    ))
}

pub async fn deposits(ctx: &Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let native = to_alloy_address(NATIVE_ASSET);
    let token = d.mock_erc20;
    let asp_pk = ctx.asp.public_key();
    let ep = d.entrypoint;

    // validate_deposit refusals: below the minimum, an asset that was never enabled.
    let cfg = ctx.syncer.asset_config(&p, native).await?;
    check!(
        matches!(validate_deposit(&cfg, 0), Err(FlowError::Invalid(_))),
        "validate_deposit accepted 0"
    );
    let unknown = ctx.syncer.asset_config(&p, d.relay).await?;
    check!(
        !unknown.enabled && validate_deposit(&unknown, ETH).is_err(),
        "validate_deposit accepted a disabled asset"
    );

    // --- N1: 0.8 ETH, journaled before broadcast, then resent ------------------------------
    let value = ETH * 8 / 10;
    let cost = validate_deposit(&cfg, value)?;
    check!(cost == u256(value), "ETH has no vetting fee here");
    let mut n1 = prepare_deposit(
        &f.kao.keys,
        f.kao.owner(),
        NATIVE_ASSET,
        value,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    check!(
        n1.approvals(ep, U256::ZERO).is_empty()
            && plan_approvals(native, ep, U256::ZERO, cost).is_empty(),
        "native deposit planned approvals"
    );
    check!(
        !format!("{n1:?}").contains(&n1.note.secret.to_decimal())
            && !format!("{n1:?}").contains(&n1.deposit_secret.to_decimal()),
        "PreparedDeposit's Debug leaks a secret"
    );
    let proof = f.prover.prove(&n1.inputs)?;
    // Right before signing: re-read the config (unchanged here).
    let approved = n1.cost;
    check!(
        !n1.refresh_cost(&ctx.syncer.asset_config(&p, native).await?, approved)?,
        "refresh_cost changed an unchanged cost"
    );
    let op = PendingOp::Deposit {
        commitment: n1.commitment()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    check!(f.kao.locked().is_empty(), "a pending deposit locks a note");
    let s = sync(ctx).await?;
    check!(
        journal::reconcile(&op, &s.activity, &s.keystore) == OpOutcome::NotSeen,
        "deposit reconciled before broadcast"
    );
    check!(
        journal::check_new_op(&op, &f.kao.journal).is_err(),
        "the same deposit joined the journal twice"
    );
    let (dep, tx, r) = send_deposit(ctx, f, "N1 (0.8 ETH)", &n1, &proof).await?;
    // Unknown outcome → rebroadcast the same tx (never re-prepare): the preflight says
    // CommitmentAlreadyUsed (= "reconcile"), and a broadcast resend is mined and reverts with no
    // logs and no state change.
    let rev = f
        .expect_revert(
            ctx,
            "N1 resent",
            &f.kao.actor,
            &tx,
            "PoolVault_CommitmentAlreadyUsed",
        )
        .await?;
    check!(
        rev.may_have_landed() && rev.flow_error().is_none(),
        "CommitmentAlreadyUsed is not a may-have-landed revert"
    );
    let size = sync(ctx).await?.state.size();
    let resent = f
        .chain
        .send_unchecked("N1 resent", &f.kao.actor, tx.to, tx.data.clone(), tx.value)
        .await?;
    check!(
        !resent.status() && logs(&resent).is_empty(),
        "the resent deposit did not revert cleanly"
    );
    let s = sync(ctx).await?;
    check!(
        s.state.size() == size,
        "the resent deposit changed the state tree"
    );
    let landed = f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    check!(landed == dep.block, "reconcile: landing block");
    println!("  ✓ N1 0.8 ETH via prepare_deposit/PreparedDeposit::tx; journal NotSeen → resend reverts CommitmentAlreadyUsed (mined, no logs) → reconcile Landed");
    f.deposits.push(dep);

    // --- mUSD at 100 bps ------------------------------------------------------------------
    let erc = IMockERC20::new(token, &p);
    let kao = f.kao.address();
    f.chain
        .send(
            "mint mUSD to kao",
            &ctx.deployer,
            token,
            IMockERC20::mintCall {
                to: kao,
                amount: U256::from(1_000 * MUSD),
            }
            .abi_encode(),
            U256::ZERO,
        )
        .await?;
    let cfg = ctx.syncer.asset_config(&p, token).await?;
    check!(
        cfg.enabled && cfg.vettingFeeBPS == U256::from(MOCK_ERC20_FEE_BPS),
        "mUSD config"
    );
    let ft = from_alloy_address(token);

    // E1: 300 mUSD; the fee moves to 150 bps between proving and signing.
    let mut e1 = prepare_deposit(
        &f.kao.keys,
        f.kao.owner(),
        ft,
        300 * MUSD,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    check!(
        e1.cost == u256(303 * MUSD) && e1.msg_value().is_zero(),
        "E1 cost at 100 bps"
    );
    let proof1 = f.prover.prove(&e1.inputs)?;
    set_fee_bps(ctx, f, token, 150).await?;
    let cfg150 = ctx.syncer.asset_config(&p, token).await?;
    // The cost rose above what the user approved (303): refused until re-confirmed.
    check!(
        e1.refresh_cost(&cfg150, u256(303 * MUSD)).is_err() && e1.cost == u256(303 * MUSD),
        "refresh_cost adopted a higher fee without re-confirmation"
    );
    check!(
        e1.refresh_cost(&cfg150, u256(304_500_000))? && e1.cost == u256(304_500_000),
        "refresh_cost did not apply the re-confirmed 150 bps"
    );
    let allowance = ctx.syncer.erc20_allowance(&p, token, kao, ep).await?;
    let approvals = e1.approvals(ep, allowance);
    check!(
        allowance.is_zero()
            && approvals
                == vec![TxRequest {
                    to: token,
                    value: U256::ZERO,
                    data: erc20_approve_calldata(ep, e1.cost),
                }]
            && approvals == plan_approvals(token, ep, allowance, e1.cost),
        "E1 approvals are not [approve(cost)]"
    );
    send_approvals(ctx, f, &approvals).await?;
    check!(
        erc.allowance(kao, ep).call().await? == e1.cost,
        "E1 allowance"
    );
    let balances0 = token_balances(&erc, kao, ep, d.pool_vault).await?;
    let (dep1, _, r1) = send_deposit(ctx, f, "E1 (300 mUSD)", &e1, &proof1).await?;
    check_token_deltas(&erc, kao, ep, d.pool_vault, balances0, &e1).await?;
    check!(
        erc.allowance(kao, ep).call().await?.is_zero(),
        "E1 left an allowance"
    );
    // A proof of other inputs is refused by tx() before anything is sent.
    check!(
        e1.tx(ep, &proof).is_err(),
        "PreparedDeposit::tx accepted another deposit's proof"
    );
    set_fee_bps(ctx, f, token, MOCK_ERC20_FEE_BPS).await?;
    println!(
        "  ✓ E1 300 mUSD: fee raised to 150 bps after proving → refresh_cost 304.5, [approve(304.5)], Entrypoint.Deposited fee 4.5 (block {:?})",
        r1.block_number
    );
    f.deposits.push(dep1);

    // E2: 120 mUSD over a residual allowance of 1 → [approve(0), approve(121.2)].
    let cfg = ctx.syncer.asset_config(&p, token).await?;
    set_allowance(ctx, f, token, U256::from(1)).await?;
    let e2 = prepare_deposit(
        &f.kao.keys,
        f.kao.owner(),
        ft,
        120 * MUSD,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    let proof2 = f.prover.prove(&e2.inputs)?;
    let allowance = ctx.syncer.erc20_allowance(&p, token, kao, ep).await?;
    let approvals = e2.approvals(ep, allowance);
    check!(
        allowance == U256::from(1)
            && e2.cost == u256(121_200_000)
            && approvals
                == vec![
                    TxRequest {
                        to: token,
                        value: U256::ZERO,
                        data: erc20_approve_calldata(ep, U256::ZERO),
                    },
                    TxRequest {
                        to: token,
                        value: U256::ZERO,
                        data: erc20_approve_calldata(ep, e2.cost),
                    },
                ],
        "E2 approvals are not [approve(0), approve(cost)]"
    );
    send_approvals(ctx, f, &approvals[..1]).await?;
    check!(
        erc.allowance(kao, ep).call().await?.is_zero(),
        "approve(0) did not clear the residual"
    );
    send_approvals(ctx, f, &approvals[1..]).await?;
    check!(
        erc.allowance(kao, ep).call().await? == e2.cost,
        "E2 allowance"
    );
    let balances0 = token_balances(&erc, kao, ep, d.pool_vault).await?;
    let (dep2, _, _) = send_deposit(ctx, f, "E2 (120 mUSD)", &e2, &proof2).await?;
    check_token_deltas(&erc, kao, ep, d.pool_vault, balances0, &e2).await?;
    println!("  ✓ E2 120 mUSD over a residual allowance of 1 unit: [approve(0), approve(121.2)]");
    f.deposits.push(dep2);

    // E3: 50 mUSD over an allowance of 60 → [] (and 9.5 left over).
    set_allowance(ctx, f, token, U256::from(60 * MUSD)).await?;
    let e3 = prepare_deposit(
        &f.kao.keys,
        f.kao.owner(),
        ft,
        50 * MUSD,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    let proof3 = f.prover.prove(&e3.inputs)?;
    let allowance = ctx.syncer.erc20_allowance(&p, token, kao, ep).await?;
    check!(
        e3.cost == u256(50_500_000) && e3.approvals(ep, allowance).is_empty(),
        "E3 approvals are not []"
    );
    let balances0 = token_balances(&erc, kao, ep, d.pool_vault).await?;
    let (dep3, _, _) = send_deposit(ctx, f, "E3 (50 mUSD)", &e3, &proof3).await?;
    check_token_deltas(&erc, kao, ep, d.pool_vault, balances0, &e3).await?;
    check!(
        erc.allowance(kao, ep).call().await? == U256::from(9_500_000u64),
        "E3 allowance left over"
    );
    println!("  ✓ E3 50 mUSD over an allowance of 60: no approval planned, 9.5 left");
    f.deposits.push(dep3);

    // Rescan → state_activity → discover → NoteRecord::from_discovered.
    let s = sync(ctx).await?;
    let found = discover(&f.kao.keys, f.kao.owner(), &s.logs, &s.activity)?;
    check!(found.len() == 4, "kao discovered {} notes", found.len());
    f.kao.scan(&s, None, Some(s.head))?;
    for dep in &f.deposits {
        let c = dep.prepared.commitment()?;
        let n = found
            .iter()
            .find(|n| n.commitment == c)
            .ok_or_else(|| anyhow!("{} not discovered", dep.name))?;
        let fresh = NoteRecord::from_discovered(n);
        let rec = f.kao.record(c)?;
        let ins = s
            .activity
            .commitments
            .get(&c)
            .ok_or_else(|| anyhow!("{} not in the activity", dep.name))?;
        check!(
            fresh.note == dep.prepared.note
                && fresh.status == NoteStatus::Pending
                && fresh.spent.is_none()
                && fresh.inserted == *ins
                && ins.kind == InsertKind::Deposit
                && ins.meta.position.block == dep.block
                && rec.note == dep.prepared.note
                && rec.status == NoteStatus::Pending,
            "{}: discovered record differs from the deposit",
            dep.name
        );
    }
    check!(
        discover(&f.dave.keys, f.dave.owner(), &s.logs, &s.activity)?.is_empty(),
        "Dave discovered Kao's deposits"
    );
    println!("  ✓ rescan: 4/4 deposits discovered as NoteRecords (Pending: no association set yet); Dave finds none");
    Ok(())
}

pub(super) async fn send_approvals(ctx: &Ctx, f: &Flow, approvals: &[TxRequest]) -> Result<()> {
    for (i, a) in approvals.iter().enumerate() {
        f.send_tx(ctx, &format!("approval {i}"), &f.kao.actor, a)
            .await?;
    }
    Ok(())
}

/// Harness setup: leave an allowance of `amount` for the Entrypoint (as an earlier dapp would).
async fn set_allowance(ctx: &Ctx, f: &Flow, token: AlloyAddress, amount: U256) -> Result<()> {
    f.chain
        .send(
            "set an allowance",
            &f.kao.actor,
            token,
            erc20_approve_calldata(ctx.deployed.entrypoint, amount),
            U256::ZERO,
        )
        .await?;
    Ok(())
}

async fn token_balances<P: alloy::providers::Provider>(
    erc: &IMockERC20::IMockERC20Instance<P>,
    kao: AlloyAddress,
    ep: AlloyAddress,
    pool: AlloyAddress,
) -> Result<(U256, U256, U256)> {
    Ok((
        erc.balanceOf(kao).call().await?,
        erc.balanceOf(ep).call().await?,
        erc.balanceOf(pool).call().await?,
    ))
}

/// The depositor paid the cost, the Entrypoint kept the fee, the pool holds the value.
async fn check_token_deltas<P: alloy::providers::Provider>(
    erc: &IMockERC20::IMockERC20Instance<P>,
    kao: AlloyAddress,
    ep: AlloyAddress,
    pool: AlloyAddress,
    before: (U256, U256, U256),
    prepared: &PreparedDeposit,
) -> Result<()> {
    let after = token_balances(erc, kao, ep, pool).await?;
    let value = U256::from(prepared.note.value);
    check!(
        after.0 == before.0 - prepared.cost
            && after.1 == before.1 + (prepared.cost - value)
            && after.2 == before.2 + value,
        "mUSD balances after the deposit"
    );
    Ok(())
}
