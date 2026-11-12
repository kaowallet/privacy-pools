//! Section 12 — Deposit (live): `validate_deposit` against each live asset config and
//! against the fee the Entrypoint charged in real deposits, `match_deposit`
//! on live receipts (native, USDC, the 9-log USDT one, the latest deposits),
//! the live calldata re-encoded byte-exact by `abi::deposit_calldata`,
//! `erc20_allowance` / `plan_approvals` against live allowances (incl. the
//! Entrypoint's non-zero, one-way allowance to the PoolVault), and read-only
//! `eth_call` replays: the crate's ceremony-key deposit proof as a
//! three-way differential (refused by the live verifier; accepted end to end
//! on live state when only the deposit verifier's code is the ceremony
//! verifier, by state override; refused there with a bent proof), a landed
//! deposit (accepted at its parent block, `CommitmentAlreadyUsed` at head), a
//! stale `msg.value` and an ERC-20 deposit without allowance.

use std::collections::BTreeSet;

use alloy::primitives::{Address as A, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;
use anyhow::anyhow;
use privacy_pools::v2::abi::{self, AssetConfig};
use privacy_pools::v2::flow::deposit::{match_deposit, plan_approvals, validate_deposit};
use privacy_pools::v2::flow::gates::Revert;
use privacy_pools::v2::flow::journal::{reconcile, OpOutcome, PendingOp};
use privacy_pools::v2::flow::{FlowError, TxRequest};
use privacy_pools::v2::{self, ChainEvent, Circuit, Event, NoteData};
use privacy_pools::{to_alloy_address, Address, Field};
use serde_json::Value;

use crate::expect;
use crate::flow_account::check_revert;
use crate::live::{ceremony_code, fe, fixture, groth16, h, problems, Ctx, LiveTx};
use crate::raw::{self, a_at, bool_at, cd, topic_addr, u_at, view, w_a, w_u, Call, Out};
use crate::report::Report;

fn native() -> A {
    to_alloy_address(v2::NATIVE_ASSET)
}

fn dead() -> A {
    "0x000000000000000000000000000000000000dEaD"
        .parse()
        .unwrap()
}

/// `Entrypoint.assets(asset)` decoded by hand at `block`.
async fn raw_config<P: Provider>(
    c: &Ctx<'_, P>,
    asset: A,
    block: Option<u64>,
) -> anyhow::Result<AssetConfig> {
    let r = view(
        c.p,
        c.d.entrypoint,
        cd("assets(address)", &[w_a(asset)]),
        block,
    )
    .await?;
    Ok(AssetConfig {
        enabled: bool_at(&r, 0)?,
        minAmount: u_at(&r, 1)?,
        vettingFeeBPS: u_at(&r, 2)?,
        maxRelayFee: u_at(&r, 3)?,
    })
}

/// What `validate_deposit` must return, by this harness's arithmetic.
fn expected_cost(cfg: &AssetConfig, value: u128) -> Option<U256> {
    let v = U256::from(value);
    (cfg.enabled && v >= cfg.minAmount && value != 0 && cfg.vettingFeeBPS < U256::from(10_000))
        .then(|| v + v * cfg.vettingFeeBPS / U256::from(10_000))
}

fn approve(token: A, spender: A, amount: U256) -> TxRequest {
    TxRequest {
        to: token,
        value: U256::ZERO,
        data: cd("approve(address,uint256)", &[w_a(spender), w_u(amount)]).into(),
    }
}

/// A live deposit, decoded by hand.
struct Dep {
    t: LiveTx,
    commitment: Field,
    token: A,
    value: u128,
    /// PoolVault `Deposited` (block, logIndex).
    at: (u64, u64),
    /// Entrypoint `Deposited._fee`.
    fee: U256,
    /// The calldata, decoded by hand (own declarations).
    call: raw::sol::depositCall,
}

async fn load<P: Provider>(c: &Ctx<'_, P>, hash: B256) -> anyhow::Result<Dep> {
    let t = c.fetch(hash).await?;
    if t.input.get(..4) != Some(&raw::sol::depositCall::SELECTOR[..]) || t.to != c.d.entrypoint {
        anyhow::bail!("{hash} is not an Entrypoint.deposit");
    }
    let call = raw::sol::depositCall::abi_decode(&t.input)?;
    let sig = call._proof.pubSignals;
    if raw::deposit_context(&call._noteData) != sig[3] {
        anyhow::bail!("{hash}: proof context != keccak(abi.encode(noteData)) % p");
    }
    let commitment = raw::field_u(sig[0])?;
    let token = A::from_word(B256::from(sig[1].to_be_bytes::<32>()));
    let value: u128 = sig[2].try_into()?;
    let pool = t
        .raw
        .iter()
        .find(|l| l.address == c.d.pool_vault && l.topics.first() == Some(&c.topics.deposited_pool))
        .ok_or_else(|| anyhow!("{hash}: no PoolVault Deposited log"))?;
    if raw::field_u(u_at(&pool.data, 0)?)? != commitment
        || u_at(&pool.data, 1)? != U256::from(value)
        || topic_addr(&pool.topics[1]) != token
    {
        anyhow::bail!("{hash}: PoolVault Deposited log differs from the calldata");
    }
    let ep = t
        .raw
        .iter()
        .find(|l| {
            l.address == c.d.entrypoint && l.topics.first() == Some(&c.topics.deposited_entrypoint)
        })
        .ok_or_else(|| anyhow!("{hash}: no Entrypoint Deposited log"))?;
    let fee = u_at(&ep.data, 1)?;
    Ok(Dep {
        at: (pool.block, pool.index),
        fee,
        commitment,
        token,
        value,
        t,
        call,
    })
}

pub async fn run<P: Provider>(rep: &mut Report, c: &Ctx<'_, P>) -> anyhow::Result<()> {
    let d = c.d;
    let s = c.syncer;

    // --- asset configs ----------------------------------------------------------------
    let values: [u128; 6] = [
        0,
        1,
        999_999,
        1_000_000,
        10_000_000_000_000_000,
        u64::MAX as u128,
    ];
    let mut bad = Vec::new();
    let mut usdc_cfg = None;
    for &(name, asset, ..) in expect::ASSETS {
        let asset: A = format!("0x{asset}").parse()?;
        let cfg = s.asset_config(c.p, asset).await?;
        let r = raw_config(c, asset, None).await?;
        if (
            cfg.enabled,
            cfg.minAmount,
            cfg.vettingFeeBPS,
            cfg.maxRelayFee,
        ) != (r.enabled, r.minAmount, r.vettingFeeBPS, r.maxRelayFee)
        {
            bad.push(format!("{name}: asset_config differs from the raw read"));
        }
        for v in values {
            let got = validate_deposit(&cfg, v).ok();
            if got != expected_cost(&r, v) {
                bad.push(format!(
                    "{name} value {v}: got {got:?}, want {:?}",
                    expected_cost(&r, v)
                ));
            }
        }
        if name == "USDC" {
            usdc_cfg = Some(cfg);
        }
    }
    let off = raw_config(c, dead(), None).await?;
    if off.enabled || validate_deposit(&off, 1_000_000).is_ok() {
        bad.push("an unconfigured asset is not refused".into());
    }
    problems(
        rep,
        "asset_config = raw Entrypoint.assets; validate_deposit = independent cost / refusal for 6 values × ETH, USDC, USDT; unconfigured asset refused",
        &bad,
        String::new(),
    );

    // --- live deposit receipts -------------------------------------------------------------
    let mut hashes: Vec<(String, B256)> = expect::DEPOSIT_TXS
        .iter()
        .map(|(n, h)| Ok((n.to_string(), h.parse()?)))
        .collect::<anyhow::Result<_>>()?;
    let mut seen: BTreeSet<B256> = hashes.iter().map(|x| x.1).collect();
    for e in c.logs.events().iter().rev() {
        if hashes.len() >= expect::DEPOSIT_TXS.len() + 6 {
            break;
        }
        if let Event::Deposited { .. } = e.event {
            let tx = B256::from(e.meta.tx_hash);
            if seen.insert(tx) {
                hashes.push(("recent".into(), tx));
            }
        }
    }
    let mut deps = Vec::new();
    let mut bad_load = Vec::new();
    for (name, hash) in &hashes {
        match load(c, *hash).await {
            Ok(dep) => deps.push((name.clone(), dep)),
            Err(e) => bad_load.push(format!("{name} {}: {e:#}", h(*hash))),
        }
    }
    problems(
        rep,
        "live deposits: calldata decoded by hand (selector, context = keccak(abi.encode(noteData)) % p), PoolVault + Entrypoint Deposited logs found",
        &bad_load,
        format!("{} deposits ({} recorded + latest)", deps.len(), expect::DEPOSIT_TXS.len()),
    );
    let mut bad_scan = Vec::new();
    let mut bad_match = Vec::new();
    let mut bad_neg = Vec::new();
    let mut bad_fee = Vec::new();
    let mut bad_journal = Vec::new();
    let mut usdt_logs = None;
    for (name, dep) in &deps {
        let tag = format!("{name} {}", h(dep.t.hash));
        if name.starts_with("USDT") {
            usdt_logs = Some(dep.t.raw.len());
        }
        let events = match c.events(&dep.t) {
            Ok(e) => e,
            Err(e) => {
                bad_match.push(format!("{tag}: decode_logs {e}"));
                continue;
            }
        };
        // Receipt decode = getLogs decode (another log source).
        if events.iter().any(|e| c.scanned(e) != Some(e)) {
            bad_scan.push(tag.clone());
        }
        match match_deposit(&events, dep.commitment) {
            Some(m)
                if (m.position.block, m.position.log_index) == dep.at
                    && m.tx_hash == dep.t.hash.0 => {}
            other => bad_match.push(format!("{tag}: {other:?}, want {:?}", dep.at)),
        }
        // Negative controls: another commitment, no LeavesInserted, a forged timestamp.
        let no_li: Vec<ChainEvent> = events
            .iter()
            .filter(|e| !matches!(e.event, Event::LeavesInserted { .. }))
            .cloned()
            .collect();
        let mut forged = events.clone();
        for e in &mut forged {
            e.meta.block_timestamp = Some(dep.t.ts + 1);
        }
        let negs = [
            match_deposit(&events, Field::from(12_345u64)).is_none(),
            match_deposit(&no_li, dep.commitment).is_none(),
            match_deposit(&forged, dep.commitment).is_none(),
        ];
        if negs != [true; 3] {
            bad_neg.push(format!("{tag}: {negs:?}"));
        }
        // The cost validate_deposit computes = what the Entrypoint charged,
        // under the config in force (state at the parent block).
        let cfg = raw_config(c, dep.token, Some(dep.t.block - 1)).await?;
        let want = U256::from(dep.value) + dep.fee;
        let native_paid = dep.token != native() || dep.t.value == want;
        if validate_deposit(&cfg, dep.value).ok() != Some(want) || !native_paid {
            bad_fee.push(format!(
                "{tag}: validate_deposit {:?}, charged value + fee {want}, msg.value {}",
                validate_deposit(&cfg, dep.value).ok(),
                dep.t.value
            ));
        }
        match reconcile(
            &PendingOp::Deposit {
                commitment: dep.commitment,
                tx_hash: Some(dep.t.hash.0),
            },
            c.activity,
            c.keystore,
        ) {
            OpOutcome::Landed { at } if (at.position.block, at.position.log_index) == dep.at => {}
            other => bad_journal.push(format!("{tag}: {other:?}")),
        }
    }
    problems(
        rep,
        "  every receipt event (Syncer::decode_logs) = the getLogs-scanned event at its position",
        &bad_scan,
        String::new(),
    );
    problems(
        rep,
        "  match_deposit(receipt, calldata commitment) = the hand-decoded PoolVault Deposited (block, logIndex, tx)",
        &bad_match,
        String::new(),
    );
    problems(
        rep,
        "  match_deposit refuses: another commitment, LeavesInserted dropped, forged timestamp",
        &bad_neg,
        String::new(),
    );
    problems(
        rep,
        "  validate_deposit(config at parent block, value) = value + Entrypoint Deposited._fee (native: = msg.value)",
        &bad_fee,
        String::new(),
    );
    problems(
        rep,
        "  journal::reconcile(Deposit) = Landed at that Deposited",
        &bad_journal,
        String::new(),
    );
    rep.eq(
        "USDT deposit receipt has 9 logs (Approval / Transfer interleaved) and still matches",
        usdt_logs,
        Some(expect::USDT_DEPOSIT_LOGS),
    );
    // Spec L1: the crate's calldata builder re-encodes every live deposit
    // byte-exact from its hand-decoded parts (proof points on BN254).
    let mut bad = Vec::new();
    for (name, dep) in &deps {
        let p = &dep.call._proof;
        let res = groth16(&p.pA, &p.pB, &p.pC, &p.pubSignals).and_then(|(proof, on_curve)| {
            let note = NoteData {
                hint: dep.call._noteData.hint.0,
                data: dep.call._noteData.data.to_vec(),
            };
            let enc = abi::deposit_calldata(&proof, &note, &dep.call._aspCiphertext)
                .map_err(|e| anyhow!("{e}"))?;
            Ok((on_curve, enc.as_ref() == dep.t.input.as_slice()))
        });
        match res {
            Ok((true, true)) => {}
            other => bad.push(format!(
                "{name} {}: (on curve, byte-exact) {other:?}",
                h(dep.t.hash)
            )),
        }
    }
    problems(
        rep,
        "  abi::deposit_calldata(live proof, noteData, aspCiphertext) = the live tx input, byte-exact (proof points on BN254)",
        &bad,
        format!("{} deposits", deps.len()),
    );

    // --- approvals against live allowances ------------------------------------------------------
    let usdc: A = format!("0x{}", expect::ASSETS[1].1).parse()?;
    let usdt: A = format!("0x{}", expect::ASSETS[2].1).parse()?;
    let usdc_cfg = usdc_cfg.ok_or_else(|| anyhow!("no USDC config"))?;
    let needed = validate_deposit(&usdc_cfg, 1_000_000).map_err(|e| anyhow!(fe(&e)))?;
    // (token, owner, spender): depositors → Entrypoint, fresh addresses, and
    // the Entrypoint's own standing allowance to the PoolVault (non-zero and
    // one-way: the reverse pair is 0, so owner / spender order matters).
    let mut owners: Vec<(A, A, A)> = deps
        .iter()
        .filter(|(_, dep)| dep.token != native())
        .map(|(_, dep)| (dep.token, dep.t.from, d.entrypoint))
        .collect();
    owners.push((
        usdc,
        to_alloy_address(Address(rand::random())),
        d.entrypoint,
    ));
    owners.push((
        usdt,
        to_alloy_address(Address(rand::random())),
        d.entrypoint,
    ));
    for token in [usdc, usdt] {
        owners.push((token, d.entrypoint, d.pool_vault));
        owners.push((token, d.pool_vault, d.entrypoint));
    }
    // More ERC-20 depositors (tx senders of the latest ERC-20 deposits), to
    // find a live non-zero residual allowance for the [approve(0), approve(x)]
    // branch.
    let mut more = BTreeSet::new();
    for e in c.logs.events().iter().rev() {
        if more.len() >= 16 {
            break;
        }
        if let Event::Deposited { asset, .. } = &e.event {
            let tx = B256::from(e.meta.tx_hash);
            if to_alloy_address(*asset) != native() && !seen.contains(&tx) {
                more.insert((to_alloy_address(*asset), tx));
            }
        }
    }
    for (token, tx) in more {
        let from = raw::addr(&raw::tx(c.p, tx).await?["from"])?;
        if !owners.contains(&(token, from, d.entrypoint)) {
            owners.push((token, from, d.entrypoint));
        }
    }
    let mut bad = Vec::new();
    let mut nonzero = 0;
    let mut reset_branch = 0;
    let mut residual: Option<(A, A, A, U256)> = None;
    let mut one_way: Vec<(A, A, U256)> = Vec::new();
    for (token, owner, spender) in &owners {
        let got = s.erc20_allowance(c.p, *token, *owner, *spender).await;
        let rawv = u_at(
            &view(
                c.p,
                *token,
                cd("allowance(address,address)", &[w_a(*owner), w_a(*spender)]),
                None,
            )
            .await?,
            0,
        )?;
        if got.as_ref().ok() != Some(&rawv) {
            bad.push(format!(
                "{owner} → {spender}: erc20_allowance {got:?}, raw {rawv}"
            ));
            continue;
        }
        if !rawv.is_zero() {
            nonzero += 1;
            residual.get_or_insert((*token, *owner, *spender, rawv));
        }
        if *owner == d.entrypoint || *owner == d.pool_vault {
            one_way.push((*token, *owner, rawv));
        }
        for need in [needed, rawv, rawv.saturating_add(U256::from(1))] {
            let plan = plan_approvals(*token, *spender, rawv, need);
            let want = if rawv >= need {
                vec![]
            } else if rawv.is_zero() {
                vec![approve(*token, *spender, need)]
            } else {
                reset_branch += 1;
                vec![
                    approve(*token, *spender, U256::ZERO),
                    approve(*token, *spender, need),
                ]
            };
            if plan != want {
                bad.push(format!(
                    "{owner} → {spender}: allowance {rawv}, need {need}: plan of {} txs",
                    plan.len()
                ));
            }
        }
    }
    // The one-way pair: Entrypoint → PoolVault non-zero, PoolVault →
    // Entrypoint zero, for both tokens (a crate swapping owner and spender
    // answers the reverse).
    for token in [usdc, usdt] {
        let fwd = one_way
            .iter()
            .find(|x| x.0 == token && x.1 == d.entrypoint)
            .map(|x| x.2);
        let rev = one_way
            .iter()
            .find(|x| x.0 == token && x.1 == d.pool_vault)
            .map(|x| x.2);
        if !(fwd.is_some_and(|v| !v.is_zero()) && rev == Some(U256::ZERO)) {
            bad.push(format!("{token}: allowance(Entrypoint, PoolVault) {fwd:?}, reverse {rev:?}: want non-zero / 0"));
        }
    }
    if reset_branch == 0 {
        bad.push("the [approve(0), approve(x)] branch was never exercised".into());
    }
    let native_ok = plan_approvals(native(), d.entrypoint, U256::ZERO, needed).is_empty()
        && s.erc20_allowance(c.p, native(), dead(), d.entrypoint)
            .await
            .is_err();
    if !native_ok {
        bad.push("native ETH gets an approval plan or an allowance".into());
    }
    problems(
        rep,
        "erc20_allowance(token, owner, spender) = raw allowance(owner, spender), incl. the one-way Entrypoint → PoolVault pair (non-zero; reverse 0); plan_approvals = [] / [approve(x)] / [approve(0), approve(x)] (independent calldata, each branch hit); native: none",
        &bad,
        format!(
            "{} (owner, spender) pairs, {nonzero} with a non-zero live allowance; reset branch hit {reset_branch}×",
            owners.len()
        ),
    );
    // A live residual allowance: the plan resets it first, and that first
    // approve(0) succeeds from its owner (eth_call).
    match residual {
        Some((token, owner, spender, current)) => {
            let need = current.saturating_add(U256::from(1));
            let plan = plan_approvals(token, spender, current, need);
            let out = raw::call(c.p, &Call::to(token, plan[0].data.to_vec()).from(owner), Some(c.head)).await?;
            rep.check(
                format!("live residual allowance {current} of {owner} → {spender}: plan [approve(0), approve({need})], approve(0) succeeds (eth_call from the owner)"),
                current < need && plan.len() == 2 && matches!(out, Out::Ok(_)),
                "",
            );
        }
        None => rep.info(
            "no sampled depositor has a residual allowance (exact approvals): the [approve(0), approve(x)] branch is not exercised live",
        ),
    }
    // The planned approve succeeds as an eth_call from a fresh owner.
    let owner = to_alloy_address(Address(rand::random()));
    let plan = plan_approvals(usdc, d.entrypoint, U256::ZERO, needed);
    let out = raw::call(
        c.p,
        &Call::to(usdc, plan[0].data.to_vec()).from(owner),
        Some(c.head),
    )
    .await?;
    rep.check(
        "eth_call: the planned USDC approve(Entrypoint, cost) succeeds and returns true",
        matches!(&out, Out::Ok(r) if bool_at(r, 0).unwrap_or(false)),
        "",
    );

    // --- the crate's deposit proof against live state ------------------------------------------
    // A three-way differential at head, all eth_call: the crate's
    // ceremony-key proof (fixture) is refused by the live deposit verifier,
    // accepted end to end (Entrypoint → PoolVault → state tree) when only
    // the deposit verifier's code is the ceremony verifier (state override),
    // and refused there again with one bit of pA flipped — so the refusal
    // is about the keys, and the acceptance is about this proof.
    let ceremony: Value = serde_json::from_slice(&fixture("deposit/ceremony_proof_a.json")?)?;
    let calldata = raw::unhex(
        ceremony["calldata"]
            .as_str()
            .ok_or_else(|| anyhow!("calldata"))?,
    )?;
    let call = raw::sol::depositCall::abi_decode(&calldata)?;
    let sig = call._proof.pubSignals;
    let ctx_ok = raw::deposit_context(&call._noteData) == sig[3]
        && v2::deposit_context(&NoteData {
            hint: call._noteData.hint.0,
            data: call._noteData.data.to_vec(),
        }) == raw::field_u(sig[3])?;
    let token = A::from_word(B256::from(sig[1].to_be_bytes::<32>()));
    if token != native() {
        return Err(anyhow!(
            "ceremony deposit fixture is not a native deposit ({token})"
        ));
    }
    let value: u128 = sig[2].try_into()?;
    let native_cfg = raw_config(c, native(), Some(c.head)).await?;
    let cost = validate_deposit(&native_cfg, value).map_err(|e| anyhow!(fe(&e)))?;
    let verifier = a_at(
        &view(
            c.p,
            d.pool_vault,
            cd("depositVerifier()", &[]),
            Some(c.head),
        )
        .await?,
        0,
    )?;
    let ceremony_dv = ceremony_code("deposit")?;
    let mut swapped = raw::funded(dead());
    swapped[verifier.to_string()] = serde_json::json!({ "code": raw::hex0x(&ceremony_dv) });
    let mut bent = calldata.clone();
    bent[35] ^= 1; // pA.x, low bit (word 0 after the selector)
    let send = |data: &[u8], o: Value| {
        Call::to(d.entrypoint, data.to_vec())
            .from(dead())
            .value(cost)
            .overrides(o)
    };
    let live = raw::call(c.p, &send(&calldata, raw::funded(dead())), Some(c.head)).await?;
    let accepted = raw::call(c.p, &send(&calldata, swapped.clone()), Some(c.head)).await?;
    let refused_bent = raw::call(c.p, &send(&bent, swapped), Some(c.head)).await?;
    let want = raw::sel("PoolVault_InvalidDepositProof()");
    let mut bad = Vec::new();
    if let Some(b) = check_revert(&live, &Revert::InvalidDepositProof, &want) {
        bad.push(format!("(a) live verifier: {b}"));
    }
    if let Out::Reverted(r) = &accepted {
        bad.push(format!(
            "(b) ceremony verifier: reverted {} {:?}",
            r.message,
            r.data.as_ref().map(|d| raw::hex0x(d))
        ));
    }
    if let Some(b) = check_revert(&refused_bent, &Revert::InvalidDepositProof, &want) {
        bad.push(format!("(c) ceremony verifier, bent pA: {b}"));
    }
    if !ctx_ok {
        bad.push("proof context is not keccak(abi.encode(noteData)) % p (crate / own)".into());
    }
    problems(
        rep,
        "eth_call at head: the crate's ceremony-key deposit proof is accepted on live state when only the deposit verifier's code is the ceremony verifier (state override); refused InvalidDepositProof by the live verifier and with pA bent",
        &bad,
        format!(
            "verifier {verifier}, msg.value = validate_deposit(live ETH config, {value}) = {cost}"
        ),
    );
    rep.eq(
        "  Revert::InvalidDepositProof.flow_error() = VerifierKeyMismatch(Deposit)",
        Revert::InvalidDepositProof.flow_error().map(|e| fe(&e)),
        Some(fe(&FlowError::VerifierKeyMismatch(Circuit::Deposit))),
    );

    // --- read-only replays -----------------------------------------------------------------------
    let Some((_, nat)) = deps.iter().find(|(n, _)| n == "native") else {
        return Err(anyhow!("native deposit not loaded"));
    };
    let replay = Call::to(d.entrypoint, nat.t.input.clone())
        .from(nat.t.from)
        .value(nat.t.value)
        .overrides(raw::funded(nat.t.from));
    let parent = raw::call(c.p, &replay, Some(nat.t.block - 1)).await?;
    rep.check(
        format!(
            "eth_call: the landed native deposit {} at its parent block succeeds (v9 accepts its own pre-ceremony proofs)",
            h(nat.t.hash)
        ),
        matches!(parent, Out::Ok(_)),
        "",
    );
    let again = raw::call(c.p, &replay, Some(c.head)).await?;
    let b1 = check_revert(
        &again,
        &Revert::CommitmentAlreadyUsed,
        &raw::sel("PoolVault_CommitmentAlreadyUsed()"),
    );
    let stale = raw::call(
        c.p,
        &replay.clone().value(nat.t.value + U256::from(1)),
        Some(c.head),
    )
    .await?;
    let b2 = check_revert(
        &stale,
        &Revert::InvalidEthAmount,
        &raw::sel("Entrypoint_InvalidETHAmount()"),
    );
    let op = PendingOp::Deposit {
        commitment: nat.commitment,
        tx_hash: Some(nat.t.hash.0),
    };
    rep.check(
        "  resent at head: CommitmentAlreadyUsed; msg.value + 1: Entrypoint_InvalidETHAmount (raw = crate decode)",
        b1.is_none() && b2.is_none(),
        [b1, b2].into_iter().flatten().collect::<Vec<_>>().join("; "),
    );
    rep.eq(
        "  may_have_landed: CommitmentAlreadyUsed yes; InvalidEthAmount only for a pending deposit",
        (
            Revert::CommitmentAlreadyUsed.may_have_landed(),
            Revert::InvalidEthAmount.may_have_landed(),
            Revert::InvalidEthAmount.may_have_landed_for(&op),
        ),
        (true, false, true),
    );
    // Syncer::preflight (latest) of the same resend, from a funded sender.
    let mut funded = None;
    for who in [nat.t.from, expect::RELAYER_EOA.parse()?, d.pool_vault] {
        if raw::balance(c.p, who, None).await? > nat.t.value * U256::from(2) {
            funded = Some(who);
            break;
        }
    }
    if let Some(who) = funded {
        let tx = TxRequest {
            to: d.entrypoint,
            value: nat.t.value,
            data: nat.t.input.clone().into(),
        };
        let pf = s.preflight(c.p, who, &tx).await;
        rep.eq(
            format!("  Syncer::preflight(resend from funded {who}) = Some(CommitmentAlreadyUsed)"),
            pf.map_err(|e| e.to_string()),
            Ok(Some(Revert::CommitmentAlreadyUsed)),
        );
    } else {
        rep.info("no funded sender found: Syncer::preflight deposit replay skipped");
    }
    if let Some((_, erc)) = deps.iter().find(|(n, _)| n == "USDC") {
        let out = raw::call(
            c.p,
            &Call::to(d.entrypoint, erc.t.input.clone()).from(dead()),
            Some(c.head),
        )
        .await?;
        let bad = check_revert(
            &out,
            &Revert::TransferFromFailed,
            &raw::sel("TransferFromFailed()"),
        );
        let with_eth = raw::call(
            c.p,
            &Call::to(d.entrypoint, erc.t.input.clone())
                .from(dead())
                .value(U256::from(1))
                .overrides(raw::funded(dead())),
            Some(c.head),
        )
        .await?;
        let bad2 = check_revert(
            &with_eth,
            &Revert::EntrypointUnexpectedEthAmount,
            &raw::sel("Entrypoint_UnexpectedETHAmount()"),
        );
        rep.check(
            "eth_call: the USDC deposit from an address without allowance reverts TransferFromFailed; with msg.value 1 Entrypoint_UnexpectedETHAmount",
            bad.is_none() && bad2.is_none(),
            [bad, bad2].into_iter().flatten().collect::<Vec<_>>().join("; "),
        );
    }
    Ok(())
}
