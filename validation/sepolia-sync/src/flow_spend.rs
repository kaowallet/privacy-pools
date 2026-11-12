//! Section 13 — Transact / relayer (live): `verify_spend` on live `Transacted`
//! receipts (self-submitted, relayer-EOA, both relays, `relayBatch`), the
//! crate's transact context on live proofs, the live calldata re-encoded
//! byte-exact by `abi::transact_calldata` / `relay_calldata`,
//! `verify_relayed` on live `Relayed` receipts, and the revert decoder on
//! read-only `eth_call` probes built from a live relayed spend: every
//! `PoolVault.transact` / `PrivacyPoolRelay` refusal up to and including the
//! proof check, and — with the shape's verifier replaced by an always-true
//! stub (state override) — the refusals after it (`CommitmentAlreadyUsed`,
//! `NullifierAlreadySpent`, `StateTreeFull`,
//! `TokenIdMustBeZeroOnInternalTransfer`) and an accepted internal transfer;
//! plus a live ragequit and a paused pool (state override).

use std::collections::{BTreeMap, BTreeSet};

use alloy::primitives::{keccak256, Address as A, Bytes, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::{SolCall, SolValue};
use anyhow::anyhow;
use privacy_pools::v2::abi;
use privacy_pools::v2::flow::gates::{decode_revert, revert_from_rpc_message, Revert};
use privacy_pools::v2::flow::journal::{reconcile, OpOutcome, PendingOp};
use privacy_pools::v2::flow::relayer::{decode_relay_log, verify_relayed};
use privacy_pools::v2::flow::transact::verify_spend;
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{self, Circuit, Event, NoteData, TransactParams};
use privacy_pools::{from_alloy_address, Field};

use crate::expect;
use crate::flow_account::check_revert;
use crate::live::{fe, groth16, h, problems, spread, Ctx, LiveTx};
use crate::raw::sol::{XNoteData, XPayoutRouting, XTransactParams, XTransactProof};
use crate::raw::{self, a_at, cd, topic_addr, u_at, view, w_u, Call, Out};
use crate::report::Report;

fn dead() -> A {
    "0x000000000000000000000000000000000000dEaD"
        .parse()
        .unwrap()
}

/// (what, the call, the expected revert, its expected raw data, its remedy).
type Probe = (&'static str, Call, Revert, Vec<u8>, Option<FlowError>);

#[derive(Clone)]
struct Item {
    proof: XTransactProof,
    params: XTransactParams,
    notes: Vec<XNoteData>,
}

impl Item {
    fn signal(&self, i: usize) -> U256 {
        self.proof.pubSignals[i][0]
    }
    fn fields(&self, i: usize) -> anyhow::Result<Vec<Field>> {
        self.proof.pubSignals[i]
            .iter()
            .map(|x| raw::field_u(*x))
            .collect()
    }
    fn ctx_params(&self) -> TransactParams {
        TransactParams {
            processor: from_alloy_address(self.params.processor),
            data: self.params.data.to_vec(),
        }
    }
    fn ctx_notes(&self) -> Vec<NoteData> {
        self.notes
            .iter()
            .map(|n| NoteData {
                hint: n.hint.0,
                data: n.data.to_vec(),
            })
            .collect()
    }
    /// (N, M) and the proof as a `Groth16Proof` (flat signals), with
    /// whether its points are on BN254.
    fn groth16(&self) -> anyhow::Result<(u8, u8, privacy_pools::Groth16Proof, bool)> {
        let s = &self.proof.pubSignals;
        let flat: Vec<U256> = s.iter().flatten().copied().collect();
        let (proof, on_curve) = groth16(&self.proof.pA, &self.proof.pB, &self.proof.pC, &flat)?;
        Ok((
            s[0].len().try_into()?,
            s[1].len().try_into()?,
            proof,
            on_curve,
        ))
    }
}

/// Spec L1 for one spend item: the crate's builder re-encodes the live
/// input byte-exact (`transact`, `relay`); a `relayBatch` item (no crate
/// builder) as `relay_calldata` = this harness's own `relay` encoding.
fn reencode(kind: &str, item: &Item, input: &[u8]) -> anyhow::Result<()> {
    let (n, m, proof, on_curve) = item.groth16()?;
    if !on_curve {
        anyhow::bail!("proof points are not on BN254");
    }
    let (params, notes) = (item.ctx_params(), item.ctx_notes());
    let (got, want) = match kind {
        "transact" => (
            abi::transact_calldata(&proof, n, m, &params, &notes)?,
            input.to_vec(),
        ),
        "relay" => (
            abi::relay_calldata(&proof, n, m, &params, &notes)?,
            input.to_vec(),
        ),
        _ => (
            abi::relay_calldata(&proof, n, m, &params, &notes)?,
            relay_calldata(item),
        ),
    };
    if got.as_ref() != want.as_slice() {
        anyhow::bail!(
            "{kind}_{n}x{m}: {} bytes vs {} live, not byte-exact",
            got.len(),
            want.len()
        );
    }
    Ok(())
}

/// The spend items of a live tx, from its calldata (own declarations).
fn items(t: &LiveTx) -> anyhow::Result<(&'static str, Vec<Item>)> {
    let sel = t.input.get(..4).ok_or_else(|| anyhow!("empty input"))?;
    if sel == raw::sol::transactCall::SELECTOR {
        let c = raw::sol::transactCall::abi_decode(&t.input)?;
        Ok((
            "transact",
            vec![Item {
                proof: c._proof,
                params: c._transactParams,
                notes: c._noteData,
            }],
        ))
    } else if sel == raw::sol::relayCall::SELECTOR {
        let c = raw::sol::relayCall::abi_decode(&t.input)?;
        Ok((
            "relay",
            vec![Item {
                proof: c._proof,
                params: c._transactParams,
                notes: c._noteData,
            }],
        ))
    } else if sel == raw::sol::relayBatchCall::SELECTOR {
        let c = raw::sol::relayBatchCall::abi_decode(&t.input)?;
        let items = c
            ._proofs
            .into_iter()
            .zip(c._transactParams)
            .zip(c._noteData)
            .map(|((proof, params), notes)| Item {
                proof,
                params,
                notes,
            })
            .collect();
        Ok(("relayBatch", items))
    } else {
        Err(anyhow!("unknown selector {}", raw::hex0x(sel)))
    }
}

fn relay_calldata(item: &Item) -> Vec<u8> {
    raw::sol::relayCall {
        _proof: item.proof.clone(),
        _transactParams: item.params.clone(),
        _noteData: item.notes.clone(),
    }
    .abi_encode()
}

fn transact_calldata(item: &Item) -> Vec<u8> {
    raw::sol::transactCall {
        _proof: item.proof.clone(),
        _transactParams: item.params.clone(),
        _noteData: item.notes.clone(),
    }
    .abi_encode()
}

pub async fn run<P: Provider>(rep: &mut Report, c: &Ctx<'_, P>) -> anyhow::Result<()> {
    let d = c.d;
    let relay_full: A = expect::RELAY_FULL.parse()?;
    let relay_only: A = expect::RELAY_ONLY.parse()?;
    let eoa: A = expect::RELAYER_EOA.parse()?;

    // --- which live spends -------------------------------------------------------------
    let mut hashes: Vec<(String, B256)> = expect::SPEND_TXS
        .iter()
        .map(|(n, h)| Ok((n.to_string(), h.parse()?)))
        .collect::<anyhow::Result<_>>()?;
    let mut seen: BTreeSet<B256> = hashes.iter().map(|x| x.1).collect();
    let mut by_caller: BTreeMap<&str, Vec<B256>> = BTreeMap::new();
    for e in c.logs.events() {
        if let Event::Transacted { caller, .. } = &e.event {
            let c = privacy_pools::to_alloy_address(*caller);
            let k = if c == relay_full {
                "relay 0x7430cc"
            } else if c == relay_only {
                "relay 0x762665"
            } else if c == eoa {
                "relayer EOA"
            } else {
                "self-submitted"
            };
            let v = by_caller.entry(k).or_default();
            let tx = B256::from(e.meta.tx_hash);
            if v.last() != Some(&tx) {
                v.push(tx);
            }
        }
    }
    for (k, v) in &by_caller {
        for tx in spread(v, 3) {
            if seen.insert(tx) {
                hashes.push((format!("sampled {k}"), tx));
            }
        }
    }

    // --- receipts -------------------------------------------------------------------------
    let mut bad_load = Vec::new();
    let mut bad_scan = Vec::new();
    let mut bad_spend = Vec::new();
    let mut bad_neg = Vec::new();
    let mut bad_ctx = Vec::new();
    let mut bad_foot = Vec::new();
    let mut bad_journal = Vec::new();
    let mut bad_relayed = Vec::new();
    let mut bad_batch = Vec::new();
    let mut bad_enc = Vec::new();
    let mut enc_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut n_items, mut n_relayed) = (0, 0);
    let mut probe_base: Option<(LiveTx, Item)> = None;
    let mut other_nullifier: Option<Field> = None;
    for (name, hash) in &hashes {
        let tag = format!("{name} {}", h(*hash));
        let t = match c.fetch(*hash).await {
            Ok(t) if t.success => t,
            Ok(_) => {
                bad_load.push(format!("{tag}: failed tx"));
                continue;
            }
            Err(e) => {
                bad_load.push(format!("{tag}: {e:#}"));
                continue;
            }
        };
        let (kind, list) = match items(&t) {
            Ok(x) => x,
            Err(e) => {
                bad_load.push(format!("{tag}: {e:#}"));
                continue;
            }
        };
        *counts.entry(kind).or_default() += 1;
        let events = match c.events(&t) {
            Ok(e) => e,
            Err(e) => {
                bad_load.push(format!("{tag}: decode_logs {e}"));
                continue;
            }
        };
        if events.iter().any(|e| c.scanned(e) != Some(e)) {
            bad_scan.push(tag.clone());
        }
        // Hand-decoded Transacted logs: (commitments, nullifiers, asset, withdrawn, caller, index).
        let mut transacted = Vec::new();
        for l in &t.raw {
            if l.address == d.pool_vault && l.topics.first() == Some(&c.topics.transacted) {
                transacted.push((
                    raw::dyn_u256s(&l.data, 0)?,
                    raw::dyn_u256s(&l.data, 1)?,
                    topic_addr(&l.topics[1]),
                    u_at(&l.data, 2)?,
                    topic_addr(&l.topics[2]),
                    l.index,
                ));
            }
        }
        if transacted.len() != list.len() {
            bad_load.push(format!(
                "{tag}: {} items, {} Transacted logs",
                list.len(),
                transacted.len()
            ));
            continue;
        }
        for (k, item) in list.iter().enumerate() {
            n_items += 1;
            let nulls = item.fields(0)?;
            let comms = item.fields(1)?;
            let raw_n = &item.proof.pubSignals[0];
            let raw_c = &item.proof.pubSignals[1];
            let Some(log) = transacted.iter().find(|x| &x.1 == raw_n && &x.0 == raw_c) else {
                bad_spend.push(format!(
                    "{tag}#{k}: no Transacted log with the calldata's arrays"
                ));
                continue;
            };
            match verify_spend(&events, &nulls, &comms) {
                Ok(m)
                    if m.position.log_index == log.5
                        && m.position.block == t.block
                        && m.tx_hash == t.hash.0 => {}
                other => bad_spend.push(format!(
                    "{tag}#{k}: {:?}, want log {}",
                    other.map_err(|e| fe(&e)),
                    log.5
                )),
            }
            // Negatives: outputs reordered, another tx's nullifier, nothing.
            let mut rev = comms.clone();
            rev.reverse();
            let mut negs = vec![
                verify_spend(&events, &[], &comms).is_err(),
                verify_spend(&events, &nulls, &[]).is_err(),
            ];
            if comms.len() > 1 && rev != comms {
                negs.push(verify_spend(&events, &nulls, &rev).is_err());
            }
            if let Some(o) = other_nullifier {
                negs.push(verify_spend(&events, &[o], &comms).is_err());
            }
            if negs.iter().any(|ok| !ok) {
                bad_neg.push(format!("{tag}#{k}: {negs:?}"));
            }
            other_nullifier = nulls.first().copied();
            match reencode(kind, item, &t.input) {
                Ok(()) => *enc_counts.entry(kind).or_default() += 1,
                Err(e) => bad_enc.push(format!("{tag}#{k}: {e:#}")),
            }
            // The live proof's context = the crate's and this harness's
            // keccak(abi.encode(params, noteData)) % p.
            let crate_ctx = v2::transact_context(&item.ctx_params(), &item.ctx_notes());
            let own_ctx = raw::context(&item.params, &item.notes);
            if crate_ctx != raw::field_u(item.signal(7))? || own_ctx != item.signal(7) {
                bad_ctx.push(format!("{tag}#{k}"));
            }
            // Footprint: processor, caller, withdrawn, asset.
            let processor = item.params.processor;
            let want_processor = if kind == "transact" { t.from } else { t.to };
            let amount = item.signal(5);
            let token = A::from_word(B256::from(item.signal(6).to_be_bytes::<32>()));
            let want_asset = if amount.is_zero() { A::ZERO } else { token };
            if processor != want_processor
                || log.4 != processor
                || log.3 != amount
                || log.2 != want_asset
            {
                bad_foot.push(format!(
                    "{tag}#{k}: processor {processor}, caller {}, withdrawn {}, asset {}",
                    log.4, log.3, log.2
                ));
            }
            match reconcile(
                &PendingOp::Transact {
                    nullifiers: nulls.clone(),
                    commitments: comms.clone(),
                    tx_hash: Some(t.hash.0),
                },
                c.activity,
                c.keystore,
            ) {
                OpOutcome::Landed { at } if at.position.log_index == log.5 => {}
                other => bad_journal.push(format!("{tag}#{k}: {other:?}")),
            }
            let routing = XPayoutRouting::abi_decode(&item.params.data);
            match kind {
                "relay" => {
                    n_relayed += 1;
                    let routing = routing?;
                    let fee = routing.feeAmount;
                    let want_amount: u128 = (amount - fee).try_into()?;
                    let rl = t
                        .raw
                        .iter()
                        .find(|l| l.address == t.to && l.topics.first() == Some(&c.topics.relayed))
                        .ok_or_else(|| anyhow!("{tag}: no Relayed log"))?;
                    let hand = (
                        topic_addr(&rl.topics[1]),
                        topic_addr(&rl.topics[2]),
                        topic_addr(&rl.topics[3]),
                        u_at(&rl.data, 0)?,
                        u_at(&rl.data, 1)?,
                        u_at(&rl.data, 2)?,
                    );
                    let want_fee_recipient = if routing.feeRecipient.is_zero() {
                        t.from
                    } else {
                        routing.feeRecipient
                    };
                    let facts = (
                        token,
                        routing.recipient,
                        want_fee_recipient,
                        U256::from(want_amount),
                        fee,
                        t.value,
                    );
                    if hand != facts || routing.nativeGas != t.value {
                        bad_relayed.push(format!(
                            "{tag}: Relayed log {hand:?} != calldata facts {facts:?}"
                        ));
                    }
                    let pp_token = from_alloy_address(token);
                    match verify_relayed(&t.logs, &item.ctx_params(), pp_token, want_amount) {
                        Ok(e) => {
                            let got = (
                                privacy_pools::to_alloy_address(e.asset),
                                privacy_pools::to_alloy_address(e.recipient),
                                privacy_pools::to_alloy_address(e.fee_recipient),
                                e.recipient_amount,
                                e.fee,
                                e.gas_funding,
                            );
                            if got != hand
                                || e.relay != t.to
                                || e.meta.map(|m| m.position.log_index) != Some(rl.index)
                            {
                                bad_relayed.push(format!(
                                    "{tag}: verify_relayed {got:?} != hand {hand:?}"
                                ));
                            }
                        }
                        Err(e) => bad_relayed.push(format!("{tag}: {}", fe(&e))),
                    }
                    let wrong_amount =
                        verify_relayed(&t.logs, &item.ctx_params(), pp_token, want_amount + 1)
                            .is_err();
                    let wrong_token = verify_relayed(
                        &t.logs,
                        &item.ctx_params(),
                        from_alloy_address(dead()),
                        want_amount,
                    )
                    .is_err();
                    if !wrong_amount || !wrong_token {
                        bad_relayed.push(format!("{tag}: wrong amount / token accepted"));
                    }
                    if probe_base.is_none() && t.to == relay_full && t.value.is_zero() {
                        probe_base = Some((
                            LiveTx {
                                hash: t.hash,
                                from: t.from,
                                to: t.to,
                                value: t.value,
                                input: t.input.clone(),
                                block: t.block,
                                success: t.success,
                                raw: t.raw.clone(),
                                logs: t.logs.clone(),
                                ts: t.ts,
                            },
                            item.clone(),
                        ));
                    }
                }
                "relayBatch" if k == 0 => {
                    let batch = t
                        .raw
                        .iter()
                        .filter(|l| {
                            l.address == t.to && l.topics.first() == Some(&c.topics.relayed_batch)
                        })
                        .count();
                    let none_decode = t
                        .logs
                        .iter()
                        .all(|l| matches!(decode_relay_log(l, t.to), Ok(None)));
                    let refused = matches!(
                        verify_relayed(&t.logs, &item.ctx_params(), from_alloy_address(t.to), 1),
                        Err(FlowError::Invalid(_))
                    );
                    if batch != 1 || !none_decode || !refused {
                        bad_batch.push(format!("{tag}: RelayedBatch logs {batch}, decode_relay_log none {none_decode}, refused {refused}"));
                    }
                }
                _ => {}
            }
        }
    }
    problems(
        rep,
        "live spends: tx + receipt fetched, calldata decoded by hand (transact / relay / relayBatch), one Transacted per item",
        &bad_load,
        format!("{} txs {counts:?}, {n_items} items", hashes.len()),
    );
    problems(
        rep,
        "  every receipt event = the getLogs-scanned event",
        &bad_scan,
        String::new(),
    );
    problems(
        rep,
        "  verify_spend(receipt, calldata nullifiers, commitments) = the hand-decoded Transacted (block, logIndex, tx)",
        &bad_spend,
        String::new(),
    );
    problems(
        rep,
        "  verify_spend refuses: no nullifiers, no outputs, outputs reordered, another tx's nullifier",
        &bad_neg,
        String::new(),
    );
    problems(
        rep,
        "  live proof context = v2::transact_context = own keccak(abi.encode(params, noteData)) % p",
        &bad_ctx,
        String::new(),
    );
    problems(
        rep,
        "  abi::transact_calldata / relay_calldata(live proof, N, M, params, noteData) = the live tx input, byte-exact (points on BN254); relayBatch items: relay_calldata = own relay encoding",
        &bad_enc,
        format!("items re-encoded per kind {enc_counts:?}"),
    );
    if counts.contains_key("relayBatch") {
        rep.info("relayBatch txs are not re-encoded whole: the crate has no relayBatch builder (batches are a documented limitation)");
    }
    problems(
        rep,
        "  footprint: processor = sender (transact) / relay (relay*), Transacted.caller = processor, withdrawn = amountOut, asset = tokenIdOut or 0",
        &bad_foot,
        String::new(),
    );
    problems(
        rep,
        "  journal::reconcile(Transact) = Landed at that Transacted",
        &bad_journal,
        String::new(),
    );
    problems(
        rep,
        "  verify_relayed(relay() receipt) = hand-decoded Relayed = calldata routing (fee recipient defaults to the sender, gasFunding = msg.value); wrong amount / token refused",
        &bad_relayed,
        format!("{n_relayed} relay() spends"),
    );
    problems(
        rep,
        "  relayBatch receipts: one RelayedBatch, decode_relay_log → None for every log, verify_relayed refuses (batches not covered)",
        &bad_batch,
        String::new(),
    );

    // --- revert probes (eth_call, read-only) ---------------------------------------------------
    let (base_tx, base) =
        probe_base.ok_or_else(|| anyhow!("no relay() spend through 0x7430cc with msg.value 0"))?;
    rep.info(format!(
        "probes built from the live relayed spend {}",
        h(base_tx.hash)
    ));
    let at = Some(c.head);
    let st = c
        .syncer
        .current_state_root(c.p, at)
        .await?
        .ok_or_else(|| anyhow!("no state root"))?;
    let ks = c.syncer.current_keystore_root(c.p, at).await?;
    let asp = c
        .syncer
        .latest_asp_root(c.p, at)
        .await?
        .ok_or_else(|| anyhow!("no ASP root"))?;
    let other_asp = c
        .logs
        .events()
        .iter()
        .rev()
        .find_map(|e| match &e.event {
            Event::AspRootUpdated { root, .. } if *root != asp => Some(*root),
            _ => None,
        })
        .ok_or_else(|| anyhow!("one ASP root only"))?;
    let u = |f: Field| U256::from_be_bytes(f.to_bytes_be());
    // Direct PoolVault.transact probes: the live item re-addressed to a
    // throwaway processor, its context signal recomputed (own encoding) so
    // the context check passes and each later check is reached in turn.
    let mut direct = base.clone();
    direct.params.processor = dead();
    direct.proof.pubSignals[7][0] = raw::context(&direct.params, &direct.notes);
    let with = |f: &dyn Fn(&mut Item)| {
        let mut i = direct.clone();
        f(&mut i);
        i
    };
    let fresh = |i: &mut Item| {
        i.proof.pubSignals[2][0] = u(st);
        i.proof.pubSignals[3][0] = u(ks);
        i.proof.pubSignals[4][0] = u(asp);
    };
    let pool = d.pool_vault;
    let shape = |i: &Item| Circuit::Transact {
        inputs: i.proof.pubSignals[0].len() as u8,
        outputs: i.proof.pubSignals[1].len() as u8,
    };
    let circuit = shape(&base);
    let no_ctx = with(&|i| i.notes[0].hint.0[0] ^= 1);
    let bad_ks = with(&|i| {
        fresh(i);
        i.proof.pubSignals[3][0] = U256::from(12_345);
    });
    let bad_asp = with(&|i| {
        fresh(i);
        i.proof.pubSignals[4][0] = u(other_asp);
    });
    let junk = with(&|i| fresh(i));
    let six = with(&|i| {
        fresh(i);
        let n = i.proof.pubSignals[0][0];
        i.proof.pubSignals[0] = (0..6u64).map(|k| n + U256::from(k)).collect();
    });
    let token_hi = with(&|i| {
        fresh(i);
        i.proof.pubSignals[6][0] = U256::from(1) << 160;
    });
    // Relay probes keep the live processor (the relay) and context.
    let relayed = |f: &dyn Fn(&mut Item)| {
        let mut i = base.clone();
        f(&mut i);
        i
    };
    let relay_fresh = relayed(&|i| fresh(i));
    let zero_out = relayed(&|i| i.proof.pubSignals[5][0] = U256::ZERO);
    let routing = XPayoutRouting::abi_decode(&base.params.data)?;
    let reroute = |r: XPayoutRouting| relayed(&|i| i.params.data = Bytes::from(r.abi_encode()));
    let no_recipient = reroute(XPayoutRouting {
        recipient: A::ZERO,
        ..routing.clone()
    });
    let big_fee = reroute(XPayoutRouting {
        feeAmount: base.signal(5) + U256::from(1),
        ..routing.clone()
    });
    let m = base.proof.pubSignals[1].len() as u64;
    let word = |x: u64| w_u(U256::from(x));
    let unsupported = {
        let mut v =
            raw::sel("TransactVerifierRouter_UnsupportedCircuitConfiguration(uint256,uint256)")
                .to_vec();
        v.extend_from_slice(&word(6));
        v.extend_from_slice(&word(m));
        v
    };
    let not_canonical = {
        let mut v = raw::sel("ProofLib_TokenIdNotCanonical(uint256)").to_vec();
        v.extend_from_slice(&w_u(U256::from(1) << 160));
        v
    };
    let beef: A = "0x000000000000000000000000000000000000bEEF".parse()?;
    let batch = |n: usize, params: usize| -> Vec<u8> {
        raw::sol::relayBatchCall {
            _proofs: vec![base.proof.clone(); n],
            _transactParams: vec![base.params.clone(); params],
            _noteData: vec![base.notes.clone(); n],
        }
        .abi_encode()
    };
    let paused = raw::paused_override(pool, None);
    // Sanity of the override itself: paused() reads true under it.
    let p_under = raw::call(
        c.p,
        &Call::to(pool, cd("paused()", &[])).overrides(paused.clone()),
        at,
    )
    .await?;
    rep.check(
        "state override: PoolVault.paused() reads true with the OZ Pausable ERC-7201 slot set (no tx sent)",
        matches!(&p_under, Out::Ok(r) if raw::bool_at(r, 0).unwrap_or(false)),
        format!("slot {}", raw::pausable_slot()),
    );
    #[rustfmt::skip]
    let probes: Vec<Probe> = vec![
        ("transact from a non-processor", Call::to(pool, transact_calldata(&direct)).from(beef),
            Revert::InvalidProcessor, raw::sel("PoolVault_InvalidProcessor()").to_vec(), None),
        ("noteData hint changed after proving", Call::to(pool, transact_calldata(&no_ctx)).from(dead()),
            Revert::ProofContextMismatch, raw::sel("PoolVault_ProofContextMismatch()").to_vec(), None),
        ("the live proof (re-addressed) at head: its state root left the ring", Call::to(pool, transact_calldata(&direct)).from(dead()),
            Revert::UnknownStateRoot, raw::sel("PoolVault_UnknownStateRoot()").to_vec(), Some(FlowError::StateRootStale)),
        ("current state root, unknown keystore root", Call::to(pool, transact_calldata(&bad_ks)).from(dead()),
            Revert::UnknownKeystoreRoot, raw::sel("PoolVault_UnknownKeystoreRoot()").to_vec(), Some(FlowError::KeystoreRootStale)),
        ("current roots, a superseded ASP root", Call::to(pool, transact_calldata(&bad_asp)).from(dead()),
            Revert::InvalidAspRoot, raw::sel("PoolVault_InvalidASPRoot()").to_vec(), Some(FlowError::AspRootStale)),
        ("all roots current: the verifier rejects the (re-signalled) proof", Call::to(pool, transact_calldata(&junk)).from(dead()),
            Revert::InvalidTransactProof, raw::sel("PoolVault_InvalidTransactProof()").to_vec(), None),
        ("6 nullifiers: no transact_6xM verifier", Call::to(pool, transact_calldata(&six)).from(dead()),
            Revert::UnsupportedCircuitConfiguration { nullifiers: U256::from(6), commitments: U256::from(m) }, unsupported,
            Some(FlowError::Dimensions { inputs: 6, outputs: m as usize })),
        ("tokenIdOut = 2^160", Call::to(pool, transact_calldata(&token_hi)).from(dead()),
            Revert::TokenIdNotCanonical(U256::from(1) << 160), not_canonical, None),
        ("pool paused (state override)", Call::to(pool, transact_calldata(&direct)).from(dead()).overrides(paused.clone()),
            Revert::EnforcedPause, raw::sel("EnforcedPause()").to_vec(), Some(FlowError::Paused)),
        ("relay: the live relayed spend replayed at head (PoolVault refusal bubbles)", Call::to(relay_full, relay_calldata(&base)).from(dead()),
            Revert::UnknownStateRoot, raw::sel("PoolVault_UnknownStateRoot()").to_vec(), Some(FlowError::StateRootStale)),
        ("relay: amountOut 0", Call::to(relay_full, relay_calldata(&zero_out)).from(dead()),
            Revert::RelayZeroWithdrawal, raw::sel("PrivacyPoolRelay_ZeroWithdrawal()").to_vec(), None),
        ("relay: zero payout recipient", Call::to(relay_full, relay_calldata(&no_recipient)).from(dead()),
            Revert::RelayZeroRecipient, raw::sel("PrivacyPoolRelay_ZeroRecipient()").to_vec(), None),
        ("relay: msg.value != nativeGas", Call::to(relay_full, relay_calldata(&base)).from(dead()).value(U256::from(1)).overrides(raw::funded(dead())),
            Revert::RelayNativeGasMismatch, raw::sel("PrivacyPoolRelay_NativeGasMismatch()").to_vec(),
            Some(FlowError::QuoteRejected(Revert::RelayNativeGasMismatch.to_string()))),
        ("relay: fee > amountOut", Call::to(relay_full, relay_calldata(&big_fee)).from(dead()),
            Revert::RelayFeeExceedsWithdrawal, raw::sel("PrivacyPoolRelay_FeeExceedsWithdrawal()").to_vec(),
            Some(FlowError::QuoteRejected(Revert::RelayFeeExceedsWithdrawal.to_string()))),
        ("relay: current roots: the verifier's refusal bubbles up", Call::to(relay_full, relay_calldata(&relay_fresh)).from(dead()),
            Revert::InvalidTransactProof, raw::sel("PoolVault_InvalidTransactProof()").to_vec(), None),
        ("relayBatch: empty", Call::to(relay_full, batch(0, 0)).from(dead()),
            Revert::RelayEmptyBatch, raw::sel("PrivacyPoolRelay_EmptyBatch()").to_vec(), None),
        ("relayBatch: 11 items (MAX_BATCH 10)", Call::to(relay_full, batch(11, 11)).from(dead()),
            Revert::RelayBatchTooLarge, raw::sel("PrivacyPoolRelay_BatchTooLarge()").to_vec(), None),
        ("relayBatch: 1 proof, 2 params", Call::to(relay_full, batch(1, 2)).from(dead()),
            Revert::RelayBatchLengthMismatch, raw::sel("PrivacyPoolRelay_BatchLengthMismatch()").to_vec(), None),
    ];
    let mut bad = Vec::new();
    let mut bad_msg = Vec::new();
    for (what, call, want, data, remedy) in &probes {
        let out = raw::call(c.p, call, at).await?;
        if let Some(b) = check_revert(&out, want, data) {
            bad.push(format!("{what}: {b}"));
            continue;
        }
        if decode_revert(data) != *want {
            bad.push(format!("{what}: decode_revert(raw) != {want:?}"));
        }
        if remedy.as_ref().map(fe) != want.flow_error().map(|e| fe(&e)) {
            bad.push(format!(
                "{what}: flow_error {:?}, want {:?}",
                want.flow_error().map(|e| fe(&e)),
                remedy.as_ref().map(fe)
            ));
        }
        // helios reports reverts in the message only.
        let msg = format!("execution reverted: {}", alloy::hex::encode(data));
        if revert_from_rpc_message(&msg) != *want {
            bad_msg.push(what.to_string());
        }
    }
    problems(
        rep,
        "eth_call probes (every refusal up to and including the proof check): raw revert data = keccak(error signature) (+ args) = revert_from_rpc_error = decode_revert; Revert::flow_error remedy",
        &bad,
        format!(
            "{} probes: {}",
            probes.len(),
            probes.iter().map(|p| p.2.name().unwrap_or("?")).collect::<Vec<_>>().join(", ")
        ),
    );
    problems(
        rep,
        "  revert_from_rpc_message(helios form \"execution reverted: <hex>\") = the same Revert",
        &bad_msg,
        String::new(),
    );
    rep.eq(
        format!(
            "  InvalidTransactProof.flow_error_for({}) = VerifierKeyMismatch: the crate's remedy for any verifier refusal (this probe's re-signalled proof is invalid under any key, so it shows the mapping, not the key check)",
            circuit.name()
        ),
        Revert::InvalidTransactProof.flow_error_for(circuit).map(|e| fe(&e)),
        Some(fe(&FlowError::VerifierKeyMismatch(circuit))),
    );

    // --- past the proof check: an always-true verifier (state override) -----------------------
    // The shape's registered verifier's code := PUSH1 1 PUSH1 0 MSTORE
    // PUSH1 32 PUSH1 0 RETURN (true for any call), so the probes reach the
    // checks after `_validateAndVerify`, in PoolVault order: output
    // commitments, nullifiers, tree capacity, the internal-transfer token.
    const TRUE_STUB: &str = "0x600160005260206000f3";
    let key = keccak256([w_u(U256::from(base.proof.pubSignals[0].len())), word(m)].concat());
    let vr = a_at(
        &view(c.p, pool, cd("verifiers(bytes32)", &[key.0]), at).await?,
        0,
    )?;
    // PoolVaultStorage (ERC-7201 "privacypools.storage.PoolVault", upstream
    // IPoolVault.sol: aspRegistry, keystore, ragequitVerifier,
    // depositVerifier, maxStateTreeSize, stateTree{size, …}, …), located
    // independently and checked against the getters before it is used.
    let base_slot = {
        let inner =
            U256::from_be_bytes(keccak256("privacypools.storage.PoolVault").0) - U256::from(1);
        let mut h = keccak256(inner.to_be_bytes::<32>()).0;
        h[31] = 0;
        U256::from_be_bytes(h)
    };
    let slot = |i: u64| B256::from(base_slot + U256::from(i));
    let dv_word = raw::storage(c.p, pool, slot(3), at).await?;
    let max_word = U256::from_be_bytes(raw::storage(c.p, pool, slot(4), at).await?);
    let size_word = U256::from_be_bytes(raw::storage(c.p, pool, slot(5), at).await?);
    let dv = a_at(&view(c.p, pool, cd("depositVerifier()", &[]), at).await?, 0)?;
    let max = u_at(
        &view(c.p, pool, cd("maxStateTreeSize()", &[]), at).await?,
        0,
    )?;
    let layout_ok = B256::from(base_slot)
        == "0x04f94a259c17773cffd4d392dc6f19667d3afc5d3a6a5212bdd6519d43e5e100".parse::<B256>()?
        && A::from_slice(&dv_word[12..]) == dv
        && max_word == max
        && size_word == U256::from(c.state.size());
    rep.check(
        "PoolVault storage located (ERC-7201 slot = upstream constant): depositVerifier / maxStateTreeSize / stateTree.size words = depositVerifier() / maxStateTreeSize() / the verified tree's size",
        layout_ok,
        format!("size {size_word}, max {max_word}"),
    );
    let stub = |extra: Option<(B256, U256)>| {
        let mut o = serde_json::json!({ vr.to_string(): { "code": TRUE_STUB } });
        if let Some((k, v)) = extra {
            o[pool.to_string()] =
                serde_json::json!({ "stateDiff": { k.to_string(): B256::from(v).to_string() } });
        }
        o
    };
    let fresh_field = || U256::from_be_bytes(rand::random::<[u8; 32]>()) % raw::P;
    let new_outputs = |i: &mut Item| {
        for x in i.proof.pubSignals[1].iter_mut() {
            *x = fresh_field();
        }
    };
    let new_inputs = |i: &mut Item| {
        for x in i.proof.pubSignals[0].iter_mut() {
            *x = fresh_field();
        }
    };
    let fresh_outputs = with(&|i| {
        fresh(i);
        new_outputs(i);
    });
    let unused = with(&|i| {
        fresh(i);
        new_outputs(i);
        new_inputs(i);
    });
    let internal_with_token = with(&|i| {
        fresh(i);
        new_outputs(i);
        new_inputs(i);
        i.proof.pubSignals[5][0] = U256::ZERO;
    });
    let internal = with(&|i| {
        fresh(i);
        new_outputs(i);
        new_inputs(i);
        i.proof.pubSignals[5][0] = U256::ZERO;
        i.proof.pubSignals[6][0] = U256::ZERO;
    });
    let token_out = base.signal(6);
    #[rustfmt::skip]
    let after: Vec<(&str, Call, Revert, Vec<u8>, bool)> = vec![
        ("the live spend, current roots: its outputs exist (what a resent transact reverts with)",
            Call::to(pool, transact_calldata(&junk)).from(dead()).overrides(stub(None)),
            Revert::CommitmentAlreadyUsed, raw::sel("PoolVault_CommitmentAlreadyUsed()").to_vec(), true),
        ("fresh outputs, the live (spent) nullifiers",
            Call::to(pool, transact_calldata(&fresh_outputs)).from(dead()).overrides(stub(None)),
            Revert::NullifierAlreadySpent, raw::sel("PoolVault_NullifierAlreadySpent()").to_vec(), true),
        ("fresh outputs and nullifiers, maxStateTreeSize := the live size",
            Call::to(pool, transact_calldata(&unused)).from(dead()).overrides(stub(Some((slot(4), size_word)))),
            Revert::StateTreeFull, raw::sel("PoolVault_StateTreeFull()").to_vec(), false),
        ("fresh outputs and nullifiers, amountOut 0 with the live tokenIdOut",
            Call::to(pool, transact_calldata(&internal_with_token)).from(dead()).overrides(stub(None)),
            Revert::TokenIdMustBeZeroOnInternalTransfer, raw::sel("PoolVault_TokenIdMustBeZeroOnInternalTransfer()").to_vec(), false),
        ("relay: the live relayed spend with current roots (the refusal bubbles up)",
            Call::to(relay_full, relay_calldata(&relay_fresh)).from(dead()).overrides(stub(None)),
            Revert::CommitmentAlreadyUsed, raw::sel("PoolVault_CommitmentAlreadyUsed()").to_vec(), true),
    ];
    let mut bad = Vec::new();
    for (what, call, want, data, landed) in &after {
        let out = raw::call(c.p, call, at).await?;
        if let Some(b) = check_revert(&out, want, data) {
            bad.push(format!("{what}: {b}"));
            continue;
        }
        if decode_revert(data) != *want
            || want.may_have_landed() != *landed
            || want.flow_error().is_some()
        {
            bad.push(format!(
                "{what}: decode_revert / may_have_landed {} (want {landed}) / flow_error {:?}",
                want.may_have_landed(),
                want.flow_error().map(|e| fe(&e))
            ));
        }
    }
    let ok_internal = raw::call(
        c.p,
        &Call::to(pool, transact_calldata(&internal))
            .from(dead())
            .overrides(stub(None)),
        at,
    )
    .await?;
    if let Out::Reverted(r) = &ok_internal {
        bad.push(format!(
            "fresh internal transfer (amountOut 0, tokenIdOut 0): reverted {} {:?}",
            r.message,
            r.data.as_ref().map(|d| raw::hex0x(d))
        ));
    }
    let without_stub = raw::call(
        c.p,
        &Call::to(pool, transact_calldata(&internal)).from(dead()),
        at,
    )
    .await?;
    if let Some(b) = check_revert(
        &without_stub,
        &Revert::InvalidTransactProof,
        &raw::sel("PoolVault_InvalidTransactProof()"),
    ) {
        bad.push(format!("the same internal transfer without the stub: {b}"));
    }
    problems(
        rep,
        format!(
            "eth_call probes past the proof check ({} verifier {vr} := always-true stub): CommitmentAlreadyUsed (resend) → NullifierAlreadySpent → StateTreeFull → TokenIdMustBeZeroOnInternalTransfer, decoded, may_have_landed, no flow remedy; fresh internal transfer accepted (InvalidTransactProof without the stub)",
            circuit.name()
        ),
        &bad,
        format!("{} refusals + 1 accepted; tokenIdOut {token_out:#x}", after.len()),
    );

    // --- a live ragequit ------------------------------------------------------------------------
    let rq: B256 = expect::RAGEQUIT_TX.parse()?;
    let t = c.fetch(rq).await?;
    let call = raw::sol::ragequitCall::abi_decode(&t.input)?;
    let owner = A::from_word(B256::from(call._proof.pubSignals[3].to_be_bytes::<32>()));
    let replay = Call::to(pool, t.input.clone()).from(t.from);
    let parent = raw::call(c.p, &replay, Some(t.block - 1)).await?;
    let parent_paused = raw::call(
        c.p,
        &replay.clone().overrides(raw::paused_override(pool, None)),
        Some(t.block - 1),
    )
    .await?;
    let again = raw::call(c.p, &replay, at).await?;
    let stranger = raw::call(c.p, &Call::to(pool, t.input.clone()).from(dead()), at).await?;
    let paid = raw::call(
        c.p,
        &replay
            .clone()
            .value(U256::from(1))
            .overrides(raw::funded(t.from)),
        at,
    )
    .await?;
    let checks = [
        (
            "owner = sender",
            (owner == t.from)
                .then_some(())
                .ok_or_else(|| "owner signal is not the sender".to_string()),
        ),
        (
            "parent block succeeds",
            matches!(parent, Out::Ok(_))
                .then_some(())
                .ok_or_else(|| "reverted".into()),
        ),
        (
            "parent block, pool paused: still succeeds (ragequit is not whenNotPaused)",
            matches!(parent_paused, Out::Ok(_))
                .then_some(())
                .ok_or_else(|| "reverted".into()),
        ),
        (
            "resent at head",
            check_revert(
                &again,
                &Revert::NullifierAlreadySpent,
                &raw::sel("PoolVault_NullifierAlreadySpent()"),
            )
            .map_or(Ok(()), Err),
        ),
        (
            "from another address",
            check_revert(
                &stranger,
                &Revert::InvalidOwnerAddress,
                &raw::sel("PoolVault_InvalidOwnerAddress()"),
            )
            .map_or(Ok(()), Err),
        ),
        (
            "msg.value 1 (nonpayable)",
            check_revert(&paid, &Revert::Empty, &[]).map_or(Ok(()), Err),
        ),
    ];
    let bad: Vec<String> = checks
        .iter()
        .filter_map(|(w, r)| r.as_ref().err().map(|e| format!("{w}: {e}")))
        .collect();
    problems(
        rep,
        format!("live ragequit {}: replay at parent Ok (also paused); at head NullifierAlreadySpent; stranger InvalidOwnerAddress; msg.value → empty revert", h(rq)),
        &bad,
        String::new(),
    );
    let tx = privacy_pools::v2::flow::TxRequest {
        to: pool,
        value: U256::ZERO,
        data: t.input.clone().into(),
    };
    let pf = c.syncer.preflight(c.p, t.from, &tx).await;
    rep.eq(
        "  Syncer::preflight(resend, latest) = Some(NullifierAlreadySpent), may_have_landed",
        pf.map(|r| r.map(|r| (r.may_have_landed(), r)))
            .map_err(|e| e.to_string()),
        Ok(Some((true, Revert::NullifierAlreadySpent))),
    );
    let _ = cd;
    Ok(())
}
