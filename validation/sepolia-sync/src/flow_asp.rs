//! Section 11 — Association set (live): the registry's (root, CID) at one block, the
//! saved fixture set anchored to the historical on-chain root (and the real
//! SDK's per-label verdicts), the live set from the dev ASP anchored to
//! `latestASPRoot`, and label membership for the lineage labels of recent
//! live ragequits.
//!
//! The live leaves come from `GET {ASP_URL}/association-set/leaves?chainId=
//! 11155111&entrypoint=0xEB3e…` (asp.md §2.5: `https://api-dev.0xbow.io`
//! serves Sepolia v9). It is one read-only request for the whole public set
//! (no account data). Set `ASP_HTTP=0` to skip it, `ASP_URL=…` to point it
//! elsewhere.

use std::time::Duration;

use alloy::primitives::U256;
use alloy::providers::Provider;
use anyhow::anyhow;
use privacy_pools::v2::flow::asp::{parse_leaves, parse_registry_cid, AspService, AssociationSet};
use privacy_pools::v2::flow::gates::Revert;
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{note, Event};
use privacy_pools::{verify_inclusion, Field};
use serde_json::Value;

use crate::expect;
use crate::flow_account::check_revert;
use crate::live::{fe, fixture, problems, Ctx};
use crate::raw::{self, cd, u_at, view, Call};
use crate::report::Report;

fn dec(f: Field) -> String {
    f.to_decimal()
}

/// Membership checks of `labels` against `set`, each against an independent
/// linear scan of the served leaves.
fn membership(set: &AssociationSet, labels: &[Field]) -> anyhow::Result<(Vec<String>, usize)> {
    let mut bad = Vec::new();
    let mut inside = 0;
    for &label in labels {
        let leaf = note::asp_leaf(label)?;
        let first = set.leaves().iter().position(|l| *l == leaf);
        let contains = set.contains_label(label).map_err(|e| anyhow!(fe(&e)))?;
        let pos = set.position_of_label(label).map_err(|e| anyhow!(fe(&e)))?;
        let tag = &dec(label)[..10];
        if contains != first.is_some() || pos != first {
            bad.push(format!(
                "{tag}…: contains {contains}, position {pos:?}, scan {first:?}"
            ));
            continue;
        }
        match (
            first,
            set.proof_for_label(label).map_err(|e| anyhow!(fe(&e)))?,
        ) {
            (Some(_), Some(p)) => {
                inside += 1;
                if p.root != set.root()
                    || p.leaf != leaf
                    || !verify_inclusion(set.root(), leaf, p.index, &p.siblings)?
                {
                    bad.push(format!(
                        "{tag}…: proof does not verify against the set root"
                    ));
                }
            }
            (None, None) => {}
            (f, p) => bad.push(format!("{tag}…: scan {f:?} but proof {:?}", p.is_some())),
        }
        let req = set.require_label(label);
        let ok = match (first, &req) {
            (Some(_), Ok(())) => true,
            (None, Err(FlowError::LabelNotApproved { label: l })) => *l == label,
            _ => false,
        };
        if !ok {
            bad.push(format!(
                "{tag}…: require_label {:?}",
                req.map_err(|e| fe(&e))
            ));
        }
    }
    Ok((bad, inside))
}

async fn fetch_leaves(url: &str) -> anyhow::Result<Vec<u8>> {
    let client = alloy::transports::http::reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()?;
    let mut req = client.get(url);
    for (k, v) in AspService::leaves_request_headers() {
        req = req.header(*k, *v);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        anyhow::bail!("GET {url}: HTTP {status}");
    }
    Ok(body.to_vec())
}

/// This harness's own parse of a leaves body: `{"leaves": ["<decimal>", …]}`.
fn independent_parse(body: &[u8]) -> anyhow::Result<Vec<Field>> {
    let v: Value = serde_json::from_slice(body)?;
    v["leaves"]
        .as_array()
        .ok_or_else(|| anyhow!("no leaves array"))?
        .iter()
        .map(|l| {
            let s = l.as_str().ok_or_else(|| anyhow!("non-string leaf"))?;
            raw::field_u(U256::from_str_radix(s, 10)?)
        })
        .collect()
}

pub async fn run<P: Provider>(
    rep: &mut Report,
    c: &Ctx<'_, P>,
) -> anyhow::Result<Option<AssociationSet>> {
    let d = c.d;
    let s = c.syncer;
    let asp_events: Vec<(Field, Vec<u8>, u64)> = c
        .logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::AspRootUpdated { root, ipfs_cid } => {
                Some((*root, ipfs_cid.clone(), e.meta.position.block))
            }
            _ => None,
        })
        .collect();
    let (last_root, last_cid, _) = asp_events
        .last()
        .cloned()
        .ok_or_else(|| anyhow!("no ASPRootUpdated"))?;

    // --- (root, CID) at one block --------------------------------------------------
    let raw_root = raw::field_u(u_at(
        &view(
            c.p,
            d.asp_registry,
            cd("latestASPRoot()", &[]),
            Some(c.head),
        )
        .await?,
        0,
    )?)?;
    let raw_cid = raw::dyn_bytes(
        &view(
            c.p,
            d.asp_registry,
            cd("latestIPFSCID()", &[]),
            Some(c.head),
        )
        .await?,
        0,
    )?;
    let las = s.latest_association_set(c.p, Some(c.head)).await;
    rep.eq(
        format!("latest_association_set(block {}) = raw (latestASPRoot, latestIPFSCID) = last ASPRootUpdated", c.head),
        (
            las.map(|o| o.map(|(r, cid)| (dec(r), cid)))
                .map_err(|e| e.to_string()),
            (dec(raw_root), raw_cid.clone()),
        ),
        (
            Ok(Some((dec(last_root), last_cid.clone()))),
            (dec(last_root), last_cid.clone()),
        ),
    );
    let placeholder = raw_cid.len() == 52 && raw_cid.iter().all(|b| *b == b'e' || *b == b'E');
    let parsed = parse_registry_cid(&raw_cid);
    rep.check(
        "parse_registry_cid(live CID) refuses Sepolia's placeholder (independent: 52 bytes of e/E, not a CID)",
        placeholder && matches!(parsed, Err(FlowError::Invalid(_))),
        format!(
            "{:?} -> {}",
            String::from_utf8_lossy(&raw_cid),
            parsed.err().map(|e| fe(&e)).unwrap_or_else(|| "accepted".into())
        ),
    );
    let first_block = asp_events[0].2;
    let before = first_block - 1;
    let empty = s.latest_association_set(c.p, Some(before)).await;
    rep.eq(
        format!("latest_association_set(block {before}, before the first update) = None"),
        empty.map(|o| o.is_none()).map_err(|e| e.to_string()),
        Ok(true),
    );
    let want = raw::sel("ASPRegistry_EmptyAssociationSet()");
    let mut bad = Vec::new();
    for getter in ["latestASPRoot()", "latestIPFSCID()"] {
        let out = raw::call(
            c.p,
            &Call::to(d.asp_registry, cd(getter, &[])),
            Some(before),
        )
        .await?;
        if let Some(b) = check_revert(&out, &Revert::EmptyAssociationSet, &want) {
            bad.push(format!("{getter}: {b}"));
        }
    }
    if Revert::EmptyAssociationSet.flow_error().map(|e| fe(&e)) != Some("AspRootStale".into()) {
        bad.push("EmptyAssociationSet does not map to AspRootStale".into());
    }
    problems(
        rep,
        "  raw latestASPRoot() / latestIPFSCID() there revert ASPRegistry_EmptyAssociationSet = crate decode (→ AspRootStale)",
        &bad,
        String::new(),
    );

    // --- the saved fixture set, anchored to its historical root -------------------------
    let bin = fixture("asp/sepolia_v9_leaves.bin")?;
    let fx_leaves: Vec<Field> = bin
        .chunks(32)
        .map(|w| raw::field(w.try_into().expect("32-byte chunks")))
        .collect::<anyhow::Result<_>>()?;
    let then = s
        .latest_asp_root(c.p, Some(expect::ASP_FIXTURE_BLOCK))
        .await?;
    let in_logs = asp_events
        .iter()
        .rev()
        .find(|e| e.2 <= expect::ASP_FIXTURE_BLOCK)
        .map(|e| dec(e.0));
    rep.eq(
        format!(
            "fixture root = latest_asp_root(block {}) = last ASPRootUpdated by then; {} leaves",
            expect::ASP_FIXTURE_BLOCK,
            expect::ASP_FIXTURE_COUNT
        ),
        (then.map(dec), in_logs, fx_leaves.len()),
        (
            Some(expect::ASP_FIXTURE_ROOT.to_string()),
            Some(expect::ASP_FIXTURE_ROOT.to_string()),
            expect::ASP_FIXTURE_COUNT,
        ),
    );
    let fx_root = Field::from_decimal(expect::ASP_FIXTURE_ROOT)?;
    // When the fixture root was live: first published by the ASPRootUpdated
    // at ASP_FIXTURE_BLOCK (no earlier one carries it), first replaced at
    // ASP_FIXTURE_SUPERSEDED_AT — from the scan, and from raw
    // latestASPRoot() just before / at those blocks.
    let first = asp_events.iter().position(|e| e.0 == fx_root);
    let published = first.map(|i| asp_events[i].2);
    let superseded =
        first.and_then(|i| asp_events[i..].iter().find(|e| e.0 != fx_root).map(|e| e.2));
    let raw_root_at = |b: u64| async move {
        anyhow::Ok(raw::field_u(u_at(
            &view(c.p, d.asp_registry, cd("latestASPRoot()", &[]), Some(b)).await?,
            0,
        )?)?)
    };
    let raw_window = (
        raw_root_at(expect::ASP_FIXTURE_BLOCK - 1).await? != fx_root,
        raw_root_at(expect::ASP_FIXTURE_BLOCK).await? == fx_root,
        raw_root_at(expect::ASP_FIXTURE_SUPERSEDED_AT - 1).await? == fx_root,
        raw_root_at(expect::ASP_FIXTURE_SUPERSEDED_AT).await? != fx_root,
    );
    rep.eq(
        format!(
            "fixture root first published at block {} and first superseded at {} (scan), raw latestASPRoot() before / at each = other / fixture / fixture / other",
            expect::ASP_FIXTURE_BLOCK,
            expect::ASP_FIXTURE_SUPERSEDED_AT
        ),
        (published, superseded, raw_window),
        (
            Some(expect::ASP_FIXTURE_BLOCK),
            Some(expect::ASP_FIXTURE_SUPERSEDED_AT),
            (true, true, true, true),
        ),
    );
    let fx_set = AssociationSet::verify(fx_leaves.clone(), fx_root);
    let reversed: Vec<Field> = fx_leaves.iter().rev().copied().collect();
    let rev_root = AssociationSet::build(reversed.clone())
        .ok()
        .and_then(|u| u.rebuilt_root())
        .map(dec);
    rep.eq(
        "AssociationSet::verify(fixture, historical root) Ok; reversed order rebuilds the recorded other root and is refused",
        (
            fx_set.as_ref().map(|s| (s.len(), dec(s.root()))).map_err(fe),
            rev_root,
            AssociationSet::verify(reversed, fx_root).is_err(),
        ),
        (
            Ok((expect::ASP_FIXTURE_COUNT, expect::ASP_FIXTURE_ROOT.to_string())),
            Some(expect::ASP_FIXTURE_REVERSED_ROOT.to_string()),
            true,
        ),
    );
    if raw_root != fx_root {
        rep.check(
            "AssociationSet::verify(fixture, live latestASPRoot) is refused (the set moved on)",
            AssociationSet::verify(fx_leaves.clone(), raw_root).is_err(),
            format!(
                "fixture root superseded at block {}",
                expect::ASP_FIXTURE_SUPERSEDED_AT
            ),
        );
    }
    // The real SDK's per-label verdicts over this set (fixture), and the
    // fixture's labels = the scan's Ragequit labels.
    let fx: Value = serde_json::from_slice(&fixture("asp/sepolia_v9_ragequit_labels.json")?)?;
    let labels: Vec<Field> = fx["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("labels"))?
        .iter()
        .map(|l| Field::from_decimal(l.as_str().unwrap_or("x")))
        .collect::<privacy_pools::Result<_>>()?;
    let sdk: Vec<bool> = fx["sdkLabelHashInSet"]
        .as_array()
        .ok_or_else(|| anyhow!("sdkLabelHashInSet"))?
        .iter()
        .map(|b| b.as_bool().unwrap_or(false))
        .collect();
    let scan_labels: Vec<Field> = c
        .logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::Ragequit { label, .. } => Some(*label),
            _ => None,
        })
        .collect();
    if let Ok(set) = &fx_set {
        let ours: Vec<bool> = labels
            .iter()
            .map(|l| set.contains_label(*l).unwrap_or(false))
            .collect();
        let differ = ours.iter().zip(&sdk).filter(|(a, b)| a != b).count();
        rep.check(
            "fixture set: contains_label = the real SDK's verdict for all 291 ragequit labels; labels = the scan's first Ragequits",
            differ == 0
                && ours.len() == sdk.len()
                && scan_labels.get(..labels.len()) == Some(labels.as_slice()),
            format!(
                "{} labels, {} in the set, {differ} differ",
                labels.len(),
                ours.iter().filter(|b| **b).count()
            ),
        );
    }

    // --- the live set ------------------------------------------------------------------
    let live = if raw_root == fx_root {
        rep.info("live root = fixture root: using the fixture set");
        fx_set.ok()
    } else if matches!(
        std::env::var("ASP_HTTP").as_deref(),
        Ok("0" | "off" | "false" | "no")
    ) {
        rep.info("ASP_HTTP=0: live association-set checks skipped");
        None
    } else {
        let base = std::env::var("ASP_URL").unwrap_or_else(|_| expect::ASP_URL.into());
        let svc = AspService::new(&base, &d).map_err(|e| anyhow!(fe(&e)))?;
        let url = svc.leaves_url();
        rep.eq(
            "AspService::leaves_url() = {base}/association-set/leaves?chainId=11155111&entrypoint=<EIP-55 entrypoint>",
            url.clone(),
            format!(
                "{}/association-set/leaves?chainId=11155111&entrypoint=0xEB3e3961008952348445513e418ad6F43C23ca9a",
                base.trim_end_matches('/')
            ),
        );
        let mut found = None;
        for attempt in 0..2 {
            let body = match fetch_leaves(&url).await {
                Ok(b) => b,
                Err(e) => {
                    rep.check(format!("GET {url}"), false, format!("{e:#}"));
                    break;
                }
            };
            let parsed = parse_leaves(&body);
            let indep = independent_parse(&body);
            if attempt == 0 {
                rep.eq(
                    format!(
                        "parse_leaves(served body, {} bytes) = independent parse",
                        body.len()
                    ),
                    parsed.as_ref().map(|l| l.len()).map_err(fe),
                    indep.as_ref().map(|l| l.len()).map_err(|e| e.to_string()),
                );
            }
            let (Ok(leaves), Ok(indep)) = (parsed, indep) else {
                break;
            };
            if leaves != indep {
                rep.check("parse_leaves values = independent parse", false, "");
                break;
            }
            let built = AssociationSet::build(leaves.clone()).map_err(|e| anyhow!(fe(&e)))?;
            // The served set must match the chain: the head root, else the
            // root re-read now (the SDK's one forced refresh), else re-fetch.
            let latest = s.latest_asp_root(c.p, None).await?;
            let candidates = [Some(raw_root), latest];
            if let Some(root) = candidates.into_iter().flatten().find(|r| built.matches(*r)) {
                found = Some((leaves, root, "the on-chain latestASPRoot"));
                break;
            }
            if attempt == 1 {
                // Still behind or ahead: anchor to the historical root it
                // rebuilds to, if any.
                let rebuilt = built.rebuilt_root();
                let k = asp_events.iter().rev().position(|e| Some(e.0) == rebuilt);
                match (k, rebuilt) {
                    (Some(k), Some(r)) => {
                        found = Some((leaves, r, "a superseded on-chain root"));
                        rep.info(format!("served set is {k} ASP updates behind the head"));
                    }
                    _ => {
                        rep.check(
                            "served leaves rebuild to an on-chain ASP root",
                            false,
                            format!("rebuilt {:?}", rebuilt.map(dec)),
                        );
                    }
                }
            }
        }
        match found {
            Some((leaves, root, what)) => {
                let n = leaves.len();
                let set = AssociationSet::verify(leaves, root);
                rep.eq(
                    format!("AssociationSet::verify(live served leaves, {what}) Ok"),
                    set.as_ref().map(|s| (s.len(), dec(s.root()))).map_err(fe),
                    Ok((n, dec(root))),
                );
                set.ok()
            }
            None => None,
        }
    };

    // --- lineage labels of recent live ragequits ------------------------------------------
    if let Some(set) = &live {
        let mut recent: Vec<Field> = scan_labels.iter().rev().take(40).copied().collect();
        recent.push(Field::from_bytes_be(&rand::random::<[u8; 31]>()));
        let (bad, inside) = membership(set, &recent)?;
        problems(
            rep,
            "live set: contains_label / position / proof / require_label for the labels of the 40 latest Ragequits (+1 random) = linear scan",
            &bad,
            format!("{inside} of {} in the set", recent.len()),
        );
    }
    Ok(live)
}
