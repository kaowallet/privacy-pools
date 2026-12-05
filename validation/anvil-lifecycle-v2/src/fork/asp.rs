//! The association set on the fork: the **live** set, verified through the crate against the
//! live `latestASPRoot` at the fork block, plus the labels the harness ASP approves; published
//! on the live `ASPRegistry` by the live postman (impersonated), with a real CIDv1 of the leaves
//! file; fetched back the way Kao fetches it.
//!
//! Where the live set comes from, in order: the crate's saved fixture
//! (`tests/fixtures/v2/flow/asp/sepolia_v9_leaves.bin`, the served body re-rendered and checked
//! against its recorded sha256), then — only when the fixture's root is not the pinned block's
//! `latestASPRoot` (a `FORK_BLOCK` override) — the live ASP endpoint (one read-only GET of
//! `AspService::leaves_url` with the SDK's headers). Either is accepted only by
//! `AssociationSet::verify` against the on-chain root.

use std::path::PathBuf;

use alloy::primitives::{Bytes, U256};
use alloy::sol_types::{SolCall, SolEvent};
use anyhow::{anyhow, bail, Context, Result};
use privacy_pools::v2::abi::IASPRegistry;
use privacy_pools::v2::flow::asp::{self as flow_asp, AspService, AssociationSet};
use privacy_pools::{field_to_u256, Field};
use sha2::{Digest, Sha256};

use super::live::Live;
use super::Anvil;
use crate::chain::{self, footprint};
use crate::checks::IHarnessAdmin;
use crate::lifecycle::flow_api::{
    check, cid_v1_raw, leaves_body, Flow, ASP_BASE_URL, IPFS_GATEWAY,
};
use crate::lifecycle::Ctx;

/// The live (dev) ASP the SDK's Sepolia config points at.
pub const LIVE_ASP_BASE: &str = "https://api-dev.0xbow.io";

/// Where the live set came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveSetSource {
    Fixture,
    Endpoint,
}

/// The live association set at the fork block, verified against `latestASPRoot`.
pub struct LiveSet {
    pub set: AssociationSet,
    pub source: LiveSetSource,
}

fn crate_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/privacy-pools/tests/fixtures/v2/flow/asp")
        .join(name)
}

/// The fixture's served body, re-rendered from the saved 32-byte words, and its recorded sha256.
fn fixture_body() -> Result<(Vec<u8>, String, usize)> {
    let bin = std::fs::read(crate_fixture("sepolia_v9_leaves.bin")).context("ASP fixture")?;
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(crate_fixture("sepolia_v9_set.json"))?)?;
    if bin.len() % 32 != 0 {
        bail!("sepolia_v9_leaves.bin is not 32-byte words");
    }
    let leaves: Vec<String> = bin
        .chunks(32)
        .map(|w| format!("\"{}\"", U256::from_be_slice(w)))
        .collect();
    let body = format!("{{\"leaves\":[{}]}}", leaves.join(",")).into_bytes();
    Ok((
        body,
        meta["servedBodySha256"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        meta["count"].as_u64().unwrap_or_default() as usize,
    ))
}

/// One read-only GET of the live ASP's leaves (the SDK's header set).
fn fetch_endpoint(live: &Live) -> Result<Vec<u8>> {
    let service = AspService::new(LIVE_ASP_BASE, &live.deployment)?;
    let mut req = privacy_pools::ureq::get(&service.leaves_url());
    for (k, v) in AspService::leaves_request_headers() {
        req = req.header(*k, *v);
    }
    let mut resp = req.call().context("GET the live ASP leaves")?;
    Ok(resp
        .body_mut()
        .with_config()
        .limit(flow_asp::MAX_LEAVES_BODY_BYTES as u64)
        .read_to_vec()?)
}

/// Verify the live association set at the fork block (module docs).
pub fn verify_live_set(live: &Live) -> Result<LiveSet> {
    let (body, sha, count) = fixture_body()?;
    check!(
        hex::encode(Sha256::digest(&body)) == sha,
        "the re-rendered fixture body is not the served body (sha256)"
    );
    let leaves = flow_asp::parse_leaves(&body)?;
    check!(leaves.len() == count, "fixture leaf count");
    let built = AssociationSet::build(leaves.clone())?;
    if built.matches(live.asp_root) {
        let set = built.verify(live.asp_root)?;
        check!(
            strictly_ascending(set.leaves()),
            "the live set is not strictly ascending"
        );
        println!(
            "  ✓ live association set: the crate fixture's {} leaves (served body sha256 {}…) verify against latestASPRoot {} (AssociationSet::verify)",
            set.len(),
            &sha[..12],
            live.asp_root.to_decimal()
        );
        return Ok(LiveSet {
            set,
            source: LiveSetSource::Fixture,
        });
    }
    println!(
        "  · the fixture's root {} is not latestASPRoot at this block: fetching the live ASP ({LIVE_ASP_BASE})",
        built.rebuilt_root().map(|r| r.to_decimal()).unwrap_or_default()
    );
    let body = fetch_endpoint(live)?;
    let leaves = flow_asp::parse_leaves(&body)?;
    let set = AssociationSet::verify(leaves, live.asp_root).map_err(|e| {
        anyhow!("the live ASP's set does not verify against latestASPRoot at the fork block ({e}); pin FORK_BLOCK to a block whose root the fixture or the ASP serves")
    })?;
    check!(
        strictly_ascending(set.leaves()),
        "the live set is not strictly ascending"
    );
    println!(
        "  ✓ live association set: {} leaves from {LIVE_ASP_BASE} verify against latestASPRoot {}",
        set.len(),
        live.asp_root.to_decimal()
    );
    Ok(LiveSet {
        set,
        source: LiveSetSource::Endpoint,
    })
}

fn strictly_ascending(leaves: &[Field]) -> bool {
    leaves
        .windows(2)
        .all(|w| w[0].to_bytes_be() < w[1].to_bytes_be())
}

/// The set the harness ASP serves: the live leaves and `P(label)` of every label it approved,
/// merged in ascending order (the live ASP's served order).
pub fn served_leaves(ctx: &Ctx, live_set: &LiveSet) -> Result<Vec<Field>> {
    let mut leaves: Vec<Field> = live_set.set.leaves().to_vec();
    for l in ctx.asp.leaves()? {
        check!(
            !live_set.set.contains_leaf(l),
            "an approved label is already in the live set"
        );
        leaves.push(l);
    }
    leaves.sort_by_key(Field::to_bytes_be);
    leaves.dedup();
    Ok(leaves)
}

/// Publish the served set on the live `ASPRegistry`, sent by the live postman (impersonated),
/// with the real CIDv1 of the leaves file; checks the `ASPRootUpdated(root, cid)` log and
/// `latestASPRoot()`, and puts the file on the harness gateway. Returns the root.
pub async fn publish(
    ctx: &Ctx,
    f: &Flow,
    anvil: &Anvil,
    live: &Live,
    live_set: &LiveSet,
) -> Result<Field> {
    let d = &ctx.deployed;
    let leaves = served_leaves(ctx, live_set)?;
    let n = leaves.len();
    let root = AssociationSet::build(leaves.clone())?
        .rebuilt_root()
        .ok_or_else(|| anyhow!("empty set"))?;
    let body = leaves_body(&leaves);
    let cid = cid_v1_raw(body.as_bytes());
    let data: Bytes = IHarnessAdmin::updateASPRootCall {
        _aspRoot: field_to_u256(root),
        _ipfsCID: Bytes::from(cid.clone().into_bytes()),
    }
    .abi_encode()
    .into();
    // A stranger cannot publish (the registry's checkAccess(POSTMAN_ROLE)).
    let stranger = super::fresh_actor("stranger")?;
    let rev = f
        .chain
        .revert_data(
            stranger.address(),
            d.asp_registry,
            data.clone(),
            U256::ZERO,
            None,
        )
        .await?
        .ok_or_else(|| anyhow!("updateASPRoot from a stranger did not revert"))?;
    check!(
        crate::reverts::decode(&rev).name() == Some("Permissioned_NotAuthorized"),
        "updateASPRoot from a stranger: {}",
        crate::reverts::decode(&rev)
    );
    let r = anvil
        .send_as(
            "updateASPRoot",
            live.postman,
            d.asp_registry,
            data,
            U256::ZERO,
        )
        .await?;
    check!(
        footprint(&r) == vec![(d.asp_registry, IASPRegistry::ASPRootUpdated::SIGNATURE_HASH)],
        "updateASPRoot footprint"
    );
    let log = IASPRegistry::ASPRootUpdated::decode_log(&chain::logs(&r)[0].inner)?;
    check!(
        log._root == field_to_u256(root) && log._ipfsCID.as_ref() == cid.as_bytes(),
        "ASPRootUpdated(root, cid) fields"
    );
    check!(
        ctx.syncer.latest_asp_root(&f.chain.provider, None).await? == Some(root),
        "latestASPRoot is not the published root"
    );
    f.gateway
        .lock()
        .map_err(|_| anyhow!("gateway poisoned"))?
        .insert(
            format!("{}/{cid}", IPFS_GATEWAY.trim_end_matches('/')),
            body.into_bytes(),
        );
    println!(
        "  ✓ published {n} leaves ({} live + {} approved here) by the live postman (impersonated): root {}, CID {cid}",
        live_set.set.len(),
        n - live_set.set.len(),
        root.to_decimal()
    );
    Ok(root)
}

/// Fetch the set the way Kao does (see `Flow::fetch_set`): the request URL from
/// `AspService::leaves_url` for the live pool, the served body parsed strictly, accepted only by
/// `AssociationSet::verify` against `latestASPRoot`; and through the IPFS path once the harness
/// has published (`latestIPFSCID` → `parse_registry_cid` → gateway → `verify_ipfs_leaves`, a
/// tampered file refused). Before that the live placeholder CID is refused.
///
/// A root match alone proves inclusion, not that the list is whole (`AssociationSet::is_complete`).
/// The returned set is complete: bound to the on-chain CID (`AssociationSet::verify_ipfs`) once
/// the harness has published one; before that the live placeholder CID leaves only the HTTP
/// leaves, which the harness (serving them itself from the recorded fixture) declares complete.
pub async fn fetch_set(ctx: &Ctx, f: &Flow, live_set: &LiveSet) -> Result<AssociationSet> {
    let d = &ctx.deployed;
    let service = AspService::new(ASP_BASE_URL, &d.deployment())?;
    let url = service.leaves_url();
    check!(
        url == format!(
            "{}/association-set/leaves?chainId=11155111&entrypoint={}",
            ASP_BASE_URL.trim_end_matches('/'),
            d.entrypoint.to_checksum(None)
        ),
        "AspService::leaves_url {url}"
    );
    let served = served_leaves(ctx, live_set)?;
    let body = leaves_body(&served);
    let parsed = flow_asp::parse_leaves(body.as_bytes())?;
    check!(parsed == served, "parse_leaves changed the served leaves");
    let root = ctx
        .syncer
        .latest_asp_root(&f.chain.provider, None)
        .await?
        .ok_or_else(|| anyhow!("no ASP root"))?;
    let cid_bytes = IASPRegistry::new(d.asp_registry, &f.chain.provider)
        .latestIPFSCID()
        .call()
        .await?;
    let published = f
        .gateway
        .lock()
        .map_err(|_| anyhow!("gateway poisoned"))?
        .clone();
    let mut from_cid = None;
    if published.is_empty() {
        check!(
            flow_asp::parse_registry_cid(&cid_bytes).is_err(),
            "the live placeholder CID was not refused"
        );
    } else {
        let cid = flow_asp::parse_registry_cid(&cid_bytes)?;
        check!(
            cid.codec == flow_asp::CODEC_RAW
                && cid.digest == <[u8; 32]>::from(Sha256::digest(body.as_bytes())),
            "parse_registry_cid {cid:?}"
        );
        let file = published
            .get(&cid.gateway_url(IPFS_GATEWAY))
            .ok_or_else(|| anyhow!("the gateway has no {}", cid.as_str()))?;
        let from_ipfs = flow_asp::verify_ipfs_leaves(file, &cid)?;
        check!(
            from_ipfs == parsed,
            "IPFS leaves differ from the HTTP leaves"
        );
        let mut tampered = file.clone();
        if let Some(b) = tampered.iter_mut().rev().find(|b| b.is_ascii_digit()) {
            *b = if *b == b'9' { b'8' } else { *b + 1 };
        }
        check!(
            flow_asp::verify_ipfs_leaves(&tampered, &cid).is_err()
                && AssociationSet::verify_ipfs(&tampered, &cid, root).is_err(),
            "verify_ipfs_leaves accepted a file that is not the CID's"
        );
        from_cid = Some(AssociationSet::verify_ipfs(file, &cid, root)?);
    }
    let set = AssociationSet::verify(parsed, root)?;
    check!(
        set.root() == root,
        "AssociationSet root is not latestASPRoot"
    );
    // The root alone is one leaf that rebuilds the root: it verifies, and says nothing about
    // any label.
    let collapsed = AssociationSet::verify(vec![root], root)?;
    check!(
        !set.is_complete() && !collapsed.is_complete() && collapsed.label_approval(root)? == None,
        "a root-matched list counts as the whole set"
    );
    let set = match from_cid {
        Some(bound) => {
            check!(
                bound.is_complete() && bound.leaves() == set.leaves(),
                "the CID-bound set differs from the HTTP set"
            );
            bound
        }
        None => set.assume_complete(),
    };
    Ok(set)
}
