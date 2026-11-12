//! The live deployment on the fork, before and after the verifier swap.
//!
//! **Before** ([`before`]): `Deployment::SEPOLIA` is what `Deployment::from_pool_vault` reads
//! and `Syncer::refresh_deployment` finds nothing moved; every contract the run relies on serves
//! exactly Sepolia's code at the pinned block (the fork against a direct `eth_getCode` upstream,
//! proxies and implementations, USDC's included); the two relays hash to the crate's pinned
//! `SEPOLIA_RELAY_CODE_HASHES`; roots, parameters and the pause flag agree with Sepolia; the ASP
//! postman is the sender of the latest `ASPRootUpdated` and holds `POSTMAN_ROLE` on the
//! AccessRouter; and none of the 27 verifiers can verify a crate proof
//! (`verifier_accepts_bundled_keys` false, `check_verifier` = `VerifierKeyMismatch`, and the
//! bundled circuits' synthetic crate proofs are **rejected** by the live verifiers' own
//! `verifyProof`). Relayed registration is unavailable (`keystore_supports_relayed_registration`
//! false: the live Keystore implementation has no `setAuthPolicyWithSig`).
//!
//! **Swap** ([`swap_verifiers`]): the runtime code of each circuit's ceremony verifier, the
//! forge artifact `setup.sh` builds (`VerifierArtifacts.sol:<Name>`, byte-equal to the code the
//! local deploy runs, `fixtures/local-v1.0.2-verifiers`), goes to the address the PoolVault
//! routes that circuit to. The router's `(addr, selector)` entries are kept: each selector must
//! be the artifact's only function and be dispatched by both the old and the new code.
//!
//! **After**: `verifier_accepts_bundled_keys` / `check_verifier` hold for 27/27, every ceremony
//! vkey constant is in its verifier, Tier 0 passes at the live addresses, and every other
//! contract (code and roots) is unchanged.

use std::collections::BTreeSet;
use std::path::PathBuf;

use alloy::network::TransactionResponse;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Filter;
use alloy::sol_types::SolEvent;
use anyhow::{anyhow, ensure, Context, Result};
use privacy_pools::v2::abi::IASPRegistry;
use privacy_pools::v2::flow::account::{code_has_selector, EIP1967_IMPLEMENTATION_SLOT};
use privacy_pools::v2::flow::relayer::{SEPOLIA_RELAYS, SEPOLIA_RELAY_CODE_HASHES};
use privacy_pools::v2::flow::{gates, FlowError};
use privacy_pools::v2::{Circuit, Deployment, Syncer};
use privacy_pools::Field;

use super::{short_hash, Anvil, Upstream, ACCESS_ROUTER, SEPOLIA_CHAIN_ID, USDC};
use crate::chain::Chain;
use crate::checks::{self, IHarnessAdmin};
use crate::lifecycle::flow_api::{check, count};
use crate::proving::{Provers, TRANSACT_1X1};
use crate::tier0;

/// One verifier the live PoolVault routes to.
#[derive(Clone, Debug)]
pub struct LiveVerifier {
    pub circuit: Circuit,
    pub address: Address,
    /// The selector the PoolVault calls it with (`Syncer::verifier`).
    pub selector: [u8; 4],
    /// The live (dev-key) runtime code.
    pub code: Bytes,
}

/// One contract the run must find untouched.
#[derive(Clone, Debug)]
pub struct Fingerprint {
    pub name: String,
    pub address: Address,
    pub code_hash: B256,
}

/// The live deployment as found on the fork before the swap.
pub struct Live {
    pub deployment: Deployment,
    pub access_router: Address,
    /// Sender of the latest `ASPRootUpdated` (holds `POSTMAN_ROLE`).
    pub postman: Address,
    pub verifiers: Vec<LiveVerifier>,
    pub fingerprints: Vec<Fingerprint>,
    pub state_root: Option<Field>,
    pub keystore_root: Field,
    pub asp_root: Field,
    /// `latestIPFSCID()` at the fork block (a placeholder on v9).
    pub ipfs_cid: Bytes,
}

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A `<circuit>.code` fixture (`0x…` hex).
fn fixture_code(dir: &str, c: Circuit) -> Result<Bytes> {
    let path = manifest()
        .join("fixtures")
        .join(dir)
        .join(format!("{}.code", c.name()));
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    text.trim()
        .parse::<Bytes>()
        .with_context(|| format!("{} is not hex", path.display()))
}

/// The forge artifact name of `c`'s verifier (`VerifierArtifacts.sol`).
fn artifact_name(c: Circuit) -> String {
    match c {
        Circuit::Deposit => "DepositVerifier".into(),
        Circuit::Ragequit => "RagequitVerifier".into(),
        Circuit::Transact { inputs, outputs } => format!("Transact{inputs}x{outputs}Verifier"),
    }
}

/// The ceremony verifier's runtime code and its one function's selector, from the forge artifact
/// `setup.sh` built (`.work/monorepo/packages/contracts/out/VerifierArtifacts.sol/<Name>.json`),
/// required byte-equal to the code the local deploy runs (`fixtures/local-v1.0.2-verifiers`,
/// captured from `eth_getCode` of a local deploy) — the same render, not a different one. Its
/// four checks count as assertions ([`ceremony_artifact`] does not count them).
pub fn ceremony_runtime(c: Circuit) -> Result<(Bytes, [u8; 4])> {
    let r = ceremony_artifact(c)?;
    for _ in 0..4 {
        count();
    }
    Ok(r)
}

/// [`ceremony_runtime`], its checks not counted again (the audit reloads the 27 artifacts).
pub fn ceremony_artifact(c: Circuit) -> Result<(Bytes, [u8; 4])> {
    let path = manifest()
        .join(".work/monorepo/packages/contracts/out/VerifierArtifacts.sol")
        .join(format!("{}.json", artifact_name(c)));
    let json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&path)
            .with_context(|| format!("read {} (run ./setup.sh)", path.display()))?,
    )?;
    let code: Bytes = json["deployedBytecode"]["object"]
        .as_str()
        .ok_or_else(|| anyhow!("{}: no deployedBytecode", path.display()))?
        .parse()?;
    let immutables = &json["deployedBytecode"]["immutableReferences"];
    ensure!(
        immutables.is_null() || immutables.as_object().is_some_and(|m| m.is_empty()),
        "{}: the verifier has immutables (its runtime code would not be self-contained)",
        c.name()
    );
    let ids = json["methodIdentifiers"]
        .as_object()
        .ok_or_else(|| anyhow!("{}: no methodIdentifiers", path.display()))?;
    ensure!(
        ids.len() == 1,
        "{}: {} functions, expected verifyProof only",
        c.name(),
        ids.len()
    );
    let (sig, sel) = ids.iter().next().ok_or_else(|| anyhow!("no selector"))?;
    let sel = hex::decode(sel.as_str().unwrap_or_default())?;
    let selector: [u8; 4] = sel
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{}: selector {sel:?}", c.name()))?;
    ensure!(
        *sig == format!(
            "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[{}])",
            c.num_public()
        ),
        "{}: artifact function {sig}",
        c.name()
    );
    ensure!(
        code == fixture_code("local-v1.0.2-verifiers", c)?,
        "{}: the built ceremony verifier differs from the local deploy's (fixtures/local-v1.0.2-verifiers)",
        c.name()
    );
    Ok((code, selector))
}

/// One `verifiers.txt` row: circuit name, address, router selector (transact only).
type FixtureRow = (String, Address, Option<[u8; 4]>);

/// `fixtures/sepolia-v9-verifiers/verifiers.txt`: circuit → (address, router selector).
fn sepolia_verifier_fixture() -> Result<Vec<FixtureRow>> {
    let path = manifest().join("fixtures/sepolia-v9-verifiers/verifiers.txt");
    let mut out = Vec::new();
    for line in std::fs::read_to_string(&path)?.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let sel = match parts.get(2) {
            Some(s) => {
                let b = hex::decode(s.trim_start_matches("0x"))?;
                Some(
                    b.as_slice()
                        .try_into()
                        .map_err(|_| anyhow!("selector {s}"))?,
                )
            }
            None => None,
        };
        out.push((
            parts.first().copied().unwrap_or_default().to_string(),
            parts.get(1).copied().unwrap_or_default().parse()?,
            sel,
        ));
    }
    Ok(out)
}

/// The EIP-1967 implementation behind `proxy` (`None` if the slot is empty).
async fn implementation<P: Provider>(p: &P, proxy: Address) -> Result<Option<Address>> {
    let slot = p
        .get_storage_at(proxy, U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0))
        .await?;
    let a = Address::from_word(B256::from(slot));
    Ok((a != Address::ZERO).then_some(a))
}

/// The slot where USDC's FiatToken proxy (a ZeppelinOS `AdminUpgradeabilityProxy`, pre-EIP-1967)
/// keeps its implementation: `keccak256("org.zeppelinos.proxy.implementation")` (0x7050c9e0…f8c3).
pub fn usdc_implementation_slot() -> U256 {
    U256::from_be_bytes(keccak256("org.zeppelinos.proxy.implementation").0)
}

/// The sender of the latest `ASPRootUpdated` at or before `block`, searched backwards in
/// windows of 50,000 blocks down to the deploy block.
async fn latest_postman<P: Provider>(p: &P, d: &Deployment, block: u64) -> Result<(Address, u64)> {
    let mut to = block;
    loop {
        let from = to.saturating_sub(49_999).max(d.deploy_block);
        let logs = p
            .get_logs(
                &Filter::new()
                    .address(d.asp_registry)
                    .event_signature(IASPRegistry::ASPRootUpdated::SIGNATURE_HASH)
                    .from_block(from)
                    .to_block(to),
            )
            .await?;
        if let Some(log) = logs.last() {
            let hash = log
                .transaction_hash
                .ok_or_else(|| anyhow!("ASPRootUpdated without a tx hash"))?;
            let tx = p
                .get_transaction_by_hash(hash)
                .await?
                .ok_or_else(|| anyhow!("transaction {hash} not found"))?;
            return Ok((tx.from(), log.block_number.unwrap_or_default()));
        }
        if from == d.deploy_block {
            return Err(anyhow!("no ASPRootUpdated since the deploy block"));
        }
        to = from - 1;
    }
}

/// Every contract the run uses besides the verifiers: name, address (proxies and their
/// implementations).
async fn untouched_contracts<P: Provider>(p: &P, d: &Deployment) -> Result<Vec<(String, Address)>> {
    let mut out = Vec::new();
    for (name, a) in [
        ("PoolVault", d.pool_vault),
        ("Entrypoint", d.entrypoint),
        ("Keystore", d.keystore),
        ("ASPRegistry", d.asp_registry),
    ] {
        out.push((format!("{name} (proxy)"), a));
        let imp = implementation(p, a)
            .await?
            .ok_or_else(|| anyhow!("{name} is not an EIP-1967 proxy"))?;
        out.push((format!("{name} (implementation)"), imp));
    }
    out.push(("AccessRouter".into(), ACCESS_ROUTER));
    out.push(("PrivacyPoolRelay 0x7430cc (full)".into(), SEPOLIA_RELAYS[0]));
    out.push((
        "PrivacyPoolRelay 0x762665 (relay-only)".into(),
        SEPOLIA_RELAYS[1],
    ));
    out.push((
        "PoseidonT3".into(),
        alloy::primitives::address!("3333333C0A88F9BE4fd23ed0536F9B6c427e3B93"),
    ));
    out.push((
        "PoseidonT4".into(),
        alloy::primitives::address!("4443338EF595F44e0121df4C21102677B142ECF0"),
    ));
    out.push(("USDC (proxy)".into(), USDC));
    // Every USDC call runs this code: FiatToken keeps it in the ZeppelinOS slot (its EIP-1967
    // slot is empty).
    let usdc_imp = Address::from_word(B256::from(
        p.get_storage_at(USDC, usdc_implementation_slot()).await?,
    ));
    if usdc_imp == Address::ZERO {
        return Err(anyhow!("USDC: no implementation in the ZeppelinOS slot"));
    }
    out.push(("USDC (implementation)".into(), usdc_imp));
    Ok(out)
}

/// Read and check the live deployment on the fork (see the module docs).
pub async fn before(anvil: &Anvil, up: &Upstream, provers: &Provers) -> Result<Live> {
    let p = &anvil.provider;
    let block = up.block;
    let d = Deployment::SEPOLIA;
    check!(
        d.chain_id == SEPOLIA_CHAIN_ID,
        "Deployment::SEPOLIA chain id"
    );
    let read = Deployment::from_pool_vault(p, d.pool_vault, d.entrypoint, d.deploy_block).await?;
    check!(
        read == d,
        "Deployment::from_pool_vault on the fork {read:?} is not Deployment::SEPOLIA"
    );
    let syncer = Syncer::new(d);
    check!(
        syncer.refresh_deployment(p).await?.is_none(),
        "refresh_deployment reports a moved contract at the fork block"
    );
    let params = syncer.params(p).await?;
    check!(
        params.root_history_size == checks::ROOT_HISTORY_SIZE
            && params.max_state_tree_size == checks::MAX_STATE_TREE_SIZE
            && params.keystore_root_liveness == checks::KEYSTORE_ROOT_LIVENESS
            && params.max_keystore_tree_size == checks::MAX_KEYSTORE_TREE_SIZE,
        "Syncer::params {params:?}"
    );
    check!(
        !syncer.paused(p).await?,
        "the live pool is paused at the fork block"
    );
    println!(
        "  ✓ Deployment::from_pool_vault = Deployment::SEPOLIA (pool {}, entrypoint {}, keystore {}, ASP registry {}, deploy block {}); refresh_deployment: nothing moved; params {}/{}/{}/{}; not paused",
        d.pool_vault, d.entrypoint, d.keystore, d.asp_registry, d.deploy_block,
        params.root_history_size, params.max_state_tree_size, params.keystore_root_liveness, params.max_keystore_tree_size
    );

    // Every Permissioned contract answers to one AccessRouter.
    for (name, a) in [
        ("PoolVault", d.pool_vault),
        ("Entrypoint", d.entrypoint),
        ("Keystore", d.keystore),
        ("ASPRegistry", d.asp_registry),
    ] {
        let ar = IHarnessAdmin::new(a, p).ACCESS_ROUTER().call().await?;
        check!(ar == ACCESS_ROUTER, "{name}.ACCESS_ROUTER() is {ar}");
    }

    // Code: the fork serves Sepolia's, byte for byte, at the pinned block; the five proxies point
    // at the same implementations there (EIP-1967 slot, USDC's ZeppelinOS slot, read on the fork
    // and upstream).
    let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    for (name, a, slot) in [
        ("PoolVault", d.pool_vault, slot),
        ("Entrypoint", d.entrypoint, slot),
        ("Keystore", d.keystore, slot),
        ("ASPRegistry", d.asp_registry, slot),
        ("USDC", USDC, usdc_implementation_slot()),
    ] {
        check!(
            p.get_storage_at(a, slot).await? == up.storage(a, slot).await?,
            "{name}: the fork's implementation slot differs from Sepolia's"
        );
    }
    let mut fingerprints = Vec::new();
    for (name, a) in untouched_contracts(p, &d).await? {
        let code = p.get_code_at(a).await?;
        check!(!code.is_empty(), "{name} {a} has no code on the fork");
        check!(
            code == up.code(a).await?,
            "{name} {a}: the fork's code differs from Sepolia's at block {block}"
        );
        fingerprints.push(Fingerprint {
            name,
            address: a,
            code_hash: keccak256(&code),
        });
    }
    for (i, relay) in SEPOLIA_RELAYS.iter().enumerate() {
        let fp = fingerprints
            .iter()
            .find(|f| f.address == *relay)
            .ok_or_else(|| anyhow!("relay {relay} not fingerprinted"))?;
        check!(
            fp.code_hash == SEPOLIA_RELAY_CODE_HASHES[i],
            "relay {relay}: code hash {} is not the crate's pinned SEPOLIA_RELAY_CODE_HASHES[{i}]",
            fp.code_hash
        );
        let info = syncer.relay_contract_info(p, *relay).await?;
        check!(
            info.pool == d.pool_vault && info.entrypoint == d.entrypoint,
            "relay {relay}: POOL / ENTRYPOINT {info:?}"
        );
    }
    println!(
        "  ✓ {} contracts serve Sepolia's code at block {block} (fork eth_getCode = upstream eth_getCode): {}",
        fingerprints.len(),
        fingerprints
            .iter()
            .map(|f| format!("{} {}", f.name, short_hash(f.code_hash.as_slice())))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("  ✓ both relays: code hashes = the crate's SEPOLIA_RELAY_CODE_HASHES, POOL/ENTRYPOINT = the v9 deployment");

    // Roots: the fork's reads equal Sepolia's at the pinned block.
    let state_root = syncer.current_state_root(p, None).await?;
    let keystore_root = syncer.current_keystore_root(p, None).await?;
    let asp_root = syncer
        .latest_asp_root(p, None)
        .await?
        .ok_or_else(|| anyhow!("no ASP root at the fork block"))?;
    check!(
        up.roots(&syncer).await? == (state_root, keystore_root, Some(asp_root)),
        "the fork's roots differ from Sepolia's at block {block}"
    );
    let ipfs_cid = IASPRegistry::new(d.asp_registry, p)
        .latestIPFSCID()
        .call()
        .await?;
    check!(
        privacy_pools::v2::flow::asp::parse_registry_cid(&ipfs_cid).is_err(),
        "the live latestIPFSCID {:?} parsed as a CID",
        String::from_utf8_lossy(&ipfs_cid)
    );
    println!(
        "  ✓ roots = Sepolia's at block {block}: state {}, keystore {}, latestASPRoot {}; the live latestIPFSCID ({} bytes, {:?}…) is a placeholder, refused by parse_registry_cid",
        state_root.map(|r| r.to_decimal()).unwrap_or_default(),
        keystore_root.to_decimal(),
        asp_root.to_decimal(),
        ipfs_cid.len(),
        String::from_utf8_lossy(&ipfs_cid[..ipfs_cid.len().min(12)])
    );

    // The postman: sender of the latest ASPRootUpdated, holding POSTMAN_ROLE.
    let (postman, at) = latest_postman(p, &d, block).await?;
    let router = IHarnessAdmin::new(ACCESS_ROUTER, p);
    check!(
        router
            .hasRole(checks::role("POSTMAN_ROLE"), postman)
            .call()
            .await?,
        "{postman} (latest ASPRootUpdated sender) has no POSTMAN_ROLE"
    );
    let stranger = super::fresh_actor("stranger")?.address();
    check!(
        !router
            .hasRole(checks::role("POSTMAN_ROLE"), stranger)
            .call()
            .await?,
        "a fresh address holds POSTMAN_ROLE"
    );
    println!("  ✓ ASP postman {postman}: sent the latest ASPRootUpdated (block {at}), AccessRouter.hasRole(POSTMAN_ROLE) = true");

    // Capabilities: relayed registration unavailable.
    check!(
        !syncer.keystore_supports_relayed_registration(p).await?,
        "the live Keystore reports setAuthPolicyWithSig"
    );
    let eip712 = syncer.keystore_eip712_domain_ok(p).await?;
    println!("  ✓ keystore_supports_relayed_registration = false (the live Keystore implementation has no setAuthPolicyWithSig: registration is self-sent only); keystore_eip712_domain_ok = {eip712}");

    // The 27 verifiers, as Sepolia routes them.
    let fixture = sepolia_verifier_fixture()?;
    let mut verifiers = Vec::new();
    let mut constants_found = 0;
    for c in Circuit::all() {
        let (address, selector) = syncer
            .verifier(p, c)
            .await?
            .ok_or_else(|| anyhow!("{}: no verifier on the live PoolVault", c.name()))?;
        let code = p.get_code_at(address).await?;
        check!(
            code == up.code(address).await?,
            "{}: verifier code differs from Sepolia's",
            c.name()
        );
        let row = fixture
            .iter()
            .find(|(n, ..)| *n == c.name())
            .ok_or_else(|| anyhow!("{}: not in verifiers.txt", c.name()))?;
        check!(
            row.1 == address
                && row.2.is_none_or(|s| s == selector)
                && code == fixture_code("sepolia-v9-verifiers", c)?,
            "{}: the live verifier is not fixtures/sepolia-v9-verifiers' ({address})",
            c.name()
        );
        check!(
            selector == gates::verifier_selector(c)? && code_has_selector(&code, selector),
            "{}: the router selector {} is not dispatched by the live code",
            c.name(),
            hex::encode(selector)
        );
        check!(
            !syncer.verifier_accepts_bundled_keys(p, c).await?,
            "{}: verifier_accepts_bundled_keys is true on live Sepolia",
            c.name()
        );
        check!(
            matches!(syncer.check_verifier(p, c).await, Err(FlowError::VerifierKeyMismatch(x)) if x == c),
            "{}: check_verifier is not VerifierKeyMismatch",
            c.name()
        );
        let (found, total) = gates::vkey_constants_in_code(&code, c)?;
        check!(
            found < total,
            "{}: the live code holds its whole ceremony vkey",
            c.name()
        );
        constants_found += found;
        verifiers.push(LiveVerifier {
            circuit: c,
            address,
            selector,
            code,
        });
    }
    let distinct: BTreeSet<Address> = verifiers.iter().map(|v| v.address).collect();
    check!(
        distinct.len() == 27,
        "the 27 live verifiers share addresses"
    );
    check!(
        verifiers
            .iter()
            .all(|v| !fingerprints.iter().any(|f| f.address == v.address)),
        "a verifier address is also a protocol contract"
    );
    // The live verifiers reject crate proofs (they return false, they do not revert).
    let owner = super::fresh_actor("tier0")?;
    let chain = Chain::connect(&anvil_url(anvil), &[&owner])?;
    let proofs = tier0::synthetic_proofs(provers, &owner)?;
    for (c, proof) in &proofs {
        let v = verifiers
            .iter()
            .find(|v| v.circuit == *c)
            .ok_or_else(|| anyhow!("no {}", c.name()))?;
        let args = tier0::VerifierArgs::from_proof(proof)?;
        check!(
            !tier0::call_verifier(&chain, v.address, &args).await?,
            "{}: the live dev-key verifier accepted a ceremony-key crate proof",
            c.name()
        );
    }
    println!(
        "  ✓ BEFORE: verifier_accepts_bundled_keys = false and check_verifier = VerifierKeyMismatch for 27/27 live verifiers (= fixtures/sepolia-v9-verifiers; {constants_found} of the 1054 ceremony vkey constants in their code, the shared vk_gamma_2 words); live deposit / ragequit / transact_1x1 verifyProof return false for valid crate proofs"
    );
    Ok(Live {
        deployment: d,
        access_router: ACCESS_ROUTER,
        postman,
        verifiers,
        fingerprints,
        state_root,
        keystore_root,
        asp_root,
        ipfs_cid,
    })
}

fn anvil_url(anvil: &Anvil) -> String {
    anvil.url.clone()
}

/// Swap the 27 verifiers' code for the ceremony verifiers (module docs), then the AFTER checks.
pub async fn swap_verifiers(anvil: &Anvil, live: &Live, provers: &Provers) -> Result<()> {
    let p = &anvil.provider;
    let syncer = Syncer::new(live.deployment);
    for v in &live.verifiers {
        let c = v.circuit;
        let (code, selector) = ceremony_runtime(c)?;
        check!(
            selector == v.selector
                && code_has_selector(&code, selector)
                && code_has_selector(&v.code, selector),
            "{}: router selector {} vs the ceremony verifier's {}",
            c.name(),
            hex::encode(v.selector),
            hex::encode(selector)
        );
        anvil.set_code(v.address, &code).await?;
        check!(
            p.get_code_at(v.address).await? == code,
            "{}: anvil_setCode did not take",
            c.name()
        );
    }
    let mut constants = 0;
    for v in &live.verifiers {
        let c = v.circuit;
        check!(
            syncer.verifier(p, c).await? == Some((v.address, v.selector)),
            "{}: the router entry moved",
            c.name()
        );
        check!(
            syncer.verifier_accepts_bundled_keys(p, c).await?,
            "{}: verifier_accepts_bundled_keys is false after the swap",
            c.name()
        );
        syncer
            .check_verifier(p, c)
            .await
            .map_err(|e| anyhow!("{}: check_verifier: {e}", c.name()))?;
        count();
        let code = p.get_code_at(v.address).await?;
        let (found, total) = gates::vkey_constants_in_code(&code, c)?;
        check!(
            found == total,
            "{}: {found}/{total} vkey constants",
            c.name()
        );
        constants += total;
    }
    check!(constants == 1054, "{constants} ceremony vkey constants");
    println!("  ✓ AFTER: anvil_setCode of the 27 forge-built ceremony verifiers (= fixtures/local-v1.0.2-verifiers) at the live addresses; router (addr, selector) entries unchanged and dispatched; verifier_accepts_bundled_keys / check_verifier true for 27/27; all 1054 ceremony vkey constants in code");
    untouched(anvil, live).await?;
    // Tier 0 at the live addresses: crate proofs accepted, tampered ones rejected.
    let owner = super::fresh_actor("tier0")?;
    let chain = Chain::connect(&anvil_url(anvil), &[&owner])?;
    let bundled: Vec<(Circuit, Address)> = live
        .verifiers
        .iter()
        .filter(|v| {
            matches!(v.circuit, Circuit::Deposit | Circuit::Ragequit) || v.circuit == TRANSACT_1X1
        })
        .map(|v| (v.circuit, v.address))
        .collect();
    tier0::run(&chain, provers, &owner, &bundled).await?;
    count();
    Ok(())
}

/// Every fingerprinted contract still has its live code, and the roots are the ones read before
/// (call before the flows mine anything).
pub async fn untouched(anvil: &Anvil, live: &Live) -> Result<()> {
    let p = &anvil.provider;
    for f in &live.fingerprints {
        check!(
            keccak256(p.get_code_at(f.address).await?) == f.code_hash,
            "{} {} changed",
            f.name,
            f.address
        );
    }
    let syncer = Syncer::new(live.deployment);
    check!(
        syncer.current_state_root(p, None).await? == live.state_root
            && syncer.current_keystore_root(p, None).await? == live.keystore_root
            && syncer.latest_asp_root(p, None).await? == Some(live.asp_root),
        "the swap changed a root"
    );
    println!(
        "  ✓ untouched: {} protocol contracts keep Sepolia's code; state / keystore / ASP roots unchanged",
        live.fingerprints.len()
    );
    Ok(())
}

/// The fingerprinted contracts' code is still live (used again at the end of the run).
pub async fn code_untouched(anvil: &Anvil, live: &Live) -> Result<()> {
    let p = &anvil.provider;
    for f in &live.fingerprints {
        check!(
            keccak256(p.get_code_at(f.address).await?) == f.code_hash,
            "{} {} changed during the run",
            f.name,
            f.address
        );
    }
    for v in &live.verifiers {
        let (code, _) = ceremony_runtime(v.circuit)?;
        check!(
            p.get_code_at(v.address).await? == code,
            "{}: verifier code changed during the run",
            v.circuit.name()
        );
    }
    Ok(())
}
