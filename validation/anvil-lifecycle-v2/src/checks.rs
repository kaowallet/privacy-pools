//! Post-deploy checks the upstream `DeploymentVerifier` lacks: it only checks that the deposit
//! and ragequit verifiers are non-zero, never the 25 transact verifiers nor which key any
//! verifier embeds (`local-chain.md` §2.1, verification C17).
//!
//! - wiring: chain id, code at every address, `Deployment::from_pool_vault` reproduces
//!   deployed.json, the relay's `POOL`/`ENTRYPOINT`, the access router every `Permissioned`
//!   contract uses (`ACCESS_ROUTER()`) is deployed.json's, roles on it (and a stranger has none);
//! - parameters: rootHistorySize 16 (> the relay's MAX_BATCH 10), maxStateTreeSize 2^22,
//!   keystoreRootLiveness 1200 s, maxKeystoreTreeSize 2^18, not paused; asset configs;
//! - verifiers: every `(n, m)` router entry has the `verifyProof(…, uint256[n+m+6])` selector,
//!   the 27 addresses are distinct contracts, and each runtime code embeds **exactly** its own
//!   circuit's ceremony vkey (all of it; and no other circuit's).

use std::collections::BTreeSet;
use std::path::Path;

use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::sol;
use anyhow::{bail, ensure, Context, Result};
use privacy_pools::to_alloy_address;
use privacy_pools::v2::abi::{IEntrypoint, IKeystore, IPoolVault, IPrivacyPoolRelay};
use privacy_pools::v2::{abi, Circuit, Deployment, NATIVE_ASSET};

use crate::chain::Chain;
use crate::deployed::Deployed;
use crate::vk;

sol! {
    /// Admin / introspection calls the wallet SDK does not bind (harness-only).
    #[sol(rpc)]
    interface IHarnessAdmin {
        function hasRole(bytes32 role, address account) external view returns (bool);
        function ACCESS_ROUTER() external view returns (address);
        function MAX_BATCH() external view returns (uint256);
        function ANNOUNCER() external view returns (address);
        function pause() external;
        function unpause() external;
        function updateASPRoot(uint256 _aspRoot, bytes _ipfsCID) external;
    }

    /// The harness's MockERC20 (OpenZeppelin 5.4 ERC20 + `mint`).
    #[sol(rpc)]
    interface IMockERC20 {
        function mint(address to, uint256 amount) external;
        function approve(address spender, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
        event Transfer(address indexed from, address indexed to, uint256 value);
    }
}

/// Upstream's local config (`DeployE2ELocal._buildLocalConfig`), equal to Sepolia's.
pub const ROOT_HISTORY_SIZE: u32 = 16;
/// `PoolVault.maxStateTreeSize()` (2^22).
pub const MAX_STATE_TREE_SIZE: u64 = 1 << 22;
/// `Keystore.keystoreRootLiveness()` (s): how long a superseded root stays valid.
pub const KEYSTORE_ROOT_LIVENESS: u64 = 1200;
/// `Keystore.maxKeystoreTreeSize()` (2^18).
pub const MAX_KEYSTORE_TREE_SIZE: u64 = 1 << 18;
/// `PrivacyPoolRelay._MAX_BATCH`.
pub const RELAY_MAX_BATCH: u64 = 10;
/// The vetting fee deploy.sh configures for the MockERC20.
pub const MOCK_ERC20_FEE_BPS: u64 = 100;

/// `keccak256(name)` — an AccessRouter role id (`RolesConstants.sol`).
pub fn role(name: &str) -> B256 {
    keccak256(name.as_bytes())
}

/// The Groth16 verifier's `verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[n])` selector.
pub fn verify_proof_selector(n_signals: usize) -> [u8; 4] {
    let sig = format!("verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[{n_signals}])");
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// One verifier the PoolVault uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierEntry {
    pub circuit: Circuit,
    pub address: Address,
    /// The router's selector (transact only; deposit/ragequit are called by interface).
    pub selector: Option<[u8; 4]>,
}

/// The 27 verifiers, read from the PoolVault (`depositVerifier()`, `ragequitVerifier()`,
/// `verifiers(keccak256(abi.encode(n, m)))`), in `Circuit::all()` order.
pub async fn verifier_map(chain: &Chain, pool_vault: Address) -> Result<Vec<VerifierEntry>> {
    let pool = IPoolVault::new(pool_vault, &chain.provider);
    let mut out = Vec::with_capacity(27);
    for circuit in Circuit::all() {
        let entry = match circuit {
            Circuit::Deposit => VerifierEntry {
                circuit,
                address: pool.depositVerifier().call().await?,
                selector: None,
            },
            Circuit::Ragequit => VerifierEntry {
                circuit,
                address: pool.ragequitVerifier().call().await?,
                selector: None,
            },
            Circuit::Transact { inputs, outputs } => {
                let v = pool
                    .verifiers(abi::verifier_key(inputs, outputs))
                    .call()
                    .await?;
                VerifierEntry {
                    circuit,
                    address: v.addr,
                    selector: Some(v.selector.0),
                }
            }
        };
        out.push(entry);
    }
    Ok(out)
}

/// The result of [`run`].
#[derive(Debug)]
pub struct CheckReport {
    pub verifiers: Vec<VerifierEntry>,
    /// vk constants checked per circuit (sum over the 27).
    pub constants_checked: usize,
}

/// Run every post-deploy check; `dump_codes` writes the 27 verifier runtime codes there as
/// `<circuit>.code` hex files (fixture capture).
pub async fn run(chain: &Chain, d: &Deployed, dump_codes: Option<&Path>) -> Result<CheckReport> {
    let p = &chain.provider;
    // --- wiring ------------------------------------------------------------------------------
    ensure!(
        chain.chain_id().await? == d.chain_id,
        "chain id is not deployed.json's"
    );
    for (name, a) in d.addresses() {
        if name != "postman" {
            ensure!(!chain.code(a).await?.is_empty(), "no code at {name} {a}");
        }
    }
    let from_pool = Deployment::from_pool_vault(p, d.pool_vault, d.entrypoint, d.deploy_block)
        .await
        .context("Deployment::from_pool_vault")?;
    ensure!(
        from_pool == d.deployment(),
        "PoolVault wiring {from_pool:?} != deployed.json {:?}",
        d.deployment()
    );
    let relay = IPrivacyPoolRelay::new(d.relay, p);
    ensure!(relay.POOL().call().await? == d.pool_vault, "relay POOL()");
    ensure!(
        relay.ENTRYPOINT().call().await? == d.entrypoint,
        "relay ENTRYPOINT()"
    );
    let admin_relay = IHarnessAdmin::new(d.relay, p);
    let max_batch = admin_relay.MAX_BATCH().call().await?;
    ensure!(
        max_batch == U256::from(RELAY_MAX_BATCH),
        "relay MAX_BATCH {max_batch}"
    );
    let announcer = admin_relay.ANNOUNCER().call().await?;
    ensure!(
        !chain.code(announcer).await?.is_empty(),
        "relay announcer has no code"
    );
    ensure!(
        IEntrypoint::new(d.entrypoint, p).poolVault().call().await? == d.pool_vault,
        "Entrypoint.poolVault()"
    );
    // Anchor the access router before asking it about roles: deployed.json's address is only
    // trusted once every Permissioned contract of the stack reports it (the immutable
    // `ACCESS_ROUTER`, read through the proxies). The relay is not Permissioned.
    for (name, a) in [
        ("PoolVault", d.pool_vault),
        ("Keystore", d.keystore),
        ("ASPRegistry", d.asp_registry),
        ("Entrypoint", d.entrypoint),
    ] {
        let used = IHarnessAdmin::new(a, p).ACCESS_ROUTER().call().await?;
        ensure!(
            used == d.access_router,
            "{name}.ACCESS_ROUTER() is {used}, not deployed.json's accessRouter {}",
            d.access_router
        );
    }
    let router = IHarnessAdmin::new(d.access_router, p);
    const ROLES: [&str; 4] = [
        "POSTMAN_ROLE",
        "PAUSER_ROLE",
        "UNPAUSER_ROLE",
        "ENTRYPOINT_MANAGER_ROLE",
    ];
    for r in ROLES {
        ensure!(
            router.hasRole(role(r), d.postman).call().await?,
            "deployer lacks {r}"
        );
    }
    let stranger = Address::repeat_byte(0x5a);
    for r in ROLES.iter().chain(&["DEPOSITOR_ROLE"]) {
        ensure!(
            !router.hasRole(role(r), stranger).call().await?,
            "the access router grants {r} to an unknown address"
        );
    }
    ensure!(
        router
            .hasRole(role("DEPOSITOR_ROLE"), d.entrypoint)
            .call()
            .await?,
        "Entrypoint lacks DEPOSITOR_ROLE (PoolVault.deposit is DEPOSITOR-only)"
    );
    println!(
        "  ✓ wiring: proxies, relay (MAX_BATCH 10, announcer), ACCESS_ROUTER() of all 4 = accessRouter, roles, DEPOSITOR_ROLE = Entrypoint"
    );

    // --- parameters ---------------------------------------------------------------------------
    let pool = IPoolVault::new(d.pool_vault, p);
    let keystore = IKeystore::new(d.keystore, p);
    let rhs = pool.rootHistorySize().call().await?;
    ensure!(rhs == ROOT_HISTORY_SIZE, "rootHistorySize {rhs}");
    ensure!(
        u64::from(rhs) > RELAY_MAX_BATCH,
        "rootHistorySize must exceed MAX_BATCH"
    );
    let mst = pool.maxStateTreeSize().call().await?;
    ensure!(
        mst == U256::from(MAX_STATE_TREE_SIZE),
        "maxStateTreeSize {mst}"
    );
    let live = keystore.keystoreRootLiveness().call().await?;
    ensure!(
        live == U256::from(KEYSTORE_ROOT_LIVENESS),
        "keystoreRootLiveness {live}"
    );
    let mks = keystore.maxKeystoreTreeSize().call().await?;
    ensure!(
        mks == U256::from(MAX_KEYSTORE_TREE_SIZE),
        "maxKeystoreTreeSize {mks}"
    );
    ensure!(!pool.paused().call().await?, "PoolVault is paused");
    let ep = IEntrypoint::new(d.entrypoint, p);
    let native = ep.assets(to_alloy_address(NATIVE_ASSET)).call().await?;
    ensure!(
        native.enabled
            && native.minAmount == U256::from(1)
            && native.vettingFeeBPS.is_zero()
            && native.maxRelayFee == U256::MAX,
        "native asset config {native:?}"
    );
    let token = ep.assets(d.mock_erc20).call().await?;
    ensure!(
        token.enabled
            && token.minAmount == U256::from(1)
            && token.vettingFeeBPS == U256::from(MOCK_ERC20_FEE_BPS)
            && token.maxRelayFee.is_zero(),
        "MockERC20 asset config {token:?}"
    );
    println!("  ✓ parameters: rootHistorySize 16, maxStateTreeSize 2^22, keystoreRootLiveness 1200, maxKeystoreTreeSize 2^18; ETH (1, 0 bps), mUSD (1, 100 bps)");

    // --- verifiers ------------------------------------------------------------------------------
    let verifiers = verifier_map(chain, d.pool_vault).await?;
    let distinct: BTreeSet<Address> = verifiers.iter().map(|v| v.address).collect();
    ensure!(
        distinct.len() == 27,
        "verifier addresses are not 27 distinct contracts"
    );
    if let Some(dir) = dump_codes {
        std::fs::create_dir_all(dir)?;
    }
    let mut constants_checked = 0;
    for v in &verifiers {
        let name = v.circuit.name();
        if let Some(sel) = v.selector {
            let want = verify_proof_selector(v.circuit.num_public());
            ensure!(
                sel == want,
                "{name}: router selector 0x{} != 0x{}",
                hex::encode(sel),
                hex::encode(want)
            );
        }
        let code: Bytes = chain.code(v.address).await?;
        ensure!(!code.is_empty(), "{name}: no code at {}", v.address);
        if let Some(dir) = dump_codes {
            std::fs::write(
                dir.join(format!("{name}.code")),
                format!("0x{}\n", hex::encode(&code)),
            )?;
        }
        let constants = vk::vkey_constants(&vk::crate_vkey(v.circuit)?)?;
        let missing: Vec<_> = vk::check_constants(&code, &constants)
            .into_iter()
            .filter(|c| !c.push)
            .map(|c| c.name)
            .collect();
        if !missing.is_empty() {
            bail!(
                "{name} at {}: ceremony vk constants not in code: {missing:?}",
                v.address
            );
        }
        let matching = vk::matching_circuits(&code)?;
        ensure!(
            matching == vec![v.circuit],
            "{name}: code embeds the vkeys of {:?}",
            matching.iter().map(|c| c.name()).collect::<Vec<_>>()
        );
        constants_checked += constants.len();
    }
    println!(
        "  ✓ verifiers: 25 router selectors; 27/27 embed exactly their own ceremony vkey ({constants_checked} constants)"
    );
    Ok(CheckReport {
        verifiers,
        constants_checked,
    })
}
