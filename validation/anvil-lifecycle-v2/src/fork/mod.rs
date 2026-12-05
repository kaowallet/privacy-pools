//! The Sepolia-fork lifecycle: the v2::flow scenarios against the **real** Sepolia v9 contracts
//! and state, on an anvil fork (`anvil --fork-url $RPC_URL --fork-block-number N`), with only the
//! 27 verifiers' runtime code swapped for the ceremony verifiers the local lifecycle deploys.
//!
//! Sepolia v9 cannot verify this crate's proofs: its 27 verifiers embed pre-ceremony dev keys
//! (`gates::verifier_accepts_bundled_keys` is false for all of them). Everything else is live:
//! PoolVault, Entrypoint, Keystore, ASPRegistry, AccessRouter, both PrivacyPoolRelays, the
//! Poseidon libraries, USDC, the ~12k-leaf state tree, the ~1k-leaf keystore tree, the 27,930-leaf
//! association set, the roles. What the harness changes on the fork, and nothing else:
//!
//! - `anvil_setCode` of the 27 verifier addresses the PoolVault routes to (the router's
//!   `(addr, selector)` storage is untouched; every selector is checked against the new code's
//!   dispatcher) — [`live::swap_verifiers`];
//! - `anvil_setBalance` of the harness's fresh throwaway EOAs (never the live accounts');
//! - Kao's USDC balance slot (`anvil_setStorageAt` on the USDC proxy, the slot found by probing
//!   `balanceOf`, like forge's `deal`);
//! - transactions sent from the live ASP postman through `anvil_impersonateAccount`, to publish
//!   association sets (the live set plus the harness's labels);
//! - `evm_increaseTime` once (the keystore root liveness window after the rotation).
//!
//! Sepolia itself is only read: the fork's upstream reads (anvil forwards them), plus direct
//! read-only calls ([`Upstream`]: `eth_chainId`, `web3_clientVersion`, `eth_getBlockByNumber`,
//! and `eth_getCode`, `eth_getStorageAt`, `eth_getBalance`, `eth_getTransactionCount`, `eth_call`
//! at the pinned block) to show the fork serves the live code and state. Every transaction goes to
//! the anvil fork, and the harness refuses to start unless the node is a loopback anvil whose
//! `anvil_nodeInfo` reports a fork of chain 11155111 at the pinned block, forked from
//! `UPSTREAM_RPC_URL` itself ([`require_anvil_fork`], [`run`]).
//!
//! "Everything else is Sepolia's" is checked, not argued ([`audit`]): before anything else, the
//! fork's local state (`anvil_dumpState`) holds nothing but anvil's own genesis accounts, so no
//! cheat came before the run; every cheat the harness makes goes through [`Anvil`], which records
//! it; and the run's last step traces every transaction it mined (`prestateTracer`) and requires
//! each account's and slot's first-seen code, balance, nonce and storage to equal Sepolia's at
//! the fork block, or a value one of those recorded cheats wrote.

pub mod asp;
pub mod audit;
pub mod flows;
pub mod live;

use std::sync::Mutex;
use std::time::Instant;

use alloy::network::TransactionBuilder;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use anyhow::{anyhow, bail, ensure, Context, Result};
use privacy_pools::v2::{KeystoreTree, StateTree, Syncer};
use privacy_pools::Field;

use crate::actors::Actor;
use crate::chain::TX_GAS;

/// Sepolia.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

/// The default pinned block: the last block at which the live association set is the crate's
/// saved fixture (`tests/fixtures/v2/flow/asp/sepolia_v9_set.json`: root published at
/// 12,109,525, superseded at 12,112,676), so the live set is verified offline and every run is
/// reproducible. `FORK_BLOCK` overrides it (the live ASP endpoint is then tried for the set).
pub const DEFAULT_FORK_BLOCK: u64 = 12_112_675;

/// The default upstream (the one the repo's other read-only Sepolia checks use).
pub const DEFAULT_UPSTREAM: &str = "https://sepolia.gateway.tenderly.co";

/// Circle's USDC on Sepolia, enabled on the v9 Entrypoint (100 bps vetting fee at the pinned
/// block).
pub const USDC: Address = alloy::primitives::address!("1c7D4B196Cb0C7B01d743Fbc6116a902379C7238");

/// The v9 AccessRouter (`ASPRegistry.ACCESS_ROUTER()`; checked at run time).
pub const ACCESS_ROUTER: Address =
    alloy::primitives::address!("fe61D9D43418e23e2Add1069D1A8CcA4fd3906A2");

/// What the fork run is pinned to.
#[derive(Clone, Debug)]
pub struct ForkConfig {
    /// The anvil fork (must be loopback).
    pub rpc: String,
    /// The Sepolia RPC the fork reads from (read-only here too). Must be the `forkUrl` anvil
    /// reports ([`run`]).
    pub upstream: String,
    /// The fork block.
    pub fork_block: u64,
    /// Blocks per `eth_getLogs` of the first scan (`Syncer::chunk_size`).
    pub chunk_size: u64,
}

impl ForkConfig {
    /// From the environment: `RPC_URL` (the anvil fork), `UPSTREAM_RPC_URL` (default
    /// [`DEFAULT_UPSTREAM`]), `FORK_BLOCK` (default [`DEFAULT_FORK_BLOCK`]), `CHUNK_SIZE` (default
    /// 50,000 for Tenderly, which serves that range, else the crate's 10,000).
    pub fn from_env() -> Result<Self> {
        let upstream =
            std::env::var("UPSTREAM_RPC_URL").unwrap_or_else(|_| DEFAULT_UPSTREAM.into());
        Ok(Self {
            rpc: std::env::var("RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8545".into()),
            fork_block: match std::env::var("FORK_BLOCK") {
                Ok(s) => s.parse().context("FORK_BLOCK")?,
                Err(_) => DEFAULT_FORK_BLOCK,
            },
            chunk_size: match std::env::var("CHUNK_SIZE") {
                Ok(s) => s.parse().context("CHUNK_SIZE")?,
                Err(_) if upstream.contains("tenderly") => 50_000,
                Err(_) => 10_000,
            },
            upstream,
        })
    }
}

/// Require `url` to name a loopback host: every transaction of the fork mode goes there, so a
/// mistyped `RPC_URL` must never reach a public node.
pub fn require_loopback(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| anyhow!("RPC_URL {url:?} is not http(s)"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    ensure!(
        !authority.contains('@'),
        "RPC_URL {url:?} carries credentials"
    );
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    ensure!(
        matches!(host, "127.0.0.1" | "localhost" | "::1"),
        "RPC_URL {url:?} is not a loopback anvil: the fork mode sends transactions and must never talk to a public node"
    );
    Ok(())
}

/// Require the node to be an anvil fork of Sepolia at `fork_block`, still at that block (a
/// fresh fork: nothing mined yet). Returns the upstream URL anvil reports.
pub async fn require_anvil_fork(p: &DynProvider, fork_block: u64) -> Result<String> {
    let info: serde_json::Value = p
        .raw_request("anvil_nodeInfo".into(), ())
        .await
        .context("anvil_nodeInfo (the node is not anvil)")?;
    let fc = &info["forkConfig"];
    let block = fc["forkBlockNumber"]
        .as_u64()
        .ok_or_else(|| anyhow!("the node is not a fork: anvil_nodeInfo {info}"))?;
    ensure!(
        block == fork_block,
        "anvil forks block {block}, the run is pinned to {fork_block}"
    );
    ensure!(
        p.get_chain_id().await? == SEPOLIA_CHAIN_ID,
        "the fork's chain id is not Sepolia's"
    );
    let head = p.get_block_number().await?;
    ensure!(
        head == fork_block,
        "the fork is at block {head}, not the fork block {fork_block}: start a fresh fork"
    );
    Ok(fc["forkUrl"].as_str().unwrap_or_default().to_string())
}

/// `web3_clientVersion` prefixes of local dev nodes: an upstream answering one of them is not
/// Sepolia (e.g. a second anvil, possibly tampered, in front of it).
const DEV_NODE_CLIENTS: [&str; 3] = ["anvil", "hardhat", "ganache"];

/// Whether a `web3_clientVersion` answer names a local dev node ([`DEV_NODE_CLIENTS`]).
pub fn is_dev_node(client_version: &str) -> bool {
    let lower = client_version.to_ascii_lowercase();
    DEV_NODE_CLIENTS.iter().any(|d| lower.starts_with(d))
}

/// Read-only access to Sepolia itself at the pinned block. No signer, and only `eth_chainId`,
/// `web3_clientVersion`, `eth_getBlockByNumber`, `eth_getCode`, `eth_getStorageAt`,
/// `eth_getBalance`, `eth_getTransactionCount` and `eth_call` are ever issued through it. Every
/// read is retried ([`Upstream::retry`]): public RPCs reset connections and throttle bursts.
pub struct Upstream {
    provider: DynProvider,
    pub block: u64,
}

impl Upstream {
    /// Connect, requiring chain 11155111 and a node that is not a local dev node
    /// ([`DEV_NODE_CLIENTS`]; an RPC that does not serve `web3_clientVersion` passes, the
    /// `forkUrl` tie in [`run`] being the main guard).
    pub async fn connect(url: &str, block: u64) -> Result<Self> {
        let provider = ProviderBuilder::new()
            .connect_http(url.parse().context("UPSTREAM_RPC_URL")?)
            .erased();
        let up = Self { provider, block };
        ensure!(
            up.retry(|| async { Ok(up.provider.get_chain_id().await?) })
                .await?
                == SEPOLIA_CHAIN_ID,
            "the upstream RPC is not Sepolia"
        );
        let client = up
            .retry(|| async {
                match up
                    .provider
                    .raw_request::<_, String>("web3_clientVersion".into(), ())
                    .await
                {
                    Ok(v) => Ok(Some(v)),
                    // The node answered, with an error: it does not serve the method.
                    Err(alloy::transports::RpcError::ErrorResp(_)) => Ok(None),
                    Err(e) => Err(e.into()),
                }
            })
            .await?;
        if let Some(v) = &client {
            ensure!(
                !is_dev_node(v),
                "UPSTREAM_RPC_URL {url} is a local dev node (web3_clientVersion {v:?}), not Sepolia: the comparisons would not read Sepolia"
            );
        }
        Ok(up)
    }

    /// A few retries with backoff (public RPCs reset connections and throttle bursts).
    pub async fn retry<T, F, Fut>(&self, f: F) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        self.retry_if(f, |_| true).await
    }

    /// [`Upstream::retry`], retrying only the errors `transient` accepts (a deterministic
    /// failure, e.g. a root mismatch, fails at once).
    pub async fn retry_if<T, F, Fut>(
        &self,
        f: F,
        transient: impl Fn(&anyhow::Error) -> bool,
    ) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut last = None;
        for attempt in 0..6u32 {
            match f().await {
                Ok(v) => return Ok(v),
                Err(e) if !transient(&e) => return Err(e),
                Err(e) => {
                    last = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(500 << attempt)).await;
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow!("upstream: no attempt")))
    }

    /// The provider, for the crate's `Syncer` reads at [`Upstream::block`] (wrap them in
    /// [`Upstream::retry`], as [`Upstream::roots`] and [`Upstream::verify_trees`] do).
    pub fn provider(&self) -> &DynProvider {
        &self.provider
    }

    /// The hash of block [`Upstream::block`] (`eth_getBlockByNumber`).
    pub async fn block_hash(&self) -> Result<B256> {
        self.retry(|| async {
            let b = self
                .provider
                .get_block_by_number(self.block.into())
                .await?
                .ok_or_else(|| anyhow!("upstream has no block {}", self.block))?;
            Ok(b.header.hash)
        })
        .await
    }

    /// The crate's `(current_state_root, current_keystore_root, latest_asp_root)` read directly
    /// on Sepolia at [`Upstream::block`], retried.
    pub async fn roots(&self, syncer: &Syncer) -> Result<(Option<Field>, Field, Option<Field>)> {
        let at = Some(self.block);
        self.retry(|| async {
            Ok((
                syncer.current_state_root(&self.provider, at).await?,
                syncer.current_keystore_root(&self.provider, at).await?,
                syncer.latest_asp_root(&self.provider, at).await?,
            ))
        })
        .await
    }

    /// The crate's `Syncer::verify_trees` directly on Sepolia at [`Upstream::block`]. Read errors
    /// are retried; a mismatch (the crate's "rebuilt … root is not …") fails at once.
    pub async fn verify_trees(
        &self,
        syncer: &Syncer,
        state: &StateTree,
        keystore: &KeystoreTree,
    ) -> Result<()> {
        self.retry_if(
            || async {
                Ok(syncer
                    .verify_trees(&self.provider, state, keystore, self.block)
                    .await?)
            },
            |e| !e.to_string().contains("rebuilt"),
        )
        .await
    }

    /// `eth_getCode(a)` at the pinned block.
    pub async fn code(&self, a: Address) -> Result<Bytes> {
        self.retry(|| async {
            Ok(self
                .provider
                .get_code_at(a)
                .block_id(self.block.into())
                .await?)
        })
        .await
    }

    /// `eth_getStorageAt(a, slot)` at the pinned block.
    pub async fn storage(&self, a: Address, slot: U256) -> Result<U256> {
        self.retry(|| async {
            Ok(self
                .provider
                .get_storage_at(a, slot)
                .block_id(self.block.into())
                .await?)
        })
        .await
    }

    /// `eth_getBalance(a)` at the pinned block.
    pub async fn balance(&self, a: Address) -> Result<U256> {
        self.retry(|| async {
            Ok(self
                .provider
                .get_balance(a)
                .block_id(self.block.into())
                .await?)
        })
        .await
    }

    /// `eth_getTransactionCount(a)` at the pinned block.
    pub async fn nonce(&self, a: Address) -> Result<u64> {
        self.retry(|| async {
            Ok(self
                .provider
                .get_transaction_count(a)
                .block_id(self.block.into())
                .await?)
        })
        .await
    }
}

/// One state change the harness made on the fork with an anvil cheat ([`Anvil`] records each;
/// [`audit::prestate`] allows a difference from Sepolia only where one of these wrote it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cheat {
    /// `anvil_setCode(address, code)`.
    Code(Address, Bytes),
    /// `anvil_setBalance(address, wei)`.
    Balance(Address, U256),
    /// `anvil_setStorageAt(address, slot, value)`.
    Storage(Address, B256, U256),
}

/// anvil cheat calls on the fork. Every state cheat goes through here and is recorded
/// ([`Anvil::cheats`]).
pub struct Anvil {
    pub provider: DynProvider,
    url: String,
    cheats: Mutex<Vec<Cheat>>,
}

impl Anvil {
    pub fn new(url: &str) -> Result<Self> {
        require_loopback(url)?;
        Ok(Self {
            provider: ProviderBuilder::new()
                .connect_http(url.parse().context("RPC_URL")?)
                .erased(),
            url: url.to_string(),
            cheats: Mutex::new(Vec::new()),
        })
    }

    /// Every state cheat made so far, in order.
    pub fn cheats(&self) -> Vec<Cheat> {
        self.cheats.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn record(&self, c: Cheat) -> Result<()> {
        self.cheats
            .lock()
            .map_err(|_| anyhow!("cheat ledger poisoned"))?
            .push(c);
        Ok(())
    }

    async fn raw(&self, method: &'static str, params: serde_json::Value) -> Result<()> {
        let _: serde_json::Value = self
            .provider
            .raw_request(method.into(), params)
            .await
            .context(method)?;
        Ok(())
    }

    /// `anvil_setBalance` (recorded).
    pub async fn set_balance(&self, a: Address, wei: U256) -> Result<()> {
        self.record(Cheat::Balance(a, wei))?;
        self.raw("anvil_setBalance", serde_json::json!([a, wei]))
            .await
    }

    /// `anvil_setCode` (recorded).
    pub async fn set_code(&self, a: Address, code: &Bytes) -> Result<()> {
        self.record(Cheat::Code(a, code.clone()))?;
        self.raw("anvil_setCode", serde_json::json!([a, code]))
            .await
    }

    /// `anvil_setStorageAt` (recorded).
    pub async fn set_storage(&self, a: Address, slot: U256, value: U256) -> Result<()> {
        self.record(Cheat::Storage(a, B256::from(slot), value))?;
        self.raw(
            "anvil_setStorageAt",
            serde_json::json!([a, B256::from(slot), B256::from(value)]),
        )
        .await
    }

    /// Send a transaction **from** `from` without its key (`anvil_impersonateAccount`, an
    /// `eth_sendTransaction` the fork node signs, then `anvil_stopImpersonatingAccount`). Only
    /// ever to the loopback fork (checked in [`Anvil::new`]). Requires a successful receipt.
    pub async fn send_as(
        &self,
        what: &str,
        from: Address,
        to: Address,
        data: Bytes,
        value: U256,
    ) -> Result<TransactionReceipt> {
        require_loopback(&self.url)?;
        self.raw("anvil_impersonateAccount", serde_json::json!([from]))
            .await?;
        let tx = TransactionRequest::default()
            .with_from(from)
            .with_to(to)
            .with_input(data)
            .with_value(value)
            .with_gas_limit(TX_GAS);
        let sent = self.provider.send_transaction(tx).await;
        let receipt = match sent {
            Ok(pending) => pending.get_receipt().await.map_err(anyhow::Error::from),
            Err(e) => Err(e.into()),
        };
        self.raw("anvil_stopImpersonatingAccount", serde_json::json!([from]))
            .await?;
        let receipt = receipt.with_context(|| format!("{what} (impersonating {from})"))?;
        if !receipt.status() {
            bail!("{what}: transaction {} reverted", receipt.transaction_hash);
        }
        Ok(receipt)
    }
}

/// A fresh throwaway EOA (OS randomness; never an anvil dev account, whose addresses may hold
/// live Sepolia state).
pub fn fresh_actor(name: &'static str) -> Result<Actor> {
    loop {
        let bytes: [u8; 32] = crate::lifecycle::flow_api::entropy();
        if let Ok(signer) = PrivateKeySigner::from_bytes(&B256::from(bytes)) {
            return Ok(Actor { name, signer });
        }
    }
}

/// `keccak256` of `code`, short form for the report.
pub fn short_hash(code: &[u8]) -> String {
    let h = keccak256(code);
    format!("0x{}…", hex::encode(&h[..6]))
}

/// Run the fork lifecycle (see the module docs and README).
pub async fn run(cfg: &ForkConfig) -> Result<()> {
    let start = Instant::now();
    require_loopback(&cfg.rpc)?;
    let anvil = Anvil::new(&cfg.rpc)?;
    let fork_url = require_anvil_fork(&anvil.provider, cfg.fork_block).await?;
    // Every "= Sepolia" comparison reads UPSTREAM_RPC_URL: it must be the RPC anvil forks, not
    // the fork itself or another node.
    ensure!(
        fork_url.trim_end_matches('/') == cfg.upstream.trim_end_matches('/'),
        "anvil forks {fork_url}, but UPSTREAM_RPC_URL is {}: the Sepolia comparisons would not read the fork's source",
        cfg.upstream
    );
    println!(
        "▶ Sepolia fork at block {} (anvil {} forking {})",
        cfg.fork_block, cfg.rpc, fork_url
    );
    let upstream = Upstream::connect(&cfg.upstream, cfg.fork_block).await?;
    let fork_hash = anvil
        .provider
        .get_block_by_number(cfg.fork_block.into())
        .await?
        .ok_or_else(|| anyhow!("the fork has no block {}", cfg.fork_block))?
        .header
        .hash;
    let upstream_hash = upstream.block_hash().await?;
    ensure!(
        fork_hash == upstream_hash,
        "the fork's block {} is {fork_hash}, Sepolia's (UPSTREAM_RPC_URL) is {upstream_hash}",
        cfg.fork_block
    );
    println!(
        "  ✓ UPSTREAM_RPC_URL = anvil's forkUrl, Sepolia (chain {SEPOLIA_CHAIN_ID}, not a dev node); block {} is {fork_hash} on both",
        cfg.fork_block
    );
    audit::fresh_fork(&anvil, &upstream).await?;
    let provers = crate::proving::Provers::load()?;
    let t = Instant::now();
    println!("▶ BEFORE: the live v9 deployment as the fork serves it");
    let live = live::before(&anvil, &upstream, &provers).await?;
    println!("  ({:.1}s)", t.elapsed().as_secs_f64());
    println!("▶ verifier swap: ceremony runtime code at the 27 live verifier addresses");
    let t = Instant::now();
    live::swap_verifiers(&anvil, &live, &provers).await?;
    println!("  ({:.1}s)", t.elapsed().as_secs_f64());
    flows::run(cfg, &anvil, &upstream, &live, provers).await?;
    println!(
        "▶ audit: every account and slot the run's transactions read, first seen, against Sepolia"
    );
    let t = Instant::now();
    audit::prestate(&anvil, &upstream, &live).await?;
    println!("  ({:.1}s)", t.elapsed().as_secs_f64());
    println!(
        "\nFORK LIFECYCLE V2 OK — v2::flow against the live Sepolia v9 contracts and state at block {} (only the 27 verifiers swapped for the ceremony keys); {} assertions ({:.1}s)",
        cfg.fork_block,
        crate::lifecycle::flow_api::checks(),
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_dev_node, require_loopback};

    #[test]
    fn dev_nodes_are_not_upstreams() {
        for dev in [
            "anvil/v1.7.1",
            "Anvil/v0.2.0",
            "HardhatNetwork/2.22.0/@ethereumjs/vm/7",
            "Ganache/v7.9.2/EthereumJS TestRPC/v7.9.2/ethereum-js",
        ] {
            assert!(is_dev_node(dev), "{dev}");
        }
        for node in [
            "Tenderly/1.0",
            "Geth/v1.16.0-stable/linux-amd64/go1.24",
            "reth/v1.9.0",
            "erigon/3.0.0",
            "",
        ] {
            assert!(!is_dev_node(node), "{node}");
        }
    }

    #[test]
    fn only_loopback_nodes_are_accepted() {
        for ok in [
            "http://127.0.0.1:8545",
            "http://localhost:1",
            "http://[::1]:8545/",
            "https://127.0.0.1",
        ] {
            assert!(require_loopback(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://sepolia.gateway.tenderly.co",
            "http://127.0.0.1.example.com:8545",
            "http://user@127.0.0.1:8545",
            "http://user:pw@127.0.0.1:8545",
            "http://10.0.0.1:8545",
            "http://127.0.0.2:8545",
            "ws://127.0.0.1:8545",
            "127.0.0.1:8545",
            "",
        ] {
            assert!(require_loopback(bad).is_err(), "{bad}");
        }
    }
}
