//! `deployed.json`: the addresses `deploy.sh` wrote for the running anvil.
//!
//! Local addresses live only here, never in the crate's `Deployment` constants (a production
//! configuration must not contain them).

use std::path::{Path, PathBuf};

use alloy::primitives::Address;
use anyhow::{ensure, Context, Result};
use privacy_pools::v2::Deployment;
use serde::Deserialize;

/// The deployed stack (all addresses non-zero and distinct).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Deployed {
    pub chain_id: u64,
    pub access_router: Address,
    pub keystore: Address,
    pub asp_registry: Address,
    pub pool_vault: Address,
    pub entrypoint: Address,
    pub relay: Address,
    /// Holds every role (`POSTMAN`, `PAUSER`, `ENTRYPOINT_MANAGER`, …): the deployer.
    pub postman: Address,
    /// A `MockERC20` (6 decimals) enabled at 100 bps vetting fee.
    pub mock_erc20: Address,
    /// A block at or before the first deploy transaction (scan start).
    pub deploy_block: u64,
}

impl Deployed {
    /// Strict parse: unknown fields, zero or repeated addresses are errors.
    pub fn parse(json: &str) -> Result<Self> {
        let d: Deployed = serde_json::from_str(json).context("deployed.json")?;
        let addrs = d.addresses();
        for (i, (name, a)) in addrs.iter().enumerate() {
            ensure!(
                *a != Address::ZERO,
                "deployed.json: {name} is the zero address"
            );
            for (other, b) in &addrs[i + 1..] {
                ensure!(
                    a != b,
                    "deployed.json: {name} and {other} are the same address"
                );
            }
        }
        Ok(d)
    }

    /// [`Deployed::parse`] of the file at `path`.
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(
            &std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?,
        )
    }

    /// `deployed.json` next to the harness's Cargo.toml (where deploy.sh writes it).
    pub fn default_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deployed.json")
    }

    /// Every named contract address (the postman is an EOA but must not collide either).
    pub fn addresses(&self) -> [(&'static str, Address); 8] {
        [
            ("accessRouter", self.access_router),
            ("keystore", self.keystore),
            ("aspRegistry", self.asp_registry),
            ("poolVault", self.pool_vault),
            ("entrypoint", self.entrypoint),
            ("relay", self.relay),
            ("postman", self.postman),
            ("mockErc20", self.mock_erc20),
        ]
    }

    /// The crate's `Deployment` for this stack.
    pub fn deployment(&self) -> Deployment {
        Deployment {
            pool_vault: self.pool_vault,
            entrypoint: self.entrypoint,
            keystore: self.keystore,
            asp_registry: self.asp_registry,
            deploy_block: self.deploy_block,
            chain_id: self.chain_id,
        }
    }
}
