//! Privacy Pools v2 anvil harness (see `lib.rs` and lifecycle.sh).
//!
//! ```text
//! anvil-lifecycle-v2 [all]            check + lifecycle on the stack in deployed.json
//! anvil-lifecycle-v2 check [--dump-code DIR]
//! anvil-lifecycle-v2 lifecycle
//! anvil-lifecycle-v2 tier0 --deposit ADDR --ragequit ADDR --transact-1x1 ADDR
//! anvil-lifecycle-v2 fetch-circuits   install the non-bundled zkeys the flow scenarios prove
//!                                     (transact_1x2, transact_2x1; setup.sh; network on the
//!                                     first run only)
//! anvil-lifecycle-v2 fork             the v2::flow scenarios on an anvil fork of Sepolia v9
//!                                     (fork-lifecycle.sh; RPC_URL = the loopback anvil fork,
//!                                     UPSTREAM_RPC_URL = the Sepolia RPC it forks, read-only,
//!                                     FORK_BLOCK = its fork block)
//! ```
//! Env: `RPC_URL` (default `http://127.0.0.1:8545`), `DEPLOYED` (default `./deployed.json`),
//! `CIRCUIT_STORE` (default `./.work/circuits`).

use std::path::PathBuf;
use std::time::Instant;

use alloy::primitives::Address;
use anvil_lifecycle_v2::actors::Actor;
use anvil_lifecycle_v2::chain::Chain;
use anvil_lifecycle_v2::deployed::Deployed;
use anvil_lifecycle_v2::lifecycle::{self, Ctx};
use anvil_lifecycle_v2::proving::{self, Provers, TRANSACT_1X1};
use anvil_lifecycle_v2::{checks, tier0};
use anyhow::{Context, Result};
use privacy_pools::v2::Circuit;

fn usage() -> ! {
    eprintln!(
        "usage: anvil-lifecycle-v2 [all | check [--dump-code DIR] | lifecycle | \
         tier0 --deposit ADDR --ragequit ADDR --transact-1x1 ADDR | fetch-circuits | fork]"
    );
    std::process::exit(2)
}

#[tokio::main]
async fn main() -> Result<()> {
    let rpc = std::env::var("RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8545".into());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("all");
    // The arguments after the subcommand (none when it was omitted: `all` is the default).
    let rest = args.get(1..).unwrap_or_default();
    let start = Instant::now();
    match cmd {
        "fork" => {
            if !rest.is_empty() {
                usage();
            }
            anvil_lifecycle_v2::fork::run(&anvil_lifecycle_v2::fork::ForkConfig::from_env()?)
                .await?;
        }
        "fetch-circuits" => {
            if !rest.is_empty() {
                usage();
            }
            proving::fetch_circuits(&proving::circuit_store_dir())?;
        }
        "tier0" => {
            let mut verifiers: Vec<(Circuit, Address)> = Vec::new();
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                let circuit = match flag.as_str() {
                    "--deposit" => Circuit::Deposit,
                    "--ragequit" => Circuit::Ragequit,
                    "--transact-1x1" => TRANSACT_1X1,
                    _ => usage(),
                };
                let addr = it.next().unwrap_or_else(|| usage());
                verifiers.push((circuit, addr.parse().context("verifier address")?));
            }
            if verifiers.len() != 3 {
                usage();
            }
            let owner = Actor::anvil("alice", 1)?;
            let chain = Chain::connect(&rpc, &[&owner])?;
            println!("▶ Tier 0: bare ceremony verifiers at {rpc}");
            tier0::run(&chain, &Provers::load()?, &owner, &verifiers).await?;
            println!("\nTIER 0 OK — crate proofs accepted by the ceremony verifiers, tampered ones rejected ({:.1}s)", start.elapsed().as_secs_f64());
        }
        "check" | "lifecycle" | "all" => {
            let path = std::env::var("DEPLOYED")
                .map(PathBuf::from)
                .unwrap_or_else(|_| Deployed::default_path());
            let deployed = Deployed::load(&path)?;
            let dump = match rest {
                [] => None,
                [flag, dir] if cmd == "check" && flag == "--dump-code" => Some(PathBuf::from(dir)),
                _ => usage(),
            };
            if cmd != "lifecycle" {
                let deployer = Actor::anvil("deployer", 0)?;
                let chain = Chain::connect(&rpc, &[&deployer])?;
                println!("▶ post-deploy checks ({rpc})");
                checks::run(&chain, &deployed, dump.as_deref()).await?;
            }
            if cmd != "check" {
                let mut ctx = Ctx::new(&rpc, deployed, Provers::load()?)?;
                lifecycle::run(&mut ctx).await?;
                println!(
                    "\nLIFECYCLE V2 OK — ceremony-key deposit, ragequit, transact_1x1, transact_1x2 and transact_2x1 proofs from the crate accepted on-chain; every v2::flow scenario passed ({:.1}s)",
                    start.elapsed().as_secs_f64()
                );
            } else {
                println!("\nCHECK OK ({:.1}s)", start.elapsed().as_secs_f64());
            }
        }
        _ => usage(),
    }
    Ok(())
}
