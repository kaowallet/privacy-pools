# privacy-pools task runner — https://just.systems
# Run `just` (or `just --list`) to see all recipes.

# List available recipes.
default:
    @just --list

# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------

# Run the full Rust test suite (release).
test:
    cargo test --workspace --release --features privacy-pools/download,privacy-pools/keys-v2,privacy-pools/onchain

# Lint with clippy (warnings as errors).
lint:
    cargo clippy --workspace --all-targets --features privacy-pools/download,privacy-pools/keys-v2,privacy-pools/onchain -- -D warnings

# Generate / refresh the bundled circuit artifacts (pass --force to rebuild).
pull-circuits *args:
    cargo xtask pull-circuits {{args}}

# Generate the Privacy Pools v2 artifacts (pass --force to rebuild).
pull-circuits-v2 *args:
    cargo xtask pull-circuits-v2 {{args}}

# Download the 24 non-bundled v2 zkeys (~984 MB) from GitHub and prove every transact shape.
test-v2-download:
    cargo test --release -p privacy-pools --features download --test v2_proving -- --ignored --nocapture

# ---------------------------------------------------------------------------
# Validation (see validation/README.md)
# ---------------------------------------------------------------------------

# Differential fuzz vs the 0xbow TypeScript SDK (needs bun). n = iterations.
differential n="200":
    cd validation/differential && bun install --silent && bun run differential.ts {{n}}

# Differential fuzz of the v2 module vs @0xbow/privacy-pools-v2-sdk (needs bun). n = iterations.
differential-v2 n="150":
    cd validation/differential-v2 && bun install --silent && bun run differential.ts {{n}}

# Verify a Rust proof against the on-chain Solidity verifier on anvil (needs foundry).
verify-onchain:
    cd validation/anvil && ./verify.sh

# Full on-chain wallet lifecycle vs the deployed contract suite (needs foundry + git + bun).
lifecycle:
    cd validation/anvil-lifecycle && ./lifecycle.sh

# v2 lifecycle on a local anvil deploy of monorepo v1.0.2 with ceremony-key verifiers
# (needs foundry + bun + network for the pinned Solidity deps on first run).
lifecycle-v2:
    cd validation/anvil-lifecycle-v2 && ./lifecycle.sh

# v2::flow on an anvil fork of Sepolia v9 (real contracts and state; only the 27 verifiers swapped
# for ceremony-key code). Sepolia is only read. Network; RPC_URL / FORK_BLOCK=latest optional.
fork-lifecycle-v2:
    cd validation/anvil-lifecycle-v2 && ./fork-lifecycle.sh

# v2 Tier 0: deploy, check every verifier embeds its ceremony vkey, accept crate proofs on-chain.
tier0-v2:
    cd validation/anvil-lifecycle-v2 && ./verify-onchain.sh

# Offline tests of the v2 lifecycle harness (vk-in-code, fixtures).
test-lifecycle-v2:
    cd validation/anvil-lifecycle-v2 && cargo test --release

# Read-only live check of the v2 sync stack and v2::flow vs Sepolia v9 (network; RPC_URL / CHUNK_SIZE /
# PIN_BLOCK / ASP_HTTP=0 optional). The transport refuses every non-read JSON-RPC method.
sepolia-sync:
    cd validation/sepolia-sync && cargo run --release

# Deep-fuzz a parser with cargo-fuzz (needs nightly + cargo-fuzz). target=parse_wtns|vkey, secs=time.
fuzz target="parse_wtns" secs="60":
    cd crates/privacy-pools && cargo +nightly fuzz run {{target}} -- -max_total_time={{secs}}

# Proving-path fuzz: prove/verify N random *valid* withdrawals vs the helpers.
fuzz-proving cases="256":
    PROPTEST_CASES={{cases}} cargo test --release --test proving_fuzz

# Everything: Rust tests, differential fuzz, and on-chain verification.
validate: test differential verify-onchain

# Remove validation build artifacts (node_modules, foundry out, scratch files).
clean-validation:
    rm -rf validation/differential/node_modules validation/differential/cases.json validation/differential/bun.lock
    rm -rf validation/anvil/out validation/anvil/cache validation/anvil/calldata.json validation/anvil/broadcast
