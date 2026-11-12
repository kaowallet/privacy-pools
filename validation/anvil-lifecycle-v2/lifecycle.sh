#!/usr/bin/env bash
# Privacy Pools v2 on anvil, end to end (Tier 1):
#   1. setup.sh  — pinned monorepo v1.0.2 contracts + deps, the 27 CEREMONY verifiers rendered from
#                  the crate's own vkeys (sha256-checked), forge build, the transact_1x2 and
#                  transact_2x1 zkeys (CircuitStore::download, sha256-pinned); all cached after
#                  the first run, which is the only one that needs the network;
#   2. a plain anvil on a free port (chain id 31337), deploy.sh — upstream's DeployE2ELocal plus a
#                  MockERC20 at 100 bps;
#   3. `anvil-lifecycle-v2 all` — post-deploy checks (wiring, access-router anchoring, parameters,
#                  router selectors, every vk constant of all 27 verifiers in the deployed code),
#                  Tier 0 against the PoolVault's verifiers, then the lifecycle: crate-proven
#                  deposits (ETH, ERC-20), discovery, ASP publication, direct and relayed
#                  transact_1x1 withdrawals, ragequits (one while paused), relayed registration
#                  and the negative controls; then the v2::flow scenarios (critique §4.3) through
#                  the crate's public flow API only: registration, deposits (ETH, ERC-20 with
#                  [] / [x] / [0,x] approvals), ASP statuses (HTTP and IPFS-CID paths),
#                  capability gates, direct withdraw, relayed withdraw and relayed 1x2 transfer
#                  (the harness is the relayer), rotation then spend, ragequit while paused,
#                  journal reconcile, reorg recovery, ASP revocation, a rotation race
#                  (WrongSiblingNodes → rebuild) and resend, viewing key off / on, a deposit for
#                  another account ragequit by its recipient, consolidation (relayed 2x1 merge,
#                  self transfer + merge by a fresh processor); see README.md;
#   4. the harness self-tests that need this stack (tests/offline.rs review_a7_02: the checks
#                  refuse an unanchored access router; review_a7_07: relayed registration and an
#                  expired signature on a fresh account).
#
#   ./lifecycle.sh            needs: anvil/forge/cast (foundry 1.7.x), git, curl, python3, bun, cargo
#
# Env: ANVIL_PORT (default: a free port), KEEP_ANVIL=1 to leave the node running afterwards,
# CIRCUIT_STORE (default .work/circuits). FOUNDRY_FFI stays off throughout.
# Expect `LIFECYCLE V2 OK`.
set -euo pipefail
export FOUNDRY_FFI=false

HERE="$(cd "$(dirname "$0")" && pwd)"
"$HERE/setup.sh"

PORT="${ANVIL_PORT:-$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
RPC="http://127.0.0.1:$PORT"
echo "[lifecycle] starting anvil on $RPC…"
anvil --port "$PORT" --silent >"$HERE/.work/anvil.log" 2>&1 &
ANVIL=$!
if [ "${KEEP_ANVIL:-0}" != 1 ]; then
  trap 'kill $ANVIL 2>/dev/null || true' EXIT
fi
for _ in $(seq 1 60); do
  cast block-number --rpc-url "$RPC" >/dev/null 2>&1 && break
  sleep 0.25
done
cast block-number --rpc-url "$RPC" >/dev/null || { echo "[lifecycle] anvil did not start" >&2; exit 1; }

RPC_URL="$RPC" "$HERE/deploy.sh"

echo "[lifecycle] running the Rust checks + lifecycle…"
# circom-witnesscalc prints three timing lines per witness on stdout; drop them.
RPC_URL="$RPC" cargo run --quiet --release --manifest-path "$HERE/Cargo.toml" -- all \
  | grep -v -E '^(Graph loaded|Inputs populated|generic typed graph)'

echo "[lifecycle] harness self-tests against the live stack…"
RPC_URL="$RPC" cargo test --quiet --release --manifest-path "$HERE/Cargo.toml" --test offline -- \
  review_a7_02 review_a7_07
