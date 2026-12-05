#!/usr/bin/env bash
# Tier 0: crate proofs against the bare CEREMONY verifiers on anvil — no monorepo clone, no
# Solidity deps (the v2 analogue of validation/anvil/verify.sh).
#
#   1. render the 27 verifiers from crates/privacy-pools/artifacts/v2/*.vkey.json with snarkjs
#      0.7.5's template (validation/differential-v2's node_modules) and check verifiers.SHA256SUMS;
#   2. `forge create` the deposit, ragequit and transact_1x1 verifiers (any installed solc 0.8.x;
#      the template's pragma is >=0.7.0 <0.9.0) on a plain anvil;
#   3. `anvil-lifecycle-v2 tier0`: one crate proof per circuit → verifyProof true; a bumped
#      signal, each signal + r (the template's checkField: without it s + r verifies as s, and
#      PoolVault keys nullifiers by the raw uint256), an unswapped pB and an off-curve pA → false.
#
#   ./verify-onchain.sh       needs: anvil/forge/cast, python3, bun, cargo. Expect `TIER 0 OK`.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SDK_NM="$ROOT/validation/differential-v2/node_modules"
T0="$HERE/.work/tier0"
export FOUNDRY_FFI=false

mkdir -p "$T0/src"
if ! (cd "$T0/src" && shasum -a 256 -c --quiet "$HERE/verifiers.SHA256SUMS" >/dev/null 2>&1); then
  if [ ! -f "$SDK_NM/snarkjs/package.json" ]; then
    (cd "$ROOT/validation/differential-v2" && bun install --frozen-lockfile --silent)
  fi
  bun run "$HERE/scripts/render_verifiers.ts" "$ROOT/crates/privacy-pools/artifacts/v2" "$T0/src" "$SDK_NM"
  (cd "$T0/src" && shasum -a 256 -c --quiet "$HERE/verifiers.SHA256SUMS")
fi
cat >"$T0/foundry.toml" <<'EOF'
[profile.default]
src = "src"
out = "out"
optimizer = true
optimizer_runs = 10000
EOF

PORT="${ANVIL_PORT:-$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
RPC="http://127.0.0.1:$PORT"
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil account 0
anvil --port "$PORT" --silent >"$HERE/.work/anvil-tier0.log" 2>&1 &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do cast block-number --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.25; done

create() {
  (cd "$T0" && forge create "src/$1/groth16_verifier.sol:Groth16Verifier" --rpc-url "$RPC" \
    --private-key "$KEY" --broadcast 2>&1) | grep -oE 'Deployed to: 0x[0-9a-fA-F]{40}' | awk '{print $3}'
}
DEP="$(create deposit)"; RQ="$(create ragequit)"; TX="$(create transact_1x1)"
[ -n "$DEP" ] && [ -n "$RQ" ] && [ -n "$TX" ] || { echo "[tier0] verifier deploy failed" >&2; exit 1; }
echo "[tier0] deposit $DEP, ragequit $RQ, transact_1x1 $TX"

RPC_URL="$RPC" cargo run --quiet --release --manifest-path "$HERE/Cargo.toml" -- \
  tier0 --deposit "$DEP" --ragequit "$RQ" --transact-1x1 "$TX" \
  | grep -v -E '^(Graph loaded|Inputs populated|generic typed graph)'
