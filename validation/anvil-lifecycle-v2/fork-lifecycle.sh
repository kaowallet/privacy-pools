#!/usr/bin/env bash
# Privacy Pools v2 on an anvil fork of Sepolia v9 ("Anvil + Sepolia reads"): the v2::flow
# scenarios against the REAL v9 contracts and state, with only the 27 verifiers' runtime code
# swapped for the ceremony verifiers the local lifecycle deploys (Sepolia's embed dev keys, so it
# cannot verify the crate's proofs). See README.md, "Sepolia-fork lifecycle".
#
#   1. setup.sh (cached; offline after its first run): the forge-built ceremony verifiers in .work
#      and the transact_1x2 zkey, reused as they are (no re-render);
#   2. anvil --fork-url $RPC_URL --fork-block-number $FORK_BLOCK on a free loopback port
#      (chain id 11155111, read from the fork);
#   3. `anvil-lifecycle-v2 fork`: the fresh-fork check (anvil_dumpState holds only anvil's
#      genesis accounts), BEFORE checks of the live deployment (code byte-equal to Sepolia's,
#      roots, roles, verifiers false for all 27), anvil_setCode of the 27 verifiers, AFTER checks
#      (true for all 27, everything else untouched, Tier 0), then the flows on the live state:
#      full Syncer::scan, registration, deposits (ETH, USDC), ASP publication by the live postman
#      (impersonated), direct / relayed withdraws (live PrivacyPoolRelay), transfers, rotation,
#      ragequit, final conservation checks; last, the prestate audit (every value the run's
#      transactions first read = Sepolia's, or a recorded cheat's).
#
# Sepolia is only READ. anvil forwards the fork's reads: eth_getStorageAt, eth_getCode,
# eth_getBalance, eth_getTransactionCount, eth_getAccountInfo (anvil 1.7 tries it first and falls
# back to the three before it), eth_getLogs, eth_getBlockByNumber, eth_getTransactionByHash,
# eth_getTransactionReceipt (alloy polls the receipts of the fork's own transactions before anvil
# mined them, and anvil forwards hashes it does not know: harmless, but those hashes leave the
# machine), eth_chainId, eth_gasPrice, eth_feeHistory. The binary's direct calls are read-only
# too: eth_chainId, web3_clientVersion, and at the fork block eth_getBlockByNumber, eth_getCode,
# eth_getStorageAt, eth_getBalance, eth_getTransactionCount, eth_call. This script itself calls
# eth_blockNumber (FORK_BLOCK=latest) and eth_chainId. Every transaction goes to the local anvil;
# the binary refuses a non-loopback RPC_URL, a node that is not an anvil fork of chain 11155111 at
# FORK_BLOCK, and an UPSTREAM_RPC_URL other than the forkUrl anvil reports (or a dev node).
#
#   ./fork-lifecycle.sh       needs: setup.sh's tools + network access to the Sepolia RPC
#
# Env: RPC_URL (the Sepolia RPC to fork; default https://sepolia.gateway.tenderly.co),
# FORK_BLOCK (default 12112675, the last block whose association set is the crate's saved
# fixture; `latest` = the upstream head − 12, the set then comes from the live ASP endpoint),
# ANVIL_PORT (default: a free port), KEEP_ANVIL=1 to leave the fork running.
# Expect `FORK LIFECYCLE V2 OK`.
set -euo pipefail
export FOUNDRY_FFI=false

HERE="$(cd "$(dirname "$0")" && pwd)"
UPSTREAM="${RPC_URL:-https://sepolia.gateway.tenderly.co}"
FORK_BLOCK="${FORK_BLOCK:-12112675}"
# Public RPCs reset connections now and then: retry the upstream reads of this script.
upstream() {
  local out attempt
  for attempt in 1 2 3 4 5; do
    out="$(cast "$@" --rpc-url "$UPSTREAM" 2>/dev/null)" && { echo "$out"; return 0; }
    sleep $((attempt * 2))
  done
  echo "[fork] cast $* against $UPSTREAM failed 5 times" >&2
  return 1
}
if [ "$FORK_BLOCK" = latest ]; then
  FORK_BLOCK=$(( $(upstream block-number) - 12 ))
fi
case "$FORK_BLOCK" in ''|*[!0-9]*) echo "[fork] FORK_BLOCK must be a block number or 'latest'" >&2; exit 2 ;; esac
[ "$(upstream chain-id)" = 11155111 ] || { echo "[fork] $UPSTREAM is not Sepolia" >&2; exit 1; }

"$HERE/setup.sh"

PORT="${ANVIL_PORT:-$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
FORK="http://127.0.0.1:$PORT"
ANVIL=
if [ "${KEEP_ANVIL:-0}" != 1 ]; then
  trap '[ -n "$ANVIL" ] && kill $ANVIL 2>/dev/null || true' EXIT
fi
# anvil exits if its first upstream reads fail: start it again, up to 3 times.
for attempt in 1 2 3; do
  echo "[fork] anvil on $FORK forking Sepolia at block $FORK_BLOCK ($UPSTREAM)…"
  anvil --host 127.0.0.1 --port "$PORT" --fork-url "$UPSTREAM" --fork-block-number "$FORK_BLOCK" \
    --silent >"$HERE/.work/anvil-fork.log" 2>&1 &
  ANVIL=$!
  for _ in $(seq 1 120); do
    cast block-number --rpc-url "$FORK" >/dev/null 2>&1 && break
    kill -0 "$ANVIL" 2>/dev/null || break
    sleep 0.25
  done
  [ "$(cast block-number --rpc-url "$FORK" 2>/dev/null)" = "$FORK_BLOCK" ] && break
  kill "$ANVIL" 2>/dev/null || true
  wait "$ANVIL" 2>/dev/null || true
  ANVIL=
  echo "[fork] anvil did not start (attempt $attempt): $(tail -1 "$HERE/.work/anvil-fork.log")" >&2
  [ "$attempt" = 3 ] && exit 1
  sleep $((attempt * 5))
done

echo "[fork] running the fork lifecycle…"
# circom-witnesscalc prints three timing lines per witness on stdout; drop them.
RPC_URL="$FORK" UPSTREAM_RPC_URL="$UPSTREAM" FORK_BLOCK="$FORK_BLOCK" \
  cargo run --quiet --release --manifest-path "$HERE/Cargo.toml" -- fork \
  | grep -v -E '^(Graph loaded|Inputs populated|generic typed graph)'
