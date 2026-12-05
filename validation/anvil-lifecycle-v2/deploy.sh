#!/usr/bin/env bash
# Deploy the Privacy Pools v2 stack (monorepo v1.0.2, CEREMONY verifiers) to a running plain anvil
# and write deployed.json. Run setup.sh first (lifecycle.sh does both).
#
#   1. PoseidonT3 / PoseidonT4 at their canonical addresses through anvil's default CREATE2
#      deployer (0x4e59…956c), from poseidon-solidity@0.0.5's `salt ‖ initcode` (the runtime code
#      equals Sepolia's), skipped when already present;
#   2. upstream's own local deploy, `script/DeployE2ELocal.s.sol --sig runLocal()`: AccessRouter,
#      Keystore / ASPRegistry / PoolVault / Entrypoint (UUPS proxies), PrivacyPoolRelay, a fresh
#      ERC-5564 announcer (chain id 31337), the 27 verifiers, native ETH enabled, every role
#      (incl. POSTMAN, PAUSER) held by the deployer;
#   3. a MockERC20 ("Mock USD", 6 decimals) enabled on the Entrypoint at 100 bps vetting fee, min 1,
#      no relay-fee cap, for the ERC-20 deposit path.
#
# Env: RPC_URL (default http://127.0.0.1:8545), DEPLOYER_PK (default anvil account 0).
# The default keys are anvil's public test keys: never use a real key here (the v2 keys derived
# from a SecretDerivation signature are the same on every chain).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RPC="${RPC_URL:-http://127.0.0.1:8545}"
PK="${DEPLOYER_PK:-0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80}"
CON="$HERE/.work/monorepo/packages/contracts"
NM="$CON/node_modules"
CREATE2_DEPLOYER=0x4e59b44847b379578588920ca78fbf26c0b4956c
T3=0x3333333C0A88F9BE4fd23ed0536F9B6c427e3B93
T4=0x4443338EF595F44e0121df4C21102677B142ECF0
NATIVE=0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE
export FOUNDRY_FFI=false

log() { echo "[deploy] $*"; }
die() { echo "[deploy] ERROR: $*" >&2; exit 1; }
[ -f "$HERE/.work/.deps-ok" ] || die "run setup.sh first"
cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 || die "no node at $RPC"

# --- 1. canonical Poseidon libraries ------------------------------------------------------------
[ "$(cast code "$CREATE2_DEPLOYER" --rpc-url "$RPC")" != "0x" ] || die "anvil has no default CREATE2 deployer"
for t in PoseidonT3 PoseidonT4; do
  addr="$(bun -e "process.stdout.write(require('$NM/poseidon-solidity').$t.address)")"
  if [ "$(cast code "$addr" --rpc-url "$RPC")" = "0x" ]; then
    data="$(bun -e "process.stdout.write(require('$NM/poseidon-solidity').$t.data)")"
    cast send "$CREATE2_DEPLOYER" "$data" --private-key "$PK" --rpc-url "$RPC" >/dev/null
  fi
  [ "$(cast code "$addr" --rpc-url "$RPC")" != "0x" ] || die "$t not at $addr"
done
[ "$(cast code "$T3" --rpc-url "$RPC")" != "0x" ] && [ "$(cast code "$T4" --rpc-url "$RPC")" != "0x" ] \
  || die "Poseidon libraries are not at the linked addresses"
log "PoseidonT3 $T3, PoseidonT4 $T4"

# --- 2. upstream local deploy ---------------------------------------------------------------------
log "forge script DeployE2ELocal.s.sol:runLocal() …"
OUT="$(cd "$CON" && PRIVATE_KEY="$PK" forge script script/DeployE2ELocal.s.sol --sig 'runLocal()' \
  --rpc-url "$RPC" --broadcast --slow \
  --libraries "poseidon-solidity/PoseidonT3.sol:PoseidonT3:$T3" \
  --libraries "poseidon-solidity/PoseidonT4.sol:PoseidonT4:$T4" 2>&1)" || { echo "$OUT" >&2; die "forge script failed"; }
echo "$OUT" > "$HERE/.work/deploy.log"
get() {
  local v
  v="$(echo "$OUT" | grep -oE "^ *$1 0x[0-9a-fA-F]{40}\$" | awk '{print $2}' | head -1)"
  [ -n "$v" ] || die "no '$1' line in the forge script output (.work/deploy.log)"
  echo "$v"
}
BLOCK="$(echo "$OUT" | grep -oE '^ *DEPLOYBLOCK [0-9]+$' | awk '{print $2}' | head -1)"
[ -n "$BLOCK" ] || die "no DEPLOYBLOCK line in the forge script output"
POOL="$(get POOLVAULT)"; EP="$(get ENTRYPOINT)"

# --- 3. MockERC20 at 100 bps ----------------------------------------------------------------------
TOKEN="$(cd "$CON" && forge create test/helpers/MockERC20.sol:MockERC20 --rpc-url "$RPC" --private-key "$PK" \
  --broadcast --constructor-args "Mock USD" "mUSD" 6 2>&1 | grep -oE 'Deployed to: 0x[0-9a-fA-F]{40}' | awk '{print $3}')"
[ -n "$TOKEN" ] || die "MockERC20 deploy failed"
cast send "$EP" 'setAssetConfiguration(address,(bool,uint256,uint256,uint256))' \
  "$TOKEN" "(true,1,100,0)" --private-key "$PK" --rpc-url "$RPC" >/dev/null
[ "$(cast call "$EP" 'assets(address)(bool,uint256,uint256,uint256)' "$NATIVE" --rpc-url "$RPC" | head -1)" = true ] \
  || die "native ETH is not enabled"

cat > "$HERE/deployed.json" <<EOF
{
  "chainId": $(cast chain-id --rpc-url "$RPC"),
  "accessRouter": "$(get ACCESSROUTER)",
  "keystore": "$(get KEYSTORE)",
  "aspRegistry": "$(get ASPREGISTRY)",
  "poolVault": "$POOL",
  "entrypoint": "$EP",
  "relay": "$(get PRIVACYPOOLRELAY)",
  "postman": "$(get POSTMAN)",
  "mockErc20": "$TOKEN",
  "deployBlock": $BLOCK
}
EOF
log "pool=$POOL entrypoint=$EP token=$TOKEN deployBlock=$BLOCK"
log "wrote $HERE/deployed.json"
