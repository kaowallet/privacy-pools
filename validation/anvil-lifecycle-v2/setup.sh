#!/usr/bin/env bash
# One-time, cached setup of the Privacy Pools v2 contract stack for the anvil harness. Needs the
# network on the first run only (git clone, 7 Solidity dep tarballs, solc 0.8.32 via forge). Later
# runs are offline and reuse the cache, but re-verify everything they reuse before compiling it:
# HEAD, every file of the clone's packages/contracts, the 7 dependency trees and the 27 verifiers.
#
#   1. sparse, LFS-free clone of 0xbow-io/privacy-pools-v2-monorepo at v1.0.2 (packages/contracts).
#      Every run: HEAD is the pinned commit, and scripts/verify_clone.py checks packages/contracts on
#      disk against that commit's tree (git blob id and mode of every tracked file, read from the
#      tree objects, never the index; the trimmed files absent; nothing untracked outside
#      node_modules/ and forge's out/ cache/ broadcast/);
#   2. the 7 Solidity deps of packages/contracts/package.json. Installed once: the 5 npm tarballs
#      are checked against the sha512 integrity of upstream's pnpm-lock.yaml BEFORE extraction;
#      every tarball is extracted into a staging directory and moved into node_modules only once
#      its extracted tree matches its pin (scripts/tree_hash.py: paths, file contents, symlink
#      targets, directories, the owner-x bit). The 2 GitHub archives (forge-std, Safe) have no
#      integrity in the lockfile, so the tree pin is their only pin. Every run: node_modules as a
#      whole must match NM_TREE (exactly these 7 trees, nothing else), else the differing deps are
#      named;
#   3. the 27 CEREMONY verifiers rendered from the crate's own vkeys
#      (crates/privacy-pools/artifacts/v2/*.vkey.json) with snarkjs 0.7.5's template, checked every
#      run against verifiers.SHA256SUMS (= the sha256 oids of upstream's LFS groth16_verifier.sol);
#   4. `forge build` (solc 0.8.32, via-IR, prague) with the canonical Poseidon addresses linked,
#      so deploy.sh's `forge script` hits a warm cache;
#   5. the zkeys the flow-API scenarios prove beyond the bundled three (transact_1x2 for the
#      transfers, 18.8 MB; transact_2x1 for the consolidations, 27.1 MB):
#      `anvil-lifecycle-v2 fetch-circuits` installs them with the crate's own
#      `CircuitStore::download` (pinned monorepo commit on GitHub, each file checked against the
#      catalog sha256 before it is kept, re-hashed when loaded) into .work/circuits
#      (`CIRCUIT_STORE` overrides the directory). Cached afterwards: the lifecycle never downloads.
#
# The clone is trimmed to what the local deploy compiles: test/ (except the MockERC20 the harness
# deploys) and the scripts other than Deploy / DeployE2ELocal are removed (two of them import test/).
# Forge runs with FOUNDRY_FFI=false: the deploy never calls vm.ffi, and third-party code runs here.
# Not re-verified: forge's own out/ and cache/ (forge recompiles whatever source changed; FRESH=1
# rebuilds everything from scratch).
#
# Needs: git, curl, tar, python3, bun, forge, cargo. Env: MONOREPO_URL (default GitHub), FRESH=1 to
# redo, CIRCUIT_STORE (default .work/circuits).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/.work"
REPO="$WORK/monorepo"
CON="$REPO/packages/contracts"
BUILD="$REPO/packages/circuits/build"            # remappings.txt: verifiers/=../circuits/build/
NM="$CON/node_modules"
TARBALLS="$WORK/tarballs"
STAGING="$WORK/staging"
ART="$ROOT/crates/privacy-pools/artifacts/v2"      # the ceremony vkeys the crate proves against
SDK_NM="$ROOT/validation/differential-v2/node_modules"   # snarkjs 0.7.5 + ejs (bun.lock pinned)

MONOREPO_URL="${MONOREPO_URL:-https://github.com/0xbow-io/privacy-pools-v2-monorepo.git}"
TAG=v1.0.2
COMMIT=1ee57b03a7a6a26a4bb70e9b3b49a4ca7fe2f6da
T3=0x3333333C0A88F9BE4fd23ed0536F9B6c427e3B93
T4=0x4443338EF595F44e0121df4C21102677B142ECF0
export FOUNDRY_FFI=false

log() { echo "[setup] $*"; }
die() { echo "[setup] ERROR: $*" >&2; exit 1; }
for tool in git curl tar python3 bun forge cargo; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done
[ "${FRESH:-0}" = 1 ] && rm -rf "$WORK"
mkdir -p "$WORK" "$TARBALLS"
tree_hash() { python3 -I "$HERE/scripts/tree_hash.py" "$1"; }

# --- 1. sparse, LFS-free clone ----------------------------------------------------------------
if [ ! -f "$WORK/.clone-ok" ]; then
  log "cloning privacy-pools-v2-monorepo $TAG (packages/contracts only)…"
  rm -rf "$REPO"
  GIT_LFS_SKIP_SMUDGE=1 git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" --filter=blob:none --sparse \
    "$MONOREPO_URL" "$REPO"
  git -C "$REPO" sparse-checkout set packages/contracts
  [ "$(git -C "$REPO" rev-parse HEAD)" = "$COMMIT" ] || die "$TAG is not $COMMIT"
  # Trim to what the local deploy compiles (see header; verify_clone.py enforces the same list).
  find "$CON/test" -type f ! -path "$CON/test/helpers/MockERC20.sol" -delete
  find "$CON/test" -type d -empty -delete
  find "$CON/script" -maxdepth 1 -name '*.s.sol' ! -name Deploy.s.sol ! -name DeployE2ELocal.s.sol -delete
  touch "$WORK/.clone-ok"
fi
[ "$(git -C "$REPO" rev-parse HEAD)" = "$COMMIT" ] || die "work clone is not at $COMMIT (FRESH=1 to redo)"
python3 -I "$HERE/scripts/verify_clone.py" "$REPO" "$COMMIT" \
  || die "the work clone's packages/contracts differs from $TAG (FRESH=1 to redo)"

# --- 2. Solidity deps -------------------------------------------------------------------------
# name | tarball URL | tarball pin (npm sha512 integrity from pnpm-lock.yaml, or "-" for a GitHub
# archive) | tree pin (tree_hash.py of the extracted tarball)
DEPS=(
  "@openzeppelin/contracts|https://registry.npmjs.org/@openzeppelin/contracts/-/contracts-5.4.0.tgz|sha512-eCYgWnLg6WO+X52I16TZt8uEjbtdkgLC0SUX/xnAksjjrQI4Xfn4iBRoI5j55dmlOhDv1Y7BoR3cU7e3WWhC6A==|3a918a44314918489d56945ae9bdd5259c67de50d7e2c8cb0c50873cbea7e88f"
  "@openzeppelin/contracts-upgradeable|https://registry.npmjs.org/@openzeppelin/contracts-upgradeable/-/contracts-upgradeable-5.4.0.tgz|sha512-STJKyDzUcYuB35Zub1JpWW58JxvrFFVgQ+Ykdr8A9PGXgtq/obF5uoh07k2XmFyPxfnZdPdBdhkJ/n2YxJ87HQ==|1c7935ee214707f6d386abbe938d40413b534b8e5f96c5ea0cf92946a75f3bed"
  "@zk-kit/lean-imt.sol|https://registry.npmjs.org/@zk-kit/lean-imt.sol/-/lean-imt.sol-2.0.1.tgz|sha512-2dy/wfzch2vy5QtDCFmQwN7E4GZP0xBcucTb2mfZoJP5V69cjPRdy6KcbS0YOcBMH/Lb7BgXLsekRYjh9JNKEw==|1514cff4dce6c0bac322430c973a291e83560db816eb1e518248bbae6d542682"
  "poseidon-solidity|https://registry.npmjs.org/poseidon-solidity/-/poseidon-solidity-0.0.5.tgz|sha512-NzrvSwHzvZgT4hvg2GyGqeR+UOU/eLSEt4wAoXEua+VaR7NTKKwx1X9bPlh1VMBEVEno+IWvkRBbidFGzTeAqQ==|7e150e4d5890b4e56c0580db50c97f6b6941168afb8afd978d1bf0d2cd18c517"
  "solady|https://registry.npmjs.org/solady/-/solady-0.1.26.tgz|sha512-dhGr/ptJFdea/1KE6xgqgwEdbMhUiSfRc6A+jLeltPe16zyt9qtED3PElIBVRnzEmUO5aZTjKVAr6SlqXBBcIw==|8eceb792c637e503b4dc0a3b5d2c3888e93f0d1b76b73c6166a46e565ef622da"
  "forge-std|https://codeload.github.com/foundry-rs/forge-std/tar.gz/1801b0541f4fda118a10798fd3486bb7051c5dd6|-|c9db8c588215a19f139f264b9ece471018dd0d2a6b2eb7b64250cd89dbabe063"
  "@safe-global/safe-contracts|https://github.com/safe-global/safe-smart-account/archive/b75e2509ba4968f97c427f2657996a0711b7a4cf.tar.gz|-|8c98b169f7bf62d8e83e6a6098c7f57d2565d467764bc6477c19f782b92cceee"
)
# tree_hash.py of node_modules holding exactly the 7 trees above (and their scope directories).
NM_TREE=f7c68ad82514835985dd56fb71127b604ce745f1dc784e48337140ed653219d3
sri() { printf 'sha512-%s' "$(python3 -I -c 'import base64,hashlib,sys;print(base64.b64encode(hashlib.sha512(open(sys.argv[1],"rb").read()).digest()).decode())' "$1")"; }
if [ ! -f "$WORK/.deps-ok" ]; then
  log "installing the 7 pinned Solidity deps into packages/contracts/node_modules…"
  rm -rf "$NM" "$STAGING"
  mkdir -p "$NM" "$STAGING"
  for dep in "${DEPS[@]}"; do
    IFS='|' read -r name url pin tree <<<"$dep"
    safe="$(echo "$name" | tr '/@' '__')"
    file="$TARBALLS/$safe.tgz"
    [ -f "$file" ] || curl -sSfL --retry 3 -o "$file" "$url"
    case "$pin" in
      sha512-*) [ "$(sri "$file")" = "$pin" ] || die "$name: tarball integrity mismatch (not extracted)" ;;
      -) ;;
      *) die "bad tarball pin for $name" ;;
    esac
    stage="$STAGING/$safe"
    mkdir -p "$stage"
    tar -xzf "$file" -C "$stage" --strip-components=1
    [ "$(tree_hash "$stage")" = "$tree" ] || die "$name: extracted tree does not match its pin (not installed)"
    mkdir -p "$(dirname "$NM/$name")"
    mv "$stage" "$NM/$name"
  done
  rm -rf "$STAGING"
  touch "$WORK/.deps-ok"
fi
if [ "$(tree_hash "$NM")" != "$NM_TREE" ]; then
  for dep in "${DEPS[@]}"; do
    IFS='|' read -r name _ _ tree <<<"$dep"
    if [ ! -d "$NM/$name" ] || [ -L "$NM/$name" ]; then
      echo "[setup]   $name: missing" >&2
    elif [ "$(tree_hash "$NM/$name")" != "$tree" ]; then
      echo "[setup]   $name: tree differs from its pin" >&2
    fi
  done
  die "node_modules is not exactly the 7 pinned deps (a dep above differs, or an entry was added; FRESH=1 to reinstall)"
fi
[ -L "$CON/lib/lean-imt" ] && [ -f "$CON/lib/lean-imt/LeanIMT.sol" ] || die "lib/lean-imt symlink does not resolve"
log "clone at $COMMIT and 7/7 deps match their pins"

# --- 3. ceremony verifiers --------------------------------------------------------------------
if ! (cd "$BUILD" 2>/dev/null && shasum -a 256 -c --quiet "$HERE/verifiers.SHA256SUMS" >/dev/null 2>&1); then
  if [ ! -f "$SDK_NM/snarkjs/package.json" ]; then
    log "installing validation/differential-v2 (snarkjs 0.7.5 template, frozen bun.lock)…"
    (cd "$ROOT/validation/differential-v2" && bun install --frozen-lockfile --silent)
  fi
  log "rendering the 27 ceremony verifiers from $ART…"
  bun run "$HERE/scripts/render_verifiers.ts" "$ART" "$BUILD" "$SDK_NM"
  (cd "$BUILD" && shasum -a 256 -c --quiet "$HERE/verifiers.SHA256SUMS") || die "rendered verifiers differ from the pins"
fi
log "27/27 verifiers match verifiers.SHA256SUMS (upstream LFS oids)"

# --- 4. compile -------------------------------------------------------------------------------
log "forge build (solc 0.8.32, via-IR; the first run downloads solc and takes a few minutes)…"
(cd "$CON" && forge build --quiet \
  --libraries "poseidon-solidity/PoseidonT3.sol:PoseidonT3:$T3" \
  --libraries "poseidon-solidity/PoseidonT4.sol:PoseidonT4:$T4")

# --- 5. non-bundled zkeys for the flow-API scenarios -----------------------------------------
log "zkeys of the flow-API scenarios beyond the bundled three (CircuitStore::download, sha256-pinned)…"
cargo run --quiet --release --manifest-path "$HERE/Cargo.toml" -- fetch-circuits
log "ok"
