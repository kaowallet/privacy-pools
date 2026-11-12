# anvil-lifecycle-v2

Privacy Pools v2 on a local anvil: the only place where the crate's ceremony-key proofs can be
accepted on-chain today. The Sepolia v9 verifiers embed pre-ceremony dev keys. Two modes:

- **local** (`./lifecycle.sh`): upstream v1.0.2 deployed from scratch with ceremony verifiers;
- **Sepolia fork** (`./fork-lifecycle.sh`): the live v9 contracts and state on an anvil fork,
  with only the 27 verifiers' code swapped. See [Sepolia-fork lifecycle](#sepolia-fork-lifecycle).

The harness deploys the upstream monorepo **v1.0.2** contracts with verifiers rendered from the
crate's own vkeys. It then drives the stack through the crate. All proofs are crate proofs,
checked off-chain before they are sent. Every scenario checks the crate's outputs against the
chain: exact log footprints and fields, balances, roots and contract storage. A successful
transaction alone is never enough.

This crate is standalone and has its own `[workspace]`, so `cargo test --workspace` at the repo
root does not build it.

## Running it

```sh
./lifecycle.sh        # Tier 1: setup + anvil + deploy + checks + lifecycle; expect LIFECYCLE V2 OK
./fork-lifecycle.sh   # the flows on an anvil fork of Sepolia v9; expect FORK LIFECYCLE V2 OK
./verify-onchain.sh   # Tier 0: bare verifiers only (no monorepo clone); expect TIER 0 OK
cargo test --release  # offline checks (fixtures only, no node)
```

- **Needs:** foundry 1.7.x (anvil, forge, cast), git, curl, python3, bun and cargo.
- **Network:** only on the first `setup.sh` run: the git clone, 7 Solidity dependency
  tarballs, solc 0.8.32, and two zkeys from GitHub. Every later run is offline. It re-verifies
  every cached file against its pin, so a tampered cache fails instead of being used.
- **`FOUNDRY_FFI=false`** throughout. The deploy never calls `vm.ffi`, and third-party code runs
  here.
- **Env:**
  - `ANVIL_PORT`: default is a free port.
  - `KEEP_ANVIL=1`: leave the node running.
  - `CIRCUIT_STORE`: default `.work/circuits`.
  - `FRESH=1 ./setup.sh`: redo the whole cache.
  - `RPC_URL` / `DEPLOYED`: for running the binary by hand. The fork mode also takes
    `UPSTREAM_RPC_URL` (exactly the URL anvil forks) and `FORK_BLOCK`.
- **Keys:** anvil's public dev accounts and one throwaway key only. The v2 keys derived from a
  SecretDerivation signature are the same on every chain, so a real key used here would be
  linkable to its mainnet activity.

| step | what |
|---|---|
| `setup.sh` 1–4 | Sparse clone of `0xbow-io/privacy-pools-v2-monorepo` at v1.0.2 (HEAD and every tracked file checked). The 7 pinned dependencies (sha512 and tree hashes). The 27 CEREMONY verifiers rendered with snarkjs 0.7.5's template from `crates/privacy-pools/artifacts/v2/*.vkey.json`, checked against `verifiers.SHA256SUMS`. Then `forge build`. |
| `setup.sh` 5 | `anvil-lifecycle-v2 fetch-circuits` installs the non-bundled zkeys that the flow scenarios prove, `transact_1x2` (18.8 MB) and `transact_2x1` (27.1 MB). It uses the crate's own `CircuitStore::download` (pinned monorepo commit, each file checked against the catalog sha256 before it is kept) and caches them in `.work/circuits`. The lifecycle itself never downloads: a missing shape is `FlowError::ZkeyMissing`. |
| `deploy.sh` | The canonical Poseidon libraries (CREATE2), upstream's `DeployE2ELocal.s.sol:runLocal()`, and a MockERC20 ("mUSD", 6 decimals) enabled at a 100 bps vetting fee. Writes `deployed.json`. |
| `anvil-lifecycle-v2 all` | Post-deploy checks, then Tier 0 against the PoolVault's verifiers. Then the pre-flow lifecycle (`src/lifecycle/mod.rs`, hand-built inputs plus the negative controls of `local-chain.md` §4.2). Then the **flow-API scenarios** (`src/lifecycle/flow_api`). |
| self-tests | `tests/offline.rs` `review_a7_02` / `review_a7_07` against the live stack. |

## The flow-API scenarios (critique §4.3)

`src/lifecycle/flow_api` runs every stage-4 wallet flow end to end through the crate's
**public `v2::flow` API**, with no hand-built circuit inputs. The wallet side (`wallet.rs`) only
does what Kao does:

- derive its keys, requiring two identical signatures (`check_signature_reproducible`);
- keep note records from verified scans;
- journal each operation before broadcasting it;
- preflight its own transactions;
- prove with a `CircuitStore`, after `require_zkey`.

The harness plays everyone else:

- the ASP postman, which serves `{"leaves": [...]}` at exactly `AspService::leaves_url` and
  publishes each root with a real CIDv1 of that file;
- the relayer, byte-compatible with v1.0.2's quote, relay, EIP-712 commitment and simulation;
- the pool's admin (pause, asset fee).

The scenarios run in order, and each one builds on the state the previous ones left:

| # | scenario | on-chain footprint asserted |
|---|---|---|
| 4 | **gates**: `verifier_accepts_bundled_keys` / `check_verifier` for all 27 circuits; `paused`; `params`; relay pinning; `ceremony_vkey`, `vkey_constants`, `vkey_constants_in_code` (1054 constants, the same numbers the harness parses on its own); `code_has_selector`; `state_capacity` / `state_tree_has_room` | Every deployed verifier embeds its own ceremony vkey. The keystore implementation dispatches `setAuthPolicyWithSig`; the relay only calls it. |
| 1 | **registration** (Kao, Dave): `keystore_status` / `confirm_keystore_status` = `Unregistered`, then `plan_registration`, then both transactions in order | `setAuthPolicy`, then `setViewingKey` in the next block. Then `Registered{0}` and viewing key `Matches`. A resend gives `AuthPolicyAlreadySet`. |
| 2 | **deposits**: ETH, and mUSD at 100 bps; `validate_deposit`, `prepare_deposit`, `refresh_cost`, `plan_approvals` (`[x]`, `[0,x]`, `[]`), `PreparedDeposit::tx`, `match_deposit`, rescan, `discover`, `NoteRecord::from_discovered` | The exact log sequence, `\|data\| = 164+k`, an ASP ciphertext of `330+digits` bytes, the fee charged on top, and the allowance consumed. |
| 3 | **ASP**: `parse_leaves`, `AssociationSet::verify`, `refresh_statuses`, `spendable`, `balances`; also the IPFS path: `latestIPFSCID` → `parse_registry_cid` → `verify_ipfs_leaves` | Root == `latestASPRoot`, and the CID's sha256 == the leaves file. A tampered file and the placeholder `"mock"` CID are refused. |
| 5, 10 | **direct withdraw**: `select_inputs` → `plan_transact` (1x1) → `transact_note_data` → `direct_params` → `transact_inputs` → prove → `check_proof_roots` → `transact_tx` → `verify_spend`; the journal locks the input | `transact_1x1`, one 196-byte `Note`, routing `(eoa, eoa, 0, 0)`. A resend gives `CommitmentAlreadyUsed` and `reconcile` returns `Landed`. A stale ASP root gives `AspRootStale`. |
| 6, 6b | **relayed withdraw** (ETH; mUSD with `extraGas`): `validate_withdraw_quote` with a user cap, `withdrawal_body`, `RelayResponse`, `verify_relayed` | `processor` = `PrivacyPoolRelay` and `Relayed(recipient, amount, feeRecipient, fee, gasFunding)`, with every balance exact. |
| 7, 7b | **private transfer** to Dave (`transact_1x2`, relayed) and back (self-submitted) | `processor` = relayer EOA and `amountOut = fee`. For the self-submitted one: `amountOut = 0`, `tokenIdOut = 0`, and no token moves. The recipient discovers the note. |
| 8 | **rotation, then spend**: `rotation_tx` and the journal's `Rotated`, `keystore_status` = `Registered{1}` | `RootSuperseded`, `LeafUpdated`, `AuthPolicyUpdated`. The old keys are refused. The old root stays valid for 1200 s, then `KeystoreRootStale`. |
| 9 | **ragequit while paused**: `paused`, `Revert::flow_error` = `Paused`, `ragequit_eligibility`, `prepare_ragequit`, `PreparedRagequit::{tx, match_receipt}` | The ragequit lands while transact and deposit revert `EnforcedPause`. Then `ExitPending` → `Exited`. |
| — | **reorg recovery**: `verify_trees`, `truncate_from`, `rewind`, `readmit`, and the journal's `NotSeen` → rebroadcast | A landed withdraw's block is replaced; the same transaction lands again. |
| — | **ASP revocation**: `Rejected` → `Active` | Two published roots. |
| 8b | **rotation race and resend, viewing key off / on**. Dave's rotation is built against a tree that Kao's rotation then changes (their leaves are LeanIMT siblings). The rebuild uses `update_auth_policy_tx` (= a fresh `rotation_tx`). Also `disable_viewing_key_tx`, then `plan_registration(Registered, Unset)` | `WrongSiblingNodes` (→ `KeystoreRootStale`; the journal stays `NotSeen`). The rebuilt rotation lands at Dave's index. A resend gives `LeafDoesNotExist` (may have landed) and `reconcile` returns `Rotated`. `ViewingKeySet(dave, k, 0)` and then `(dave, 0, k)`. While the key is off, `prepare_deposit_for` and `Delivery::Discoverable` refuse. |
| 2b | **deposit for another account**: `AspService` key pinning, then `prepare_deposit_for` of 12.345679 mUSD for Dave. Dave ragequits it, checked with `match_ragequit` | The token pull = value + **floor** fee (the Entrypoint's `calcFee`), with approvals `[approve(0), approve(cost)]`. `Entrypoint.Deposited(depositor kao)`. Only Dave discovers the note. The depositor's ragequit reverts `InvalidOwnerAddress`; Dave's EOA gets the value. |
| 11 | **consolidation** (W-b, W-c): a merge is a transfer of `amount = 0` (`transact_2x1`). It runs once relayed (the transfer quote) and once as a self transfer followed by a merge submitted by a fresh, separately funded EOA | Relayed: `processor` = relayer EOA and `amountOut = fee`. A forged proof gives `InvalidTransactProof` → `flow_error_for(2x1)` = `VerifierKeyMismatch`. Self: `Transacted(asset 0x0, withdrawn 0, caller = fresh EOA)`, with no ETH moving and Kao's EOA absent. |
| — | **final**: both wallets against `PoolVault.commitments` / `spentNullifiers`, with empty journals and live-note sums computed independently of the crate | A 2-label spend plans `transact_2x2`, which is refused with `ZkeyMissing` (not installed). |

Every expected revert is decoded six ways, and all six must agree:

1. `Syncer::preflight`;
2. `gates::decode_revert` of the raw data;
3. the harness's own selector table (`src/reverts.rs`);
4. `gates::revert_from_rpc_error` of the node's `eth_estimateGas` error;
5. `gates::revert_from_contract_error` of an alloy contract call;
6. `gates::revert_from_rpc_message` of the revert rendered the way helios renders it.

**Not covered**, because the flow has no API or is out of stage-4 scope: `relayBatch`,
`registerAndRelay`, and the payment-request round trip (`flow_api::BACKLOG`).

**Crate finding F1 (fixed):** the relay-body builders used to check only that a proof had
`n + m + 6` public signals, which is symmetric in `(n, m)`, so a 2x1 proof posted as `(1, 2)`
reached the relayer. `transfer_body` / `withdrawal_body` now take the `TransactInputs` the proof
was made from and require its public signals exactly. Every relayed spend asserts that a body built
with mismatched inputs (another shape, the swapped shape, another `amountOut`, another context) is
refused before anything is sent (`spend::mismatched_inputs`).

## Sepolia-fork lifecycle

`./fork-lifecycle.sh` runs the `v2::flow` scenarios against the **real** Sepolia v9 contracts and
state ("Anvil + Sepolia reads"). It starts
`anvil --fork-url $RPC_URL --fork-block-number $FORK_BLOCK` (chain id 11155111) and runs
`anvil-lifecycle-v2 fork` (`src/fork/`). Expect `FORK LIFECYCLE V2 OK`.

```sh
./fork-lifecycle.sh                    # pinned block 12112675, Tenderly; ~65-75 s warm, ~3 min cold
FORK_BLOCK=latest ./fork-lifecycle.sh  # upstream head − 12; the ASP set from the live endpoint
RPC_URL=https://… ./fork-lifecycle.sh  # another Sepolia RPC (CHUNK_SIZE: getLogs range, default 10k, 50k on Tenderly)
```

**Sepolia is only read.** Every transaction goes to the local anvil. The binary (whose `RPC_URL`
is the fork, `UPSTREAM_RPC_URL` the Sepolia RPC) refuses:

- a node URL that is not loopback;
- a node whose `anvil_nodeInfo` is not a fork of chain 11155111 at `FORK_BLOCK`, still at that
  block;
- an `UPSTREAM_RPC_URL` that is not the `forkUrl` anvil reports (so every "= Sepolia" comparison
  reads the fork's own source, never the fork itself), that answers `web3_clientVersion` as a
  dev node (`anvil…`, `hardhat…`, `ganache…`: a second, possibly tampered, fork in front of
  Sepolia), or whose block `FORK_BLOCK` has another hash than the fork's.

Upstream traffic is anvil's lazy state reads plus the binary's direct read-only calls. The binary
retries each of its reads, including the crate's root readers and `verify_trees`, because public
RPCs reset connections and answer 429. A root mismatch is not retried. anvil retries its own
reads.

- **anvil forwards:** `eth_getStorageAt`, `eth_getCode`, `eth_getBalance`,
  `eth_getTransactionCount`, `eth_getAccountInfo` (anvil 1.7 asks for this first and falls back
  to the three reads before it), `eth_getLogs` (ranges up to the fork block), `eth_getBlockByNumber`,
  `eth_getTransactionByHash`, `eth_getTransactionReceipt`, `eth_chainId`, `eth_gasPrice`, and
  `eth_feeHistory`.
- **Receipt lookups:** alloy polls for a fork-local transaction's receipt before anvil has
  mined it, and anvil forwards a hash it does not know. These lookups are harmless reads, but
  the hashes of the harness's own transactions do leave the machine.
- **The binary's direct calls:** `eth_chainId`, `web3_clientVersion`, and, at the fork block,
  `eth_getBlockByNumber`, `eth_getCode`, `eth_getStorageAt`, `eth_getBalance`,
  `eth_getTransactionCount` and `eth_call`.

**A counted cold run.** The run used anvil `--no-storage-caching` and `CHUNK_SIZE=50000`, behind
a loopback proxy that forwarded only read methods and refused everything else. Both anvil and
the binary pointed at the proxy. The run made 833 HTTP requests (one call each), none of them
refused and no write method attempted:

| method | anvil | binary | total |
|---|---|---|---|
| `eth_getStorageAt` | 228 | 142 | 370 |
| `eth_getCode` | 68 | 83 | 151 |
| `eth_getTransactionCount` | 68 | 41 | 109 |
| `eth_getBalance` | 68 | 31 | 99 |
| `eth_getTransactionReceipt` | 53 | — | 53 |
| `eth_getLogs` | 25 | — | 25 |
| `eth_getAccountInfo` | 10 | — | 10 |
| `eth_call` | — | 7 | 7 |
| `eth_getBlockByNumber` | 2 | 1 | 3 |
| `eth_chainId` | 1 | 1 | 2 |
| `eth_gasPrice`, `eth_feeHistory`, `eth_getTransactionByHash` | 1 each | — | 3 |
| `web3_clientVersion` | — | 1 | 1 |

- The `eth_getLogs` calls are the full scan's 24 ranges of 50k blocks, plus the postman lookup.
- The binary's reads break down as follows:
  - the upstream checks: 3;
  - the fresh-fork check: 20;
  - BEFORE: 42 code reads, 5 implementation slots, and 7 `eth_call`s for the roots and
    `verify_trees`;
  - the audit: 221 (28 accounts × 3, plus 137 slots), plus 9 for the fresh EOAs.
- Tenderly answers `eth_getAccountInfo` with "method not found", so anvil falls back to the three
  reads, as it does in a normal run.
- The run took ~3 min.


Foundry caches the fork state under `~/.foundry/cache/rpc/sepolia/<block>`, so later runs at the
same block are faster. The script needs the network: setup itself is cached and offline after
its first run. The ASP endpoint is contacted only for a block the fixture does not cover.

**Pinned block.** The default is 12,112,675: the last block at which `latestASPRoot` is the root
of the crate's saved association set (`tests/fixtures/v2/flow/asp/sepolia_v9_set.json`,
published at 12,109,525 and superseded at 12,112,676). The live set is therefore verified offline
and every run is reproducible. For any other block, the set comes from one read-only GET of
`https://api-dev.0xbow.io` (`AspService::leaves_url`, the SDK's headers). It is accepted only
by `AssociationSet::verify` against that block's root.

**What is real, and what the harness changes.** Everything not on this list is Sepolia's code and
state at the fork block. This is checked at both ends of the run (`src/fork/audit.rs`), not
argued: see *fresh fork* under BEFORE and the *prestate audit* after the flows. Every cheat the
harness makes goes through one type (`fork::Anvil`), which records it.

| changed on the fork | how |
|---|---|
| balances of anvil's 10 genesis dev accounts (10 000 ETH each) | anvil itself, at startup. Their code and nonce stay Sepolia's: on Sepolia they hold EIP-7702 delegations and nonces near 30k. The harness never uses them, and the audit would refuse a transaction that reads them |
| the runtime code of the 27 verifiers the PoolVault routes to (`depositVerifier()`, `ragequitVerifier()`, `verifiers(keccak(n, m))`) | `anvil_setCode` with the forge artifacts `setup.sh` built (`VerifierArtifacts.sol:<Name>`, byte-equal to `fixtures/local-v1.0.2-verifiers`, i.e. the local lifecycle's code; no re-render). The router's `(addr, selector)` storage is untouched: each selector must be the artifact's only function and must be dispatched by the old code and the new code |
| balances of the fresh throwaway EOAs (Kao, Dave, the relayer) | `anvil_setBalance`. They come from OS randomness, not anvil dev accounts (whose addresses may hold Sepolia state). Each must have no code, nonce or balance at the fork block |
| Kao's USDC balance | `anvil_setStorageAt` of the slot `balanceOf` reads (found by probing `keccak(who, slot)`, like forge's `deal`; slot 9 on FiatToken). USDC's `totalSupply` is not adjusted |
| association-set roots | real `updateASPRoot` transactions from the live postman, impersonated. The postman is the sender of the latest `ASPRootUpdated` (0x696F…64eA); the harness checks it holds `POSTMAN_ROLE`, and checks that a fresh address cannot publish (`Permissioned_NotAuthorized`) |
| time | one `evm_increaseTime 1201` (keystore root liveness) |

**First, a fresh fork** (`audit::fresh_fork`), before the run reads or writes anything:

- `anvil_dumpState` serializes the fork's local layer: what anvil wrote at genesis and every
  `anvil_set*` cheat. It does not include the state anvil only read from upstream.
- That layer must hold only anvil's genesis dev accounts: 10 000 ETH each, no storage, and code
  and nonce equal to Sepolia's.
- Any other account in it must equal Sepolia in balance, nonce, code and every slot.
- So no cheat came before the run, including one on state that only an `eth_call` reads. A
  pre-run change of 1 wei to the PoolVault's balance, a slot in the Entrypoint, or the postman's
  nonce is refused.

**BEFORE the swap**, checked through the crate:

- `Deployment::from_pool_vault` equals `Deployment::SEPOLIA`, and `refresh_deployment` finds nothing moved.
- `Syncer::params` reads 16 / 2^22 / 1200 / 2^18, and the pool is not paused.
- 15 contracts serve exactly Sepolia's code (fork `eth_getCode` = direct upstream `eth_getCode`):
  - PoolVault, Entrypoint, Keystore and ASPRegistry, proxies and implementations, with the same
    EIP-1967 slots upstream;
  - AccessRouter, both relays, PoseidonT3 and PoseidonT4;
  - USDC: the proxy, and the FiatToken implementation that every USDC call runs. It sits in the
    ZeppelinOS slot `keccak("org.zeppelinos.proxy.implementation")`, compared upstream too (its
    EIP-1967 slot is empty).
- Both relays hash to the crate's `SEPOLIA_RELAY_CODE_HASHES`.
- The state, keystore and ASP roots equal Sepolia's.
- The live `latestIPFSCID` is a placeholder, and `parse_registry_cid` refuses it.
- `keystore_supports_relayed_registration` is false.
- For **27/27** circuits, `verifier_accepts_bundled_keys` is false and `check_verifier` returns `VerifierKeyMismatch`. The live codes equal `fixtures/sepolia-v9-verifiers`; only the 108 shared `vk_gamma_2` words of the 1054 ceremony constants appear in them.
- The live deposit, ragequit and 1x1 verifiers return `false` for valid crate proofs.

**AFTER the swap**, for 27/27 circuits:

- `verifier_accepts_bundled_keys` is true and `check_verifier` is OK.
- All 1054 vkey constants are in code.
- Tier 0 passes at the live addresses.
- Every fingerprinted contract and every root is unchanged.

**Last, the prestate audit** (`audit::prestate`), after the flows:

- Every transaction the run mined (`FORK_BLOCK + 1` to the head, 25 of them) is traced with
  `debug_traceTransaction` and `prestateTracer`. That covers 28 accounts and 137 storage slots.
- Each account's and slot's first-seen value is its value before the first transaction that
  touched it. Its code, balance, nonce and storage must equal Sepolia's at the fork block, or
  exactly a value that a recorded cheat wrote there.
- The recorded cheats must themselves be the documented ones:
  - code only at the 27 live verifier addresses, each its circuit's ceremony runtime;
  - storage only on USDC;
  - balances only of EOAs with no code, nonce or balance on Sepolia.
- A normal run shows exactly those cheats and nothing else: the code of the 4 swapped verifiers
  the pool called, Kao's USDC balance slot (1000 USDC), and the balances of Kao, Dave and the
  relayer (100 / 10 / 10 ETH).
- An unrecorded write of that USDC slot, or a recorded balance cheat on a live account, fails the
  run.

**The flows** (`src/fork/flows.rs`), through the crate's public API, reusing the local
harness's `Wallet`, `HarnessRelayer`, `Flow::{send_tx, expect_revert}` (six-way revert decoding),
`check_spend_receipt`, `deposit::send_deposit`, `ops::check_*_receipt`, and the whole of
`account::registration`:

| step | on the live contracts |
|---|---|
| sync | `Syncer::scan` from the deploy block to the fork head over the fork (~1.18M blocks, 31,338 events, ~14 s). It rebuilds a 12,271-leaf state tree (depth 14) and a 1,010-leaf keystore tree (depth 10), and `verify_trees` anchors them on the fork **and directly on Sepolia**. Later syncs are incremental (`Ctx::sync_cache`: scan new blocks, `ChainLogs::apply_state`) |
| registration | Kao and Dave `setAuthPolicy` + `setViewingKey` on the live Keystore and are appended at leaves 1010/1011. A signed `setAuthPolicyWithSig` reverts there (no such function) |
| deposits | 0.8 ETH (journal; a resend gives `CommitmentAlreadyUsed` → `Landed`). USDC 300 / 120 / 50 at the live 100 bps with approvals `[x]` / `[0,x]` / `[]`: the exact footprint with USDC's two `Transfer`s, and the Entrypoint keeps the fee. Kao finds his 4 notes among 8,585 `Note` events (the 8,581 live ones up to the fork block, plus his 4) |
| ASP | The 27,930 live leaves are verified, then the live leaves plus 3 labels (ascending, as served) are published with a real CIDv1. Kao fetches them over HTTP and IPFS. Statuses become Active / Pending |
| direct withdraw | `transact_1x1` with real paths: each Merkle proof recomputes the root, and its sibling count matches a LeanIMT of that size, computed independently (e.g. state 13/14, keystore 8/10, ASP 14 or 15/15; the labels' places in the sorted set vary per run). A resend reconciles `Landed`. A proof against the previous ASP root gives `InvalidASPRoot` → `AspRootStale` |
| relayed withdraws | The harness relayer (a fresh EOA) uses the **live** `PrivacyPoolRelay` 0x7430cc…. `relayer_info` uses the allowlist `SEPOLIA_RELAYS` and `check_relay_contract` the pinned `SEPOLIA_RELAY_CODE_HASHES`. 0.1 ETH; 20 USDC with `extraGas`. `Relayed` and every balance are exact |
| transfers | Relayed `transact_1x2` Kao → Dave (`processor` = relayer EOA, `amountOut` = fee); Dave discovers it among the live notes. Self-submitted Dave → Kao (`amountOut` 0). Both with real paths, as above |
| rotation | `rotation_tx` with the live keystore siblings; the journal reconciles `Rotated`. The old keys are refused (`StaleKeyIndex`), and a USDC spend with the rotated keys lands. After 1201 s the old root gives `UnknownKeystoreRoot` → `KeystoreRootStale` |
| ragequit | The never-approved USDC deposit, with the rotated keys. A non-owner is refused; `ExitPending` → `Exited` |
| final | Every record matches `commitments` / `spentNullifiers`, and the journals are empty. The live pool's ETH / USDC gain equals the notes our wallets still hold, and the Entrypoint's USDC gain equals the fees. The live tree prefixes and every live contract's code are unchanged |

**Fidelity caveat.** Sepolia runs Amsterdam. Its headers carry `blockAccessListHash` and
`slotNumber`, e.g. at block 12,112,675. anvil 1.7.1 runs Osaka (`hardFork: Bpo2` in
`anvil_nodeInfo`) and cannot run Amsterdam: `--hardfork amsterdam` panics with "unimplemented
Amsterdam". So the fork executes every transaction under Osaka's rules (gas schedule and opcodes),
not Sepolia's:

- Gas-dependent outcomes describe the fork, not Sepolia. That includes `gas_cost` in the balance
  checks, the headroom under the harness's gas limit, and the relayer's ETH balances (relayed
  withdraws, `extraGas`).
- Receipts are the fork's too. Sepolia already emits EIP-7708-style ETH-transfer logs (a
  `Transfer` from `0xff…fe`, e.g. in the live native ragequit `0xfbd4…d806` at block
  11,998,808), and the fork's native-ETH receipts lack them. The harness's exact footprints are
  therefore the fork's.
- The state the fork starts from is Sepolia's, as checked above. The crate's receipt matchers
  filter by emitter, and live receipts are covered by the read-only checks (critique L2).

## Layout

| path | what |
|---|---|
| `src/checks.rs`, `src/vk.rs` | Post-deploy checks; vk constants in the verifier code |
| `src/tier0.rs` | Bare `verifyProof` with crate proofs, plus tampered ones |
| `src/lifecycle/mod.rs`, `ops.rs`, `asp.rs` | The pre-flow lifecycle; the mock ASP |
| `src/lifecycle/flow_api/` | The flow-API scenarios: `mod.rs` (shared `Flow`, `expect_revert`, `fetch_set`, `publish`), `wallet.rs`, `relayer.rs` (the harness relayer), `account.rs`, `deposit.rs`, `asp_gates.rs`, `spend.rs`, `exit.rs`, `reorg.rs`, `consolidation.rs` |
| `src/proving.rs` | The bundled provers, and `FlowProver` (a `CircuitStore` over `.work/circuits`) |
| `src/fork/` | The Sepolia-fork mode: `mod.rs` (loopback / anvil-fork / upstream guards, read-only retried `Upstream`, the recorded anvil cheats, impersonated sends), `audit.rs` (fresh fork, prestate audit), `live.rs` (BEFORE, swap, AFTER), `asp.rs` (live set, publication by the live postman, Kao's fetch), `flows.rs` (the scenarios) |
| `tests/offline.rs` | Fixture-only checks, including the CIDv1 encoder against IPFS's own CIDs; the two live self-tests |

To add a scenario: write it against `Flow` / `Wallet`, assert with `check!`, which counts the
assertion, and call it from `flow_api::run`. Keep the final consistency sums in
`exit::final_consistency` in step with any value it moves.
