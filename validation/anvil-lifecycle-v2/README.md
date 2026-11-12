# anvil-lifecycle-v2

Privacy Pools v2 on a local anvil: the only place where the crate's ceremony-key proofs can be
accepted on-chain today. The Sepolia v9 verifiers embed pre-ceremony dev keys.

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
  - `RPC_URL` / `DEPLOYED`: for running the binary by hand.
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

## Layout

| path | what |
|---|---|
| `src/checks.rs`, `src/vk.rs` | Post-deploy checks; vk constants in the verifier code |
| `src/tier0.rs` | Bare `verifyProof` with crate proofs, plus tampered ones |
| `src/lifecycle/mod.rs`, `ops.rs`, `asp.rs` | The pre-flow lifecycle; the mock ASP |
| `src/lifecycle/flow_api/` | The flow-API scenarios: `mod.rs` (shared `Flow`, `expect_revert`, `fetch_set`, `publish`), `wallet.rs`, `relayer.rs` (the harness relayer), `account.rs`, `deposit.rs`, `asp_gates.rs`, `spend.rs`, `exit.rs`, `reorg.rs`, `consolidation.rs` |
| `src/proving.rs` | The bundled provers, and `FlowProver` (a `CircuitStore` over `.work/circuits`) |
| `tests/offline.rs` | Fixture-only checks, including the CIDv1 encoder against IPFS's own CIDs; the two live self-tests |

To add a scenario: write it against `Flow` / `Wallet`, assert with `check!`, which counts the
assertion, and call it from `flow_api::run`. Keep the final consistency sums in
`exit::final_consistency` in step with any value it moves.
