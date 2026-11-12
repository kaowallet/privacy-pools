# sepolia-sync — read-only live checks against Sepolia v9

A standalone (workspace-excluded) harness that runs the Privacy Pools v2
sync stack (`v2::Syncer`, `ChainLogs`, the trees, `discover`) and the
stage-4 wallet-flow layer (`v2::flow`) against the live Sepolia v9
deployment (`Deployment::SEPOLIA`), and compares every crate answer with an
independent read.

It never sends a transaction, and cannot: the transport layer that counts
requests refuses every JSON-RPC method outside the read list below before
it reaches the RPC (an offline self-test in section 0 shows
`eth_sendRawTransaction`, `eth_sendTransaction`, `eth_sign*`,
`personal_sign` and `eth_estimateGas` refused; section 15 audits that every
request sent was a read). Sepolia v9 cannot verify this crate's proofs (its
27 verifiers predate the ceremony keys), so the proof-bearing flows are
validated on anvil in `validation/anvil-lifecycle-v2`; here they are checked
up to the chain's refusal — and, where a read-only `eth_call` state override
can stand in for the missing keys, past it (the crate's deposit proof
against the ceremony verifier's code, the transact refusals after an
always-true verifier).

```sh
just sepolia-sync                       # = cargo run --release (here)
RPC_URL=https://… CHUNK_SIZE=10000 cargo run --release   # another Sepolia RPC: full log history (block 10,932,354 on) + eth_call state overrides
PIN_BLOCK=12118700 cargo run --release  # pin the scan head (a past block; flow sections need ≥ 12,113,700)
ASP_HTTP=0 cargo run --release          # skip the one GET to the ASP
ASP_URL=https://… cargo run --release   # another ASP base URL
```

`PIN_BLOCK` pins the scan and the trees (sections 0–8) and every read made
"at head" (the tree anchors, the registry and fixture reads of section 11,
the `eth_call` probes and replays of sections 10, 12 and 13, the
`spentNullifiers` sample of section 14). The capability gates and live
configuration reads of the flow sections — `paused`, `params`, the
verifiers and their code, the relays, `check_proof_roots`, `viewingKeys`,
asset configs, allowances, `Syncer::preflight`, the `finalized` block — are
crate calls that read at `latest`; each is compared with a raw read at
`latest` too, so a pinned run stays consistent. Without `PIN_BLOCK` the head
is `latest - 12`.

Exit status 0 and `PASS — N checks passed` when everything holds; each
failure prints `FAIL [section] check — detail`. About 2–3 minutes and
~900 JSON-RPC requests on Tenderly.

## What it reads

JSON-RPC, read-only — the only methods the transport lets through:
`eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber` (incl.
`finalized`), `eth_getLogs`, `eth_call`, `eth_getCode`, `eth_getStorageAt`,
`eth_getBalance`, `eth_getTransactionByHash`, `eth_getTransactionReceipt`.

Some `eth_call`s carry a state override (the standard third parameter; the
node applies it to that call only): the pool's pause flag, a throwaway
sender's balance, the deposit verifier's code := the ceremony verifier,
a transact verifier's code := an always-true stub, `maxStateTreeSize`.

Positive controls use a local **overlay** (`src/overlay.rs`): while a check
sets it, `eth_getCode` / `eth_getStorageAt` of the overlaid accounts and
slots are answered locally and every `eth_call` is sent with the overlay as
its state override, so a crate call sees live state with only those
substitutions. Empty (always, outside those scopes), it passes everything
through. The run's summary prints how many requests it handled.

HTTPS, read-only: one `GET {ASP_URL}/association-set/leaves?chainId=11155111&entrypoint=0xEB3e…`
(default `https://api-dev.0xbow.io`, the dev ASP the stage-4 spec names as
serving Sepolia v9; the whole public set, no account data). Skipped with
`ASP_HTTP=0`; the saved fixture set is still checked against its historical
on-chain root.

Throwaway keys only: random secp256k1 signers derive the v2 key families
used for foreign-key detection and unregistered-account checks.

## Live answers that are "no", and what makes them discriminating

Sepolia's pool is unpaused, no verifier embeds the ceremony keys, and its
Keystore implementation has neither `setAuthPolicyWithSig` nor
`eip712Domain` — a crate hard-wired to "no" would pass those rows. Each has
a positive control on live state through the overlay (section 9): the
Pausable flag set → `Syncer::paused() == true`; each verifier's code := its
ceremony verifier → `verifier_accepts_bundled_keys` / `check_verifier` pass
for all 27 (the wrong circuit's code, or the code at another verifier,
still fail); the Keystore implementation's code := a synthetic dispatcher
answering `eip712Domain()` → both keystore capability reads `true` (each part
missing or wrong → `false`; the same code on the proxy → `false`). The
anvil lifecycle (`validation/anvil-lifecycle-v2`) covers the same gates on a
real v1.0.2 deployment. `erc20_allowance` is checked on the Entrypoint's
non-zero, one-way allowance to the PoolVault (reverse pair 0).

## Sections

| # | Section | What is compared |
|---|---|---|
| 0 | connect + guard | `eth_chainId`; the transport guard's offline self-test (write methods refused before the RPC) |
| 0–8 | sync stack (stage 3) | scan, trees anchored with `verify_trees`, incremental scans, `from_pool_vault`, leaves vs `commitments()` / `spentNullifiers()` / keystore reads, discovery and its attacks, recorded decode vectors, regressions |
| 9 | **flow gates** | `paused()` (+ overlay positive control: Pausable flag set → `true`), `params()` (= raw reads = stage-3 values 16 / 4,194,304 / 1200 / 262,144, capacities); all 27 verifiers: `Syncer::verifier` = raw `depositVerifier()` / `ragequitVerifier()` / `verifiers(keccak(N, M))` = the recorded table, selector = `keccak(verifyProof(…[nPublic]))`, an own scan of the ceremony vkey constants in the live code (only gamma's 4 occur), `vkey_constants_in_code` = that scan, `verifier_accepts_bundled_keys == false` and `check_verifier` → `VerifierKeyMismatch(c)` for all 27 (negative on Sepolia), ceremony-rendered verifiers as the offline positive control, and on live state (overlay: each verifier's code := its ceremony verifier → `true` / `Ok` for all 27, the wrong circuit's code or the code at another verifier → `false`); `keystore_supports_relayed_registration == false` (own dispatcher scan of the EIP-1967 implementation), `keystore_eip712_domain_ok` (both negative on Sepolia; overlay positive control: the implementation's code := a synthetic dispatcher answering `eip712Domain()` → both `true`, each part missing / wrong → `false`, the same code on the proxy → `false`, raw `eip712Domain()` through the live proxy = the expected domain); both relays: `relay_contract_info` = raw `POOL()` / `ENTRYPOINT()` / `keccak(code)` = `SEPOLIA_RELAYS` + `SEPOLIA_RELAY_CODE_HASHES`, `check_relay_contract` Ok, `MAX_BATCH()` 10 vs reverting, non-relay addresses refused (EOA, PoolVault, the Keystore's code hash, other pool / entrypoint, empty code); `refresh_deployment() == None`; `check_proof_roots` Ok with current roots and each `*Stale` refusal |
| 10 | **account** | 13 real registrations: the leaf `P(account, nkh, digest)` from the AuthPolicy hints is in the verified keystore tree at its `LeafInserted` index, raw `nullifyingKeys` = the hint, `keystore_status` / `confirm_keystore_status` with a throwaway key family → `ForeignKeys { Some(nkh) }`, `keystore_leaf_position` → `NotRegistered`, `viewing_key_status` = raw `viewingKeys`, `plan_registration` → `ForeignKeys`; the rotated account; a random address → `Unregistered`; `plan_registration` calldata (independent encoding) and both transactions succeeding as `eth_call` at head; `setAuthPolicy` of a registered account → `AuthPolicyAlreadySet`; `setAuthPolicyWithSig` → empty revert; a rotation built by `update_auth_policy_tx` against the verified tree succeeds as `eth_call` from the real account (a bent sibling → `WrongSiblingNodes`, a stranger → `AuthPolicyNotSet`); `keystore_root_valid` vs raw `previousRoots` / `isKnownRoot` |
| 11 | **association set** | `latest_association_set(head)` = raw `latestASPRoot()` / `latestIPFSCID()` = last `ASPRootUpdated`; the placeholder CID refused by `parse_registry_cid`; the empty registry before the first update (`EmptyAssociationSet`, raw = crate decode); the saved fixture set (27,930 leaves) anchored to its historical root (first published at block 12,109,525 and superseded at 12,112,676: scan + raw `latestASPRoot()` before / at each), reversed order refused, `contains_label` = the real SDK's verdict for all 291 ragequit labels; the live served set: `parse_leaves` = own parse, `AssociationSet::verify` against `latestASPRoot` (re-read once, else a recent superseded root); membership / position / proof / `require_label` for the lineage labels of the 40 latest ragequits vs a linear scan (deposit labels are private; ragequit labels are the public ones) |
| 12 | **deposit** | `asset_config` = raw `assets()`; `validate_deposit` = own arithmetic for ETH / USDC / USDT, and = value + the `_fee` the Entrypoint charged in 9 live deposits (config read at the parent block); `match_deposit` on the receipts (native, USDC, the 9-log USDT one, the latest) = the hand-decoded `Deposited`, with negative controls; `journal::reconcile`; `abi::deposit_calldata` re-encodes each live deposit byte-exact (spec L1; proof points on BN254); `erc20_allowance(token, owner, spender)` = raw `allowance` for depositors, fresh addresses and the Entrypoint's non-zero one-way allowance to the PoolVault (reverse 0), `plan_approvals` (independent `approve` calldata; all three branches hit), native none; the crate's ceremony-key deposit proof as a three-way `eth_call` differential at head: refused `InvalidDepositProof` by the live verifier (= `VerifierKeyMismatch(Deposit)`), **accepted** end to end when only the deposit verifier's code is the ceremony verifier (state override), refused again there with pA bent (`msg.value` = `validate_deposit` of the live ETH config); replays: a landed deposit OK at its parent block and `CommitmentAlreadyUsed` at head (also through `Syncer::preflight`), `InvalidETHAmount`, `TransferFromFailed`, `UnexpectedETHAmount` |
| 13 | **transact / relayer** | ~19 live spends (recorded + sampled per caller: relay 0x7430cc, relay 0x762665, relayer EOA, self) decoded from calldata by hand: `verify_spend` = the hand-decoded `Transacted`, negative controls, `transact_context` = own `keccak(abi.encode(params, noteData)) % p` = the proof's context signal, footprint (processor / caller / withdrawn / asset), `journal::reconcile`; `abi::transact_calldata` / `relay_calldata` re-encode each live `transact` / `relay` byte-exact (spec L1; `relayBatch` items against own `relay` encoding — the crate has no batch builder); `verify_relayed` = the hand-decoded `Relayed` = the calldata routing; batch receipts refused; 18 `eth_call` probes from a live relayed spend (every `PoolVault.transact` / relay refusal up to and including the proof check, a paused pool by state override), 5 more past the proof check with the shape's verifier := an always-true stub (`CommitmentAlreadyUsed` — what a resend reverts with —, `NullifierAlreadySpent`, `StateTreeFull` via the located `maxStateTreeSize` slot, `TokenIdMustBeZeroOnInternalTransfer`, the relay bubbling it up) plus an accepted fresh internal transfer, and 6 from a live ragequit: raw revert data = `keccak(error signature)` = `revert_from_rpc_error` = `decode_revert` = `revert_from_rpc_message` (helios form), with the `flow_error` remedies |
| 14 | **notes** | a `NoteRecord` per live ragequit (the only notes whose commitment, nullifier, owner, value and label are all public): insertion = the independent pairing, `is_anchored`, `apply_activity`, raw `spentNullifiers`, `note_status` / `refresh_statuses` `Exited` iff final (`finalized` block) else `ExitPending`, `balances`, `spendable`, `ragequit_eligibility`, a reorg undoing the exits (status from the live set), `rewind` / `readmit`, `journal::reconcile`; transact nullifiers → `Spent` with unknown finality; `match_ragequit` on live receipts (system logs ignored); `abi::ragequit_calldata` re-encodes them byte-exact (spec L1) |
| 15 | read-only audit | every request the run sent was one of the 10 read methods; none refused |

Expected values live in `src/expect.rs` (stage-3 inventory and the stage-4
spec vectors); recorded raw logs in `fixtures/`; some checks also read the
crate's own fixtures and vkeys (read-only).
