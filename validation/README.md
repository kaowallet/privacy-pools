# validation

Cross-checks of the `privacy-pools` crate against the canonical reference
implementations and the real contracts. All are optional (they need extra
tooling, and some the network) and not part of `cargo test`.

## differential/ — fuzz vs the 0xbow TypeScript SDK

Runs random inputs through both the Rust helpers and the actual
`@0xbow/privacy-pools-core-sdk` (+ `@zk-kit/lean-imt`, `maci-crypto`, `viem`)
and asserts the outputs match — Poseidon, commitment/nullifier hashing,
`scope`/`label`/`context`, and LeanIMT roots + membership proofs.

The input distribution is adversarial, not just uniform-random: ~¼ of field /
address inputs are boundary values (`0`, `1`, `p-1`, zero / all-`FF` address);
`context` `data` lengths are usually **not** multiples of 32 (exercises the
`abi.encode` right-padding branch); tree sizes straddle the LeanIMT depth
boundaries (16/17, 31/32/33, 63/64/65); the root is checked after **every**
insert (`leanRootSeq`), not just the final tree; and every leaf of small trees
gets a membership proof (`leanProofs`).

```bash
cd validation/differential
bun install
bun run differential.ts 200      # 200 iterations
```

Requires [bun](https://bun.sh). Expect `mismatches: 0`.

## differential-v2/ — fuzz the v2 module vs the v2 TypeScript SDK

The same idea for Privacy Pools v2: random operations through both
`privacy_pools::v2` and the official `@0xbow/privacy-pools-v2-sdk@1.0.2`
(viem 2.45.3 for EIP-712), compared as exact strings. It covers keys from
random, malformed and real wallet signatures, both EIP-712 digests, every
note and leaf hash, the deposit / transact contexts and routing data, and the
full deposit / ragequit / transact witness JSON for all 25 `transact_NxM`
shapes. Inputs straddle the field, address, byte-length and LeanIMT-depth
boundaries.

```bash
just differential-v2          # = cd validation/differential-v2 && bun install && bun run differential.ts 150
bun run differential.ts 30 12345   # from validation/differential-v2: 30 iterations, replay seed 12345
```

Requires bun and cargo (it runs the `differential_v2` example on the cases
the SDK wrote). Expect `mismatches: 0`; a failing run keeps `cases.json` and
prints its seed. See [differential-v2/README.md](differential-v2/README.md)
for the case table and the two inputs where Rust is stricter by design.

### differential-v2/flow-vectors/ — SDK vectors for `v2::flow`

Generators that run the real v2 SDK's flow code, with its randomness and
clock pinned and its chain, ASP and relayer I/O faked in memory, plus one
recorder of live Sepolia reads. They write the fixtures the
`crates/privacy-pools/tests/v2_flow_*.rs` suites compare `v2::flow` against
(`crates/privacy-pools/tests/fixtures/v2/flow/<area>/`):

| generator | SDK code | fixture |
|---|---|---|
| `account_vectors.ts` | registration plans, rotation, revocable-key index discovery, signature reproducibility | `account/sdk_account_vectors.json` |
| `asp_schema_vectors.ts`, `asp_live_labels.ts` | ASP response parsing, `ASPClient` verdicts, CID checks; Sepolia v9 ragequit labels against a saved set | `asp/` |
| `deposit_sdk.ts` | `PoolSessionDeposit.prepareDeposit` / `prepareDepositFor`, with a real ceremony proof for the calldata | `deposit/sdk_vectors.json` |
| `ragequit_sdk.ts` | `PoolSessionRagequit.prepareRageQuit` / `executeRageQuit`, with a real ceremony proof | `ragequit/sdk_vectors.json` |
| `transact_planner_edges.ts`, `transact_sealed.ts` | the `TransactOrchestrator` planner edge cases; sealed `NoteData` and contexts end to end (withdraw, transfers, payment request, out of band) | `transact/planner_edges.json`, `transact/sealed.json` |
| `payment_sdk.ts` | `PaymentRequestService` (generate, fulfilment and scan-retirement bookkeeping, stored form) and `NoteDiscoveryService.scanPaymentRequests` over genuine and hostile `Note` logs | `payment/sdk_vectors.json` |
| `batch_sdk.ts` | Batch withdrawal: `computeBatchItemFee`, `selectNotesForFullWithdraw`, the `BatchWithdrawOrchestrator` quote guard and per-item binding (relayed and self-submitted), the quote request, the relay body and the `relayBatch` calldata | `batch/sdk_vectors.json` |
| `registration_sdk.ts` | Register-and-withdraw: `buildSetAuthPolicyTypedData` and its hash, the registration deadline rule, and the `relayRegisterAndWithdrawal` body | `registration/sdk_vectors.json` |
| `stealth_sdk.ts` | Stealth withdrawal: `resolveRecipient` and `deriveStealthAddress` (scheme 1) from the SDK's `/stealth` entry, each confirmed by its own receiver (`scanAnnouncement`, `deriveStealthPrivateKey`), and the `relayWithAnnounce` body | `stealth/sdk_vectors.json` |
| `export_sdk.ts` | `PoolSessionExport`: an account export, the same export sealed with a recorded salt and nonce, and the verdicts on damaged envelopes, foreign exports and tampered received notes | `export/sdk_vectors.json` |
| `relayer_wire.ts` | relayer details, quote guards, quote and relay request bodies | `relayer/sdk_relayer_wire.json` |
| `notes_status_vectors.ts` | `syncNotesStatus` over a real `NoteManager`, the status transition matrix | `notes/status_vectors.json` |
| `gates_rpc_probes.ts` | (no SDK) read-only Sepolia v9 recorder: the gates' `eth_call` / `eth_getCode` reads and live reverts, raw pool logs for the journal | `gates/`, `journal/` |

```bash
cd validation/differential-v2
bun run flow-vectors/account_vectors.ts            # most write their fixture directly
bun run flow-vectors/transact_sealed.ts > ../../crates/privacy-pools/tests/fixtures/v2/flow/transact/sealed.json
bun run flow-vectors/gates_rpc_probes.ts ../../crates/privacy-pools/tests/fixtures/v2/flow   # network
```

Each generator's header says where its output goes and what it pins. Only
`gates_rpc_probes.ts` touches the network (read-only calls, nothing sent).
The checked-in fixtures record their sources, so `cargo test` needs none of
this.

## sepolia-sync/ — the v2 sync stack and `v2::flow` vs live Sepolia v9

A read-only run of `v2::Syncer`, `ChainLogs`, `StateTree`, `KeystoreTree`,
`discover` and the `v2::flow` layer against the live Sepolia v9 deployment
over a real alloy HTTP provider. The sync stack (sections 0–8):

1. scan every v2 log from the deploy block to a pinned head (chunked
   `eth_getLogs`: range-capped chunks bisected, throttling refused at once);
2. rebuild both trees, checking every event root, and anchor them with
   `Syncer::verify_trees`;
3. scan incrementally (`[deploy, mid]` then `[mid+1, head]`) and require the
   one-shot roots;
4. tie every `LeavesInserted` to its deposit, transact or ragequit
   (`ChainLogs::state_activity`), and sample against `commitments()`,
   `spentNullifiers()`, `nullifyingKeys()` and `viewingKeys()`;
5. run discovery, including the attacks anchoring stops (an invented
   deposit, a hidden spend), and decode recorded raw logs.

The flow layer (sections 9–14), each crate answer against an independent
read:

- **gates:** `paused`, `params`, all 27 verifiers refused
  (`VerifierKeyMismatch`), both relays against their code-hash pins, the
  keystore's missing relayed registration, `check_proof_roots`. Each live
  "no" has a positive control: a local overlay swaps in, for example, the
  ceremony verifier's code, and the crate must then say "yes";
- **account:** foreign-key detection on 13 real registrations, and a
  rotation built against the verified keystore tree that succeeds as an
  `eth_call` from the real account;
- **association set:** the live set verified against `latestASPRoot`;
- **deposit:** `validate_deposit` / `match_deposit` / `plan_approvals` on
  live deposits. The crate's ceremony-key deposit proof is refused by the
  live verifier, accepted when only that verifier's code is overridden in an
  `eth_call`, and refused again with a bent proof;
- **transact / relayer:** `verify_spend` / `verify_relayed` on live spends,
  and revert probes decoded six ways;
- **notes:** note statuses on live ragequits.

Every live deposit, transact, relay and ragequit is re-encoded byte-exact by
`abi::*_calldata`.

```bash
just sepolia-sync     # = cd validation/sepolia-sync && cargo run --release
RPC_URL=https://… CHUNK_SIZE=10000 cargo run --release   # another Sepolia RPC: full log history (block 10,932,354 on) + eth_call state overrides
PIN_BLOCK=12118700 cargo run --release       # pin the head (flow sections need ≥ 12,113,700)
ASP_HTTP=0 cargo run --release               # skip the one GET of the public ASP set
```

Needs the network (default RPC: Tenderly's public Sepolia gateway). The
transport refuses every JSON-RPC method outside 10 reads (`eth_chainId`,
`eth_blockNumber`, `eth_getBlockByNumber`, `eth_getLogs`, `eth_call`,
`eth_getCode`, `eth_getStorageAt`, `eth_getBalance`,
`eth_getTransactionByHash`, `eth_getTransactionReceipt`) before it reaches
the RPC. An offline self-test shows write methods refused, and the last
section audits that every request sent was a read. It is a standalone,
workspace-excluded crate. Expect `PASS — … checks passed` (218 checks, about
2–3 minutes). See [sepolia-sync/README.md](sepolia-sync/README.md).

## anvil/ — on-chain Solidity verifier check

Generates a withdrawal proof in Rust, deploys the snarkjs-generated
`WithdrawalVerifier.sol` (vendored from privacy-pools-core v1.2.1, matching the
bundled `withdraw.zkey`) to a local anvil node, and calls `verifyProof` with the
Rust-produced Solidity calldata.

```bash
cd validation/anvil
./verify.sh
```

Requires [foundry](https://getfoundry.sh) (`anvil`/`forge`/`cast`). Expect
`valid proof => true` and `tampered proof => false`.

## anvil-lifecycle/ — full wallet lifecycle vs the deployed contract suite

Deploys the **entire** Privacy Pools suite to anvil — the Poseidon T2/T3/T4
libraries (deterministically, via the preloaded CREATE2 proxy), both Groth16
verifiers, the `Entrypoint` (UUPS proxy) and a native `PrivacyPoolSimple`,
registered — then runs the SDK's whole `wallet`-feature flow against it:

1. **deposit** via `Entrypoint.deposit` (precommitment derived by `Account`);
2. **sync + recover** — the async `Syncer` chunk-scans real `LeafInserted` /
   `Deposited` events and `recover_accounts` rebuilds the note;
3. **verify roots** — `verify_state_root` (pool root ring buffer) and
   `verify_asp_root` (`Entrypoint.latestRoot()`) via `eth_call`;
4. **withdraw (relayed)** — `build_withdrawal` → prove → `Entrypoint.relay`; the
   recipient is paid (amount − relay fee), so context/ASP/state/nullifier checks
   all pass on-chain;
5. **ragequit** — a second deposit is exited via `Pool.ragequit` (the
   `commitment` circuit doubles as the ragequit circuit).

```bash
cd validation/anvil-lifecycle
./lifecycle.sh           # starts anvil, deploys, runs the Rust lifecycle
```

Requires [foundry](https://getfoundry.sh), `git`, and [bun](https://bun.sh) (for
the Solidity npm deps). On first run it sparse-clones privacy-pools-core v1.2.1
and installs deps under `.work/` (cached after). It's a standalone,
workspace-excluded crate (pulls a full alloy provider + tokio), so it isn't
built by `cargo test --workspace`. Expect `LIFECYCLE OK`.

## anvil-lifecycle-v2/ — Privacy Pools v2 and the `v2::flow` API on anvil

The only place this crate's v2 proofs can be accepted on-chain today: the
Sepolia v9 verifiers embed pre-ceremony dev keys, so `v2::flow` refuses every
proof-bearing flow there (`Syncer::check_verifier`). The harness deploys the
upstream monorepo **v1.0.2** contracts to a plain anvil, with the 27 Groth16
verifiers rendered (snarkjs 0.7.5's template) from the crate's own ceremony
vkeys and checked against upstream's verifier hashes.

- **Tier 0** (`just tier0-v2` = `./verify-onchain.sh`): bare `verifyProof`
  calls on the deposit, ragequit and transact_1x1 verifiers. A crate proof
  verifies; a bumped signal, a signal + `r`, an unswapped `pB` and an
  off-curve `pA` don't. No monorepo clone needed. Expect `TIER 0 OK`.
- **Tier 1** (`just lifecycle-v2` = `./lifecycle.sh`): pinned setup (sparse
  clone, Solidity deps and verifiers checked against their hashes, the
  transact_1x2 and transact_2x1 zkeys installed through
  `CircuitStore::download`), deploy, post-deploy checks (wiring, roles, every
  vkey constant of all 27 verifiers in the deployed code), then:
  - a lifecycle built from the v2 building blocks (`Keys`, `Note`, `seal`,
    the typed inputs, `abi`, `Syncer`, `discover`) with the negative controls
    of each contract check: registration, ETH and ERC-20 deposits, ASP
    publication, direct and relayed withdrawals, ragequit (also while
    paused), relayed registration, keystore-root liveness, state-root history;
  - the `v2::flow` scenarios through the public flow API only (plans,
    `TxRequest`s, typed `FlowError`s): gates for all 27 circuits,
    registration, deposits (ETH, ERC-20 approvals, deposit for another
    account), ASP statuses over HTTP and IPFS, direct and relayed withdrawals,
    relayed and self-submitted transfers (`transact_1x2`), rotation (plus a
    race and a resend), ragequit while paused, the journal, reorg recovery,
    ASP revocation, viewing key off / on and consolidation (`transact_2x1`).
    The harness plays the ASP, the relayer and the pool admin; every
    expected revert is decoded six ways that must agree.

  Expect `LIFECYCLE V2 OK`.
- **Sepolia fork** (`just fork-lifecycle-v2` = `./fork-lifecycle.sh`): the
  `v2::flow` scenarios against the **real** Sepolia v9 contracts and state,
  on `anvil --fork-url` at a pinned block (default 12,112,675). Only the 27
  verifiers' runtime code is swapped for the ceremony verifiers
  (`anvil_setCode` at the live addresses; router wiring unchanged).
  - **Gates:** all 27 are refused before the swap and accepted after.
  - **Flows:**
    - registration on the live keystore, ETH and USDC deposits;
    - a full scan of the real trees, anchored to the chain;
    - an ASP root published by the live postman (impersonated);
    - direct and relayed withdrawals (relayed through the live
      `PrivacyPoolRelay`), a `transact_1x2` transfer;
    - rotation, ragequit, journal reconciliation.
  - **Tamper checks:**
    - The binary refuses a non-loopback node, and an upstream that is not
      anvil's `forkUrl` or is itself a dev node.
    - A fresh-fork check runs first.
    - A closing prestate audit requires every value the run's transactions
      first read to equal Sepolia's, unless a recorded cheat wrote it
      (verifier code, Kao's USDC slot, throwaway EOA balances).

  Sepolia is only read. Expect `FORK LIFECYCLE V2 OK`.
- **Offline** (`just test-lifecycle-v2` = `cargo test --release` there):
  vk-in-code on recorded verifier codes (the local deploy's 27 and Sepolia
  v9's 27), revert selectors, the mock ASP and the CIDv1 encoder.

```bash
cd validation/anvil-lifecycle-v2
./lifecycle.sh        # Tier 1; KEEP_ANVIL=1 leaves the node running
./fork-lifecycle.sh   # Sepolia fork; FORK_BLOCK=latest, RPC_URL=… optional
./verify-onchain.sh   # Tier 0
cargo test --release  # offline
```

Requires foundry 1.7.x, `git`, `curl`, `python3`, bun and cargo. Only the
first `setup.sh` run needs the network; later runs re-verify the cache
against its pins and work offline (except the Sepolia fork, which reads
Sepolia). Only anvil's public dev keys (and one
throwaway key) are used: the v2 keys derived from a signature are the same on
every chain. It is a standalone, workspace-excluded crate. See
[anvil-lifecycle-v2/README.md](anvil-lifecycle-v2/README.md) for the
scenario table and what each one asserts on-chain.
