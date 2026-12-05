# privacy-pools

Generate and verify [Privacy Pools](https://github.com/0xbow-io/privacy-pools-core)
(0xbow) Groth16 proofs in **pure Rust**, with the circuit artifacts bundled —
**no wasmer, no node, no `circom` binary at runtime**.

- **Witnesses** are computed by [circom-witnesscalc](https://github.com/iden3/circom-witnesscalc)
  from a compiled circuit *graph* (`.graph.bin`).
- **Proofs** are produced by `ark-groth16` against the upstream snarkjs
  trusted-setup keys, using a snarkjs-compatible QAP — so the output verifies
  with snarkjs / the on-chain Solidity verifier.

## Layout

```
xtask/                         cargo xtask pull-circuits[-v2]  (artifact pipeline)
crates/privacy-pools/
  artifacts/                   generated: <c>.graph.bin / <c>.zkey / <c>.vkey.json + manifest.json
  artifacts/v2/                generated: same, for Privacy Pools v2 (ceremony keys)
  src/
    field, witness, proof,     ── engine (protocol-agnostic; extract later)
    prover, verifier, vendor/
    circuit, inputs, lib       ── protocol layer (Privacy Pools proving)
    commitment, tree, context  ── input derivation (Poseidon, LeanIMT, scope/label/context)
    account                    ── HD keys           (feature: account)
    onchain, sync, flow        ── wallet SDK        (feature: onchain / wallet)
    v2/                        ── Privacy Pools v2: note, context, eip712, inputs, CircuitStore,
                                  events, trees (+ keys, discovery: keys-v2; abi, sync: onchain;
                                  embedded artifacts: partial-bundled-v2 / download)
      flow/                    ── v2 wallet flows (feature: wallet-v2 = onchain + keys-v2)
```

The `vendor/` module is the only non-arkworks proving glue: `read_zkey` and
`CircomReduction`, copied from [`ark-circom`](https://github.com/arkworks-rs/circom-compat)
v0.5.0 (MIT/Apache-2.0). We vendor them rather than depend on `ark-circom`
because that crate forces `wasmer` into the build for its WASM witness
calculator — the exact dependency circom-witnesscalc lets us avoid.

## Usage

```rust
use privacy_pools::{WithdrawProver, WithdrawVerifier};

// `inputs` is a `WithdrawInputs`, built from your note + Merkle proofs — see
// "Deriving circuit inputs" below, or `build_withdrawal` in the wallet SDK.
let prover = WithdrawProver::bundled()?;          // artifacts embedded in the binary
let proof  = prover.prove(&inputs)?;              // WithdrawInputs -> Groth16 proof
assert!(prover.verify(&proof)?);

// Verify-only needs just the few-KB vkey to *operate*. Note: the `bundled`
// feature still embeds every artifact — to drop the 17 MB zkey from a
// verify-only binary, build without `bundled` and use
// `WithdrawVerifier::from_vkey_json` / `from_dir`.
assert!(WithdrawVerifier::bundled()?.verify(&proof)?);

// on-chain / snarkjs interop:
let calldata = proof.to_solidity_calldata();      // matches snarkjs exportSolidityCallData
let json     = proof.to_snarkjs_json();           // proof.json form
```

`CommitmentProver` / `CommitmentVerifier` work the same way.

### Deriving circuit inputs

The crate also derives the inputs the circuits expect — so you can go from raw
protocol data to a proof without a separate SDK:

```rust
use privacy_pools::{scope, label, Address, Commitment, LeanImt, Withdrawal, Field};

// commitments / nullifier hashes (circomlib-compatible Poseidon)
let lbl  = label(scope(pool, chain_id, asset), nonce);
let note = Commitment::new(value, lbl, nullifier, secret);
let leaf = note.hash()?;

// LeanIMT membership proofs in the exact shape WithdrawInputs wants
let state = LeanImt::from_leaves(&all_commitments)?;
let proof = state.generate_proof(my_index)?;   // -> { index, siblings, .. }
let siblings = proof.padded_siblings()?;        // padded to MAX_TREE_DEPTH

// withdrawal context (keccak256(abi.encode(Withdrawal, scope)) % p)
let context = Withdrawal::new(processooor, data).context(scope(pool, chain_id, asset));
```

`tests/end_to_end.rs` builds a complete `WithdrawInputs` from scratch with these
helpers and proves+verifies it against the circuit. All helpers are validated
against upstream vectors: Poseidon/commitments vs the `commitment` circuit's
outputs, LeanIMT roots vs the `withdraw` circuit's state/ASP roots, and
`context` vs the SDK's `calculateContext` test vector.

### Features

- `bundled` *(default)* — embed artifacts via `include_bytes!`. With it off,
  load them at runtime: `WithdrawProver::from_dir("…/artifacts")`.
- `partial-bundled-v2` — embed the Privacy Pools v2 graph + vkey of all 27
  circuits and the zkeys of deposit, ragequit and transact_1x1 (withdraw from
  one note). The other 24 zkeys install into a `v2::CircuitStore` directory on
  request.
- `keys-v2` — `v2::Keys`: the v2 nullifying, revocable and X25519 viewing keys
  from one EIP-712 wallet signature, and note encryption / discovery
  (`seal`, `open`, `discover`), byte-compatible with the official SDK (pulls
  `hkdf`, `curve25519-dalek` and `chacha20poly1305`).
- `download` — `v2::CircuitStore::download`: fetch missing v2 zkeys from GitHub
  (blocking ureq + rustls, with progress and cancellation). Implies
  `partial-bundled-v2`.
- `parallel` *(default)* — multi-threaded proving (rayon).
- `account` — HD key derivation (`Account`), byte-compatible with the 0xbow SDK.
- `onchain` — alloy ABI bindings, calldata builders, and the async `Syncer`
  (pulls `alloy`, pinned to 2.0.1); with v2, `v2::abi` and `v2::Syncer`.
- `wallet` — the full wallet SDK = `account` + `onchain`.
- `wallet-v2` — the v2 wallet flows, `v2::flow` = `onchain` + `keys-v2`:
  registration, deposit, withdraw / transfer (direct or relayed), ragequit,
  note status, relayer and ASP checks (see [Flows](#flows-wallet-v2)). It
  embeds no artifacts: add `partial-bundled-v2` for the graphs and the three
  bundled zkeys, or `download` (which implies it) to also fetch the other 24.

**Bundle size:** with `bundled` on, the embedded artifacts add **~18.7 MB** to
your binary — almost all of it `withdraw.zkey` (17 MB, the withdraw proving key);
the commitment circuit adds ~0.9 MB and the vkeys are a few KB each.
`partial-bundled-v2` adds another **~76 MB**: 24 MB for the three zkeys
(transact_1x1 is 17 MB, ragequit 6 MB, deposit 1.2 MB) and 52 MB for all 27
graphs. The remaining 24 zkeys are **~984 MB** downloaded on request. Local
*proving* needs the zkeys; verify-only or size-sensitive builds can turn
`bundled` off and load artifacts at runtime with `from_dir` / `from_vkey_json`.

## Wallet SDK (`wallet` feature)

The crate is a plug-and-play wallet SDK: HD accounts, chain sync over **your**
alloy provider, note recovery, and one-call withdrawal assembly. It does **no
network I/O on its own** — you drive the provider (so every 3rd-party request is
user-triggered), proving stays synchronous (wrap it in your async runtime / an
`iced::Task`), and there is no wasmer. `alloy` is re-exported as
`privacy_pools::alloy` so your wallet and the SDK share one alloy instance.

```rust
use privacy_pools::{Account, Syncer, recover_accounts, build_withdrawal, Destination,
                    WithdrawProver, relay_calldata, native_deposit};
use privacy_pools::alloy::primitives::U256;

// 1. HD account — same derivation as 0xbow's client, so notes are interoperable.
let account = Account::from_mnemonic(seed_phrase)?;

// 2. Deposit: precommitment + calldata (send the tx with value = amount).
let (precommitment, calldata) = native_deposit(&account, scope, next_index)?;

// 3. Sync + recover — the SDK drives YOUR (helios-backed) provider on demand.
let syncer = Syncer::new(pool, entrypoint);
let logs = syncer.scan_pool(&provider, deploy_block, None).await?;   // chunked eth_getLogs
let accounts = recover_accounts(&account, scope, &logs, 10)?;        // gap-limit recovery
let acct = &accounts[0];
let note = acct.spendable().expect("a spendable note");

// 4. Trust anchor: rebuild the trees from (untrusted) logs, then verify the
//    roots against helios-verified eth_call. A forged log set can't pass.
let state_tree = logs.state_tree()?;
let state_proof = state_tree.generate_proof(logs.leaf_index(note.hash()?).unwrap())?;
assert!(syncer.verify_state_root(&provider, state_proof.root).await?);
// asp_proof: a LeanImt membership proof of `note.label` in the ASP leaf set you
// fetched (e.g. via IPFS from the latest RootUpdated CID — a manual trigger):
assert!(syncer.verify_asp_root(&provider, asp_proof.root).await?);

// 5. Assemble → prove (off the UI thread) → submit.
let dest = Destination::Relayed { entrypoint, recipient, fee_recipient,
                                  relay_fee_bps: U256::from(250) };
let plan = build_withdrawal(&account, scope, note, acct.children.len() as u64,
                            U256::from(amount), &state_proof, &asp_proof, &dest)?;
let proof = WithdrawProver::bundled()?.prove(&plan.inputs)?;
let calldata = relay_calldata(&plan.withdrawal, &proof, scope)?;     // submit via your provider
// persist `plan.new_note` as the change note.
```

(Pseudo-code: the chain calls are `async`, and `pool` / `entrypoint` / `provider`
/ `asp_proof` etc. come from your wallet — see `validation/anvil-lifecycle/` for a
runnable end-to-end version.)

**Why the SDK drives the scan over your provider** (rather than taking pre-fetched
logs): it mirrors both the 0xbow SDK and the EF Kohaku wallet, which own the
chunked-`getLogs` loop behind a provider seam. Helios cannot serve trustless logs
at scale (`eth_getLogs` is capped to ~8k recent blocks), so the model — also
Kohaku's — is to rebuild the trees from cheap untrusted logs and then verify the
*roots* against helios-verifiable `eth_call`s (`verify_state_root` walks the
pool's 64-slot root ring buffer; `verify_asp_root` checks `Entrypoint.latestRoot()`).

Building blocks if you want more control: `Account::{deposit_secrets,
withdrawal_secrets, deposit_precommitment}`; `Syncer::{scan_pool,
current_state_root, current_tree_depth, latest_asp_root}`; `PoolLogs::{state_tree,
leaf_index}`; `PoolAccount::spendable`; `erc20_deposit`; `Destination::Direct`;
`ragequit_inputs` (+ `CommitmentProver` → `ragequit_calldata`). The raw ABI lives
in `privacy_pools::{IPrivacyPool, IEntrypoint}` and the calldata/struct helpers
(`withdraw_calldata`, `withdraw_proof`, `relay_data`, …).

## Regenerating artifacts

```
cargo xtask pull-circuits          # pulls pinned sources, builds graphs, stages keys
cargo xtask pull-circuits --force  # ignore the cached manifest and rebuild
```

The task pins **privacy-pools-core `v1.2.1`** and **circomlib `v2.0.5`**, builds
the witnesscalc graphs with `build-circuit` (from circom-witnesscalc `v0.3.0`)
at **`--O1`** to match the optimization level the committed zkeys were compiled
with, and writes `artifacts/manifest.json` (provenance + sha256 + public-signal
order). First run builds `build-circuit` from git (compiles the iden3 circom
frontend; needs `protoc`); set `$BUILD_CIRCUIT` to reuse an existing binary.

To track a new upstream release, bump `PP_CORE_REF` in
[`xtask/src/pull_circuits.rs`](xtask/src/pull_circuits.rs) and re-run. The zkeys
must match whatever on-chain Groth16 verifier you target.

### Privacy Pools v2

```
cargo xtask pull-circuits-v2          # graphs + vkeys for all 27, zkeys for the bundled 5
cargo xtask pull-circuits-v2 --force  # rebuild
```

This pins **privacy-pools-v2-monorepo `v1.0.2`**, circomlib `v2.0.5` and zk-kit
`binary-merkle-root.circom` `v2.0.0`. It compiles upstream's committed circomkit
`main` files with the same `build-circuit --O1`, which resolves to circom 2.2.3,
the compiler version the v2 circuits target. It stages the graph and the
**ppv2-ceremony** vkey of every circuit, plus the zkeys `partial-bundled-v2`
embeds, into `artifacts/v2/`. The zkeys are git-lfs objects, fetched through
the GitHub LFS batch API with `curl`, so git-lfs isn't needed. Each one has to
match the sha256 that
[`xtask/src/pull_circuits_v2.rs`](xtask/src/pull_circuits_v2.rs) pins from
upstream `CEREMONY.md`.

`artifacts/v2/manifest.json` is the catalog every build embeds. It lists the
sha256, size and GitHub URL at the pinned commit for all 27 zkeys.
`v2::CircuitStore` serves embedded artifacts first, then files installed in its
directory, checking sizes and sha256 on load:

```rust
use privacy_pools::v2::{Circuit, CircuitInputs, CircuitStore, TransactInputs};
use std::ops::ControlFlow;

let store = CircuitStore::new(app_data_dir.join("circuits"));
let inputs = TransactInputs::from_trees(&spent, outputs, amount_out, context,
    keys.nullifying_key(), keys.revocable_key(), &state_tree, &keystore_tree, &asp_tree)?;
let needed = inputs.circuit();                       // e.g. transact_3x2
let missing = store.missing([needed])?;              // empty for the bundled three
if !missing.is_empty() {
    let bytes: u64 = missing.iter().map(|s| s.bytes).sum();
    // wallet: "This needs a one-time {bytes} download", then on confirm (off the UI thread):
    store.download(Circuit::all(), |p| {             // all at once; see the privacy note
        report(p.done, p.total);
        ControlFlow::Continue(())                    // Break(()) cancels
    })?;
}
let proof = store.prove(&inputs)?;                   // validated first
// proof.public_signals == inputs.public_signals()? (nullifiers, commitments, roots, …)
```

**Privacy:** the transact shape is public on-chain, so downloading one
`transact_NxM` right before using it links your IP to that transaction. Prefer
downloading every missing zkey at once, well ahead of use. Bring your own
`ureq::Agent` (e.g. a Tor connector) with `download_with`, or your own HTTP
client with `install_from_reader`.

`tests/v2_proving.rs` proves deposit, ragequit and transact_1x1 from
first-principles v2 note math and verifies them against the ceremony
`groth16_vkey.json`. That is the check that our graphs' wire layout matches the
ceremony keys. Its ignored test downloads the other 24 zkeys from GitHub and
proves every `transact_NxM`, plus a 2x2 private transfer
(`just test-v2-download`).

The rest of the v2 surface, all byte-compatible with
`@0xbow/privacy-pools-v2-sdk@1.0.2`:

- **Keys** (`keys-v2`): `Keys::from_signature(sig, signer, n)` from a signature
  over `secret_derivation_digest(signer)` — the sample-app SecretDerivation
  EIP-712 payload (`secret_derivation_typed_data` for injected wallets). No
  mnemonic. Sign with an RFC 6979 signer, or persist the signature.
- **Notes**: `Note::deposit`, `OutputNote`, and the `note::` leaf hashes
  (commitment / nullifier leaves of the state tree, keystore and ASP leaves).
  v2 note secrets are random: `secret_from_entropy(&[u8; 48])`.
- **Binding**: `deposit_context` / `transact_context` over the exact
  `NoteData` / `TransactParams` sent on-chain (reduced mod p), and
  `payout_routing_data` for relayed withdrawals; `SetAuthPolicy::digest` for
  relayed keystore registration.
- **Inputs**: `DepositInputs`, `RagequitInputs`, `TransactInputs` validate
  everything the circuit constrains (Merkle proofs, depths, value conservation,
  labels, `tokenIdOut`, duplicate notes) before proving, and give the expected
  `public_signals()`.
- **Contracts** (`onchain`): `v2::abi` binds `PoolVault`, `Entrypoint`,
  `Keystore`, `ASPRegistry` and `PrivacyPoolRelay`, with calldata builders for
  deposit, transact, relay, ragequit and the keystore calls. Sepolia v9
  predates `Keystore.setAuthPolicyWithSig`, and its verifiers use
  pre-ceremony keys, not the ceremony keys this crate proves with.
- **Sync** (`onchain`): `v2::Syncer::scan` reads every v2 event into
  `ChainLogs`; `state_tree()` / `keystore_tree()` rebuild both LeanIMTs
  checking every event root; `verify_trees` anchors the final roots on-chain;
  `state_activity(&tree)` ties each deposit, transact and ragequit to the
  leaves it inserted. Logs may come from any source: take the head from, and
  verify through, a trusted (helios) provider, and an invented note, a hidden
  spend or a forged timestamp fails instead of reaching the wallet. A chunk
  the provider caps by range or result size is split in half. A provider
  that is rate-limiting or out of quota (`v2::is_throttled`) fails the scan at
  once, because splitting would only multiply the refused requests. For
  retries in the provider, `v2::ThrottleRetryPolicy` (for alloy's
  `RetryBackoffLayer`) retries only rate limits. Alloy's default policy also
  retries Infura's result cap, which only a split fixes.
- **Discovery** (`keys-v2`): `seal` / `open` the note ciphertexts (X25519 +
  XChaCha20-Poly1305 + RLP), `discover` an account's notes by trial decryption
  over the anchored activity, and `asp_ciphertext` for deposits.
- **Flows** (`wallet-v2`): `v2::flow` puts all of the above together into
  wallet operations; see the next section.

### Flows (`wallet-v2`)

`v2::flow` is what the Kao wallet runs on top of the v2 building blocks:
registration, deposit, withdraw and transfer (self-submitted or relayed) and
ragequit, plus the note bookkeeping between them. Like the v1 wallet SDK, it
does no network I/O of its own. Every flow function is pure and synchronous:
it takes randomness (OS-RNG bytes) and the time as arguments and returns
`TxRequest`s or relayer request bodies. The only async code is a handful of
`Syncer` methods, which read the chain through the wallet's provider (use the
verifying, helios-backed one). ASP data, relayer quotes, zkey downloads,
signing and broadcasting stay with the wallet, each on a user action.

| module | what it does |
|---|---|
| `account` | Keystore registration (`setAuthPolicy`, then `setViewingKey` after its receipt), registration status from the verified keystore tree, revocable-key rotation, the viewing key |
| `asp` | Association-set leaves: strict parsing, rebuilt and compared with the on-chain `latestASPRoot`, label membership and proofs; the IPFS CID path |
| `notes` | Per-note `NoteRecord`s: status (the SDK's strings), spendability, balances, reorg rewind |
| `transact` | Withdraw and transfer: input selection, the SDK's `N x M` output plan, note ciphertexts, routing, the witness, and the receipt check |
| `deposit` | Native and ERC-20 deposits: vetting fee on top, approvals, a cost refresh right before signing, the receipt match |
| `ragequit` | Public exit of a note to its owner (works while the pool is paused) |
| `relayer` | Relayer onboarding, wire types, quote validation, relay bodies and the `Relayed` receipt check |
| `gates` | Checks before proving or sending (pause, verifier keys, installed zkeys, root freshness, moved contracts) and revert decoding |
| `journal` | Pending operations persisted before broadcast, reconciled against verified scans |

What is visible on-chain or to the infrastructure matches
`@0xbow/privacy-pools-v2-sdk@1.0.2` for the notes being spent: their order,
the `N x M` shape, output order and values, note ciphertext sizes and hints,
routing data, and relayer request bodies byte for byte. Which notes to spend
is Kao's own policy (`select_inputs`; the SDK leaves that to the caller), and
it prefers the shapes SDK users produce. Where the SDK is unsafe, Kao is
stricter, and each item's rustdoc lists how:

- **Fee caps.** Every relayed quote is checked against the user's fee ceiling.
  For a relayed transfer the cap is a mandatory argument
  (`validate_transfer_quote`): its fee is paid to the relayer's EOA as
  `amountOut`, and nothing on-chain bounds it. Withdrawals are also capped by
  the asset's `maxRelayFee`.
- **Relay allowlist and code-hash pin.** The withdraw processor must be an
  allowlisted `PrivacyPoolRelay` (`relayer_info`, which every quote and body
  check requires). At onboarding the wallet also calls `check_relay_contract`,
  a separate chain read, to confirm its `POOL()` / `ENTRYPOINT()` are the
  deployment's and its runtime code hash is pinned (`SEPOLIA_RELAYS` /
  `SEPOLIA_RELAY_CODE_HASHES`). The SDK binds whatever processor it is
  configured with.
- **Reproducible signature before registration.** Registration is write-once
  per address, and the keys come from the SecretDerivation signature.
  `check_signature_reproducible` requires two byte-identical signatures that
  recover to the account, so a signer that randomizes its nonce cannot
  register keys it could never derive again.
- **Typed refusals.** Whatever could only revert or leak is refused before a
  proof or a transaction exists, as a `FlowError` that names the remedy
  (`NeedsConsolidation`, `LabelNotApproved`, `StaleKeyIndex`,
  `AspRootStale`, `ZkeyMissing`, `VerifierKeyMismatch`, …). Reverts that
  happen anyway decode to the same remedies (`gates::decode_revert`,
  `Revert::flow_error`).
- **Status from verified facts.** Registration is judged from the verified
  keystore tree, plus a verified `nullifyingKeys(owner)` read to settle
  "unregistered" before registering. The SDK takes `nullifyingKeys(owner) != 0`
  alone, so it
  reports another key family's registration as "registered". Note status and
  spendability are computed from the anchored state activity, the
  root-verified association set and finality. Receipts, relayer answers and
  revert data tell the journal *when* to reconcile, never *what* happened.

**Sepolia v9 refuses every proof-bearing flow.** None of its 27 verifiers
embeds the ceremony keys this crate proves with (they use pre-ceremony keys).
`Syncer::verifier_accepts_bundled_keys` (in `v2::flow::gates`) is `false` for
every circuit there, so the `Syncer::check_verifier` gate refuses each
deposit, transact and ragequit with `FlowError::VerifierKeyMismatch` before a
proof is built. The proof-bearing flows run only on a ceremony-key deployment,
such as the local anvil harness in `validation/anvil-lifecycle-v2`. That
harness also runs them on a fork of Sepolia v9 whose verifiers alone are
swapped for ceremony-key code, so the rest of the live deployment accepts the
crate's proofs and transactions.

Only deposit, ragequit and transact_1x1 are bundled. A withdrawal from a
single note fits transact_1x1, but every transfer creates a change note and a
recipient note, so it needs at least transact_1x2, which is not bundled.
Merges and spends of several notes need downloaded zkeys too.
`gates::require_zkey` refuses a missing shape with `FlowError::ZkeyMissing`.
Download the zkeys well ahead of use, all at once (see the privacy note above).

Payment requests live in `v2::flow::payment`: `generate` makes one (persist
the record before sharing `request.to_json()`), `PaymentRequest::parse` reads
a shared one for paying (`check_payable`, `recipient_slots`, `delivery`), and
`discover_payments` finds the notes that pay the wallet's own requests, with
`apply_payments` and `retire_expired` keeping the SDK's bookkeeping.

`v2::flow::export` reads and writes the SDK's account export (notes, sync
cursor, payment requests), cleartext or sealed under a passphrase (scrypt +
XChaCha20-Poly1305, the SDK's `SealedEnvelope`), and takes in a note received
out of band. An import is a list of claims: `export::admit` turns a note into
a record only once its commitment is in the verified state tree, and its
status is recomputed, not read from the file. Sealed envelopes are bound to
the associated data the published SDK 1.0.2 actually uses
(`ppv2-at-rest-envelope|vundefined`, a bundling slip: its source says `|v1`);
both forms open.

`v2::flow::batch` withdraws a token's whole balance in one
`PrivacyPoolRelay.relayBatch` (up to 10 transacts of 5 notes, paid out as one
transfer): the SDK's note partition and per-item fee split, the batch quote
guard, the relay body, the self-submitted transaction (no relayer, no fee)
and the `RelayedBatch` receipt check. The fee terms are the relayer's own
word, so the user's fee ceiling is mandatory here.

`v2::flow::registration` registers and withdraws in one relayed transaction
(`registerAndRelay`), for an account that holds notes but has no gas to
register: the EIP-712 authorization to sign, the keystore tree as it will be
once the account's leaf is appended (the proof is made against that predicted
root), and the relay body. It needs a Keystore with `setAuthPolicyWithSig`,
which Sepolia v9's does not have.

`v2::flow::stealth` withdraws to an ERC-5564 stealth address
(`relayAndAnnounce`): the address derived from the recipient's meta-address
(scheme 1, secp256k1 with a view tag), the announcement the relay publishes
in the same transaction, the relay body and the receipt check. Sender side
only: scanning for incoming stealth payments and deriving their private keys
need the recipient wallet's secp256k1 keys, which this crate never holds. The
SDK's FluidKey scheme is not implemented.

### Not implemented

Compared with `@0xbow/privacy-pools-v2-sdk@1.0.2` (core and EVM packages).
None of these is needed to deposit, hold, transfer, withdraw or exit.

Product extensions of the SDK, all absent:

- **Swaps.** Withdraw-and-swap (`PoolSessionWithdrawAndSwap`: withdraw one
  token, receive another through a DEX aggregator) and swap-and-deposit
  (`PoolSessionSwapDeposit`), with the swap quote types and the relayer's
  `/swap` routes.
- **Reshield.** Withdraw, swap and deposit back into the pool in one relayed
  transaction (`PoolSessionReshield`), its cross-chain form, the
  reshield-and-transfer forms (the new note belongs to someone else) and the
  relayer's dust rescue. Needs swaps first.
- **Yield.** Deposits into and withdrawals from the yield-share token
  (`PoolSessionYieldDeposit` / `YieldWithdraw` / `YieldEarned`). The SDK's own
  list of yield deployments is empty.
- **Points.** The ASP's points API (`IPointsDataProvider`).

Parts of flows that are otherwise implemented:

- **Receiving at a stealth address.** `flow::stealth` is the sender side.
  Scanning announcements, deriving the stealth private key, and the
  stealth-owned deposit payload the dust rescue uses are not implemented:
  they work on the recipient wallet's secp256k1 keys, which this crate never
  holds.
- **The FluidKey stealth scheme** (`0xfffe`); only ERC-5564 scheme 1 is here.
- **A gas top-up in a batch withdrawal.** The request never asks for one (the
  SDK hardcodes that too) and a quote carrying one is refused.
- **Display quotes** (`commit: false`). Every quote request commits; see
  `flow::relayer`.
- **Deposit-for with an out-of-band secret.** `deposit` announces the note to
  the recipient's registered viewing key and refuses an unregistered
  recipient; the SDK's `allowOutOfBandFallback` is not offered.
- **Standalone relayed registration.** The relayer has no such route (the
  SDK's method throws); registration is relayed only together with a
  withdrawal (`flow::registration`).
- **Self-submitted `registerAndRelay` / `relayAndAnnounce`.** Only the
  relayer bodies are built; `relayBatch` is the one relay entry point with a
  transaction builder besides `relay`.
- **Chains other than EVM.** The SDK is generic over the chain type; this
  crate is EVM only.

By design, not gaps: this crate makes no network requests for a flow (the
wallet sends relayer and ASP requests, signs and broadcasts), keeps no
storage of its own, and does not select a relayer.

Validated only against SDK vectors, not yet on a chain: `flow::batch`,
`flow::registration` and `flow::stealth` are not part of the anvil lifecycle
(`validation/anvil-lifecycle-v2`), and `flow::payment` / `flow::export` have
no on-chain part beyond what `transact` already covers there. The one live
check among them is a Sepolia `relayBatch` receipt.

## Validation

Beyond the in-crate tests, `validation/` cross-checks against the canonical
reference implementations:

- **`validation/differential/`** — random inputs through both the Rust helpers
  and the real `@0xbow/privacy-pools-core-sdk` (+ `@zk-kit/lean-imt`,
  `maci-crypto`, `viem`); HD key derivation (master keys + deposit/change
  secrets), Poseidon, commitments, `scope`/`label`/`context`, and LeanIMT
  roots/proofs all match (0 mismatches over thousands of cases).
- **`validation/differential-v2/`** — the v2 module vs the official
  `@0xbow/privacy-pools-v2-sdk@1.0.2` (+ viem for EIP-712): keys from random and
  real wallet signatures, both EIP-712 digests, all note/leaf hashes, contexts,
  and the full deposit / ragequit / transact witness JSON for every NxM shape
  (0 mismatches over ~155k ops; `just differential-v2`).
- **`validation/differential-v2/flow-vectors/`** — generators that run the
  real v2 SDK's flow code (registration, deposit, ragequit, the transact
  planner and sealed note data, relayer wire and quote guards, ASP parsing,
  note statuses) with pinned randomness and fake I/O, writing the vectors the
  `tests/v2_flow_*.rs` suites check `v2::flow` against
  (`tests/fixtures/v2/flow/`). One more, `gates_rpc_probes.ts`, records
  read-only Sepolia v9 calls and reverts for the gates and journal tests.
- **`validation/sepolia-sync/`** — a read-only run of the v2 sync stack and
  `v2::flow` against the live Sepolia v9 deployment (`just sepolia-sync`).
  - **Sync stack:**
    - full and incremental scans;
    - both trees rebuilt and anchored on-chain, with every pool operation
      anchored to its leaves;
    - samples against `commitments()` / `spentNullifiers()`;
    - the discovery attacks that anchoring stops.
  - **Flow layer:** each crate answer is compared with an independent read:
    - the gates, each with an `eth_call` state-override positive control;
    - foreign-key detection on real registrations;
    - the live association set verified against its root;
    - the deposit, spend and relay receipt matchers;
    - revert decoding;
    - note statuses;
    - byte-exact re-encoding of live calldata.
  - **Read-only:** the transport refuses any JSON-RPC method that is not a
    read.
- **`validation/anvil/`** — a Rust-generated proof is verified by the actual
  snarkjs `WithdrawalVerifier.sol` on a local anvil node: valid → `true`,
  tampered → `false`. So the proof + Solidity calldata are on-chain compatible.
- **`validation/anvil-lifecycle/`** — the **full wallet flow** against the whole
  deployed suite (Poseidon libs + verifiers + `Entrypoint` proxy + native pool):
  deposit → async `Syncer` recovery → on-chain root verification → relayed
  withdrawal (`Entrypoint.relay`) → ragequit (`Pool.ragequit`), all accepted by
  the real contracts (`just lifecycle`).
- **`validation/anvil-lifecycle-v2/`** — the v2 stack (monorepo v1.0.2) on a
  local anvil, with the 27 verifiers rendered from this crate's ceremony vkeys:
  the only place its v2 proofs are accepted on-chain today. Tier 0 calls the
  bare verifiers with crate proofs, valid and tampered (`just tier0-v2`).
  Tier 1 deploys the whole suite and runs a lifecycle built from the v2
  building blocks, then the `v2::flow` scenarios through the public flow API
  only: registration, ETH and ERC-20 deposits, ASP statuses, gates, direct and
  relayed withdrawals, relayed and self-submitted transfers, rotation,
  ragequit while paused, journal reconciliation, reorg recovery, consolidation
  (`just lifecycle-v2`; offline harness tests: `just test-lifecycle-v2`).
  The **Sepolia fork** (`just fork-lifecycle-v2`) runs the same flows against
  the real Sepolia v9 contracts and state on an anvil fork. Only the 27
  verifiers' code is swapped for the ceremony verifiers. The fork's
  registration, deposits, scan of the real trees, ASP publication, relayed
  withdrawal through the live relay, transfer, rotation and ragequit all pass.
  A closing audit checks that every value the run read equals Sepolia's,
  except the cheats the harness recorded. Sepolia itself is only read.

See [validation/README.md](validation/README.md).

## Reuse across protocols

The engine modules carry no Privacy Pools knowledge — they prove/verify any
circom Groth16/BN254 circuit given `(graph, zkey, vkey)` bytes. When a second
protocol (Railgun, Tornado, …) needs them, lift `field/witness/proof/prover/
verifier/vendor` into a shared `circom-groth16` crate and the `xtask` pipeline
into a config-driven library; each protocol crate then contributes only its
typed inputs, circuit metadata, and bundled artifacts. The witness step is a
`WitnessGenerator` trait, so a legacy circom-1 protocol can swap in a `.wasm`
backend (e.g. `wasmi`) without touching proving.
