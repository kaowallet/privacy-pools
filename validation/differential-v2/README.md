# Differential fuzz: Rust `v2` vs `@0xbow/privacy-pools-v2-sdk`

Runs the same randomized operations through the official TypeScript SDK
(`@0xbow/privacy-pools-v2-sdk@1.0.2`, with viem 2.45.3 for EIP-712) and through
the Rust `privacy_pools::v2` module, and compares the two results as exact strings.

```sh
bun install
bun run differential.ts            # 150 iterations, random seed
bun run differential.ts 30 12345   # 30 iterations, replay seed 12345
```

`differential.ts` generates the ops and computes their reference outputs from the SDK.
It writes them to `cases.json`, then runs this from the repo root:

```sh
cargo run -q --release --features keys-v2 --example differential_v2 -- cases.json
```

It compares the Rust `{"out": [...]}` output line by line. On a mismatch it does three things:

- prints up to 10 mismatches (for a witness, the first JSON path that differs);
- exits with status 1;
- keeps `cases.json` for repro.

A clean run deletes `cases.json`. Every run prints its seed, so any run can be replayed exactly.

| Kind | SDK / viem reference | Rust |
|---|---|---|
| `keys` (valid, invalid, real) | `CryptoService.deriveKeysFromSignature` at two rotation indices, plus `H(nk)`, `authDigest`, keystore leaf | `Keys::from_signature`, `with_revocable_key_index` |
| `addressHash`, `sdDigest`, `sdTypedData` | sample-app SecretDerivation payload, `hashTypedData`, canonical JSON | `address_hash`, `secret_derivation_digest`, `secret_derivation_typed_data` |
| `setAuthPolicy` | `buildSetAuthPolicyTypedData` + `hashTypedData` | `SetAuthPolicy::digest` |
| note math | `NoteComputationService`, `WitnessPreparationService` private hashes, nullifier-leaf tag via `PoseidonHashService` | `v2::note::*`, `Note::deposit`, `OutputNote::commitment`, `secret_from_entropy` |
| context | `EvmContextHashService` (reduced mod p), `EvmPayoutRoutingCodec` | `deposit_context`, `transact_context`, `payout_routing_data` |
| `binaryMerkleRoot` | `MerkleService.generateMerkleProof` root | `binary_merkle_root` over the SDK's index and siblings |
| witnesses | `build{Deposit,Ragequit,Transact}Witness`, normalized to decimal mod p, plus SDK nullifiers, commitments and roots | `{Deposit,Ragequit,Transact}Inputs` `to_input_value`, `public_signals`, `validate` |

Key properties of the input distribution:

- **Edge values.** Field elements include 0, 1 and p-1. Addresses include zero, all-`ff` and the native-asset address `0xEeee…`, in lowercase or checksummed. u128 values include 0 and 2^128-1.
- **Lengths and tree sizes.** Byte lengths straddle 32-byte boundaries. Tree sizes straddle LeanIMT depth boundaries: 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, and up to 257.
- **Tree layout.** Target leaves sit at random positions, sometimes followed by a later duplicate. Filler leaves are sometimes spelled non-canonically.
- **Keystore registration.** Some transacts go through the SDK's `pendingKeystoreRegistration` path.
- **Transact shapes.** Every `transact_NxM` shape (1..5 × 1..5) is covered. Shapes the SDK's output planning can produce use that planning. The other shapes use a split of the outputs that the circuit still accepts.

## Intentional differences

The harness compares `validate()` too. On two inputs Rust is deliberately stricter
than the SDK's `WitnessPreparationService.buildTransactWitness`, which builds any
witness it is given:

- spending the same note twice is rejected (the SDK's `TransactOrchestrator`
  rejects a duplicate input commitment before building the witness);
- two identical output commitments are rejected (`PoolVault` reverts with
  `CommitmentAlreadyUsed` on the second).

The circuit accepts both, so a proof would be made and then rejected
on-chain. The harness expects Rust's error message for those cases.
