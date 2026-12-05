// Differential fuzz: the Rust `privacy_pools::v2` module vs the official
// @0xbow/privacy-pools-v2-sdk@1.0.2 (+ viem 2.45.3 for EIP-712 / signing).
//
//   bun install && bun run differential.ts [iterations=150] [seed]
//
// The TS side generates ops plus their reference outputs, writes cases.json,
// runs `cargo run -q --release --features keys-v2 --example differential_v2 --
// cases.json` from the repo root and compares the Rust `{out: [...]}` line by
// line as exact strings. Exits non-zero on any mismatch (cases.json is kept
// then, for repro; the seed is printed so a run can be replayed exactly).
//
// Op kinds (Rust side: crates/privacy-pools/examples/differential_v2.rs):
//   keys / addressHash / sdDigest / sdTypedData / setAuthPolicy
//       CryptoService.deriveKeysFromSignature (random valid + invalid sigs, and
//       real viem signatures over the sample-app SecretDerivation payload),
//       viem hashTypedData over that payload and over buildSetAuthPolicyTypedData.
//   secretFromEntropy / noteAddressHash / precommitment / depositLabel /
//   commitment / nullifierHash / nullifyingKeyHash / authDigest / keystoreLeaf /
//   commitmentLeaf / nullifierLeaf / aspLeaf / outputCommitment / noteDeposit
//       NoteComputationService + WitnessPreparationService (private methods via
//       `as any`) + PoseidonHashService.
//   emptyDepositContext / depositContext / transactContext / payoutRouting
//       EvmContextHashService (reduced mod p) and EvmPayoutRoutingCodec.
//   binaryMerkleRoot
//       MerkleService.generateMerkleProof: Rust recomputes the root from the
//       SDK's (leaf, compressed index, siblings).
//   depositWitness / ragequitWitness / transactWitness
//       WitnessPreparationService.build*Witness vs DepositInputs /
//       RagequitInputs::from_trees / TransactInputs::from_trees: both sides are
//       normalised to {signal: decimal mod p | nested arrays}, plus the public
//       signals (SDK nullifiers / commitments / roots) and validate() == ok.
//
// The input distribution is adversarial: ~1/4 of field inputs are boundary
// values (0, 1, p-1, ...), addresses include zero / all-ff / the 0xEeee native
// asset (lowercase and checksummed), u128 values include 0 and 2^128-1, byte
// strings straddle 32-byte boundaries, trees straddle LeanIMT depth boundaries
// (1,2,3,4,7,8,9,15,16,17,31,32,33,...), targets land at any position with
// occasional later duplicates (first occurrence wins), filler leaves are
// sometimes non-canonically spelled for the SDK, ~15% of transacts use the
// SDK's pendingKeystoreRegistration path (possibly over an empty keystore),
// and every transact NxM shape 1..5 x 1..5 is cycled through (SDK output
// planning where it can produce the shape, otherwise a free but circuit-valid
// output split).
import { existsSync, readFileSync, unlinkSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join, resolve } from "path";
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import {
  decodeFunctionData, encodeAbiParameters, encodeFunctionData, getAddress, hashTypedData, keccak256, parseAbi,
  toBytes, toFunctionSelector, toHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const REPO = resolve(import.meta.dir, "../..");
const CASES = join(import.meta.dir, "cases.json");
const ITERATIONS = Number(process.argv[2] ?? 150);
const SEED = process.argv[3] !== undefined ? Number(process.argv[3]) >>> 0 : (Math.random() * 2 ** 32) >>> 0;

// --- SDK symbols (≈226 .d.ts names are undefined at runtime: check each) ---------
const NEEDED = [
  "CryptoService", "PoseidonHashService", "NoteComputationService", "MerkleService",
  "WitnessPreparationService", "EvmContextHashService", "EvmPayoutRoutingCodec",
  "buildSetAuthPolicyTypedData", "bigintToHex", "APP_IDENTIFIER", "COMMITMENT_LEAF_TAG",
  "BN254_SCALAR_MODULUS", "NoteStatus", "EMPTY_NOTE_DATA", "EMPTY_ADDRESS", "NATIVE_ASSET_ADDRESS",
  "STATE_MAX_DEPTH", "KEYSTORE_MAX_DEPTH", "ASSOCIATION_SET_MAX_DEPTH", "MAX_INPUTS", "MAX_OUTPUTS",
  "AUTH_TYPE_DIRECT_KEY",
  // stage 3
  "EvmPoolVaultChainAdapter", "EvmEntrypointChainAdapter", "EvmKeystoreChainAdapter", "EvmRelayBatchCodec",
  "ProofService", "TransactOrchestrator", "PoolSessionDeposit", "EvmAddressEqualityComparator", "utils",
  "PP_RELAY_BATCH_ABI", "ENTRYPOINT_DEPOSIT_ABI", "KEYSTORE_WRITE_ABI",
] as const;
const S = SDK as any;
for (const name of NEEDED) {
  if (typeof S[name] === "undefined") throw new Error(`SDK symbol ${name} is undefined at runtime`);
}
const {
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, WitnessPreparationService,
  EvmContextHashService, EvmPayoutRoutingCodec, buildSetAuthPolicyTypedData, bigintToHex, APP_IDENTIFIER,
  COMMITMENT_LEAF_TAG, NoteStatus, EMPTY_NOTE_DATA, EMPTY_ADDRESS, NATIVE_ASSET_ADDRESS,
  EvmPoolVaultChainAdapter, EvmEntrypointChainAdapter, EvmKeystoreChainAdapter, EvmRelayBatchCodec, ProofService,
  TransactOrchestrator, PoolSessionDeposit, EvmAddressEqualityComparator, utils: sdkUtils, PP_RELAY_BATCH_ABI,
  ENTRYPOINT_DEPOSIT_ABI, KEYSTORE_WRITE_ABI,
} = S;
if (typeof sdkUtils.encodeASPCipherText !== "function" || typeof sdkUtils.decodeASPCipherText !== "function") {
  throw new Error("SDK utils.{en,de}codeASPCipherText missing");
}
const P: bigint = S.BN254_SCALAR_MODULUS;

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const merkle = new MerkleService({ hashService: hash });
const wps = new WitnessPreparationService({ noteComputationService: nc, hashService: hash, merkleService: merkle });
const ctxs = new EvmContextHashService();
const codec = new EvmPayoutRoutingCodec();
const wpsAny = wps as any;

// The contract's nullifier-leaf tag (not exported by the SDK): Poseidon over
// utf8 "privacy_pools_nullifier" as a big-endian integer (Constants.sol).
const NULLIFIER_LEAF_TAG: string = hash.hash([toHex("privacy_pools_nullifier")]);
const NULLIFIER_LEAF_TAG_DEC = "1480564842420020354887207755615370381236762558448265256256653429412951563031";
if (BigInt(NULLIFIER_LEAF_TAG).toString() !== NULLIFIER_LEAF_TAG_DEC) throw new Error("NULLIFIER_LEAF_TAG mismatch");
if (hash.hash([toHex("privacy_pools_note")]) !== COMMITMENT_LEAF_TAG) throw new Error("COMMITMENT_LEAF_TAG mismatch");

// --- the sample-app SecretDerivation payload ---------------------------------------
// Verbatim from apps/sample-web/src/secretDerivationPayload.ts (monorepo v1.0.2);
// the SDK ships no builder.
const SECRET_DERIVATION_PURPOSE =
  "This signature is used to deterministically derive application-specific secrets from your master seed. It is not a transaction and will not cost any gas.";
function buildSecretDerivationPayload(signerAddress: string) {
  const addressHash = keccak256(toBytes(signerAddress as `0x${string}`));
  const salt = keccak256(toHex(APP_IDENTIFIER));
  return {
    domain: {
      name: "Standardized Secret Derivation",
      version: "1",
      verifyingContract: "0x0000000000000000000000000000000000000000",
      salt,
    },
    message: { purpose: SECRET_DERIVATION_PURPOSE, addressHash },
    primaryType: "SecretDerivation",
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "verifyingContract", type: "address" },
        { name: "salt", type: "bytes32" },
      ],
      SecretDerivation: [
        { name: "purpose", type: "string" },
        { name: "addressHash", type: "bytes32" },
      ],
    },
  } as const;
}

// --- seeded PRNG (xoshiro128**), so a failing run replays with its seed -----------
let sm = SEED;
const splitmix32 = () => {
  sm = (sm + 0x9e3779b9) >>> 0;
  let z = sm;
  z = Math.imul(z ^ (z >>> 16), 0x85ebca6b);
  z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35);
  return (z ^ (z >>> 16)) >>> 0;
};
let [s0, s1, s2, s3] = [splitmix32(), splitmix32(), splitmix32(), splitmix32()];
const rotl = (x: number, k: number) => ((x << k) | (x >>> (32 - k))) >>> 0;
const next32 = () => {
  const r = Math.imul(rotl(Math.imul(s1, 5) >>> 0, 7), 9) >>> 0;
  const t = (s1 << 9) >>> 0;
  s2 = (s2 ^ s0) >>> 0; s3 = (s3 ^ s1) >>> 0; s1 = (s1 ^ s2) >>> 0; s0 = (s0 ^ s3) >>> 0;
  s2 = (s2 ^ t) >>> 0; s3 = rotl(s3, 11);
  return r;
};
const rand = () => next32() / 2 ** 32;
const randInt = (max: number) => Math.floor(rand() * max);
const pick = <T>(xs: readonly T[]): T => xs[randInt(xs.length)];
const chance = (p: number) => rand() < p;
const range = (n: number) => Array.from({ length: n }, (_, i) => i);
const shuffle = <T>(xs: T[]): T[] => {
  for (let i = xs.length - 1; i > 0; i--) { const j = randInt(i + 1); [xs[i], xs[j]] = [xs[j], xs[i]]; }
  return xs;
};
const rnd = (n: number) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 4) {
    const r = next32();
    for (let j = 0; j < 4 && i + j < n; j++) out[i + j] = (r >>> (8 * j)) & 0xff;
  }
  return out;
};
const hexB = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const randBits = (bits: number) => {
  if (bits <= 0) return 0n;
  return BigInt(hexB(rnd(Math.ceil(bits / 8)))) & ((1n << BigInt(bits)) - 1n);
};
const randBelow = (n: bigint): bigint => {
  if (n <= 1n) return 0n;
  const bits = (n - 1n).toString(2).length;
  for (;;) { const x = randBits(bits); if (x < n) return x; }
};

// --- value formats ------------------------------------------------------------
const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;
const h64 = (x: bigint): string => bigintToHex(x); // canonical 0x + 64 lowercase
const hx = (x: bigint) => "0x" + x.toString(16);
/** A random but valid hex spelling of x for an SDK HexSchema input. */
const spell = (x: bigint) => (chance(0.5) ? h64(x) : hx(x));
/** An SDK hex output (any spelling, possibly unreduced) as a decimal field element. */
const D = (h: string) => (BigInt(h) % P).toString();
const dec = (x: bigint) => x.toString();

// --- adversarial distributions -----------------------------------------------------
const EDGE_FIELDS = [0n, 1n, 2n, P - 1n, P - 2n, (P - 1n) / 2n, 1n << 128n, U128_MAX, 1n << 252n, U64_MAX];
const randField = () => (chance(0.25) ? pick(EDGE_FIELDS) : randBelow(P));
const EDGE_U128 = [0n, 1n, U64_MAX, 1n << 64n, 1n << 127n, U128_MAX];
const randU128 = () => (chance(0.3) ? pick(EDGE_U128) : chance(0.5) ? randBits(64) : randBits(128));
const EDGE_U64 = [0n, 1n, (1n << 32n) - 1n, 1n << 32n, 1n << 63n, U64_MAX];
const randU64 = () =>
  chance(0.3) ? pick(EDGE_U64) : chance(0.5) ? 1_700_000_000n + randBits(26) : randBits(64);
const EDGE_ADDRS = [
  EMPTY_ADDRESS, "0x" + "ff".repeat(20), NATIVE_ASSET_ADDRESS, "0x" + "00".repeat(19) + "01",
  "0x80" + "00".repeat(19),
];
/** Lowercase or EIP-55 checksummed (viem's strict isAddress rejects other mixed case). */
const randAddr = (): string => {
  const a = chance(0.25) ? pick(EDGE_ADDRS) : hexB(rnd(20));
  return chance(0.4) ? getAddress(a) : a.toLowerCase();
};
const SIZE_BOUNDARIES = [1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33];
const randSize = () =>
  chance(0.8) ? pick(SIZE_BOUNDARIES)
    : chance(0.1) ? pick([127, 128, 129, 255, 256, 257])
      : chance(0.5) ? pick([63, 64, 65]) : 1 + randInt(80);
const DATA_LENS = [0, 1, 2, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 164, 196];
const randData = () => hexB(rnd(chance(0.8) ? pick(DATA_LENS) : randInt(300)));
const randHint = () =>
  chance(0.2) ? pick(["0x" + "00".repeat(32), "0x" + "ff".repeat(32)]) : hexB(rnd(32));
const randNoteData = () => ({ hint: randHint(), data: randData() });

/** Canonical JSON: object keys sorted recursively, no whitespace (same as the Rust side). */
const canon = (v: any): string => {
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  if (v !== null && typeof v === "object") {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
};
/** An SDK witness with every hex leaf as a decimal mod p. */
const norm = (v: any): any =>
  Array.isArray(v) ? v.map(norm)
    : v !== null && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, norm(x)]))
      : D(v as string);

const H = (...xs: (bigint | string)[]): string =>
  hash.hash(xs.map((x) => (typeof x === "bigint" ? spell(x) : x)));

// --- ops ------------------------------------------------------------------------
type Op = Record<string, any>;
const ops: Op[] = [];
const ref: string[] = [];
/** Optional second check of the Rust output by the SDK (e.g. the SDK opens what Rust sealed): null = ok. */
type Post = (rust: string) => string | null;
const posts: (Post | undefined)[] = [];
const push = (op: Op, out: string, post?: Post) => { ops.push(op); ref.push(out); posts.push(post); };
const ERR = "ERR"; // reference marker: the SDK rejected the input; Rust must print `ERR: …`

// ---------------------------------------------------------------- 1. keys
const N_SECP = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const be32 = (x: bigint) => x.toString(16).padStart(64, "0");
/** Uniform in [1, n), with boundary scalars and leading-zero-byte scalars mixed in. */
const randScalar = (): bigint => {
  const r = rand();
  if (r < 0.05) return pick([1n, 2n, N_SECP - 1n, N_SECP - 2n, 1n << 255n]);
  if (r < 0.25) return randBits(8 * (32 - (1 + randInt(31)))) || 1n; // 1..31 leading zero bytes
  for (;;) { const x = randBits(256); if (x > 0n && x < N_SECP) return x; }
};
const V_OK = ["00", "01", "1b", "1c"];
const V_BAD = ["02", "03", "05", "1a", "1d", "1e", "23", "24", "25", "26", "7f", "80", "ff"];
const randIndex = () => (chance(0.6) ? pick([0n, 1n, 1n << 32n, U64_MAX]) : randBits(64));

/** SDK keys for both indices plus the keystore values, or ERR when the SDK rejects the signature. */
function keysRef(sig: string, signer: string, index: bigint, index2: bigint): string {
  const cfg = (n: bigint) => ({
    signature: sig, signerAddress: signer, revocableKeyIndex: "0x" + n.toString(16),
    addressHash: keccak256(toBytes(signer as `0x${string}`)),
  });
  let k: any, k2: any;
  try {
    k = cs.deriveKeysFromSignature(cfg(index));
    k2 = cs.deriveKeysFromSignature(cfg(index2));
  } catch {
    return ERR;
  }
  const ad = nc.computeAuthDigest(k.privateRevocableKey);
  const ad2 = nc.computeAuthDigest(k2.privateRevocableKey);
  return [
    k.privateNullifyingKey, k.privateRevocableKey, k.viewingPrivateKey, k.viewingPublicKey,
    hash.hash([k.privateNullifyingKey]), ad, wpsAny.computeKeystoreLeaf(signer, k.privateNullifyingKey, ad),
    k2.privateRevocableKey, ad2, wpsAny.computeKeystoreLeaf(signer, k2.privateNullifyingKey, ad2),
    index2.toString(),
  ].join(",");
}
const keysOp = (sig: string, signer: string, kind: string) => {
  const index = randIndex(), index2 = randIndex();
  push({ op: "keys", kind, signer, sig, index: dec(index), index2: dec(index2) }, keysRef(sig, signer, index, index2));
};
function randomKeysOps() {
  for (let t = 0; t < 3; t++) {
    const body = be32(randScalar()) + be32(randScalar()) + pick(V_OK);
    keysOp("0x" + (chance(0.2) ? body.toUpperCase() : body), randAddr(), "valid");
  }
  const r = be32(randScalar()), s = be32(randScalar()), v = pick(V_OK);
  const overN = () => be32(N_SECP + randBelow((1n << 256n) - N_SECP));
  const bad: Record<string, string> = {
    "r=0": be32(0n) + s + v,
    "s=0": r + be32(0n) + v,
    "r=n": be32(N_SECP) + s + v,
    "s=n": r + be32(N_SECP) + v,
    "r>=n": overN() + s + v,
    "s>=n": r + overN() + v,
    "r=2^256-1": "f".repeat(64) + s + v,
    "bad v": r + s + pick(V_BAD),
    "64 bytes": r + s,
    "66 bytes": r + s + v + "00",
  };
  const kind = pick(Object.keys(bad));
  keysOp("0x" + bad[kind], randAddr(), `invalid ${kind}`);
}

// ---------------------------------------------------------------- 2. real signatures
async function realSignatureOps(pk: bigint, pinned?: { digest: string; sig: string }) {
  const acct = privateKeyToAccount(`0x${be32(pk)}`);
  const signer = chance(0.5) ? acct.address : acct.address.toLowerCase();
  const payload = buildSecretDerivationPayload(signer);
  const digest = hashTypedData(payload as any);
  const sig = await acct.signTypedData(payload as any);
  if (pinned && (digest !== pinned.digest || sig !== pinned.sig)) throw new Error("pinned EIP-712 vector mismatch");
  push({ op: "addressHash", signer }, payload.message.addressHash);
  push({ op: "sdDigest", signer }, digest);
  push({ op: "sdTypedData", signer }, canon(payload));
  keysOp(sig, signer, "real");
}
function edgeSignerOps() {
  const signer = chance(0.6) ? pick(EDGE_ADDRS) : randAddr();
  const payload = buildSecretDerivationPayload(signer);
  push({ op: "addressHash", signer }, payload.message.addressHash);
  push({ op: "sdDigest", signer }, hashTypedData(payload as any));
  push({ op: "sdTypedData", signer }, canon(payload));
}

// ---------------------------------------------------------------- 3. SetAuthPolicy
function setAuthPolicyOp() {
  const keystore = randAddr(), account = randAddr();
  const chainId = chance(0.5)
    ? pick([0n, 1n, 10n, 8453n, 31337n, 11155111n, 1n << 32n, (1n << 53n) + 1n, U64_MAX])
    : randBits(64);
  const authDigest = randField(), nullifyingKeyHash = randField(), deadline = randU64();
  const td = buildSetAuthPolicyTypedData({
    keystoreAddress: keystore, chainId, account,
    authDigest: spell(authDigest), nullifyingKeyHash: spell(nullifyingKeyHash), deadline: spell(deadline),
  });
  push({
    op: "setAuthPolicy", keystore, chainId: dec(chainId), account, authDigest: dec(authDigest),
    nullifyingKeyHash: dec(nullifyingKeyHash), deadline: dec(deadline),
  }, hashTypedData(td));
}

// ---------------------------------------------------------------- 4. note math
const ENTROPY_EDGE = [
  "00".repeat(48), "ff".repeat(48), P.toString(16).padStart(96, "0"), (P + 1n).toString(16).padStart(96, "0"),
  (P - 1n).toString(16).padStart(96, "0"), (2n * P).toString(16).padStart(96, "0"), "80" + "00".repeat(47),
];
const realGetRandomValues = crypto.getRandomValues.bind(crypto);
/** The SDK's own generateSecret() with its 48 random bytes fixed to `entropy`. */
function sdkSecret(entropy: Uint8Array): string {
  let calls = 0;
  (crypto as any).getRandomValues = (arr: Uint8Array) => { calls++; arr.set(entropy.subarray(0, arr.length)); return arr; };
  try {
    const s = cs.generateSecret();
    if (calls !== 1) throw new Error(`generateSecret drew randomness ${calls} times`);
    return s;
  } finally {
    (crypto as any).getRandomValues = realGetRandomValues;
  }
}
function noteMathOps() {
  const ent = chance(0.4) ? Buffer.from(pick(ENTROPY_EDGE), "hex") : Buffer.from(rnd(48));
  push({ op: "secretFromEntropy", entropy: hexB(ent) }, sdkSecret(ent));

  { const owner = randAddr(), secret = randField();
    push({ op: "noteAddressHash", owner, secret: dec(secret) }, D(nc.computeNoteAddressHash(owner, spell(secret)))); }
  { const nah = randField(), token = randAddr(), value = randU128();
    push({ op: "precommitment", nah: dec(nah), token, value: dec(value) },
      D(nc.computePrecommitment(spell(nah), token, spell(value)))); }
  { const pre = randField(), ds = randField();
    push({ op: "depositLabel", pre: dec(pre), depositSecret: dec(ds) }, D(nc.computeLabel(spell(pre), spell(ds)))); }
  { const pre = randField(), label = randField();
    push({ op: "commitment", pre: dec(pre), label: dec(label) }, D(wpsAny.computeCommitment(spell(pre), spell(label)))); }
  { const nk = randField(), c = randField();
    push({ op: "nullifierHash", nk: dec(nk), commitment: dec(c) }, D(nc.computeNullifier(spell(nk), spell(c)))); }
  { const nk = randField();
    push({ op: "nullifyingKeyHash", nk: dec(nk) }, D(hash.hash([spell(nk)]))); }
  { const rk = randField();
    push({ op: "authDigest", rk: dec(rk) }, D(nc.computeAuthDigest(spell(rk)))); }
  { const owner = randAddr(), nk = randField(), rk = randField();
    push({ op: "keystoreLeaf", owner, nk: dec(nk), rk: dec(rk) },
      D(wpsAny.computeKeystoreLeaf(owner, spell(nk), nc.computeAuthDigest(spell(rk))))); }
  { const c = randField(), ts = randU64();
    push({ op: "commitmentLeaf", commitment: dec(c), ts: dec(ts) }, D(wpsAny.computeTimestampedLeaf(spell(c), spell(ts)))); }
  { const nh = randField(), ts = randU64();
    push({ op: "nullifierLeaf", nullifierHash: dec(nh), ts: dec(ts) }, D(hash.hash([NULLIFIER_LEAF_TAG, spell(nh), spell(ts)]))); }
  { const label = randField();
    push({ op: "aspLeaf", label: dec(label) }, D(nc.computeLabelHash(spell(label)))); }
  { const nah = randField(), value = randU128(), label = randField(), token = randAddr();
    push({ op: "outputCommitment", nah: dec(nah), value: dec(value), label: dec(label), token },
      D(nc.computeFullCommitment({ noteAddressHash: spell(nah), tokenId: token, value: spell(value), label: spell(label) }))); }

  // A deposit note end to end.
  const owner = randAddr(), token = randAddr(), value = randU128(), secret = randField(), ds = randField();
  const nk = randField(), ts = randU64();
  const nah = nc.computeNoteAddressHash(owner, spell(secret));
  const pre = nc.computePrecommitment(nah, token, spell(value));
  const label = nc.computeLabel(pre, spell(ds));
  const commitment = nc.computeFullCommitment({ noteAddressHash: nah, tokenId: token, value: spell(value), label });
  const nullifier = nc.computeNullifier(spell(nk), commitment);
  push({
    op: "noteDeposit", owner, token, value: dec(value), secret: dec(secret), depositSecret: dec(ds), nk: dec(nk), ts: dec(ts),
  }, [
    nah, pre, label, commitment, nullifier, wpsAny.computeTimestampedLeaf(commitment, spell(ts)),
    hash.hash([NULLIFIER_LEAF_TAG, nullifier, spell(ts)]), nc.computeLabelHash(label),
    nc.computeFullCommitment({ noteAddressHash: nah, tokenId: token, value: h64(value), label }),
  ].map(D).join(","));
}

// ---------------------------------------------------------------- 5. context
const randRouting = () => ({
  recipient: randAddr(), feeRecipient: randAddr(), feeAmount: randU128(), nativeGas: randU128(),
});
const randTransactParams = () => ({
  processor: randAddr(),
  data: chance(0.5) ? codec.encode(randRouting()) : chance(0.2) ? "0x" : randData(),
});
function contextOps() {
  for (let t = 0; t < 2; t++) {
    const nd = chance(0.15) ? { ...EMPTY_NOTE_DATA } : randNoteData();
    push({ op: "depositContext", noteData: nd }, D(ctxs.computeDepositContext(nd)));
  }
  for (let t = 0; t < 2; t++) {
    const tp = randTransactParams();
    const notes = range(randInt(6)).map(randNoteData);
    push({ op: "transactContext", processor: tp.processor, data: tp.data, noteData: notes },
      D(ctxs.computeTransactContext(tp, notes)));
  }
  const r = randRouting();
  push({ op: "payoutRouting", recipient: r.recipient, feeRecipient: r.feeRecipient, feeAmount: dec(r.feeAmount),
    nativeGas: dec(r.nativeGas) }, codec.encode(r));
}

// ---------------------------------------------------------------- 5b. Merkle
async function merkleOps() {
  const size = randSize();
  const leaves = range(size).map(() => h64(randField()));
  const idx = new Set([0, size - 1, randInt(size)]);
  for (const i of idx) {
    const p = await merkle.generateMerkleProof(leaves, leaves[i]);
    push({ op: "binaryMerkleRoot", size, leaf: D(p.leaf), index: String(p.index), siblings: p.siblings.map(D) }, D(p.root));
  }
}

// ---------------------------------------------------------------- 6. witnesses
/** Filler leaves: canonical, or (10%) another valid hex spelling the SDK keeps verbatim as a sibling. */
const fillerSpelling = (x: bigint) => (chance(0.9) ? h64(x) : chance(0.5) ? hx(x) : "0x" + h64(x).slice(2).toUpperCase());
const stateFiller = () => {
  const r = rand();
  if (r < 0.35) return wpsAny.computeTimestampedLeaf(h64(randField()), spell(randU64()));
  if (r < 0.6) return hash.hash([NULLIFIER_LEAF_TAG, h64(randField()), spell(randU64())]);
  return fillerSpelling(randField());
};
const keystoreFiller = () =>
  chance(0.3) ? wpsAny.computeKeystoreLeaf(randAddr(), h64(randField()), nc.computeAuthDigest(h64(randField())))
    : fillerSpelling(randField());
const aspFiller = () => (chance(0.3) ? nc.computeLabelHash(h64(randField())) : fillerSpelling(randField()));

/** `targets` (canonical) at random distinct positions among fillers; sometimes a later duplicate. */
function buildLeaves(targets: string[], filler: () => string): string[] {
  const uniq = [...new Set(targets)];
  const size = Math.max(randSize(), uniq.length);
  const arr = range(size).map(filler);
  const positions = shuffle(range(size)).slice(0, uniq.length);
  uniq.forEach((t, i) => (arr[positions[i]] = t));
  if (chance(0.15)) {
    const t = pick(uniq);
    const first = arr.indexOf(t);
    const later = range(size).filter((i) => i > first && !positions.includes(i));
    if (later.length > 0) arr[pick(later)] = t;
    else arr.push(t);
  }
  return arr;
}

const randLabel = (): string => {
  const r = rand();
  if (r < 0.15) return h64(pick(EDGE_FIELDS));
  if (r < 0.5) return h64(randField());
  // a real deposit label
  const nah = nc.computeNoteAddressHash(randAddr(), h64(randField()));
  return nc.computeLabel(nc.computePrecommitment(nah, randAddr(), spell(randU128())), h64(randField()));
};
const uniqueFields = (n: number, gen: () => bigint): bigint[] => {
  const s = new Set<bigint>();
  while (s.size < n) s.add(gen());
  return shuffle([...s]);
};
/** n input values summing to at most 2^128-1. */
function randValues(n: number): bigint[] {
  const r = rand();
  if (r < 0.08) return shuffle([U128_MAX, ...range(n - 1).map(() => 0n)]);
  if (r < 0.12) return range(n).map(() => 0n);
  if (r < 0.4) return range(n).map(() => (chance(0.2) ? pick([0n, 1n]) : randBits(64)));
  const cap = U128_MAX / BigInt(n);
  return range(n).map(() => (chance(0.1) ? cap : randBelow(cap + 1n)));
}
/** A random split of `total` into k parts. */
const split = (total: bigint, k: number): bigint[] => {
  const cuts = range(k - 1).map(() => randBelow(total + 1n)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const parts: bigint[] = [];
  let prev = 0n;
  for (const c of [...cuts, total]) { parts.push(c - prev); prev = c; }
  return parts;
};
/** Edge-weighted draw from [lo, hi]. */
const between = (lo: bigint, hi: bigint) => (chance(0.15) ? lo : chance(0.15) ? hi : lo + randBelow(hi - lo + 1n));

type In = { secret: bigint; value: bigint; label: string; ts: bigint };
type Out = { nah: string; value: bigint; label: string };

/** TransactOrchestrator.getTransactOutputNotes (monorepo v1.0.2), ported. */
function sdkPlan(inputs: In[], amount: bigint, fee: bigint, newChangeNah: () => string, recipientNah?: Map<string, string>) {
  const totals = new Map<string, bigint>();
  for (const i of inputs) totals.set(i.label, (totals.get(i.label) ?? 0n) + i.value);
  let remSent = amount, remTotal = amount + fee;
  const change: Out[] = [], recipient: Out[] = [];
  for (const [label, total] of totals) {
    const deduct = remTotal >= total ? total : remTotal;
    const sent = remSent >= total ? total : remSent;
    change.push({ nah: newChangeNah(), value: total - deduct, label });
    if (recipientNah && remSent > 0n) {
      recipient.push({ nah: recipientNah.get(label)!, value: sent, label });
      remSent -= sent;
    }
    remTotal -= deduct;
  }
  if (recipientNah && remSent > 0n) throw new Error("harness: transfer truncated");
  return { change, recipient };
}

const shapeCount: Record<string, number> = {};
const modeCount: Record<string, number> = {};

async function transactScenario(n: number, m: number) {
  const owner = randAddr(), token = randAddr();
  const nk = randField(), rk = randField();
  const nkH = spell(nk), rkH = spell(rk);
  const changeNah = () => nc.computeNoteAddressHash(owner, h64(randField()));

  // SDK planning yields one change note per label (+ one recipient note per label
  // the transfer amount reaches). Other shapes use a free, circuit-valid split.
  const tMin = Math.ceil(m / 2), tMax = Math.min(n, m - 1);
  const modes: string[] = ["free"];
  if (m <= n) modes.push("withdraw", "withdraw");
  if (m >= 2 && tMin <= tMax) modes.push("transfer", "transfer");
  let mode = pick(modes);
  const L = mode === "withdraw" ? m : mode === "transfer" ? tMin + randInt(tMax - tMin + 1) : 1 + randInt(Math.min(n, m));

  const labels: string[] = [];
  while (labels.length < L) { const l = randLabel(); if (!labels.includes(l)) labels.push(l); }
  const labelOf = shuffle([...range(L), ...range(n - L).map(() => randInt(L))]);
  const secrets = uniqueFields(n, randField);
  let inputs: In[] = [];
  let change: Out[] = [], recipient: Out[] = [];
  let amountOut = 0n;
  for (let attempt = 0; ; attempt++) {
    const values = randValues(n);
    inputs = range(n).map((i) => ({ secret: secrets[i], value: values[i], label: labels[labelOf[i]], ts: randU64() }));
    const total = values.reduce((a, b) => a + b, 0n);
    const order = [...new Set(inputs.map((i) => i.label))]; // first-occurrence (groupByLabel) order
    const labelTotal = (l: string) => inputs.filter((i) => i.label === l).reduce((a, i) => a + i.value, 0n);
    if (mode === "withdraw") {
      amountOut = between(0n, total); // amount + fee, all public
      ({ change, recipient } = sdkPlan(inputs, amountOut, 0n, changeNah));
      break;
    }
    if (mode === "transfer") {
      const R = m - L;
      const prefix = (k: number) => order.slice(0, k).reduce((a, l) => a + labelTotal(l), 0n);
      const lo = prefix(R - 1), hi = prefix(R);
      if (hi > lo) {
        const amount = between(lo + 1n, hi); // reaches exactly the first R labels
        const fee = between(0n, total - amount);
        const nahs = new Map(order.map((l) => [l, h64(randField())]));
        ({ change, recipient } = sdkPlan(inputs, amount, fee, changeNah, nahs));
        amountOut = fee; // the relay fee is the only public output of a transfer
        break;
      }
      if (attempt < 20) continue;
      mode = "free"; // label R holds no value in any draw: fall back
    }
    // free: m outputs, the first a change note; per label keep part, split it, withdraw the rest.
    const isChange = range(m).map((j) => j === 0 || chance(0.5));
    const outLabel = range(m).map((j) => (j < L && chance(0.7) ? order[j] : pick(order)));
    const outs = range(m).map((j) => ({ nah: isChange[j] ? changeNah() : h64(randField()), value: 0n, label: outLabel[j] }));
    for (const l of order) {
      const mine = outs.filter((o) => o.label === l);
      if (mine.length === 0) continue;
      split(between(0n, labelTotal(l)), mine.length).forEach((v, k) => (mine[k].value = v));
    }
    change = outs.filter((_, j) => isChange[j]);
    recipient = outs.filter((_, j) => !isChange[j]);
    amountOut = total - outs.reduce((a, o) => a + o.value, 0n);
    break;
  }
  const outputs = [...change, ...recipient];
  if (inputs.length !== n || outputs.length !== m) throw new Error(`harness: built ${inputs.length}x${outputs.length}, wanted ${n}x${m}`);

  const inputNotes = inputs.map((i) => {
    const value = spell(i.value);
    const noteAddressHash = nc.computeNoteAddressHash(owner, spell(i.secret));
    return {
      noteAddressHash, commitment: nc.computeFullCommitment({ noteAddressHash, tokenId: token, value, label: i.label }),
      value, tokenId: token, label: i.label, status: NoteStatus.ACTIVE, ownerAddress: owner, noteSecret: spell(i.secret),
      isOwned: true, createdAtBlock: spell(i.ts), spentAtBlock: null, txHash: "0x" + "00".repeat(32),
    };
  });
  const pending = (o: Out, mine: boolean) => ({
    noteAddressHash: o.nah, value: h64(o.value), tokenId: token, label: o.label, status: NoteStatus.PENDING,
    commitment: nc.computeFullCommitment({ noteAddressHash: o.nah, tokenId: token, value: h64(o.value), label: o.label }),
    ownerAddress: mine ? owner : EMPTY_ADDRESS, noteSecret: "0x0", isOwned: mine,
  });

  const ksLeaf = wpsAny.computeKeystoreLeaf(owner, nkH, nc.computeAuthDigest(rkH));
  const stateLeaves = buildLeaves(inputNotes.map((x) => wpsAny.computeTimestampedLeaf(x.commitment, x.createdAtBlock)), stateFiller);
  // Register-and-withdraw: the SDK proves against the on-chain leaves (possibly
  // none) plus the owner's pending leaf appended; Rust gets that final tree.
  const pendingKeystoreRegistration = chance(0.15);
  const keystoreLeaves = pendingKeystoreRegistration
    ? range(chance(0.3) ? 0 : randSize()).map(keystoreFiller)
    : buildLeaves([ksLeaf], keystoreFiller);
  const aspLeaves = buildLeaves(inputs.map((i) => nc.computeLabelHash(i.label)), aspFiller);
  const tp = randTransactParams();
  const noteData = range(randInt(m + 1)).map(() => ({ hint: randHint(), data: hexB(rnd(chance(0.6) ? pick([164, 196]) : pick(DATA_LENS))) }));
  const context = ctxs.computeTransactContext(tp, noteData);

  const w = await wps.buildTransactWitness({
    inputNotes, changeNotes: change.map((o) => pending(o, true)), recipientNotes: recipient.map((o) => pending(o, false)),
    ownerAddress: owner, privateNullifyingKey: nkH, privateRevocableKey: rkH, tokenId: token,
    amountOut: spell(amountOut), tokenIdOut: amountOut === 0n ? EMPTY_ADDRESS : token, context,
    stateLeaves, keystoreLeaves, aspLeaves, pendingKeystoreRegistration,
  });
  const publicSignals = [
    ...inputNotes.map((x) => nc.computeNullifier(nkH, x.commitment)),
    ...outputs.map((o) => nc.computeFullCommitment({ noteAddressHash: o.nah, tokenId: token, value: h64(o.value), label: o.label })),
    w.stateRoot, w.keystoreRoot, w.associationSetRoot, w.amountOut, w.tokenIdOut, w.context,
  ].map(D);
  const shape = `${n}x${m}`;
  shapeCount[shape] = (shapeCount[shape] ?? 0) + 1;
  modeCount[mode] = (modeCount[mode] ?? 0) + 1;
  if (pendingKeystoreRegistration) modeCount["pendingKeystoreRegistration"] = (modeCount["pendingKeystoreRegistration"] ?? 0) + 1;
  const rustKeystoreLeaves = pendingKeystoreRegistration ? [...keystoreLeaves, ksLeaf] : keystoreLeaves;
  // Rust's validate() is deliberately stricter than the SDK witness builder:
  // like TransactOrchestrator it refuses spending one note twice, and like
  // PoolVault (CommitmentAlreadyUsed) a repeated output commitment. Edge-value
  // secrets in "free" mode occasionally produce either.
  const repeats = (xs: string[]) => new Set(xs).size !== xs.length;
  const validate = repeats(publicSignals.slice(0, n))
    ? "err: invalid circuit input: the same note is spent twice (its nullifier would repeat)"
    : repeats(publicSignals.slice(n, n + m))
      ? "err: invalid circuit input: two outputs have the same commitment"
      : "ok";
  push({
    op: "transactWitness", shape, mode, pendingKeystoreRegistration, owner, token,
    inputs: inputs.map((i) => ({ secret: dec(i.secret), value: dec(i.value), label: D(i.label), ts: dec(i.ts) })),
    outputs: outputs.map((o) => ({ nah: D(o.nah), value: dec(o.value), label: D(o.label) })),
    amountOut: dec(amountOut), processor: tp.processor, data: tp.data, noteData, nk: dec(nk), rk: dec(rk),
    stateLeaves: stateLeaves.map(D), keystoreLeaves: rustKeystoreLeaves.map(D), aspLeaves: aspLeaves.map(D),
  }, canon({ input: norm(w), publicSignals, validate }));
}

async function depositScenario() {
  const owner = randAddr(), token = randAddr(), value = randU128(), secret = randField(), ds = randField();
  const noteData = chance(0.2) ? { ...EMPTY_NOTE_DATA } : randNoteData();
  const v = spell(value);
  const noteAddressHash = nc.computeNoteAddressHash(owner, spell(secret));
  const label = nc.computeLabel(nc.computePrecommitment(noteAddressHash, token, v), h64(ds));
  const commitment = nc.computeFullCommitment({ noteAddressHash, tokenId: token, value: v, label });
  const context = ctxs.computeDepositContext(noteData);
  const w = await wps.buildDepositWitness({ noteAddressHash, tokenId: token, value: v, context, depositSecret: h64(ds) });
  push({
    op: "depositWitness", owner, token, value: dec(value), secret: dec(secret), depositSecret: dec(ds), noteData,
  }, canon({ input: norm(w), publicSignals: [commitment, token, v, context].map(D), validate: "ok" }));
}

async function ragequitScenario() {
  const owner = randAddr(), token = randAddr(), value = randU128(), secret = randField();
  const nk = randField(), rk = randField(), nkH = spell(nk), rkH = spell(rk);
  const label = randLabel();
  const v = spell(value);
  const noteAddressHash = nc.computeNoteAddressHash(owner, spell(secret));
  const note = {
    noteAddressHash, commitment: nc.computeFullCommitment({ noteAddressHash, tokenId: token, value: v, label }),
    value: v, tokenId: token, label, status: NoteStatus.ACTIVE, ownerAddress: owner, noteSecret: spell(secret),
    isOwned: true, createdAtBlock: spell(randU64()), spentAtBlock: null, txHash: "0x" + "00".repeat(32),
  };
  const keystoreLeaves = buildLeaves([wpsAny.computeKeystoreLeaf(owner, nkH, nc.computeAuthDigest(rkH))], keystoreFiller);
  const rq = await wps.buildRagequitWitness({
    note, ownerAddress: owner, privateNullifyingKey: nkH, privateRevocableKey: rkH, tokenId: token, label, keystoreLeaves,
  });
  const publicSignals = [rq.nullifierHash, rq.commitment, rq.witness.keystoreRoot, owner, v, token, label].map(D);
  push({
    op: "ragequitWitness", owner, secret: dec(secret), token, value: dec(value), label: D(label), nk: dec(nk), rk: dec(rk),
    keystoreLeaves: keystoreLeaves.map(D),
  }, canon({ input: norm(rq.witness), publicSignals, validate: "ok" }));
}

// ================================================================ stage 3
// ---------------------------------------------------------------- 7. pinned SDK randomness
class HarnessError extends Error {}
let randomFault: string | null = null;
/**
 * Run `fn` with crypto.getRandomValues serving `chunks` in order. The SDK's
 * x25519.keygen() (32 bytes), managedNonce (24) and default hint (32) all draw
 * through it, so its unmodified encoders become deterministic.
 */
function withRandom<T>(chunks: Uint8Array[], fn: () => T): T {
  let i = 0;
  randomFault = null;
  (crypto as any).getRandomValues = (arr: Uint8Array) => {
    const c = chunks[i++];
    if (!c || c.length !== arr.length) {
      randomFault = `harness: randomness request #${i} for ${arr.length} bytes, have ${c?.length}`;
      throw new HarnessError(randomFault);
    }
    arr.set(c);
    return arr;
  };
  try {
    const out = fn();
    if (i !== chunks.length) throw new HarnessError(`harness: the SDK drew randomness ${i} times, expected ${chunks.length}`);
    return out;
  } finally {
    (crypto as any).getRandomValues = realGetRandomValues;
  }
}
const rethrowHarness = (e: unknown) => {
  if (e instanceof HarnessError) throw e;
  if (randomFault) throw new HarnessError(randomFault); // wrapped by an SDK catch
};
/** fn(), or ERR when the SDK throws (harness faults propagate). */
const orErr = (fn: () => string): string => {
  try { return fn(); } catch (e) { rethrowHarness(e); return ERR; }
};
const orErrAsync = async (fn: () => Promise<string>): Promise<string> => {
  try { return await fn(); } catch (e) { rethrowHarness(e); return ERR; }
};
const unhex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const errMsg = (e: unknown) => (e instanceof Error ? `${e.name}: ${e.message}` : String(e)).slice(0, 200);
const TWO128 = 1n << 128n;

// ---------------------------------------------------------------- 8. note payloads (RLP)
const rlpLen = (len: number, offset: number): number[] => {
  if (len < 56) return [offset + len];
  const b: number[] = [];
  for (let x = len; x > 0; x = Math.floor(x / 256)) b.unshift(x % 256);
  return [offset + 55 + b.length, ...b];
};
/** A canonical RLP byte string. */
const rlpStr = (b: ArrayLike<number>): number[] =>
  b.length === 1 && b[0] < 0x80 ? [b[0]] : [...rlpLen(b.length, 0x80), ...Array.from(b)];
/** An RLP list of already-encoded items. */
const rlpList = (items: number[][]): number[] => {
  const body = items.flat();
  return [...rlpLen(body.length, 0xc0), ...body];
};
const evenHex = (x: bigint) => { const h = x.toString(16); return h.length % 2 ? "0" + h : h; };
/** x big-endian in `len` bytes, or its minimal width (zero is one 0x00 byte) when that is longer. */
const beBytes = (x: bigint, len = 0): Uint8Array => unhex(evenHex(x).padStart(2 * len, "0"));

const showPayload = (kind: string, first: bigint, value: bigint, token: string, label: bigint) =>
  `${kind},${first % P},${value},${token.toLowerCase()},${label % P}`;
/**
 * The SDK's reading of a plaintext, as Rust's NotePayload::decode prints it:
 * decodeNotePayload (v2 kind 1, or legacy v1) or decodePaymentRequestNotePayload
 * (blind), normalised the Rust way: secret / nah / label reduced mod p, the value
 * reduced mod p and refused unless below 2^128, and blind fields held to the
 * full decoder's widths (the SDK's blind decoder checks none). `stricter` is
 * told why when the SDK accepts what Rust must refuse (README).
 */
function decodeRef(pt: Uint8Array, stricter?: (why: string) => void): string {
  let full: any, blind: any;
  try { full = nc.decodeNotePayload(pt); } catch {}
  try { blind = nc.decodePaymentRequestNotePayload(pt); } catch {}
  if (full && blind) throw new HarnessError("harness: both SDK payload decoders accepted one plaintext");
  const p = full ?? blind;
  if (!p) return ERR;
  const first: string = full ? p.noteSecret : p.noteAddressHash;
  if (!(first.length === 66 && p.tokenId.length === 42 && p.label.length === 66 && /^0x[0-9a-f]+$/.test(p.value))) {
    if (full) throw new HarnessError("harness: the SDK full decoder accepted a wrong width");
    stricter?.("blind payload field width");
    return ERR;
  }
  const value = BigInt(p.value) % P;
  if (value >= TWO128) { stricter?.("payload value >= 2^128 (mod p)"); return ERR; }
  return showPayload(full ? "full" : "blind", BigInt(first), value, p.tokenId, BigInt(p.label));
}

/** A 32-byte word for a payload field: a field element, an aliased one (x + p), or any 256-bit value. */
const randWord = (): bigint => {
  const r = rand();
  if (r < 0.65) return randField();
  if (r < 0.85) return randBelow(P) + P;
  return randBits(256);
};
/** A payload value item: u128, aliased (v + p), >= 2^128, or long; minimal, word or zero-padded. */
function randValueBytes(): Uint8Array {
  const r = rand();
  const v = r < 0.7 ? randU128()
    : r < 0.8 ? randU128() + P
      : r < 0.9 ? pick([TWO128, TWO128 + 1n, P - 1n, P, P + TWO128, (1n << 256n) - 1n])
        : randBits(8 * (1 + randInt(40)));
  const min = beBytes(v).length;
  const w = rand();
  return beBytes(v, w < 0.4 ? min : w < 0.75 ? 32 : min + randInt(12));
}
const zeros = (n: number) => Array<number>(n).fill(0);
// Version / kind byte strings: the full decoder compares Number(item), so non-minimal spellings pass there.
const VERSION_SPELLINGS: number[][] = [[2], [0, 2], [0, 0, 2], [...zeros(7), 2], [...zeros(8), 2], [1], [0, 1], [...zeros(9), 1]];
const KIND_SPELLINGS: number[][] = [[1], [2], [0, 1], [0, 2], [...zeros(7), 1], [...zeros(8), 1], [...zeros(8), 2]];
const BAD_SPELLINGS: number[][] = [[], [0], [3], [0xff], [1, 2], [0x80]];

/** A plaintext for the payload decoders: SDK-encoded, legacy, non-minimal, wrong widths, malformed RLP, random. */
function payloadBytes(): { pt: Uint8Array; variant: string } {
  const first = beBytes(randWord(), 32), label = beBytes(randWord(), 32), token = unhex(randAddr());
  const value = randValueBytes();
  const fields = () => [rlpStr(first), rlpStr(value), rlpStr(token), rlpStr(label)];
  const v2 = (version: number[], kind: number[], fs = fields()) => rlpList([rlpStr(version), rlpStr(kind), ...fs]);
  const v1 = (version: number[] = [1], fs = fields()) => rlpList([rlpStr(version), ...fs]);
  const out = (b: ArrayLike<number>, variant: string) => ({ pt: Uint8Array.from(b), variant });
  const r = rand();
  if (r < 0.3) {
    const full = chance(0.6);
    const sdk = { value: hexB(value), tokenId: hexB(token), label: hexB(label) };
    return full
      ? out(nc.encodeNotePayload({ noteSecret: hexB(first), ...sdk }), "sdk-full")
      : out(nc.encodePaymentRequestNotePayload({ noteAddressHash: hexB(first), ...sdk }), "sdk-blind");
  }
  if (r < 0.4) return out(v1(), "legacy-v1");
  if (r < 0.55) {
    const version = pick(VERSION_SPELLINGS);
    return version[version.length - 1] === 1 ? out(v1(version), "nonminimal") : out(v2(version, pick(KIND_SPELLINGS)), "nonminimal");
  }
  if (r < 0.6) return chance(0.5) ? out(v2(pick(BAD_SPELLINGS), [1]), "bad-version") : out(v2([2], pick(BAD_SPELLINGS)), "bad-kind");
  if (r < 0.75) {
    const fs = fields();
    const t = randInt(9);
    if (t === 0) fs[0] = rlpStr(rnd(pick([0, 1, 31, 33, 56])));
    else if (t === 1) fs[1] = rlpStr([]);
    else if (t === 2) fs[2] = rlpStr(rnd(pick([0, 19, 21, 32])));
    else if (t === 3) fs[3] = rlpStr(rnd(pick([0, 31, 33])));
    else if (t === 4) fs.pop();
    else if (t === 5) fs.push(rlpStr(rnd(randInt(33))));
    else if (t === 6) return out(rlpList([rlpStr([2]), ...fs]), "widths"); // kind-less v2 list
    else if (t === 7) return out(v1([1], [...fs, rlpStr([1])]), "widths");
    else fs[1] = rlpStr(beBytes(randBits(8 * (33 + randInt(20)))));
    return out(chance(0.5) ? v2([2], chance(0.7) ? [1] : [2], fs) : v1([1], fs), "widths");
  }
  if (r < 0.9) {
    const items = chance(0.5) ? [rlpStr([2]), rlpStr(chance(0.7) ? [1] : [2]), ...fields()] : [rlpStr([1]), ...fields()];
    const body = items.flat();
    const good = rlpList(items);
    switch (randInt(11)) {
      case 0: return out(good.slice(0, randInt(good.length)), "truncated");
      case 1: return out([...good, ...rnd(1 + randInt(3))], "trailing");
      case 2: return out(rlpList([[0x81, items[0][0]], ...items.slice(1)]), "non-canonical-byte");
      case 3: { const b = [...items[0], ...items[1], ...rlpStr(token)]; return out([0xf8, b.length, ...b], "long-header-short-list"); }
      case 4: return out([0xf9, 0x00, body.length, ...body], "length-leading-zero");
      case 5: { const i = items.length - 4; return out(rlpList([...items.slice(0, i), [0xb8, 32, ...first], ...items.slice(i + 1)]), "long-header-short-string"); }
      case 6: { const i = items.length - 2; return out(rlpList([...items.slice(0, i), rlpList([items[i]]), ...items.slice(i + 1)]), "nested-list"); }
      case 7: return out(rlpStr(body), "string-not-list");
      case 8: return out(pick([[0xc0], [], [0x80], [0x02]]), "empty");
      case 9: { const d = pick([-1, 1]); return out([...rlpLen(body.length + d, 0xc0), ...body], "bad-list-length"); }
      default: { const c = [...good]; c[randInt(c.length)] ^= 1 << randInt(8); return out(c, "bit-flip"); }
    }
  }
  return out(rnd(randInt(140)), "random");
}

function payloadOps() {
  {
    const kind = chance(0.6) ? "full" : "blind", width = chance(0.5) ? "minimal" : "word";
    const first = randField(), value = randU128(), token = randAddr(), label = randField();
    const sdk = { value: width === "minimal" ? hx(value) : h64(value), tokenId: token, label: h64(label) };
    const pt = kind === "full"
      ? nc.encodeNotePayload({ noteSecret: h64(first), ...sdk })
      : nc.encodePaymentRequestNotePayload({ noteAddressHash: h64(first), ...sdk });
    push({ op: "payloadEncode", variant: `${kind}-${width}`, kind, width, first: dec(first), value: dec(value), token, label: dec(label) }, hexB(pt));
  }
  for (let t = 0; t < 4; t++) {
    const { pt, variant } = payloadBytes();
    const op: Op = { op: "payloadDecode", variant, pt: hexB(pt) };
    push(op, decodeRef(pt, (why) => (op.rustStricter = why)));
  }
}

// ---------------------------------------------------------------- 9. sealing (X25519 + XChaCha20-Poly1305)
// Curve25519 low-order u-coordinates (libsodium's blocklist, little-endian), plus 0 and 1 with bit 255 set.
const LOW_ORDER = [
  "00".repeat(32), "01" + "00".repeat(31),
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ec" + "ff".repeat(30) + "7f", "ed" + "ff".repeat(30) + "7f", "ee" + "ff".repeat(30) + "7f",
  "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
  "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
  "d9" + "ff".repeat(31), "da" + "ff".repeat(31), "db" + "ff".repeat(31),
  "00".repeat(31) + "80", "01" + "00".repeat(30) + "80",
].map((h) => "0x" + h);
const P25519 = (1n << 255n) - 19n;
const leHex = (x: bigint) => "0x" + Buffer.from(beBytes(x, 32)).reverse().toString("hex");
const keyPair = (raw: Uint8Array = rnd(32)): { privateKey: string; publicKey: string } =>
  cs.keyPairFromBytes(Uint8Array.from(raw));
type Recipient = { pub: string; priv: string | null; variant: string };
function randRecipient(): Recipient {
  const r = rand();
  if (r < 0.12) return { pub: pick(LOW_ORDER), priv: null, variant: "low-order" };
  if (r < 0.17) return { pub: leHex(BigInt(2 + randInt(17)) + P25519), priv: null, variant: "non-canonical-u" };
  const kp = keyPair();
  if (r < 0.27) {
    const b = unhex(kp.publicKey);
    b[31] |= 0x80; // RFC 7748: ignored, same point
    return { pub: hexB(b), priv: kp.privateKey, variant: "high-bit" };
  }
  return { pub: kp.publicKey, priv: kp.privateKey, variant: "valid" };
}
const randEph = () =>
  chance(0.1) ? pick([new Uint8Array(32), new Uint8Array(32).fill(0xff), beBytes(1n, 32), beBytes(1n, 32).reverse()]) : rnd(32);
const randNonce = () => (chance(0.08) ? new Uint8Array(24) : rnd(24));

/** encryptAndWrap's sealing (keygen, ecdh, encrypt) with a pinned ephemeral key and nonce. */
const sdkSealRaw = (pt: Uint8Array, pub: string, eph: Uint8Array, nonce: Uint8Array): string =>
  withRandom([eph, nonce], () => {
    const k = cs.generateEphemeralKeyPair();
    const enc = cs.encrypt(Uint8Array.from(pt), cs.ecdh(k.privateKey, pub));
    return "0x" + k.publicKey.slice(2) + enc.slice(2);
  });
/** The SDK's opening of NoteData.data: ecdh with data[0..32], decrypt the rest; throws if it is not for `priv`. */
const sdkOpen = (priv: string, data: string): Uint8Array => {
  const h = data.slice(2);
  return cs.decrypt("0x" + h.slice(64), cs.ecdh(priv, "0x" + h.slice(0, 64)));
};

type SealPayload = { kind: string; width: string; first: bigint; value: bigint; token: string; label: bigint; sdk: any; show: string };
/** A payload as the SDK spells it: deposit-style minimal-hex value, or a transact output's 32-byte word. */
function sealPayload(kind: string, width: string, first: bigint, value: bigint, token: string, label: bigint): SealPayload {
  const sdk = {
    value: width === "minimal" ? hx(value) : h64(value), tokenId: token, label: h64(label),
    ...(kind === "full" ? { noteSecret: h64(first) } : { noteAddressHash: h64(first) }),
  };
  return { kind, width, first, value, token, label, sdk, show: showPayload(kind, first, value, token, label) };
}
const randSealPayload = () =>
  sealPayload(chance(0.65) ? "full" : "blind", chance(0.5) ? "minimal" : "word", randField(), randU128(), randAddr(), randField());
/** generateNoteData / generatePaymentRequestNoteData, unmodified, with pinned randomness. */
const sdkNoteData = (p: SealPayload, pub: string, eph: Uint8Array, nonce: Uint8Array, hint: string) =>
  withRandom([eph, nonce], () =>
    p.kind === "full" ? nc.generateNoteData(p.sdk, pub, hint) : nc.generatePaymentRequestNoteData(p.sdk, pub, hint));
const payloadFields = (p: SealPayload) => ({
  kind: p.kind, width: p.width, first: dec(p.first), value: dec(p.value), token: p.token, label: dec(p.label),
});

/** Rust NotePayload::seal vs the SDK's pinned generate*NoteData (byte-exact), then the SDK opens Rust's NoteData. */
function sealPayloadOp(rec: Recipient, p: SealPayload, eph: Uint8Array, nonce: Uint8Array, hint: string, variant?: string): string {
  const out = orErr(() => { const nd = sdkNoteData(p, rec.pub, eph, nonce, hint); return `${nd.hint},${nd.data}`; });
  const post: Post | undefined = rec.priv === null ? undefined : (rust) => {
    if (rust.startsWith("ERR")) return null;
    try {
      const got = decodeRef(sdkOpen(rec.priv!, rust.split(",")[1]));
      return got === p.show ? null : `the SDK opened the Rust NoteData as ${got}, want ${p.show}`;
    } catch (e) { return `the SDK cannot open the Rust NoteData: ${errMsg(e)}`; }
  };
  push({
    op: "sealPayload", variant: variant ?? `${rec.variant}-${p.kind}-${p.width}`, ...payloadFields(p), recipient: rec.pub,
    eph: hexB(eph), nonce: hexB(nonce), hint,
  }, out, post);
  return out;
}

function sealOps() {
  sealPayloadOp(randRecipient(), randSealPayload(), randEph(), randNonce(), randHint());
  {
    const rec = randRecipient(), eph = randEph(), nonce = randNonce();
    const pt = chance(0.3) ? payloadBytes().pt : rnd(chance(0.3) ? pick([0, 1, 15, 16, 17, 63, 64, 65]) : randInt(300));
    const post: Post | undefined = rec.priv === null ? undefined : (rust) => {
      if (rust.startsWith("ERR")) return null;
      try {
        const got = hexB(sdkOpen(rec.priv!, rust));
        return got === hexB(pt) ? null : `the SDK opened the Rust ciphertext as ${got.slice(0, 80)}…`;
      } catch (e) { return `the SDK cannot open the Rust ciphertext: ${errMsg(e)}`; }
    };
    push({ op: "sealRaw", variant: rec.variant, pt: hexB(pt), recipient: rec.pub, eph: hexB(eph), nonce: hexB(nonce) },
      orErr(() => sdkSealRaw(pt, rec.pub, eph, nonce)), post);
  }
}

/** A variant of sealed NoteData.data that must not open, except "prefix-high-bit" (the same X25519 point). */
function mutate(data: string): { data: string; variant: string } {
  const b = unhex(data);
  switch (randInt(6)) {
    case 0: { const c = Uint8Array.from(b); c[randInt(c.length)] ^= 1 << randInt(8); return { data: hexB(c), variant: "bit-flip" }; }
    case 1: {
      const len = Math.min(b.length - 1, pick([0, 1, 31, 32, 33, 55, 56, 71, 72, b.length - 1]));
      return { data: hexB(b.slice(0, len)), variant: "truncated" };
    }
    case 2: return { data: hexB(Uint8Array.from([...b, ...rnd(1 + randInt(3))])), variant: "extended" };
    case 3: return { data: pick(LOW_ORDER) + data.slice(66), variant: "low-order-prefix" };
    case 4: { const c = Uint8Array.from(b); c[31] ^= 0x80; return { data: hexB(c), variant: "prefix-high-bit" }; }
    default: return { data: data.slice(0, 66) + hexB(rnd(24)).slice(2) + data.slice(66 + 48), variant: "other-nonce" };
  }
}
/** The SDK opening + both payload decoders, as Keys::open_note: "none" unless it is this key's and decodes. */
const sdkOpenNote = (priv: string, data: string): string => {
  try {
    const d = decodeRef(sdkOpen(priv, data));
    return d === ERR ? "none" : d;
  } catch (e) { rethrowHarness(e); return "none"; }
};

function openRawOp() {
  const priv = chance(0.1) ? pick([new Uint8Array(32), new Uint8Array(32).fill(0xff)]) : rnd(32);
  const pt = chance(0.3) ? payloadBytes().pt : rnd(randInt(200));
  const sealed = sdkSealRaw(pt, keyPair(priv).publicKey, randEph(), randNonce());
  const r = rand();
  const { data, variant } = r < 0.35 ? { data: sealed, variant: "valid" }
    : r < 0.5 ? { data: sdkSealRaw(pt, keyPair().publicKey, randEph(), randNonce()), variant: "other-key" }
      : r < 0.6 ? { data: hexB(rnd(randInt(120))), variant: "random" }
        : mutate(sealed);
  let out: string;
  try { out = hexB(sdkOpen(hexB(priv), data)); } catch (e) { rethrowHarness(e); out = "none"; }
  push({ op: "openRaw", variant, priv: hexB(priv), data }, out);
}

function openNoteOp() {
  const sig = "0x" + be32(randScalar()) + be32(randScalar()) + pick(V_OK), signer = randAddr(), index = randIndex();
  const k = cs.deriveKeysFromSignature({
    signature: sig, signerAddress: signer, revocableKeyIndex: "0x" + index.toString(16),
    addressHash: keccak256(toBytes(signer as `0x${string}`)),
  });
  const p = randSealPayload();
  const sealed = sdkNoteData(p, k.viewingPublicKey, randEph(), randNonce(), randHint()).data;
  const r = rand();
  let data: string, variant: string;
  if (r < 0.4) [data, variant] = [sealed, `sdk-${p.kind}`];
  else if (r < 0.55) {
    const q = payloadBytes();
    [data, variant] = [sdkSealRaw(q.pt, k.viewingPublicKey, randEph(), randNonce()), `plaintext-${q.variant}`];
  } else if (r < 0.65) [data, variant] = [sdkNoteData(p, keyPair().publicKey, randEph(), randNonce(), randHint()).data, "other-key"];
  else ({ data, variant } = mutate(sealed));
  push({ op: "openNote", variant, sig, signer, index: dec(index), data }, sdkOpenNote(k.viewingPrivateKey, data));
}

// ---------------------------------------------------------------- 10. ASP ciphertext
const aspEncode = (payload: object, aspPub: string, eph: Uint8Array, nonce: Uint8Array): string =>
  withRandom([eph, nonce], () => sdkUtils.encodeASPCipherText(payload, { aspPublicKey: aspPub }, { cryptoService: cs }));
/** Rust asp_ciphertext vs the SDK's pinned encodeASPCipherText (byte-exact), then decodeASPCipherText of Rust's. */
function aspPush(nah: bigint, token: string, value: bigint, ds: bigint, aspPub: string, aspPriv: string | null,
  eph: Uint8Array, nonce: Uint8Array, variant: string) {
  // Spelled as the Rust encoder writes it: EIP-55 token (what wallets pass the
  // SDK, as in vector C1), minimal-hex value.
  const payload = { noteAddressHash: h64(nah), tokenId: getAddress(token), value: hx(value), depositSecret: h64(ds), metadata: "0x0" };
  const post: Post | undefined = aspPriv === null ? undefined : (rust) => {
    if (rust.startsWith("ERR")) return null;
    try {
      const d = sdkUtils.decodeASPCipherText(rust, { aspPrivateKey: aspPriv }, { cryptoService: cs });
      const ok = BigInt(d.noteAddressHash) === nah && d.tokenId.toLowerCase() === token.toLowerCase()
        && BigInt(d.value) === value && BigInt(d.depositSecret) === ds && BigInt(d.metadata) === 0n;
      return ok ? null : `decodeASPCipherText of the Rust ciphertext gave ${JSON.stringify(d)}`;
    } catch (e) { return `decodeASPCipherText cannot read the Rust ciphertext: ${errMsg(e)}`; }
  };
  push({
    op: "aspCiphertext", variant, nah: dec(nah), token, value: dec(value), depositSecret: dec(ds), aspPub,
    eph: hexB(eph), nonce: hexB(nonce),
  }, orErr(() => aspEncode(payload, aspPub, eph, nonce)), post);
}
function aspOp() {
  const lowOrder = chance(0.1);
  const kp = keyPair();
  aspPush(randField(), randAddr(), randU128(), randField(), lowOrder ? pick(LOW_ORDER) : kp.publicKey,
    lowOrder ? null : kp.privateKey, randEph(), randNonce(), lowOrder ? "low-order" : "valid");
}

/**
 * Spec vectors C1 (deposit NoteData and its ASP ciphertext; scratchpad spec3/discovery.md "TEST VECTORS",
 * re-derived independently in Python): they pin the pinned-randomness use of the SDK encoders.
 */
function pinnedSealVectors() {
  const seq = (from: number, n: number) => Uint8Array.from(range(n), (i) => (from + i) & 0xff);
  const A = {
    sig: "0x" + "ab".repeat(64) + "1b", signer: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
    viewingPublicKey: "0x561d14ec99193812f74cf728aff2bcffdc2c762548ef2ba96f9d3fc684d5403b",
    viewingPrivateKey: "0x48d658ea285c22de3b72ddf39db4fac84af799f193b2e9c5cbfc4a4cd612ca68",
  };
  const C1_DATA = "0x64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f7071"
    + "72737475767778507b203108cd85823fe70b6a66cc87555a4901f886cd4ea4f011ba9ee10be2e598e1ab34cdbc7c4cff43e1b4b8f30d7661bd65"
    + "36545931b8fe13be626f714ce4ecda6c1eb90539138f934cc0b6b7f5132f3edf12ed1e3d09b1bc3159c243adc17e1c6aff1b12ac4c6dbbeb3c29"
    + "f08d2351d686";
  const C1_ASP = "0x489cebba7a166c619835fe12eedc581dbfc1b36de10c830e4f0bc1c48734864b1112131415161718191a1b1c1d1e1f2021222324"
    + "2526272895fbeefd1a5bd32ace1c5b24b2b0e306e1dab6aaf797d2dde8d85fd0fb3e553c86c09f2408993db4edf07eb09b3a7d8af125ae785afe38"
    + "89ce129b5c6e1a3e52c468bc156fe5ab7f254bbe73da6214cb648d21adb395691c86b16fad83a3f09ca050c879378cb134a68e27e5cd5c9c336c"
    + "d30b4b1a55001fc46c3c54b53bc4ce7f5c8d51bb703883343f60f81a3d27beb3f11c3ec870343f0036e74b06e1088868396fedc0657eda24ba08"
    + "9fd0369a1a450777326509121b1f91cb84ec0d51de98466a9c4663a96c51d1ac0ef0c304dbc1151e6e0ff371dc0a1d31ee4ca90a6db1c50b9a00"
    + "5c8f7a4de65d2ca3a64928fabc3f0da2b36893795cd36332b6cd89bdb63828cdb59cd91fe45a35a009d42627ae0d18dae5bf834b922af89ef2ce6d";
  const nah = 0x005768cac1047796c665cfc40377ac318a57418807b938ffce99a50b538c193cn;
  const label = 0x16a22483a5f8699777ad5f2dd16a7248efcda59dd2fa39357debcbfce7be4516n;
  const ds = BigInt(hexB(seq(0x21, 32))), value = 0x2386f26fc10000n;
  const p = sealPayload("full", "minimal", BigInt(hexB(seq(0x01, 32))), value, NATIVE_ASSET_ADDRESS, label);
  const out = sealPayloadOp({ pub: A.viewingPublicKey, priv: A.viewingPrivateKey, variant: "C1" }, p, seq(0x41, 32), seq(0x61, 24),
    hexB(seq(0x81, 32)), "pinned-C1");
  if (out.split(",")[1] !== C1_DATA) throw new Error("pinned C1 NoteData vector mismatch");
  push({ op: "openNote", variant: "pinned-C1", sig: A.sig, signer: A.signer, index: "0", data: C1_DATA }, p.show);
  const aspPriv = hexB(seq(0xc1, 32)), aspPub = "0x3a553d74792d727efa9b9a4cde3da1ad93f1a2d0c09cb639b1a3c0fda14cbe24";
  const vectorPayload = {
    noteAddressHash: h64(nah), tokenId: NATIVE_ASSET_ADDRESS, value: hx(value), depositSecret: h64(ds), metadata: "0x0",
  };
  if (aspEncode(vectorPayload, aspPub, seq(0xe1, 32), seq(0x11, 24)) !== C1_ASP) throw new Error("pinned C1 ASP vector mismatch");
  // Rust writes the token in lowercase (the vector's JSON keeps the caller's checksum case), so its bytes differ
  // from C1_ASP only inside the ciphertext; the reference is the SDK's encoding of the lowercase spelling.
  aspPush(nah, NATIVE_ASSET_ADDRESS, value, ds, aspPub, aspPriv, seq(0xe1, 32), seq(0x11, 24), "pinned-C1");
}

// ---------------------------------------------------------------- 11. calldata
// Selectors per the contracts (cast sig); every ABI the harness encodes or decodes with is checked against them.
const SEL: Record<string, string> = {
  deposit: "0x5dc67ea4", transact: "0x85afaff4", relay: "0xace97342", relayBatch: "0xc4056d6b", ragequit: "0x769284c2",
  setAuthPolicy: "0x735aeddc", setAuthPolicyWithSig: "0xe6c97c2b", updateAuthPolicy: "0x8e0b26e3", setViewingKey: "0x73897d65",
};
const PROOF_T = "(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[][] pubSignals)";
const TP_T = "(address processor, bytes data)", ND_T = "(bytes32 hint, bytes data)";
// What the SDK does not export at runtime (POOL_VAULT_TRANSACT_ABI / _RAGEQUIT_ABI) or never encodes (relay, WithSig).
const EXTRA_ABI = parseAbi([
  `function transact(${PROOF_T} _proof, ${TP_T} _transactParams, ${ND_T}[] _noteData)`,
  `function relay(${PROOF_T} _proof, ${TP_T} _transactParams, ${ND_T}[] _noteData) payable`,
  "function ragequit((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[7] pubSignals) _proof)",
  "function setAuthPolicyWithSig(address _account, uint256 _authDigest, uint256 _nullifyingKeyHash, uint256 _deadline, bytes _signature)",
] as any) as any[];
const LIVE_ABI = [...ENTRYPOINT_DEPOSIT_ABI, ...PP_RELAY_BATCH_ABI, ...KEYSTORE_WRITE_ABI, ...EXTRA_ABI];
for (const item of LIVE_ABI) {
  if (item.type !== "function") continue;
  const got = toFunctionSelector(item);
  if (SEL[item.name] !== got) throw new Error(`selector of ${item.name}: ${got}, want ${SEL[item.name]}`);
}

const POOL_VAULT = "0x09b94d3127019298757A6ceeB7911922085f7C01";
const ENTRYPOINT = "0xEB3e3961008952348445513e418ad6F43C23ca9a";
const KEYSTORE = "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73";
// The SDK's chain adapters encode offline (no RPC is touched by encode*).
const pvAdapter = new EvmPoolVaultChainAdapter({ rpcInteractor: {}, contractAddress: POOL_VAULT });
const epAdapter = new EvmEntrypointChainAdapter({ rpcInteractor: {}, contractAddress: ENTRYPOINT });
const ksAdapter = new EvmKeystoreChainAdapter({ rpcInteractor: {}, contractAddress: KEYSTORE });
const relayBatchCodec = new EvmRelayBatchCodec();
// PoolSessionDeposit.computeMsgValue only needs its address comparator.
const sdkDeposit = Object.assign(Object.create(PoolSessionDeposit.prototype), {
  addressEqualityComparator: new EvmAddressEqualityComparator(),
});

const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n; // BN254 base field
const EDGE_FQ = [0n, 1n, 2n, Q - 1n, Q - 2n, 1n << 253n, U128_MAX];
const randFq = () => (chance(0.12) ? pick(EDGE_FQ) : randBelow(Q));
type RawProof = { a: bigint[]; b: bigint[][]; c: bigint[]; signals: bigint[] };
/** Random proof points (any coordinates below q; on-curve does not matter for encoding). */
const randProof = (nSignals: number): RawProof => ({
  a: [randFq(), randFq()], b: [[randFq(), randFq()], [randFq(), randFq()]], c: [randFq(), randFq()],
  signals: range(nSignals).map(randField),
});
/** The Rust op's proof: snarkjs coordinate order (the G2 swap is the library's job). */
const rustProof = (p: RawProof) => ({ a: p.a.map(dec), b: p.b.map((r) => r.map(dec)), c: p.c.map(dec), signals: p.signals.map(dec) });
const snarkjsProof = (p: RawProof) => ({
  proof: {
    pi_a: [...p.a.map(dec), "1"], pi_b: [...p.b.map((r) => r.map(dec)), ["1", "0"]], pi_c: [...p.c.map(dec), "1"],
    protocol: "groth16", curve: "bn128",
  },
  publicSignals: p.signals.map(dec),
});
const chainProof = (p: RawProof) => ProofService.prototype.formatForChain.call(null, snarkjsProof(p));
const regroup = (p: RawProof, n: number, m: number) =>
  TransactOrchestrator.prototype.restructureTransactPubSignals.call(null, snarkjsProof(p), n, m);
const proofStruct = (fp: any, groups: readonly (readonly bigint[])[]) => ({
  pA: fp.pA.map(String), pB: fp.pB.map((r: bigint[]) => r.map(String)), pC: fp.pC.map(String),
  pubSignals: groups.map((g) => g.map(String)),
});
/** Rust refuses a shape no transact circuit / verifier exists for, or a wrong signal count (README). */
const shapeOk = (p: RawProof, n: number, m: number) => n >= 1 && n <= 5 && m >= 1 && m <= 5 && p.signals.length === n + m + 6;
function randShape() {
  let n = 1 + randInt(5), m = 1 + randInt(5), nSignals = n + m + 6, variant = "ok";
  const r = rand();
  if (r < 0.05) { n = pick([0, 6]); nSignals = n + m + 6; variant = "bad-n"; }
  else if (r < 0.1) { m = pick([0, 6]); nSignals = n + m + 6; variant = "bad-m"; }
  else if (r < 0.16) { nSignals = Math.max(0, nSignals + pick([-1, 1, -nSignals])); variant = "bad-count"; }
  return { n, m, nSignals, variant };
}
const randNoteDatas = () => range(randInt(5)).map(() => (chance(0.1) ? { ...EMPTY_NOTE_DATA } : randNoteData()));
/** relay TransactParams.data: a PayoutRouting, a zero recipient, trailing bytes, dirty address padding, short, random. */
function relayData(): { data: string; variant: string } {
  const routing = randRouting();
  const r = rand();
  if (r < 0.5) return { data: codec.encode(routing), variant: "routing" };
  if (r < 0.62) return { data: codec.encode({ ...routing, recipient: EMPTY_ADDRESS }), variant: "zero-recipient" };
  if (r < 0.72) return { data: codec.encode(routing) + hexB(rnd(1 + randInt(64))).slice(2), variant: "trailing" };
  if (r < 0.82) {
    const b = unhex(codec.encode(chance(0.3) ? { ...routing, recipient: EMPTY_ADDRESS } : routing));
    b.set(rnd(12), chance(0.7) ? 0 : 32); // non-zero high bytes in the recipient (or feeRecipient) word
    return { data: hexB(b), variant: "dirty-address" };
  }
  if (r < 0.9) return { data: hexB(rnd(pick([0, 1, 31, 32, 64, 96, 127]))), variant: "short" };
  return { data: hexB(rnd(128 + randInt(100))), variant: "random" };
}
/** What Rust's relay_calldata must return: the SDK's transact argument encoding under relay's selector, or ERR. */
async function relayRef(fp: any, groups: any, tp: { processor: string; data: string }, nd: any[]): Promise<string> {
  let routing: any = null;
  try { routing = codec.decode(tp.data); } catch {}
  if (routing === null || BigInt(routing.recipient) === 0n) return ERR;
  return SEL.relay + (await pvAdapter.encodeTransact(fp, groups, tp, nd)).data.slice(10);
}

async function calldataOps() {
  {
    const nSig = chance(0.9) ? 4 : pick([0, 3, 5, 7]);
    const p = randProof(nSig), nd = chance(0.15) ? { ...EMPTY_NOTE_DATA } : randNoteData();
    const asp = chance(0.15) ? "0x" : hexB(rnd(chance(0.3) ? 344 : randInt(400)));
    push({ op: "depositCalldata", variant: nSig === 4 ? "ok" : "bad-count", proof: rustProof(p), noteData: nd, asp },
      await orErrAsync(async () => (await epAdapter.encodeDeposit(chainProof(p), nd, asp, "0x0")).data));
  }
  {
    const sh = randShape(), p = randProof(sh.nSignals), nd = randNoteDatas(), tp = randTransactParams();
    const ok = shapeOk(p, sh.n, sh.m);
    const shape = { proof: rustProof(p), n: String(sh.n), m: String(sh.m) };
    const sdkTransact = async (t: { processor: string; data: string }) =>
      (await pvAdapter.encodeTransact(chainProof(p), regroup(p, sh.n, sh.m), t, nd)).data;
    const t: Op = { op: "transactCalldata", variant: sh.variant, ...shape, processor: tp.processor, data: tp.data, noteData: nd };
    if (!ok && (await orErrAsync(() => sdkTransact(tp))) !== ERR) t.rustStricter = "no such transact circuit / signal count";
    push(t, ok ? await sdkTransact(tp) : ERR);

    const rd = relayData(), rtp = { processor: randAddr(), data: rd.data };
    push({ op: "relayCalldata", variant: ok ? rd.variant : sh.variant, ...shape, processor: rtp.processor, data: rtp.data, noteData: nd },
      ok ? await relayRef(chainProof(p), regroup(p, sh.n, sh.m), rtp, nd) : ERR);

    const g: Op = { op: "transactProof", variant: sh.variant, ...shape };
    if (!ok && orErr(() => canon(proofStruct(chainProof(p), regroup(p, sh.n, sh.m)))) !== ERR) g.rustStricter = "no such transact circuit / signal count";
    push(g, ok ? canon(proofStruct(chainProof(p), regroup(p, sh.n, sh.m))) : ERR);
  }
  {
    const nSig = chance(0.9) ? 7 : pick([0, 4, 6, 8]);
    const p = randProof(nSig);
    push({ op: "ragequitCalldata", variant: nSig === 7 ? "ok" : "bad-count", proof: rustProof(p) },
      await orErrAsync(async () => (await pvAdapter.encodeRagequit(chainProof(p))).data));
  }
  {
    const ad = randField(), nkh = randField();
    push({ op: "setAuthPolicyCalldata", authDigest: dec(ad), nullifyingKeyHash: dec(nkh) },
      (await ksAdapter.encodeSetAuthPolicy(spell(ad), spell(nkh))).data);
  }
  {
    const keystore = randAddr(), ad = randField(), nkh = randField(), deadline = randU64();
    const chainId = chance(0.5) ? 11155111n : randBits(64);
    let account = randAddr(), signature: string, variant = "random-sig";
    if (chance(0.3)) {
      const acct = privateKeyToAccount(`0x${be32(randScalar())}`);
      account = chance(0.5) ? acct.address : acct.address.toLowerCase();
      signature = await acct.signTypedData(buildSetAuthPolicyTypedData({
        keystoreAddress: keystore, chainId, account, authDigest: spell(ad), nullifyingKeyHash: spell(nkh), deadline: spell(deadline),
      }));
      variant = "real-sig";
    } else signature = hexB(rnd(pick([0, 1, 64, 65, 65, 65, 66, 96, 130])));
    push({
      op: "setAuthPolicyWithSigCalldata", variant, keystore, chainId: dec(chainId), account, authDigest: dec(ad),
      nullifyingKeyHash: dec(nkh), deadline: dec(deadline), signature,
    }, encodeFunctionData({ abi: EXTRA_ABI, functionName: "setAuthPolicyWithSig", args: [account, ad, nkh, deadline, signature] }));
  }
  {
    const old = randField(), neu = randField();
    let sibs: string[], variant: string;
    const r = rand();
    if (r < 0.45) {
      const leaves = range(randSize()).map(() => h64(randField()));
      sibs = (await merkle.generateMerkleProof(leaves, pick(leaves))).siblings;
      variant = "leanimt-proof";
    } else if (r < 0.9) {
      sibs = range(randInt(19)).map(() => spell(randField()));
      variant = "random";
    } else {
      sibs = range(19 + randInt(3)).map(() => spell(randField()));
      variant = "too-deep";
    }
    const op: Op = { op: "updateAuthPolicyCalldata", variant, old: dec(old), new: dec(neu), siblings: sibs.map(D) };
    // PoolSessionKeystore pads the LeanIMT proof to KEYSTORE_MAX_DEPTH with MerkleService.padSiblings.
    const sdk = (await ksAdapter.encodeUpdateAuthPolicy(spell(old), spell(neu), merkle.padSiblings(sibs, S.KEYSTORE_MAX_DEPTH))).data;
    if (sibs.length > S.KEYSTORE_MAX_DEPTH) op.rustStricter = "more than KEYSTORE_MAX_DEPTH siblings";
    push(op, sibs.length > S.KEYSTORE_MAX_DEPTH ? ERR : sdk);
  }
  {
    const r = rand();
    const key = r < 0.5 ? keyPair().publicKey : r < 0.7 ? hexB(rnd(32)) : pick(["0x" + "ff".repeat(32), ...LOW_ORDER]);
    push({ op: "setViewingKeyCalldata", key }, (await ksAdapter.encodeSetViewingKey(key)).data);
  }
  {
    const nm = () => (chance(0.5) ? 1 + randInt(5) : chance(0.5) ? pick([0, 6, 255]) : randInt(256));
    const n = nm(), m = nm();
    push({ op: "verifierKey", n: String(n), m: String(m) },
      keccak256(encodeAbiParameters([{ type: "uint256" }, { type: "uint256" }], [BigInt(n), BigInt(m)])));
  }
  {
    const value = randU128();
    const bps = chance(0.5) ? pick([0n, 1n, 50n, 100n, 9999n, 10000n, 10001n, 1n << 64n, U128_MAX])
      : chance(0.5) ? randBits(14) : randBits(128);
    push({ op: "depositCost", value: dec(value), bps: dec(bps) },
      BigInt(sdkDeposit.computeMsgValue(NATIVE_ASSET_ADDRESS, hx(value), bps)).toString());
  }
}

// ---------------------------------------------------------------- 12. live Sepolia v9 calldata
// [tx hash, first 8 bytes of keccak256(input)]: every Entrypoint.deposit, PoolVault.transact /
// ragequit, relay, relayBatch and Keystore call kind seen on Sepolia v9 (blocks 10932354..11983700),
// across all transact shapes and callers. Inputs come from LIVE_FILE (a JSON array of txs), a
// tmpdir cache, or eth_getTransactionByHash on LIVE_RPC (read-only); LIVE=0 skips.
const LIVE_TXS: [string, string][] = [
  ["0x1f4b3315b779129e4e6fad6c3233c0a74ef4487774fd66acb8de68668a6a623e", "32e68b0a282c628a"],
  ["0xcb65ce534e42b1a6e4635ea594ec9e1e5310cae53fff1f03df148f884507eae1", "1c9a0480cbf6eab3"],
  ["0x8d6b689eed2deb9ef330b78625622c448e9765492b6a2fee01afc2c427f0145e", "2937b19dd08f0425"],
  ["0x680a6afd01e3b80ed1561c732a93860ba74b0d60109fa9b75c135283662dfdcc", "2dbf5e8a5001ea34"],
  ["0x591b354c459d9e9cd3270f4fd888980e845b5ba8c6b87429cdd4c3e44c6e8845", "b9ff3b2e63b0ca52"],
  ["0x28104335077503dc45617b7809a9ecfa6527e01baf4d89d8d91353c0121bb92e", "8de287eee4c69cbf"],
  ["0xaa06127db5e66fe68eeea1eea6718ee21293d58abe63cb37f7856967b5ee6dfc", "597f936ff49c3616"],
  ["0x95f5032e2cb1f421c5010b02a47741051a48898763a24e2ac198960ecddf16e8", "dd641948c6b006a2"],
  ["0x5bd81746b78e1d230e8e2d76c3335c9583fb10019f2ba07ba6843c8fde0a7ce3", "8256d0ef6c2bb7be"],
  ["0x02abfdea8cd958ccc1806dfd33f6d9449f885746dcd9cfc3bad8019cdc5d62b5", "f50998e90dc858cd"],
  ["0x9d07c15b3e06935711945286197cc83e7b13c35b6fb6df319a145c15499d0aae", "808da2d1d2c2a404"],
  ["0x3cf4240e60078294fa3f695be0f47a9bb05ca33c0eb334b27bb3f42d930d82af", "daa74d611bbb6f54"],
  ["0xd4559c9a0d50f7e451b4c882ec897c9c173a1eb5303312c9c36178f9b8a3db12", "1e004e779027e803"],
  ["0x6497a4cc39563c0cd6ac110264865f433a180897f6f8a23dec66a9d9b15a89ed", "90d05ef4daab8423"],
  ["0x267a632187d9ad4354611f4ababc4323d844ab6d21af20de45f4f3041b02799d", "1e6401d5a492de0f"],
  ["0xad9a2b6b0b97b388378002603f774d1bff0fd60d871e46ebd03680da24d5a803", "0d9a852dbcdf39a6"],
  ["0xcdbaa22a56002e1c00bb9d292d8c2b1838e3f4a7cc80df461be56b7c4ef15922", "ff4ae67e1d73fcaf"],
  ["0x194509b07845405d8f467d43a9d71e1925f15fcc2d2b2779c6fadb97ce697fe8", "0b9fa0071439b888"],
  ["0xbfb52bddf29de154d25a4583d4ceff38728cdde59ef2bca9d722309d92e84b30", "771ed30f7451a590"],
  ["0xbef3906d29b16ce9564c7e638ebd78bb158a6be0f3751a69574d53ce08d01a69", "f9510ed1d585f28b"],
  ["0xc7f9abd5128b2d4ddbd22f2134847d2515b28c2d9877c5f8000195dab46cfe56", "337b15705c9803a2"],
  ["0x09293abe1a595422a63a7b0bc317f0be02c8f8c87ac2320ce98a92d265578f90", "890c627ac28e8ba0"],
  ["0x6c7778f9affbfab7da9df8b130421993884b1cbd850af48f9d9d5f5cd4251792", "0a25247958cd8342"],
  ["0x69dd5539c6d29f2e74c8b37c5cc4df839029fe4735e5038d1da462c8293f6b44", "b669551fbc70765f"],
  ["0x05f773622dc190d21f276e68d19b2bd5a035abe9c3060000b4141e8b33084e26", "cfe7439c2798599b"],
  ["0xb0a9804bb5ba18128b3e7deadc58f9fc523f59232702263c13c19dd79dbd647e", "f9d9ddb08f08f0d8"],
  ["0x866463dcc1b22d479526fc1aee8b1f5ba4a04d7ee8af2d8b9c3a4ca68a602691", "e542d91560279574"],
  ["0x88313b600c655eaf5b57b2b71523ed383dd42fe4bdf695061c073bf92330c108", "b4424ff804d51b3e"],
  ["0x07ed041c051664e5653bd51a3c62c8b7a62a4762a35a138e4cd68979c04d4e88", "5bee5fe97baedaf6"],
  ["0xbff4707adec9001cdd1da1ab1573ef5b72b05884f84ba8b5d1f7b60593b039e1", "6829c4a11e656f9e"],
  ["0x107d24424e0d3ea7f70d373aa2436edb5d169168c662c15b47b178580c097efc", "c9ba105af5205fc4"],
  ["0x7ea2b370c8fc7722ce6e30428690f2aff0f7e3dc8de0587866dbd6c5f5e13a81", "7f41b7a8fa076993"],
  ["0x6ff2c05336c132f67eb40d2c873a461a4e6b7d01ac6dfba8999e5496c2b6f9b1", "c4adb2bb802a46e2"],
  ["0x35590e9b0441d19b683b6b0f67b5056da89565cd57933f9d7563bbcf0659e470", "5b99f7a500edca1f"],
  ["0xae3d299afd65fbcaca37a1d78a098671ccf88537c2d500b7f2d788159c1f017e", "1b71040ac22e4b0f"],
  ["0x4dbb465233c726375caab4b06eb5989865b5303b02db639bd81e0fdbf5bd4115", "f5be007ff35307f0"],
  ["0x13517bb3c063e8c32bda4997d9152eeb4a95716bba8677792383530026454ec1", "b9d000f834223066"],
  ["0xde1e8152d97a1f0b1358abb83fd98bf9b78bdca0a7bd2fdba7d5b4d97f2f5924", "9ad08f54a09ae512"],
  ["0x26e2768503bf059779915556acba2c9d5e8033ebd2fe197c127f4d18bbfa524c", "4c98baecf4cc75f8"],
  ["0xb95e1df61c47ae2d0f8300d6429aea8cfd711ec9bf23f8225391300c062c8fff", "af53d0c064bf554c"],
  ["0x260b1a45150ea8c2e50c90ff264e42e905779c9a74ddb8c53467ff6705c48c66", "8c7a66f34385827b"],
  ["0xb3049d86915b9a1176b7b3f0d836610d92273af10e798fd3c91138f8c7e6ab92", "3a17f424b396167a"],
  ["0xd7db0a78ee9509d48e4cdac3864b5ff49a4806f7cbfc44f5939ab4bcee3432fc", "1f3e3eb1e273dba2"],
  ["0x1a05b85823e437fa3c133fc8e44a20d1acc390ac18fa55f16fb13d13a865d268", "045c7cdc23bae2a3"],
  ["0x6948c848fe9feb6ce7a90245e7db9184e5b17a0a687df06915a8f298087cd8ed", "16d2629958cbc669"],
  ["0x9e8ea723d826f137be9ddaf0e23ccec268bf64c7200cb412bf02f882d38a231a", "3b54603608863444"],
  ["0x57c20c18733b9e1573dec3f88855b8166192ab0a6e7dfc305ff699f9ee62e6c9", "315a6dab22f1553a"],
  ["0x4df229eb1c6121ee79cfb5201205cd67306353cb1e64b19d98400df5a1e1fae1", "1fc7f5016727e8a5"],
  ["0xac91066450db0846cf1baf5dfc95b8edeb2039bcacb35951c09324de241bfac1", "f0d793aa56628f05"],
  ["0x284813c94de1b376cea38fb8b0ca6f519788b9d001666b999ea92813da78a91b", "4eb688b57640f96a"],
  ["0x49dcb440e36e6ee380cecb08648d1a1e8840dabc9f6f76d1a8140adec3f55c6b", "4da4fa3c70ede325"],
  ["0x3d53ae9f18d02e58ce24c002268a6f5fb5458b114b38df03216b69f39331e570", "19d4c378dbe4a1d7"],
  ["0xe516f0514033674fc07521340ebc4a6f28725ea0fb20c55f37e7b755ec5260f7", "b0addb1441b2f203"],
  ["0xfd894a907dc15c5cf3914f11268532741f2d34fbf408332af203aebaa4cbcd75", "1dada82fa571ad13"],
  ["0x68352dfd1217c26a8dc7dc9f24382b270c8dab5c90e3116746282138381d36fb", "9e9998ec90895898"],
  ["0x2f3de19896df3e949f17a2815f0be1534ddbe14fcc10f48c6b8deaac0dab271c", "a40876ba732cf79e"],
  ["0x0e19e7cad9650790c95f01ba3162fc00caf094be3fe67db6f7082a1ae70b055b", "060090878e2deb66"],
  ["0xb296f894a6722feb73d27297ac00bd13b30770ddc96ed3d9b032e300dee721b7", "6912edf9657fb3f0"],
  ["0x7da6415542218893189634f7d17bdc018c85511e5874f9407317080f29970591", "e192f091194c1bf5"],
  ["0x61c80310793b8dad6b0402d909851a672cd14d8d976affb15124fa2aee696e79", "d00397f70c6dfa9a"],
  ["0x18c34645c571027862a94375ebbcbf03caf162a88402321640ec15b0bca03e68", "203e567d50fd4633"],
  ["0x72bb812c6b5076f197380eef29c04cc4b5a57e07feea38a4c59485eb7b737598", "3e85316dc7e64ec2"],
  ["0x1c0f5c016be77c3167a1212e8742ec5687acf805c144aed0da2ab935232b977f", "ac3633b0c932ea24"],
  ["0x029083a6d08d4708f59f9c2e31f3a674d2cf9fb4cea6f6a0c1053c24eb3d8702", "4e6a91ba35ad403e"],
  ["0xc35ff2e0fe94eb27412669a51b7f22cf3c6ca4b212047798ec6623ba4beb8f68", "c452a06e286041c4"],
  ["0x1575b2fa00212dd20c0d7269eda00a19f091dbb65b9864b575be40bc7ff337e0", "45264a6eb3a3c19e"],
  ["0xc11b44c9a51ea0532d44b05ad2cac1e866553e72b80b4524ad8cb0e7211e06c8", "8f2a3a0c1772e85b"],
  ["0xc3030e9de2e2074edab256bdc209f271ccc4b2fd67d2a14a47313fd15b58456b", "568076d132af7cd0"],
  ["0x1da789df64efd8ac64aebc96cec7785eddb1d9a5bccccf8f6a31f45e5636845a", "2c2fc4480aa9330c"],
  ["0x0dfd26b0e172c8c6cb23944f7501ff288758ffc2dd138b354cd5f8a46c0e34c9", "17fe2a73f34d96bd"],
  ["0x4dc2d8c613e443f80ce1c5da74c9182410642450e376744a35abbedf2426bb1e", "0f62fc11f1325efa"],
  ["0xd7a6a273be3faacc460cf21dc7368bb5ab0fbbcf8fc9e0e4f575e74d794b3eca", "9f9e0bb683204cbe"],
  ["0x6ff10c213efdd281b1a77e4ba16255ef5b206f53cdd1fa8419c628bfadf90e12", "479155468fba84c5"],
  ["0x8cb0d369c9cdf78664bf7d5dea84a1b8112a73ab623695f437ca1dd38f27c9a1", "fde32ece53a11147"],
  ["0x0434d4565a60c572e5dcebd2495d55a91b30e0364a392f5cc7508f6851c4489e", "43ca853f4d36cb62"],
  ["0x31a8fb5de956f540cbf10520a3c85f6776eb15ebaaac688d0e2ea64aeb4a4d1c", "58ba24531c756306"],
  ["0x97e1d668dfda5b3eae766d42ad22402dc46574eefee9a2944a92ebdbc40b5ab8", "e246ef64eddeb033"],
  ["0x9b3cb169c404eac5f0207bdba24a3e2fa70e379ab3295a57b40d52c58311ea91", "4a5a2794068bb657"],
  ["0x88b544d13455d70997e671abe07fb9b233872b60f900c9d5b1654210aea9489e", "1bbdb46bda15c37b"],
  ["0x9446d6784028c6362e977d791027ac93c201382f73f002631e9897523adcb760", "c62b4286159981ae"],
  ["0x1b1dd4e697a8e94dc0b8ccc4cc880c3d1621cd05ed4b205195ca2adb075bda31", "31e383718923393a"],
  ["0xbc4f3d89325eb8b771acfb9c0f1f7d3c9bffc12973431d413fb1fd7142b09966", "71028bc701bc34e0"],
  ["0xe06244d02abf65d1cae19d9cddd9ca764fb3a2efd43059b7092a2abddca53d9c", "45bac1f40b16e92e"],
  ["0xb8da96806fb2301571954c8bac8c3a4cabd4fbc641f666411e67f9a9386eecf5", "1fc665f01278e8c5"],
  ["0xcddb6f31864b709f63ca37c9591b374a7a76687385edfe1116e3c7d4b2a04b48", "5706bdd3ad6514ef"],
  ["0x677eb3597bea6d234339ec2faee53e3a5f4d3bd8c6471723b38e392ac027ee76", "4eac56c12e0da06a"],
  ["0xd2ee776e2a3a9a75bf22320697456e1b916a14dfdb6a85e1afc4dfecc7607e7a", "a4720bc669ac49c1"],
  ["0x148d57d8d0e93b33dc8430e4d012541af8a97eb0b6aa0ede9d5ee369f835e2ba", "5ccff584734b8fe0"],
  ["0xda93e4309288ed134ef6e5dca716c36caee5b26e5b6bd841ea4467db2cae549c", "d047fee7776f07f5"],
  ["0x77b6054776d8611cf44e6487197aeca62331a949dd5b9486b3a12d46c4c49eb4", "b513902d4b9e8ff7"],
  ["0x34d1a74fb4b117d6350679f8474a35169711c7850962f40780372afa533ff748", "81b49dc884f82e39"],
  ["0x99f4c2fb186d1f5d3dd7b02fcf14baa06b8d021f35e7778292a9927b81121486", "d42f5fb237d8b811"],
  ["0xf4f2f9b52fde388beb674ce958bdedcce09fda931d4570a7d1e6a4f84e08dc08", "5a784b2fa77ffb84"],
  ["0x71d4a150433d8182542548cdf68b3ade9ea223afe4dd5af71157def345c40363", "d8659fe800053eef"],
  ["0x36fc91ec4c3ebc811a96d4f4645f97c6f0dd53f661e97dd9108b40c5cda70d6f", "48a7b9f0dabfb385"],
  ["0x84f06b60d17557a4ec5587a311fb171ce6fd5020a893935a969ac93a81e22823", "16da6c1d5698659f"],
  ["0x7b4be645ac53d1bcb8c6ac662e1da4ea0ed3996fde23b6e4dc63121769a193b0", "8f08559051429d68"],
  ["0xcef962b48b1b88e140585a1187359cfe67be0696aea2dc41e58b36f6cf9526c2", "2ecba49fbf877b6d"],
  ["0x92c7d8939ae7ee4547688a133dfe8720e3454ea11d9808e7499f1344d8693844", "0cfeb276092231cb"],
  ["0x100a6e6a37a7cab1106ab91d6ca99d71330e4de3b4295f346773e28220b8de78", "7c93e98910357d34"],
  ["0xf07f39dccbb004c2bbaeccd7c1fd43921d0403f086ea119f2cc11d1c30b390f4", "8b0eaeadd889c4a8"],
  ["0x6df4619a0130e30fb51774dcdfc0891bfe625e0b0ef06034cbb918793bbb0c7b", "010b76083b1d0202"],
  ["0xc15a5c52b476c663c5dd0586dbae9ef9028a528da28807eea97ba73755ae349c", "caec8b8e67b67a6d"],
  ["0x377bee57c6091dc821d83738b3182cbd4f692a51a221ba3bb5b929859cb1ccba", "d24e98c1ddc0f7f4"],
  ["0x104944a238a85ef7719c0040b1d2a4cf6c0868608f0a4f544c48370ab6093cab", "843fe294e481d5d7"],
  ["0x624c6b77c16ff517c0b0b40b1daaea2048e88b69b19a4bb3ef70814c514e8706", "a6492f337eab4fca"],
  ["0x81fe0682735fa3d1c9b5df084e89eceaa203e59cdcada7dca6d8f72d32953e0c", "0433bb3fd1b3be37"],
  ["0x10fee849c8dc21e02c6f817d0486f2bc844771a991eba96d7284d81c8271041e", "b8a94e3030b1adc1"],
  ["0xad44df7a150b186294cc82d2a96e97a7e67d6959ece2c8b821935a786d2a6713", "85dcf3dc4a66899f"],
  ["0x4615facfeeb8795ea60e470ff07ca486bdbb718e89f31f5aea3288d2bc0cfcaa", "adaf4ea443fc95e2"],
  ["0xf993806ca8a20bd05b6b8bd99f4da9e5fb900c9776c2a94b3b5f7ece2a4d7716", "bd37653feb973ea0"],
  ["0xb7f8ef496b73213c7fe4df8c167d4bbabbd9c6e1ab21c86845b0d3120fe89f2f", "954e040dd10d02f3"],
  ["0xfe73f9a77ce407619e5c552204c34ea1b71ca7b527d69a9ddc04f1d12e38573b", "4718527fecf932fd"],
];
const LIVE_RPC = process.env.LIVE_RPC ?? "https://sepolia.gateway.tenderly.co";
async function rpcBatch(calls: { method: string; params: unknown[] }[]): Promise<any[]> {
  const body = JSON.stringify(calls.map((c, id) => ({ jsonrpc: "2.0", id, ...c })));
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(LIVE_RPC, { method: "POST", headers: { "content-type": "application/json" }, body });
    if (res.status === 429 && attempt < 8) { await Bun.sleep(1500 * (attempt + 1)); continue; }
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${LIVE_RPC}`);
    const json = await res.json();
    return (Array.isArray(json) ? json : [json]).sort((a: any, b: any) => a.id - b.id).map((x: any) => {
      if (x.error) throw new Error(JSON.stringify(x.error));
      return x.result;
    });
  }
}
async function loadLive(): Promise<{ txs: any[]; note: string }> {
  if (process.env.LIVE === "0") return { txs: [], note: "skipped (LIVE=0)" };
  const tag = keccak256(toHex(LIVE_TXS.map((t) => t.join(":")).join(","))).slice(2, 14);
  const cache = join(tmpdir(), `pp-differential-v2-live-${tag}.json`);
  let txs: any[], source: string;
  try {
    if (process.env.LIVE_FILE) [txs, source] = [JSON.parse(readFileSync(process.env.LIVE_FILE, "utf8")), process.env.LIVE_FILE];
    else if (existsSync(cache)) [txs, source] = [JSON.parse(readFileSync(cache, "utf8")), cache];
    else {
      txs = [];
      for (let i = 0; i < LIVE_TXS.length; i += 10) {
        txs.push(...await rpcBatch(LIVE_TXS.slice(i, i + 10).map(([h]) => ({ method: "eth_getTransactionByHash", params: [h] }))));
      }
      source = LIVE_RPC;
    }
  } catch (e) {
    return { txs: [], note: `UNAVAILABLE (${errMsg(e)}): live calldata NOT checked` };
  }
  const byHash = new Map(txs.filter(Boolean).map((t) => [String(t.hash).toLowerCase(), t]));
  const out = LIVE_TXS.map(([h, k]) => {
    const t = byHash.get(h);
    if (!t) throw new Error(`live tx ${h} missing from ${source}`);
    if (keccak256(t.input).slice(2, 2 + k.length) !== k) throw new Error(`live tx ${h}: input does not match its keccak (${source})`);
    return { hash: h, to: t.to, value: t.value, input: String(t.input).toLowerCase() };
  });
  if (source === LIVE_RPC) writeFileSync(cache, JSON.stringify(out));
  return { txs: out, note: `${out.length} txs from ${source}` };
}

let oracleFailures = 0;
const oracle = (ok: boolean, what: string) => {
  if (!ok) { oracleFailures++; console.error(`ORACLE: the SDK does not reproduce the live ${what}`); }
};
/** A decoded on-chain proof back in snarkjs order (pB pairs un-swapped) for the Rust op. */
const fromChain = (pr: any, signals: readonly bigint[]) => ({
  a: pr.pA.map(dec), b: [[dec(pr.pB[0][1]), dec(pr.pB[0][0])], [dec(pr.pB[1][1]), dec(pr.pB[1][0])]], c: pr.pC.map(dec),
  signals: signals.map(dec),
});
const ndJson = (nds: readonly any[]) => nds.map((x) => ({ hint: x.hint, data: x.data }));
let liveTxCount = 0;

async function liveTransact(live: string, pr: any, tp: any, nds: any[], relayInput: string | null, argsHex: string) {
  const g: bigint[][] = pr.pubSignals;
  if (g.length !== 8 || g.slice(2).some((x) => x.length !== 1)) throw new Error(`live ${live}: pubSignals are not [N, M, 1 x 6]`);
  const [n, m] = [g[0].length, g[1].length];
  oracle((await pvAdapter.encodeTransact(pr, g, tp, nds)).data.slice(10) === argsHex, `transact arguments of ${live}`);
  const shape = { live, proof: fromChain(pr, g.flat()), n: String(n), m: String(m) };
  const common = { ...shape, processor: tp.processor, data: tp.data, noteData: ndJson(nds) };
  push({ op: "transactCalldata", ...common }, SEL.transact + argsHex);
  push({ op: "transactProof", ...shape }, canon(proofStruct(pr, g)));
  let routed = false;
  try { routed = BigInt(codec.decode(tp.data).recipient) !== 0n; } catch {}
  if (relayInput !== null && !routed) throw new Error(`live relay ${live} has no PayoutRouting`);
  push({ op: "relayCalldata", ...common }, routed ? relayInput ?? SEL.relay + argsHex : ERR);
  // The proof's context binds these params and notes (PoolVault.sol:146-149).
  push({ op: "transactContext", live, processor: tp.processor, data: tp.data, noteData: ndJson(nds) }, dec(g[7][0]));
}

async function liveOps(txs: any[]) {
  for (const tx of txs) {
    const input: string = tx.input, live: string = tx.hash;
    const { functionName, args } = decodeFunctionData({ abi: LIVE_ABI, data: input as `0x${string}` }) as any;
    liveTxCount++;
    switch (functionName) {
      case "deposit": {
        const [pr, nd, asp] = args;
        oracle((await epAdapter.encodeDeposit(pr, nd, asp, tx.value)).data === input, `deposit ${live}`);
        push({ op: "depositCalldata", live, proof: fromChain(pr, pr.pubSignals), noteData: { hint: nd.hint, data: nd.data }, asp }, input);
        push({ op: "depositContext", live, noteData: { hint: nd.hint, data: nd.data } }, dec(pr.pubSignals[3]));
        break;
      }
      case "transact":
      case "relay": {
        const [pr, tp, nds] = args;
        await liveTransact(live, pr, tp, nds, functionName === "relay" ? input : null, input.slice(10));
        break;
      }
      case "relayBatch": {
        const [proofs, tps, ndss] = args;
        const items = proofs.map((pr: any, i: number) => ({ proof: pr, pubSignals: pr.pubSignals, transactParams: tps[i], noteData: ndss[i] }));
        oracle((await relayBatchCodec.encodeRelayBatch(tx.to, items)).data === input, `relayBatch ${live}`);
        for (let i = 0; i < proofs.length; i++) {
          const argsHex = (await pvAdapter.encodeTransact(proofs[i], proofs[i].pubSignals, tps[i], ndss[i])).data.slice(10);
          await liveTransact(`${live}#${i}`, proofs[i], tps[i], ndss[i], null, argsHex);
        }
        break;
      }
      case "ragequit": {
        const [pr] = args;
        oracle((await pvAdapter.encodeRagequit(pr)).data === input, `ragequit ${live}`);
        push({ op: "ragequitCalldata", live, proof: fromChain(pr, pr.pubSignals) }, input);
        break;
      }
      case "setAuthPolicy": {
        const [ad, nkh] = args;
        oracle((await ksAdapter.encodeSetAuthPolicy(hx(ad), hx(nkh))).data === input, `setAuthPolicy ${live}`);
        push({ op: "setAuthPolicyCalldata", live, authDigest: dec(ad), nullifyingKeyHash: dec(nkh) }, input);
        break;
      }
      case "updateAuthPolicy": {
        const [old, neu, sibs] = args as [bigint, bigint, bigint[]];
        oracle((await ksAdapter.encodeUpdateAuthPolicy(hx(old), hx(neu), sibs.map(hx))).data === input, `updateAuthPolicy ${live}`);
        let k = sibs.length;
        while (k > 0 && sibs[k - 1] === 0n) k--;
        // As sent (zero-padded to 18), and as the bare LeanIMT proof Rust pads itself.
        push({ op: "updateAuthPolicyCalldata", live, old: dec(old), new: dec(neu), siblings: sibs.map(dec) }, input);
        push({ op: "updateAuthPolicyCalldata", live: `${live} (unpadded)`, old: dec(old), new: dec(neu), siblings: sibs.slice(0, k).map(dec) }, input);
        break;
      }
      case "setViewingKey": {
        const [key] = args;
        oracle((await ksAdapter.encodeSetViewingKey(key)).data === input, `setViewingKey ${live}`);
        push({ op: "setViewingKeyCalldata", live, key }, input);
        break;
      }
      default:
        throw new Error(`harness: no live replay for ${functionName} (${live})`);
    }
  }
}

// ---------------------------------------------------------------- generate
push({ op: "constants" }, [
  NATIVE_ASSET_ADDRESS.toLowerCase(), APP_IDENTIFIER, S.STATE_MAX_DEPTH, S.KEYSTORE_MAX_DEPTH,
  S.ASSOCIATION_SET_MAX_DEPTH, S.MAX_INPUTS === S.MAX_OUTPUTS ? S.MAX_INPUTS : "MAX_INPUTS != MAX_OUTPUTS",
  D(COMMITMENT_LEAF_TAG), D(NULLIFIER_LEAF_TAG), D(S.AUTH_TYPE_DIRECT_KEY),
].join(","));
push({ op: "emptyDepositContext" }, D(ctxs.computeDepositContext(EMPTY_NOTE_DATA)));
// Pinned end-to-end vector (anvil key #0; scratchpad spec "TEST VECTORS"), also guards the payload copy.
await realSignatureOps(0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80n, {
  digest: "0x6194bee11bf2ce4cba775b50abf3ba6beb3d4c6a71f764a91d04af35ccdd9593",
  sig: "0x12b47dedd2debdb58e88e122e1204825dab8148fb110a2b7a8278030e9431e2b4e1928ae18b28d1d2ccf8a92d6b79455abfdb23206e60cfcae132343bd0b35f81c",
});
pinnedSealVectors();

const SHAPES = range(25).map((i) => [1 + Math.floor(i / 5), 1 + (i % 5)] as const);
for (let i = 0; i < ITERATIONS; i++) {
  randomKeysOps();
  await realSignatureOps(randScalar());
  edgeSignerOps();
  setAuthPolicyOp();
  setAuthPolicyOp();
  noteMathOps();
  contextOps();
  await merkleOps();
  await depositScenario();
  await ragequitScenario();
  for (let t = 0; t < 2; t++) {
    const [n, m] = SHAPES[(2 * i + t) % SHAPES.length];
    await transactScenario(n, m);
  }
  // stage 3
  payloadOps();
  sealOps();
  openRawOp();
  openNoteOp();
  openNoteOp();
  aspOp();
  await calldataOps();
}
const live = await loadLive();
await liveOps(live.txs);

writeFileSync(CASES, JSON.stringify({ seed: SEED, ops }));

// ---------------------------------------------------------------- run Rust + compare
const proc = Bun.spawnSync(
  ["cargo", "run", "-q", "--release", "--features", "keys-v2,onchain", "--example", "differential_v2", "--", CASES],
  { cwd: REPO },
);
if (proc.exitCode !== 0) {
  console.error("rust example failed:\n", proc.stderr.toString());
  process.exit(1);
}
const rust: string[] = JSON.parse(proc.stdout.toString()).out;
if (rust.length !== ops.length) {
  console.error(`rust returned ${rust.length} results for ${ops.length} ops`);
  process.exit(1);
}

/** The first path at which two JSON values differ (for witness mismatches). */
function firstDiff(a: any, b: any, path = "$"): string | null {
  if (typeof a !== typeof b || Array.isArray(a) !== Array.isArray(b) || a === null || b === null || typeof a !== "object") {
    return a === b ? null : `${path}: rust=${JSON.stringify(a)?.slice(0, 200)} ts=${JSON.stringify(b)?.slice(0, 200)}`;
  }
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
  for (const k of keys) {
    const d = firstDiff(a[k], b[k], Array.isArray(a) ? `${path}[${k}]` : `${path}.${k}`);
    if (d) return d;
  }
  return null;
}
const matches = (r: string, t: string) => (t === ERR ? typeof r === "string" && r.startsWith("ERR: ") : r === t);
/** Where two long hex strings first differ, as a byte offset with 32-byte windows. */
function hexDiff(a: string, b: string): string {
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  const at = Math.max(0, Math.floor((i - 2) / 2));
  const win = (s: string) => s.slice(2 + 2 * at, 2 + 2 * at + 64);
  return `first difference at byte ${at} (rust ${(a.length - 2) / 2} B, ts ${(b.length - 2) / 2} B): rust=${win(a)} ts=${win(b)}`;
}
const label = (o: Op) =>
  o.op === "keys" ? `keys(${String(o.kind).startsWith("invalid") ? "invalid" : o.kind})`
    : o.live ? `${o.op}(live)` : o.variant ? `${o.op}(${o.variant})` : o.op;

let mismatches = 0;
const mismatchByKind: Record<string, number> = {};
const mismatchLog: object[] = [];
for (let i = 0; i < ops.length; i++) {
  const op = ops[i];
  const why = !matches(rust[i], ref[i]) ? "output" : posts[i]?.(rust[i]) ?? null;
  if (why === null) continue;
  mismatchByKind[label(op)] = (mismatchByKind[label(op)] ?? 0) + 1;
  mismatchLog.push({ index: i, kind: label(op), op, rust: rust[i], ts: ref[i], ...(why === "output" ? {} : { postCheck: why }) });
  if (++mismatches > 10) continue;
  console.error(`MISMATCH #${i} [${label(op)}${op.kind ? ` ${op.kind}` : ""}${op.shape ? ` ${op.shape} ${op.mode}` : ""}]`,
    JSON.stringify(op).slice(0, 400));
  if (why !== "output") {
    console.error("  post-check:", why);
  } else if (op.op.endsWith("Witness") && rust[i].startsWith("{")) {
    console.error("  first diff:", firstDiff(JSON.parse(rust[i]), JSON.parse(ref[i])));
  } else if (rust[i].startsWith("0x") && ref[i].startsWith("0x") && Math.max(rust[i].length, ref[i].length) > 300) {
    console.error("  " + hexDiff(rust[i], ref[i]));
  } else {
    console.error("  rust:", String(rust[i]).slice(0, 300), "\n  ts:  ", String(ref[i]).slice(0, 300));
  }
}

const tally = (key: (o: Op) => string) => ops.reduce((m, o) => {
  m[key(o)] = (m[key(o)] || 0) + 1;
  return m;
}, {} as Record<string, number>);
const byKind = tally((o) => (o.op === "keys" ? label(o) : o.live ? `${o.op}(live)` : o.op));
const stage3 = new Set(["payloadEncode", "payloadDecode", "sealPayload", "sealRaw", "openRaw", "openNote", "aspCiphertext",
  "depositCalldata", "transactCalldata", "relayCalldata", "ragequitCalldata", "setAuthPolicyCalldata",
  "setAuthPolicyWithSigCalldata", "updateAuthPolicyCalldata", "setViewingKeyCalldata", "transactProof", "verifierKey", "depositCost"]);
const variants = tally((o) => (stage3.has(o.op) && !o.live && o.variant ? label(o) : "-"));
delete variants["-"];
const stricter = tally((o) => (o.rustStricter ? `${o.op}: ${o.rustStricter}` : "-"));
delete stricter["-"];
const posted = posts.filter(Boolean).length;
console.log("seed:", SEED, "iterations:", ITERATIONS);
console.log("ops by kind:", byKind);
console.log("stage-3 variants:", variants);
console.log("SDK accepts, Rust refuses by design (README):", stricter);
console.log(`SDK post-checks of Rust output: ${posted}`);
console.log(`live calldata: ${live.note}; ${liveTxCount} txs replayed; oracle failures: ${oracleFailures}`);
console.log("transact shapes:", Object.keys(shapeCount).length, "of 25", shapeCount);
console.log("transact modes:", modeCount);
if (mismatches > 0) console.log("mismatches by kind:", mismatchByKind);
console.log(`total ops: ${ops.length}, mismatches: ${mismatches}`);
const failed = mismatches > 0 || oracleFailures > 0;
const MISMATCHES = join(import.meta.dir, "mismatches.json");
if (mismatches > 0) writeFileSync(MISMATCHES, JSON.stringify({ seed: SEED, iterations: ITERATIONS, mismatches: mismatchLog }, null, 1));
else if (existsSync(MISMATCHES)) unlinkSync(MISMATCHES);
if (!failed && existsSync(CASES)) unlinkSync(CASES);
process.exit(failed ? 1 : 0);
