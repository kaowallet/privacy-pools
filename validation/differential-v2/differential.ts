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
import { existsSync, unlinkSync, writeFileSync } from "fs";
import { join, resolve } from "path";
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { getAddress, hashTypedData, keccak256, toBytes, toHex } from "viem";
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
] as const;
const S = SDK as any;
for (const name of NEEDED) {
  if (typeof S[name] === "undefined") throw new Error(`SDK symbol ${name} is undefined at runtime`);
}
const {
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, WitnessPreparationService,
  EvmContextHashService, EvmPayoutRoutingCodec, buildSetAuthPolicyTypedData, bigintToHex, APP_IDENTIFIER,
  COMMITMENT_LEAF_TAG, NoteStatus, EMPTY_NOTE_DATA, EMPTY_ADDRESS, NATIVE_ASSET_ADDRESS,
} = S;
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
const push = (op: Op, out: string) => { ops.push(op); ref.push(out); };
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
}

writeFileSync(CASES, JSON.stringify({ seed: SEED, ops }));

// ---------------------------------------------------------------- run Rust + compare
const proc = Bun.spawnSync(
  ["cargo", "run", "-q", "--release", "--features", "keys-v2", "--example", "differential_v2", "--", CASES],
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

let mismatches = 0;
for (let i = 0; i < ops.length; i++) {
  if (matches(rust[i], ref[i])) continue;
  if (++mismatches > 10) continue;
  const op = ops[i];
  console.error(`MISMATCH #${i} [${op.op}${op.kind ? ` ${op.kind}` : ""}${op.shape ? ` ${op.shape} ${op.mode}` : ""}]`,
    JSON.stringify(op).slice(0, 400));
  if (op.op.endsWith("Witness") && rust[i].startsWith("{")) {
    console.error("  first diff:", firstDiff(JSON.parse(rust[i]), JSON.parse(ref[i])));
  } else {
    console.error("  rust:", String(rust[i]).slice(0, 300), "\n  ts:  ", String(ref[i]).slice(0, 300));
  }
}

const byKind = ops.reduce((m, o) => {
  const k = o.op === "keys" ? `keys(${String(o.kind).startsWith("invalid") ? "invalid" : o.kind})` : o.op;
  m[k] = (m[k] || 0) + 1;
  return m;
}, {} as Record<string, number>);
console.log("seed:", SEED, "iterations:", ITERATIONS);
console.log("ops by kind:", byKind);
console.log("transact shapes:", Object.keys(shapeCount).length, "of 25", shapeCount);
console.log("transact modes:", modeCount);
console.log(`total ops: ${ops.length}, mismatches: ${mismatches}`);
if (mismatches === 0 && existsSync(CASES)) unlinkSync(CASES);
process.exit(mismatches === 0 ? 0 : 1);
