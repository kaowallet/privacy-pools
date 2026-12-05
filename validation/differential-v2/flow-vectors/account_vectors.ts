// Stage-4 A1 (account: registration, rotation, index discovery, signature
// reproducibility) vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2.
//
//   cd validation/differential-v2 && bun run flow-vectors/account_vectors.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/account/sdk_account_vectors.json,
// consumed by crates/privacy-pools/tests/v2_flow_account.rs.
//
// No network, no SDK randomness: keys come from RFC 6979 signatures of fixed test
// keys; the one deliberately non-deterministic signature uses viem's
// setSignEntropy with a FIXED extra-entropy value, so the file is reproducible.
// The SDK's chain reads (nullifyingKeys, viewingKeys, keystore leaves, latest
// authorizer digest) come from an in-memory adapter, as in
// scratchpad/spec4/scripts/keystore_vectors.ts.
//
// Sections:
//   keys          per signer: owner, SecretDerivation digest + signature, nkh,
//                 viewing public key, authDigest / keystore leaf for n = 0..=21.
//   signatures    R-a: deterministic pair, randomized (extra entropy) re-sign,
//                 high-s and v∈{0,1} re-encodings, wrong signer, wrong payload,
//                 each with the address it recovers to and the SDK nkh it derives.
//   registration  prepareRegisterKeystore over {nkh: zero|own|foreign} x
//                 {viewingKey: zero|own|foreign}.
//   fillers       257 deterministic filler leaves (keccak256("kao-account-filler-i") mod p).
//   rotations     prepareRotateRevocableKey on synthetic keystore trees (sizes
//                 1..257, own leaf at first/middle/last positions, index n): the
//                 tree is fillers[0..] with keys.<A>.keystoreLeaf[n] at `position`;
//                 `root` is its zk-kit LeanIMT root.
//   rotationGuards unregistered / leaf-missing / foreign-nkh error classes.
//   indexDiscovery discoverRevocableKeyIndex for on-chain digests at several
//                 indices and gap limits.
import { mkdirSync, writeFileSync } from "fs";
import { dirname, join } from "path";
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { LeanIMT } from "@zk-kit/lean-imt";
import { hashTypedData, keccak256, recoverAddress, toBytes, toHex } from "viem";
import { privateKeyToAccount, setSignEntropy, sign } from "viem/accounts";

const S = SDK as any;
const OUT = join(
  import.meta.dir,
  "../../../crates/privacy-pools/tests/fixtures/v2/flow/account/sdk_account_vectors.json",
);
const {
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, KeystoreManager,
  KeystoreInteractor, EvmKeystoreChainAdapter, PoolSessionKeystore, EvmPreparedTxVerifier,
  EvmAddressFieldConverter, AddressSchema, APP_IDENTIFIER, BN254_SCALAR_MODULUS, KEYSTORE_MAX_DEPTH,
} = S;
for (const [k, v] of Object.entries({
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, KeystoreManager,
  KeystoreInteractor, EvmKeystoreChainAdapter, PoolSessionKeystore, EvmPreparedTxVerifier,
  EvmAddressFieldConverter, AddressSchema, APP_IDENTIFIER, BN254_SCALAR_MODULUS, KEYSTORE_MAX_DEPTH,
})) {
  if (v === undefined) throw new Error(`SDK symbol ${k} undefined`);
}
const P: bigint = BN254_SCALAR_MODULUS;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const merkle = new MerkleService({ hashService: hash });
const dec = (h: string | bigint) => BigInt(h).toString();
const hex32 = (x: bigint) => toHex(x, { size: 32 });

const KEYSTORE = "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73";
const CHAIN_ID = 11155111;
const PURPOSE =
  "This signature is used to deterministically derive application-specific secrets from your master seed. It is not a transaction and will not cost any gas.";

// ---------------------------------------------------------------------------------
// Signers and keys
// ---------------------------------------------------------------------------------
const sdPayload = (owner: `0x${string}`) => ({
  domain: {
    name: "Standardized Secret Derivation", version: "1",
    verifyingContract: "0x0000000000000000000000000000000000000000", salt: keccak256(toHex(APP_IDENTIFIER)),
  },
  message: { purpose: PURPOSE, addressHash: keccak256(toBytes(owner)) },
  primaryType: "SecretDerivation",
  types: { SecretDerivation: [{ name: "purpose", type: "string" }, { name: "addressHash", type: "bytes32" }] },
} as const);

type Signer = {
  label: string; pk: `0x${string}`; owner: `0x${string}`; sig: `0x${string}`;
  cfg: (n: bigint) => any; cfgNoIndex: any;
};
async function signer(label: string): Promise<Signer> {
  const pk = keccak256(toBytes(label));
  const acct = privateKeyToAccount(pk);
  const sig = await acct.signTypedData(sdPayload(acct.address) as any);
  const cfg = (n: bigint) => ({
    signature: sig, signerAddress: acct.address, revocableKeyIndex: "0x" + n.toString(16),
    addressHash: keccak256(toBytes(acct.address)),
  });
  const { revocableKeyIndex: _drop, ...cfgNoIndex } = cfg(0n);
  return { label, pk, owner: acct.address, sig, cfg, cfgNoIndex };
}
const A = await signer("kao-spec4-keystore-vector"); // same signer as spec4/keystore_vectors.json
const B = await signer("kao-spec4-adversarial");     // the "foreign" key family / other account

const keysAt = (s: Signer, n: bigint) => cs.deriveKeysFromSignature(s.cfg(n));
const nkhOf = (s: Signer) => hash.hash([keysAt(s, 0n).privateNullifyingKey]);
const digestAt = (s: Signer, n: bigint) => nc.computeAuthDigest(keysAt(s, n).privateRevocableKey);
const leafAt = (s: Signer, n: bigint) => hash.hash([s.owner, nkhOf(s), digestAt(s, n)]);

const out: Record<string, unknown> = {
  _source:
    "validation/differential-v2/flow-vectors/account_vectors.ts, real @0xbow/privacy-pools-v2-sdk@1.0.2 + viem 2.45.3, no network",
  sdkConstants: { keystoreMaxDepth: Number(KEYSTORE_MAX_DEPTH), defaultRevocableKeyGapLimit: 20 },
};
const INDICES = Array.from({ length: 22 }, (_, i) => BigInt(i));
out.keys = Object.fromEntries([A, B].map((s) => [s.label, {
  owner: s.owner,
  secretDerivationDigest: hashTypedData(sdPayload(s.owner) as any),
  secretDerivationSignature: s.sig,
  nullifyingKeyHash: dec(nkhOf(s)),
  viewingPublicKey: keysAt(s, 0n).viewingPublicKey,
  authDigest: INDICES.map((n) => dec(digestAt(s, n))),
  keystoreLeaf: INDICES.map((n) => dec(leafAt(s, n))),
}]));

// ---------------------------------------------------------------------------------
// R-a: is the SecretDerivation signature reproducible?
// ---------------------------------------------------------------------------------
const split = (sig: string) => ({
  r: BigInt("0x" + sig.slice(2, 66)), s: BigInt("0x" + sig.slice(66, 130)), v: parseInt(sig.slice(130, 132), 16),
});
const join65 = (r: bigint, s: bigint, v: number) =>
  ("0x" + hex32(r).slice(2) + hex32(s).slice(2) + v.toString(16).padStart(2, "0")) as `0x${string}`;
const digestA = hashTypedData(sdPayload(A.owner) as any);
const again = await privateKeyToAccount(A.pk).signTypedData(sdPayload(A.owner) as any);
const viaSign = await sign({ hash: digestA, privateKey: A.pk, to: "hex" });
const FIXED_EXTRA_ENTROPY = "0x" + "07".repeat(32);
setSignEntropy(FIXED_EXTRA_ENTROPY as `0x${string}`);
const randomized = await sign({ hash: digestA, privateKey: A.pk, to: "hex" });
const { r, s, v } = split(A.sig);
const highS = join65(r, SECP_N - s, v === 27 ? 28 : 27);
const v01 = join65(r, s, v - 27);
const wrongSigner = await privateKeyToAccount(B.pk).signTypedData(sdPayload(A.owner) as any);
const wrongPayload = await privateKeyToAccount(A.pk).signTypedData(sdPayload(B.owner) as any);
const sigCase = async (sig: `0x${string}`) => {
  let recovers: string;
  try { recovers = await recoverAddress({ hash: digestA, signature: sig }); } catch (e: any) { recovers = "error:" + (e?.name ?? e); }
  let nkh: string;
  try {
    nkh = dec(hash.hash([cs.deriveKeysFromSignature({ ...A.cfg(0n), signature: sig }).privateNullifyingKey]));
  } catch (e: any) { nkh = "error:" + (e?.constructor?.name ?? e); }
  return { signature: sig, recoversTo: recovers, sdkNullifyingKeyHash: nkh };
};
out.signatures = {
  signer: A.owner,
  digest: digestA,
  fixedExtraEntropy: FIXED_EXTRA_ENTROPY,
  deterministic: await sigCase(A.sig),
  deterministicAgain: await sigCase(again),
  viaSignHelper: await sigCase(viaSign),
  randomized: await sigCase(randomized),
  highS: await sigCase(highS),
  vZeroOne: await sigCase(v01),
  wrongSigner: await sigCase(wrongSigner),
  wrongPayload: await sigCase(wrongPayload),
};

// ---------------------------------------------------------------------------------
// In-memory keystore + PoolSessionKeystore (the SDK's own registration logic)
// ---------------------------------------------------------------------------------
const evmAdapter = new EvmKeystoreChainAdapter({ rpcInteractor: {} as any, contractAddress: KEYSTORE });
const chain = { nkh: 0n, vk: 0n, digest: null as string | null, leaves: [] as string[] };
const adapter = {
  getAddress: () => KEYSTORE,
  getNullifyingKeyHashRaw: async () => toHex(chain.nkh),
  getViewingKeyRaw: async () => toHex(chain.vk, { size: 32 }),
  isKnownRootRaw: async () => true,
  getCurrentCursor: async () => 1n,
  fetchLeafDeltas: async () => ({ inserted: chain.leaves.map((l, i) => ({ leafIndex: i, newLeaf: l })), updated: [] }),
  getCurrentAuthorizerDigestRaw: async () => chain.digest,
  encodeSetAuthPolicy: (a: string, n: string) => evmAdapter.encodeSetAuthPolicy(a, n),
  encodeUpdateAuthPolicy: (a: string, b: string, sib: string[]) => evmAdapter.encodeUpdateAuthPolicy(a, b, sib),
  encodeSetViewingKey: (vk: string) => evmAdapter.encodeSetViewingKey(vk),
  submit: async (tx: { to: string; data: string }) => keccak256(tx.data as `0x${string}`),
};
const session = (s: Signer, n: bigint) => new PoolSessionKeystore({
  ownerAddress: s.owner, chainId: CHAIN_ID,
  keystoreManager: KeystoreManager.fromSignature(s.cfg(n), { cryptoService: cs }),
  // A fresh interactor per session: its leaf cache must not leak between cases.
  keystoreInteractor: new KeystoreInteractor({ adapter, addressSchema: AddressSchema }),
  noteComputationService: nc, hashService: hash, merkleService: merkle, cryptoService: cs,
  rpcInteractor: { waitForTransactionReceipt: async (h: string) => ({ status: true, txHash: h, logs: [], blockNumber: 1n }) },
  preparedTxVerifier: new EvmPreparedTxVerifier(), addressFieldConverter: new EvmAddressFieldConverter(),
  addressSchema: AddressSchema,
});
const errName = async (f: () => Promise<unknown>) => {
  try { await f(); return "ok"; } catch (e: any) { return e?.constructor?.name ?? String(e); }
};

// Registration matrix.
const NKH = { zero: 0n, own: BigInt(nkhOf(A)), foreign: BigInt(nkhOf(B)) };
const VK = { zero: 0n, own: BigInt(keysAt(A, 0n).viewingPublicKey), foreign: BigInt(keysAt(B, 0n).viewingPublicKey) };
const registration: unknown[] = [];
for (const [nk, nkv] of Object.entries(NKH)) {
  for (const [vk, vkv] of Object.entries(VK)) {
    chain.nkh = nkv; chain.vk = vkv;
    const res = await session(A, 0n).prepareRegisterKeystore();
    registration.push({
      nullifyingKeys: nk, viewingKeys: vk, alreadyRegistered: res.alreadyRegistered,
      setAuthPolicy: res.keystoreCalldata?.data ?? null, setViewingKey: res.viewingKeyCalldata?.data ?? null,
      to: res.keystoreCalldata?.to ?? res.viewingKeyCalldata?.to ?? null,
      value: res.keystoreCalldata?.value ?? res.viewingKeyCalldata?.value ?? null,
    });
  }
}
out.registration = registration;
chain.nkh = 0n; chain.vk = 0n;

// ---------------------------------------------------------------------------------
// Rotations on synthetic trees
// ---------------------------------------------------------------------------------
const filler = (i: number) => toHex(BigInt(keccak256(toBytes(`kao-account-filler-${i}`))) % P);
const h2 = (a: bigint, b: bigint) => BigInt(hash.hash([toHex(a), toHex(b)]));
const treeOf = (size: number, pos: number, own: string) => {
  const leaves: string[] = [];
  for (let i = 0, f = 0; i < size; i++) leaves.push(i === pos ? own : filler(f++));
  const imt = new LeanIMT<bigint>(h2, leaves.map((l) => BigInt(l)));
  return { leaves, root: dec(imt.root) };
};
out.fillers = Array.from({ length: 257 }, (_, i) => dec(filler(i)));
const CASES: [number, number, number][] = [
  [1, 0, 0], [2, 0, 0], [2, 1, 1], [3, 0, 0], [3, 2, 2], [4, 1, 0], [4, 3, 0], [5, 4, 1], [7, 6, 0],
  [8, 3, 0], [8, 7, 3], [9, 8, 0], [16, 15, 0], [17, 16, 1], [33, 32, 0], [33, 0, 0], [64, 40, 2],
  [100, 37, 0], [257, 256, 0], [257, 128, 5],
];
const rotations: unknown[] = [];
for (const [size, pos, n] of CASES) {
  const own = leafAt(A, BigInt(n));
  const { leaves, root } = treeOf(size, pos, own);
  chain.leaves = leaves; chain.nkh = NKH.own;
  const prep = await session(A, BigInt(n)).prepareRotateRevocableKey(A.cfgNoIndex);
  const proof = await merkle.generateMerkleProof(leaves, own);
  rotations.push({
    size, position: pos, index: n, root,
    oldAuthDigest: dec(digestAt(A, BigInt(n))), newAuthDigest: dec(digestAt(A, BigInt(n + 1))),
    newIndex: prep.newIndex, calldata: prep.keystoreCalldata.data, to: prep.keystoreCalldata.to,
    value: prep.keystoreCalldata.value ?? null,
    compressedSiblingCount: proof.siblings.length, proofIndex: proof.index,
  });
}
out.rotations = rotations;

// Guards: SDK error classes when the rotation cannot be built.
const { leaves: bLeaves } = treeOf(5, 2, leafAt(B, 0n));
chain.leaves = bLeaves; chain.nkh = 0n;
const unregistered = await errName(() => session(A, 0n).prepareRotateRevocableKey(A.cfgNoIndex));
chain.nkh = NKH.own;
const leafMissing = await errName(() => session(A, 0n).prepareRotateRevocableKey(A.cfgNoIndex));
chain.nkh = NKH.foreign;
const foreign = await errName(() => session(A, 0n).prepareRotateRevocableKey(A.cfgNoIndex));
// Index mismatch: the tree holds leaf_1 but the session thinks n = 0.
chain.leaves = treeOf(5, 2, leafAt(A, 1n)).leaves; chain.nkh = NKH.own;
const staleIndex = await errName(() => session(A, 0n).prepareRotateRevocableKey(A.cfgNoIndex));
out.rotationGuards = { treeSize: 5, foreignLeafPosition: 2, unregistered, leafMissing, foreignNullifyingKey: foreign, staleIndex };
chain.leaves = []; chain.nkh = 0n;

// ---------------------------------------------------------------------------------
// Revocable-key index discovery (the SDK reads the latest AuthPolicySet/Updated digest)
// ---------------------------------------------------------------------------------
const discovery: unknown[] = [];
for (const k of [0n, 1n, 7n, 19n, 20n, 21n]) {
  for (const gap of [20, 5, 0]) {
    chain.nkh = NKH.own; chain.digest = digestAt(A, k);
    const sess = session(A, 0n);
    let result: string;
    try { result = await sess.discoverRevocableKeyIndex(A.cfgNoIndex, gap); } catch (e: any) { result = e?.constructor?.name ?? String(e); }
    discovery.push({ onChainIndex: Number(k), gap, result });
  }
}
chain.nkh = 0n; chain.digest = null;
discovery.push({ onChainIndex: null, gap: 20, result: await errName(() => session(A, 0n).discoverRevocableKeyIndex(A.cfgNoIndex)) });
out.indexDiscovery = discovery;

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
console.log(`wrote ${OUT}`);
