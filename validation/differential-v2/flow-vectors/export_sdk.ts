// Account export / import vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 PoolSessionExport:
// exportAccount (a real NoteManager and PaymentRequestService behind it), exportAccountSealed (scrypt +
// XChaCha20-Poly1305, default parameters) with crypto.getRandomValues pinned so the salt and nonce are
// recorded, and importReceivedNote's verdicts on consistent and tampered notes.
//
// Note: this published bundle evaluates AT_REST_ENVELOPE_AAD before ENCRYPTED_STORAGE_VERSION is assigned, so
// the envelope's associated data is "ppv2-at-rest-envelope|vundefined", not the "|v1" its source intends.
//
//   cd validation/differential-v2 && bun run flow-vectors/export_sdk.ts \
//     > ../../crates/privacy-pools/tests/fixtures/v2/flow/export/sdk_vectors.json
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { keccak256, toBytes, toHex } from "viem";

const S = SDK as any;
const {
  PoolSessionExport, NoteManager, PaymentRequestService, PaymentRequestStorageAdapter, InMemoryStorageService,
  KeystoreManager, CryptoService, NoteComputationService, PoseidonHashService, EvmAddressFieldConverter,
  EvmAddressEqualityComparator, AddressSchema, NoteStatus, bigintToHex, NATIVE_ASSET_ADDRESS, BN254_SCALAR_MODULUS,
} = S;
const P: bigint = BN254_SCALAR_MODULUS;

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const OTHER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const SIG = "0x" + "cd".repeat(64) + "1c";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const CHAIN_ID = 11155111;
const PASSPHRASE = "correct horse battery staple";

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const afc = new EvmAddressFieldConverter();
const aeq = new EvmAddressEqualityComparator();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const km = KeystoreManager.fromSignature(
  { signature: SIG, signerAddress: OWNER, revocableKeyIndex: "0x0", addressHash: keccak256(toBytes(OWNER as `0x${string}`)) },
  { cryptoService: cs },
);
const h64 = (x: bigint) => bigintToHex(x) as string;
const fe = (tag: string) => BigInt(keccak256(toHex(tag))) % P;

function mkNote(tag: string, value: bigint, token: string, status: string, extra: Record<string, unknown> = {}) {
  const noteSecret = h64(fe(`secret-${tag}`));
  const label = h64(fe(`label-${tag}`));
  const noteAddressHash = nc.computeNoteAddressHash(OWNER, noteSecret);
  const commitment = nc.computeFullCommitment({ noteAddressHash, tokenId: token, value: bigintToHex(value), label });
  return {
    noteAddressHash, commitment, value: bigintToHex(value), tokenId: token, label, status, ownerAddress: OWNER,
    noteSecret, isOwned: true, createdAtBlock: bigintToHex(1_797_000_000n + BigInt(tag.length)), spentAtBlock: null,
    txHash: h64(fe(`tx-${tag}`)), ...extra,
  };
}

const session = async (owner = OWNER, chainId = CHAIN_ID) => {
  const noteManager = new NoteManager({});
  const paymentRequestService = new PaymentRequestService({
    ownerAddress: owner, cryptoService: cs, hashService: hash, noteComputationService: nc, keystoreManager: km,
    storageAdapter: new PaymentRequestStorageAdapter(chainId, new InMemoryStorageService(), owner),
  });
  const exp = new PoolSessionExport({
    noteManager, noteComputationService: nc, addressFieldConverter: afc, addressEqualityComparator: aeq,
    paymentRequestService, ownerAddress: owner, chainId, addressSchema: AddressSchema,
  });
  return { noteManager, paymentRequestService, exp };
};

// ---------------------------------------------------------------- the account
const a = await session();
const notes = [
  mkNote("a", 100n, NATIVE_ASSET_ADDRESS, NoteStatus.ACTIVE, { depositSecret: h64(fe("deposit-secret-a")) }),
  mkNote("bb", 0n, NATIVE_ASSET_ADDRESS, NoteStatus.PENDING),
  mkNote("ccc", (1n << 128n) - 1n, USDC, NoteStatus.SPENT, { spentAtBlock: bigintToHex(12_345_678n) }),
  mkNote("dddd", 7n, USDC, NoteStatus.EXIT_PENDING, { spentAtBlock: bigintToHex(12_345_700n) }),
  mkNote("eeeee", 8n, NATIVE_ASSET_ADDRESS, NoteStatus.EXITED, { spentAtBlock: bigintToHex(12_345_701n) }),
  mkNote("ffffff", 9n, NATIVE_ASSET_ADDRESS, NoteStatus.REJECTED),
];
for (const n of notes) a.noteManager.addNote(n);
a.noteManager.setSyncCursor(bigintToHex(12_400_000n));
await a.paymentRequestService.generate({ amount: bigintToHex(25n), tokenId: NATIVE_ASSET_ADDRESS, slots: 2 });
const account = JSON.parse(JSON.stringify(await a.exp.exportAccount()));

// ---------------------------------------------------------------- sealed, with the salt and nonce recorded
const realGRV = crypto.getRandomValues.bind(crypto);
const draws: string[] = [];
(crypto as any).getRandomValues = (arr: Uint8Array) => {
  const bytes = toBytes(keccak256(toHex(`export-seal-${draws.length}`))).slice(0, arr.length);
  if (arr.length > 32) throw new Error("draw too large");
  arr.set(bytes);
  draws.push(toHex(bytes));
  return arr;
};
const sealed = await a.exp.exportAccountSealed(PASSPHRASE);
(crypto as any).getRandomValues = realGRV;
const plaintext = JSON.stringify(await a.exp.exportAccount());

// the SDK opens its own envelope into an empty session of the same owner and chain
const b = await session();
await b.exp.importAccountSealed(sealed, PASSPHRASE);
const canon = (v: any): any => Array.isArray(v) ? v.map(canon)
  : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v;
const reexported = JSON.stringify(canon(JSON.parse(JSON.stringify(await b.exp.exportAccount()))));
if (reexported !== JSON.stringify(canon(JSON.parse(plaintext)))) {
  console.error(reexported); console.error(JSON.stringify(canon(JSON.parse(plaintext))));
  throw new Error("sealed round trip differs");
}

const verdict = async (f: () => Promise<unknown>) => {
  try { await f(); return "ok"; } catch (e: any) { return e?.constructor?.name ?? "Error"; }
};
const opens = [];
for (const [name, env, pass] of [
  ["right passphrase", sealed, PASSPHRASE],
  ["wrong passphrase", sealed, PASSPHRASE + "!"],
  ["empty passphrase", sealed, ""],
  ["flipped ciphertext byte", { ...sealed, ciphertext: sealed.ciphertext.slice(0, -2) + (sealed.ciphertext.endsWith("00") ? "01" : "00") }, PASSPHRASE],
  ["other salt", { ...sealed, salt: "0x" + "11".repeat(16) }, PASSPHRASE],
  ["N not a power of two", { ...sealed, kdf: { ...sealed.kdf, N: 100000 } }, PASSPHRASE],
  ["N too large", { ...sealed, kdf: { ...sealed.kdf, N: 1 << 21 } }, PASSPHRASE],
  ["N too small", { ...sealed, kdf: { ...sealed.kdf, N: 512 } }, PASSPHRASE],
  ["r too large", { ...sealed, kdf: { ...sealed.kdf, r: 33 } }, PASSPHRASE],
  ["p too large", { ...sealed, kdf: { ...sealed.kdf, p: 17 } }, PASSPHRASE],
  ["dkLen 16", { ...sealed, kdf: { ...sealed.kdf, dkLen: 16 } }, PASSPHRASE],
  ["no salt", { ...sealed, salt: undefined }, PASSPHRASE],
  ["no kdf", { ...sealed, kdf: undefined }, PASSPHRASE],
] as const) {
  const s = await session();
  opens.push({ name, envelope: JSON.parse(JSON.stringify(env)), passphrase: pass, sdk: await verdict(() => s.exp.importAccountSealed(env as any, pass)) });
}

// ---------------------------------------------------------------- import guards
const imports = [];
for (const [name, data, owner, chainId] of [
  ["same owner and chain", account, OWNER, CHAIN_ID],
  ["owner in lower case", { ...account, owner: OWNER.toLowerCase() }, OWNER, CHAIN_ID],
  ["other owner", account, OTHER, CHAIN_ID],
  ["other chain", account, OWNER, 1],
  ["legacy: no owner, no chain", { notes: account.notes, syncCursor: account.syncCursor }, OTHER, 1],
  ["legacy: no payment requests", { ...account, paymentRequests: undefined }, OWNER, CHAIN_ID],
  ["bad note status", { ...account, notes: [{ ...account.notes[0], status: "PAID" }] }, OWNER, CHAIN_ID],
  ["bad cursor", { ...account, syncCursor: "soon" }, OWNER, CHAIN_ID],
] as const) {
  const s = await session(owner, chainId);
  imports.push({ name, data: JSON.parse(JSON.stringify(data)), owner, chainId, sdk: await verdict(() => s.exp.importAccount(data as any)) });
}

// ---------------------------------------------------------------- received notes
const good = mkNote("received", 42n, NATIVE_ASSET_ADDRESS, NoteStatus.ACTIVE);
const received = [];
for (const [name, note] of [
  ["consistent", good],
  ["claims SPENT", { ...good, status: NoteStatus.SPENT, spentAtBlock: bigintToHex(5n) }],
  ["other owner", { ...good, ownerAddress: OTHER }],
  ["value changed", { ...good, value: bigintToHex(43n) }],
  ["token changed", { ...good, tokenId: USDC }],
  ["label changed", { ...good, label: h64(fe("another-label")) }],
  ["secret changed", { ...good, noteSecret: h64(fe("another-secret")) }],
  ["hash changed", { ...good, noteAddressHash: h64(fe("another-hash")) }],
  ["commitment changed", { ...good, commitment: h64(fe("another-commitment")) }],
  ["unpadded hex", { ...good, value: "0x2a", commitment: "0x" + BigInt(good.commitment).toString(16) }],
  ["missing txHash", { ...good, txHash: undefined }],
] as const) {
  const s = await session();
  const sdk = await verdict(() => s.exp.importReceivedNote(note as any));
  const stored = sdk === "ok" ? JSON.parse(JSON.stringify(s.noteManager.exportState().notes[0])) : null;
  received.push({ name, note: JSON.parse(JSON.stringify(note)), sdk, stored });
}

console.log(JSON.stringify({
  generator: "validation/differential-v2/flow-vectors/export_sdk.ts",
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  owner: OWNER, signature: SIG, chainId: CHAIN_ID, passphrase: PASSPHRASE,
  account, plaintext, sealed, sealDraws: draws, opens, imports, received,
}, null, 1));
