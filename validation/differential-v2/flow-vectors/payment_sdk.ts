// Payment-request vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 recipient side:
// PaymentRequestService (generate / markFulfilled / markScanRetired / archive / exportState) and
// NoteDiscoveryService.scanPaymentRequests, with crypto.getRandomValues and Date.now pinned.
//
// Real: keys (deriveKeysFromSignature), derivePaymentRequestKeyPair, tag = Poseidon([paymentId]), slot
// hashes, the blind payload encoder and sealing, the scan, the fulfilment and retirement bookkeeping.
// Stubbed: storage (in-memory).
//
//   cd validation/differential-v2 && bun run flow-vectors/payment_sdk.ts \
//     > ../../crates/privacy-pools/tests/fixtures/v2/flow/payment/sdk_vectors.json
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { keccak256, toBytes, toHex } from "viem";

const S = SDK as any;
const {
  PaymentRequestService, PaymentRequestStorageAdapter, InMemoryStorageService, NoteDiscoveryService,
  KeystoreManager, CryptoService, NoteComputationService, PoseidonHashService, EvmAddressFieldConverter,
  bigintToHex, NATIVE_ASSET_ADDRESS, BN254_SCALAR_MODULUS, SCAN_EXPIRY_GRACE_MS, DEFAULT_REQUEST_EXPIRY_MS,
} = S;
const P: bigint = BN254_SCALAR_MODULUS;

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const SIG = "0x" + "cd".repeat(64) + "1c";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const NOW = 1_797_000_000_000;

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const afc = new EvmAddressFieldConverter();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const km = KeystoreManager.fromSignature(
  { signature: SIG, signerAddress: OWNER, revocableKeyIndex: "0x0", addressHash: keccak256(toBytes(OWNER as `0x${string}`)) },
  { cryptoService: cs },
);
const nds = new NoteDiscoveryService({ cryptoService: cs, hashService: hash, noteComputationService: nc, addressFieldConverter: afc });

const h64 = (x: bigint) => bigintToHex(x) as string;
const fe = (tag: string) => BigInt(keccak256(toHex(tag))) % P;

// ---------------------------------------------------------------- pinned randomness and clock
const realGRV = crypto.getRandomValues.bind(crypto);
const realNow = Date.now;
let draws: string[] = [];
function pin(tag: string) {
  draws = [];
  (crypto as any).getRandomValues = (arr: Uint8Array) => {
    const k = draws.length;
    const a = toBytes(keccak256(toHex(`payment-${tag}-${k}-0`)));
    const b = toBytes(keccak256(toHex(`payment-${tag}-${k}-1`)));
    const bytes = new Uint8Array([...a, ...b]).slice(0, arr.length);
    arr.set(bytes);
    draws.push(toHex(bytes));
    return arr;
  };
}
function unpin() { (crypto as any).getRandomValues = realGRV; }

const service = (expiryMs?: number) =>
  new PaymentRequestService({
    ownerAddress: OWNER, cryptoService: cs, hashService: hash, noteComputationService: nc, keystoreManager: km,
    storageAdapter: new PaymentRequestStorageAdapter(11155111, new InMemoryStorageService(), OWNER),
    ...(expiryMs === undefined ? {} : { requestExpiryMs: expiryMs }),
  });

/** The shareable request: the record minus its recipient-local fields, in the SDK's key order. */
const publicOf = (r: any) => ({
  paymentId: r.paymentId, noteAddressHashes: r.noteAddressHashes, amount: r.amount, tokenId: r.tokenId,
  tag: r.tag, paymentPubKey: r.paymentPubKey, ...(r.expiresAt === undefined ? {} : { expiresAt: r.expiresAt }),
});

// ---------------------------------------------------------------- generate
const generate: any[] = [];
const made: Record<string, { svc: any; record: any }> = {};
for (const [name, amount, token, slots, expiryMs] of [
  ["default-5-slots", 25n, NATIVE_ASSET_ADDRESS, undefined, undefined],
  ["one-slot-usdc", 1_000_000n, USDC, 1, 3_600_000],
  ["three-slots", (1n << 128n) - 1n, NATIVE_ASSET_ADDRESS, 3, 1],
] as const) {
  const svc = service(expiryMs);
  pin(name);
  Date.now = () => NOW;
  const record = await svc.generate({ amount: bigintToHex(amount), tokenId: token, ...(slots === undefined ? {} : { slots }) });
  Date.now = realNow;
  unpin();
  made[name] = { svc, record };
  generate.push({
    name, amount: amount.toString(), token, slots: slots ?? null, expiryMs: expiryMs ?? null, nowMs: NOW,
    draws: [...draws],
    request: publicOf(record), requestJson: JSON.stringify(publicOf(record)),
    paymentPrivKey: record.paymentPrivKey,
    // a deep copy: exportState shares the record's arrays, which later steps mutate
    stored: JSON.parse(JSON.stringify(svc.exportState()[0])),
  });
}

// ---------------------------------------------------------------- scan
// Events against two requests (A = default-5-slots, B = three-slots). Sealing randomness is real
// (unpinned): the fixture records the ciphertexts.
const A = made["default-5-slots"].record;
const B = made["three-slots"].record;
const slotsA: string[] = A.noteAddressHashes;
const slotsB: string[] = B.noteAddressHashes;
const other = cs.derivePaymentRequestKeyPair(km.getViewingKeyPair().privateKey, OWNER, h64(fe("payment-other-id")));

const blind = (hashHex: string, value: bigint, token: string, label: bigint, pub: string, hint: string) =>
  nc.generatePaymentRequestNoteData({ noteAddressHash: hashHex, value: bigintToHex(value), tokenId: token, label: h64(label) }, pub, hint);
const full = (secret: bigint, value: bigint, token: string, label: bigint, pub: string, hint: string) =>
  nc.generateNoteData({ noteSecret: h64(secret), value: bigintToHex(value), tokenId: token, label: h64(label) }, pub, hint);

const eventSpecs: [string, any][] = [
  ["A slot0 genuine 10", blind(slotsA[0], 10n, NATIVE_ASSET_ADDRESS, fe("label-1"), A.paymentPubKey, A.tag)],
  ["A slot1 genuine 15 (second label)", blind(slotsA[1], 15n, NATIVE_ASSET_ADDRESS, fe("label-2"), A.paymentPubKey, A.tag)],
  ["A slot0 again (duplicate slot, other label)", blind(slotsA[0], 7n, NATIVE_ASSET_ADDRESS, fe("label-3"), A.paymentPubKey, A.tag)],
  ["A slot2 zero value (phantom)", blind(slotsA[2], 0n, NATIVE_ASSET_ADDRESS, fe("label-4"), A.paymentPubKey, A.tag)],
  ["A tag, hash not a slot", blind(h64(fe("not-a-slot")), 9n, NATIVE_ASSET_ADDRESS, fe("label-5"), A.paymentPubKey, A.tag)],
  ["A tag, sealed to another key", blind(slotsA[3], 9n, NATIVE_ASSET_ADDRESS, fe("label-6"), other.publicKey, A.tag)],
  ["A key, random hint (not the tag)", blind(slotsA[3], 9n, NATIVE_ASSET_ADDRESS, fe("label-7"), A.paymentPubKey, h64(fe("random-hint")))],
  ["A tag, FULL payload", full(fe("some-secret"), 9n, NATIVE_ASSET_ADDRESS, fe("label-8"), A.paymentPubKey, A.tag)],
  ["A slot3 other token", blind(slotsA[3], 5n, USDC, fe("label-9"), A.paymentPubKey, A.tag)],
  ["B slot0 genuine max", blind(slotsB[0], (1n << 128n) - 1n, NATIVE_ASSET_ADDRESS, fe("label-10"), B.paymentPubKey, B.tag)],
  ["B slot of A under B's tag and key", blind(slotsA[4], 3n, NATIVE_ASSET_ADDRESS, fe("label-11"), B.paymentPubKey, B.tag)],
  ["B tag, A's key", blind(slotsB[1], 3n, NATIVE_ASSET_ADDRESS, fe("label-12"), A.paymentPubKey, B.tag)],
  ["A slot0 genuine 10 replayed (same payload values)", blind(slotsA[0], 10n, NATIVE_ASSET_ADDRESS, fe("label-1"), A.paymentPubKey, A.tag)],
];
const events = eventSpecs.map(([what, nd], i) => {
  const data: string = nd.data;
  return {
    what, hint: nd.hint, data,
    sdkEvent: {
      hint: nd.hint,
      ephemeralPubKey: "0x" + data.slice(2, 66),
      encryptedPayload: "0x" + data.slice(66),
      blockNumber: bigintToHex(BigInt(100 + i)),
      txHash: h64(fe(`tx-${i}`)),
    },
  };
});
const found = nds.scanPaymentRequests(events.map((e) => e.sdkEvent), [A, B]);
const scan = {
  requests: ["default-5-slots", "three-slots"],
  events: events.map(({ what, hint, data }) => ({ what, hint, data })),
  found: found.map((d: any) => ({
    event: events.findIndex((e) => e.sdkEvent.txHash === d.txHash),
    paymentId: d.paymentId, commitment: d.commitment, noteSecret: d.noteSecret,
    value: BigInt(d.value).toString(), tokenId: d.tokenId, label: d.label,
  })),
};

// ---------------------------------------------------------------- fulfilment bookkeeping
const snap = (r: any) => ({
  status: r.status, fulfilledByCommitments: [...r.fulfilledByCommitments], consumedSlots: [...r.consumedSlots],
});
const fulfil: any[] = [];
{
  const { svc, record } = made["default-5-slots"];
  const steps: [string, string, string, bigint][] = [
    ["zero-value phantom on slot2", h64(fe("c-phantom-0")), slotsA[2], 0n],
    ["hash that is not a slot", h64(fe("c-phantom-1")), h64(fe("not-a-slot")), 9n],
    ["genuine slot0", h64(fe("c-1")), slotsA[0], 10n],
    ["same commitment again", h64(fe("c-1")), slotsA[0], 10n],
    ["slot0 reused by another commitment", h64(fe("c-2")), slotsA[0], 7n],
    ["genuine slot1", h64(fe("c-3")), slotsA[1], 15n],
  ];
  for (const [what, commitment, noteAddressHash, value] of steps) {
    await svc.markFulfilled(record.paymentId, { commitment, noteAddressHash, value: bigintToHex(value) });
    fulfil.push({ what, commitment, noteAddressHash, value: value.toString(), after: snap(record) });
  }
  await svc.archive(record.paymentId);
  fulfil.push({ what: "archive", after: snap(record) });
  await svc.markFulfilled(record.paymentId, { commitment: h64(fe("c-4")), noteAddressHash: slotsA[3], value: bigintToHex(4n) });
  fulfil.push({ what: "genuine slot3 after archive", commitment: h64(fe("c-4")), noteAddressHash: slotsA[3], value: "4", after: snap(record) });
}

// ---------------------------------------------------------------- scan retirement
const retire: any[] = [];
for (const [name, covered] of [
  ["before expiry", NOW + 3_600_000 - 1],
  ["at expiry", NOW + 3_600_000],
  ["at expiry + grace", NOW + 3_600_000 + SCAN_EXPIRY_GRACE_MS],
  ["past expiry + grace", NOW + 3_600_000 + SCAN_EXPIRY_GRACE_MS + 1],
  ["later scan keeps the first stamp", NOW + 3_600_000 + SCAN_EXPIRY_GRACE_MS + 999],
] as const) {
  const { svc, record } = made["one-slot-usdc"];
  await svc.markScanRetired(bigintToHex(BigInt(covered)));
  retire.push({
    name, coveredThroughMs: covered, scanRetiredAt: record.scanRetiredAt ?? null,
    scannable: (await svc.getScannableRequests()).length === 1,
  });
}

console.log(JSON.stringify({
  generator: "validation/differential-v2/flow-vectors/payment_sdk.ts",
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  owner: OWNER, signature: SIG,
  viewingPrivateKey: km.getViewingKeyPair().privateKey,
  defaultExpiryMs: DEFAULT_REQUEST_EXPIRY_MS, scanExpiryGraceMs: SCAN_EXPIRY_GRACE_MS,
  generate, scan, fulfil, retire,
  storedAfter: made["one-slot-usdc"].svc.exportState()[0],
}, null, 1));
