// Stealth-withdrawal vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 (`/stealth` entry and
// RelayerInteractor.relayWithAnnounce).
//
//   cd validation/differential-v2 && bun run flow-vectors/stealth_sdk.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/stealth/sdk_vectors.json, read by
// crates/privacy-pools/tests/v2_flow_stealth.rs. No network: the relayer HTTP client is a mock and `Date.now`
// is pinned. Ephemeral keys are fixed scalars (the SDK's generateEphemeralKeyPair draws them from the CSPRNG).
//
// Sections:
//   derivations  resolveRecipient (canonical) + deriveStealthAddress (scheme 1) + toStealthAnnouncementFields,
//                each checked with the SDK's own receiver side (scanAnnouncement) where it applies.
//   badKeys      meta-address keys resolveRecipient refuses.
//   body         the exact JSON.stringify(body) RelayerInteractor.relayWithAnnounce posts.
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import * as ST from "@0xbow/privacy-pools-v2-sdk/stealth";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { encodeAbiParameters, keccak256, toHex } from "viem";
import { mkdirSync, writeFileSync } from "node:fs";

const S = SDK as any;
const T = ST as any;
const NOW = 1_794_409_376_000;
Date.now = () => NOW;
const LIVE = NOW + 60_000;
const N = secp256k1.Point.CURVE().n;
const P = S.BN254_SCALAR_MODULUS as bigint;
const RELAY = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const SIGNER = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const clone = (x: unknown) => JSON.parse(JSON.stringify(x, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
const errOf = (e: any) => ({ error: e?.constructor?.name ?? "Error", message: String(e?.message ?? e).slice(0, 200) });
const h32 = (x: bigint) => "0x" + x.toString(16).padStart(64, "0");
const bytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const scalar = (tag: string) => (BigInt(keccak256(toHex(tag))) % (N - 1n)) + 1n;
const pub = (k: bigint) => hex(secp256k1.getPublicKey(bytes(h32(k)), true));

const out: any = {
    source: "validation/differential-v2/flow-vectors/stealth_sdk.ts against @0xbow/privacy-pools-v2-sdk@1.0.2 (/stealth; mock HTTP, Date.now pinned)",
    now: NOW, relay: RELAY, signer: SIGNER, schemeCanonical: T.SCHEME_CANONICAL, announcer: T.CANONICAL_ANNOUNCER_ADDRESS,
    derivations: [], badKeys: [], body: null,
};

const cases: [string, bigint, bigint, bigint][] = [
    ["a", scalar("spend-a"), scalar("view-a"), scalar("eph-a")], ["b", scalar("spend-b"), scalar("view-b"), scalar("eph-b")],
    ["same recipient, another ephemeral key", scalar("spend-a"), scalar("view-a"), scalar("eph-c")],
    ["ephemeral 1", scalar("spend-c"), scalar("view-c"), 1n], ["ephemeral n - 1", scalar("spend-c"), scalar("view-c"), N - 1n],
    ["spending = viewing key", 7n, 7n, scalar("eph-d")], ["keys 1 and n - 1", 1n, N - 1n, scalar("eph-e")],
];
for (const [name, spend, view, eph] of cases) {
    const meta = T.resolveRecipient({ kind: "canonical", spendingPubKey: pub(spend), viewingPubKey: pub(view) });
    const ephemeral = { privateKey: h32(eph), publicKey: pub(eph) };
    const derivation = T.deriveStealthAddress(meta, ephemeral, T.SCHEME_CANONICAL);
    const fields = T.toStealthAnnouncementFields(derivation);
    // The SDK's receiver finds it with the viewing private key and the spending public key.
    let scanned: any = null;
    scanned = T.scanAnnouncement(derivation.announcement, { scheme: T.SCHEME_CANONICAL, viewingPrivateKey: h32(view), spendingPublicKey: pub(spend) });
    if (scanned !== derivation.stealthAddress) throw new Error(`${name}: the SDK's scanner does not find its own payment`);
    // ... and the stealth private key it derives controls the address.
    const priv = T.deriveStealthPrivateKey(derivation.announcement, { scheme: T.SCHEME_CANONICAL, viewingPrivateKey: h32(view), spendingPrivateKey: h32(spend) });
    const owner = "0x" + keccak256(hex(secp256k1.getPublicKey(bytes(priv), false).slice(1)) as `0x${string}`).slice(26);
    if (owner !== derivation.stealthAddress) throw new Error(`${name}: derived key does not own the address`);
    // Another recipient's scanner does not.
    const foreign = T.scanAnnouncement(derivation.announcement, { scheme: T.SCHEME_CANONICAL, viewingPrivateKey: h32(scalar("view-foreign")), spendingPublicKey: pub(spend) });
    if (foreign !== null) throw new Error(`${name}: a foreign scanner matched`);
    out.derivations.push({ name, spendingPubKey: pub(spend), viewingPubKey: pub(view), ephemeralPrivateKey: h32(eph), stealthAddress: derivation.stealthAddress, announcement: clone(derivation.announcement), fields, scanned });
}
for (const [name, spendingPubKey, viewingPubKey] of [
    ["uncompressed spending key", hex(secp256k1.getPublicKey(bytes(h32(5n)), false)), pub(6n)],
    ["x not on the curve", "0x02" + "00".repeat(31) + "05", pub(6n)],
    ["viewing key 32 bytes", pub(5n), "0x" + "11".repeat(32)],
    ["viewing key prefix 04", pub(5n), "0x04" + pub(6n).slice(4)],
    ["empty", "0x", "0x"],
] as [string, string, string][]) {
    const c: any = { name, spendingPubKey, viewingPubKey };
    try { T.resolveRecipient({ kind: "canonical", spendingPubKey, viewingPubKey }); c.sdk = "accept"; } catch (e) { c.sdk = "reject"; c.sdkError = errOf(e); }
    out.badKeys.push(c);
}

// --- body -----------------------------------------------------------------------------
let nextResponse: unknown = null;
const requests: any[] = [];
const httpClient = {
    get: async (url: string) => { requests.push({ method: "GET", url }); return clone(nextResponse); },
    post: async (url: string, body: unknown) => { requests.push({ method: "POST", url, json: JSON.stringify(body) }); return clone(nextResponse); },
};
const relayer = { url: "https://relayer.example", name: "r1", chainId: 11155111, chainType: "evm", status: "active", address: SIGNER, processorAddress: RELAY };
const ri = new S.RelayerInteractor({ relayers: [relayer], httpClient, addressSchema: S.AddressSchema });
const ROUTING = [{ type: "tuple", components: [
    { name: "recipient", type: "address" }, { name: "feeRecipient", type: "address" },
    { name: "feeAmount", type: "uint256" }, { name: "nativeGas", type: "uint256" }] }] as const;
const d0 = out.derivations[0];
const STEALTH = d0.stealthAddress;
const response = {
    feeAmount: "7", gasPrice: "1000000000", txCost: "1050000", processor: RELAY, amountSent: "67", amountReceived: "60",
    feeCommitment: {
        feeAmount: "7", asset: ETH, recipient: STEALTH, amountSent: "67", amountReceived: "60",
        data: encodeAbiParameters(ROUTING, [{ recipient: STEALTH, feeRecipient: SIGNER, feeAmount: 7n, nativeGas: 0n }]),
        expiration: LIVE, signedRelayerCommitment: "0x" + "11".repeat(65),
    },
};
nextResponse = response;
const quote = await ri.getWithdrawalQuote(relayer, { asset: ETH, commit: true, recipient: STEALTH, extraGas: false, amount: "60" });
const fc = quote.feeCommitment;
const proofService = new S.ProofService({ circuitArtifacts: {}, groth16Prover: {} });
const ctx = new S.EvmContextHashService();
const conv = new S.EvmAddressFieldConverter();
const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const proofDec = {
    pi_a: [String(Q - 1n), "1", "1"], pi_b: [["0", String(Q - 2n)], ["16", "18446744073709551616"], ["1", "0"]],
    pi_c: ["4660", String(0x0123456789abcdef0123456789abcdef0123456789abcdefn), "1"], protocol: "groth16", curve: "bn128",
};
const noteData = [{ hint: "0x" + "ab".repeat(32), data: "0x" + "cd".repeat(196) }];
const context = BigInt(ctx.computeTransactContext({ processor: RELAY, data: fc.data }, noteData)) % P;
const publicSignals = [0n, P - 2n, P - 1n, 255n, 256n, 67n, BigInt(conv.toTokenIdField(ETH)), context].map(String);
const proof = { proof: (proofService as any).grothProofToHex(proofDec), publicSignals: (proofService as any).publicSignalsToHex(publicSignals) };
requests.length = 0;
nextResponse = { txHash: h32(0xabcn) };
const txHash = await ri.relayWithAnnounce(relayer, { signedFeeCommitment: fc, proof, noteData, inputNullifierNumber: 1, outputCommitmentNumber: 1, announcement: d0.fields });
out.body = { derivation: 0, response, proof: proofDec, publicSignals, noteData, url: requests[0].url, json: requests[0].json, txHash };

const dir = "../../crates/privacy-pools/tests/fixtures/v2/flow/stealth";
mkdirSync(dir, { recursive: true });
writeFileSync(`${dir}/sdk_vectors.json`, JSON.stringify(out, null, 1) + "\n");
for (const d of out.derivations) console.log(d.name, d.stealthAddress, JSON.stringify(d.fields), "scan:", JSON.stringify(d.scanned).slice(0, 120));
console.log("badKeys", out.badKeys.map((b: any) => `${b.name}:${b.sdk}`).join(", "));
console.log("announcer", out.announcer, "body", out.body.url, out.body.json.slice(-330));
