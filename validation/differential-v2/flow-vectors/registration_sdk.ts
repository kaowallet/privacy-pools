// Register-and-withdraw vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2.
//
//   cd validation/differential-v2 && bun run flow-vectors/registration_sdk.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/registration/sdk_vectors.json, read by
// crates/privacy-pools/tests/v2_flow_registration.rs. No network: the relayer HTTP client is a mock and
// `Date.now` is pinned.
//
// Sections:
//   typedData  PoolSessionKeystore.buildSetAuthPolicyTypedData for keys derived by the SDK's KeystoreManager from
//              a fixed signature, and viem's hashTypedData of it.
//   deadlines  the SDK's deadline rule (PoolSessionWithdraw.prepareRegisterAndWithdrawRelay): which deadlines it
//              refuses with RegistrationDeadlineInPast.
//   body       the exact JSON.stringify(body) RelayerInteractor.relayRegisterAndWithdrawal posts.
//   rejected   registrations the SDK's request schema refuses.
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { encodeAbiParameters, hashTypedData, keccak256, toBytes } from "viem";
import { mkdirSync, writeFileSync } from "node:fs";

const S = SDK as any;
const NOW = 1_794_409_376_000;
Date.now = () => NOW;
const NOW_S = Math.floor(NOW / 1000);
const LIVE = NOW + 60_000;

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const SIG = "0x" + "cd".repeat(64) + "1c";
const DEST = "0x3333333333333333333333333333333333333333";
const RELAY = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const SIGNER = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const KEYSTORE = "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73";
const ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const CHAIN_ID = 11155111;
const P = S.BN254_SCALAR_MODULUS as bigint;
const clone = (x: unknown) => JSON.parse(JSON.stringify(x, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
const errOf = (e: any) => ({ error: e?.constructor?.name ?? "Error", message: String(e?.message ?? e).slice(0, 240) });

const cs = new S.CryptoService();
const hash = await S.PoseidonHashService.create();
const nc = new S.NoteComputationService({ hashService: hash, cryptoService: cs });
const km = S.KeystoreManager.fromSignature(
    { signature: SIG, signerAddress: OWNER, revocableKeyIndex: "0x0", addressHash: keccak256(toBytes(OWNER as `0x${string}`)) },
    { cryptoService: cs },
);
const K = S.PoolSessionKeystore.prototype;
const self: any = {
    keystoreManager: km, noteComputationService: nc, hashService: hash, chainId: CHAIN_ID, ownerAddress: OWNER,
    keystoreInteractor: { getAddress: () => KEYSTORE }, computeNullifyingKeyHash: K.computeNullifyingKeyHash,
};
const typed = (deadline: bigint) => K.buildSetAuthPolicyTypedData.call(self, S.bigintToHex(deadline));

const out: any = {
    source: "validation/differential-v2/flow-vectors/registration_sdk.ts against @0xbow/privacy-pools-v2-sdk@1.0.2 (mock HTTP, Date.now pinned)",
    now: NOW, owner: OWNER, signature: SIG, keystore: KEYSTORE, chainId: CHAIN_ID, relay: RELAY, signer: SIGNER,
    typedData: [], deadlines: [], body: null, rejected: [],
};

for (const deadline of [BigInt(NOW_S) + 600n, 1n, (1n << 64n) - 1n]) {
    const td = typed(deadline);
    out.typedData.push({ deadline: String(deadline), typedData: clone(td), digest: hashTypedData(td) });
}

// --- deadline rule --------------------------------------------------------------------
const W = S.PoolSessionWithdraw.prototype;
for (const deadline of [BigInt(NOW_S) - 1n, BigInt(NOW_S), BigInt(NOW_S) + 1n, BigInt(NOW_S) + 600n, 0n]) {
    const c: any = { deadline: String(deadline) };
    try {
        await W.prepareRegisterAndWithdrawRelay.call(
            { buildGuardedWithdrawTransact: async () => { throw new Error("reached proving"); } },
            { selectedQuote: {} }, { signature: "0x01", deadline: S.bigintToHex(deadline) },
        );
    } catch (e: any) { c.sdk = e.message === "reached proving" ? "accept" : "reject"; if (c.sdk === "reject") c.sdkError = errOf(e); }
    out.deadlines.push(c);
}
try {
    await W.prepareRegisterAndWithdrawRelay.call({}, { selectedQuote: {} }, { signature: null, deadline: S.bigintToHex(BigInt(NOW_S) + 600n) });
} catch (e) { out.unsigned = errOf(e); }

// --- body -----------------------------------------------------------------------------
let nextResponse: unknown = null;
const requests: any[] = [];
const httpClient = {
    get: async (url: string) => { requests.push({ method: "GET", url }); return clone(nextResponse); },
    post: async (url: string, body: unknown) => { requests.push({ method: "POST", url, json: JSON.stringify(body) }); return clone(nextResponse); },
};
const relayer = { url: "https://relayer.example", name: "r1", chainId: CHAIN_ID, chainType: "evm", status: "active", address: SIGNER, processorAddress: RELAY };
const ri = new S.RelayerInteractor({ relayers: [relayer], httpClient, addressSchema: S.AddressSchema });
const ROUTING = [{ type: "tuple", components: [
    { name: "recipient", type: "address" }, { name: "feeRecipient", type: "address" },
    { name: "feeAmount", type: "uint256" }, { name: "nativeGas", type: "uint256" }] }] as const;
const response = {
    feeAmount: "7", gasPrice: "1000000000", txCost: "1050000", processor: RELAY, amountSent: "67", amountReceived: "60",
    feeCommitment: {
        feeAmount: "7", asset: ETH, recipient: DEST, amountSent: "67", amountReceived: "60",
        data: encodeAbiParameters(ROUTING, [{ recipient: DEST, feeRecipient: SIGNER, feeAmount: 7n, nativeGas: 0n }]),
        expiration: LIVE, signedRelayerCommitment: "0x" + "11".repeat(65),
    },
};
nextResponse = response;
const quote = await ri.getWithdrawalQuote(relayer, { asset: ETH, commit: true, recipient: DEST, extraGas: false, amount: "60" });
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
const DEADLINE = BigInt(NOW_S) + 600n;
const { message } = typed(DEADLINE);
const WALLET_SIG = "0x" + "5a".repeat(32) + "6b".repeat(32) + "1b";
const registration = {
    account: message.account, authDigest: S.bigintToHex(message.authDigest), nullifyingKeyHash: S.bigintToHex(message.nullifyingKeyHash),
    deadline: S.bigintToHex(DEADLINE), signature: WALLET_SIG,
};
const params = { signedFeeCommitment: fc, proof, noteData, inputNullifierNumber: 1, outputCommitmentNumber: 1, registration };
requests.length = 0;
nextResponse = { txHash: S.bigintToHex(0xabcn) };
const txHash = await ri.relayRegisterAndWithdrawal(relayer, params);
out.body = { response, n: 1, m: 1, proof: proofDec, publicSignals, noteData, deadline: String(DEADLINE), walletSignature: WALLET_SIG, registration, url: requests[0].url, json: requests[0].json, txHash };

// --- schema rejections ------------------------------------------------------------------
for (const [name, change] of [
    ["account too short", { account: "0x1234" }], ["authDigest not hex", { authDigest: "12" }], ["signature missing", { signature: undefined }],
    ["deadline a number", { deadline: 5 }], ["nullifyingKeyHash null", { nullifyingKeyHash: null }],
] as [string, any][]) {
    const c: any = { name, registration: clone({ ...registration, ...change }) };
    requests.length = 0;
    try { await ri.relayRegisterAndWithdrawal(relayer, { ...params, registration: { ...registration, ...change } }); c.sdk = "accept"; } catch (e) { c.sdk = "reject"; c.sdkError = errOf(e); }
    c.posted = requests.length;
    out.rejected.push(c);
}

const dir = "../../crates/privacy-pools/tests/fixtures/v2/flow/registration";
mkdirSync(dir, { recursive: true });
writeFileSync(`${dir}/sdk_vectors.json`, JSON.stringify(out, null, 1) + "\n");
console.log("typedData", JSON.stringify(out.typedData[0]).slice(0, 700));
console.log("deadlines", out.deadlines.map((d: any) => `${d.deadline}:${d.sdk}${d.sdkError ? "(" + d.sdkError.error + ")" : ""}`).join(" "), "unsigned:", out.unsigned?.error);
console.log("body", out.body.url, out.body.json.slice(-520));
console.log("rejected", out.rejected.map((r: any) => `${r.name}:${r.sdk}/${r.posted}`).join(", "));
