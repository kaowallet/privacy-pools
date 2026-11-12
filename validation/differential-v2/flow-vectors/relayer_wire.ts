// Relayer wire + quote-guard vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2.
//
//   cd validation/differential-v2 && bun run flow-vectors/relayer_wire.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/relayer/sdk_relayer_wire.json, read by
// crates/privacy-pools/tests/v2_flow_relayer.rs. Nothing touches the network: the relayer HTTP
// client is a mock that returns a canned response and records the request, and `Date.now` is
// pinned so expiry checks are deterministic. The SDK has no randomness on these paths.
//
// Sections:
//   details         raw `/v1/details` responses -> RelayerInteractor.getChainDetails (zod parse +
//                   chain-id check) -> relayerInfoFromDetails. Records accept/reject and the
//                   RelayerInfo the SDK would use.
//   withdrawQuotes  raw `/quote/.../receive` responses -> RelayerInteractor.getWithdrawalQuote
//                   (zod parse) -> PoolSessionWithdraw.buildGuardedWithdrawTransact (the guard
//                   relayWithdraw runs before proving), with core.prepareTransact stubbed to
//                   capture what the SDK binds (processor, data, feeAmount, amountOut).
//   transferQuotes  raw `/quote/.../transfer` responses -> RelayerInteractor.getTransferQuote ->
//                   PoolSessionTransfer.relayTransfer, with runPrepareTransact stubbed to capture
//                   the binding (transactParams, feeAmount) and stop before proving.
//   bodies          the exact JSON.stringify(body) RelayerInteractor.relayWithdrawal /
//                   relayTransfer POST for a parsed quote and a proof turned to hex by the SDK's
//                   own ProofService.grothProofToHex / publicSignalsToHex.
//   quoteRequests   the exact quote request bodies (getWithdrawalQuote / getTransferQuote).
//
// Each case carries `kao`: the verdict the Rust side must reach ("accept", or "reject" with the
// reason when Kao is deliberately stricter than the SDK). Kao must reject everything the SDK
// rejects.
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { encodeAbiParameters } from "viem";
import { mkdirSync, writeFileSync } from "node:fs";

const S = SDK as any;

// --- pinned clock -------------------------------------------------------------------
const NOW = 1_794_409_376_000; // ms
Date.now = () => NOW;
const LIVE = NOW + 60_000;

// --- actors (same as spec4/scripts/flows_vectors.ts) --------------------------------
const OWNER = "0x1111111111111111111111111111111111111111";
const BOB = "0x2222222222222222222222222222222222222222";
const DEST = "0x3333333333333333333333333333333333333333";
const RELAY = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const SIGNER = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const POOL = "0x09b94d3127019298757A6ceeB7911922085f7C01";
const ENTRYPOINT = "0xEB3e3961008952348445513e418ad6F43C23ca9a";
const ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const ZERO = "0x0000000000000000000000000000000000000000";
const P = S.BN254_SCALAR_MODULUS as bigint;
const SIG65 = "0x" + "11".repeat(65);

const pad32 = (n: bigint) => ("0x" + n.toString(16).padStart(64, "0")) as `0x${string}`;
const hx = (n: bigint) => ("0x" + n.toString(16)) as `0x${string}`;
const clone = (x: unknown) => JSON.parse(JSON.stringify(x));
const errOf = (e: any) => ({ error: e?.constructor?.name ?? "Error", message: String(e?.message ?? e).slice(0, 240) });

const ROUTING = [{ type: "tuple", components: [
    { name: "recipient", type: "address" }, { name: "feeRecipient", type: "address" },
    { name: "feeAmount", type: "uint256" }, { name: "nativeGas", type: "uint256" }] }] as const;
const routing = (recipient: string, feeRecipient: string, fee: bigint, gas: bigint) =>
    encodeAbiParameters(ROUTING, [{ recipient: recipient as `0x${string}`, feeRecipient: feeRecipient as `0x${string}`, feeAmount: fee, nativeGas: gas }]);

// --- mock relayer HTTP ----------------------------------------------------------------
let nextResponse: unknown = null;
const requests: any[] = [];
const httpClient = {
    get: async (url: string) => {
        requests.push({ method: "GET", url });
        return clone(nextResponse);
    },
    post: async (url: string, body: unknown) => {
        // What the SDK's HTTPClient.post sends on the wire: JSON.stringify(body).
        requests.push({ method: "POST", url, json: JSON.stringify(body) });
        return clone(nextResponse);
    },
};
const relayer = { url: "https://relayer.example", name: "r1", chainId: 11155111, chainType: "evm", status: "active", address: SIGNER, processorAddress: RELAY };
const ri = new S.RelayerInteractor({ relayers: [relayer], httpClient, addressSchema: S.AddressSchema });

const out: any = {
    source: "validation/differential-v2/flow-vectors/relayer_wire.ts against @0xbow/privacy-pools-v2-sdk@1.0.2 (mock HTTP, Date.now pinned)",
    sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
    now: NOW,
    actors: { owner: OWNER, bob: BOB, dest: DEST, relay: RELAY, signer: SIGNER, pool: POOL, entrypoint: ENTRYPOINT, eth: ETH, usdc: USDC },
    details: [],
    withdrawQuotes: [],
    transferQuotes: [],
    bodies: [],
    quoteRequests: [],
};

// --- details --------------------------------------------------------------------------
const goodDetails = {
    id: 11155111, name: "sepolia", type: "evm",
    contracts: { entrypoint: ENTRYPOINT, poolVault: POOL, relay: RELAY },
    swapsSupported: false, destinationCallsSupported: false,
    assets: [{ address: ETH, ticker: "ETH", fixedFeeAmount: "21000" }, { address: USDC, ticker: "USDC", fixedFeeAmount: 21000, feeBPS: "50" }],
    relayerAddress: SIGNER, processors: [], yield: [], maxSwapValueWei: "1000000000000000000",
};
async function details(name: string, response: unknown, kao: string) {
    nextResponse = response;
    requests.length = 0;
    const c: any = { name, response: clone(response), kao };
    try {
        const parsed = await ri.getChainDetails(relayer);
        c.sdkParsed = clone(parsed);
        try {
            const info = S.relayerInfoFromDetails({ url: relayer.url, name: relayer.name }, parsed);
            c.sdk = "accept";
            c.sdkInfo = { address: info.address, processorAddress: info.processorAddress, chainId: info.chainId, chainType: info.chainType };
        } catch (e) {
            c.sdk = "reject";
            c.sdkError = errOf(e);
        }
    } catch (e) {
        c.sdk = "reject";
        c.sdkError = errOf(e);
    }
    c.request = requests[0];
    out.details.push(c);
}
await details("valid", goodDetails, "accept");
await details("minimal valid (optional fields absent except relayerAddress)", { id: 11155111, name: "s", type: "evm", contracts: { entrypoint: ENTRYPOINT, poolVault: POOL, relay: RELAY }, swapsSupported: false, assets: [], relayerAddress: SIGNER }, "accept");
await details("wrong chain id", { ...goodDetails, id: 1 }, "reject");
await details("id as string", { ...goodDetails, id: "11155111" }, "reject");
await details("relay not allowlisted (V1: processor = BOB)", { ...goodDetails, contracts: { ...goodDetails.contracts, relay: BOB } }, "reject: relay not in the allowlist");
await details("entrypoint is not the deployment's (V17 shape)", { ...goodDetails, contracts: { ...goodDetails.contracts, entrypoint: ZERO } }, "reject: entrypoint != deployment");
await details("poolVault is not the deployment's", { ...goodDetails, contracts: { ...goodDetails.contracts, poolVault: BOB } }, "reject: poolVault != deployment");
await details("relayerAddress missing", (({ relayerAddress, ...rest }) => rest)(goodDetails), "reject");
await details("relayerAddress null", { ...goodDetails, relayerAddress: null }, "reject");
await details("relayerAddress zero", { ...goodDetails, relayerAddress: ZERO }, "reject: zero signer");
await details("type stellar", { ...goodDetails, type: "stellar" }, "reject: not an evm relayer");
await details("assets missing", (({ assets, ...rest }) => rest)(goodDetails), "reject");
await details("asset address too short", { ...goodDetails, assets: [{ address: "0x1234", ticker: "X" }] }, "reject");
await details("relay address without 0x", { ...goodDetails, contracts: { ...goodDetails.contracts, relay: RELAY.slice(2) } }, "reject");
await details("lowercase addresses", { ...goodDetails, contracts: { entrypoint: ENTRYPOINT.toLowerCase(), poolVault: POOL.toLowerCase(), relay: RELAY.toLowerCase() }, relayerAddress: SIGNER.toLowerCase() }, "accept");
await details("unknown fields and garbage maxSwapValueWei", { ...goodDetails, extra: { a: 1 }, maxSwapValueWei: "not a number" }, "accept");
await details("malformed yield entry", { ...goodDetails, yield: [{ ppToken: USDC }] }, "reject");
await details("swapsSupported missing", (({ swapsSupported, ...rest }) => rest)(goodDetails), "reject");

// --- withdrawal quotes ----------------------------------------------------------------
const corePrepare: any = { captured: null };
const core = {
    warmMerkleCaches: async () => {},
    prepareTransact: async (p: any) => {
        corePrepare.captured = p;
        return { changePendingNotes: [], spentNotes: [], spentNullifiers: [], transactTx: {}, proof: {}, notesData: [] };
    },
};
const withdrawSession = new S.PoolSessionWithdraw({
    core,
    relayerInteractor: ri,
    rpcInteractor: {},
    preparedTxVerifier: new S.EvmPreparedTxVerifier(),
    payoutRoutingCodec: new S.EvmPayoutRoutingCodec(),
    addressSchema: S.AddressSchema,
    emptyAddress: ZERO,
});

function withdrawResponse(o: any = {}) {
    const amount = o.amount ?? 60n;
    const fee = o.fee ?? 7n;
    const sent = o.amountSent ?? amount + fee;
    const fc: any = {
        // the live relayer's own key order (evm.quote.service.ts createWithdrawalFeeCommitment)
        feeAmount: o.fcFee ?? String(fee),
        asset: o.asset ?? ETH,
        recipient: o.fcRecipient ?? DEST,
        amountSent: o.fcAmountSent ?? String(sent),
        amountReceived: o.fcAmountReceived ?? String(amount),
        data: o.data ?? routing(o.routingRecipient ?? DEST, o.feeRecipient ?? SIGNER, o.dataFee ?? fee, o.gas ?? 0n),
        expiration: o.expiration ?? LIVE,
        signedRelayerCommitment: o.sig ?? SIG65,
    };
    if (o.fcExtraGas !== undefined) fc.extraGas = o.fcExtraGas;
    const r: any = {
        feeAmount: o.quoteFee ?? String(fee),
        gasPrice: o.gasPrice ?? "1000000000",
        txCost: "1050000",
        processor: o.processor ?? RELAY,
        amountSent: o.quoteAmountSent ?? String(sent),
        amountReceived: o.quoteAmountReceived ?? String(amount),
        feeCommitment: fc,
    };
    if (o.extraGasFields) {
        r.extraGasTxCost = "30000";
        r.extraGasFundAmount = "600000";
    }
    if (o.mutate) o.mutate(r);
    return r;
}

// intent: what the user asked for (amount, recipient, token, extraGas). Kao adds userMaxFee and
// maxRelayFee; the SDK has neither.
async function withdrawCase(name: string, response: any, kao: string, intent: any = {}) {
    const it = { amount: 60n, recipient: DEST, token: ETH, extraGas: false, userMaxFee: 100n, maxRelayFee: null as null | bigint, ...intent };
    nextResponse = response;
    requests.length = 0;
    corePrepare.captured = null;
    const c: any = {
        name, response: clone(response), kao,
        intent: { amount: String(it.amount), recipient: it.recipient, token: it.token, extraGas: it.extraGas, userMaxFee: String(it.userMaxFee), maxRelayFee: it.maxRelayFee === null ? null : String(it.maxRelayFee) },
    };
    let quote: any;
    try {
        quote = await ri.getWithdrawalQuote(relayer, { asset: it.token, commit: true, recipient: it.recipient, extraGas: it.extraGas, amount: String(it.amount) });
        c.sdkParsed = clone(quote);
        c.sdkParsedJson = JSON.stringify(quote);
    } catch (e) {
        c.sdk = "reject";
        c.sdkStage = "parse";
        c.sdkError = errOf(e);
        out.withdrawQuotes.push(c);
        return;
    }
    try {
        await (withdrawSession as any).buildGuardedWithdrawTransact({
            inputCommitments: [pad32(1n)], amount: hx(it.amount), tokenId: it.token, recipientAddress: it.recipient,
            selectedQuote: { relayerInfo: relayer, quote }, extraGas: it.extraGas,
        }, false);
        const p = corePrepare.captured;
        c.sdk = "accept";
        c.sdkBinding = { processor: p.transactParams.processor, data: p.transactParams.data, feeAmount: BigInt(p.feeAmount).toString(), amountOut: BigInt(p.amountOut).toString() };
    } catch (e) {
        c.sdk = "reject";
        c.sdkStage = "guard";
        c.sdkError = errOf(e);
    }
    out.withdrawQuotes.push(c);
}

await withdrawCase("R1 valid quote", withdrawResponse(), "accept");
await withdrawCase("R11 feeRecipient = BOB (not checked)", withdrawResponse({ feeRecipient: BOB }), "accept");
await withdrawCase("V6 fee 0", withdrawResponse({ fee: 0n }), "accept");
await withdrawCase("extraGas requested, nativeGas within bound", withdrawResponse({ gas: 600_000n * 1_000_000_000n, extraGasFields: true }), "accept", { extraGas: true });
await withdrawCase("relayer echoes extraGas true", withdrawResponse({ gas: 600_000n * 1_000_000_000n, fcExtraGas: true }), "accept", { extraGas: true });
await withdrawCase("hex amounts", withdrawResponse({ quoteFee: "0x7", fcFee: "0x7", quoteAmountSent: "0x43", fcAmountSent: "0x43", quoteAmountReceived: "0x3c", fcAmountReceived: "0x3c" }), "accept");
await withdrawCase("lowercase asset and recipient", withdrawResponse({ asset: ETH.toLowerCase() }), "accept", { recipient: DEST.toLowerCase() });
await withdrawCase("USDC withdrawal", withdrawResponse({ asset: USDC }), "accept", { token: USDC });
await withdrawCase("fee at the user cap", withdrawResponse(), "accept", { userMaxFee: 7n });
await withdrawCase("fee at maxRelayFee", withdrawResponse(), "accept", { maxRelayFee: 7n });
await withdrawCase("maxRelayFee 0 means uncapped", withdrawResponse(), "accept", { maxRelayFee: 0n });

await withdrawCase("R2 routing recipient = BOB", withdrawResponse({ routingRecipient: BOB }), "reject");
await withdrawCase("R3 routing fee 8 != quote fee 7", withdrawResponse({ dataFee: 8n }), "reject");
await withdrawCase("R4 amountSent inflated to 72", withdrawResponse({ amountSent: 72n }), "reject");
await withdrawCase("R5 asset USDC for an ETH withdrawal", withdrawResponse({ asset: USDC }), "reject");
await withdrawCase("R6 nativeGas 1 without extraGas", withdrawResponse({ gas: 1n }), "reject");
await withdrawCase("R7 extraGas requested, nativeGas 0", withdrawResponse(), "reject", { extraGas: true });
await withdrawCase("R8 expired (expiration = now - 1)", withdrawResponse({ expiration: NOW - 1 }), "reject");
await withdrawCase("R8b expiration == now", withdrawResponse({ expiration: NOW }), "reject");
await withdrawCase("missing feeCommitment", withdrawResponse({ mutate: (r: any) => delete r.feeCommitment }), "reject");
await withdrawCase("feeAmount as a JSON number", withdrawResponse({ mutate: (r: any) => (r.feeAmount = 7) }), "reject");
await withdrawCase("expiration as a string", withdrawResponse({ expiration: String(LIVE) }), "reject");
await withdrawCase("asset not hex", withdrawResponse({ asset: "ETH" }), "reject");
await withdrawCase("routing data 96 bytes", withdrawResponse({ data: ("0x" + routing(DEST, SIGNER, 7n, 0n).slice(2, 2 + 192)) as `0x${string}` }), "reject");

await withdrawCase("V2 feeCommitment.amountSent 99 != quote.amountSent 67", withdrawResponse({ fcAmountSent: "99" }), "reject: feeCommitment copy disagrees with the quote");
await withdrawCase("V3 feeCommitment.feeAmount 50 != quote.feeAmount 7", withdrawResponse({ fcFee: "50" }), "reject: feeCommitment copy disagrees with the quote");
await withdrawCase("V5 feeCommitment.recipient = BOB", withdrawResponse({ fcRecipient: BOB }), "reject: feeCommitment copy disagrees with the intent");
await withdrawCase("V4 extraGas requested, nativeGas 10^30", withdrawResponse({ gas: 10n ** 30n }), "reject: nativeGas above the bound", { extraGas: true });
await withdrawCase("nativeGas one above the bound", withdrawResponse({ gas: 1_000_000n * 1_000_000_000n + 1n }), "reject: nativeGas above the bound", { extraGas: true });
await withdrawCase("nativeGas >= 2^128", withdrawResponse({ gas: 1n << 128n }), "reject: nativeGas does not fit u128", { extraGas: true });
await withdrawCase("amountReceived != amount", withdrawResponse({ quoteAmountReceived: "59", fcAmountReceived: "59" }), "reject: amountReceived != amount");
await withdrawCase("quote.amountReceived != feeCommitment.amountReceived", withdrawResponse({ fcAmountReceived: "61" }), "reject: feeCommitment copy disagrees with the quote");
await withdrawCase("fee above the user cap", withdrawResponse(), "reject: fee above user_max_fee", { userMaxFee: 6n });
await withdrawCase("fee above maxRelayFee", withdrawResponse(), "reject: fee above maxRelayFee", { maxRelayFee: 6n });
await withdrawCase("fee >= 2^128", withdrawResponse({ fee: 1n << 128n }), "reject: fee does not fit u128", { userMaxFee: (1n << 128n) - 1n });
await withdrawCase("dirty address padding in routing", withdrawResponse({ data: ("0x" + "ff".repeat(12) + routing(DEST, SIGNER, 7n, 0n).slice(26)) as `0x${string}` }), "reject: routing is not canonical");
await withdrawCase("routing data 160 bytes (trailing word)", withdrawResponse({ data: (routing(DEST, SIGNER, 7n, 0n) + "00".repeat(32)) as `0x${string}` }), "reject: routing is not 128 bytes");
await withdrawCase("feeAmount with whitespace", withdrawResponse({ quoteFee: " 7", fcFee: " 7" }), "reject: non-canonical integer");
await withdrawCase("feeAmount empty string", withdrawResponse({ fee: 0n, quoteFee: "", fcFee: "" }), "reject: non-canonical integer");
await withdrawCase("fractional expiration", withdrawResponse({ expiration: LIVE + 0.5 }), "reject: expiration is not an integer");
await withdrawCase("quote.processor != pinned relay", withdrawResponse({ processor: BOB }), "reject: quote names another processor");
await withdrawCase("zero recipient", withdrawResponse({ routingRecipient: ZERO, fcRecipient: ZERO }), "reject: zero recipient", { recipient: ZERO });
await withdrawCase("expires inside the proving margin", withdrawResponse({ expiration: NOW + 5_000 }), "reject: expires inside the proving margin");
await withdrawCase("odd-length routing data", withdrawResponse({ data: (routing(DEST, SIGNER, 7n, 0n) + "0") as `0x${string}` }), "reject");

// --- transfer quotes ------------------------------------------------------------------
const transferSession = new S.PoolSessionTransfer({
    core, relayerInteractor: ri, rpcInteractor: {}, cryptoService: {}, noteComputationService: {},
    keystoreInteractor: {}, paymentRequestService: {}, preparedTxVerifier: new S.EvmPreparedTxVerifier(),
    addressFieldConverter: new S.EvmAddressFieldConverter(), ownerAddress: OWNER, addressSchema: S.AddressSchema,
});
const STOP = new Error("stop before proving");
let transferCaptured: any = null;
(transferSession as any).runPrepareTransact = async (params: any, _recipient: any, transactParams: any, relayAddress: any, recipientAddress: any) => {
    transferCaptured = { feeAmount: params.feeAmount, transactParams, relayAddress, recipientAddress };
    throw STOP;
};
function transferResponse(o: any = {}) {
    const fee = o.fee ?? 9n;
    const fc: any = {
        feeAmount: o.fcFee ?? String(fee),
        asset: o.asset ?? ETH,
        data: o.data ?? routing(SIGNER, SIGNER, 0n, 0n),
        expiration: o.expiration ?? LIVE,
        signedRelayerCommitment: o.sig ?? SIG65,
    };
    const r: any = { feeAmount: o.quoteFee ?? String(fee), gasPrice: "1000000000", txCost: "850000", processor: o.processor ?? SIGNER, feeCommitment: fc };
    if (o.mutate) o.mutate(r);
    return r;
}
async function transferCase(name: string, response: any, kao: string, intent: any = {}) {
    const it = { token: ETH, userMaxFee: 100n, ...intent };
    nextResponse = response;
    requests.length = 0;
    transferCaptured = null;
    const c: any = { name, response: clone(response), kao, intent: { token: it.token, userMaxFee: String(it.userMaxFee) } };
    let quote: any;
    try {
        quote = await ri.getTransferQuote(relayer, { asset: it.token, commit: true });
        c.sdkParsed = clone(quote);
        c.sdkParsedJson = JSON.stringify(quote);
    } catch (e) {
        c.sdk = "reject";
        c.sdkStage = "parse";
        c.sdkError = errOf(e);
        out.transferQuotes.push(c);
        return;
    }
    try {
        await transferSession.relayTransfer({
            inputCommitments: [pad32(1n)], amount: hx(30n), tokenId: it.token,
            recipient: { noteAddressHash: [pad32(5n)], publicViewingKey: pad32(6n) }, recipientEvmAddress: BOB,
            selectedQuote: { relayerInfo: relayer, quote },
        });
        c.sdk = "accept-unexpected-return";
    } catch (e) {
        if (e === STOP) {
            c.sdk = "accept";
            c.sdkBinding = { processor: transferCaptured.transactParams.processor, data: transferCaptured.transactParams.data, feeAmount: BigInt(transferCaptured.feeAmount).toString() };
        } else {
            c.sdk = "reject";
            c.sdkStage = "guard";
            c.sdkError = errOf(e);
        }
    }
    out.transferQuotes.push(c);
}
await transferCase("T5 valid quote", transferResponse(), "accept");
await transferCase("fee at the user cap", transferResponse(), "accept", { userMaxFee: 9n });
await transferCase("USDC transfer", transferResponse({ asset: USDC }), "accept", { token: USDC });
await transferCase("lowercase asset", transferResponse({ asset: ETH.toLowerCase() }), "accept");
await transferCase("expired", transferResponse({ expiration: NOW - 1 }), "reject");
await transferCase("asset mismatch", transferResponse({ asset: USDC }), "reject");
await transferCase("missing feeCommitment", transferResponse({ mutate: (r: any) => delete r.feeCommitment }), "reject");
await transferCase("feeAmount as a JSON number", transferResponse({ mutate: (r: any) => (r.feeCommitment.feeAmount = 9) }), "reject");
await transferCase("V12 routing data 0x", transferResponse({ data: "0x" }), "reject: transfer routing is not the relayer's (r, r, 0, 0)");
await transferCase("V12 quote.processor = BOB", transferResponse({ processor: BOB }), "reject: quote names another processor");
await transferCase("V13 fee 0", transferResponse({ fee: 0n }), "reject: zero transfer fee (the relayer refuses amountOut 0)");
await transferCase("X15 fee above the user cap", transferResponse(), "reject: fee above user_max_fee", { userMaxFee: 8n });
await transferCase("quote.feeAmount != feeCommitment.feeAmount", transferResponse({ quoteFee: "5" }), "reject: feeCommitment copy disagrees with the quote");
await transferCase("routing with a fee", transferResponse({ data: routing(SIGNER, SIGNER, 9n, 0n) }), "reject: transfer routing is not the relayer's (r, r, 0, 0)");
await transferCase("routing with nativeGas", transferResponse({ data: routing(SIGNER, SIGNER, 0n, 1n) }), "reject: transfer routing is not the relayer's (r, r, 0, 0)");
await transferCase("routing with recipient != feeRecipient", transferResponse({ data: routing(BOB, SIGNER, 0n, 0n) }), "reject: transfer routing is not the relayer's (r, r, 0, 0)");
await transferCase("routing all zero (0, 0, 0, 0)", transferResponse({ data: routing(ZERO, ZERO, 0n, 0n) }), "reject: transfer routing is not the relayer's (r, r, 0, 0) with r != 0");
await transferCase("fee >= 2^128", transferResponse({ fee: 1n << 128n }), "reject: fee does not fit u128", { userMaxFee: (1n << 128n) - 1n });

// --- bodies ---------------------------------------------------------------------------
const proofService = new S.ProofService({ circuitArtifacts: {}, groth16Prover: {} });
const ctx = new S.EvmContextHashService();
const conv = new S.EvmAddressFieldConverter();
// Deterministic proof coordinates: edge values and full-width numbers (no curve check is
// involved in serialisation).
const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const proofDec = {
    pi_a: [String(Q - 1n), "1", "1"],
    pi_b: [["0", String(Q - 2n)], ["16", "18446744073709551616"], ["1", "0"]],
    pi_c: ["4660", String(0x0123456789abcdef0123456789abcdef0123456789abcdefn), "1"],
    protocol: "groth16",
    curve: "bn128",
};
function bodySignals(n: number, m: number, amountOut: bigint, tokenIdOut: bigint, context: bigint) {
    const sig: bigint[] = [];
    for (let i = 0; i < n + m; i++) sig.push(i === 0 ? 0n : (P - 1n - BigInt(i)));
    sig.push(P - 1n, 255n, 256n, amountOut, tokenIdOut, context);
    return sig.map(String);
}
async function bodyCase(name: string, kind: "withdrawal" | "transfer", response: any, n: number, m: number, noteData: any[]) {
    nextResponse = response;
    const quote = kind === "withdrawal"
        ? await ri.getWithdrawalQuote(relayer, { asset: response.feeCommitment.asset, commit: true, recipient: DEST, extraGas: false, amount: "60" })
        : await ri.getTransferQuote(relayer, { asset: response.feeCommitment.asset, commit: true });
    const fc = quote.feeCommitment;
    const processor = kind === "withdrawal" ? RELAY : SIGNER;
    const context = BigInt(ctx.computeTransactContext({ processor, data: fc.data }, noteData)) % P;
    const amountOut = kind === "withdrawal" ? BigInt(fc.amountSent) : BigInt(fc.feeAmount);
    const tokenIdOut = BigInt(conv.toTokenIdField(fc.asset));
    const publicSignals = bodySignals(n, m, amountOut, tokenIdOut, context);
    const proofResult = { proof: (proofService as any).grothProofToHex(proofDec), publicSignals: (proofService as any).publicSignalsToHex(publicSignals) };
    requests.length = 0;
    nextResponse = { txHash: pad32(0xabcn) };
    const params = { signedFeeCommitment: fc, proof: proofResult, noteData, inputNullifierNumber: n, outputCommitmentNumber: m };
    const txHash = kind === "withdrawal" ? await ri.relayWithdrawal(relayer, params) : await ri.relayTransfer(relayer, params);
    out.bodies.push({
        name, kind, response: clone(response), processor, n, m,
        proof: proofDec, publicSignals, noteData,
        url: requests[0].url, json: requests[0].json, txHash,
    });
}
const nd = (h: number, len: number, b: number) => ({ hint: "0x" + h.toString(16).padStart(2, "0").repeat(32), data: "0x" + b.toString(16).padStart(2, "0").repeat(len) });
await bodyCase("withdrawal 1x1, relayer key order, no extraGas echo", "withdrawal", withdrawResponse(), 1, 1, [nd(0xab, 196, 0xcd)]);
await bodyCase("withdrawal 2x2 with gas top-up, relayer echoes extraGas", "withdrawal", withdrawResponse({ gas: 600_000_000_000_000n, fcExtraGas: true, extraGasFields: true }), 2, 2, [nd(0x01, 196, 0x02), nd(0x03, 196, 0x04)]);
await bodyCase("withdrawal USDC, hex amounts passed through verbatim", "withdrawal", withdrawResponse({ asset: USDC, quoteFee: "0x7", fcFee: "0x7", fcAmountSent: "0x43" }), 1, 1, [nd(0x00, 196, 0xff)]);
await bodyCase("transfer 1x2", "transfer", transferResponse(), 1, 2, [nd(0x05, 196, 0x06), nd(0x07, 196, 0x08)]);
await bodyCase("transfer 2x3, one out-of-band recipient (2 NoteData)", "transfer", transferResponse({ asset: USDC }), 2, 3, [nd(0x09, 196, 0x0a), nd(0x0b, 196, 0x0c)]);

// --- quote request bodies -------------------------------------------------------------
async function quoteRequest(name: string, kind: "withdrawal" | "transfer", params: any) {
    requests.length = 0;
    nextResponse = kind === "withdrawal" ? withdrawResponse() : transferResponse();
    try {
        if (kind === "withdrawal") await ri.getWithdrawalQuote(relayer, params);
        else await ri.getTransferQuote(relayer, params);
    } catch { /* the response may not match; only the request matters */ }
    out.quoteRequests.push({ name, kind, params, url: requests[0].url, json: requests[0].json });
}
await quoteRequest("withdrawal commit", "withdrawal", { asset: ETH, commit: true, recipient: DEST, extraGas: false, amount: "60" });
await quoteRequest("withdrawal display (commit false, extraGas)", "withdrawal", { asset: USDC, commit: false, recipient: DEST, extraGas: true, amount: "340282366920938463463374607431768211455" });
await quoteRequest("transfer commit", "transfer", { asset: ETH, commit: true });

const target = new URL("../../../crates/privacy-pools/tests/fixtures/v2/flow/relayer/", import.meta.url);
mkdirSync(target, { recursive: true });
writeFileSync(new URL("sdk_relayer_wire.json", target), JSON.stringify(out, null, 1) + "\n");
const summary = (xs: any[]) => xs.map((c) => `${c.sdk.padEnd(6)} kao=${c.kao.slice(0, 6)}  ${c.name}${c.sdkError ? "  [" + c.sdkError.error + ": " + c.sdkError.message.slice(0, 90) + "]" : ""}`).join("\n");
console.log("details\n" + summary(out.details));
console.log("withdrawQuotes\n" + summary(out.withdrawQuotes));
console.log("transferQuotes\n" + summary(out.transferQuotes));
console.log(`bodies ${out.bodies.length}, quoteRequests ${out.quoteRequests.length}`);
