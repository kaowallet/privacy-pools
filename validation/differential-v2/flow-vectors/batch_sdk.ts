// Batch-withdrawal vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2.
//
//   cd validation/differential-v2 && bun run flow-vectors/batch_sdk.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/batch/sdk_vectors.json, read by
// crates/privacy-pools/tests/v2_flow_batch.rs. Nothing touches the network: the relayer HTTP client is a mock
// that returns a canned response and records the request, and `Date.now` is pinned. The SDK has no randomness
// on these paths.
//
// Sections:
//   fees       computeBatchItemFee over edge cases (value or error class).
//   groups     selectNotesForFullWithdraw over note sets built with the SDK's NoteComputationService.
//   quotes     raw `/quote/.../batch` responses -> RelayerInteractor.getBatchWithdrawalQuote (zod parse) ->
//              BatchWithdrawOrchestrator.prepareBatchWithdraw, with core.prepareTransact stubbed to capture what
//              the SDK binds per item (transactParams, amount, amountOut, feeAmount, nativeGas).
//   selfSubmit BatchWithdrawOrchestrator.prepareSelfSubmitBatch, same stub: the zero-fee binding per item.
//   request    the exact quote request body PoolSessionBatchWithdraw.prepareBatchWithdraw posts.
//   body       the exact JSON.stringify(body) RelayerInteractor.relayBatchWithdrawal posts.
//   calldata   TransactOrchestrator.encodeRelayBatch (ProofService.formatForChain + EvmRelayBatchCodec).
//
// Each quote case carries `kao`: the verdict the Rust side must reach ("accept", or "reject" with the reason
// when Kao is deliberately stricter than the SDK). Kao must reject everything the SDK rejects.
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { encodeAbiParameters, keccak256, toHex } from "viem";
import { mkdirSync, writeFileSync } from "node:fs";

const S = SDK as any;
const NOW = 1_794_409_376_000;
Date.now = () => NOW;
const LIVE = NOW + 60_000;

const OWNER = "0x1111111111111111111111111111111111111111";
const BOB = "0x2222222222222222222222222222222222222222";
const DEST = "0x3333333333333333333333333333333333333333";
const RELAY = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const SIGNER = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const ZERO = "0x0000000000000000000000000000000000000000";
const P = S.BN254_SCALAR_MODULUS as bigint;
const SIG65 = "0x" + "11".repeat(65);
const clone = (x: unknown) => JSON.parse(JSON.stringify(x, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
const errOf = (e: any) => ({ error: e?.constructor?.name ?? "Error", message: String(e?.message ?? e).slice(0, 240) });
const fe = (tag: string) => BigInt(keccak256(toHex(tag))) % P;
const h64 = (x: bigint) => S.bigintToHex(x) as string;

const out: any = {
    source: "validation/differential-v2/flow-vectors/batch_sdk.ts against @0xbow/privacy-pools-v2-sdk@1.0.2 (mock HTTP, Date.now pinned)",
    now: NOW, maxBatch: S.MAX_BATCH,
    actors: { owner: OWNER, bob: BOB, dest: DEST, relay: RELAY, signer: SIGNER, eth: ETH, usdc: USDC },
    fees: [], groups: [], quotes: [], selfSubmit: null, request: null, body: null, calldata: null,
};

// --- fees -----------------------------------------------------------------------------
const MAXU = (1n << 256n) - 1n;
const feeCases: [bigint, bigint, bigint, bigint, bigint][] = [
    // relayCost, feeBps, flatFee, amountOut, maxRelayFee
    [1000n, 50n, 999n, 1_000_000n, 0n], [1000n, 0n, 999n, 1_000_000n, 0n], [1000n, 50n, 0n, 1_000_000n, 5000n],
    [1000n, 50n, 0n, 1_000_000n, 6000n], [1000n, 50n, 0n, 1_000_000n, 6001n], [1000n, 50n, 0n, 1_000_000n, 1000n],
    [1000n, 50n, 0n, 1_000_000n, 999n], [0n, 0n, 0n, 1n, 0n], [0n, 1n, 0n, 9_999n, 0n], [0n, 1n, 0n, 10_000n, 0n],
    [5n, 0n, 0n, 5n, 0n], [6n, 0n, 0n, 5n, 0n], [6n, 0n, 0n, 5n, 6n], [6n, 0n, 0n, 5n, 5n], [0n, 10_000n, 0n, 77n, 0n],
    [0n, 10_001n, 0n, 10_000n, 0n], [0n, 20_000n, 0n, 100n, 100n], [1n, 0n, 7n, (1n << 128n) - 1n, MAXU],
    [0n, 9_999n, 0n, (1n << 128n) - 1n, 0n], [MAXU, MAXU, 0n, (1n << 128n) - 1n, 3n], [MAXU, 0n, MAXU, 10n, 0n],
    [3n, MAXU, 0n, 10n, 9n], [2n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n],
];
for (const [relayCost, feeBps, flatFee, amountOut, maxRelayFee] of feeCases) {
    const c: any = { relayCost: String(relayCost), feeBps: String(feeBps), flatFee: String(flatFee), amountOut: String(amountOut), maxRelayFee: String(maxRelayFee) };
    try { c.fee = String(S.computeBatchItemFee({ relayCost, feeBps, flatFee, amountOut, maxRelayFee })); } catch (e) { c.sdkError = errOf(e); }
    out.fees.push(c);
}

// --- groups ---------------------------------------------------------------------------
const cs = new S.CryptoService();
const hash = await S.PoseidonHashService.create();
const nc = new S.NoteComputationService({ hashService: hash, cryptoService: cs });
function mkNote(tag: string, labelTag: string, value: bigint, token = ETH, status = S.NoteStatus.ACTIVE) {
    const noteSecret = h64(fe(`secret-${tag}`));
    const label = h64(fe(`label-${labelTag}`));
    const noteAddressHash = nc.computeNoteAddressHash(OWNER, noteSecret);
    const commitment = nc.computeFullCommitment({ noteAddressHash, tokenId: token, value: S.bigintToHex(value), label });
    return { noteAddressHash, commitment, value: S.bigintToHex(value), tokenId: token, label, status, ownerAddress: OWNER, noteSecret, isOwned: true, createdAtBlock: S.bigintToHex(1_797_000_000n), spentAtBlock: null, txHash: h64(fe(`tx-${tag}`)) };
}
const many = (prefix: string, label: string, n: number, base = 10n) => Array.from({ length: n }, (_, i) => mkNote(`${prefix}${i}`, label, base + BigInt(i)));
const groupSets: [string, any[]][] = [
    ["one note", [mkNote("a", "A", 100n)]],
    ["three labels, 12 notes of one (5 + 5 + 2), a zero-value note", [...many("x", "X", 12), mkNote("y0", "Y", 1n), mkNote("y1", "Y", (1n << 100n)), mkNote("z0", "Z", 0n), mkNote("z1", "Z", 5n)]],
    ["exactly five and six of a label", [...many("p", "P", 5), ...many("q", "Q", 6)]],
    ["ten single-note labels", Array.from({ length: 10 }, (_, i) => mkNote(`s${i}`, `S${i}`, 3n + BigInt(i)))],
    ["eleven single-note labels", Array.from({ length: 11 }, (_, i) => mkNote(`t${i}`, `T${i}`, 3n + BigInt(i)))],
    ["51 notes of one label (11 groups)", many("u", "U", 51)],
    ["only zero-value notes", [mkNote("v0", "V", 0n), mkNote("v1", "W", 0n)]],
    ["no notes", []],
];
for (const [name, notes] of groupSets) {
    const c: any = { name, notes: notes.map((n) => ({ owner: n.ownerAddress, secret: n.noteSecret, token: n.tokenId, value: n.value, label: n.label, commitment: n.commitment })) };
    try {
        const groups = S.selectNotesForFullWithdraw({ notes, tokenId: ETH, maxInputs: S.MAX_INPUTS });
        c.groups = clone(groups);
        c.tooLarge = groups.length > S.MAX_BATCH;
    } catch (e) { c.sdkError = errOf(e); }
    out.groups.push(c);
}

// --- mock relayer + orchestrator ------------------------------------------------------
let nextResponse: unknown = null;
const requests: any[] = [];
const httpClient = {
    get: async (url: string) => { requests.push({ method: "GET", url }); return clone(nextResponse); },
    post: async (url: string, body: unknown) => { requests.push({ method: "POST", url, json: JSON.stringify(body) }); return clone(nextResponse); },
};
const relayer = { url: "https://relayer.example", name: "r1", chainId: 11155111, chainType: "evm", status: "active", address: SIGNER, processorAddress: RELAY };
const ri = new S.RelayerInteractor({ relayers: [relayer], httpClient, addressSchema: S.AddressSchema });

const captured: any[] = [];
const core = {
    warmMerkleCaches: async () => {},
    prepareTransact: async (p: any) => {
        captured.push(clone({ inputCommitments: p.inputCommitments, amount: p.amount, amountOut: p.amountOut, feeAmount: p.feeAmount, recipientAddress: p.recipientAddress, relayAddress: p.relayAddress, processorAddress: p.processorAddress, transactParams: p.transactParams, nativeGas: p.nativeGas }));
        return { proof: { proof: {}, publicSignals: [] }, notesData: [], spentNotes: [], spentNullifiers: [], changePendingNotes: [{}] };
    },
    encodeRelayBatch: async () => ({ to: RELAY, data: "0x", value: "0x0" }),
};
const orch = (notes: any[]) => new S.BatchWithdrawOrchestrator({
    core, noteManager: { getNotes: () => notes }, payoutRoutingCodec: new S.EvmPayoutRoutingCodec(),
    addressEqualityComparator: new S.EvmAddressEqualityComparator(), preparedTxVerifier: { assertMatches: () => {} },
});

const ROUTINGS = [{ type: "tuple[]", components: [
    { name: "recipient", type: "address" }, { name: "feeRecipient", type: "address" },
    { name: "feeAmount", type: "uint256" }, { name: "nativeGas", type: "uint256" }] }] as const;
type R = { recipient: string; feeRecipient: string; feeAmount: bigint; nativeGas: bigint };
const routings = (rs: R[]) => encodeAbiParameters(ROUTINGS, [rs as any]);

// The quoted balance: label X has 6 notes (5 + 1), label Y one.
const quoteNotes = [...many("qx", "QX", 6, 1_000_000n), mkNote("qy", "QY", 400_000n)];
const quoteGroups = S.selectNotesForFullWithdraw({ notes: quoteNotes, tokenId: ETH, maxInputs: S.MAX_INPUTS });
const TERMS = { relayCost: 1000n, feeBps: 50n, flatFee: 0n, maxRelayFee: 0n };
function batchResponse(o: any = {}) {
    const terms = { ...TERMS, ...(o.terms ?? {}) };
    const amounts: bigint[] = o.amounts ?? quoteGroups.map((g: any) => g.amountOut);
    const fees: bigint[] = o.fees ?? amounts.map((amountOut) => S.computeBatchItemFee({ ...terms, amountOut }));
    const rs: R[] = fees.map((feeAmount, i) => ({ recipient: DEST, feeRecipient: SIGNER, feeAmount, nativeGas: 0n, ...(o.routing?.(i) ?? {}) }));
    const total = String(o.total ?? fees.reduce((a, b) => a + b, 0n));
    return {
        txCost: "1050000", gasPrice: "1000000000", totalFee: o.quoteTotal ?? total, maxRelayFee: o.quoteMax ?? String(terms.maxRelayFee),
        feeCommitment: {
            data: o.data ?? routings(o.dropLast ? rs.slice(0, -1) : rs), asset: o.asset ?? ETH, expiration: o.expiration ?? LIVE,
            totalFee: total, maxRelayFee: String(terms.maxRelayFee), relayCost: o.relayCost ?? String(terms.relayCost), feeBps: String(terms.feeBps),
            flatFee: String(terms.flatFee), signedRelayerCommitment: SIG65, ...(o.fc ?? {}),
        },
        ...(o.top ?? {}),
    };
}
async function quoteCase(name: string, response: any, kao: string, opts: any = {}) {
    nextResponse = response;
    captured.length = 0;
    const c: any = { name, response: clone(response), kao, recipient: opts.recipient ?? DEST, token: opts.token ?? ETH };
    if (opts.userMaxFee !== undefined) c.userMaxFee = String(opts.userMaxFee);
    if (opts.maxRelayFee !== undefined) c.onchainMaxRelayFee = String(opts.maxRelayFee);
    try {
        const quote = await ri.getBatchWithdrawalQuote(relayer, { asset: c.token, commit: true, recipient: c.recipient, extraGas: false, amounts: quoteGroups.map((g: any) => g.amountOut.toString()) });
        S.assertFeeCommitmentLive(quote.feeCommitment.expiration);
        const prepared = await orch(quoteNotes).prepareBatchWithdraw({ tokenId: c.token, recipientAddress: c.recipient, relayAddress: RELAY, quote, groups: quoteGroups });
        c.sdk = "accept";
        c.sdkItems = clone(captured);
        c.sdkTotalFee = prepared.totalFee;
        c.sdkTotalAmountOut = prepared.totalAmountOut;
    } catch (e) { c.sdk = "reject"; c.sdkError = errOf(e); }
    out.quotes.push(c);
}
out.quoteNotes = quoteNotes.map((n) => ({ owner: n.ownerAddress, secret: n.noteSecret, token: n.tokenId, value: n.value, label: n.label, commitment: n.commitment }));
out.quoteGroups = clone(quoteGroups);

await quoteCase("valid, proportional fee", batchResponse(), "accept");
await quoteCase("valid, flat fee", batchResponse({ terms: { feeBps: 0n, flatFee: 777n } }), "accept");
await quoteCase("valid, fee capped by the commitment's maxRelayFee", batchResponse({ terms: { maxRelayFee: 3000n } }), "accept");
await quoteCase("valid, zero fee recipient (the submitter is paid)", batchResponse({ routing: () => ({ feeRecipient: ZERO }) }), "accept");
await quoteCase("valid, fee recipient = BOB (not checked, consistent)", batchResponse({ routing: () => ({ feeRecipient: BOB }) }), "accept");
await quoteCase("valid, hex strings", batchResponse({ quoteTotal: "0x" + (S.computeBatchFees({ ...TERMS, amountOuts: quoteGroups.map((g: any) => g.amountOut) }) as bigint[]).reduce((a, b) => a + b, 0n).toString(16), relayCost: "0x3e8" }), "accept");
await quoteCase("valid, lowercase asset and recipient", batchResponse({ asset: ETH.toLowerCase() }), "accept", { recipient: DEST.toLowerCase() });
await quoteCase("valid, total at the user cap", batchResponse(), "accept", { userMaxFee: (S.computeBatchFees({ ...TERMS, amountOuts: quoteGroups.map((g: any) => g.amountOut) }) as bigint[]).reduce((a, b) => a + b, 0n) });
await quoteCase("valid, unknown fields", batchResponse({ top: { processor: RELAY, extra: 1 }, fc: { extra: "x" } }), "accept");

await quoteCase("routing recipient = BOB on item 1", batchResponse({ routing: (i: number) => (i === 1 ? { recipient: BOB } : {}) }), "reject");
await quoteCase("fee recipient differs on item 2", batchResponse({ routing: (i: number) => (i === 2 ? { feeRecipient: BOB } : {}) }), "reject");
await quoteCase("item 0 fee one above the terms", batchResponse({ fees: (S.computeBatchFees({ ...TERMS, amountOuts: quoteGroups.map((g: any) => g.amountOut) }) as bigint[]).map((f, i) => (i === 0 ? f + 1n : f)) }), "reject");
await quoteCase("item 2 fee one below the terms", batchResponse({ fees: (S.computeBatchFees({ ...TERMS, amountOuts: quoteGroups.map((g: any) => g.amountOut) }) as bigint[]).map((f, i) => (i === 2 ? f - 1n : f)) }), "reject");
await quoteCase("one routing missing", batchResponse({ dropLast: true }), "reject");
await quoteCase("one routing too many", batchResponse({ amounts: [...quoteGroups.map((g: any) => g.amountOut), 5_000_000n] }), "reject");
await quoteCase("expired", batchResponse({ expiration: NOW }), "reject");
await quoteCase("fee above an item's value (relay cost 2,000,000)", batchResponse({ terms: { relayCost: 2_000_000n }, fees: quoteGroups.map(() => 0n) }), "reject");
await quoteCase("cap below the relay cost", batchResponse({ terms: { maxRelayFee: 999n }, fees: quoteGroups.map(() => 999n) }), "reject");
await quoteCase("data is not a routing array", batchResponse({ data: "0x1234" }), "reject");
await quoteCase("data empty array", batchResponse({ data: routings([]) }), "reject");
await quoteCase("feeCommitment missing", (({ feeCommitment, ...rest }) => rest)(batchResponse()), "reject");
await quoteCase("totalFee as a number", batchResponse({ quoteTotal: 12 }), "reject");
await quoteCase("expiration as a string", batchResponse({ fc: { expiration: String(LIVE) } }), "reject");

await quoteCase("Kao: total above the user cap", batchResponse(), "reject: total fee above user_max_fee", { userMaxFee: 1n });
await quoteCase("Kao: an item above the on-chain maxRelayFee", batchResponse(), "reject: fee above the asset's maxRelayFee", { maxRelayFee: 3000n });
await quoteCase("Kao: commitment for another asset", batchResponse({ asset: USDC }), "reject: feeCommitment.asset != token");
await quoteCase("Kao: totalFee is not the routings' sum", batchResponse({ total: 5n }), "reject: totalFee != sum of fees");
await quoteCase("Kao: quote totalFee differs from the commitment's", batchResponse({ quoteTotal: "1" }), "reject: totalFee copies differ");
await quoteCase("Kao: quote maxRelayFee differs from the commitment's", batchResponse({ quoteMax: "9" }), "reject: maxRelayFee copies differ");
await quoteCase("Kao: native gas on item 0", batchResponse({ routing: (i: number) => (i === 0 ? { nativeGas: 600_000n } : {}) }), "reject: native gas without extraGas");
await quoteCase("Kao: trailing bytes after the routings", batchResponse({ data: routings(quoteGroups.map((g: any) => ({ recipient: DEST, feeRecipient: SIGNER, feeAmount: S.computeBatchItemFee({ ...TERMS, amountOut: g.amountOut }), nativeGas: 0n }))) + "00".repeat(32) }), "reject: non-canonical data");
await quoteCase("Kao: recipient is the zero address", batchResponse({ routing: () => ({ recipient: ZERO }) }), "reject: zero recipient", { recipient: ZERO });
await quoteCase("Kao: recipient is the relay", batchResponse({ routing: () => ({ recipient: RELAY }) }), "reject: recipient is the relay", { recipient: RELAY });
await quoteCase("Kao: expires within the margin", batchResponse({ expiration: NOW + 1 }), "reject: within the proving margin");

// --- self-submit ------------------------------------------------------------------------
captured.length = 0;
await orch(quoteNotes).prepareSelfSubmitBatch({ tokenId: ETH, recipientAddress: DEST, relayContractAddress: RELAY, groups: quoteGroups });
out.selfSubmit = { recipient: DEST, relay: RELAY, items: clone(captured) };

// --- request + relay body ---------------------------------------------------------------
const session = new S.PoolSessionBatchWithdraw({
    orchestrator: { warmMerkleCaches: async () => {}, prepareBatchWithdraw: async () => { throw new Error("stop"); } },
    noteManager: { getNotes: () => quoteNotes }, relayerInteractor: ri, rpcInteractor: {},
});
nextResponse = batchResponse();
requests.length = 0;
await session.prepareBatchWithdraw({ tokenId: ETH, recipientAddress: DEST }).catch(() => {});
out.request = { url: requests[0].url, json: requests[0].json };

const proofService = new S.ProofService({ circuitArtifacts: {}, groth16Prover: {} });
const ctx = new S.EvmContextHashService();
const conv = new S.EvmAddressFieldConverter();
const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const proofDec = (k: bigint) => ({
    pi_a: [String(Q - 1n - k), String(1n + k), "1"],
    pi_b: [[String(k), String(Q - 2n - k)], [String(16n + k), "18446744073709551616"], ["1", "0"]],
    pi_c: [String(4660n + k), String(0x0123456789abcdef0123456789abcdef0123456789abcdefn + k), "1"],
    protocol: "groth16", curve: "bn128",
});
const nd = (h: number, b: number) => ({ hint: "0x" + h.toString(16).padStart(2, "0").repeat(32), data: "0x" + b.toString(16).padStart(2, "0").repeat(196) });
nextResponse = batchResponse();
const quote = await ri.getBatchWithdrawalQuote(relayer, { asset: ETH, commit: true, recipient: DEST, extraGas: false, amounts: quoteGroups.map((g: any) => g.amountOut.toString()) });
const decoded = new S.EvmPayoutRoutingCodec().decodeArray(quote.feeCommitment.data);
const codec = new S.EvmPayoutRoutingCodec();
const items = quoteGroups.map((g: any, i: number) => {
    const n = g.inputCommitments.length, m = 1;
    const noteData = [nd(0xa0 + i, 0xb0 + i)];
    const transactParams = { processor: RELAY, data: codec.encode(decoded[i]) };
    const context = BigInt(ctx.computeTransactContext(transactParams, noteData)) % P;
    const sig: bigint[] = [];
    for (let j = 0; j < n + m; j++) sig.push(P - 1n - BigInt(100 * i + j));
    sig.push(P - 1n, 255n, 256n, g.amountOut, BigInt(conv.toTokenIdField(ETH)), context);
    const dec = proofDec(BigInt(i));
    const publicSignals = sig.map(String);
    const proof = { proof: (proofService as any).grothProofToHex(dec), publicSignals: (proofService as any).publicSignalsToHex(publicSignals) };
    return { n, m, noteData, transactParams, dec, publicSignals, proof, amountOut: String(g.amountOut) };
});
requests.length = 0;
nextResponse = { txHash: h64(0xabcn) };
const txHash = await ri.relayBatchWithdrawal(relayer, {
    items: items.map((it: any) => ({ proof: it.proof, noteData: it.noteData, inputNullifierNumber: it.n, outputCommitmentNumber: it.m })),
    signedBatchFeeCommitment: quote.feeCommitment,
});
const itemsOut = items.map((it: any) => ({ n: it.n, m: it.m, noteData: it.noteData, transactParams: it.transactParams, proof: it.dec, publicSignals: it.publicSignals, amountOut: it.amountOut }));
out.body = { response: clone(batchResponse()), items: itemsOut, url: requests[0].url, json: requests[0].json, txHash };

// --- calldata ---------------------------------------------------------------------------
const T = S.TransactOrchestrator.prototype;
const tx = await T.encodeRelayBatch.call(
    { proofService, restructureTransactPubSignals: T.restructureTransactPubSignals, relayBatchCodec: new S.EvmRelayBatchCodec() },
    RELAY, items.map((it: any) => ({ proof: it.proof, transactParams: it.transactParams, noteData: it.noteData, nInputs: it.n, mOutputs: it.m })), ETH,
);
out.calldata = { items: itemsOut, tx };

const dir = "../../crates/privacy-pools/tests/fixtures/v2/flow/batch";
mkdirSync(dir, { recursive: true });
writeFileSync(`${dir}/sdk_vectors.json`, JSON.stringify(out, null, 1) + "\n");
const count = (v: string) => out.quotes.filter((q: any) => q.sdk === v).length;
console.log(`fees ${out.fees.length} (${out.fees.filter((f: any) => f.sdkError).length} errors), groups ${out.groups.length}, quotes ${out.quotes.length} (sdk accept ${count("accept")}, reject ${count("reject")})`);
for (const q of out.quotes) console.log(`  ${q.sdk.padEnd(6)} ${q.kao.padEnd(48)} ${q.name}${q.sdkError ? "  <- " + q.sdkError.error : ""}`);
console.log("groups:", out.groups.map((g: any) => g.sdkError?.error ?? `${g.groups.length}${g.tooLarge ? " (too large)" : ""}`).join(", "));
console.log("fees:", out.fees.map((f: any) => f.fee ?? f.sdkError.error).join(", "));
console.log("request", out.request.json.slice(0, 200));
console.log("calldata", tx.to, tx.value, tx.data.slice(0, 10), tx.data.length);
