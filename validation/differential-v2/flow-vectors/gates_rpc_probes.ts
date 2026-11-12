// Read-only Sepolia v9 recorder for the `v2::flow::gates` / `v2::flow::journal` tests.
//
//   bun run flow-vectors/gates_rpc_probes.ts <fixtures dir>   (from validation/differential-v2)
//
// Writes, under <fixtures dir> (crates/privacy-pools/tests/fixtures/v2/flow):
//   gates/sepolia_v9_reads.json    every eth_call / eth_getCode the gates' Syncer helpers make, at
//                                  one pinned block, request and raw JSON-RPC response;
//   gates/sepolia_v9_reverts.json  eth_call probes that revert with each reachable error (transact,
//                                  relay, deposit, ragequit, keystore), raw JSON-RPC error objects;
//   journal/sepolia_state_ops.json raw PoolVault logs (LeavesInserted + body) of a few early
//                                  deposits, transacts and the first ragequit, for reconcile tests.
//
// Only eth_call, eth_getCode, eth_blockNumber, eth_getTransactionByHash and eth_getLogs are used;
// nothing is ever sent. Responses are recorded verbatim (they are data, not instructions).
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  pad,
  parseAbi,
  toBytes,
  toEventSelector,
  toHex,
} from "viem";
import { mkdirSync, writeFileSync } from "fs";
import { join } from "path";

const OUT = process.argv[2];
if (!OUT) throw new Error("usage: bun run flow-vectors/gates_rpc_probes.ts <fixtures dir>");
const RPC = "https://sepolia.gateway.tenderly.co";
const PV = "0x09b94d3127019298757A6ceeB7911922085f7C01";
const EP = "0xEB3e3961008952348445513e418ad6F43C23ca9a";
const KS = "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73";
const AR = "0x35D29EFDCf067599ab4A53cf40229477f0b1cA9c";
const RELAY = "0x7430cc030d7eb8c83e76cd983996982c8c054204";
const NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const DEAD = "0x000000000000000000000000000000000000dEaD";
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

let id = 0;
async function rpc(method: string, params: any[]): Promise<any> {
  const body = { jsonrpc: "2.0", id: ++id, method, params };
  for (let attempt = 0; ; attempt++) {
    try {
      const r = await fetch(RPC, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const j: any = await r.json();
      // Rate limits and gateway hiccups are retried; a revert (code 3 / "execution reverted")
      // is a result to record.
      const limited = r.status === 429 || ("error" in j && !/revert/i.test(String(j.error?.message)));
      if (limited && attempt < 6) throw new Error(`retry: ${r.status} ${JSON.stringify(j.error)}`);
      await new Promise((ok) => setTimeout(ok, 150));
      // Keep exactly the JSON-RPC payload (result or error), drop transport ids.
      return "error" in j ? { error: j.error } : { result: j.result };
    } catch (e) {
      if (attempt >= 6) throw e;
      console.error(String(e).slice(0, 200));
      await new Promise((ok) => setTimeout(ok, 1500 * (attempt + 1)));
    }
  }
}

const head = BigInt((await rpc("eth_blockNumber", [])).result);
const B = head - 5n;
const BLOCK = toHex(B);

// --- reads (gates' Syncer helpers) --------------------------------------------------------
const view = parseAbi([
  "function paused() view returns (bool)",
  "function rootHistorySize() view returns (uint32)",
  "function maxStateTreeSize() view returns (uint256)",
  "function keystoreRootLiveness() view returns (uint256)",
  "function maxKeystoreTreeSize() view returns (uint256)",
  "function keystore() view returns (address)",
  "function aspRegistry() view returns (address)",
  "function poolVault() view returns (address)",
  "function depositVerifier() view returns (address)",
  "function ragequitVerifier() view returns (address)",
  "function verifiers(bytes32) view returns ((address addr, bytes4 selector))",
  "function currentRootIndex() view returns (uint32)",
  "function roots(uint256) view returns (uint256)",
  "function isKnownRoot(uint256) view returns (bool)",
  "function currentRoot() view returns (uint256)",
  "function latestASPRoot() view returns (uint256)",
]);
const reads: any[] = [];
async function read(label: string, to: string, fn: string, args: any[] = []) {
  const data = encodeFunctionData({ abi: view, functionName: fn as any, args: args as any });
  const request = { method: "eth_call", params: [{ to, data }, BLOCK] };
  const response = await rpc(request.method, request.params);
  reads.push({ label, request, response });
  return response.result as string;
}
const key = (n: number, m: number) =>
  keccak256(encodeAbiParameters([{ type: "uint256" }, { type: "uint256" }], [BigInt(n), BigInt(m)]));
const word = (hex: string) => BigInt(hex);
const addr = (hex: string) => "0x" + hex.slice(26);

await read("PoolVault.paused()", PV, "paused");
await read("PoolVault.rootHistorySize()", PV, "rootHistorySize");
await read("PoolVault.maxStateTreeSize()", PV, "maxStateTreeSize");
await read("Keystore.keystoreRootLiveness()", KS, "keystoreRootLiveness");
await read("Keystore.maxKeystoreTreeSize()", KS, "maxKeystoreTreeSize");
await read("PoolVault.keystore()", PV, "keystore");
await read("PoolVault.aspRegistry()", PV, "aspRegistry");
await read("Entrypoint.poolVault()", EP, "poolVault");
const verifierAddrs: Record<string, string> = {};
verifierAddrs.deposit = addr(await read("PoolVault.depositVerifier()", PV, "depositVerifier"));
verifierAddrs.ragequit = addr(await read("PoolVault.ragequitVerifier()", PV, "ragequitVerifier"));
for (let n = 1; n <= 5; n++)
  for (let m = 1; m <= 5; m++) {
    const r = await read(`PoolVault.verifiers(${n},${m})`, PV, "verifiers", [key(n, m)]);
    verifierAddrs[`transact_${n}x${m}`] = addr(r.slice(0, 66));
  }
for (const [n, m] of [[6, 1], [1, 6], [0, 1]]) await read(`PoolVault.verifiers(${n},${m})`, PV, "verifiers", [key(n, m)]);
const rootIndex = word(await read("PoolVault.currentRootIndex()", PV, "currentRootIndex"));
const stateRoot = word(await read("PoolVault.roots(currentRootIndex)", PV, "roots", [rootIndex]));
const ksRoot = word(await read("Keystore.currentRoot()", KS, "currentRoot"));
const aspRoot = word(await read("ASPRegistry.latestASPRoot()", AR, "latestASPRoot"));
await read("PoolVault.isKnownRoot(stateRoot)", PV, "isKnownRoot", [stateRoot]);
await read("PoolVault.isKnownRoot(0)", PV, "isKnownRoot", [0n]);
await read("PoolVault.isKnownRoot(1)", PV, "isKnownRoot", [1n]);
await read("Keystore.isKnownRoot(currentRoot)", KS, "isKnownRoot", [ksRoot]);
await read("Keystore.isKnownRoot(1)", KS, "isKnownRoot", [1n]);
const codes: Record<string, string> = {};
for (const [circuit, a] of Object.entries(verifierAddrs)) {
  const request = { method: "eth_getCode", params: [a, BLOCK] };
  const response = await rpc(request.method, request.params);
  reads.push({ label: `eth_getCode(${circuit} verifier)`, request, response });
  codes[circuit] = response.result;
}

// --- revert probes -------------------------------------------------------------------------
const reverts: any[] = [];
async function probe(label: string, expect: string, call: any, block: string, override?: any) {
  const params: any[] = [call, block];
  if (override) params.push(override);
  const response = await rpc("eth_call", params);
  reverts.push({
    label,
    expect,
    to: call.to,
    from: call.from,
    value: call.value ?? "0x0",
    block,
    state_override: override ? "PoolVault paused (OZ Pausable ERC-7201 slot = 1)" : null,
    calldata_keccak: keccak256(call.data),
    response,
  });
}
const pausableSlot = toHex(
  BigInt(keccak256(pad(toHex(BigInt(keccak256(toBytes("openzeppelin.storage.Pausable"))) - 1n), { size: 32 }))) &
    ~0xffn,
  { size: 32 },
);
const paused = { [PV]: { stateDiff: { [pausableSlot]: pad("0x01", { size: 32 }) } } };

// transact (probe_transact.sh, plus relay and pause)
const txAbi = parseAbi([
  "function transact((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[][] pubSignals) _proof, (address processor, bytes data) _params, (bytes32 hint, bytes data)[] _noteData)",
  "function relay((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[][] pubSignals) _proof, (address processor, bytes data) _params, (bytes32 hint, bytes data)[] _noteData) payable",
  "function relayBatch((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[][] pubSignals)[] _proofs, (address processor, bytes data)[] _params, (bytes32 hint, bytes data)[][] _noteData) payable",
]);
const NOTE = [{ hint: ("0x" + "11".repeat(32)) as `0x${string}`, data: "0xabcd" as `0x${string}` }];
const ctx = (processor: string, data: string) =>
  BigInt(
    keccak256(
      encodeAbiParameters(
        [
          { type: "tuple", components: [{ type: "address" }, { type: "bytes" }] },
          { type: "tuple[]", components: [{ type: "bytes32" }, { type: "bytes" }] },
        ],
        [
          [processor as `0x${string}`, data as `0x${string}`],
          NOTE.map((n) => [n.hint, n.data] as const),
        ],
      ),
    ),
  ) % P;
const proof = (s: {
  nulls: bigint[];
  comms: bigint[];
  sr: bigint;
  kr: bigint;
  asp: bigint;
  amountOut: bigint;
  tokenIdOut: bigint;
  context: bigint;
}) => ({
  pA: [1n, 2n] as const,
  pB: [[1n, 2n], [3n, 4n]] as const,
  pC: [5n, 6n] as const,
  pubSignals: [s.nulls, s.comms, [s.sr], [s.kr], [s.asp], [s.amountOut], [s.tokenIdOut], [s.context]],
});
const transact = (processor: string, c: bigint, o: Partial<Parameters<typeof proof>[0]>) =>
  encodeFunctionData({
    abi: txAbi,
    functionName: "transact",
    args: [
      proof({ nulls: [1n], comms: [2n], sr: 1n, kr: 1n, asp: 1n, amountOut: 0n, tokenIdOut: 0n, context: c, ...o }) as any,
      { processor: processor as `0x${string}`, data: "0x" },
      NOTE,
    ],
  });
const C = ctx(DEAD, "0x");
const roots = { sr: stateRoot, kr: ksRoot, asp: aspRoot };
const tcall = (data: string, from = DEAD) => ({ from, to: PV, data });
await probe("transact: processor != msg.sender", "PoolVault_InvalidProcessor", tcall(transact("0x0000000000000000000000000000000000000001", C, {})), BLOCK);
await probe("transact: context does not bind params + noteData", "PoolVault_ProofContextMismatch", tcall(transact(DEAD, 7n, {})), BLOCK);
await probe("transact: unknown state root", "PoolVault_UnknownStateRoot", tcall(transact(DEAD, C, {})), BLOCK);
await probe("transact: zero state root", "PoolVault_UnknownStateRoot", tcall(transact(DEAD, C, { sr: 0n })), BLOCK);
await probe("transact: unknown keystore root", "PoolVault_UnknownKeystoreRoot", tcall(transact(DEAD, C, { sr: stateRoot })), BLOCK);
await probe("transact: ASP root != latestASPRoot", "PoolVault_InvalidASPRoot", tcall(transact(DEAD, C, { sr: stateRoot, kr: ksRoot })), BLOCK);
await probe("transact: no verifier for 6x1", "TransactVerifierRouter_UnsupportedCircuitConfiguration(6,1)", tcall(transact(DEAD, C, { ...roots, nulls: [1n, 2n, 3n, 4n, 5n, 6n], comms: [7n] })), BLOCK);
await probe("transact: no verifier for 1x0", "TransactVerifierRouter_UnsupportedCircuitConfiguration(1,0)", tcall(transact(DEAD, C, { ...roots, comms: [] })), BLOCK);
await probe("transact: junk 1x1 proof", "PoolVault_InvalidTransactProof", tcall(transact(DEAD, C, roots)), BLOCK);
await probe("transact: tokenIdOut = 2^160", "ProofLib_TokenIdNotCanonical(2^160)", tcall(transact(DEAD, C, { ...roots, tokenIdOut: 1n << 160n })), BLOCK);
await probe("transact: pool paused (state override)", "EnforcedPause", tcall(transact(DEAD, C, roots)), BLOCK, paused);

// relay (0x7430cc… is the full v1.0.2-style relay the live relayer uses)
const routing = (recipient: string, feeRecipient: string, fee: bigint, gas: bigint) =>
  encodeAbiParameters(
    [{ type: "address" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }],
    [recipient as `0x${string}`, feeRecipient as `0x${string}`, fee, gas],
  );
const relay = (data: string, o: Partial<Parameters<typeof proof>[0]>) =>
  encodeFunctionData({
    abi: txAbi,
    functionName: "relay",
    args: [
      proof({ nulls: [1n], comms: [2n], ...roots, amountOut: 10n, tokenIdOut: BigInt(NATIVE), context: ctx(RELAY, data), ...o }) as any,
      { processor: RELAY as `0x${string}`, data: data as `0x${string}` },
      NOTE,
    ],
  });
const good = routing(DEAD, DEAD, 1n, 0n);
await probe("relay: amountOut = 0", "PrivacyPoolRelay_ZeroWithdrawal", { from: DEAD, to: RELAY, data: relay(good, { amountOut: 0n }) }, BLOCK);
await probe("relay: zero payout recipient", "PrivacyPoolRelay_ZeroRecipient", { from: DEAD, to: RELAY, data: relay(routing("0x0000000000000000000000000000000000000000", DEAD, 1n, 0n), {}) }, BLOCK);
await probe("relay: msg.value != nativeGas", "PrivacyPoolRelay_NativeGasMismatch", { from: DEAD, to: RELAY, data: relay(good, {}), value: "0x1" }, BLOCK);
await probe("relay: fee > amountOut", "PrivacyPoolRelay_FeeExceedsWithdrawal", { from: DEAD, to: RELAY, data: relay(routing(DEAD, DEAD, 11n, 0n), {}) }, BLOCK);
await probe("relay: PoolVault error bubbles (junk proof)", "PoolVault_InvalidTransactProof", { from: DEAD, to: RELAY, data: relay(good, {}) }, BLOCK);
await probe("relay: ASP root moved (bubbled)", "PoolVault_InvalidASPRoot", { from: DEAD, to: RELAY, data: relay(good, { asp: aspRoot ^ 1n }) }, BLOCK);
const batch = (n: number, params = n) =>
  encodeFunctionData({
    abi: txAbi,
    functionName: "relayBatch",
    args: [
      Array.from({ length: n }, () => proof({ nulls: [1n], comms: [2n], ...roots, amountOut: 10n, tokenIdOut: BigInt(NATIVE), context: 0n }) as any),
      Array.from({ length: params }, () => ({ processor: RELAY as `0x${string}`, data: good })),
      Array.from({ length: n }, () => NOTE),
    ],
  });
await probe("relayBatch: empty", "PrivacyPoolRelay_EmptyBatch", { from: DEAD, to: RELAY, data: batch(0) }, BLOCK);
await probe("relayBatch: 11 items (MAX_BATCH 10)", "PrivacyPoolRelay_BatchTooLarge", { from: DEAD, to: RELAY, data: batch(11) }, BLOCK);
await probe("relayBatch: params length mismatch", "PrivacyPoolRelay_BatchLengthMismatch", { from: DEAD, to: RELAY, data: batch(2, 1) }, BLOCK);

// deposit replays (native 0x60df…f899, USDC 0xf2fd…4a34)
const depAbi = parseAbi([
  "function deposit((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[4] pubSignals) _proof, (bytes32 hint, bytes data) _noteData, bytes _aspCiphertext) payable",
]);
const pvDepAbi = parseAbi([
  "function deposit((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[4] pubSignals) _proof, (bytes32 hint, bytes data) _noteData) payable",
]);
const native = (await rpc("eth_getTransactionByHash", ["0x60df6b1ac5638d910e821f9b53c52b313eaa8da0021ca799c3ba6c7ed50bf899"])).result;
const nParent = toHex(BigInt(native.blockNumber) - 1n);
const nd: any = decodeFunctionData({ abi: depAbi, data: native.input }).args;
const redeposit = (f: (a: any[]) => void) => {
  const a = [{ ...nd[0], pubSignals: [...nd[0].pubSignals] }, { ...nd[1] }, nd[2]];
  f(a);
  return encodeFunctionData({ abi: depAbi, functionName: "deposit", args: a as any });
};
const dcall = (data: string, value: string, from = native.from) => ({ from, to: EP, data, value });
await probe("deposit (native): original at parent block", "success", dcall(native.input, native.value), nParent);
await probe("deposit (native): resend after it landed", "PoolVault_CommitmentAlreadyUsed", dcall(native.input, native.value), BLOCK);
await probe("deposit (native): noteData.hint changed after proving", "PoolVault_ProofContextMismatch", dcall(redeposit((a) => { a[1].hint = toHex(BigInt(a[1].hint) ^ 1n, { size: 32 }); }), native.value), nParent);
await probe("deposit (native): context signal altered", "PoolVault_InvalidDepositProof", dcall(redeposit((a) => { a[0].pubSignals[3] = 1n; }), native.value), nParent);
await probe("deposit (native): msg.value != value + fee", "Entrypoint_InvalidETHAmount", dcall(native.input, toHex(BigInt(native.value) + 1n)), nParent);
await probe("deposit (native): below minimum (value 0)", "Entrypoint_BelowMinAmount", dcall(redeposit((a) => { a[0].pubSignals[2] = 0n; }), "0x0"), nParent);
await probe("deposit (native): pool paused (state override)", "EnforcedPause", dcall(native.input, native.value), nParent, paused);
await probe("PoolVault.deposit called directly (no DEPOSITOR_ROLE)", "Permissioned_NotAuthorized", { from: DEAD, to: PV, data: encodeFunctionData({ abi: pvDepAbi, functionName: "deposit", args: [nd[0], nd[1]] }), value: native.value }, nParent);
const usdc = (await rpc("eth_getTransactionByHash", ["0xf2fdaf38142ee0176ec7347382a22787e4084a5cb465b8eba0b3e456dfa44a34"])).result;
const uParent = toHex(BigInt(usdc.blockNumber) - 1n);
await probe("deposit (USDC): sender without allowance", "TransferFromFailed", { from: DEAD, to: EP, data: usdc.input, value: "0x0" }, uParent);
await probe("deposit (USDC): msg.value = 1", "Entrypoint_UnexpectedETHAmount", { from: usdc.from, to: EP, data: usdc.input, value: "0x1" }, uParent);
await probe("deposit (USDC): asset not enabled (tokenId = 0xdead)", "Entrypoint_AssetNotEnabled", { from: usdc.from, to: EP, data: (() => { const a: any = decodeFunctionData({ abi: depAbi, data: usdc.input }).args; const p = { ...a[0], pubSignals: [...a[0].pubSignals] }; p.pubSignals[1] = BigInt(DEAD); return encodeFunctionData({ abi: depAbi, functionName: "deposit", args: [p, a[1], a[2]] }); })(), value: "0x0" }, uParent);

// ragequit replays (0xfbd4…d806, block 12004952)
const rqAbi = parseAbi(["function ragequit((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[7] pubSignals) _proof)"]);
const rq = (await rpc("eth_getTransactionByHash", ["0xfbd4b1a30d0b5516939e0c68eeed0c51a3e6e621511546d70666903d9109d806"])).result;
const rParent = toHex(BigInt(rq.blockNumber) - 1n);
const rp: any = decodeFunctionData({ abi: rqAbi, data: rq.input }).args[0];
const reRq = (f: (s: bigint[]) => void) => {
  const s = [...rp.pubSignals] as bigint[];
  f(s);
  return encodeFunctionData({ abi: rqAbi, functionName: "ragequit", args: [{ ...rp, pubSignals: s as any }] });
};
const rcall = (data: string, from = rq.from, value = "0x0") => ({ from, to: PV, data, value });
await probe("ragequit: original from owner at parent", "success", rcall(rq.input), rParent);
await probe("ragequit: from another address", "PoolVault_InvalidOwnerAddress", rcall(rq.input, DEAD), rParent);
await probe("ragequit: msg.value = 1 (nonpayable)", "empty revert", rcall(rq.input, rq.from, "0x1"), rParent);
await probe("ragequit: value signal 0", "PoolVault_ZeroValueRagequit", rcall(reRq((s) => { s[4] = 0n; })), rParent);
await probe("ragequit: commitment signal altered", "PoolVault_CommitmentNotFound", rcall(reRq((s) => { s[1] ^= 1n; })), rParent);
await probe("ragequit: keystore root altered", "PoolVault_UnknownKeystoreRoot", rcall(reRq((s) => { s[2] ^= 1n; })), rParent);
await probe("ragequit: label altered (proof fails)", "PoolVault_InvalidRagequitProof", rcall(reRq((s) => { s[6] ^= 1n; })), rParent);
await probe("ragequit: resend after it landed", "PoolVault_NullifierAlreadySpent", rcall(rq.input), BLOCK);
await probe("ragequit: pool paused (state override) still succeeds", "success", rcall(rq.input), rParent, paused);

// keystore (rotation 0x1049…3cab of 0xbbac37…bfdb, block 11675359; v9 Keystore implementation)
const ksAbi = parseAbi([
  "function setAuthPolicy(uint256 _authDigest, uint256 _nullifyingKeyHash)",
  "function updateAuthPolicy(uint256 _oldAuthDigest, uint256 _updatedAuthDigest, uint256[] _siblingNodes)",
  "function setAuthPolicyWithSig(address _account, uint256 _authDigest, uint256 _nullifyingKeyHash, uint256 _deadline, bytes _signature)",
]);
const rot = (await rpc("eth_getTransactionByHash", ["0x104944a238a85ef7719c0040b1d2a4cf6c0868608f0a4f544c48370ab6093cab"])).result;
const rotBlock = toHex(BigInt(rot.blockNumber));
const rotParent = toHex(BigInt(rot.blockNumber) - 1n);
const ra: any = decodeFunctionData({ abi: ksAbi, data: rot.input }).args;
const [oldDigest, newDigest] = [ra[0] as bigint, ra[1] as bigint];
const zeros = Array.from({ length: 18 }, () => 0n);
const kcall = (data: string, from: string) => ({ from, to: KS, data });
const upd = (o: bigint, n: bigint, s: bigint[]) => encodeFunctionData({ abi: ksAbi, functionName: "updateAuthPolicy", args: [o, n, s] });
await probe("rotation: original at parent", "success", kcall(rot.input, rot.from), rotParent);
await probe("rotation: resend after it landed", "LeafDoesNotExist", kcall(rot.input, rot.from), rotBlock);
await probe("rotation: new digest == current", "LeafAlreadyExists", kcall(upd(newDigest, newDigest, zeros), rot.from), rotBlock);
await probe("rotation: stale sibling nodes", "WrongSiblingNodes", kcall(upd(newDigest, 1n, zeros), rot.from), rotBlock);
await probe("rotation: unregistered sender", "Keystore_AuthPolicyNotSet", kcall(upd(oldDigest, 1n, zeros), DEAD), rotBlock);
await probe("registration: account already registered", "Keystore_AuthPolicyAlreadySet", kcall(encodeFunctionData({ abi: ksAbi, functionName: "setAuthPolicy", args: [1n, 1n] }), rot.from), BLOCK);
await probe("registration: nullifying-key hash 0", "Keystore_InvalidNullifyingKeyHash", kcall(encodeFunctionData({ abi: ksAbi, functionName: "setAuthPolicy", args: [1n, 0n] }), DEAD), BLOCK);
await probe("registration: digest >= p", "Keystore_OutOfScalarField", kcall(encodeFunctionData({ abi: ksAbi, functionName: "setAuthPolicy", args: [P, 1n] }), DEAD), BLOCK);
await probe("setAuthPolicyWithSig on the v9 Keystore (not deployed)", "empty revert", kcall(encodeFunctionData({ abi: ksAbi, functionName: "setAuthPolicyWithSig", args: [DEAD, 1n, 1n, 0n, "0x"] }), DEAD), BLOCK);

// --- journal: raw pool logs ----------------------------------------------------------------
const topics = [
  toEventSelector("LeavesInserted(uint256[],uint256,uint256)"),
  toEventSelector("Deposited(uint256,address,uint256,address)"),
  toEventSelector("Transacted(uint256[],uint256[],address,uint256,address)"),
  toEventSelector("Ragequit(address,address,uint256,uint256,uint256,uint256)"),
];
const logs: any[] = [];
for (const block of [10994884n, 10994922n, 11024172n, 11047293n, 11241000n]) {
  const r = await rpc("eth_getLogs", [{ address: PV, topics: [topics], fromBlock: toHex(block), toBlock: toHex(block) }]);
  if (!r.result) throw new Error(`eth_getLogs ${block}: ${JSON.stringify(r)}`);
  logs.push(...r.result);
}

const source = (what: string) =>
  `${what}; read-only JSON-RPC to ${RPC} by validation/differential-v2/flow-vectors/gates_rpc_probes.ts on ${new Date().toISOString().slice(0, 10)}`;
mkdirSync(join(OUT, "gates"), { recursive: true });
mkdirSync(join(OUT, "journal"), { recursive: true });
writeFileSync(
  join(OUT, "gates/sepolia_v9_reads.json"),
  JSON.stringify({ source: source("Sepolia v9 reads at one pinned block"), chain_id: 11155111, block: B.toString(), pool_vault: PV, entrypoint: EP, keystore: KS, asp_registry: AR, reads }, null, 1) + "\n",
);
writeFileSync(
  join(OUT, "gates/sepolia_v9_reverts.json"),
  JSON.stringify({ source: source("eth_call revert probes against Sepolia v9 (PoolVault, Entrypoint, Keystore, relay 0x7430cc…)"), head_block: B.toString(), probes: reverts }, null, 1) + "\n",
);
writeFileSync(
  join(OUT, "journal/sepolia_state_ops.json"),
  JSON.stringify({ source: source("raw PoolVault eth_getLogs (LeavesInserted, Deposited, Transacted, Ragequit) of blocks 10994884, 10994922, 11024172, 11047293, 11241000; their leaves are in tests/fixtures/v2/sepolia_state_prefix.txt"), logs }, null, 1) + "\n",
);
console.log(`block ${B}: ${reads.length} reads, ${reverts.length} probes, ${logs.length} logs`);
for (const p of reverts) console.log(p.expect.padEnd(60), p.response.error ? `${p.response.error.data ?? "(no data)"}`.slice(0, 74) : `ok ${String(p.response.result).slice(0, 20)}`);
