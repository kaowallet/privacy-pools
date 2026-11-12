// Deposit vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 PoolSessionDeposit
// (prepareDeposit / prepareDepositFor) for `privacy_pools::v2::flow::deposit`
// (tests/v2_flow_deposit.rs). Port of the stage-4 spec generator
// (spec4/scripts/deposit_vector.ts, whose output spec4/deposit-vectors.json this
// reproduces byte-for-byte in `cases`/`failures`), plus one new case:
//
//   A-ceremony-proof: case A again, but the prover stub returns the REAL Groth16
//   proof of case A made with the bundled ceremony deposit zkey
//   (tests/fixtures/v2/flow/deposit/ceremony_proof_a.json). The SDK's
//   formatForChain (pB swap) + encodeDeposit then give the calldata the crate's
//   PreparedDeposit::tx must reproduce byte-for-byte (critique V7).
//
//   rlpBoundary: case A's draws with the minimal values 0x1, 0x7f, 0x80, 0xff and
//   0x100, around the RLP single-byte rule (a value below 0x80 is its own one-byte
//   encoding, so the sealed note is 164 bytes, not 165; review finding A4-R3).
//
// crypto.getRandomValues is pinned so every random draw (noteSecret, depositSecret,
// note ephemeral key, note nonce, hint, ASP ephemeral key, ASP nonce) is fixed.
// Only the prover and the chain reads are stubbed:
//   - proveDeposit returns a fixed dummy proof (a=(1,2), b=((3,4),(5,6)), c=(7,8))
//     whose publicSignals are the real [commitment, tokenId, value, context mod p];
//   - Entrypoint.assets / ERC20.allowance come from a stub rpcInteractor;
//   - the ASP public key and the viewing keypair are fixed.
//
//   cd validation/differential-v2 && bun run flow-vectors/deposit_sdk.ts
//   (writes crates/privacy-pools/tests/fixtures/v2/flow/deposit/sdk_vectors.json,
//    or the path given as the first argument)
import { readFileSync, writeFileSync } from "fs";
import { join } from "path";
import * as S from "@0xbow/privacy-pools-v2-sdk";
import { keccak256, toBytes, decodeFunctionData, parseAbi } from "viem";

const {
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, WitnessPreparationService,
  EvmContextHashService, EvmAddressFieldConverter, EvmAddressEqualityComparator, EvmPreparedTxVerifier,
  PoolSessionDeposit, ProofService, createEvmEntrypointInteractor, AddressSchema, NATIVE_ASSET_ADDRESS,
  ENTRYPOINT_DEPOSIT_ABI, utils: U,
} = S as any;
const P: bigint = (S as any).BN254_SCALAR_MODULUS;

const FIXTURES = join(import.meta.dir, "..", "..", "..", "crates", "privacy-pools", "tests", "fixtures", "v2", "flow", "deposit");
const OUT = process.argv[2] ?? join(FIXTURES, "sdk_vectors.json");

const ENTRYPOINT = "0xEB3e3961008952348445513e418ad6F43C23ca9a";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"; // Sepolia USDC (vettingFeeBPS 100 on v9)
const SIGNER = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF";
const SIG = "0x" + "ab".repeat(64) + "1b";
const RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const RECIPIENT_SIG = "0x" + "cd".repeat(64) + "1c";

const seq = (from: number, n: number) => Uint8Array.from({ length: n }, (_, i) => (from + i) & 0xff);
const hexB = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const dec = (h: string) => BigInt(h).toString();

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const merkle = new MerkleService({ hashService: hash });
const wps = new WitnessPreparationService({ noteComputationService: nc, hashService: hash, merkleService: merkle });
const ctxs = new EvmContextHashService();
const proofSvc = new ProofService({ circuitArtifacts: {} as any, groth16Prover: {} as any });

const keysOf = (sig: string, signer: string) =>
  cs.deriveKeysFromSignature({
    signature: sig, signerAddress: signer, revocableKeyIndex: "0x0",
    addressHash: keccak256(toBytes(signer as `0x${string}`)),
  });
const K = keysOf(SIG, SIGNER);
const KR = keysOf(RECIPIENT_SIG, RECIPIENT);

const ASP_PRIV = hexB(seq(0xc1, 32));
const ASP_PUB = "0x3a553d74792d727efa9b9a4cde3da1ad93f1a2d0c09cb639b1a3c0fda14cbe24";

// The real ceremony proof of case A (snarkjs order: the fixture stores the EVM pB).
const CEREMONY = JSON.parse(readFileSync(join(FIXTURES, "ceremony_proof_a.json"), "utf8"));
const ceremonySnarkjs = {
  pi_a: [CEREMONY.pA[0], CEREMONY.pA[1], "1"],
  pi_b: [
    [CEREMONY.pB_evm[0][1], CEREMONY.pB_evm[0][0]],
    [CEREMONY.pB_evm[1][1], CEREMONY.pB_evm[1][0]],
    ["1", "0"],
  ],
  pi_c: [CEREMONY.pC[0], CEREMONY.pC[1], "1"],
  protocol: "groth16",
  curve: "bn128",
};

// ---- pinned randomness -------------------------------------------------------------
const realGRV = crypto.getRandomValues.bind(crypto);
let draws: { len: number; bytes: string }[] = [];
let queue: Uint8Array[] = [];
function pin(chunks: Uint8Array[]) {
  queue = [...chunks];
  draws = [];
  (crypto as any).getRandomValues = (arr: Uint8Array) => {
    const c = queue.shift();
    if (!c || c.length !== arr.length) throw new Error(`randomness draw #${draws.length + 1}: wanted ${arr.length}, have ${c?.length}`);
    arr.set(c);
    draws.push({ len: arr.length, bytes: hexB(c) });
    return arr;
  };
}
function unpin() {
  (crypto as any).getRandomValues = realGRV;
  if (queue.length) throw new Error(`${queue.length} pinned chunks unused`);
}

// ---- stubs -----------------------------------------------------------------------------
type SessionOpts = {
  owner: string;
  asset: { enabled: boolean; minAmount: bigint; vettingFeeBPS: bigint };
  allowance: bigint;
  viewing: any;
  realProof?: any;
};
function session(opts: SessionOpts) {
  const rpcInteractor = {
    readContract: async ({ functionName }: any) => {
      if (functionName === "assets") return { ...opts.asset, maxRelayFee: 2n ** 256n - 1n };
      if (functionName === "allowance") return opts.allowance;
      throw new Error("unexpected read " + functionName);
    },
  };
  const entrypointInteractor = createEvmEntrypointInteractor({ rpcInteractor, contractAddress: ENTRYPOINT });
  let lastWitness: any = null;
  const proofService = {
    proveDeposit: async (w: any) => {
      lastWitness = w;
      const pre = nc.computePrecommitment(w.noteAddressHash, w.tokenId, w.value);
      const label = nc.computeLabel(pre, w.depositSecret);
      const c = nc.computeFullCommitment({ noteAddressHash: w.noteAddressHash, tokenId: w.tokenId, value: w.value, label });
      return {
        proof: opts.realProof ?? { pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bn128" },
        publicSignals: [dec(c), dec(w.tokenId), dec(w.value), (BigInt(w.context) % P).toString()],
      };
    },
    formatForChain: (r: any) => proofSvc.formatForChain(r),
  };
  const s = new PoolSessionDeposit({
    ownerAddress: opts.owner,
    cryptoService: cs,
    witnessPreparationService: wps,
    proofService,
    entrypointInteractor,
    noteManager: {} as any,
    aspClient: { getASPPublicKey: async () => ASP_PUB },
    keystoreManager: { getViewingKeyPair: () => opts.viewing },
    noteComputationService: nc,
    keystoreInteractor: { getViewingKey: async (a: string) => (a.toLowerCase() === RECIPIENT.toLowerCase() ? KR.viewingPublicKey : "0x" + "00".repeat(32)) },
    poolVaultInteractor: {} as any,
    rpcInteractor: {} as any,
    contextHashService: ctxs,
    preparedTxVerifier: new EvmPreparedTxVerifier(),
    addressFieldConverter: new EvmAddressFieldConverter(),
    addressEqualityComparator: new EvmAddressEqualityComparator(),
    addressSchema: AddressSchema,
  });
  return { s, witness: () => lastWitness };
}

const depAbi = ENTRYPOINT_DEPOSIT_ABI;
const approveAbi = parseAbi(["function approve(address spender, uint256 amount)"]);
function openNote(data: string, viewPriv: string): string | null {
  if (data === "0x") return null;
  const h = data.slice(2);
  const shared = cs.ecdh(viewPriv, "0x" + h.slice(0, 64));
  return hexB(cs.decrypt("0x" + h.slice(64), shared));
}
function describe(name: string, inputs: any, r: any, wit: any, viewPriv: string | null) {
  const tx = r.depositTx;
  const decoded = decodeFunctionData({ abi: depAbi, data: tx.data });
  const [proof, noteData, aspCiphertext] = decoded.args as any;
  const ctxRaw = ctxs.computeDepositContext(noteData);
  const aspPlain = U.decodeASPCipherText(aspCiphertext, { aspPrivateKey: ASP_PRIV }, { cryptoService: cs });
  return {
    name,
    inputs,
    randomness: draws,
    pendingNote: r.pendingNote,
    precommitment: nc.computePrecommitment(r.pendingNote.noteAddressHash, wit.tokenId, wit.value),
    noteData: { hint: noteData.hint, data: noteData.data, dataLen: (noteData.data.length - 2) / 2 },
    notePlaintext: viewPriv ? openNote(noteData.data, viewPriv) : null,
    contextKeccak: ctxRaw,
    contextModP: (BigInt(ctxRaw) % P).toString(),
    witness: wit,
    pubSignals: proof.pubSignals.map((x: bigint) => x.toString()),
    aspCiphertext: { hex: aspCiphertext, len: (aspCiphertext.length - 2) / 2, plaintextJson: JSON.stringify(aspPlain) },
    depositTx: { to: tx.to, value: tx.value, selector: tx.data.slice(0, 10), data: tx.data },
    approvalTxs: r.approvalTxs.map((a: any) => ({ to: a.to, value: a.value, data: a.data, args: decodeFunctionData({ abi: approveAbi, data: a.data }).args.map(String) })),
    noteSecretReturned: r.noteSecret ?? null,
  };
}

const viewing = { publicKey: K.viewingPublicKey, privateKey: K.viewingPrivateKey };
const out: any = {
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  generator: "validation/differential-v2/flow-vectors/deposit_sdk.ts (port of spec4/scripts/deposit_vector.ts)",
  keys: {
    signer: SIGNER, signature: SIG, revocableKeyIndex: 0,
    viewingPublicKey: K.viewingPublicKey, viewingPrivateKey: K.viewingPrivateKey,
    recipient: RECIPIENT, recipientSignature: RECIPIENT_SIG, recipientViewingPublicKey: KR.viewingPublicKey, recipientViewingPrivateKey: KR.viewingPrivateKey,
  },
  asp: { privateKey: ASP_PRIV, publicKey: ASP_PUB },
  entrypoint: ENTRYPOINT,
  cases: [] as any[],
};

const SELF = [seq(0x01, 48), seq(0x31, 48), seq(0x41, 32), seq(0x61, 24), seq(0x81, 32), seq(0xe1, 32), seq(0x11, 24)];
const NATIVE_CFG = { enabled: true, minAmount: 1n, vettingFeeBPS: 0n };

// A. native self-deposit, 0.01 ETH, minimal hex (dapp form), Sepolia native config (fee 0, min 1)
{
  const { s, witness } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000" });
  unpin();
  out.cases.push(describe("A-native-self-minimal", { owner: SIGNER, tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000", assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "0" } }, r, witness(), K.viewingPrivateKey));
}
// A2. same as A with a nonzero native fee (100 bps) -> msg.value = value + fee
{
  const { s, witness } = session({ owner: SIGNER, asset: { enabled: true, minAmount: 1n, vettingFeeBPS: 100n }, allowance: 0n, viewing });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000" });
  unpin();
  out.cases.push(describe("A2-native-self-fee100", { owner: SIGNER, tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000", assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "100" } }, r, witness(), K.viewingPrivateKey));
}
// A3. same value as A but word-width hex (what the e2e suites pass via bigintToHex)
{
  const { s, witness } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing });
  const v = "0x" + (0x2386f26fc10000n).toString(16).padStart(64, "0");
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value: v });
  unpin();
  out.cases.push(describe("A3-native-self-wordhex", { owner: SIGNER, tokenId: NATIVE_ASSET_ADDRESS, value: v, assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "0" } }, r, witness(), K.viewingPrivateKey));
}
// B. ERC20 self-deposit, USDC 2.0 (6dp), fee 100 bps, allowance 0 / residual 5 / sufficient
for (const [tag, allowance] of [["B-erc20-fee100-allow0", 0n], ["B2-erc20-fee100-residual", 5n], ["B3-erc20-fee100-sufficient", 2020000n]] as const) {
  const { s, witness } = session({ owner: SIGNER, asset: { enabled: true, minAmount: 1n, vettingFeeBPS: 100n }, allowance, viewing });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: USDC, value: "0x1e8480" });
  unpin();
  out.cases.push(describe(tag, { owner: SIGNER, tokenId: USDC, value: "0x1e8480", currentAllowance: allowance.toString(), assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "100" } }, r, witness(), K.viewingPrivateKey));
}
// B4. same as B but the caller spells the token in lowercase: only the ASP ciphertext changes.
{
  const { s, witness } = session({ owner: SIGNER, asset: { enabled: true, minAmount: 1n, vettingFeeBPS: 100n }, allowance: 0n, viewing });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: USDC.toLowerCase(), value: "0x1e8480" });
  unpin();
  out.cases.push(describe("B4-erc20-lowercase-token", { owner: SIGNER, tokenId: USDC.toLowerCase(), value: "0x1e8480", currentAllowance: "0", assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "100" } }, r, witness(), K.viewingPrivateKey));
}
// C. depositFor a registered recipient (discoveryData.evmAddress): note owned by RECIPIENT, sealed to their key
{
  const { s, witness } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing });
  pin(SELF);
  const r = await s.prepareDepositFor({ tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000", discoveryData: { evmAddress: RECIPIENT } });
  unpin();
  out.cases.push(describe("C-depositFor-evmAddress", { depositor: SIGNER, owner: RECIPIENT, tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000" }, r, witness(), KR.viewingPrivateKey));
}
// D. blind depositFor (noteAddressHash only): EMPTY_NOTE_DATA, no note sealing draws
{
  const { s, witness } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing });
  const nah = nc.computeNoteAddressHash(RECIPIENT, "0x" + "07".repeat(31));
  pin([seq(0x31, 48), seq(0xe1, 32), seq(0x11, 24)]);
  const r = await s.prepareDepositFor({ tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000", noteAddressHash: nah });
  unpin();
  out.cases.push(describe("D-depositFor-blind", { depositor: SIGNER, noteAddressHash: nah, recipientNoteSecret: "0x" + "07".repeat(31), tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000" }, r, witness(), null));
}
// E. failure modes (prepare-time)
const fails: any[] = [];
for (const [tag, cfg, value] of [
  ["disabled-asset", { enabled: false, minAmount: 0n, vettingFeeBPS: 0n }, "0x2386f26fc10000"],
  ["below-min", { enabled: true, minAmount: 0x2386f26fc10000n, vettingFeeBPS: 0n }, "0x2386f26fc0ffff"],
] as const) {
  const { s } = session({ owner: SIGNER, asset: cfg as any, allowance: 0n, viewing });
  const sizes: number[] = [];
  (crypto as any).getRandomValues = (arr: Uint8Array) => { sizes.push(arr.length); return realGRV(arr); };
  try {
    await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value });
    fails.push({ tag, error: null });
  } catch (e: any) {
    fails.push({ tag, error: e?.constructor?.name, message: e?.message, randomDrawSizesBeforeFailure: sizes });
  } finally {
    (crypto as any).getRandomValues = realGRV;
  }
}
out.failures = fails;

// F (new). Case A with the real ceremony proof: SDK formatForChain + encodeDeposit.
{
  const { s } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing, realProof: ceremonySnarkjs });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value: "0x2386f26fc10000" });
  unpin();
  const decoded = decodeFunctionData({ abi: depAbi, data: r.depositTx.data });
  const [proof] = decoded.args as any;
  out.ceremonyProof = {
    case: "A-native-self-minimal",
    snarkjsProof: ceremonySnarkjs,
    evmProof: {
      pA: proof.pA.map(String),
      pB: proof.pB.map((r: bigint[]) => r.map(String)),
      pC: proof.pC.map(String),
      pubSignals: proof.pubSignals.map(String),
    },
    depositTx: { to: r.depositTx.to, value: r.depositTx.value, data: r.depositTx.data },
  };
}

// G (new). The RLP single-byte boundary of the minimal value (native, fee 0, min 1).
out.rlpBoundary = [] as any[];
for (const value of ["0x1", "0x7f", "0x80", "0xff", "0x100"]) {
  const { s, witness } = session({ owner: SIGNER, asset: NATIVE_CFG, allowance: 0n, viewing });
  pin(SELF);
  const r = await s.prepareDeposit({ tokenId: NATIVE_ASSET_ADDRESS, value });
  unpin();
  out.rlpBoundary.push(describe(`rlp-boundary-${value}`, { owner: SIGNER, tokenId: NATIVE_ASSET_ADDRESS, value, assetConfig: { enabled: true, minAmount: "1", vettingFeeBPS: "0" } }, r, witness(), K.viewingPrivateKey));
}

(crypto as any).getRandomValues = realGRV;
writeFileSync(OUT, JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
console.error(`wrote ${OUT}: ${out.cases.length} cases, ${out.failures.length} failures, ceremony proof case`);
