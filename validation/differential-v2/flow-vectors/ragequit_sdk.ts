// Ragequit vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 PoolSessionRagequit
// (prepareRageQuit / executeRageQuit) for `privacy_pools::v2::flow::ragequit`
// (tests/v2_flow_ragequit.rs). Port of the stage-4 spec generator
// (spec4/scripts/ragequit_vectors.ts), trimmed to the sections this module needs
// (`account`, `keystoreLeaves`, `happyPath`, `prepareGating` — equal to
// spec4/vectors/ragequit-notes.json), plus one new section:
//
//   realProof: the happy path again, but the prover stub returns a REAL Groth16
//   proof of that witness made by the crate with the bundled ceremony ragequit zkey
//   (tests/fixtures/v2/flow/ragequit/real_proof.json, written by the ignored test
//   `regenerate_real_proof_fixture`). The SDK's formatForChain (pB swap) +
//   encodeRagequit then give the calldata PreparedRagequit::tx must reproduce.
//   Skipped (with a warning) while that fixture does not exist yet.
//
// Only I/O-bound collaborators are mocked (keystore reads, proving, submission,
// receipts); keys, witness, Merkle proof, encoding and status bookkeeping are SDK code.
//
//   cd validation/differential-v2 && bun run flow-vectors/ragequit_sdk.ts
//   (writes crates/privacy-pools/tests/fixtures/v2/flow/ragequit/sdk_vectors.json,
//    or the path given as the first argument)
import { existsSync, readFileSync, writeFileSync } from "fs";
import { join } from "path";
import { z } from "zod";
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { decodeFunctionData, keccak256, parseAbi, toBytes, toHex } from "viem";

const S = SDK as any;
const {
  CryptoService, PoseidonHashService, NoteComputationService, MerkleService, WitnessPreparationService,
  NoteManager, PoolSessionRagequit, EvmPoolVaultChainAdapter, ProofService, EvmPreparedTxVerifier,
  EvmAddressFieldConverter, NoteStatus, SDK_FEATURES, EMPTY_ADDRESS,
} = S;

const FIXTURES = join(import.meta.dir, "..", "..", "..", "crates", "privacy-pools", "tests", "fixtures", "v2", "flow", "ragequit");
const OUT = process.argv[2] ?? join(FIXTURES, "sdk_vectors.json");
const REAL_PROOF = join(FIXTURES, "real_proof.json");

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const merkle = new MerkleService({ hashService: hash });
const wps = new WitnessPreparationService({ noteComputationService: nc, hashService: hash, merkleService: merkle });
const wpsAny = wps as any;
const addrSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/);
const conv = new EvmAddressFieldConverter();

const D = (h: string | bigint) => BigInt(h).toString();
const POOL = "0x09b94d3127019298757A6ceeB7911922085f7C01";
const NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";

// ---- fixed account: SDK key derivation from a fixed (valid-range) signature ----
const OWNER = "0x1111111111111111111111111111111111111111";
const SIG = "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
const keys = cs.deriveKeysFromSignature({
  signature: SIG, signerAddress: OWNER, revocableKeyIndex: "0x0",
  addressHash: keccak256(toBytes(OWNER as `0x${string}`)),
});
const nk: string = keys.privateNullifyingKey, rk: string = keys.privateRevocableKey;
const authDigest: string = nc.computeAuthDigest(rk);
const ownerLeaf: string = wpsAny.computeKeystoreLeaf(OWNER, nk, authDigest);

// ---- a deposit-style note (label = P(P3(nah, token, value), depositSecret)) ----
function mkNote(secret: bigint, value: bigint, depositSecret: bigint, status: string, owner = OWNER) {
  const noteSecret = toHex(secret, { size: 32 });
  const v = toHex(value);
  const noteAddressHash = nc.computeNoteAddressHash(owner, noteSecret);
  const precommitment = hash.hash([noteAddressHash, NATIVE, v]);
  const label = hash.hash([precommitment, toHex(depositSecret)]);
  const commitment = nc.computeFullCommitment({ noteAddressHash, tokenId: NATIVE, value: v, label });
  return {
    noteAddressHash, commitment, value: v, tokenId: NATIVE, label, status, ownerAddress: owner, noteSecret,
    isOwned: true, depositSecret: toHex(depositSecret), createdAtBlock: "0x6a8d1c40", spentAtBlock: null,
    txHash: ("0x" + "ab".repeat(32)) as string,
  };
}

// keystore leaves: 2 fillers, the owner's leaf, 2 fillers (LeanIMT order = on-chain index order)
const fill = (i: number) => hash.hash([toHex(1000n + BigInt(i))]);
const keystoreLeaves = [fill(0), fill(1), ownerLeaf, fill(2), fill(3)];

const stubProof = { pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bn128" };

const adapter = new EvmPoolVaultChainAdapter({ rpcInteractor: {}, contractAddress: POOL });
const RQ_ABI = parseAbi(["function ragequit((uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256[7] pubSignals) _proof)"]);

function makeSession(nm: any, opts: { registered?: boolean; receipt?: any; proof?: any } = {}) {
  const captured: any = { witness: null, submitted: null };
  const poolVaultInteractor = {
    getAddress: () => POOL,
    encodeRagequit: (proof: any, asset: string) => adapter.encodeRagequit(proof, asset),
    submitTransaction: async (tx: any) => { captured.submitted = tx; return "0x" + "cd".repeat(32); },
  };
  const proofService = {
    proveRagequit: async (witness: any) => {
      captured.witness = witness;
      const c = nc.computeFullCommitment({
        noteAddressHash: nc.computeNoteAddressHash(witness.ownerAddress, witness.noteSecret),
        tokenId: witness.tokenId, value: witness.value, label: witness.label,
      });
      const nf = nc.computeNullifier(witness.privateNullifyingKey, c);
      // publicSignals the circuit would output, in verifier order (outputs first)
      captured.publicSignals = [nf, c, witness.keystoreRoot, witness.ownerAddress, witness.value, witness.tokenId, witness.label].map(D);
      return { proof: opts.proof ?? stubProof, publicSignals: captured.publicSignals };
    },
    formatForChain: (p: any) => ProofService.prototype.formatForChain.call(null, p),
  };
  const keystoreInteractor = {
    getNullifyingKeyHash: async (_a: string) => (opts.registered === false ? "0x0" : hash.hash([nk])),
    getKeystoreLeaves: async () => keystoreLeaves,
  };
  const rpcInteractor = {
    waitForTransactionReceipt: async (_h: string) => opts.receipt ?? { status: true, blockNumber: "0x123", logs: [] },
  };
  const session = new PoolSessionRagequit({
    ownerAddress: OWNER, poolVaultInteractor, noteManager: nm, keystoreManager: {
      getPrivateNullifyingKey: () => nk, getPrivateRevocableKey: () => rk,
    }, witnessPreparationService: wps, proofService, keystoreInteractor, rpcInteractor,
    preparedTxVerifier: new EvmPreparedTxVerifier(), addressFieldConverter: conv, addressSchema: addrSchema,
  });
  return { session, captured };
}

const errName = (e: any) => (e && e.name) || String(e);
const bigints = (v: any) => JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)));
const out: any = {
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  generator: "validation/differential-v2/flow-vectors/ragequit_sdk.ts (port of spec4/scripts/ragequit_vectors.ts)",
  sdkFeatures: SDK_FEATURES,
  account: { owner: OWNER, signature: SIG, revocableKeyIndex: 0, privateNullifyingKey: D(nk), privateRevocableKey: D(rk), authDigest: D(authDigest), keystoreLeaf: D(ownerLeaf) },
  keystoreLeaves: keystoreLeaves.map(D),
};

// ============ 1. happy path: PENDING (unapproved) note -> prepare -> execute ============
{
  const nm = new NoteManager({});
  const note = mkNote(0x1234n, 10n ** 16n, 0x5678n, NoteStatus.PENDING);
  nm.addNote(note);
  const { session, captured } = makeSession(nm);
  const prepared = await session.prepareRageQuit({ commitment: note.commitment });
  const decoded = decodeFunctionData({ abi: RQ_ABI, data: prepared.ragequitTx.data });
  const receipt = await session.executeRageQuit(prepared);
  const after = nm.getNote(note.commitment);
  out.happyPath = {
    note: { ...note },
    witness: Object.fromEntries(Object.entries(captured.witness).map(([k, v]) => [k, Array.isArray(v) ? (v as any[]).map(D) : D(v as string)])),
    publicSignals: captured.publicSignals,
    snarkjsProof: stubProof,
    prepared: {
      commitment: prepared.commitment, value: prepared.value, tokenId: prepared.tokenId,
      nullifierHash: prepared.nullifierHash, recipientAddress: prepared.recipientAddress,
      ragequitTx: prepared.ragequitTx,
    },
    calldataSelector: prepared.ragequitTx.data.slice(0, 10),
    decodedCalldata: bigints(decoded.args),
    submittedTx: captured.submitted,
    receiptBlock: receipt.blockNumber,
    statusAfterExecute: after.status,
    spentAtBlockAfterExecute: after.spentAtBlock,
    lineageTotalAfterExecute: nm.getNoteLineage(note.label).totalValue,
  };
}

// ============ 2. gating in prepareRageQuit by status / owner / registration ============
{
  const cases: any[] = [];
  for (const st of ["INACTIVE", "PENDING", "ACTIVE", "SPENT", "EXIT_PENDING", "EXITED", "REJECTED"]) {
    for (const allow of [false, true]) {
      const nm = new NoteManager({});
      const note = mkNote(0x99n, 5n, 0x77n, NoteStatus[st]);
      nm.addNote(note);
      const { session } = makeSession(nm);
      let prepare = "ok", execute = "-", statusAfter = st;
      try {
        const p = await session.prepareRageQuit({ commitment: note.commitment, allowUnconfirmedExit: allow });
        try { await session.executeRageQuit(p); execute = "ok"; } catch (e) { execute = errName(e); }
        statusAfter = nm.getNote(note.commitment).status;
      } catch (e) { prepare = errName(e); }
      cases.push({ status: st, allowUnconfirmedExit: allow, prepare, executeOnSuccessReceipt: execute, statusAfter });
    }
  }
  // addressless note
  {
    const nm = new NoteManager({});
    const note = { ...mkNote(0x99n, 5n, 0x77n, NoteStatus.ACTIVE), ownerAddress: EMPTY_ADDRESS };
    nm.addNote(note);
    const { session } = makeSession(nm);
    let r = "ok"; try { await session.prepareRageQuit({ commitment: note.commitment }); } catch (e) { r = errName(e); }
    cases.push({ status: "ACTIVE", ownerAddress: EMPTY_ADDRESS, prepare: r });
  }
  // unregistered owner
  {
    const nm = new NoteManager({});
    const note = mkNote(0x99n, 5n, 0x77n, NoteStatus.PENDING);
    nm.addNote(note);
    const { session } = makeSession(nm, { registered: false });
    let r = "ok"; try { await session.prepareRageQuit({ commitment: note.commitment }); } catch (e) { r = errName(e); }
    cases.push({ status: "PENDING", keystoreRegistered: false, prepare: r });
  }
  // unknown commitment / malformed commitment
  {
    const nm = new NoteManager({});
    const { session } = makeSession(nm);
    let r = "ok"; try { await session.prepareRageQuit({ commitment: "0x" + "ab".repeat(32) }); } catch (e) { r = errName(e); }
    cases.push({ commitment: "unknown", prepare: r });
    r = "ok"; try { await session.prepareRageQuit({ commitment: "not-hex" }); } catch (e) { r = errName(e); }
    cases.push({ commitment: "malformed", prepare: r });
  }
  // failed receipt leaves the status untouched
  {
    const nm = new NoteManager({});
    const note = mkNote(0x99n, 5n, 0x77n, NoteStatus.ACTIVE);
    nm.addNote(note);
    const { session } = makeSession(nm, { receipt: { status: false, blockNumber: "0x200", logs: [] } });
    const p = await session.prepareRageQuit({ commitment: note.commitment });
    await session.executeRageQuit(p);
    cases.push({ status: "ACTIVE", receiptStatus: false, statusAfter: nm.getNote(note.commitment).status });
  }
  // a different owner (note owned by another address) -> leaf not in keystore
  {
    const nm = new NoteManager({});
    const note = mkNote(0x99n, 5n, 0x77n, NoteStatus.ACTIVE, "0x2222222222222222222222222222222222222222");
    nm.addNote(note);
    const { session } = makeSession(nm);
    let r = "ok"; try { await session.prepareRageQuit({ commitment: note.commitment }); } catch (e) { r = errName(e); }
    cases.push({ status: "ACTIVE", ownerAddress: note.ownerAddress, sessionKeysLeafForThatOwner: "absent", prepare: r });
  }
  out.prepareGating = cases;
  // The gating note itself, so the Rust side can rebuild it.
  out.gatingNote = mkNote(0x99n, 5n, 0x77n, NoteStatus.ACTIVE);
}

// ============ 3 (new). happy path with a real crate-made ceremony proof ============
if (existsSync(REAL_PROOF)) {
  const real = JSON.parse(readFileSync(REAL_PROOF, "utf8"));
  const nm = new NoteManager({});
  const note = mkNote(0x1234n, 10n ** 16n, 0x5678n, NoteStatus.PENDING);
  nm.addNote(note);
  const { session, captured } = makeSession(nm, { proof: real.snarkjsProof });
  const prepared = await session.prepareRageQuit({ commitment: note.commitment });
  if (JSON.stringify(captured.publicSignals) !== JSON.stringify(real.publicSignals)) {
    throw new Error("real proof's public signals are not the SDK happy-path witness's");
  }
  const decoded = decodeFunctionData({ abi: RQ_ABI, data: prepared.ragequitTx.data });
  out.realProof = {
    source: "tests/fixtures/v2/flow/ragequit/real_proof.json",
    snarkjsProof: real.snarkjsProof,
    publicSignals: real.publicSignals,
    ragequitTx: prepared.ragequitTx,
    decodedCalldata: bigints(decoded.args),
  };
} else {
  console.error(`warning: ${REAL_PROOF} missing — run the ignored Rust test regenerate_real_proof_fixture, then rerun`);
}

writeFileSync(OUT, JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
console.error(`wrote ${OUT}`);
