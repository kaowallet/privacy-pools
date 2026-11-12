// Note-status vectors from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2
// `PoolSessionNoteDiscovery.syncNotesStatus` (private, called directly) over a
// real `NoteManager`, plus the SDK's status transition matrix and lineage
// totals. Chain reads, the ASP event snapshot, the association set and the
// finality head are in-process fakes; nothing touches the network and nothing
// is random.
//
// Covers (one uniform fact schema, mapped to `notes::StatusInputs` by
// crates/privacy-pools/tests/v2_flow_notes.rs):
//   S*  the 27 scenarios of spec4/scripts/status_vectors.ts (deposit-origin notes)
//   X*  the 13 adversarial scenarios of spec4/scripts/adv_rq_status.ts
//   T*  NEW (critique V9): notes created as Transacted OUTPUTS (received
//       transfers / own change), which the SDK promotes without ASP evidence
//   I*  an imported INACTIVE note
//
//   cd validation/differential-v2 && bun run flow-vectors/notes_status_vectors.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/notes/status_vectors.json.
import { mkdirSync, writeFileSync } from "fs";
import { join } from "path";
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { toHex } from "viem";

const S = SDK as any;
const { CryptoService, PoseidonHashService, NoteComputationService, NoteManager, PoolSessionNoteDiscovery, NoteStatus } = S;
const OUT_DIR = join(import.meta.dir, "..", "..", "..", "crates", "privacy-pools", "tests", "fixtures", "v2", "flow", "notes");
mkdirSync(OUT_DIR, { recursive: true });

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const OWNER = "0x2222222222222222222222222222222222222222";
const NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const NK = toHex(0x123457n, { size: 32 });
const TO = "0x200";
const STATUSES = Object.values(NoteStatus) as string[];

function mkNote(status: string, spentAtBlock: string | null) {
  const noteSecret = toHex(0x9001n, { size: 32 });
  const value = toHex(5001n);
  const noteAddressHash = nc.computeNoteAddressHash(OWNER, noteSecret);
  const label = hash.hash([toHex(0x7701n)]);
  const commitment = nc.computeFullCommitment({ noteAddressHash, tokenId: NATIVE, value, label });
  return { noteAddressHash, commitment, value, tokenId: NATIVE, label, status, ownerAddress: OWNER, noteSecret,
    isOwned: true, createdAtBlock: "0x6a000000", spentAtBlock, txHash: "0x" + "cd".repeat(32) };
}

type Facts = {
  start: string;
  spentAtBlock?: string | null;          // the SDK's recorded exit block (EXIT_PENDING starts)
  origin?: "deposit" | "transact";       // how the commitment was inserted (default deposit)
  outputAt?: string;                     // origin transact: block of the Transacted that output it (default 0x40)
  depositedOnChain?: boolean;            // origin deposit: is there a Deposited event (default true, block 0x10)
  label?: boolean | "unavailable";       // P(label) in the root-verified set, or set unavailable
  spendAt?: string;                      // a Transacted spends our nullifier at this block
  rqAt?: string;                         // a chain Ragequit at this block
  rqWrongNullifier?: boolean;            // ...bound to someone else's nullifier
  snapshot?: "none" | "full";            // ASP event snapshot (full = covers [0, TO])
  claimAt?: string;                      // snapshot ragequit claim at this block
  finalized?: string | "unsupported" | "unavailable" | "no-rpc";
  nullifierSpentOnChain?: boolean;       // PoolVault.spentNullifiers(n) != 0
};

async function run(id: string, name: string, f: Facts) {
  const origin = f.origin ?? "deposit";
  const outputAt = f.outputAt ?? "0x40";
  const nm = new NoteManager({});
  const note = mkNote(NoteStatus[f.start], f.spentAtBlock ?? null);
  nm.addNote(note);
  const nul = nc.computeNullifier(NK, note.commitment);
  const reads: string[] = [];
  const inR = (b: string, a?: string, c?: string) =>
    (a === undefined || BigInt(b) >= BigInt(a)) && (c === undefined || BigInt(b) <= BigInt(c));
  const transacts: any[] = [];
  if (origin === "transact")
    transacts.push({ outputCommitments: [note.commitment], nullifierHashes: [toHex(77n, { size: 32 })], blockNumber: outputAt, txHash: "0x" + "03".repeat(32) });
  if (f.spendAt)
    transacts.push({ outputCommitments: [], nullifierHashes: [nul], blockNumber: f.spendAt, txHash: "0x" + "04".repeat(32) });
  const ragequits = f.rqAt ? [{
    commitment: note.commitment, nullifierHash: f.rqWrongNullifier ? toHex(12345n, { size: 32 }) : nul,
    blockNumber: f.rqAt, txHash: "0x" + "05".repeat(32), ragequitter: OWNER, asset: NATIVE, label: note.label,
  }] : [];
  const deposits = origin === "deposit" && f.depositedOnChain !== false
    ? [{ outputCommitment: note.commitment, blockNumber: "0x10" }] : [];
  const poolVaultInteractor = {
    getCurrentCursor: async () => TO,
    getTransactedEvents: async (a?: string, b?: string) => { reads.push(`T[${a},${b}]`); return transacts.filter((e) => inR(e.blockNumber, a, b)); },
    getRagequitEvents: async (a?: string, b?: string) => { reads.push(`R[${a},${b}]`); return ragequits.filter((e) => inR(e.blockNumber, a, b)); },
    getDepositedEvents: async (a?: string, b?: string) => { reads.push(`D[${a},${b}]`); return deposits.filter((e) => inR(e.blockNumber, a, b)); },
    getNullifierTimestamp: async (x: string) => { reads.push(`spentNullifiers(${x === nul ? "own" : "other"})`); return f.nullifierSpentOnChain ? "0x6a000100" : "0x0"; },
    getCommitmentTimestamp: async () => "0x6a000000",
  };
  const aspDataProvider = {
    getEventSnapshot: async () => {
      if ((f.snapshot ?? (f.claimAt ? "full" : "none")) === "none") throw new Error("no snapshot (forces the chain path)");
      return { snapshotBlockNumber: TO, deposits, transacts: f.snapshot === "full" ? transacts : [], leaves: [], keystoreLeaves: [],
        ragequits: f.claimAt ? [{ commitment: note.commitment, blockNumber: f.claimAt, txHash: null, ragequitter: null, label: null, nullifierHash: null }] : [] };
    },
  };
  const aspClient = {
    getAssociationSetLeaves: async () => {
      if (f.label === "unavailable") throw new Error("root mismatch");
      const other = nc.computeLabelHash(toHex(31337n));
      return f.label ? [other, nc.computeLabelHash(note.label)] : [other];
    },
  };
  const rpcInteractor = f.finalized === "no-rpc" ? undefined : {
    getFinalizedBlockNumber: async () =>
      f.finalized === "unsupported" ? { status: "unsupported" }
        : f.finalized === "unavailable" ? { status: "unavailable", reason: "timeout" }
          : { status: "finalized", blockNumber: f.finalized ?? TO },
  };
  const disc = new PoolSessionNoteDiscovery({
    ownerAddress: OWNER, noteDiscoveryService: {}, noteManager: nm, rpcInteractor,
    keystoreManager: { getPrivateNullifyingKey: () => NK }, poolVaultInteractor, noteComputationService: nc,
    addressFieldConverter: { toField: (a: string) => a, toTokenIdField: (a: string) => a }, aspDataProvider, aspClient,
    paymentRequestService: {},
  });
  let error: string | null = null, deferred: string[] = [];
  try { deferred = await (disc as any).syncNotesStatus("0x1", TO); } catch (e: any) { error = e?.name ?? String(e); }
  const after = nm.getNote(note.commitment);
  return {
    id, name,
    facts: { origin, ...(origin === "transact" ? { outputAt } : {}), label: f.label ?? true, finalized: f.finalized ?? TO, ...f, scanRange: ["0x1", TO] },
    sdk: { status: after.status, spentAtBlock: after.spentAtBlock, deferredCursorBlocks: deferred, error },
    rpcReads: reads,
  };
}

const scenarios: [string, string, Facts][] = [
  // --- S: spec4/scripts/status_vectors.ts (deposit-origin notes)
  ["S1", "pending, label approved, commitment on chain -> ACTIVE", { start: "PENDING", label: true }],
  ["S2", "pending, label not in set -> stays PENDING", { start: "PENDING", label: false }],
  ["S3", "pending, label approved but no on-chain evidence for commitment -> stays PENDING", { start: "PENDING", label: true, depositedOnChain: false }],
  ["S4", "active, label dropped from set -> REJECTED", { start: "ACTIVE", label: false }],
  ["S5", "rejected, label back in set, nullifier unspent -> ACTIVE", { start: "REJECTED", label: true }],
  ["S6", "rejected, label back in set, nullifier spent per spentNullifiers -> stays REJECTED", { start: "REJECTED", label: true, nullifierSpentOnChain: true }],
  ["S7", "association set unavailable -> no ASP-driven change (pending)", { start: "PENDING", label: "unavailable" }],
  ["S8", "association set unavailable -> no ASP-driven change (active)", { start: "ACTIVE", label: "unavailable" }],
  ["S9", "active, spent by transact at unfinalized block -> SPENT (no finality gate)", { start: "ACTIVE", label: true, spendAt: "0x1f0", finalized: "0x100" }],
  ["S10", "pending, spent by transact -> SPENT (via ACTIVE)", { start: "PENDING", label: false, spendAt: "0x50" }],
  ["S11", "rejected, spent by transact -> SPENT", { start: "REJECTED", label: false, spendAt: "0x50" }],
  ["S12", "active, ragequit at finalized block -> EXITED", { start: "ACTIVE", label: true, rqAt: "0x50", finalized: "0x100" }],
  ["S13", "pending, ragequit at finalized block -> EXITED", { start: "PENDING", label: false, rqAt: "0x50", finalized: "0x100" }],
  ["S14", "rejected, ragequit at finalized block -> EXITED", { start: "REJECTED", label: false, rqAt: "0x50", finalized: "0x100" }],
  ["S15", "active, ragequit above finalized -> unchanged, cursor held", { start: "ACTIVE", label: true, rqAt: "0x150", finalized: "0x100" }],
  ["S16", "active, ragequit with a nullifier not ours -> ignored", { start: "ACTIVE", label: true, rqAt: "0x50", rqWrongNullifier: true, finalized: "0x100" }],
  ["S17", "active, ragequit, finality unavailable -> deferred", { start: "ACTIVE", label: true, rqAt: "0x50", finalized: "unavailable" }],
  ["S18", "active, ragequit, finality unsupported -> 64-block depth (0x200-64=0x1c0) -> EXITED", { start: "ACTIVE", label: true, rqAt: "0x50", finalized: "unsupported" }],
  ["S19", "active, ragequit inside last 64 blocks, finality unsupported -> deferred", { start: "ACTIVE", label: true, rqAt: "0x1d0", finalized: "unsupported" }],
  ["S20", "exit_pending at finalized block, chain shows it -> EXITED", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, rqAt: "0x50", finalized: "0x100" }],
  ["S21", "exit_pending at finalized block, chain shows nothing -> ACTIVE (reorged out)", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, finalized: "0x100" }],
  ["S22", "exit_pending above finalized -> stays EXIT_PENDING", { start: "EXIT_PENDING", spentAtBlock: "0x150", label: true, finalized: "0x100" }],
  ["S23", "exit_pending, exit moved to another (unfinal) block -> stays EXIT_PENDING", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, rqAt: "0x150", finalized: "0x100" }],
  ["S24", "exit_pending, note transacted instead -> SPENT", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, spendAt: "0x60", finalized: "0x100" }],
  ["S25", "ASP snapshot claims ragequit, chain corroborates at that block -> EXITED", { start: "ACTIVE", label: true, claimAt: "0x50", rqAt: "0x50", finalized: "0x100" }],
  ["S26", "ASP snapshot claims ragequit, chain shows none -> unchanged", { start: "ACTIVE", label: true, claimAt: "0x50", finalized: "0x100" }],
  ["S27", "spent note, chain ragequit bound to it -> StateInvariantViolation", { start: "SPENT", label: true, rqAt: "0x50", finalized: "0x100" }],
  // --- X: spec4/scripts/adv_rq_status.ts
  ["X1", "PENDING, is a Transacted OUTPUT, label IN set", { start: "PENDING", label: true, origin: "transact" }],
  ["X2", "PENDING, is a Transacted OUTPUT, label NOT in set", { start: "PENDING", label: false, origin: "transact" }],
  ["X3", "PENDING, is a Transacted OUTPUT, set UNAVAILABLE", { start: "PENDING", label: "unavailable", origin: "transact" }],
  ["X4", "PENDING, is a Transacted OUTPUT at UNFINAL block 0x1f0 (fin 0x100), set unavailable", { start: "PENDING", label: "unavailable", origin: "transact", outputAt: "0x1f0", finalized: "0x100" }],
  ["X5", "PENDING, Transacted OUTPUT only in FULL ASP snapshot (no chain tail), set unavailable", { start: "PENDING", label: "unavailable", origin: "transact", snapshot: "full" }],
  ["X6", "REJECTED, is a Transacted OUTPUT, label not in set (markNotesAsActive only touches PENDING)", { start: "REJECTED", label: false, origin: "transact" }],
  ["X7", "EXIT_PENDING@0x50 (from a PENDING exit), final, chain shows nothing, set UNAVAILABLE", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: "unavailable", finalized: "0x100" }],
  ["X8", "EXIT_PENDING@0x50 final, real exit moved to 0x150 (unfinal), FULL snapshot claims 0x150", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, rqAt: "0x150", snapshot: "full", claimAt: "0x150", finalized: "0x100" }],
  ["X9", "EXIT_PENDING@0x50 final, real exit moved to 0x150 (unfinal), NO snapshot (chain tail)", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, rqAt: "0x150", finalized: "0x100" }],
  ["X10", "ACTIVE, chain ragequit at 0x50, NO rpcInteractor (=> unsupported => to-64=0x1c0)", { start: "ACTIVE", label: true, rqAt: "0x50", finalized: "no-rpc" }],
  ["X11", "EXIT_PENDING@0x50, transact spend at UNFINAL 0x1f0 (fin 0x100) -> SPENT w/o finality", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: true, spendAt: "0x1f0", finalized: "0x100" }],
  ["X12", "ACTIVE, chain ragequit at 0x50 final, FULL snapshot w/o the ragequit row (chain tail skipped)", { start: "ACTIVE", label: true, rqAt: "0x50", snapshot: "full", finalized: "0x100" }],
  ["X13", "PENDING, chain ragequit at UNFINAL 0x150 (fin 0x100), label in set", { start: "PENDING", label: true, rqAt: "0x150", finalized: "0x100" }],
  // --- T: NEW transact-output scenarios (critique V9)
  ["T1", "own change (ACTIVE), Transacted OUTPUT, label dropped from set -> REJECTED", { start: "ACTIVE", label: false, origin: "transact" }],
  ["T2", "own change (ACTIVE), Transacted OUTPUT, set unavailable -> ACTIVE", { start: "ACTIVE", label: "unavailable", origin: "transact" }],
  ["T3", "received (PENDING), OUTPUT at unfinal 0x1f0, label in set -> ACTIVE (no finality gate on outputs)", { start: "PENDING", label: true, origin: "transact", outputAt: "0x1f0", finalized: "0x100" }],
  ["T4", "received (PENDING), OUTPUT at 0x40, spent by transact at 0x60 -> SPENT", { start: "PENDING", label: false, origin: "transact", spendAt: "0x60", finalized: "0x100" }],
  ["T5", "received (PENDING), OUTPUT at 0x40, ragequit at final 0x50, label absent -> EXITED", { start: "PENDING", label: false, origin: "transact", rqAt: "0x50", finalized: "0x100" }],
  ["T6", "received (PENDING), OUTPUT at 0x40, ragequit at unfinal 0x150, label in set", { start: "PENDING", label: true, origin: "transact", rqAt: "0x150", finalized: "0x100" }],
  ["T7", "received (REJECTED), OUTPUT, label back in set, nullifier unspent -> ACTIVE", { start: "REJECTED", label: true, origin: "transact" }],
  ["T8", "received (PENDING), OUTPUT only in FULL snapshot, label absent -> REJECTED", { start: "PENDING", label: false, origin: "transact", snapshot: "full" }],
  ["T9", "received note, own EXIT_PENDING@0x50 final, chain shows nothing, label absent", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: false, origin: "transact", finalized: "0x100" }],
  ["T10", "received note, own EXIT_PENDING@0x50 final, chain shows nothing, set unavailable", { start: "EXIT_PENDING", spentAtBlock: "0x50", label: "unavailable", origin: "transact", finalized: "0x100" }],
  ["T11", "received (PENDING), OUTPUT at 0x40, finality unavailable, label in set -> ACTIVE", { start: "PENDING", label: true, origin: "transact", finalized: "unavailable" }],
  // --- I: imported INACTIVE
  ["I1", "imported INACTIVE deposit note, label in set", { start: "INACTIVE", label: true }],
];

const results = [];
for (const [id, name, f] of scenarios) results.push(await run(id, name, f));

// The SDK's VALID_STATUS_TRANSITIONS, as NoteManager.updateNoteStatus enforces it.
const mk = (status: string) => mkNote(status, null);
const transitionMatrix: Record<string, string[]> = {};
for (const from of STATUSES) {
  transitionMatrix[from] = [];
  for (const to of STATUSES) {
    const nm = new NoteManager({}); const n = mk(from); nm.addNote(n);
    try { nm.updateNoteStatus(n.commitment, to, "0x10"); transitionMatrix[from].push(to); } catch {}
  }
}

writeFileSync(join(OUT_DIR, "status_vectors.json"), JSON.stringify({
  source: "validation/differential-v2/flow-vectors/notes_status_vectors.ts: real @0xbow/privacy-pools-v2-sdk@1.0.2 PoolSessionNoteDiscovery.syncNotesStatus + NoteManager (in-process fakes, no network)",
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  owner: OWNER, nullifyingKey: NK, scanTo: TO,
  scenarios: results,
  transitionMatrix,
}, null, 2) + "\n");
for (const r of results)
  console.log(r.id.padEnd(4), r.sdk.status.padEnd(13), String(r.sdk.spentAtBlock).padEnd(6), JSON.stringify(r.sdk.deferredCursorBlocks).padEnd(9), (r.sdk.error ?? "").padEnd(25), r.name);
