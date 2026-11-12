// Planner edge cases from the REAL @0xbow/privacy-pools-v2-sdk@1.0.2 TransactOrchestrator private methods
// (resolveAndValidateTransactInputs -> getTransactOutputNotes -> buildNotesData), bypassing the constructor and
// all I/O. A JSON rerun (and extension) of spec4/adv-transact/ts/planner_edges.ts E1-E9 for the Rust planner
// differential test. Secrets are deterministic (1000 + k); NoteData sealing is replaced by a recorder (kind,
// sealed-to key, caller hint), since only the plan and the NoteData list shape are compared here.
//
//   cd validation/differential-v2 && bun run flow-vectors/transact_planner_edges.ts \
//     > ../../crates/privacy-pools/tests/fixtures/v2/flow/transact/planner_edges.json
import * as SDK from "@0xbow/privacy-pools-v2-sdk";

const S = SDK as any;
const {
  TransactOrchestrator, NoteComputationService, PoseidonHashService, CryptoService, EvmAddressFieldConverter,
  EvmAddressEqualityComparator, NoteStatus, bigintToHex,
} = S;
const hash = await PoseidonHashService.create();
const crypto = new CryptoService();
let k = 0;
crypto.generateSecret = () => bigintToHex(BigInt(1000 + k++));
const nc = new NoteComputationService({ hashService: hash, cryptoService: crypto });
const sealed: any[] = [];
nc.generateNoteData = (p: any, key: string, hint?: string) => {
  sealed.push({ kind: "full", key, hint: hint ?? null, label: p.label, value: p.value });
  return { hint: hint ?? "0x" + "00".repeat(32), data: "0x" };
};
nc.generatePaymentRequestNoteData = (p: any, key: string, hint?: string) => {
  sealed.push({ kind: "blind", key, hint: hint ?? null, label: p.label, value: p.value, noteAddressHash: p.noteAddressHash });
  return { hint: hint ?? "0x" + "00".repeat(32), data: "0x" };
};
const OWNER = "0x1111111111111111111111111111111111111111";
const TOKEN = "0x4444444444444444444444444444444444444444";
const OTHER_TOKEN = "0x5555555555555555555555555555555555555555";
const SENDER_VK = "0x" + "a1".repeat(32);
const RECIPIENT_VK = "0x" + "b2".repeat(32);
const PAYREQ_VK = "0x" + "c3".repeat(32);
const TAG = "0x" + "d4".repeat(32);
const o: any = Object.create(TransactOrchestrator.prototype);
Object.assign(o, {
  ownerAddress: OWNER, cryptoService: crypto, noteComputationService: nc,
  addressFieldConverter: new EvmAddressFieldConverter(), addressEqualityComparator: new EvmAddressEqualityComparator(),
  keystoreManager: { getViewingKeyPair: () => ({ publicKey: SENDER_VK }) },
});
const store = new Map<string, any>();
o.noteManager = {
  getNote: (c: string) => {
    const n = store.get(c);
    if (!n) throw new Error("not found " + c);
    return n;
  },
};
/** Labels are small integers (the char code of the name) so the Rust side can rebuild them. */
const L = (s: string) => bigintToHex(BigInt(s.charCodeAt(0)));
let nn = 0;
function note(label: string, value: number, extra: any = {}) {
  const c = bigintToHex(BigInt(0xc000 + nn++));
  const n = { commitment: c, label: L(label), value: bigintToHex(BigInt(value)), tokenId: TOKEN, status: NoteStatus.ACTIVE, ...extra, _l: label };
  store.set(c, n);
  return n;
}
const hashes = (n: number) => Array.from({ length: n }, (_, i) => bigintToHex(BigInt(0xaaa0 + i)));
/** Discoverable recipient with a secrets map: hashes 0xaaa0+i -> secrets 0xbbb0+i, positional by label. */
const evm = (n: number) => {
  const m = new Map();
  hashes(n).forEach((h, i) => m.set(h, bigintToHex(BigInt(0xbbb0 + i))));
  return { noteAddressHash: [...m.keys()], noteSecretsMap: m, publicViewingKey: RECIPIENT_VK };
};
const payreq = (n: number) => ({ noteAddressHash: hashes(n), publicViewingKey: PAYREQ_VK, hint: TAG });
const blind = (n: number) => ({ noteAddressHash: hashes(n) });
const byLabel = (labels: string[]) => {
  const m = new Map(labels.map((l, i) => [L(l), bigintToHex(BigInt(0xaaa0 + i))]));
  return { noteAddressHash: [...m.values()], noteAddressHashByLabel: m };
};
const lab = (x: string) => String.fromCharCode(Number(BigInt(x)));
const cases: any[] = [];
function run(id: string, description: string, notes: any[], amount: number, fee: number, recipient: any, recipientKind: string) {
  sealed.length = 0;
  k = 0;
  const rec: any = {
    id, description,
    inputs: notes.map((n) => ({ label: n._l, labelField: n.label, value: String(BigInt(n.value)), token: n.tokenId, commitment: n.commitment })),
    amount: String(amount), fee: String(fee), recipientKind,
    recipientHashes: recipient?.noteAddressHash ?? null,
    byLabel: recipient?.noteAddressHashByLabel ? [...recipient.noteAddressHashByLabel.entries()].map(([l, h]: any) => ({ label: lab(l), hash: h })) : null,
  };
  try {
    const { inputNotes } = o.resolveAndValidateTransactInputs(notes.map((n) => n.commitment), bigintToHex(BigInt(amount + fee)), TOKEN);
    const { changeNotes, recipientNotes } = o.getTransactOutputNotes(inputNotes, bigintToHex(BigInt(amount)), bigintToHex(BigInt(fee)), TOKEN, recipient);
    const nd = o.buildNotesData(changeNotes, recipientNotes, TOKEN, recipient);
    rec.result = {
      ok: true,
      shape: `${inputNotes.length}x${changeNotes.length + recipientNotes.length}`,
      change: changeNotes.map((c: any) => ({ label: lab(c.label), labelField: c.label, value: String(BigInt(c.value)) })),
      recipient: recipientNotes.map((c: any) => ({ label: lab(c.label), labelField: c.label, value: String(BigInt(c.value)), noteAddressHash: c.noteAddressHash })),
      noteData: sealed.map((s) => ({ kind: s.kind, key: s.key === SENDER_VK ? "sender" : s.key === RECIPIENT_VK ? "recipient" : s.key === PAYREQ_VK ? "paymentRequest" : s.key, hint: s.hint })),
      noteDataCount: nd.length,
      secretsDrawn: k,
    };
  } catch (e: any) {
    rec.result = { ok: false, error: e.constructor.name, message: String(e.message).slice(0, 200) };
  }
  cases.push(rec);
}

// --- planner_edges.ts E1-E9 (same inputs)
run("E1", "transfer A10,B10 amount 10 fee 5: fee spans labels", [note("A", 10), note("B", 10)], 10, 5, evm(2), "discoverable");
run("E3", "transfer A3,B20 amount 10 fee 5", [note("A", 3), note("B", 20)], 10, 5, evm(2), "discoverable");
run("E4", "transfer A0,B50 amount 10: zero-value input label still gets a (zero-value) recipient note", [note("A", 0), note("B", 50)], 10, 0, evm(2), "discoverable");
run("E4b", "withdraw A0,B50 amount 10", [note("A", 0), note("B", 50)], 10, 0, undefined, "none");
run("E5", "transfer A50 amount 0: no recipient note", [note("A", 50)], 0, 0, evm(1), "discoverable");
run("E6", "transfer A5,B20 amount 10 fee 5", [note("A", 5), note("B", 20)], 10, 5, evm(2), "discoverable");
run("E7", "transfer 5 labels amount 5: planner returns M = 6 (the SDK fails only at the prover)", [note("A", 10), note("B", 10), note("C", 10), note("D", 10), note("E", 10)], 5, 0, evm(5), "discoverable");
{
  const nU = note("Z", 10);
  nU.label = nU.label.toUpperCase().replace("0X", "0x");
  run("E8", "withdraw, same label spelled in two cases: the SDK groups by string -> two change notes", [note("Z", 10), nU], 5, 0, undefined, "none");
}
run("E9", "mixed token AND insufficient: mixed token is reported first", [note("A", 1), note("B", 1, { tokenId: OTHER_TOKEN })], 100, 0, undefined, "none");

// --- extensions
run("X1", "withdraw 3 labels fee spans all: A5,B5,C5 amount 7 fee 6", [note("A", 5), note("B", 5), note("C", 5)], 7, 6, undefined, "none");
run("X2", "withdraw amount 0 fee 0 (merge)", [note("A", 30), note("A", 12)], 0, 0, undefined, "none");
run("X3", "transfer A,B,A grouping: A first (70), then B", [note("A", 50), note("B", 30), note("A", 20)], 60, 0, evm(3), "discoverable");
run("X4", "payment request 3 hashes for 2 labels: positional, third unused, hint = tag on both", [note("A", 40), note("B", 40)], 60, 0, payreq(3), "paymentRequest");
run("X5", "positional hashes fewer than labels -> InvalidTransactParams", [note("A", 40), note("B", 40)], 60, 0, payreq(1), "paymentRequest");
run("X6", "blind positional (no viewing key): recipient notes without NoteData", [note("A", 40), note("B", 40)], 60, 0, blind(2), "blind");
run("X7", "byLabel exact: B then A order of the map does not matter, input order does", [note("A", 40), note("B", 40)], 60, 0, byLabel(["B", "A"]), "byLabel");
run("X8", "byLabel with an extra label -> InvalidTransactParams", [note("A", 40)], 30, 0, byLabel(["A", "C"]), "byLabel");
run("X9", "byLabel missing a label -> InvalidTransactParams", [note("A", 40), note("B", 40)], 30, 0, byLabel(["A"]), "byLabel");
run("X10", "amount exactly the first label: recipient on A only (B untouched)", [note("A", 40), note("B", 40)], 40, 0, evm(2), "discoverable");
run("X11", "amount exactly Σ: every label reached, change all zero", [note("A", 40), note("B", 40)], 80, 0, evm(2), "discoverable");
run("X12", "6 inputs -> InvalidTransactParams", [1, 2, 3, 4, 5, 6].map((v) => note("A", v)), 3, 0, undefined, "none");
{
  const a = note("A", 10);
  run("X13", "duplicate commitment -> InvalidTransactParams", [a, a], 3, 0, undefined, "none");
}
run("X14", "insufficient by one -> InsufficientTransactValue", [note("A", 10)], 6, 5, undefined, "none");
run("X15", "transfer over 3 labels, fee and amount both start on A: R = 2, 3x5", [note("A", 5), note("B", 10), note("C", 10)], 12, 5, evm(3), "discoverable");
run("X17", "transfer reaching all 3 labels: M = 6 (no circuit)", [note("A", 5), note("B", 5), note("C", 10)], 12, 0, evm(3), "discoverable");
run("X16", "transfer fee only (amount 0) over 2 labels: 2x2, no recipient", [note("A", 5), note("B", 10)], 0, 7, evm(2), "discoverable");

console.log(JSON.stringify({
  source: "validation/differential-v2/flow-vectors/transact_planner_edges.ts (rerun of spec4/adv-transact/ts/planner_edges.ts E1-E9 + extensions), @0xbow/privacy-pools-v2-sdk@1.0.2 TransactOrchestrator private methods",
  conventions: {
    labels: "label = the char code of its name as a field (A = 65); E8 upper-cases one label's hex spelling",
    commitments: "inputs[].commitment is the harness' stand-in commitment (0xc000 + n), the note identity the SDK dedupes on (X13 lists one note twice)",
    secrets: "generateSecret returns 1000 + k in call order (secretsDrawn counts them, including the burned one per recipient note)",
    recipientKind: "discoverable = {noteAddressHash: [0xaaa0+i], noteSecretsMap: 0xaaa0+i -> 0xbbb0+i, publicViewingKey}; paymentRequest = {noteAddressHash: [0xaaa0+i], publicViewingKey, hint: tag}; blind = {noteAddressHash: [0xaaa0+i]}; byLabel = noteAddressHashByLabel (label -> 0xaaa0+i in listed order)",
  },
  cases,
}, null, 2));
