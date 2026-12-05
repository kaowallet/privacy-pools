// Stage-4 vector V3 (critique §4.1): NoteData bytes + transact context end to end, from the REAL
// @0xbow/privacy-pools-v2-sdk@1.0.2 prepare paths (PoolSessionWithdraw.prepareWithdraw,
// PoolSessionTransfer.prepareTransfer / prepareFulfillPaymentRequest, TransactOrchestrator.prepareTransact)
// with crypto.getRandomValues pinned, so every random draw (note secrets, ephemeral X25519 keys, XChaCha
// nonces, random hints) is deterministic and recorded with its purpose and draw order.
//
// Real: keys (deriveKeysFromSignature), CryptoService (secrets, ECDH, XChaCha20-Poly1305), the note payload
// encoders and sealing (NoteComputationService), the planner, routing codec, context hash, witness builder.
// Stubbed: the Groth16 prover (returns public signals computed by this harness from the SDK witness), chain /
// ASP / relayer I/O (in-memory leaves; no relayers configured).
//
//   cd validation/differential-v2 && bun run flow-vectors/transact_sealed.ts \
//     > ../../crates/privacy-pools/tests/fixtures/v2/flow/transact/sealed.json
import * as SDK from "@0xbow/privacy-pools-v2-sdk";
import { keccak256, toBytes, toHex } from "viem";

const S = SDK as any;
const {
  TransactOrchestrator, PoolSessionTransfer, PoolSessionWithdraw, ProofService, CryptoService,
  NoteComputationService, PoseidonHashService, MerkleService, WitnessPreparationService, EvmContextHashService,
  EvmPayoutRoutingCodec, EvmAddressFieldConverter, EvmAddressEqualityComparator, AddressSchema, NoteStatus,
  bigintToHex, NATIVE_ASSET_ADDRESS, BN254_SCALAR_MODULUS, COMMITMENT_LEAF_TAG,
} = S;
const P: bigint = BN254_SCALAR_MODULUS;

// ---------------------------------------------------------------- identities and keys
const SIGNER = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"; // the spender (keys below)
const SIG = "0x" + "ab".repeat(64) + "1b";
const RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"; // registered viewing key
const RECIPIENT_SIG = "0x" + "cd".repeat(64) + "1c";
const OOB_RECIPIENT = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"; // no viewing key on-chain
const RELAY = "0x7430cc030d7eb8C83E76cD983996982C8C054204";
const RELAYER_EOA = "0x4Ba5fF376865b370790A56276C63e7984DCFf1f7";
const DEST = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const POOL = "0x09b94d3127019298757A6ceeB7911922085f7C01";
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";

const cs = new CryptoService();
const hash = await PoseidonHashService.create();
const afc = new EvmAddressFieldConverter();
const aeq = new EvmAddressEqualityComparator();
const ctxs = new EvmContextHashService();
const codec = new EvmPayoutRoutingCodec();
const merkle = new MerkleService({ hashService: hash });
const nc = new NoteComputationService({ hashService: hash, cryptoService: cs });
const wps = new WitnessPreparationService({ noteComputationService: nc, hashService: hash, merkleService: merkle });

const keysOf = (sig: string, signer: string) =>
  cs.deriveKeysFromSignature({
    signature: sig, signerAddress: signer, revocableKeyIndex: "0x0",
    addressHash: keccak256(toBytes(signer as `0x${string}`)),
  });
const K = keysOf(SIG, SIGNER);
const KR = keysOf(RECIPIENT_SIG, RECIPIENT);

const h64 = (x: bigint) => bigintToHex(x) as string;
const fe = (tag: string) => BigInt(keccak256(toHex(tag))) % P;
const dec = (x: any) => (x === null || x === undefined ? x : BigInt(x).toString());

// ---------------------------------------------------------------- pinned randomness with purposes
// Every getRandomValues call gets bytes = first `len` of keccak(tag-k-0) || keccak(tag-k-1), and is
// recorded with the purpose of the SDK call that made it (wrappers below set `purpose`).
const realGRV = crypto.getRandomValues.bind(crypto);
let draws: { index: number; purpose: string; len: number; bytes: string }[] = [];
let caseTag = "";
let purpose: string | null = null;
function pin(tag: string) {
  caseTag = tag;
  draws = [];
  (crypto as any).getRandomValues = (arr: Uint8Array) => {
    const k = draws.length;
    const a = toBytes(keccak256(toHex(`transact-sealed-${caseTag}-${k}-0`)));
    const b = toBytes(keccak256(toHex(`transact-sealed-${caseTag}-${k}-1`)));
    const bytes = new Uint8Array([...a, ...b]).slice(0, arr.length);
    if (arr.length > 64) throw new Error("draw too large");
    arr.set(bytes);
    draws.push({ index: k, purpose: purpose ?? (arr.length === 32 ? "hint" : `unknown${arr.length}`), len: arr.length, bytes: toHex(bytes) });
    return arr;
  };
}
function unpin() {
  (crypto as any).getRandomValues = realGRV;
}
const wrap = (obj: any, name: string, tag: string) => {
  const orig = obj[name].bind(obj);
  obj[name] = (...args: any[]) => {
    const prev = purpose;
    purpose = tag;
    try {
      return orig(...args);
    } finally {
      purpose = prev;
    }
  };
};
wrap(cs, "generateSecret", "secret");
wrap(cs, "generateEphemeralKeyPair", "ephemeral");
wrap(cs, "encrypt", "nonce");

// ---------------------------------------------------------------- notes and environment
type Spec = { name: string; value: bigint; label: string; token?: string; ts?: number };
function makeNote(spec: Spec): any {
  const noteSecret = h64(fe(`transact-sealed-note-secret-${spec.name}`));
  const token = spec.token ?? NATIVE_ASSET_ADDRESS;
  const noteAddressHash = hash.hash([afc.toField(SIGNER), noteSecret]);
  const value = bigintToHex(spec.value);
  const label = h64(fe(`transact-sealed-label-${spec.label}`));
  const pre = hash.hash([noteAddressHash, afc.toTokenIdField(token), value, "0x0"]);
  const commitment = hash.hash([pre, label]);
  return {
    noteAddressHash, commitment, value, tokenId: token, label, status: NoteStatus.ACTIVE, ownerAddress: SIGNER,
    noteSecret, isOwned: true, createdAtBlock: toHex(spec.ts ?? 1_760_000_000 + Number(BigInt(commitment) % 100000n)),
    spentAtBlock: null, txHash: "0x" + "ab".repeat(32), _name: spec.name, _label: spec.label,
  };
}

let captured: any = {};
function signalsOf(w: any): string[] {
  const out: bigint[] = [];
  for (let i = 0; i < w.noteSecret.length; i++) {
    const nah = hash.hash([w.ownerAddress, w.noteSecret[i]]);
    const pre = hash.hash([nah, w.tokenId, w.value[i], "0x0"]);
    const c = hash.hash([pre, w.label[i]]);
    out.push(BigInt(hash.hash([w.privateNullifyingKey, c])));
  }
  for (let j = 0; j < w.outputNoteAddressHash.length; j++) {
    const pre = hash.hash([w.outputNoteAddressHash[j], w.tokenId, w.outputValue[j], "0x0"]);
    out.push(BigInt(hash.hash([pre, w.outputLabel[j]])));
  }
  for (const k of ["stateRoot", "keystoreRoot", "associationSetRoot", "amountOut", "tokenIdOut", "context"]) out.push(BigInt(w[k]) % P);
  return out.map(String);
}
const proofService = Object.create(ProofService.prototype);
proofService.generateProof = async (name: string, witness: any) => {
  captured.circuit = name;
  captured.witness = witness;
  return {
    proof: { pi_a: ["1", "2", "1"], pi_b: [["1", "2"], ["3", "4"], ["1", "0"]], pi_c: ["5", "6", "1"], protocol: "groth16", curve: "bn128" },
    publicSignals: signalsOf(witness),
  };
};

function build(notes: any[]) {
  const byCommitment = new Map<string, any>(notes.map((n) => [n.commitment.toLowerCase(), n]));
  const noteManager = {
    getNote(c: string) {
      const n = byCommitment.get(c.toLowerCase());
      if (!n) throw new Error(`NoteNotFound ${c}`);
      return n;
    },
    getNotes: () => notes, updateNoteStatus() {}, addNote() {}, flush: async () => {},
  };
  const stateLeaves = [
    ...Array.from({ length: 5 }, (_, i) => h64(fe(`transact-sealed-state-filler-${i}`))),
    ...notes.map((n) => hash.hash([COMMITMENT_LEAF_TAG, n.commitment, n.createdAtBlock])),
    h64(fe("transact-sealed-state-filler-tail")),
  ];
  const ownerLeaf = hash.hash([afc.toField(SIGNER), hash.hash([K.privateNullifyingKey]), hash.hash(["0x0", K.privateRevocableKey])]);
  const keystoreLeaves = [h64(fe("transact-sealed-ks-filler-0")), h64(fe("transact-sealed-ks-filler-1")), ownerLeaf, h64(fe("transact-sealed-ks-filler-2"))];
  const labels = [...new Set(notes.map((n) => n.label))];
  const aspLeaves = [h64(fe("transact-sealed-asp-filler-0")), ...labels.map((l) => hash.hash([l])), h64(fe("transact-sealed-asp-filler-1"))];
  const keystoreInteractor = {
    getKeystoreLeaves: async () => keystoreLeaves,
    getNullifyingKeyHash: async () => hash.hash([K.privateNullifyingKey]),
    getViewingKey: async (a: string) => (a.toLowerCase() === RECIPIENT.toLowerCase() ? KR.viewingPublicKey : "0x" + "00".repeat(32)),
  };
  const poolVaultInteractor = {
    getAddress: () => POOL,
    getStateLeaves: async () => stateLeaves,
    encodeTransact: async (_fp: any, pubSignals: any, transactParams: any, noteData: any, asset: any) => {
      captured.encodeTransact = { pubSignals: pubSignals.map((g: bigint[]) => g.map(String)), transactParams, noteData, asset };
      return { to: POOL, data: "0x" };
    },
  };
  const aspClient = { getAssociationSetLeaves: async () => aspLeaves };
  const keystoreManager = {
    getPrivateNullifyingKey: () => K.privateNullifyingKey,
    getPrivateRevocableKey: () => K.privateRevocableKey,
    getViewingKeyPair: () => ({ publicKey: K.viewingPublicKey, privateKey: K.viewingPrivateKey }),
  };
  const core = new TransactOrchestrator({
    ownerAddress: SIGNER, addressSchema: AddressSchema, poolVaultInteractor, noteManager, keystoreManager,
    witnessPreparationService: wps, proofService, keystoreInteractor, aspClient, cryptoService: cs,
    noteComputationService: nc, rpcInteractor: {}, contextHashService: ctxs, payoutRoutingCodec: codec,
    relayBatchCodec: {}, addressFieldConverter: afc, addressEqualityComparator: aeq,
  });
  const relayerInteractor = { getRelayers: async () => [] };
  const transfer = new PoolSessionTransfer({
    core, relayerInteractor, rpcInteractor: {}, cryptoService: cs, noteComputationService: nc, keystoreInteractor,
    paymentRequestService: {}, preparedTxVerifier: { assertMatches() {} }, addressFieldConverter: afc,
    ownerAddress: SIGNER, addressSchema: AddressSchema,
  });
  const withdraw = new PoolSessionWithdraw({
    core, relayerInteractor, rpcInteractor: {}, preparedTxVerifier: { assertMatches() {} },
    payoutRoutingCodec: codec, addressSchema: AddressSchema, emptyAddress: "0x0000000000000000000000000000000000000000",
  });
  return { core, transfer, withdraw, trees: { stateLeaves, keystoreLeaves, aspLeaves } };
}

// ---------------------------------------------------------------- recording
const reduce48 = (hex: string) => BigInt(hex) % P;
function record(id: string, description: string, notes: any[], input: any, r: any, trees: any, extra: any = {}) {
  const change = r.changePendingNotes ?? r.executeOptions?.changePendingNotes ?? [];
  const recip = r.recipientPendingNotes ?? r.executeOptions?.recipientPendingNotes ?? [];
  const et = captured.encodeTransact;
  const secretDraws = draws.filter((d) => d.purpose === "secret");
  const drawFor = (secret: string | undefined) => {
    if (!secret) return null;
    const d = secretDraws.find((x) => reduce48(x.bytes) === BigInt(secret));
    return d ? d.index : null;
  };
  // seal groups: each sealing draws ephemeral(32), nonce(24) and, without a caller hint, hint(32)
  const seals: any[] = [];
  for (const d of draws) {
    if (d.purpose === "ephemeral") seals.push({ ephemeral: d.index, nonce: null, hint: null });
    else if (d.purpose === "nonce") seals[seals.length - 1].nonce = d.index;
    else if (d.purpose === "hint") seals[seals.length - 1].hint = d.index;
  }
  const out = (p: any, role: string) => ({
    role, label: p.label, value: dec(p.value), noteAddressHash: p.noteAddressHash, commitment: p.commitment,
    noteSecret: p.noteSecret && BigInt(p.noteSecret) !== 0n ? p.noteSecret : null,
    owner: p.ownerAddress, secretDraw: drawFor(p.noteSecret && BigInt(p.noteSecret) !== 0n ? p.noteSecret : undefined),
  });
  const ctxRaw = ctxs.computeTransactContext(et.transactParams, et.noteData);
  return {
    id, description, input,
    notes: notes.map((n) => ({
      name: n._name, label: n.label, labelName: n._label, value: dec(n.value), token: n.tokenId, noteSecret: n.noteSecret,
      commitment: n.commitment, timestamp: dec(n.createdAtBlock),
    })),
    randomness: draws,
    result: {
      shape: `${(r.spentNotes ?? r.executeOptions?.spentNotes).length}x${change.length + recip.length}`,
      circuit: captured.circuit,
      outputs: [...change.map((p: any) => out(p, "change")), ...recip.map((p: any) => out(p, "recipient"))],
      noteData: et.noteData.map((nd: any, i: number) => ({ hint: nd.hint, data: nd.data, len: (nd.data.length - 2) / 2, seal: seals[i] ?? null })),
      transactParams: et.transactParams,
      contextRaw: ctxRaw,
      contextModP: (BigInt(ctxRaw) % P).toString(),
      witnessContextEqualsRaw: BigInt(captured.witness.context) === BigInt(ctxRaw),
      amountOut: dec(captured.witness.amountOut),
      tokenIdOut: captured.witness.tokenIdOut,
      pubSignals: et.pubSignals,
      witness: captured.witness,
    },
    trees,
    ...extra,
  };
}

const cases: any[] = [];
async function run(id: string, description: string, specs: Spec[], input: any, call: (b: ReturnType<typeof build>, notes: any[]) => Promise<any>, extra: any = {}) {
  const notes = specs.map(makeNote);
  const b = build(notes);
  captured = {};
  pin(id);
  let r: any;
  try {
    r = await call(b, notes);
  } finally {
    unpin();
  }
  cases.push(JSON.parse(JSON.stringify(record(id, description, notes, input, r, b.trees, extra), (_k, v) => (typeof v === "bigint" ? v.toString() : v))));
}
const C = (ns: any[]) => ns.map((n) => n.commitment);

// (a) direct withdraw 2x2 with one zero-value change note; routing (owner, owner, 0, 0)
await run("a-withdraw-2x2-zero-change", "prepareWithdraw 70 from [a1(60,A), b1(40,B)], processor = relay = recipient = owner: 2x2, change [A:0, B:30]",
  [{ name: "a1", value: 60n, label: "A" }, { name: "b1", value: 40n, label: "B" }],
  { kind: "withdraw", amount: "70", fee: "0", slots: "none", delivery: "none", params: "direct" },
  (b, ns) => b.withdraw.prepareWithdraw({ inputCommitments: C(ns), amount: bigintToHex(70n), tokenId: NATIVE_ASSET_ADDRESS, recipientAddress: SIGNER, relayAddress: SIGNER, processorAddress: SIGNER }));

// (b) discoverable transfer 1x2 to a registered recipient
await run("b-transfer-discoverable-1x2", "prepareTransfer 30 of a1(100,A) to RECIPIENT (registered viewing key): 1x2, recipient FULL payload sealed to RECIPIENT's key",
  [{ name: "a1", value: 100n, label: "A" }],
  { kind: "transfer", amount: "30", fee: "0", slots: { address: RECIPIENT }, delivery: { discoverable: KR.viewingPublicKey }, params: "direct" },
  (b, ns) => b.transfer.prepareTransfer({ inputCommitments: C(ns), amount: bigintToHex(30n), tokenId: NATIVE_ASSET_ADDRESS, recipientDiscoveryData: { evmAddress: RECIPIENT } }));

// payment requests: the recipient's real request material (derivePaymentRequestKeyPair, tag = P(paymentId))
function paymentRequest(tag: string, amount: bigint, slots: number) {
  const paymentId = h64(fe(`transact-sealed-payment-id-${tag}`));
  const kp = cs.derivePaymentRequestKeyPair(KR.viewingPrivateKey, RECIPIENT, paymentId);
  const secrets = Array.from({ length: slots }, (_, i) => h64(fe(`transact-sealed-payreq-${tag}-slot-${i}`)));
  const noteAddressHashes = secrets.map((s) => hash.hash([afc.toField(RECIPIENT), s]));
  const request = {
    paymentId, noteAddressHashes, amount: bigintToHex(amount), tokenId: NATIVE_ASSET_ADDRESS,
    tag: hash.hash([paymentId]), paymentPubKey: kp.publicKey,
  };
  return { request, paymentPrivKey: kp.privateKey, slotSecrets: secrets };
}

// (c) payment request 1x2: BLIND payload sealed to paymentPubKey, hint = tag
{
  const pr = paymentRequest("c", 25n, 2);
  await run("c-payment-request-1x2", "prepareFulfillPaymentRequest (25, 2 slots) from a1(100,A): 1x2, recipient BLIND payload, hint = tag",
    [{ name: "a1", value: 100n, label: "A" }],
    { kind: "transfer", amount: "25", fee: "0", slots: { positional: pr.request.noteAddressHashes }, delivery: { paymentRequest: { publicKey: pr.request.paymentPubKey, tag: pr.request.tag } }, params: "direct" },
    (b, ns) => b.transfer.prepareFulfillPaymentRequest({ paymentRequest: pr.request, inputCommitments: C(ns) }),
    { paymentRequest: pr });
}

// (d) out-of-band 1x2: no recipient NoteData
await run("d-transfer-out-of-band-1x2", "prepareTransfer 30 of a1(100,A) to OOB_RECIPIENT (no viewing key) with allowOutOfBandFallback: 1x2, ONE NoteData",
  [{ name: "a1", value: 100n, label: "A" }],
  { kind: "transfer", amount: "30", fee: "0", slots: { address: OOB_RECIPIENT }, delivery: "outOfBand", params: "direct" },
  (b, ns) => b.transfer.prepareTransfer({ inputCommitments: C(ns), amount: bigintToHex(30n), tokenId: NATIVE_ASSET_ADDRESS, recipientDiscoveryData: { evmAddress: OOB_RECIPIENT, allowOutOfBandFallback: true } }));

// (e) 2-label payment request: two BLIND payloads sharing the tag hint (3 slots, the third unused)
{
  const pr = paymentRequest("e", 70n, 3);
  await run("e-payment-request-2-labels", "prepareFulfillPaymentRequest (70, 3 slots) from [a1(50,A), b1(50,B)]: 2x4, both recipient payloads carry hint = tag",
    [{ name: "a1", value: 50n, label: "A" }, { name: "b1", value: 50n, label: "B" }],
    { kind: "transfer", amount: "70", fee: "0", slots: { positional: pr.request.noteAddressHashes }, delivery: { paymentRequest: { publicKey: pr.request.paymentPubKey, tag: pr.request.tag } }, params: "direct" },
    (b, ns) => b.transfer.prepareFulfillPaymentRequest({ paymentRequest: pr.request, inputCommitments: C(ns) }),
    { paymentRequest: pr });
}

// (f) relayed-withdraw shape, whole note: 1x1 (bundled zkey), processor = relay, routing (DEST, relayer EOA, 7, 0)
{
  const routing = codec.encode({ recipient: DEST, feeRecipient: RELAYER_EOA, feeAmount: 7n, nativeGas: 0n });
  await run("f-relayed-withdraw-1x1-full", "core.prepareTransact as relayWithdraw: a1(100,A) amount 93 + fee 7, amountOut 100, processor = relay: 1x1 with a zero-value change",
    [{ name: "a1", value: 100n, label: "A" }],
    { kind: "withdraw", amount: "93", fee: "7", slots: "none", delivery: "none", params: { processor: RELAY, data: routing } },
    (b, ns) => b.core.prepareTransact({
      inputCommitments: C(ns), amount: bigintToHex(93n), tokenId: NATIVE_ASSET_ADDRESS, recipientAddress: DEST,
      relayAddress: RELAYER_EOA, feeAmount: bigintToHex(7n), processorAddress: RELAY, amountOut: bigintToHex(100n),
      transactParams: { processor: RELAY, data: routing },
    }));
}

// (g) direct partial withdraw of an ERC-20 note: 1x1 (bundled zkey) with change 15
await run("g-withdraw-1x1-partial-erc20", "prepareWithdraw 45 of a1(60 USDC,A), processor = relay = recipient = owner: 1x1, change 15",
  [{ name: "a1", value: 60n, label: "A", token: USDC }],
  { kind: "withdraw", amount: "45", fee: "0", slots: "none", delivery: "none", params: "direct" },
  (b, ns) => b.withdraw.prepareWithdraw({ inputCommitments: C(ns), amount: bigintToHex(45n), tokenId: USDC, recipientAddress: SIGNER, relayAddress: SIGNER, processorAddress: SIGNER }));

const out = {
  source: "validation/differential-v2/flow-vectors/transact_sealed.ts (critique §4.1 V3), @0xbow/privacy-pools-v2-sdk@1.0.2, crypto.getRandomValues pinned",
  conventions: {
    randomness: "draw k of a case returns the first `len` bytes of keccak256(utf8('transact-sealed-'+case+'-'+k+'-0')) || keccak256(...'-1'); `purpose` is the SDK call that drew it: secret = generateSecret (48 bytes, reduced mod p), ephemeral = generateEphemeralKeyPair (X25519 secret), nonce = encrypt (XChaCha20 nonce), hint = encryptAndWrap's random hint",
    secretDraw: "index of the draw whose 48 bytes reduce to the output's noteSecret (null for blind recipient notes); draws matching no output are burned by the SDK (one per recipient note, TO:723, plus unused per-input recipient secrets, PST:617-631)",
    seal: "per NoteData, the draw indices of its ephemeral key, nonce and hint (null hint = the caller-supplied tag)",
    params: "'direct' = (processor = SIGNER, PayoutRouting(SIGNER, SIGNER, 0, 0)), what Kao's direct_params builds",
  },
  keys: {
    signer: SIGNER, signature: SIG, viewingPublicKey: K.viewingPublicKey, viewingPrivateKey: K.viewingPrivateKey,
    privateNullifyingKey: K.privateNullifyingKey, privateRevocableKey: K.privateRevocableKey,
    recipient: RECIPIENT, recipientSignature: RECIPIENT_SIG, recipientViewingPublicKey: KR.viewingPublicKey, recipientViewingPrivateKey: KR.viewingPrivateKey,
    oobRecipient: OOB_RECIPIENT,
  },
  cases,
};
console.log(JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));
