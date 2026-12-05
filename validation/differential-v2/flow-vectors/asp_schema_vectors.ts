// ASP response-parsing and request-shape vectors from the REAL
// @0xbow/privacy-pools-v2-sdk@1.0.2 (`HttpASPDataProvider`, `ASPClient`,
// `IpfsASPDataProvider`, `verifyBytesAgainstCID`). Every HTTP response and
// registry read is an in-process fake; no network, nothing random.
//
// For each body the SDK's verdict is recorded so the Rust test can assert
// that Kao (`v2::flow::asp`) rejects everything the SDK rejects and accepts
// the same value where it accepts (the listed strictness divergences aside).
//
//   cd validation/differential-v2 && bun run flow-vectors/asp_schema_vectors.ts
//
// Writes crates/privacy-pools/tests/fixtures/v2/flow/asp/sdk_schemas.json.
import { mkdirSync, writeFileSync } from "fs";
import { join } from "path";
import * as sdk from "@0xbow/privacy-pools-v2-sdk";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";

const { ASPClient, HttpASPDataProvider, IpfsASPDataProvider, MerkleService, PoseidonHashService, verifyBytesAgainstCID } = sdk as any;
const OUT_DIR = join(import.meta.dir, "..", "..", "..", "crates", "privacy-pools", "tests", "fixtures", "v2", "flow", "asp");
mkdirSync(OUT_DIR, { recursive: true });

const hashService = await PoseidonHashService.create();
const merkle = new MerkleService({ hashService });
const ENTRYPOINT = "0xEB3e3961008952348445513e418ad6F43C23ca9a";
const errMsg = (e: unknown) => `${(e as any)?.name ?? "Error"}: ${(e as Error)?.message ?? String(e)}`;
const dec = (h: string) => BigInt(h).toString();

function fakeHttp(route: (url: string) => unknown, binary?: () => Uint8Array) {
  const calls: { url: string; options?: unknown }[] = [];
  return {
    calls,
    async get(url: string, options?: unknown) {
      calls.push({ url, options });
      const r = route(url);
      if (r instanceof Error) throw r;
      return r;
    },
    async post() { throw new Error("no post"); },
    async getBinary(url: string) { calls.push({ url }); if (!binary) throw new Error("no binary"); return binary(); },
  };
}
const registry = (root: string, cid = "") => ({
  async getLatestASPRoot() { return root; },
  async getLatestAssociationSetData() { return { root, ipfsCID: cid }; },
});
const provider = (aspUrl: string, http: any) =>
  new HttpASPDataProvider({ aspUrl, chainId: 11155111, entrypointAddress: ENTRYPOINT, httpClient: http });

// What JSON.parse does with the body text first (the SDK's HTTPClient parses JSON before any schema).
function parsed(body: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try { return { ok: true, value: JSON.parse(body) }; } catch (e) { return { ok: false, error: errMsg(e) }; }
}

// ---------------------------------------------------------------- 1. URLs
const urls: Record<string, unknown>[] = [];
for (const base of ["https://asp.example", "https://asp.example/", "https://asp.example/api/v2/", "http://127.0.0.1:8080/"]) {
  const http = fakeHttp((url) => url.includes("/leaves") ? { leaves: ["1"] } : { publicKey: "0x" + "11".repeat(32) });
  const p = provider(base, http);
  await p.getLeaves();
  await p.getASPPublicKey();
  urls.push({ base, leaves: http.calls[0].url, leavesOptions: http.calls[0].options ?? null, publicKey: http.calls[1].url, publicKeyOptions: http.calls[1].options ?? null });
}

// ---------------------------------------------------------------- 2. /public-key bodies
const pkBodies = [
  `{"publicKey":"0x18656ba6d7862cb11d995afe20bf8761edee05ec28aa29bfbcf31ebd19dede71"}`,
  `{"publicKey":"0x18656BA6D7862CB11D995AFE20BF8761EDEE05EC28AA29BFBCF31EBD19DEDE71"}`,
  `{"publicKey":"0x18656ba6d7862cb11d995afe20bf8761edee05ec28aa29bfbcf31ebd19dede71","extra":1}`,
  `{"publicKey":"0x${"00".repeat(32)}"}`,
  `{"publicKey":"0x${"11".repeat(31)}"}`,
  `{"publicKey":"0x${"11".repeat(33)}"}`,
  `{"publicKey":"${"11".repeat(32)}"}`,
  `{"publicKey":"0X${"11".repeat(32)}"}`,
  `{"publicKey":"0x${"1".repeat(63)}"}`,
  `{"publicKey":"0x${"zz".repeat(32)}"}`,
  `{"publicKey":""}`,
  `{"publicKey":null}`,
  `{"publicKey":12}`,
  `{"key":"0x${"11".repeat(32)}"}`,
  `[]`,
  `"0x${"11".repeat(32)}"`,
  `{"publicKey":"0x${"11".repeat(32)}"`,
];
const publicKey: Record<string, unknown>[] = [];
for (const body of pkBodies) {
  const j = parsed(body);
  if (!j.ok) { publicKey.push({ body, sdk: { error: `json: ${j.error}` } }); continue; }
  try {
    const pk = await provider("https://asp.example", fakeHttp(() => j.value)).getASPPublicKey();
    publicKey.push({ body, sdk: { ok: pk } });
  } catch (e) { publicKey.push({ body, sdk: { error: errMsg(e) } }); }
}

// ---------------------------------------------------------------- 3. /labels/{x}/status bodies
const statusBodies = [
  `{"status":"approved"}`, `{"status":"pending"}`, `{"status":"rejected"}`, `{"status":"poi_required"}`, `{"status":"unknown"}`,
  `{"status":"approved","timestamp":1700000000}`, `{"status":"approved","timestamp":0}`,
  `{"status":"approved","timestamp":9007199254740991}`, `{"status":"approved","timestamp":9007199254740992}`,
  `{"status":"approved","timestamp":-1}`, `{"status":"approved","timestamp":1.5}`, `{"status":"approved","timestamp":"1700000000"}`,
  `{"status":"approved","timestamp":null}`, `{"status":"APPROVED"}`, `{"status":"active"}`, `{"status":null}`, `{}`,
  `{"status":"approved","extra":true}`, `[]`,
];
const labelStatus: Record<string, unknown>[] = [];
for (const body of statusBodies) {
  const j = parsed(body);
  if (!j.ok) { labelStatus.push({ body, sdk: { error: `json: ${j.error}` } }); continue; }
  try {
    const s = await provider("https://asp.example", fakeHttp(() => j.value)).getLabelStatus("0xff");
    labelStatus.push({ body, sdk: { ok: s } });
  } catch (e) { labelStatus.push({ body, sdk: { error: errMsg(e) } }); }
}

// ---------------------------------------------------------------- 4. leaves bodies through ASPClient (root-checked)
// Each body's SDK verdict through the full client, with the chain root set to
// the LeanIMT root of the canonical leaves [1, 2, 3] (so a well-formed body
// that spells those values differently is "accepted" by the SDK).
const goodRoot = await merkle.computeRoot(["0x1", "0x2", "0x3"]);
const leavesBodies = [
  `{"leaves":["1","2","3"]}`,
  ` { "leaves" : [ "1" , "2" , "3" ] } `,
  `{"leaves":["0x1","0x02","0x0000000000000000000000000000000000000000000000000000000000000003"]}`,
  `{"leaves":["1","2","3"],"root":"x","count":3}`,
  `{"leaves":["1","2","3"],"leaves":["1","2","3"]}`,
  `{"leaves":[1,2,3]}`,
  `{"leaves":["1","2"," 3"]}`,
  `{"leaves":["1","2","+3"]}`,
  `{"leaves":["1","2","03"]}`,
  `{"leaves":["1","2","0X3"]}`,
  `{"leaves":["1","2","0b11"]}`,
  `{"leaves":["1","2",""]}`,
  `{"leaves":["1","2","-3"]}`,
  `{"leaves":["1","2",null]}`,
  `{"leaves":["1","2","3e0"]}`,
  `{"leaves":["1","2","21888242871839275222246405745257275088548364400416034343698204186575808495620"]}`,
  `{"leaves":"1,2,3"}`,
  `{"leaves":{"0":"1"}}`,
  `{"other":["1","2","3"]}`,
  `{"leaves":[]}`,
  `{"leaves":["1","2","3"]} trailing`,
  `{"leaves":["1","2","3"]`,
];
const leaves: Record<string, unknown>[] = [];
for (const body of leavesBodies) {
  const j = parsed(body);
  if (!j.ok) { leaves.push({ body, sdk: { error: `json: ${j.error}` } }); continue; }
  try {
    const client = new ASPClient({ providers: [provider("https://asp.example", fakeHttp(() => j.value))], merkleService: merkle, aspRegistryInteractor: registry(goodRoot) });
    const got = await client.getAssociationSetLeaves();
    leaves.push({ body, sdk: { ok: got.map(dec) } });
  } catch (e) { leaves.push({ body, sdk: { error: errMsg(e) } }); }
}

// ---------------------------------------------------------------- 5. IPFS CIDs over a canonical body
const canonical = new TextEncoder().encode(`{"leaves":["1","2","3"]}`);
const digest = await sha256.digest(canonical);
const cids: Record<string, string> = {
  raw: CID.create(1, 0x55, digest).toString(),
  json: CID.create(1, 0x0200, digest).toString(),
  dagJson: CID.create(1, 0x0129, digest).toString(),
  dagPbV1SameDigest: CID.create(1, 0x70, digest).toString(),
  v0SameDigest: CID.create(0, 0x70, digest).toString(),
  rawBase58: CID.create(1, 0x55, digest).toString((await import("multiformats/bases/base58")).base58btc),
};
const ipfs: Record<string, unknown>[] = [];
for (const [kind, cid] of Object.entries(cids)) {
  let verify: unknown;
  try { verifyBytesAgainstCID(canonical, cid); verify = "accepted"; } catch (e) { verify = errMsg(e); }
  let viaProvider: unknown;
  try {
    const p = new IpfsASPDataProvider({ ipfsGatewayUrl: "https://gw.example/ipfs/", aspRegistryInteractor: registry(goodRoot, cid), httpClient: fakeHttp(() => new Error("no json"), () => canonical) });
    viaProvider = { ok: (await p.getLeaves()).map(dec) };
  } catch (e) { viaProvider = { error: errMsg(e) }; }
  ipfs.push({ kind, cid, verifyBytesAgainstCID: verify, getLeaves: viaProvider });
}
let tampered: unknown;
try { verifyBytesAgainstCID(new TextEncoder().encode(`{"leaves":["1","2","4"]}`), cids.raw); tampered = "accepted"; } catch (e) { tampered = errMsg(e); }

writeFileSync(join(OUT_DIR, "sdk_schemas.json"), JSON.stringify({
  source: "validation/differential-v2/flow-vectors/asp_schema_vectors.ts: real @0xbow/privacy-pools-v2-sdk@1.0.2 HttpASPDataProvider / ASPClient / IpfsASPDataProvider / verifyBytesAgainstCID with in-process fakes (no network)",
  sdk: "@0xbow/privacy-pools-v2-sdk@1.0.2",
  entrypoint: ENTRYPOINT,
  urls,
  publicKey,
  labelStatus,
  leavesChainRoot: dec(goodRoot),
  leaves,
  ipfs: { body: new TextDecoder().decode(canonical), cids: ipfs, tamperedRaw: tampered },
}, null, 1) + "\n");
console.log(JSON.stringify({ urls, publicKey, labelStatus, leaves, ipfs, tampered }, null, 1));
