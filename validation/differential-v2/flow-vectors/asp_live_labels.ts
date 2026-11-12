// Which live Sepolia v9 ragequit labels the saved association set approves,
// computed with the REAL @0xbow/privacy-pools-v2-sdk@1.0.2: the SDK's
// `NoteComputationService.computeLabelHash` (= Poseidon(label)) looked up in
// the saved served leaves, exactly as `PoolSessionNoteDiscovery`'s
// `isInAssociationSet` does; plus the SDK `ASPClient` verdict on the saved set
// against the recorded on-chain root. No network.
//
//   cd validation/differential-v2 && bun run flow-vectors/asp_live_labels.ts
//
// Reads and updates crates/privacy-pools/tests/fixtures/v2/flow/asp/
// sepolia_v9_ragequit_labels.json (adds sdkLabelHashInSet) using
// sepolia_v9_leaves.bin + sepolia_v9_set.json from the same directory.
import { readFileSync, writeFileSync } from "fs";
import { join } from "path";
import * as sdk from "@0xbow/privacy-pools-v2-sdk";

const { ASPClient, HttpASPDataProvider, MerkleService, PoseidonHashService, NoteComputationService, CryptoService } = sdk as any;
const FX = join(import.meta.dir, "..", "..", "..", "crates", "privacy-pools", "tests", "fixtures", "v2", "flow", "asp");
const hashService = await PoseidonHashService.create();
const nc = new NoteComputationService({ hashService, cryptoService: new CryptoService() });

const bin = readFileSync(join(FX, "sepolia_v9_leaves.bin"));
const leaves: string[] = [];
for (let i = 0; i < bin.length; i += 32) leaves.push(BigInt("0x" + bin.subarray(i, i + 32).toString("hex")).toString());
const meta = JSON.parse(readFileSync(join(FX, "sepolia_v9_set.json"), "utf8"));

// SDK verdict on the saved set through the real client (served order, root-checked).
const http = { async get() { return { leaves }; }, async post() { throw new Error("no post"); } };
const client = new ASPClient({
  providers: [new HttpASPDataProvider({ aspUrl: "https://asp.example", chainId: 11155111, entrypointAddress: "0xEB3e3961008952348445513e418ad6F43C23ca9a", httpClient: http })],
  merkleService: new MerkleService({ hashService }),
  aspRegistryInteractor: { async getLatestASPRoot() { return "0x" + BigInt(meta.onchainLatestASPRoot).toString(16); } },
});
const accepted: string[] = await client.getAssociationSetLeaves();
const set = new Set(accepted.map((h: string) => BigInt(h)));

const fx = JSON.parse(readFileSync(join(FX, "sepolia_v9_ragequit_labels.json"), "utf8"));
fx.sdkLabelHashInSet = fx.labels.map((l: string) => set.has(BigInt(nc.computeLabelHash("0x" + BigInt(l).toString(16)))));
fx.sdkAcceptedLeaves = accepted.length;
writeFileSync(join(FX, "sepolia_v9_ragequit_labels.json"), JSON.stringify(fx, null, 1) + "\n");
console.log({ labels: fx.labels.length, inSet: fx.sdkLabelHashInSet.filter(Boolean).length, sdkAcceptedLeaves: accepted.length });
