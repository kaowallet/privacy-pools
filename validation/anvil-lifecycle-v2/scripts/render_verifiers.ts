// Render the 27 Privacy Pools v2 Groth16 Solidity verifiers from the crate's own ceremony vkeys.
//
// This is what `snarkjs zkey export solidityverifier` does after exporting the verification key
// (snarkjs 0.7.5 `src/zkey_export_solidityverifier.js`: `ejs.render(template, vk)`), so no zkey
// is needed. The output is byte-identical to upstream's LFS `packages/circuits/build/<c>/
// groth16_verifier.sol` at monorepo v1.0.2 (sha256 = the LFS pointer oid); setup.sh checks every
// file against ../verifiers.SHA256SUMS after rendering.
//
// The files are GPL-3.0 (the snarkjs template header), so they are generated into .work/, never
// committed.
//
// usage: bun run render_verifiers.ts <crate artifacts/v2> <out dir> <node_modules with snarkjs 0.7.5>
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** sha256 of snarkjs 0.7.5 `templates/verifier_groth16.sol.ejs`. */
const TEMPLATE_SHA256 = "1b137b3707d0200b8fe2d3fc6bf0d8dbb9eccac25e38f0aa17d20d8600607518";

const [artDir, outDir, nodeModules] = process.argv.slice(2);
if (!artDir || !outDir || !nodeModules) {
  throw new Error("usage: render_verifiers.ts <artifacts/v2 dir> <out dir> <node_modules dir>");
}

const snarkjsVersion = JSON.parse(readFileSync(join(nodeModules, "snarkjs/package.json"), "utf8")).version;
if (snarkjsVersion !== "0.7.5") throw new Error(`need snarkjs 0.7.5, found ${snarkjsVersion}`);
const templateBytes = readFileSync(join(nodeModules, "snarkjs/templates/verifier_groth16.sol.ejs"));
const templateHash = createHash("sha256").update(templateBytes).digest("hex");
if (templateHash !== TEMPLATE_SHA256) throw new Error(`unexpected verifier template sha256 ${templateHash}`);
const ejs = (await import(join(nodeModules, "ejs/lib/ejs.js"))).default;

const names = ["deposit", "ragequit"];
for (let n = 1; n <= 5; n++) for (let m = 1; m <= 5; m++) names.push(`transact_${n}x${m}`);
const template = templateBytes.toString("utf8");
for (const c of names) {
  const vk = JSON.parse(readFileSync(join(artDir, `${c}.vkey.json`), "utf8"));
  mkdirSync(join(outDir, c), { recursive: true });
  writeFileSync(join(outDir, c, "groth16_verifier.sol"), ejs.render(template, vk), "utf-8");
}
console.log(`[render] ${names.length} verifiers -> ${outDir}`);
