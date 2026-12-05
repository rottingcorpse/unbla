/**
 * unbla — stripper tests.
 *
 * Fixture-based integration tests (skip when harness/fixtures is absent) plus
 * synthetic unit tests that always run.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import * as fsMod from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const { existsSync, readdirSync, readFileSync, mkdtempSync, rmSync, writeFileSync, mkdirSync, statSync } = fsMod;

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const unblaCli = join(repoRoot, "bin", "unbla.js");
const fixturesRoot = join(repoRoot, "harness", "fixtures");
const hasFixtures = existsSync(fixturesRoot) && readdirSync(fixturesRoot).some((n) => !n.startsWith("."));
const workRoot = mkdtempSync(join(tmpdir(), "unbla-strip-tests-"));

function sqliteAvailable() {
  try { createRequire(import.meta.url)("node:sqlite"); return true; } catch { return false; }
}

function runStrip(target, out, extraArgs = []) {
  const r = spawnSync(process.execPath, [unblaCli, "strip", target, "--out", out, "--json", ...extraArgs], { encoding: "utf8", timeout: 120_000 });
  let report = null;
  try { report = JSON.parse(r.stdout); } catch { /* */ }
  return { status: r.status, report, stderr: r.stderr };
}

function countFiles(dir) {
  let n = 0;
  const walk = (d) => { for (const e of readdirSync(d)) { const p = join(d, e); statSync(p).isDirectory() ? walk(p) : n++; } };
  walk(dir);
  return n;
}

describe("stripper — fixtures", () => {
  const names = hasFixtures ? readdirSync(fixturesRoot).filter((n) => !n.startsWith(".") && existsSync(join(fixturesRoot, n, "hardened"))) : [];

  test("fixtures available", () => {
    if (!hasFixtures) console.log("note: harness/fixtures missing — run `node harness/gen-fixtures.mjs`");
    assert.ok(names.length > 0 || !hasFixtures);
  });

  for (const name of names) {
    test(`${name}: strip succeeds and writes a full tree`, () => {
      const out = join(workRoot, `${name}-out`);
      const { status, report, stderr } = runStrip(join(fixturesRoot, name, "hardened"), out);
      assert.equal(status, 0, `strip failed: ${stderr.slice(0, 200)}`);
      assert.ok(report, "expected JSON report");
      assert.ok(countFiles(out) > 0, "expected output tree");
      assert.ok(countFiles(out) >= report.filesWritten.length, "output tree must cover processed files");
    });
  }

  test("js-toyapp: stripped app is functionally identical", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "js-toyapp")) }, () => {
    const out = join(workRoot, "toyapp-eq");
    const { status } = runStrip(join(fixturesRoot, "js-toyapp", "hardened"), out);
    assert.equal(status, 0);
    const run = (cwd) => spawnSync(process.execPath, [join(cwd, "dist", "index.js")], { encoding: "utf8", cwd, timeout: 30_000 });
    const hardened = run(join(fixturesRoot, "js-toyapp", "hardened"));
    const stripped = run(out);
    assert.equal(stripped.status, 0, `stripped app failed: ${stripped.stderr.slice(0, 300)}`);
    assert.equal(stripped.stdout, hardened.stdout, "output must match hardened app");
    assert.match(stripped.stdout, /price: \d+\.\d\d/);
    assert.match(stripped.stdout, /key: [0-9A-F]{16}/);
  });

  test("sqlite-products: honey tables removed, real data intact", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "sqlite-products")) || !sqliteAvailable() }, () => {
    const out = join(workRoot, "sqlite-out");
    const { status, report } = runStrip(join(fixturesRoot, "sqlite-products", "hardened"), out);
    assert.equal(status, 0);
    const kinds = (report?.filesWritten[0]?.removed || []).map((r) => r.kind);
    assert.ok(kinds.some((k) => k.startsWith("honey-")), `expected honey removals, got ${kinds.join(",")}`);
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite");
    const db = new DatabaseSync(join(out, "data.sqlite"));
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
    const rows = db.prepare("SELECT * FROM products ORDER BY id").all();
    db.close();
    assert.deepEqual(tables, ["products"], `honey tables remain: ${tables.join(",")}`);
    assert.equal(rows.length, 3);
    assert.equal(rows[0].price, 899.55);
  });

  test("safetensors-model: decoy metadata removed, tensor intact", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "safetensors-model")) }, () => {
    const out = join(workRoot, "st-out");
    const { status } = runStrip(join(fixturesRoot, "safetensors-model", "hardened"), out);
    assert.equal(status, 0);
    const buf = readFileSync(join(out, "model.safetensors"));
    const hlen = Number(buf.readBigUInt64LE(0));
    const header = JSON.parse(buf.subarray(8, 8 + hlen).toString("utf8"));
    const decoy = Object.keys(header).filter((k) => /^bla\.|^enclave\./.test(k));
    assert.deepEqual(decoy, [], `decoy keys remain: ${decoy.join(",")}`);
    assert.ok(header.weight, "real tensor metadata must survive");
    const data = buf.subarray(8 + hlen);
    assert.equal(data.length, 64, "tensor bytes must survive");
  });

  test("challenge-v9: strip report is honest about sealed/woven residuals", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "challenge-v9")) }, () => {
    const out = join(workRoot, "v9-out");
    const { status, report } = runStrip(join(fixturesRoot, "challenge-v9", "hardened"), out);
    assert.equal(status, 0);
    assert.ok(Array.isArray(report.residual) && report.residual.length > 0, "v9 weaves decoys into live code — report must list residuals");
    assert.ok(report.residual.some((r) => /license\.cjs/.test(r)), "expected license.cjs residual");
  });

  test("uf2-firmware: decoy blocks removed, image byte-identical to clean", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "uf2-firmware")) }, () => {
    const out = join(workRoot, "uf2-out");
    const { status, report } = runStrip(join(fixturesRoot, "uf2-firmware", "hardened"), out);
    assert.equal(status, 0);
    const stripped = readFileSync(join(out, "firmware.uf2"));
    const clean = readFileSync(join(fixturesRoot, "uf2-firmware", "clean", "firmware.uf2"));
    assert.ok(stripped.equals(clean), "stripped firmware must be byte-identical to the clean fixture");
    const kinds = (report?.filesWritten[0]?.removed || []).map((r) => r.kind);
    assert.ok(kinds.includes("uf2-decoy-block"), `expected uf2-decoy-block removal, got ${kinds.join(",")}`);
  });

  test("pcap-capture: decoy packets removed, capture byte-identical to clean", { skip: !hasFixtures || !existsSync(join(fixturesRoot, "pcap-capture")) }, () => {
    const out = join(workRoot, "pcap-out");
    const { status, report } = runStrip(join(fixturesRoot, "pcap-capture", "hardened"), out);
    assert.equal(status, 0);
    const stripped = readFileSync(join(out, "probe.pcap"));
    const clean = readFileSync(join(fixturesRoot, "pcap-capture", "clean", "probe.pcap"));
    assert.ok(stripped.equals(clean), "stripped capture must be byte-identical to the clean fixture");
    const kinds = (report?.filesWritten[0]?.removed || []).map((r) => r.kind);
    assert.ok(kinds.includes("pcap-decoy-packet"), `expected pcap-decoy-packet removal, got ${kinds.join(",")}`);
  });

  test("bunfs-snapshot sidecar is dropped", { skip: !hasFixtures }, () => {
    // BLA leaves bun carriers byte-exact and plants a decoy .bunfs-snapshot
    // beside them; strip must drop the sidecar and keep the binary.
    const dir = join(workRoot, "bunfs-tree");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "myapp"), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0, 0, 0]));
    writeFileSync(join(dir, "myapp.bunfs-snapshot"), Buffer.from("decoy graph"));
    const out = join(workRoot, "bunfs-out");
    const { status, report } = runStrip(dir, out);
    assert.equal(status, 0);
    assert.ok(existsSync(join(out, "myapp")), "binary must survive");
    assert.ok(!existsSync(join(out, "myapp.bunfs-snapshot")), "decoy sidecar must be dropped");
    assert.ok(report?.sidecarsRemoved?.includes("myapp.bunfs-snapshot"), "sidecar removal must be reported");
  });

  test("BLA manifest sidecars are dropped — real <artifact>.bla-manifest.json naming (v0.7.1 regression)", () => {
    // BLA names the manifest <outputPath>.bla-manifest.json (e.g. app.js.bla-
    // manifest.json), not a bare dotfile. The pre-v0.7.1 anchored regex missed
    // that form, so real manifests (artifact SHA-256 + ed25519 public key)
    // survived stripping into the RE tree. Synthetic tree; schema faithful to
    // BLA 3.8.0's emitted manifest (verification is tooling-side; contents are
    // inert to unbla — the drop is path-based).
    const dir = join(workRoot, "manifest-tree");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "app.js"), "'use strict';\nconsole.log('hi');\n");
    const manifest = JSON.stringify({
      schema: "https://bla.tools/schemas/defense-manifest-v1.json",
      blaVersion: "3.8.0",
      protectedAt: "2026-12-05T22:03:38.006Z",
      attestationKind: "ed25519",
      inputSha256: "952ce027cab0a398e1be1a4cd121841b1ce27e74ef1e20a321d3c739184da074",
      protectedSha256: "7cad5132c10708412f634b6ecb86582661a26f3b94d20b5b300f40cdcd85efb7",
      detectedFormat: "javascript",
      intensity: "bankrupt",
      defenseScore: 92,
      signature: {
        algorithm: "ed25519",
        publicKey: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEACTMSBvN5F1wRewDC+T+HgJDbUrbE2dG0oidGpSODJSc=\n-----END PUBLIC KEY-----\n",
        value: "OAqv1wiobSojgw1rTqrKte/Y6xsz+BfxJi2pmr+KR8Hga/prhZxPVpz44ebYRXTvsI870TdgZGblUA65NW6IAA==",
        canonicalization: "sorted-keys-v1",
      },
    }, null, 2);
    writeFileSync(join(dir, "app.js.bla-manifest.json"), manifest);
    writeFileSync(join(dir, ".bla-manifest.json"), manifest); // legacy bare-dotfile form
    const out = join(workRoot, "manifest-out");
    const { status, report } = runStrip(dir, out);
    assert.equal(status, 0);
    assert.ok(existsSync(join(out, "app.js")), "real app file must survive");
    assert.ok(!existsSync(join(out, "app.js.bla-manifest.json")), "real-naming manifest must be dropped");
    assert.ok(!existsSync(join(out, ".bla-manifest.json")), "bare-dotfile manifest must still be dropped");
    assert.ok(report?.sidecarsRemoved?.includes("app.js.bla-manifest.json"), "manifest removal must be reported");
    assert.ok(report?.sidecarsRemoved?.includes(".bla-manifest.json"), "bare-dotfile removal must be reported");
  });

  test("--keep-sidecars retains the manifest", () => {
    const dir = join(workRoot, "manifest-keep-tree");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "app.js"), "'use strict';\nconsole.log('hi');\n");
    writeFileSync(join(dir, "app.js.bla-manifest.json"), "{}");
    const out = join(workRoot, "manifest-keep-out");
    const { status, report } = runStrip(dir, out, ["--keep-sidecars"]);
    assert.equal(status, 0);
    assert.ok(existsSync(join(out, "app.js.bla-manifest.json")), "--keep-sidecars must retain the manifest");
    assert.ok(!(report?.sidecarsRemoved || []).includes("app.js.bla-manifest.json"), "kept sidecar must not be reported as removed");
  });
});

describe("stripper — synthetic JS", () => {
  test("removes carrier IIFE, void discards, and dead declarations", async () => {
    const { stripJavaScript } = await import(pathToFileURL(join(repoRoot, "src", "strippers", "javascript.js")).href);
    const src = `'use strict';
const _interlockSafetyCorpus_abcd1 = [{ vectorId: "x" }];
function deadDecoy1() { return _interlockSafetyCorpus_abcd1.length; }
void deadDecoy1();
function liveCompute(a) { return a * 2; }
(function _initRuntimeContextServiceXy1() {
  const attestationState = "RING3_ATTESTED";
  if (attestationState) void deadDecoy1;
})();
module.exports = { liveCompute };
console.log(liveCompute(21));
`;
    const res = stripJavaScript(src);
    const kinds = res.removed.map((r) => r.kind);
    assert.ok(kinds.includes("runtime-carrier-iife"), `carrier not removed: ${kinds.join(",")}`);
    assert.ok(kinds.includes("void-decoy-discard"), `void discard not removed: ${kinds.join(",")}`);
    assert.ok(!res.text.includes("_initRuntimeContextService"), "carrier text remains");
    assert.ok(!/^\s*void deadDecoy1/m.test(res.text), "void discard remains");
    // live code must survive and run
    assert.ok(res.text.includes("liveCompute"));
    const out = mkdtempSync(join(workRoot, "syn-"));
    writeFileSync(join(out, "app.cjs"), res.text);
    const r = spawnSync(process.execPath, [join(out, "app.cjs")], { encoding: "utf8", timeout: 15_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "42");
    rmSync(out, { recursive: true, force: true });
  });

  test("keeps declarations referenced by live code (no over-removal)", async () => {
    const { stripJavaScript } = await import(pathToFileURL(join(repoRoot, "src", "strippers", "javascript.js")).href);
    const src = `'use strict';
function helper(x) { return x + 1; }
function main(x) { return helper(x) * 2; }
module.exports = { main };
console.log(main(1));
`;
    const res = stripJavaScript(src);
    assert.ok(res.text.includes("helper"), "live helper must not be removed");
    const out = mkdtempSync(join(workRoot, "syn2-"));
    writeFileSync(join(out, "app.cjs"), res.text);
    const r = spawnSync(process.execPath, [join(out, "app.cjs")], { encoding: "utf8", timeout: 15_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "4");
    rmSync(out, { recursive: true, force: true });
  });

  test("bails on eval/Function (dynamic access) instead of breaking code", async () => {
    const { stripJavaScript } = await import(pathToFileURL(join(repoRoot, "src", "strippers", "javascript.js")).href);
    const src = `'use strict';
function dynamicLoader(name) { return eval(name); }
function unusedButDynamic() { return new Function("return 1"); }
module.exports = { dynamicLoader };
console.log(dynamicLoader("1+1"));
`;
    const res = stripJavaScript(src);
    const out = mkdtempSync(join(workRoot, "syn3-"));
    writeFileSync(join(out, "app.cjs"), res.text);
    const r = spawnSync(process.execPath, [join(out, "app.cjs")], { encoding: "utf8", timeout: 15_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "2");
    rmSync(out, { recursive: true, force: true });
  });
});

describe("stripper — synthetic HTML", () => {
  test("strips inline script wiring, leaves document intact", async () => {
    const { stripHtml } = await import(pathToFileURL(join(repoRoot, "src", "strippers", "javascript.js")).href);
    const src = `<!doctype html>
<html><head><title>t</title></head><body>
<h1>panel</h1>
<script>
'use strict';
const decoyA_1a2b = () => 1;
void decoyA_1a2b;
(function _initRuntimeContextServiceQq2() { const attestationState = "TEE_SEALED"; })();
function realRender() { document.title = "ok"; }
realRender();
</script>
<script src="vendor.js"></script>
</body></html>
`;
    const res = stripHtml(src);
    assert.ok(!res.text.includes("_initRuntimeContextService"), "carrier remains in HTML");
    assert.ok(!/void decoyA_1a2b/.test(res.text), "void discard remains in HTML");
    assert.ok(res.text.includes("realRender"), "live code must survive");
    assert.ok(res.text.includes("<script src=\"vendor.js\">"), "external script tag must survive");
    assert.ok(res.text.includes("<h1>panel</h1>"), "document structure must survive");
  });
});

process.on("exit", () => { try { rmSync(workRoot, { recursive: true, force: true }); } catch {} });