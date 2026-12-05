/**
 * unbla — regression tests for the adversarial-review fixes.
 *
 * Each test pins one review finding so it cannot silently regress:
 *   #2  structural-only signals can never reach "confirmed"
 *   #4  generic carrier markers (attestationState/frida/webdriver) alone do
 *       not justify excision; BLA-specific markers do
 *   #10 CLI argument validation (--out overlap, bare --out, --max-files NaN)
 *       and strip error surfacing
 *   #11 fallback corpus matcher never cuts to EOF on unbalanced brackets
 *   #13 data-URI sourcemap comments removed only when the map is BLA honey
 *   #14 HTML <script> scan survives ">" inside quoted attribute values
 *   #17 string signatures are case-insensitive; vocab tokens need boundaries
 *   #18 void discards of impure local functions survive; pure ones removed
 *   #19 dynamic-bail covers (0,eval) and computed-global access
 *   #3  python: referenced decoy-named functions survive, unreferenced drop
 *   #5  python: multi-line blocks extended through orphan closers; output
 *       bracket-balance validated
 *   #9  wasm: malformed section bails (no silent truncation)
 *   #6  sourcemap: legitimate maps untouched; honey maps neutralized
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fsMod from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const { mkdtempSync, rmSync, writeFileSync, mkdirSync } = fsMod;
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const unblaCli = join(repoRoot, "bin", "unbla.js");
const workRoot = mkdtempSync(join(tmpdir(), "unbla-review-tests-"));

import { scanFile } from "../src/detect.js";
import { stripJavaScript, stripHtml } from "../src/strippers/javascript.js";
import { stripPython } from "../src/strippers/python.js";
import { stripWasm } from "../src/strippers/wasm.js";
import { stripSourcemapFile, isHoneySourceMap } from "../src/strippers/sourcemap.js";

function tmpFile(name, content) {
  const dir = join(workRoot, `case-${Math.random().toString(36).slice(2)}`);
  mkdirSync(dir, { recursive: true });
  const p = join(dir, name);
  writeFileSync(p, content);
  return p;
}
function scanText(name, content) {
  return scanFile({ path: tmpFile(name, content), rel: name, size: content.length });
}

describe("review #2 — verdict cap", () => {
  test("structural-only cluster never reaches confirmed", () => {
    // 20 mixed letter+digit hex-suffixed idents + decoy-shaped names,
    // zero content markers: worst case is "likely", never "confirmed".
    const idents = Array.from({ length: 20 }, (_, i) => `corpus_f${(i % 10)}a${i % 10}b`).join(", ");
    const names = Array.from({ length: 14 }, (_, i) => `verifyEnclaveAttestationSealVariant${i}`).join(", ");
    const src = `const a = [${idents}];\nconst b = [${names}];\n`;
    const r = scanText("struct-only.js", src);
    assert.notEqual(r.verdict, "confirmed", "structural evidence alone must not confirm");
    assert.ok(["clean", "suspected", "likely"].includes(r.verdict));
  });

  test("pure-hex and pure-numeric suffixes do not count as structural", () => {
    // Explicitly benign naming: pure-digit suffixes and pure-letter hex words.
    const src = [
      "const table_2024 = 1;",
      "const row_1999 = 2;",
      "const color_ffee = 3;",
      "const cafe_dead = 4;",
      "const face_babe = 5;",
    ].join("\n");
    const r = scanText("hexish.js", src);
    assert.equal(r.structural.hexSuffixIdents, 0, "pure-hex/pure-numeric words are benign naming");
    // …while genuinely mixed random-hex suffixes DO count.
    const bla = "const corpus_f883 = 1, shard_a1b2 = 2;";
    const r2 = scanText("mixed.js", bla);
    assert.ok(r2.structural.hexSuffixIdents >= 1, "mixed letter+digit hex suffixes count");
  });
});

describe("review #17 — matching semantics", () => {
  test("string signatures are case-insensitive", () => {
    const r = scanText("lower.js", "// marker: bla_protected and BLA-SIDECAr-V1 decoy\nconst x = 1;\n");
    assert.ok(r.contentScore > 0, "lowercase BLA_PROTECTED must still hit");
    assert.notEqual(r.verdict, "clean");
  });
});

describe("review #4 — carrier marker split", () => {
  test("generic markers alone do not excise an IIFE", () => {
    const src = [
      "function render() { return 1; }",
      "render();",
      "(function setupAntiBotChecks() {",
      "  const attestationState = { frida: false, webdriver: false };",
      "  return attestationState;",
      "})();",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.ok(r.text.includes("attestationState"), "legit anti-bot IIFE must survive");
    assert.ok(r.text.includes("setupAntiBotChecks"));
  });

  test("BLA-specific marker still excises the carrier", () => {
    const src = [
      "(function _initRuntimeContextServiceAb12() {",
      "  const s = { RING3_ATTESTED: 1 };",
      "  return s;",
      "})();",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.ok(!r.text.includes("_initRuntimeContextServiceAb12"), "BLA carrier must be removed");
  });
});

describe("review #18 — void discard purity", () => {
  test("impure local function call survives; pure one is removed", () => {
    const src = [
      "function startWorkers() { globalThis.__started = true; }",
      "void startWorkers();",
      "function pureDecoy(a) { return a + 1; }",
      "void pureDecoy(1);",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.ok(r.text.includes("void startWorkers"), "void of an impure local fn must survive");
    assert.ok(!r.text.includes("void pureDecoy"), "void of a pure local fn is removed");
  });

  test("BLA-named void target is removed even when impure", () => {
    const src = [
      "function _deriveContainmentCorpusDigestX1(seed) { globalThis.x = seed; }",
      "void _deriveContainmentCorpusDigestX1(1);",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.ok(!r.text.includes("void _deriveContainmentCorpusDigestX1"));
  });
});

describe("review #19 — dynamic-access bail", () => {
  test("(0,eval) in retained code bails dead-code removal", () => {
    const src = [
      "const unusedDeadCode = function () { return 42; };",
      "(0,eval)(\"unusedDeadCode\");",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.ok(r.text.includes("unusedDeadCode = function"), "indirect eval must block DCE");
    assert.equal(r.stats.dynamicBail, true);
  });

  test("computed global access bails dead-code removal", () => {
    const src = [
      "const unusedDeadCode = function () { return 42; };",
      "window[\"ev\" + \"al\"](\"unusedDeadCode\");",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "app.js" });
    assert.equal(r.stats.dynamicBail, true);
    assert.ok(r.text.includes("unusedDeadCode = function"));
  });
});

describe("review #11/#13 — fallback + data maps", () => {
  test("unparseable source with unbalanced corpus bracket is not cut to EOF", () => {
    // TypeScript-ish unparseable source; corpus assignment never closes.
    const src = [
      "interface Foo { bar: string }",
      "const x: Foo = _interlockSafetyCorpus_f00d = [",
      "  \"a\", \"b\"",
      "// trailing real code that must survive",
      "export const keep = 1;",
      "",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "mod.ts" });
    assert.ok(r.text.includes("export const keep = 1"), "fallback must not truncate at EOF");
    assert.ok(r.text.includes("interface Foo"));
  });

  test("legitimate data-URI sourcemap comment survives", () => {
    const legit = { version: 3, sources: ["src/app.ts"], names: [], mappings: "AAAA", sourceRoot: "" };
    const b64 = Buffer.from(JSON.stringify(legit)).toString("base64");
    const src = `const a = 1;\n//# sourceMappingURL=data:application/json;base64,${b64}\n`;
    const r = stripJavaScript(src, { filename: "bundle.js" });
    assert.ok(r.text.includes("sourceMappingURL=data:"), "legit data map comment must survive");
  });

  test("BLA honey data-URI sourcemap comment is removed", () => {
    const honey = {
      version: 3, sources: ["enclave/tee-runtime/hardware-tpm2-bridge.ts"],
      sourcesContent: ["// Decompilation Advisory: do not reverse\nexport const a = 1;"],
      names: [], mappings: "AAAA", sourceRoot: "enclave://tee-runtime/",
    };
    const b64 = Buffer.from(JSON.stringify(honey)).toString("base64");
    const src = `const a = 1;\n//# sourceMappingURL=data:application/json;base64,${b64}\n`;
    const r = stripJavaScript(src, { filename: "bundle.js" });
    assert.ok(!r.text.includes("sourceMappingURL=data:"), "honey data map comment must be removed");
  });
});

describe("review #14 — HTML script scan", () => {
  test("script tag with > inside quoted attribute is handled", () => {
    const html = [
      "<html><body>",
      "<script data-cfg=\"a>b\">(function _initRuntimeContextServiceQq7(){ const s = { RING3_ATTESTED: 1 }; return s; })();</script>",
      "<p>keep</p>",
      "</body></html>",
      "",
    ].join("\n");
    const r = stripHtml(html);
    assert.ok(!r.text.includes("_initRuntimeContextServiceQq7"), "carrier inside quoted-attr script must be stripped");
    assert.ok(r.text.includes("<p>keep</p>"), "HTML around the script must survive");
  });
});

describe("review #3/#5 — python removal safety", () => {
  test("referenced decoy-named function survives; unreferenced is dropped", () => {
    const src = [
      "def attestation_checker(token):",
      "    return len(token)",
      "",
      "result = attestation_checker(\"abc\")",
      "",
      "def decoy_collector(seeds):",
      "    return [s * 2 for s in seeds]",
      "",
    ].join("\n");
    const r = stripPython(src, { filename: "policy.py" });
    assert.ok(r.text.includes("attestation_checker"), "referenced function must survive");
    assert.ok(r.text.includes("result = attestation_checker"));
    assert.ok(!r.text.includes("decoy_collector"), "unreferenced decoy-named function is dropped");
    assert.notEqual(r.stats.validationFailed, true);
  });

  test("multi-line decoy block is extended through a column-0 closer", () => {
    const src = [
      "def decoy_wrapped_list():",
      "    return [",
      "        1,",
      "        2,",
      "]",
      "real_value = 42",
      "",
    ].join("\n");
    const r = stripPython(src, { filename: "policy.py" });
    assert.ok(!r.text.includes("decoy_wrapped_list"), "decoy block must be removed");
    assert.ok(r.text.includes("real_value = 42"), "real code survives");
    assert.ok(!/^\]/m.test(r.text), "no orphan closer may survive");
    assert.notEqual(r.stats.validationFailed, true, "output must stay bracket-balanced");
  });

  test("tarpit signature functions are dropped", () => {
    const src = [
      "def bla_tarpit(seed: int = 0, depth: int = 0):",
      "    return seed + depth",
      "",
      "keep = 1",
      "",
    ].join("\n");
    const r = stripPython(src, { filename: "policy.py" });
    assert.ok(!r.text.includes("bla_tarpit"));
    assert.ok(r.text.includes("keep = 1"));
  });
});

describe("review #9 — wasm malformed section", () => {
  test("truncated custom section bails instead of truncating", () => {
    const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    // custom section (id 0) claiming 500 bytes but only 4 follow
    const truncated = Buffer.concat([header, Buffer.from([0x00, 0xf4, 0x03]), Buffer.from([1, 2, 3, 4])]);
    const r = stripWasm(truncated, { filename: "mod.wasm" });
    assert.equal(r.text, undefined, "malformed WASM must not produce partial output");
    assert.ok(/malformed/i.test(r.residual || ""));
  });
});

describe("review #6 — sourcemap recognition", () => {
  test("legitimate map is untouched", () => {
    const legit = JSON.stringify({ version: 3, file: "app.js", sourceRoot: "", sources: ["src/app.ts"], sourcesContent: ["export const app = 1;"], names: ["app"], mappings: "AACC" });
    const r = stripSourcemapFile(legit, { filename: "app.js.map" });
    assert.equal(r.text, legit);
    assert.equal(r.removed.length, 0);
    assert.equal(isHoneySourceMap(JSON.parse(legit)), false);
  });

  test("custom-scheme sourceRoot honey map is neutralized", () => {
    const honey = {
      version: 3, file: "app.js", sourceRoot: "enclave://tee-runtime/",
      sources: ["enclave/tee-runtime/hardware-tpm2-bridge.ts"],
      sourcesContent: ["// Decompilation Advisory\nexport const x = 1;"],
      names: ["secretName"], mappings: "AACC",
    };
    const r = stripSourcemapFile(JSON.stringify(honey), { filename: "app.js.map" });
    assert.equal(isHoneySourceMap(honey), true);
    const out = JSON.parse(r.text);
    assert.equal(out.sourceRoot, "");
    assert.equal(out.sourcesContent[0], "");
    assert.deepEqual(out.names, []);
    assert.equal(out.mappings, "AACC", "mappings must stay valid");
  });
});

describe("review #10 — CLI robustness", () => {
  const dir = join(workRoot, "cli-case");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "index.js"), "const x = 1;\n");
  const run = (...args) => spawnSync(process.execPath, [unblaCli, ...args], { encoding: "utf8", timeout: 60_000 });

  test("--out overlapping the target is refused", () => {
    const r = run("strip", dir, "--out", dir);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /overlaps/i);
  });

  test("strip --out with no value is a usage error", () => {
    const r = run("strip", dir, "--out");
    assert.equal(r.status, 1);
    assert.match(r.stderr, /--out requires a value/i);
  });

  test("--max-files with a non-number is a usage error", () => {
    const r = run("detect", dir, "--max-files", "abc", "--json");
    assert.equal(r.status, 1);
    assert.match(r.stderr, /max-files/i);
  });
});

test.after(() => {
  rmSync(workRoot, { recursive: true, force: true });
});