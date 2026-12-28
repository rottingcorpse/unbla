/**
 * unbla — browser self-seal (BLA 3.15+, opt-in --browser-self-seal) parity +
 * DCE reachability soundness test.
 *
 * BLA 3.15 added a browser-safe integrity binding: a `Function.prototype.toString`
 * (sync) or `fetch`+`crypto.subtle` (async) self-check folded into the opaque
 * seed via a binding variable. Any stripped byte changes the sealed function
 * hashes, flips the parity gate, corrupts masked strings. seal.js pins the
 * binding to the intact soft-skip word (0x40000100) — enforcement disabling,
 * labelled in the residual.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { neutralizeIntegrityGates } from "../src/strippers/seal.js";
import { stripJavaScript } from "../src/strippers/javascript.js";

describe("browser self-seal parity", () => {
  test("sync-tostring binding pinned to intact soft-skip word", () => {
    const src = [
      'function measureA() { if (exp0 === "~browser-seal-0-" + "pending-finalize" + "~".repeat(32)) return 1073742080; return 0; }',
      "var integrityDigest = function (_v) {",
      "  return (_v & 0xffffff00) === 0 ? (_v | 1073742080) >>> 0 : _v >>> 0;",
      "}((measureA() ^ 1 ^ (tampered ? 165 : 0)) >>> 0);",
      "var seed = 123 ^ (integrityDigest & 255);",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.match(r.text, /var integrityDigest = 1073742080;/);
    assert.doesNotMatch(r.text, /_v & 0xffffff00/);
    assert.match(r.text, /var seed = 123 \^ \(integrityDigest & 255\);/);
    assert.match(r.residual, /browser-seal=1/);
  });

  test("async-module binding pinned to intact soft-skip word", () => {
    const src = [
      "var integrityDigest = await async function boot() {",
      '  var selfExpected = "08082ec946fd27052eab4dd684b4394f57d3b3283a730d58dfc447e96542408c";',
      '  var _ph = "~self-digest-" + "pending-finalize" + "~".repeat(35);',
      "  if (selfExpected === _ph) return 1073742080;",
      "  return (_w | 165) >>> 0;",
      "}();",
      "var seed = 123 ^ (integrityDigest & 255);",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.match(r.text, /var integrityDigest = 1073742080;/);
    assert.doesNotMatch(r.text, /await async function/);
    assert.match(r.text, /var seed = 123 \^ \(integrityDigest & 255\);/);
  });

  test("unrelated file passes through byte-identical", () => {
    const src = "var x = function (_v) { return _v; }(1);\nconsole.log(x);\n";
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 0);
    assert.equal(r.text, src);
  });
});

describe("DCE keeps dependencies of a retained declaration", () => {
  test("browser-seal binding keeps its measure helpers (no dangling identifiers)", () => {
    // Shape of the BLA-injected HTML inline bootstrap: top-level declarations
    // plus `void 0;`, binding IIFE retained as impure; helpers must survive.
    const src = [
      'var exp = "deadbeef";',
      "function measureA() { return 1; }",
      "function measureB() { return 2; }",
      "var tampered = false;",
      "var integrityDigest = function (_v) {",
      "  return (_v & 0xffffff00) === 0 ? (_v | 1073742080) >>> 0 : _v >>> 0;",
      "}((measureA() ^ measureB() ^ (tampered ? 165 : 0)) >>> 0);",
      "void 0;",
    ].join("\n");
    const r = stripJavaScript(src, { filename: "<inline>", resolve: false });
    assert.match(r.text, /function measureA\(\)/);
    assert.match(r.text, /function measureB\(\)/);
    assert.match(r.text, /var integrityDigest =/);
    // Parses cleanly (no dangling references left behind).
    assert.doesNotThrow(() => new Function(r.text));
  });
});
