/**
 * unbla — self-seal / sidecar-entanglement parity tests (Tier 3).
 *
 * BLA binds artifacts to build-time digests; after stripping, the bytes
 * necessarily changed, so the integrity gates reject the artifact. seal.js
 * flips the three gate comparisons to `if (false)` — enforcement disabling,
 * not byte recovery. These tests cover each emitted gate shape (hard-fail and
 * soft variants), the no-marker pass-through guarantee, idempotency, and a
 * behavioral proof: a gated script modified like a stripped artifact throws
 * before the patch and runs after it.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import { neutralizeIntegrityGates } from "../src/strippers/seal.js";

// ---------------------------------------------------------------------------
// Unit: comparison flips
// ---------------------------------------------------------------------------

describe("seal parity — comparison flips", () => {
  test("sidecar preamble, hard mode: throw comparison flipped", () => {
    const src = [
      'var __expected = "f6a1beae9ca262974122a1e31614c70375596ebbeb5ef8506b7caa64558ecec4";',
      "    if (hex !== __expected) { throw new Error(\"integrity binding mismatch\"); }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.match(r.text, /if \(false\) \{ throw new Error\("integrity binding mismatch"\); \}/);
    assert.doesNotMatch(r.text, /hex !== __expected/);
    assert.match(r.residual, /1 integrity-gate comparison\(s\) neutralized/);
  });

  test("sidecar preamble, soft mode: binding-flip comparison flipped", () => {
    const src = [
      "var __blaSidecarDigest = seed;",
      'var __expected = "' + "a".repeat(64) + '";',
      "    if (hex !== __expected) { seed = (seed ^ 0xffffffff) >>> 0; }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.doesNotMatch(r.text, /hex !== __expected/);
    assert.match(r.text, /seed = \(seed \^ 0xffffffff\) >>> 0;/); // body intact
  });

  test("self-seal legacy shape: _c.createHash comparison flipped, guard intact", () => {
    const src = [
      'var selfExpected = "2d6cc31e0d4746c639418f0d7471700af0e9141932b3119fddb9d2dd091b6fbd";',
      "if (selfBuf && /^[0-9a-f]{64}$/.test(selfExpected)) {",
      "  var _lit = Buffer.from(selfExpected, \"latin1\");",
      "  var _zero = Buffer.alloc(64, 0x30);",
      "  var _canon = Buffer.from(selfBuf);",
      "  for (var _at = _canon.indexOf(_lit); _at !== -1; _at = _canon.indexOf(_lit, _at + 64)) _zero.copy(_canon, _at);",
      "  if (_c.createHash(\"sha256\").update(_canon).digest(\"hex\") !== selfExpected) {",
      "    throw new Error(\"integrity check failed\");",
      "  }",
      "}",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    // the comparison is flipped …
    assert.match(r.text, /if \(false\) \{/);
    assert.doesNotMatch(r.text, /!== selfExpected/);
    // … while the hex-guard above it (with {64} braces) is untouched.
    assert.match(r.text, /if \(selfBuf && \/\^\[0-9a-f\]\{64\}\$\/\.test\(selfExpected\)\) \{/);
    // and the zeroing loop is untouched.
    assert.match(r.text, /_zero\.copy\(_canon, _at\)/);
  });

  test("self-seal current shape: _mkHash comparison flipped", () => {
    const src = [
      "var selfExpected = \"~self-digest-pending-finalize~~~~~~~~~~~~~~~~~~~~~~~~~~~~\";",
      "var _ph = \"~self-digest-\" + \"pending-finalize\" + \"~\".repeat(35);",
      "if (selfExpected !== _ph) {",
      "  if (!/^[0-9a-f]{64}$/.test(selfExpected) || (selfPath && !selfBuf)) {",
      "    throw new Error(\"integrity check failed\");",
      "  } else if (selfBuf) {",
      "    if (_mkHash().update(_canon).digest(\"hex\") !== selfExpected) {",
      "      throw new Error(\"integrity check failed\");",
      "    }",
      "  }",
      "}",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    // only the digest comparison flips — the placeholder-parity check
    // (selfExpected !== _ph, reversed operands, no .digest) is untouched.
    assert.equal(r.patches, 1);
    assert.match(r.text, /if \(selfExpected !== _ph\) \{/);
    assert.doesNotMatch(r.text, /\.digest\("hex"\) !== selfExpected/);
  });

  test("sibling hash, hard mode: throw comparison flipped", () => {
    const src = [
      'var expected = { "core.wasm": "b38e5d6b" };',
      "        if (expected[spKey] && expected[spKey] !== sibHex) {",
        "          throw new Error(\"integrity check failed\");",
        "        }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.doesNotMatch(r.text, /!== sibHex/);
    assert.match(r.text, /throw new Error\("integrity check failed"\);/); // dead but intact
  });

  test("sibling hash, soft mode: poison comparison flipped, poison body intact", () => {
    const src = [
      "      try {",
      "        if (expected[spKey] && expected[spKey] !== sibHex) {",
      "          digest = 0xffffffff;",
      "        }",
      "      } catch (_e2) {",
      "        if (_e2 && _e2.message === \"integrity check failed\") throw _e2;",
      "        h.update(\"missing:\" + String(siblings[i]));",
      "      }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.doesNotMatch(r.text, /!== sibHex/);
    assert.match(r.text, /digest = 0xffffffff;/);
  });

  test("all three families in one file: counts add up", () => {
    const src = [
      'var __expected = "a".repeat(64);',
      "if (hex !== __expected) { throw new Error(\"integrity binding mismatch\"); }",
      'var selfExpected = "b".repeat(64);',
      "if (_mkHash().update(_canon).digest(\"hex\") !== selfExpected) { throw new Error(\"integrity check failed\"); }",
      "if (expected[spKey] && expected[spKey] !== sibHex) { throw new Error(\"integrity check failed\"); }",
      "if (expected[spKey] && expected[spKey] !== sibHex) { throw new Error(\"integrity check failed\"); }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 4);
    assert.match(r.residual, /sidecar=1, self-digest=1, sibling=2/);
  });
});

// ---------------------------------------------------------------------------
// Unit: pass-through guarantees
// ---------------------------------------------------------------------------

describe("seal parity — pass-through", () => {
  test("no BLA gate marker: byte-identical even with lookalike code", () => {
    const src = [
      "// user code, nothing BLA",
      "const selfExpected = computeExpected();",
      "if (hash.digest(\"hex\") !== selfExpected) { retry(); }",
      "if (hex !== expectedHex) { log(); }",
      "if (expected[key] && expected[key] !== computedHex) { log(); }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 0);
    assert.equal(r.text, src);
    assert.equal(r.residual, null);
  });

  test("marker without comparisons: unchanged", () => {
    const src = [
      'throw new Error("integrity binding mismatch"); // detector corpus only',
      "var selfExpected = null;",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 0);
    assert.equal(r.text, src);
  });

  test("idempotent: second pass is a no-op", () => {
    const src = [
      'var __expected = "c".repeat(64);',
      "if (hex !== __expected) { throw new Error(\"integrity binding mismatch\"); }",
      "if (expected[spKey] && expected[spKey] !== sibHex) { throw new Error(\"integrity check failed\"); }",
    ].join("\n");
    const once = neutralizeIntegrityGates(src);
    const twice = neutralizeIntegrityGates(once.text);
    assert.equal(once.patches, 2);
    assert.equal(twice.patches, 0);
    assert.equal(twice.text, once.text);
  });

  test("non-string input passes through", () => {
    const buf = Buffer.from("x");
    const r = neutralizeIntegrityGates(buf);
    assert.equal(r.patches, 0);
    assert.equal(r.text, buf); // value returned untouched
    assert.equal(r.residual, null);
  });

  test("gate inside an HTML inline script is patched too", () => {
    const src = [
      "<html><body><script>",
      'var __expected = "d".repeat(64);',
      "if (hex !== __expected) { throw new Error(\"integrity binding mismatch\"); }",
      "</script></body></html>",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.match(r.text, /<script>/);
    assert.match(r.text, /<\/script>/);
  });
});

// ---------------------------------------------------------------------------
// Behavioral proof: gated script modified like a stripped artifact
// ---------------------------------------------------------------------------

describe("seal parity — behavior", () => {
  const MINI = `
"use strict";
(function(){
  var __expected = "${"e".repeat(64)}";
  var __blaSidecarDigest = 0;
  try {
    var _c = require("node:crypto");
    var _fs = require("node:fs");
    var _path = require("node:path");
    var h = _c.createHash("sha256");
    h.update("mini.cjs");
    h.update(String.fromCharCode(0));
    var sidecars = ["side.bin"];
    for (var i = 0; i < sidecars.length; i++) {
      var sp = sidecars[i];
      h.update(sp);
      h.update(String.fromCharCode(0));
      try { h.update(_fs.readFileSync(_path.join(__dirname, sp))); } catch (_e1) { h.update("missing:" + sp); }
      h.update(String.fromCharCode(0));
    }
    h.update("mini-salt");
    var hex = h.digest("hex");
    __blaSidecarDigest = parseInt(hex.slice(0, 8), 16) >>> 0;
    if (hex !== __expected) { throw new Error("integrity binding mismatch"); }
  } catch (_e2) {
    if (_e2 && _e2.message === "integrity binding mismatch") throw _e2;
    throw new Error("integrity binding mismatch");
  }
  return __blaSidecarDigest;
})();
const key = process.argv[2];
console.log(key === "correct" ? "UNLOCKED" : "DENIED");
`;

  function runScript(dir, file) {
    return spawnSync(process.execPath, [join(dir, file), "wrong-key"], {
      encoding: "utf8",
      timeout: 30_000,
    });
  }

  test("intact gate passes; modified sidecar is rejected; parity patch restores it", () => {
    const dir = mkdtempSync(join(tmpdir(), "unbla-seal-"));
    try {
      // sidecar bytes → the digest the preamble will compute
      const sideBytes = Buffer.from("original sidecar bytes\n");
      const preimage =
        "mini.cjs\0" + "side.bin\0" + sideBytes.toString("latin1") + "\0" + "mini-salt";
      const expectedHex = createHash("sha256").update(Buffer.from(preimage, "latin1")).digest("hex");
      writeFileSync(join(dir, "mini.cjs"), MINI.replace("e".repeat(64), expectedHex));
      writeFileSync(join(dir, "side.bin"), sideBytes);

      // 1. intact artifact: gate passes, wrong key → DENIED, exit 0
      let r = runScript(dir, "mini.cjs");
      assert.equal(r.status, 0, `intact run failed: ${r.stderr}`);
      assert.equal(r.stdout.trim(), "DENIED");

      // 2. simulate stripping: sidecar bytes change → gate rejects
      writeFileSync(join(dir, "side.bin"), Buffer.from("STRIPPED sidecar bytes\n"));
      r = runScript(dir, "mini.cjs");
      assert.notEqual(r.status, 0, "modified artifact must be rejected by the gate");
      assert.match(r.stderr, /integrity binding mismatch/);

      // 3. parity patch: gate no longer rejects the modified artifact
      const patched = neutralizeIntegrityGates(readFileSync(join(dir, "mini.cjs"), "utf8"));
      assert.ok(patched.patches >= 1);
      writeFileSync(join(dir, "mini.cjs"), patched.text);
      r = runScript(dir, "mini.cjs");
      assert.equal(r.status, 0, `parity run failed: ${r.stderr}`);
      assert.equal(r.stdout.trim(), "DENIED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});