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

  // BLA 3.8.1 replaced the soft-mode measure function's unmeasurable-seal
  // sentinel `digest = 0` with `digest = 0x40000100`, so a failed measurement
  // no longer looks like a stripped binding to ast-shield. unbla's parity is a
  // comparison flip and is therefore sentinel-agnostic — but only for as long
  // as nothing keys on the old `digest = 0`. These pin both halves against the
  // shapes BLA actually emits: the shipped `if (digest === 0)` normalization
  // (present in real `bla harden --self-seal` output) and the soft catch-block
  // sentinel (library-only today — the shipped pipeline always passes
  // `hardFailOnSiblingMismatch: true`). Either way the gate flips and BLA's
  // sentinel bytes are left exactly as BLA wrote them.
  test("shipped self-seal sentinel 0x40000100: gate flips, sentinel untouched", () => {
    const src = [
      'var selfExpected = "b".repeat(64);',
      "if (selfExpected !== _ph) {",
      "  if (!/^[0-9a-f]{64}$/.test(selfExpected) || (selfPath && !selfBuf)) {",
      '    throw new Error("integrity check failed");',
      "  } else if (selfBuf) {",
      '    if (_mkHash().update(_canon).digest("hex") !== selfExpected) {',
      '      throw new Error("integrity check failed");',
      "    }",
      "  }",
      "}",
      "    var hex = h.digest(\"hex\");",
      "    digest = (parseInt(hex.slice(0, 8), 16) & 0xffffff00) >>> 0;",
      "    if (digest === 0) digest = 0x40000100;",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1, "only the self-digest comparison flips");
    assert.doesNotMatch(r.text, /\.digest\("hex"\) !== selfExpected/);
    assert.match(r.text, /if \(digest === 0\) digest = 0x40000100;/, "BLA's sentinel is not unbla's to rewrite");
  });

  test("soft catch-block sentinel 0x40000100 (BLA 3.8.1): gate flips, sentinel kept", () => {
    const src = [
      'var selfExpected = "b".repeat(64);',
      "  } catch (_e4) {",
      '    if (_e4 && _e4.message === "integrity check failed") throw _e4;',
      "    digest = 0x40000100;",
      "  }",
    ].join("\n");
    const r = neutralizeIntegrityGates(src);
    // No comparison to flip here — the file must pass through byte-exact.
    assert.equal(r.patches, 0);
    assert.equal(r.text, src);
    assert.match(r.text, /digest = 0x40000100;/);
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

// ---------------------------------------------------------------------------
// Python sidecar entanglement (Tier 3: fail-closed parity)
// ---------------------------------------------------------------------------

// Faithful to BLA 3.8.0's generateSidecarPythonPreamble output (identifier
// tag = first 8 hex chars of the expected digest). The hashlib-selection
// cascade is simplified to plain sha256 — same digest, gate shape verbatim.
function pyPreamble(tag, expectedHex, opts = {}) {
  const soft = opts.soft === true;
  const seed = opts.seed ?? "scn1-0123456789abcdef0123456789abcdef";
  const tail = soft
    ? `except _sc_bi_${tag}.Exception as _sc_err_${tag}:\n    _verify_sibling_digest_${tag} = 0`
    : [
        `except _sc_bi_${tag}.Exception as _sc_err_${tag}:`,
        `    if _sc_bi_${tag}.isinstance(_sc_err_${tag}, _sc_bi_${tag}.RuntimeError) and _sc_bi_${tag}.str(_sc_err_${tag}) == "integrity binding mismatch":`,
        `        raise`,
        `    raise _sc_bi_${tag}.RuntimeError("integrity binding mismatch") from None`,
      ].join("\n");
  return [
    `import builtins as _sc_bi_${tag}`,
    `import hashlib as _sc_hashlib_${tag}`,
    `import pathlib as _sc_pathlib_${tag}`,
    `_verify_sibling_digest_${tag} = 0`,
    `try:`,
    `    _sc_expected_${tag} = "${expectedHex}"`,
    `    _sc_sha256_${tag} = _sc_hashlib_${tag}.sha256`,
    `    _sc_h_${tag} = _sc_sha256_${tag}()`,
    `    _sc_entry_label_${tag} = "mini.py"`,
    `    _sc_h_${tag}.update(_sc_entry_label_${tag}.encode("utf-8"))`,
    `    _sc_h_${tag}.update(b"\\x00")`,
    `    _sc_sidecars_${tag} = ["side.bin"]`,
    `    _sc_base_${tag} = _sc_pathlib_${tag}.Path(__file__).resolve().parent`,
    `    for _sc_sp_${tag} in _sc_sidecars_${tag}:`,
    `        _sc_h_${tag}.update(_sc_sp_${tag}.encode("utf-8"))`,
    `        _sc_h_${tag}.update(b"\\x00")`,
    `        _sc_sp_path_${tag} = _sc_pathlib_${tag}.Path(_sc_sp_${tag})`,
    `        if not _sc_sp_path_${tag}.is_absolute():`,
    `            _sc_sp_path_${tag} = _sc_base_${tag} / _sc_sp_${tag}`,
    `        try:`,
    `            _sc_h_${tag}.update(_sc_sp_path_${tag}.read_bytes())`,
    `        except _sc_bi_${tag}.Exception:`,
    `            raise _sc_bi_${tag}.RuntimeError("integrity binding mismatch") from None`,
    `        _sc_h_${tag}.update(b"\\x00")`,
    `    _sc_h_${tag}.update(${JSON.stringify(seed)}.encode("utf-8"))`,
    `    _sc_hex_${tag} = _sc_h_${tag}.hexdigest()`,
    `    _verify_sibling_digest_${tag} = _sc_bi_${tag}.int(_sc_hex_${tag}[:8], 16) & 0xffffffff`,
    `    if _sc_hex_${tag} != _sc_expected_${tag}:`,
    soft
      ? `        _verify_sibling_digest_${tag} = (_verify_sibling_digest_${tag} ^ 0xffffffff) & 0xffffffff`
      : `        raise _sc_bi_${tag}.RuntimeError("integrity binding mismatch")`,
    tail,
  ].join("\n");
}

describe("seal parity — Python sidecar entanglement", () => {
  const SEED = "scn1-unit-test-seed";
  const EXPECTED = createHash("sha256")
    .update(Buffer.concat([Buffer.from("mini.py\0side.bin\0", "utf8"), Buffer.from("x"), Buffer.from("\0" + SEED, "utf8")]))
    .digest("hex");
  const TAG = EXPECTED.slice(0, 8);

  test("hard mode: comparison flipped to dead branch, raise body intact", () => {
    const src = pyPreamble(TAG, EXPECTED, { seed: SEED }) + '\nprint("OK")\n';
    const r = neutralizeIntegrityGates(src);
    // exactly 1: the JS families must not cross-match Python syntax
    assert.equal(r.patches, 1);
    assert.match(r.text, /if False:/);
    assert.doesNotMatch(r.text, /_sc_hex_\w+ != _sc_expected_\w+/);
    // dead block preserved with indentation (valid Python)
    assert.match(r.text, /if False:\n {8}raise _sc_bi_\w+\.RuntimeError\("integrity binding mismatch"\)/);
    assert.match(r.residual, /python=1/);
  });

  test("soft mode: fold comparison flipped, fold body intact", () => {
    const src = pyPreamble(TAG, EXPECTED, { seed: SEED, soft: true });
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 1);
    assert.doesNotMatch(r.text, /_sc_hex_\w+ != _sc_expected_\w+/);
    assert.match(r.text, /\^ 0xffffffff/); // fold body now dead code
    assert.match(r.text, /_verify_sibling_digest_\w+ = 0$/m); // outer soft fallback intact
  });

  test("python source without BLA gate markers passes through", () => {
    const src = 'if _sc_hex_aabbccdd != _sc_expected_aabbccdd:\n    pass\n';
    const r = neutralizeIntegrityGates(src);
    assert.equal(r.patches, 0);
    assert.equal(r.text, src);
  });

  test("python flip is idempotent", () => {
    const src = pyPreamble(TAG, EXPECTED, { seed: SEED });
    const once = neutralizeIntegrityGates(src);
    assert.equal(once.patches, 1);
    const twice = neutralizeIntegrityGates(once.text);
    assert.equal(twice.patches, 0);
    assert.equal(twice.text, once.text);
  });
});

describe("seal parity — Python behavioral proof", () => {
  const PY = (() => {
    for (const exe of ["python3", "python"]) {
      try {
        const r = spawnSync(exe, ["--version"], { encoding: "utf8", timeout: 10_000 });
        if (r.status === 0) return exe;
      } catch { /* not on PATH */ }
    }
    return null;
  })();

  test("intact gate passes; modified sibling is rejected; parity patch restores it", { skip: !PY }, () => {
    const dir = mkdtempSync(join(tmpdir(), "unbla-seal-py-"));
    try {
      const seed = "scn1-behavioral-test";
      const sideBytes = Buffer.from("original sidecar bytes\n");
      const preimage = Buffer.concat([
        Buffer.from("mini.py\0side.bin\0", "utf8"),
        sideBytes,
        Buffer.from("\0" + seed, "utf8"),
      ]);
      const expectedHex = createHash("sha256").update(preimage).digest("hex");
      const tag = expectedHex.slice(0, 8);
      const app =
        pyPreamble(tag, expectedHex, { seed }) +
        '\nimport sys\nprint("UNLOCKED" if len(sys.argv) > 2 and sys.argv[2] == "correct" else "DENIED")\n';
      writeFileSync(join(dir, "mini.py"), app);
      writeFileSync(join(dir, "side.bin"), sideBytes);

      const run = () => spawnSync(PY, [join(dir, "mini.py"), "wrong-key"], { encoding: "utf8", timeout: 30_000 });

      // 1. intact artifact: gate passes, wrong key → DENIED, exit 0
      let r = run();
      assert.equal(r.status, 0, `intact run failed: ${r.stderr}`);
      assert.equal(r.stdout.trim(), "DENIED");

      // 2. simulate stripping: sibling bytes change → gate fail-closes
      writeFileSync(join(dir, "side.bin"), Buffer.from("STRIPPED sidecar bytes\n"));
      r = run();
      assert.notEqual(r.status, 0, "modified artifact must be rejected by the gate");
      assert.match(r.stderr, /integrity binding mismatch/);

      // 3. parity patch: gate no longer rejects the modified artifact
      const patched = neutralizeIntegrityGates(readFileSync(join(dir, "mini.py"), "utf8"));
      assert.equal(patched.patches, 1);
      writeFileSync(join(dir, "mini.py"), patched.text);
      r = run();
      assert.equal(r.status, 0, `parity run failed: ${r.stderr}`);
      assert.equal(r.stdout.trim(), "DENIED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});