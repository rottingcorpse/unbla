/**
 * unbla — regression tests for the protect→unprotect round-trip findings.
 *
 *  - Python: structural removal of BLA's de-blinded tarpit/deception preamble
 *    (tarpit functions carry a `-> int` return annotation, names are
 *    seed-derived) plus self-contained decoding of BLA's string-encoded
 *    customer literals (using the emitted decoder + state seed).
 *  - WASM: structural removal of BLA's opaque-false bytecode flower blocks
 *    (guarded by WebAssembly.validate()).
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { stripPython } from "../src/strippers/python.js";
import { stripWasm, stripWasmFlowers, countWasmFlowerBlocks } from "../src/strippers/wasm.js";
import { stripAsar } from "../src/strippers/asar.js";
import { buildAsar } from "../harness/asar-lib.mjs";
import { verifyStripped } from "../src/strippers/verify.js";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function encodePyString(text, seed, k) {
  const bytes = Buffer.from(text, "utf8");
  const out = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ (((seed ^ k) + i * 73) & 255);
  return out.toString("hex");
}

describe("Python structural de-blinded stripping", () => {
  const seed = 0x1aa185 | 1; // odd, as BLA writes `0x1aa185 | 1`
  const hexA = encodePyString("usage: rt <key>", seed, 57);
  const hexB = encodePyString("__main__", seed, 229);
  const clean = [
    '#!/usr/bin/env python3',
    '"""roundtrip python probe."""',
    "import sys",
    "def main():",
    `    print("usage: rt <key>")`,
    "    return 0",
    `if __name__ == "__main__":`,
    "    sys.exit(main())",
    "",
  ].join("\n");
  const hardened = [
    '#!/usr/bin/env python3',
    '"""roundtrip python probe."""',
    "",
    "import builtins as _rt_builtins",
    "# runtime integrity checkpoint",
    "RT_STATE_X = 0x1aa185 | 1",
    'RT_SLOT_X = {"epoch": 0, "peer": 0, "tag": 0}',
    "RT_MANIFEST_X = (",
    '    "decoy-manifest-entry",',
    ")",
    "def rt_decoy_one(seed: int = 0, depth: int = 0) -> int:",
    "    RT_SLOT_X[\"peer\"] = (RT_SLOT_X.get(\"peer\", 0) ^ seed ^ depth) & 0xFFFFFFFF",
    "    return RT_SLOT_X[\"peer\"]",
    "def rt_warm_x(_seed: int = 0) -> int:",
    "    return _seed ^ 1",
    "rt_warm_x(RT_STATE_X & 0xFF)",
    'def _rt_decode_fn(_h="", _k=0):',
    "    try:",
    "        _b = bytes.fromhex(_h)",
    "        return bytes((_v ^ (((RT_STATE_X ^ _k) + _i * 73) & 255) for _i, _v in enumerate(_b))).decode(\"utf-8\")",
    "    except Exception:",
    '        return ""',
    '_RT_CANARY_TOKENS = ("AKIAIOSFODNN7EXAMPLE_0000_0",)',
    '_RT_AMBIGUOUS_TRANSPORT = ("https:/canary_0000_0:secret_00000000@enclave.internal/x",)',
    "def _rt_probe(idx=0):",
    "    _i = (idx & 0x7FFFFFFF) % _rt_builtins.len(_RT_CANARY_TOKENS)",
    "    return _RT_AMBIGUOUS_TRANSPORT[_i]",
    "_rt_probe(0)",
    "import sys",
    "def main():",
    `    print(_rt_decode_fn("${hexA}", 57))`,
    "    return 0",
    `if __name__ == _rt_decode_fn("${hexB}", 229):`,
    "    sys.exit(main())",
    "",
  ].join("\n");
  test("tarpit, deception tables, banner and decoder removed; literals restored", () => {
    const r = stripPython(hardened, { filename: "probe.py" });
    const kinds = r.removed.map((x) => `${x.kind}:${x.count}`);
    assert.ok(kinds.includes("python-string-decoded:2"), `expected 2 decoded literals, got ${kinds.join(",")}`);
    assert.ok(kinds.includes("attestation-banner-comment:1"), "banner comment must be removed");
    assert.ok(!r.text.includes("rt_decoy_one"), "tarpit function removed");
    assert.ok(!r.text.includes("_rt_decode_fn"), "string decoder removed");
    assert.ok(!r.text.includes("RT_STATE_X"), "tarpit state variable removed");
    assert.ok(!r.text.includes("_rt_builtins"), "builtins alias removed");
    assert.ok(r.text.includes('print("usage: rt <key>")'), "encoded literal decoded to a plain string");
    assert.ok(r.text.includes('if __name__ == "__main__":'), "encoded __name__ literal restored");
    assert.equal(r.text, clean, "round-trip output equals the authored original");
    assert.equal(r.residual, null);
    assert.equal(verifyStripped("python", Buffer.from(r.text)).ok, true);
  });
  test("self-verification rejects a surviving tarpit function", () => {
    const v = verifyStripped("python", Buffer.from(hardened));
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /tarpit decoy function remains/);
  });
});

function section(id, payload) {
  const size = [];
  let n = payload.length;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    size.push(b);
  } while (n);
  return Buffer.concat([Buffer.from([id, ...size]), payload]);
}
function uleb(n) {
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return Buffer.from(out);
}
function buildFlowerWasm({ guardOdd = 5 } = {}) {
  const typeSec = Buffer.from([0x01, 0x60, 0x00, 0x01, 0x7f]); // 1 type: () -> i32
  const funcSec = Buffer.from([0x01, 0x00]);
  const name = Buffer.from("answer");
  const expSec = Buffer.concat([Buffer.from([0x01, name.length]), name, Buffer.from([0x00, 0x00])]);
  // body: locals=0; T0 guard ((oddK^2) & 7) ^ 1; if(void) { i32.const 99; drop } end; i32.const 7; end
  const guard = Buffer.from([0x41, guardOdd, 0x41, guardOdd, 0x6c, 0x41, 0x07, 0x71, 0x41, 0x01, 0x73]);
  const body = Buffer.concat([
    Buffer.from([0x00]),
    guard,
    Buffer.from([0x04, 0x40, 0x41, 0x63, 0x1a, 0x0b]),
    Buffer.from([0x41, 0x07, 0x0b]),
  ]);
  const codeSec = Buffer.concat([Buffer.from([0x01]), uleb(body.length), body]);
  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    section(1, typeSec),
    section(3, funcSec),
    section(7, expSec),
    section(10, codeSec),
  ]);
}
describe("WASM bytecode flower removal", () => {
  test("BLA opaque-false flower block is removed; export still returns 7", async () => {
    const input = buildFlowerWasm();
    assert.equal(WebAssembly.validate(new Uint8Array(input)), true, "test input must be valid wasm");
    assert.equal(countWasmFlowerBlocks(input), 1);
    const r = stripWasm(input, { filename: "flower.wasm" });
    assert.ok(r.text, "stripped text returned");
    assert.deepEqual(r.removed, [{ kind: "wasm-bytecode-flower", count: 1 }]);
    assert.equal(countWasmFlowerBlocks(r.text), 0);
    assert.equal(WebAssembly.validate(new Uint8Array(r.text)), true);
    const { instance } = await WebAssembly.instantiate(r.text, {});
    assert.equal(instance.exports.answer(), 7);
    assert.equal(verifyStripped("wasm", r.text).ok, true);
  });
  test("a non-identity guard is NOT treated as a flower (even constant fails the odd-square template)", () => {
    const bad = buildFlowerWasm({ guardOdd: 4 });
    assert.equal(countWasmFlowerBlocks(bad), 0, "even constant is not an always-zero identity");
    const r = stripWasm(bad, { filename: "bad.wasm" });
    assert.equal(r.removed.find((x) => x.kind === "wasm-bytecode-flower"), undefined);
    assert.equal(r.text.equals(bad), true);
  });
  test("self-verification rejects surviving flower blocks", () => {
    const v = verifyStripped("wasm", buildFlowerWasm());
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /flower blocks remain/);
  });
});

// ---------------------------------------------------------------------------
// Sidecar-entangled Electron ASAR (BLA discussion #170 layout): BLA moves
// shards under enclave/shards/batch-*/, plants a decoy TEE bridge and a
// .bla/sidecar.v1.json note, and weaves a fail-closed integrity IIFE into
// the entry JS. Shapes below are taken from a real BLA 3.10.10 harden run.
// ---------------------------------------------------------------------------
const SYNTH_SIDECAR_IIFE = `(function(){
  var __expected = "a962040a65dbe225d5df218af556318b1fb396bf9cf8c12b2745f923783be9cb";
  var __blaAsarSidecarDigest = 0;
  try {
    var _req = require;
    var _c = _req("node:crypto");
    var _fs = _req("node:fs");
    var _path = _req("node:path");
    var baseDir = (typeof __dirname === "string" ? __dirname : null);
    var h = _c.createHash("sha256");
    h.update("app.asar");
    h.update(String.fromCharCode(0));
    var sidecars = ["enclave/hardware-tee-bridge.js"];
    for (var i = 0; i < sidecars.length; i++) {
      var sp = sidecars[i];
      var spAbs = !_path.isAbsolute(sp) && typeof baseDir === "string" ? _path.join(baseDir, sp) : sp;
      h.update(sp);
      h.update(String.fromCharCode(0));
      try { h.update(_fs.readFileSync(spAbs)); } catch (_e1) { h.update("missing:" + String(sp)); }
      h.update(String.fromCharCode(0));
    }
    h.update("scn1-unit0000000000000000");
    var hex = h.digest("hex");
    __blaAsarSidecarDigest = parseInt(hex.slice(0, 8), 16) >>> 0;
    if (hex !== __expected) { throw new Error("integrity binding mismatch"); }
  } catch (_e2) {
    if (_e2 && _e2.message === "integrity binding mismatch") throw _e2;
    throw new Error("integrity binding mismatch");
  }
  return __blaAsarSidecarDigest;
})();
`;
const SYNTH_BRIDGE = `const _interlockSafetyCorpus_synth = [{ vectorId: "synthetic-01", triggerPayload: "[ENCLAVE-ATTESTATION-GUARD:unit] synthetic decoy" }];
export function verifyHardwareEnclaveLease(token) { return Boolean(token); }
`;
const SYNTH_NOTE = JSON.stringify({
  schema: "bla-sidecar-entangle/v1",
  kind: "asar-archive-note",
  digest: "a962040a65dbe225d5df218af556318b1fb396bf9cf8c12b2745f923783be9cb",
  seedTag: "scn1-unit0000000000000000",
  entryPath: "app.asar",
  sidecarPaths: ["enclave/hardware-tee-bridge.js"],
}, null, 2);

describe("sidecar-entangled ASAR stripping", () => {
  const entangled = buildAsar({
    "main.js": SYNTH_SIDECAR_IIFE + `console.log("token=unit-test-42");\n`,
    "package.json": '{"name":"unit-asar","version":"1.0.0","main":"main.js"}\n',
    ".bla/sidecar.v1.json": SYNTH_NOTE,
    "enclave/hardware-tee-bridge.js": SYNTH_BRIDGE,
  });
  test("sidecar note and decoy bridge are dropped; gate neutralised; app runs", () => {
    const r = stripAsar(entangled, { filename: "app.asar", resolve: false });
    assert.ok(r.text, "stripped archive returned");
    const kinds = r.removed.map((x) => x.kind);
    assert.ok(kinds.includes("asar-sidecar-note"), `sidecar note dropped, got ${kinds.join(",")}`);
    assert.ok(kinds.includes("asar-decoy-bridge"), `decoy bridge dropped, got ${kinds.join(",")}`);
    assert.ok(kinds.includes("integrity-gate-neutralized"), `gate neutralised, got ${kinds.join(",")}`);
    assert.match(r.residual || "", /integrity-gate comparison\(s\) neutralized/);
    // extract main.js from the stripped archive and run it
    const b = r.text;
    const headerSize = b.readUInt32LE(4);
    const jsonLen = b.readUInt32LE(12);
    const json = JSON.parse(b.subarray(16, 16 + jsonLen).toString("utf8"));
    const names = Object.keys(json.files);
    assert.ok(!names.includes(".bla/sidecar.v1.json"), "sidecar note gone from header");
    assert.ok(!names.includes("enclave/hardware-tee-bridge.js"), "decoy bridge gone from header");
    assert.ok(names.includes("main.js"), "customer entry kept");
    const node = json.files["main.js"];
    const base = 8 + headerSize;
    const mainSrc = b.subarray(base + Number(node.offset), base + Number(node.offset) + Number(node.size)).toString("utf8");
    assert.ok(mainSrc.includes('console.log("token=unit-test-42")'), "customer code intact");
    assert.ok(mainSrc.includes("if (false)"), "sidecar comparison flipped");
    assert.ok(!mainSrc.includes("if (hex !== __expected)"), "original comparison gone");
    const tmp = mkdtempSync(join(tmpdir(), "unbla-asar-unit-"));
    try {
      writeFileSync(join(tmp, "main.js"), mainSrc);
      const run = spawnSync(process.execPath, [join(tmp, "main.js")], { encoding: "utf8", timeout: 30_000 });
      assert.equal(run.status, 0, `stripped app must run, got exit ${run.status}: ${run.stderr}`);
      assert.equal(run.stdout.trim(), "token=unit-test-42");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
    assert.equal(verifyStripped("asar", r.text).ok, true);
  });
  test("a customer-owned bridge with extra exports is NOT dropped", () => {
    const realBridge = `export function verifyHardwareEnclaveLease(token) { return Boolean(token); }\nexport function realCustomerHelper() { return 1; }\n`;
    const archive = buildAsar({
      "main.js": 'console.log("ok");\n',
      "enclave/hardware-tee-bridge.js": realBridge,
    });
    const r = stripAsar(archive, { filename: "app.asar", resolve: false });
    if (r.text !== undefined) {
      const b = r.text;
      const jsonLen = b.readUInt32LE(12);
      const json = JSON.parse(b.subarray(16, 16 + jsonLen).toString("utf8"));
      assert.ok(Object.keys(json.files).includes("enclave/hardware-tee-bridge.js"), "customer bridge kept");
    }
  });
});
