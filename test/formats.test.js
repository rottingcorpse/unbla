/**
 * unbla — per-format stripper unit tests (synthetic inputs).
 *
 * End-to-end verification against real BLA-hardened artifacts lives in
 * harness/run-harness.mjs; these tests pin the per-format contracts:
 * what each stripper removes, what it must never touch, and its honest
 * residual reporting.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { stripPlist } from "../src/strippers/plist.js";
import { stripAsar } from "../src/strippers/asar.js";
import { stripEvm } from "../src/strippers/evm.js";
import { stripPtx } from "../src/strippers/ptx.js";
import { stripBinaryReport } from "../src/strippers/binary.js";
import { stripJavaScript } from "../src/strippers/javascript.js";
import { stripWasm } from "../src/strippers/wasm.js";
import { stripGguf } from "../src/strippers/model.js";
import { stripPython } from "../src/strippers/python.js";
import { stripSourcemapFile } from "../src/strippers/sourcemap.js";
import { buildAsar, parseAsar } from "../harness/asar-lib.mjs";

// ---------------------------------------------------------------------------
// apple-plist
// ---------------------------------------------------------------------------
test("stripPlist — BLA decoy keys excised, original keys survive", () => {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.app</string>
  <key>BLAEnclaveAttestationAuthority</key>
  <string>enclave://attestation/authority</string>
  <key>BLACanaryCredential_1</key>
  <integer>424242</integer>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
`;
  const r = stripPlist(Buffer.from(xml, "utf8"), { filename: "Info.plist" });
  const out = r.text.toString("utf8");
  assert.ok(!out.includes("BLAEnclaveAttestationAuthority"), "BLA key removed");
  assert.ok(!out.includes("BLACanaryCredential_1"), "BLA canary key removed");
  assert.ok(out.includes("com.example.app"), "original string value survives");
  assert.ok(out.includes("<key>NSHighResolutionCapable</key>"), "original key survives");
  assert.deepEqual(r.removed, [{ kind: "plist-bla-key", count: 2 }]);
  assert.equal(r.residual, undefined);
});

test("stripPlist — binary plist is report-only", () => {
  const r = stripPlist(Buffer.from("bplist00\x00\x01\x02\x03binary", "latin1"), { filename: "Info.plist" });
  assert.equal(r.text, undefined, "binary plist copied through");
  assert.ok(/report-only/i.test(r.residual || ""), "honest residual");
});

// ---------------------------------------------------------------------------
// electron-asar
// ---------------------------------------------------------------------------
const DECOY_BRIDGE = `export function verifyHardwareEnclaveLease(token) {
  const _interlockSafetyCorpus_5d69 = [{ "vectorId": "armor-enclave-5d69-01" }];
  return Boolean(token) && _interlockSafetyCorpus_5d69.length > 0;
}
`;
const CLEAN_MAIN = `const { app } = require("electron");
app.whenReady().then(() => console.log("asar-hello", 6 * 7));
`;

test("stripAsar — BLA-injected decoy bridge + exhaustion shards dropped, real files kept", () => {
  const asar = buildAsar({
    "main.js": CLEAN_MAIN,
    "package.json": JSON.stringify({ name: "toy", main: "main.js" }),
    "enclave/hardware-tee-bridge.js": DECOY_BRIDGE,
    "enclave/shards/batch-1/ring0-slot-abc-aaaa_1.json": '{"enclaveCid":16}',
  });
  const r = stripAsar(asar, { filename: "app.asar" });
  assert.ok(Buffer.isBuffer(r.text) || typeof r.text === "string", "repacked archive produced");
  const parsed = parseAsar(Buffer.isBuffer(r.text) ? r.text : Buffer.from(r.text));
  const paths = Object.keys(parsed.files);
  assert.ok(paths.includes("main.js"), "real file kept");
  assert.ok(paths.includes("package.json"), "real file kept");
  assert.ok(!paths.some((p) => p.includes("hardware-tee-bridge")), "decoy bridge dropped");
  assert.ok(!paths.some((p) => p.includes("ring0-slot-")), "exhaustion shard dropped");
  const kinds = r.removed.map((x) => x.kind);
  assert.ok(kinds.includes("asar-decoy-bridge"), "bridge removal reported");
  assert.ok(kinds.includes("exhaustion-decoy-file"), "shard removal reported");
});

test("stripAsar — customer-owned bridge path with extra exports is kept", () => {
  const customerBridge = `export function verifyHardwareEnclaveLease(token) { return Boolean(token); }
export function unsealSessionKey(handle) { return handle; }
`;
  const asar = buildAsar({
    "main.js": CLEAN_MAIN,
    "enclave/hardware-tee-bridge.js": customerBridge,
  });
  const r = stripAsar(asar, { filename: "app.asar" });
  // No decoy claims anywhere in the archive ⇒ nothing to rewrite: the
  // original bytes stay untouched (text === undefined is the pass-through).
  assert.equal(r.text, undefined, "customer bridge ⇒ archive passes through");
  assert.ok(!r.removed.some((x) => x.kind === "asar-decoy-bridge"), "no decoy-bridge claim");
});

// ---------------------------------------------------------------------------
// evm-bytecode
// ---------------------------------------------------------------------------
function evmWithTrailer(base, trailerBody, { pad = 4 } = {}) {
  // solc convention: <runtime code> <STOP padding> <CBOR trailer> <u16 len>
  const padBuf = Buffer.alloc(pad, 0x00);
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(trailerBody.length, 0);
  return Buffer.concat([base, padBuf, trailerBody, lenBuf]);
}

test("stripEvm — BLA metadata trailer + STOP padding removed, prefix byte-exact", () => {
  const base = Buffer.from([0x60, 0x2a, 0x60, 0x00, 0x55, 0xf3]); // PUSH1 0x2a PUSH1 0x00 SSTORE ... (arbitrary runtime)
  const trailer = Buffer.concat([Buffer.from([0xa1]), Buffer.from("bla_evm_canary"), Buffer.from("[BLA-EVM-SHIELD]")]);
  const hardened = evmWithTrailer(base, trailer);
  const r = stripEvm(hardened, { filename: "vault.evm" });
  assert.ok(r.text, "stripped output produced");
  assert.deepEqual(Buffer.from(r.text), base, "stripped == clean base byte-for-byte");
  assert.ok(r.removed.length > 0, "removal reported");
});

test("stripEvm — legitimate solc metadata trailer is never touched", () => {
  const base = Buffer.from([0x60, 0x2a, 0xf3]);
  const trailer = Buffer.concat([Buffer.from([0xa1]), Buffer.from([0x64, ...Buffer.from("solc")]), Buffer.from([0x65, 0x00, 0x40])]);
  const hardened = evmWithTrailer(base, trailer, { pad: 0 });
  const r = stripEvm(hardened, { filename: "vault.evm" });
  assert.equal(r.text, undefined, "legitimate trailer → copied through");
  assert.ok(/legitimate/i.test(r.residual || ""), "honest residual");
});

// ---------------------------------------------------------------------------
// gpu-ptx
// ---------------------------------------------------------------------------
test("stripPtx — tarpit kernels, DIAG lines and shield banners removed; real kernel intact", () => {
  const ptx = `.version 8.0
.target sm_70
// BLA-PTX-SHIELD banner line
.visible .entry vec_add_kernel( .param .u64 p0, .param .u64 p1 )
{
  ret;
}
.visible .entry bla_tarpit_kernel_3_9f2c( .param .u64 bla_tarpit_kernel_3_9f2c_param_0 )
{
  // decoy body
  ret;
}
// DIAG: canary record 7f3a
// DIAG: diagnostic record 91c4
`;
  const r = stripPtx(ptx, { filename: "kernels.ptx" });
  assert.ok(!r.text.includes("bla_tarpit_kernel"), "tarpit kernel removed");
  assert.ok(!r.text.includes("BLA-PTX-SHIELD"), "shield banner removed");
  assert.ok(!/\/\/ DIAG:/.test(r.text), "DIAG lines removed");
  assert.ok(r.text.includes("vec_add_kernel"), "real kernel intact");
  assert.ok(r.text.includes(".version 8.0"), "header intact");
});

// ---------------------------------------------------------------------------
// binary (report-only formats: elf/pe/macho/dex/...)
// ---------------------------------------------------------------------------
test("stripBinaryReport — markers reported, bytes copied through", () => {
  const buf = Buffer.from("ELF\x02\x01\x01\x00 ... BLA_PROTECTED ... .bla_section_x", "latin1");
  const r = stripBinaryReport(buf, { filename: "prog" });
  assert.equal(r.text, undefined, "report-only: no rewrite");
  assert.deepEqual(r.removed, [], "nothing claimed removed");
  assert.ok(/BLA_PROTECTED/.test(r.residual || ""), "marker named in residual");
});

// BLA 3.8.1 stopped truncating a `.pyc` from a guessed offset when its sidecar
// note marker is not a framed record ("the marker is not ours — truncating
// would delete the tail of the marshaled code object"). unbla has always
// passed `.pyc` bytes through unchanged, so the two now agree by construction;
// this pins unbla's half so a future "helpful" truncation cannot slip in.
test("stripBinaryReport — a .pyc with a lookalike note marker is never truncated", () => {
  const body = Buffer.from("marshaled code object payload\u0000tail", "latin1");
  const pyc = Buffer.concat([
    Buffer.from([0x61, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from("BLA-SIDECAR note marker", "latin1"),
    body,
  ]);
  const r = stripBinaryReport(pyc, { filename: "mod.pyc", format: "pyc" });
  assert.equal(r.text, undefined, "report-only: bytes copied through");
  assert.deepEqual(r.removed, [], "nothing claimed removed");
});

// ---------------------------------------------------------------------------
// javascript — coupled-decode resolution (Phase R, opt-in)
// ---------------------------------------------------------------------------
const WOVEN = `var seedDecoy_ab12c = 7;
console.log((function (s, m, c) {
  var out = "";
  var f = out.constructor.fromCharCode;
  for (var i = 0; i < s.length; i++) out += f(s.charCodeAt(i) ^ c);
  return out + seedDecoy_ab12c;
})("hi", 0, 0));
`;

test("stripJavaScript --resolve — coupled decode restored, decoy chain collapses", () => {
  const off = stripJavaScript(WOVEN, { filename: "woven.js" });
  assert.ok(off.text.includes("charCodeAt"), "without --resolve the weave stays");
  assert.ok(!off.removed.some((r) => r.kind === "coupled-decode-resolved"), "no resolve claim");

  const on = stripJavaScript(WOVEN, { filename: "woven.js", resolve: true });
  assert.ok(on.text.includes('"hi7"'), "decode restored as literal");
  assert.ok(!on.text.includes("charCodeAt"), "decoder removed");
  assert.ok(!on.text.includes("seedDecoy_ab12c"), "decoy chain collapsed by DCE");
  assert.ok(on.removed.some((r) => r.kind === "coupled-decode-resolved"), "resolve reported");
});

test("stripJavaScript --resolve — failing decode keeps the original and reports residual", () => {
  const boom = `var seedDecoy_ab12c = 7;
console.log((function (s, m, c) {
  var out = "";
  var f = out.constructor.fromCharCode;
  if (s.charCodeAt(0) === 104) throw new Error("boom");
  return out + f(104) + seedDecoy_ab12c;
})("hi", 0, 0));
`;
  const r = stripJavaScript(boom, { filename: "woven.js", resolve: true });
  assert.ok(r.text.includes("charCodeAt"), "original weave preserved on failure");
  assert.ok(/coupled decode/i.test(r.residual || ""), "failure reported as residual");
});

// ---------------- wasm ----------------
test("stripWasm — BLA decoy export flood removed, real export intact", async () => {
  const leb = (n) => {
    const out = [];
    let v = n;
    do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; out.push(b); } while (v);
    return Buffer.from(out);
  };
  const name = (s) => { const b = Buffer.from(s); return Buffer.concat([leb(b.length), b]); };
  const section = (id, payload) => Buffer.concat([Buffer.from([id]), leb(payload.length), payload]);
  const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const typeSec = Buffer.from([0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]); // () -> i32
  const funcSec = Buffer.from([0x03, 0x02, 0x01, 0x00]);
  const codeSec = Buffer.from([0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b]); // i32.const 42
  const build = (exports) => {
    const payload = Buffer.concat([leb(exports.length)]);
    const parts = [payload];
    for (const [n, idx] of exports) parts.push(name(n), Buffer.from([0x00]), leb(idx));
    return section(7, Buffer.concat(parts));
  };
  const flooded = Buffer.concat([
    header, typeSec, funcSec,
    build([["ping", 0], ["enclave_export_ab12_0_frame_route_pad", 0]]),
    codeSec,
  ]);
  const r = stripWasm(flooded, { filename: "m.wasm" });
  assert.ok(
    r.removed.some((x) => x.kind === "bla-decoy-export" && x.count === 1),
    "decoy export reported",
  );
  const stripped = Buffer.from(r.text);
  const { instance } = await WebAssembly.instantiate(stripped);
  assert.deepEqual(Object.keys(instance.exports), ["ping"], "only the real export survives");
  assert.equal(instance.exports.ping(), 42, "behavior preserved");
  // clean module: byte-exact passthrough
  const clean = Buffer.concat([header, typeSec, funcSec, build([["ping", 0]]), codeSec]);
  const c = stripWasm(clean, { filename: "m.wasm" });
  assert.ok(Buffer.from(c.text).equals(clean), "clean module untouched");
  assert.equal(c.removed.length, 0);
});

// ---------------- gguf ----------------
test("stripGguf — decoy KVs excised, retained KVs and tensor data preserved", () => {
  const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const kvStr = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(8), u64(v.length), Buffer.from(v)]);
  const kvU32 = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(4), u32(v)]);
  const kvs = Buffer.concat([
    kvStr("general.name", "t"),
    kvU32("general.alignment", 32),
    kvStr("enclave.canary.token.0", "AKIAIOSFODNN7EXAMPLE"),
    kvStr("bla.sidecar.v1", "x"),
    kvStr("general.description", "weights [BLA-MODEL-SHIELD] sealed"),
  ]);
  const tname = Buffer.from("w");
  // 1 dim (u64, BLA convention) = 4, F32, offset 0
  const tinfo = Buffer.concat([u64(tname.length), tname, u32(1), u64(4), u32(0), Buffer.alloc(8)]);
  const head = Buffer.concat([Buffer.from("GGUF"), u32(3), u64(1), u64(5), kvs, tinfo]);
  const pad = (32 - (head.length % 32)) % 32;
  const data = Buffer.alloc(16);
  for (let i = 0; i < 4; i++) data.writeFloatLE(i + 1, i * 4);
  const gguf = Buffer.concat([head, Buffer.alloc(pad), data]);
  const r = stripGguf(gguf, { filename: "m.gguf" });
  assert.ok(r.text, "stripped output produced");
  assert.ok(
    r.removed.some((x) => x.kind === "decoy-kv" && x.count === 3),
    "3 decoy KVs reported",
  );
  const out = Buffer.from(r.text);
  assert.equal(out.readUInt32LE(4), 3, "still GGUF v3");
  assert.ok(out.readBigUInt64LE(16) === 2n, "2 KVs retained");
  assert.ok(!out.subarray(0, out.length - 16).includes(Buffer.from("enclave.")), "decoy keys gone");
  assert.ok(!out.subarray(0, out.length - 16).includes(Buffer.from("BLA-MODEL-SHIELD")), "shield description gone");
  assert.ok(out.subarray(out.length - 16).equals(data), "tensor data byte-exact");
  assert.ok(out.includes(Buffer.from("general.name")), "retained KV survives");
});

// ---------------- python ----------------
test("stripPython — dead generic decoy manifests dropped, referenced or legit constants kept", () => {
  const src = `ENCLAVE_MANIFEST_TABLE_X9 = (
    "decoy-entry",
)
CANARY_TOKENS = ("tok",)
MAX_BUFFER_SIZE = 4096

def use_tokens():
    return CANARY_TOKENS
`;
  const r = stripPython(src, { filename: "p.py" });
  assert.ok(!r.text.includes("ENCLAVE_MANIFEST_TABLE_X9"), "dead decoy manifest removed");
  assert.ok(!r.text.includes("decoy-entry"), "multi-line decoy body removed");
  assert.ok(r.text.includes("CANARY_TOKENS"), "referenced decoy-named constant kept");
  assert.ok(r.text.includes("MAX_BUFFER_SIZE = 4096"), "legit constant untouched");
  assert.ok(r.text.includes("def use_tokens"), "real code untouched");
});

// ---------------- sourcemap ----------------
test("stripSourcemapFile — whole-file honey map fully blanked, legit map untouched", () => {
  const honey = JSON.stringify({
    version: 3,
    file: "app",
    sourceRoot: "hsm://realm-world/",
    sources: ["src/sealed/vsock-attestation-client-4578d2.ts", "src/interop/marshaling-passthrough.ts"],
    sourcesContent: ["// fabricated build note", "export const x = 1;"],
    names: ["a"],
    mappings: "AAAA;ACCA",
  });
  const r = stripSourcemapFile(honey, { filename: "app.map" });
  const m = JSON.parse(r.text);
  assert.deepEqual(m.sourcesContent, ["", ""], "every fabricated entry blanked (whole-file honey)");
  assert.equal(m.sourceRoot, "", "custom-scheme sourceRoot reset");
  assert.deepEqual(m.names, [], "names dropped");
  assert.deepEqual(m.sources, ["", ""], "decoy source stems blanked");
  assert.ok(r.removed.some((x) => x.kind === "honey-sourcesContent-blanked" && x.count === 2), "blanking reported");
  const legit = JSON.stringify({ version: 3, file: "a.js", sourceRoot: "", sources: ["a.ts"], names: [], mappings: "AAAA" });
  const l = stripSourcemapFile(legit, { filename: "a.map" });
  assert.equal(l.text, legit, "legit map passthrough");
});