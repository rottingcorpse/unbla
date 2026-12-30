/**
 * unbla — anti-static-de-blinding shape regression tests.
 *
 * BLA PR #685 (YusufTaha-Kurt/bla, open at time of writing) replaces the fixed
 * format-shield literals with seed-derived vocabulary and recognises its own
 * work structurally. These tests pin the matching de-blinded shapes:
 *
 *   - PTX  — `.visible .entry <name>(.param .u64 <name>_param_0)` decoy kernels
 *   - UF2  — not-main-flash comment blocks with a `key=<long-hex>` nonce line
 *   - pcap — HTTP requests with a dense long-hex header run, deep-QNAME DNS
 *   - plist— seed-derived `com.apple.developer.<stem>` entitlement namespace
 *            anchored on the enclave-authority value
 *   - EVM  — seed-derived CBOR metadata keys + 16-hex canary + credential bait
 *   - BEAM — seed-derived non-standard IFF chunks + nonce/canary/tarpit atoms
 *
 * Every case strips WITHOUT a clean baseline and then asserts the artifact
 * verifies on its own (src/strippers/verify.js). The verify-when-dirty cases
 * pin the inverse: a decoy trait that survives must fail verification.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { stripPtx } from "../src/strippers/ptx.js";
import { stripUf2 } from "../src/strippers/uf2.js";
import { stripPcap } from "../src/strippers/pcap.js";
import { stripPlist } from "../src/strippers/plist.js";
import { stripEvm } from "../src/strippers/evm.js";
import { stripBeam } from "../src/strippers/beam.js";
import { verifyStripped } from "../src/strippers/verify.js";

const PTX_BASE = [
  ".version 7.0",
  ".target sm_80",
  ".address_size 64",
  "",
  ".visible .entry real_kernel(.param .u64 p)",
  "{",
  "  ret;",
  "}",
  "",
].join("\n");
function ptxDecoy(i) {
  const name = `ledger_cursor_frame_x86_${i}_abcd`;
  return [
    `.visible .entry ${name}(.param .u64 ${name}_param_0)`,
    "{",
    "  .reg .b64 %rd<2>;",
    `  ld.param.u64 %rd1, [${name}_param_0];`,
    "  ret;",
    "}",
    "",
  ].join("\n");
}
function hardenedPtx() {
  return (
    PTX_BASE +
    "\n// link-time budget rev 1533bad\n" +
    Array.from({ length: 8 }, (_, i) => `// perf: SMTP_PASSWORD=AKIAIOSFODNN7EXAMPLE_${i}\n`).join("") +
    Array.from({ length: 8 }, (_, i) => ptxDecoy(i)).join("")
  );
}

describe("PTX structural de-blinding", () => {
  test("seed-derived decoy kernels are removed; result self-verifies", () => {
    const { text, removed } = stripPtx(hardenedPtx());
    const kinds = removed.map((r) => `${r.kind}:${r.count}`);
    assert.ok(kinds.includes("ptx-decoy-kernel:8"), `expected 8 decoy kernels, got ${kinds.join(",")}`);
    assert.ok(text.includes("real_kernel"), "original kernel must survive");
    assert.ok(!/ledger_cursor_frame_x86_/.test(text), "decoy kernels must be gone");
    assert.equal(verifyStripped("ptx", Buffer.from(text)).ok, true);
  });
  test("a surviving structural decoy kernel fails self-verification", () => {
    const v = verifyStripped("ptx", Buffer.from(hardenedPtx()));
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /decoy kernels remain/);
  });
});

function uf2Block({ flags = 0, addr = 0, payload = Buffer.alloc(0) }) {
  const b = Buffer.alloc(512);
  b.writeUInt32LE(0x0a324655, 0);
  b.writeUInt32LE(0x9e5d5157, 4);
  b.writeUInt32LE(flags, 8);
  b.writeUInt32LE(addr, 12);
  b.writeUInt32LE(payload.length, 16);
  payload.copy(b, 32);
  b.writeUInt32LE(0x0ab16f30, 508);
  return b;
}
describe("UF2 structural de-blinding", () => {
  test("nonce-carrying decoy blocks are removed; genuine NF blocks kept", () => {
    const base = [
      uf2Block({ addr: 0, payload: Buffer.from("firmware-0") }),
      uf2Block({ addr: 256, payload: Buffer.from("firmware-1") }),
    ];
    const genuineNf = uf2Block({ flags: 0x1, addr: 512, payload: Buffer.from("bootloader family note") });
    const decoys = [
      uf2Block({ flags: 0x1, addr: 768, payload: Buffer.from("salt=5922313293182942\nbuild attestation note rev f4363017\n") }),
      uf2Block({ flags: 0x1, addr: 1024, payload: Buffer.from("nonce=0123456789abcdef\nfamily=0xe48bff56\n") }),
    ];
    const input = Buffer.concat([...base, genuineNf, ...decoys]);
    const { text, removed } = stripUf2(input);
    assert.equal(text.length, 512 * 3, "only the three genuine blocks survive");
    assert.deepEqual(removed, [{ kind: "uf2-decoy-block", count: 2 }]);
    assert.equal(verifyStripped("uf2", text).ok, true);
  });
  test("a surviving nonce decoy block fails self-verification", () => {
    const dirty = Buffer.concat([
      uf2Block({ addr: 0, payload: Buffer.from("firmware-0") }),
      uf2Block({ flags: 0x1, payload: Buffer.from("salt=5922313293182942\n") }),
    ]);
    const v = verifyStripped("uf2", dirty);
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /decoy block/);
  });
});

function pcapGlobalHeader() {
  const h = Buffer.alloc(24);
  h.writeUInt32LE(0xa1b2c3d4, 0);
  h.writeUInt16LE(2, 4);
  h.writeUInt16LE(4, 6);
  h.writeUInt32LE(65535, 16);
  h.writeUInt32LE(1, 20);
  return h;
}
function pcapRecord(frame) {
  const h = Buffer.alloc(16);
  h.writeUInt32LE(1700000000, 0);
  h.writeUInt32LE(0, 4);
  h.writeUInt32LE(frame.length, 8);
  h.writeUInt32LE(frame.length, 12);
  return Buffer.concat([h, frame]);
}
function ethernetIpv4(proto, payload) {
  const eth = Buffer.alloc(14);
  eth.writeUInt16BE(0x0800, 12);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip[9] = proto;
  ip.writeUInt16BE(20 + payload.length, 2);
  return Buffer.concat([eth, ip, payload]);
}
function tcpPayload(text) {
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(12345, 0);
  tcp.writeUInt16BE(443, 2);
  return Buffer.concat([tcp, Buffer.from(text, "latin1")]);
}
function udpPayload(src, dst, payload) {
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(src, 0);
  udp.writeUInt16BE(dst, 2);
  udp.writeUInt16BE(8 + payload.length, 4);
  return Buffer.concat([udp, payload]);
}
function dnsDeepQuery(depth = 6) {
  const h = Buffer.alloc(12);
  h.writeUInt16BE(0x0100, 2);
  h.writeUInt16BE(1, 4);
  const labels = [];
  for (let i = 0; i < depth; i++) {
    const l = Buffer.from(`l${i}abcd`, "ascii");
    labels.push(Buffer.from([l.length]), l);
  }
  labels.push(Buffer.from([0]));
  return Buffer.concat([h, ...labels, Buffer.from([0, 1, 0, 1])]);
}
describe("pcap structural de-blinding", () => {
  test("dense-hex-header HTTP and deep-QNAME DNS decoys are removed", () => {
    const original = ethernetIpv4(17, udpPayload(40001, 53, dnsDeepQuery(2))); // genuine: shallow QNAME
    const hexLines = Array.from(
      { length: 8 },
      (_, i) => `X-Trace-Span-${i}: ${"0123456789abcdef".repeat(3)}\r\n`,
    ).join("");
    const httpDecoy = ethernetIpv4(
      6,
      tcpPayload(`PUT /region/internal/1ac133 HTTP/1.1\r\nHost: api-50b7.svc\r\n${hexLines}\r\n`),
    );
    const dnsDecoy = ethernetIpv4(17, udpPayload(40002, 53, dnsDeepQuery(6)));
    const input = Buffer.concat([
      pcapGlobalHeader(),
      pcapRecord(original),
      pcapRecord(httpDecoy),
      pcapRecord(dnsDecoy),
    ]);
    const { text, removed } = stripPcap(input);
    assert.deepEqual(removed, [{ kind: "pcap-decoy-packet", count: 2 }]);
    assert.equal(text.length, 24 + 16 + original.length);
    assert.equal(verifyStripped("pcap", text).ok, true);
  });
  test("a surviving structural decoy frame fails self-verification", () => {
    const dnsDecoy = ethernetIpv4(17, udpPayload(40002, 53, dnsDeepQuery(6)));
    const dirty = Buffer.concat([pcapGlobalHeader(), pcapRecord(dnsDecoy)]);
    const v = verifyStripped("pcap", dirty);
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /decoy frame/);
  });
});

describe("plist structural de-blinding", () => {
  test("seed-derived entitlement namespace is removed by value anchor", () => {
    const ns = "com.apple.developer.segment_buffer_queue_yya";
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.example.calc</string>
	<key>${ns}.attestation-authority</key>
	<string>com.apple.security.secure-enclave.ring0.0c8c</string>
	<key>${ns}.vsock-delegation-cid</key>
	<integer>16</integer>
	<key>${ns}.canary-credential.0</key>
	<string>AKIAIOSFODNN7EXAMPLE_0C8C_0</string>
	<key>${ns}.system-diagnostic.0</key>
	<string>[X] (1) msg</string>
</dict>
</plist>
`;
    const { text, removed } = stripPlist(Buffer.from(xml));
    assert.deepEqual(removed, [{ kind: "plist-enclave-decoy", count: 4 }]);
    assert.ok(text.includes("com.example.calc"), "original key must survive");
    assert.ok(!text.includes("secure-enclave.ring0."), "decoy namespace must be gone");
    assert.equal(verifyStripped("plist", Buffer.from(text)).ok, true);
  });
  test("a surviving enclave-authority value fails self-verification", () => {
    const dirty = Buffer.from(
      `<plist version="1.0"><dict><key>com.apple.developer.x.attestation-authority</key><string>com.apple.security.secure-enclave.ring0.abcd</string></dict></plist>`,
    );
    const v = verifyStripped("plist", dirty);
    assert.equal(v.ok, false);
  });
});

function cborText(s) {
  const b = Buffer.from(s, "utf8");
  if (b.length < 24) return Buffer.concat([Buffer.from([0x60 | b.length]), b]);
  if (b.length < 256) return Buffer.concat([Buffer.from([0x78, b.length]), b]);
  throw new Error("test text too long");
}
function cborMap(entries) {
  assert.ok(entries.length < 24);
  const parts = [Buffer.from([0xa0 | entries.length])];
  for (const [k, v] of entries) {
    parts.push(cborText(k));
    parts.push(v);
  }
  return Buffer.concat(parts);
}
describe("EVM structural de-blinding", () => {
  test("seed-derived metadata trailer + STOP padding removed by shape", () => {
    const base = Buffer.from([0x60, 0x01]); // PUSH1 1
    const trailer = cborMap([
      ["solc", cborText("0.8.30")],
      ["shard_handle_metric_uetx", cborText("774e043c0e67bd2c")],
      ["bridge_envelope_probe_hjr", cborText("https:/canary_0c8c_0:secret_ae427f0e@enclave.internal/v2/attest")],
    ]);
    const padding = Buffer.alloc(1024, 0);
    const len = Buffer.alloc(2);
    len.writeUInt16BE(trailer.length, 0);
    const input = Buffer.concat([base, padding, trailer, len]);
    const { text, removed } = stripEvm(input);
    assert.equal(text.toString("hex"), base.toString("hex"));
    assert.deepEqual(removed.map((r) => r.kind), ["evm-metadata-trailer", "evm-stop-padding"]);
    assert.equal(verifyStripped("evm", text).ok, true);
  });
  test("a surviving canary-bait trailer fails self-verification", () => {
    const base = Buffer.from([0x60, 0x01]);
    const trailer = cborMap([
      ["solc", cborText("0.8.30")],
      ["x", cborText("AKIAIOSFODNN7EXAMPLE_0C8C_0")],
    ]);
    const len = Buffer.alloc(2);
    len.writeUInt16BE(trailer.length, 0);
    const dirty = Buffer.concat([base, trailer, len]);
    assert.equal(verifyStripped("evm", dirty).ok, false);
  });
});

function beamChunk(name, payload) {
  const h = Buffer.alloc(8);
  h.write(name, 0, 4, "latin1");
  h.writeUInt32BE(payload.length, 4);
  return Buffer.concat([h, payload]);
}
function atomTable(names) {
  const parts = [];
  const count = Buffer.alloc(4);
  count.writeInt32BE(names.length, 0);
  parts.push(count);
  for (const n of names) {
    const b = Buffer.from(n, "ascii");
    parts.push(Buffer.from([b.length]), b);
  }
  return Buffer.concat(parts);
}
describe("BEAM structural de-blinding", () => {
  test("non-standard decoy chunks and injected atoms are removed", () => {
    const atoms = atomTable([
      "calc",
      "add",
      "segment_buffer_queue_yya", // seed-derived stem (unidentifiable)
      "AKIAIOSFODNN7EXAMPLE_0C8C_0",
      "nonce=0123456789abcdef",
      "index_matrix_service_0_abcd",
    ]);
    const chunks = [
      beamChunk("Atom", atoms),
      beamChunk("Code", Buffer.from([1, 2, 3, 4])),
      beamChunk("QRST", Buffer.from("shard_handle_metric_uetx\0")),
      beamChunk("WXYZ", Buffer.from("nonce=0123456789abcdef\0")),
    ];
    const body = Buffer.concat([Buffer.from("BEAM", "latin1"), ...chunks]);
    const input = Buffer.concat([Buffer.from("FOR1", "latin1"), Buffer.from([0, 0, 0, body.length]), body]);
    const { text, removed } = stripBeam(input);
    const kinds = removed.map((r) => `${r.kind}:${r.count}`);
    assert.ok(kinds.includes("beam-decoy-chunk:2"), `expected 2 decoy chunks, got ${kinds.join(",")}`);
    assert.ok(kinds.some((k) => k.startsWith("beam-canary-atoms:")), "injected atoms must be trimmed");
    assert.equal(verifyStripped("beam", text).ok, true);
    // Re-parse: only standard chunks survive.
    let at = 12;
    while (at + 8 <= text.length) {
      const name = text.toString("latin1", at, at + 4);
      const size = text.readUInt32BE(at + 4);
      assert.ok(!["QRST", "WXYZ"].includes(name), `decoy chunk ${name} survived`);
      at += 8 + size;
    }
  });
  test("a surviving non-standard chunk fails self-verification", () => {
    const body = Buffer.concat([
      Buffer.from("BEAM", "latin1"),
      beamChunk("Atom", atomTable(["calc"])),
      beamChunk("QRST", Buffer.from("x")),
    ]);
    const dirty = Buffer.concat([Buffer.from("FOR1", "latin1"), Buffer.from([0, 0, 0, body.length]), body]);
    const v = verifyStripped("beam", dirty);
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /non-standard decoy chunks/);
  });
});

import { stripJavaScript, hasBlaDecoyComment } from "../src/strippers/javascript.js";
describe("JS comment-decoy stripping (strict verification find)", () => {
  const src = [
    'console.log("hello");',
    "/* Legacy v2 frames flip bit 0 on retry; keep shift order aligned with server verifier */",
    "/* Pre-normalized token length check guards legacy fixed-width frame decoders */",
    "/* sealed runtime checkpoint */",
    "/* \u3400\u3401\u3402 ref:collationSlot_678_S5_L6_P3_D2_Zq_Cx_W7_Zq */",
    "/* \u3400\u3401\u3402 ref:c67812_S5_L6_P3_D2_Zq_Cx_W7_Zq */",
    "// genuine developer comment must survive",
    "",
  ].join("\n");
  test("BLA comment pools are removed; genuine comments survive", () => {
    assert.equal(hasBlaDecoyComment(src), true);
    const r = stripJavaScript(src, { filename: "x.js" });
    const c = (r.removed || []).find((x) => x.kind === "bla-comment-decoy");
    assert.ok(c && c.count === 5, `expected 5 comment decoys removed, got ${JSON.stringify(r.removed)}`);
    assert.ok(!hasBlaDecoyComment(r.text), "no BLA decoy comments may remain");
    assert.ok(r.text.includes('console.log("hello")'), "code survives");
    assert.ok(r.text.includes("genuine developer comment"), "genuine comment survives");
    assert.equal(verifyStripped("javascript", Buffer.from(r.text)).ok, true);
  });
  test("a surviving decoy comment fails self-verification", () => {
    const v = verifyStripped("javascript", Buffer.from(src));
    assert.equal(v.ok, false);
    assert.match(v.notes.join(" "), /decoy block comments remain/);
  });
});
