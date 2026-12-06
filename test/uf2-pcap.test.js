/**
 * unbla — UF2 + libpcap stripper tests (Tier-1 additive inversions).
 *
 * Synthetic BLA-style hardening is generated inline (no BLA needed at test
 * time): BLA's shields append marker-carrying decoy structures and preserve
 * the original bytes, so the contract under test is exact byte-identity
 * recovery plus honest bails on anything unexpected.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { stripUf2 } from "../src/strippers/uf2.js";
import { stripPcap } from "../src/strippers/pcap.js";

// ---------------------------------------------------------------------------
// UF2 helpers
// ---------------------------------------------------------------------------

function uf2Block({ flags = 0, payload = Buffer.alloc(0), address = 0, blockNo = 0, numBlocks = 1, family = 0xe48bff56 }) {
  const b = Buffer.alloc(512);
  b.writeUInt32LE(0x0a324655, 0);
  b.writeUInt32LE(0x9e5d5157, 4);
  b.writeUInt32LE(flags, 8);
  b.writeUInt32LE(address, 12);
  b.writeUInt32LE(Math.min(payload.length, 476), 16);
  b.writeUInt32LE(blockNo, 20);
  b.writeUInt32LE(numBlocks, 24);
  b.writeUInt32LE(family, 28);
  payload.copy(b, 32);
  b.writeUInt32LE(0x0ab16f30, 508);
  return b;
}

function cleanUf2(nBlocks = 3) {
  const blocks = [];
  for (let i = 0; i < nBlocks; i++) {
    blocks.push(uf2Block({
      payload: Buffer.from(`unbla probe block ${i}\n`, "utf8"),
      address: i * 256,
      blockNo: i,
      numBlocks: nBlocks,
    }));
  }
  return Buffer.concat(blocks);
}

function uf2Decoy(text) {
  return uf2Block({ flags: 0x1, payload: Buffer.from(`[BLA-UF2-SHIELD]\n${text}\n`, "utf8") });
}

describe("uf2 stripper", () => {
  test("removes appended decoy blocks, restores the clean image byte-exact", () => {
    const clean = cleanUf2(3);
    const hardened = Buffer.concat([
      clean,
      uf2Decoy("family=0xe48bff56"),
      uf2Decoy("comment=0"),
      uf2Decoy("PROTECTED_CANARY_CREDENTIAL=abc"),
    ]);
    const res = stripUf2(hardened);
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean), "stripped image must be byte-identical to clean");
    assert.equal(res.removed[0].kind, "uf2-decoy-block");
    assert.equal(res.removed[0].count, 3);
    assert.match(res.residual, /3 BLA decoy block/);
    assert.equal(res.confidence, "high");
  });

  test("clean image passes through untouched", () => {
    const res = stripUf2(cleanUf2(2));
    assert.equal(res.text, undefined);
    assert.deepEqual(res.removed, []);
  });

  test("genuine not-main-flash blocks WITHOUT the BLA marker are kept", () => {
    const clean = cleanUf2(2);
    const genuine = Buffer.concat([clean, uf2Block({ flags: 0x1, payload: Buffer.from("real bootloader family comment") })]);
    const res = stripUf2(genuine);
    assert.equal(res.text, undefined, "must not touch marker-less not-main-flash blocks");
  });

  test("file-container-flagged decoys are also removed", () => {
    const clean = cleanUf2(1);
    const hardened = Buffer.concat([clean, uf2Block({ flags: 0x1000, payload: Buffer.from("[BLA-UF2-SHIELD]\nx") })]);
    const res = stripUf2(hardened);
    assert.ok(res.text.equals(clean));
  });

  test("non-container input bails with a residual", () => {
    const res = stripUf2(Buffer.from("this is not firmware"));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /copied verbatim/);
  });

  test("trailing partial block bails", () => {
    const bad = Buffer.concat([cleanUf2(1), Buffer.alloc(100)]);
    const res = stripUf2(bad);
    assert.equal(res.text, undefined);
    assert.match(res.residual, /copied verbatim/);
  });

  test("invalid magic mid-stream bails", () => {
    const blocks = [cleanUf2(1)];
    const broken = Buffer.from(blocks[0]);
    broken.writeUInt32LE(0xdeadbeef, 0); // corrupt first block magic
    const res = stripUf2(Buffer.concat([broken, uf2Decoy("x")]));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /invalid UF2 block magic/);
  });

  test("all-decoy image bails rather than emitting an empty firmware", () => {
    const res = stripUf2(Buffer.concat([uf2Decoy("a"), uf2Decoy("b")]));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /only of 2 BLA decoy block/);
  });
});

// ---------------------------------------------------------------------------
// pcap helpers
// ---------------------------------------------------------------------------

function pcapGlobal({ littleEndian = true, linkType = 1, snaplen = 65535 } = {}) {
  const g = Buffer.alloc(24);
  if (littleEndian) {
    g.writeUInt32LE(0xa1b2c3d4, 0);
    g.writeUInt16LE(2, 4);
    g.writeUInt16LE(4, 6);
    g.writeUInt32LE(snaplen, 16);
    g.writeUInt32LE(linkType, 20);
  } else {
    g.writeUInt32BE(0xa1b2c3d4, 0);
    g.writeUInt16BE(2, 4);
    g.writeUInt16BE(4, 6);
    g.writeUInt32BE(snaplen, 16);
    g.writeUInt32BE(linkType, 20);
  }
  return g;
}

function pcapRecord(frame, { littleEndian = true, ts = 1700000000 } = {}) {
  const h = Buffer.alloc(16);
  if (littleEndian) {
    h.writeUInt32LE(ts, 0);
    h.writeUInt32LE(frame.length, 8);
    h.writeUInt32LE(frame.length, 12);
  } else {
    h.writeUInt32BE(ts, 0);
    h.writeUInt32BE(frame.length, 8);
    h.writeUInt32BE(frame.length, 12);
  }
  return Buffer.concat([h, frame]);
}

function benignFrame(text) {
  // 42-byte Ethernet+IPv4+UDP stub header + payload — enough framing for the
  // stripper; not a dissectable frame, which is fine for removal tests.
  return Buffer.concat([Buffer.alloc(42), Buffer.from(text, "utf8")]);
}

function cleanPcap({ littleEndian = true } = {}) {
  return Buffer.concat([
    pcapGlobal({ littleEndian }),
    pcapRecord(benignFrame("GET /probe HTTP/1.1"), { littleEndian }),
    pcapRecord(benignFrame("dns query payload"), { littleEndian }),
  ]);
}

function floodFrame() {
  // Mirrors BLA's answer-flood shape: Ethernet/IPv4/UDP:53, DNS response
  // 0x8180, qdcount 1, >=1000 answers, first answer via pointer to question.
  const labels = ["enclave", "license", "attest", "sync"].map((p) => `${p}-${"a".repeat(62 - p.length - 1)}`);
  const nameParts = [];
  for (const l of labels) nameParts.push(Buffer.from([l.length]), Buffer.from(l, "ascii"));
  nameParts.push(Buffer.from([0]));
  const question = Buffer.concat([...nameParts, Buffer.from([0x00, 0x01, 0x00, 0x01])]);
  const answers = 1000;
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(0x1234, 0);
  hdr.writeUInt16BE(0x8180, 2);
  hdr.writeUInt16BE(1, 4);
  hdr.writeUInt16BE(answers, 6);
  const recs = [];
  for (let i = 0; i < answers; i++) {
    const r = Buffer.alloc(16);
    r.writeUInt16BE(0xc00c, 0);
    r.writeUInt16BE(1, 2);
    r.writeUInt16BE(1, 4);
    r.writeUInt32BE(300, 6);
    r.writeUInt16BE(4, 10);
    r.writeUInt32BE(0x0a000000 + i, 12);
    recs.push(r);
  }
  const dnsMsg = Buffer.concat([hdr, question, ...recs]);
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(53, 0);
  udp.writeUInt16BE(40000, 2);
  udp.writeUInt16BE(8 + dnsMsg.length, 4);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(20 + 8 + dnsMsg.length, 2);
  ip[8] = 64;
  ip[9] = 17;
  const eth = Buffer.alloc(14);
  eth.writeUInt16BE(0x0800, 12);
  return Buffer.concat([eth, ip, udp, dnsMsg]);
}

describe("pcap stripper", () => {
  test("removes marker-carrying decoy packets, restores the clean capture byte-exact", () => {
    const clean = cleanPcap();
    const hardened = Buffer.concat([
      clean,
      pcapRecord(benignFrame("User-Agent: BLA-PCAP-Shield/1.0\r\n[BLA-PCAP-SHIELD] canary=abc\r\n")),
      pcapRecord(benignFrame("[BLA-PCAP-SHIELD]\nPROTECTED_CANARY_CREDENTIAL=x\n")),
    ]);
    const res = stripPcap(hardened);
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean), "stripped capture must be byte-identical to clean");
    assert.equal(res.removed[0].kind, "pcap-decoy-packet");
    assert.equal(res.removed[0].count, 2);
    assert.equal(res.confidence, "high");
  });

  test("removes bankrupt answer-flood packets (no marker needed)", () => {
    const clean = cleanPcap();
    const hardened = Buffer.concat([clean, pcapRecord(floodFrame())]);
    const res = stripPcap(hardened);
    assert.ok(res.text.equals(clean));
    assert.ok(res.removed.some((r) => r.kind === "pcap-answer-flood-packet" && r.count === 1));
  });

  test("clean capture passes through untouched", () => {
    const res = stripPcap(cleanPcap());
    assert.equal(res.text, undefined);
    assert.deepEqual(res.removed, []);
  });

  test("big-endian captures are supported", () => {
    const clean = cleanPcap({ littleEndian: false });
    const hardened = Buffer.concat([
      clean,
      pcapRecord(benignFrame("[BLA-PCAP-SHIELD] canary=be"), { littleEndian: false }),
    ]);
    const res = stripPcap(hardened);
    assert.ok(res.text.equals(clean), "BE capture must strip byte-exact");
  });

  test("non-capture input bails with a residual", () => {
    const res = stripPcap(Buffer.from("garbage"));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /copied verbatim/);
  });

  test("pcapng bails with an out-of-scope note", () => {
    const g = Buffer.alloc(32);
    g.writeUInt32LE(0x0a0d0d0a, 0);
    const res = stripPcap(g);
    assert.equal(res.text, undefined);
    assert.match(res.residual, /pcapng/);
  });

  test("truncated record table bails", () => {
    const bad = Buffer.concat([cleanPcap(), Buffer.from([1, 2, 3])]);
    const res = stripPcap(bad);
    assert.equal(res.text, undefined);
    assert.match(res.residual, /damaged or truncated/);
  });

  test("record with incl_len past EOF bails", () => {
    const g = pcapGlobal();
    const h = Buffer.alloc(16);
    h.writeUInt32LE(999999, 8); // incl_len far past EOF
    const res = stripPcap(Buffer.concat([g, h, Buffer.from("x")]));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /damaged or truncated/);
  });

  test("all-decoy capture bails rather than emitting an empty capture", () => {
    const res = stripPcap(Buffer.concat([
      pcapGlobal(),
      pcapRecord(benignFrame("[BLA-PCAP-SHIELD] a")),
      pcapRecord(benignFrame("[BLA-PCAP-SHIELD] b")),
    ]));
    assert.equal(res.text, undefined);
    assert.match(res.residual, /only of 2 BLA decoy packet/);
  });

  // BLA 3.8.1 made the pcap shield honest about what it does not touch:
  // `protectPcapCaptureBuffer` returns `applied:false` with a `skipReason`
  // when the link type is not Ethernet or the snaplen is 0, and the protector
  // reports that as a skip instead of a patched section. Those captures come
  // back byte-exact, so unbla must leave them byte-exact too — and must not
  // delete a flood-shaped frame that BLA could never have planted there.
  test("non-Ethernet capture (BLA passes it through) strips byte-identically", () => {
    // Linux SLL (linktype 113): BLA's record framing is Ethernet-specific.
    const sll = Buffer.concat([
      pcapGlobal({ linkType: 113 }),
      pcapRecord(Buffer.concat([Buffer.alloc(16), Buffer.from("sll probe payload")])),
      pcapRecord(benignFrame("dns query payload")),
    ]);
    const res = stripPcap(sll);
    assert.equal(res.text, undefined, "BLA leaves this shape byte-exact — unbla must not rewrite it");
    assert.deepEqual(res.removed, []);
  });

  test("zero-snaplen capture (BLA passes it through) strips byte-identically", () => {
    const cap = Buffer.concat([
      pcapGlobal({ snaplen: 0 }),
      pcapRecord(benignFrame("GET /probe HTTP/1.1")),
    ]);
    const res = stripPcap(cap);
    assert.equal(res.text, undefined);
    assert.deepEqual(res.removed, []);
  });

  test("answer-flood frame on a non-Ethernet capture is kept, not deleted", () => {
    // Same DNS answer-flood shape BLA plants, but riding an SLL capture where
    // BLA's shield never writes. Deleting it would destroy genuine traffic.
    const sllCap = Buffer.concat([
      pcapGlobal({ linkType: 113 }),
      pcapRecord(Buffer.concat([Buffer.alloc(16), floodFrame()])),
    ]);
    const res = stripPcap(sllCap);
    assert.equal(res.text, undefined, "a flood frame outside Ethernet is not a BLA decoy here");
    assert.ok(!res.removed.some((r) => r.kind === "pcap-answer-flood-packet"));
  });

  test("interleaved decoys do not disturb original record order", () => {
    const clean = cleanPcap();
    // decoy between the two original records
    const hardened = Buffer.concat([
      pcapGlobal(),
      pcapRecord(benignFrame("GET /probe HTTP/1.1")),
      pcapRecord(benignFrame("[BLA-PCAP-SHIELD] inserted")),
      pcapRecord(benignFrame("dns query payload")),
    ]);
    const res = stripPcap(hardened);
    assert.ok(res.text.equals(clean), "original records must survive in order");
  });
});
