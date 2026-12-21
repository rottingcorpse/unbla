/**
 * unbla — ZIP/APK archive-shield stripper unit tests (synthetic inputs).
 *
 * End-to-end verification against real BLA-hardened artifacts lives in
 * harness/run-harness.mjs and harness/roundtrip.mjs; these tests pin the
 * contract: decoy entries excised only under the attestation anchor, member
 * trailers reversed byte-exactly, the developer's own entries never touched,
 * and honest copy-through residuals outside the admitted subset.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { stripArchive, parseZipArchive, recognizeDecoys, reverseMemberHardening } from "../src/strippers/archive.js";
import { verifyStripped } from "../src/strippers/verify.js";
import { writeZipArchive, parseZipFiles } from "../harness/zip-lib.mjs";

// --- synthetic DEX helpers (mirrors test/dex.test.js — independent of BLA) ---

function adler32(bytes) {
  let a = 1;
  let b = 0;
  for (const x of bytes) {
    a = (a + x) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}
function recomputeChecksums(b) {
  const digest = createHash("sha1").update(b.subarray(32)).digest();
  digest.copy(b, 12);
  b.writeUInt32LE(adler32(b.subarray(12)), 8);
  return b;
}
function buildDex({ dataLen = 64 } = {}) {
  const HEADER = 112;
  const data = Buffer.alloc(dataLen, 0x41);
  const dataOff = HEADER;
  const mapOff = dataOff + data.length;
  const entries = [
    { type: 0x0000, size: 1, off: 0 },
    { type: 0x1000, size: 1, off: mapOff },
  ];
  const mapBytes = Buffer.alloc(4 + entries.length * 12);
  mapBytes.writeUInt32LE(entries.length, 0);
  entries.forEach((e, i) => {
    const at = 4 + i * 12;
    mapBytes.writeUInt16LE(e.type, at);
    mapBytes.writeUInt32LE(e.size, at + 4);
    mapBytes.writeUInt32LE(e.off, at + 8);
  });
  const total = mapOff + mapBytes.length;
  const b = Buffer.alloc(total);
  Buffer.from("dex\n039\0", "latin1").copy(b, 0);
  b.writeUInt32LE(total, 32);
  b.writeUInt32LE(HEADER, 36);
  b.writeUInt32LE(0x12345678, 40);
  b.writeUInt32LE(mapOff, 52);
  b.writeUInt32LE(data.length, 104);
  b.writeUInt32LE(dataOff, 108);
  data.copy(b, dataOff);
  mapBytes.copy(b, mapOff);
  return recomputeChecksums(b);
}
/** Append a NUL-framed trailer the way BLA's mobile-game shield does. */
function appendTrailer(dex, entries) {
  const trailer = Buffer.from(`\0${entries.join("\0")}\0`, "utf8");
  const out = Buffer.concat([dex, trailer]);
  out.writeUInt32LE(out.length, 32);
  return recomputeChecksums(out);
}
function decoyEntries(n = 8) {
  const entries = [
    "Lcom/enclave/sgx/TeeAttestationBridge;",
    "Lcom/enclave/tpm2/KeyUnsealerStub;",
    "Lcom/enclave/nitro/VsockRing0Transport;",
  ];
  for (let i = 0; i < n; i++) entries.push(`Lcom/enclave/tarpit/EnclaveStateNode_a1b2c3_${i};`);
  return entries;
}

// --- synthetic archive builders ---

const MANIFEST_JSON = (variant) =>
  JSON.stringify({ schema: "bla-archive-enclave-shield/v1", intensity: "bankrupt", variant });

function buildHardenedZip({ withDex = true, withIl2cpp = false } = {}) {
  const files = [
    { name: "main.js", data: Buffer.from('console.log("ok");\n', "utf8"), method: 8 },
    { name: "config/settings.json", data: Buffer.from('{"probe":1}', "utf8"), method: 8 },
  ];
  if (withDex) {
    files.push({ name: "classes.dex", data: appendTrailer(buildDex(), decoyEntries()), method: 8 });
  }
  if (withIl2cpp) {
    const meta = Buffer.alloc(256);
    meta.writeUInt32LE(0xfab11baf, 0);
    meta.writeUInt32LE(29, 4);
    const tarpit = Buffer.from(
      "\0Enclave.Ring0.Tarpit_0_a1b2c3d4:chaff\0Lcom/enclave/tarpit/StateNode;\0",
      "utf8",
    );
    files.push({ name: "global-metadata.dat", data: Buffer.concat([meta, tarpit]), method: 8 });
  }
  // BLA decoy entries (names + shapes from archive.ts)
  files.push({ name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("zip"), "utf8"), method: 8 });
  files.push({ name: "assets/enclave/bla-canary-tokens.txt", data: Buffer.from("tok1\ntok2\n", "utf8"), method: 8 });
  files.push({ name: "enclave/shadow_module_a1b2c3.json", data: Buffer.from('{"decoy":true}', "utf8"), method: 8 });
  files.push({ name: "assets/bla-shield/tee_bridge_stub_deadbe.properties", data: Buffer.from("x=1\n", "utf8"), method: 8 });
  return writeZipArchive(files);
}

// ---------------------------------------------------------------------------
// stripArchive — happy path
// ---------------------------------------------------------------------------

test("stripArchive — decoys excised under anchor, originals byte-identical", () => {
  const hardened = buildHardenedZip({ withDex: true });
  const authored = [
    ["main.js", 'console.log("ok");\n'],
    ["config/settings.json", '{"probe":1}'],
  ];
  const r = stripArchive(hardened);
  assert.notEqual(r.text, undefined, "stripped output produced");
  assert.equal(r.residual, undefined, "no residual");
  assert.equal(r.confidence, "high");
  const kinds = Object.fromEntries(r.removed.map((x) => [x.kind, x.count]));
  assert.equal(kinds["archive-decoy-entries"], 4);
  assert.equal(kinds["dex-member-trailers"], 1);
  const stripped = parseZipArchive(r.text).entries;
  assert.equal(stripped.length, 3, "main.js, settings.json, and classes.dex survive");
  for (const [name, content] of authored) {
    const e = stripped.find((x) => x.name === name);
    assert.ok(e, `${name} survives`);
    assert.equal(e.data.toString("utf8"), content);
  }
  const dexEntry = stripped.find((x) => x.name === "classes.dex");
  assert.ok(dexEntry, "classes.dex member survives");
  const { decoy } = recognizeDecoys(stripped);
  assert.ok(!decoy.some(Boolean), "no decoy traits remain");
});

test("stripArchive — DEX member trailer reversed byte-exactly", () => {
  const dex = buildDex();
  const hardened = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("x"), "utf8"), method: 8 },
    { name: "classes.dex", data: appendTrailer(dex, decoyEntries()), method: 8 },
  ]);
  const r = stripArchive(hardened);
  const entries = parseZipFiles(r.text);
  assert.equal(entries.length, 1);
  assert.ok(entries[0].data.equals(dex), "DEX member restored to authored bytes");
});

test("stripArchive — IL2CPP member trailer truncated back", () => {
  const meta = Buffer.alloc(256);
  meta.writeUInt32LE(0xfab11baf, 0);
  meta.writeUInt32LE(29, 4);
  // Real BLA trailer shape: \0 + literals joined by \0 + \0 (NUL-framed).
  const hardened = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("x"), "utf8"), method: 8 },
    { name: "global-metadata.dat", data: Buffer.concat([meta, Buffer.from("\0Enclave.Ring0.Tarpit_0_a1b2c3d4:chaff\0", "utf8")]), method: 8 },
  ]);
  const r = stripArchive(hardened);
  const entries = parseZipFiles(r.text);
  assert.ok(entries[0].data.equals(meta), "global-metadata.dat restored to authored bytes");
});

test("stripArchive — planted multidex recognized by XREF marker, not by name", () => {
  const xrefDex = Buffer.from("dex\n039\0" + "BLA-DEX-XREF-V1" + "\0".repeat(100), "latin1");
  const hardened = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("x"), "utf8"), method: 8 },
    { name: "classes2.dex", data: xrefDex, method: 8 },
    { name: "notes.txt", data: Buffer.from("keep me", "utf8"), method: 8 },
  ]);
  const r = stripArchive(hardened);
  const names = parseZipFiles(r.text).map((e) => e.name);
  assert.deepEqual(names, ["notes.txt"], "planted xref dex excised, own entry kept");
});

test("stripArchive — developer's own classes.dex never excised", () => {
  const ownDex = buildDex(); // no XREF marker, no trailer
  const hardened = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("x"), "utf8"), method: 8 },
    { name: "classes.dex", data: ownDex, method: 8 },
  ]);
  const r = stripArchive(hardened);
  const entries = parseZipFiles(r.text);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].name, "classes.dex");
  assert.ok(entries[0].data.equals(ownDex), "own dex untouched");
});

// ---------------------------------------------------------------------------
// stripArchive — honest refusal paths
// ---------------------------------------------------------------------------

test("stripArchive — decoy names without anchor: copied through (impersonation guard)", () => {
  const trap = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from('{"not":"bla"}', "utf8"), method: 8 }, // no schema marker
    { name: "assets/enclave/bla-canary-tokens.txt", data: Buffer.from("tok\n", "utf8"), method: 8 },
    { name: "main.js", data: Buffer.from("x", "utf8"), method: 8 },
  ]);
  const r = stripArchive(trap);
  assert.equal(r.text, undefined, "copied through");
  assert.ok(/anchor|impersonation/i.test(r.residual || ""), "honest residual naming the guard");
});

test("stripArchive — non-canonical ZIP copied through", () => {
  const weird = writeZipArchive([{ name: "a.txt", data: Buffer.from("x", "utf8"), flags: 0x08 }]); // data descriptor flag
  const r = stripArchive(weird);
  assert.equal(r.text, undefined);
  assert.ok(/canonical/i.test(r.residual || ""));
});

test("stripArchive — clean archive untouched, no residual noise", () => {
  const clean = writeZipArchive([
    { name: "main.js", data: Buffer.from("x", "utf8"), method: 8 },
    { name: "classes.dex", data: buildDex(), method: 8 },
  ]);
  const r = stripArchive(clean);
  assert.equal(r.text, undefined, "nothing to strip");
  assert.equal(r.residual, undefined);
});

test("stripArchive — stored (method 0) entries survive re-serialization", () => {
  const hardened = writeZipArchive([
    { name: "assets/enclave/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("x"), "utf8"), method: 8 },
    { name: "big.bin", data: Buffer.alloc(4096, 0x5a), method: 0 },
  ]);
  const r = stripArchive(hardened);
  const entries = parseZipFiles(r.text);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].method, 0, "compression method preserved");
  assert.ok(entries[0].data.equals(Buffer.alloc(4096, 0x5a)));
});

// ---------------------------------------------------------------------------
// recognizer + verifier contracts
// ---------------------------------------------------------------------------

test("recognizeDecoys — APK decoy set incl. manifests, JNI .so, mapping", () => {
  const entries = parseZipArchive(
    writeZipArchive([
      { name: "AndroidManifest.xml", data: Buffer.from("<manifest/>", "utf8"), method: 8 }, // developer's own
      { name: "assets/bla-shield/AndroidManifest.xml", data: Buffer.from("<manifest/>", "utf8"), method: 8 },
      { name: "assets/bla-shield/AndroidManifest-decoy.xml", data: Buffer.from("<manifest/>", "utf8"), method: 8 },
      { name: "assets/bla-shield/mapping.txt", data: Buffer.from("m", "utf8"), method: 8 },
      { name: "assets/bla-shield/proguard-mapping.txt", data: Buffer.from("m", "utf8"), method: 8 },
      { name: "lib/arm64-v8a/libbla_enclave_jni.so", data: Buffer.from("so", "utf8"), method: 8 },
      { name: "assets/bla-shield/bla-attestation-manifest.json", data: Buffer.from(MANIFEST_JSON("apk"), "utf8"), method: 8 },
    ]),
  ).entries;
  const { decoy, anchor } = recognizeDecoys(entries);
  assert.ok(anchor, "APK manifest anchor recognized");
  assert.deepEqual(
    entries.filter((_, i) => decoy[i]).map((e) => e.name),
    [
      "assets/bla-shield/AndroidManifest.xml",
      "assets/bla-shield/AndroidManifest-decoy.xml",
      "assets/bla-shield/mapping.txt",
      "assets/bla-shield/proguard-mapping.txt",
      "lib/arm64-v8a/libbla_enclave_jni.so",
      "assets/bla-shield/bla-attestation-manifest.json",
    ],
    "exact decoy set excised, root AndroidManifest.xml preserved",
  );
});

test("reverseMemberHardening — IL2CPP truncation leaving sections past EOF refused", () => {
  // Valid magic, one declared section pair (offset 0x100, size 0x20) that fits
  // the hardened input but would lie past EOF once the trailer is truncated
  // away — BLA's own admission sanity must refuse the truncation.
  const meta = Buffer.alloc(256);
  meta.writeUInt32LE(0xfab11baf, 0);
  meta.writeUInt32LE(29, 4);
  meta.writeUInt32LE(0x100, 8); // section offset
  meta.writeUInt32LE(0x20, 12); // section size
  const withTrailer = Buffer.concat([
    meta,
    Buffer.from("\0Enclave.Ring0.Tarpit_0_a1b2c3d4:chaff\0", "utf8"),
  ]);
  const r = reverseMemberHardening("global-metadata.dat", withTrailer);
  assert.equal(r.kind, undefined);
  assert.ok(/failed revalidation|section extents past EOF/.test(r.residual || ""), "honest residual");
});

test("verifyStripped(zip) — passes stripped output, fails decoy-bearing archive", () => {
  const hardened = buildHardenedZip({});
  const r = stripArchive(hardened);
  assert.equal(verifyStripped("zip", r.text).ok, true);
  assert.equal(verifyStripped("zip", hardened).ok, false);
});