/**
 * unbla — WASM stripper tests (Tier 4: XOR-mask sidecar entitlement packs).
 *
 * Synthetic packs are generated inline via buildTestWasmWithXorMaskPack — a
 * ground-truth mirror of BLA's buildTestWasmWithXorMaskSidecar (lint test
 * parameters). The contract under test: keyless recovery of the payload,
 * data-section bytes left byte-exact, and no claims on shapes that are not
 * packs (masked-only round-7 style, small-integer tables).
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { stripWasm, recoverXorMaskedPacks, buildTestWasmWithXorMaskPack } from "../src/strippers/wasm.js";

describe("wasm — XOR-mask sidecar entitlement packs (Tier 4)", () => {
  test("recovers a BLA-shaped pack without a key", () => {
    const t = buildTestWasmWithXorMaskPack({});
    const hits = recoverXorMaskedPacks(t.bytes);
    assert.equal(hits.length, 1);
    const h = hits[0];
    assert.equal(h.memOff, 0);
    assert.equal(h.blobLen, 57);
    assert.equal(h.rounds, 40);
    assert.equal(h.clen, 31);
    assert.equal(h.salt, -1378167267);
    assert.deepEqual(h.words, [1041213620, -2107783877, -126968763, -156377045]);
    assert.ok(h.cipher.equals(t.cipher), "recovered cipher must match the packed bytes");
  });

  test("strip reports the recovery and leaves the data section byte-exact", () => {
    const t = buildTestWasmWithXorMaskPack({});
    const res = stripWasm(t.bytes);
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(t.bytes), "no BLA layers → bytes must be unchanged");
    assert.ok(res.residual, "recovery must be reported");
    assert.match(res.residual, /recovered 57-byte XOR-masked entitlement pack/);
    assert.match(res.residual, /salt=-1378167267/);
    assert.match(res.residual, /rounds=40/);
    assert.match(res.residual, new RegExp(`cipher=${t.cipher.toString("hex")}`));
  });

  test("pack survives BLA custom sections; strip drops them, behaviour intact", async () => {
    const t = buildTestWasmWithXorMaskPack({});
    // Append a BLA-style chaff custom section (name prefix + payload marker).
    const name = Buffer.from("pkg.manifest.a47d", "utf8");
    const data = Buffer.from("bla-wasm-enclave-shield chaff", "utf8");
    const body = Buffer.concat([Buffer.from([name.length]), name, data]);
    const custom = Buffer.concat([Buffer.from([0, body.length]), body]);
    const hardened = Buffer.concat([t.bytes, custom]);

    const res = stripWasm(hardened);
    assert.ok(res.text);
    assert.ok(!res.text.includes(Buffer.from("bla-wasm-enclave-shield")), "chaff must be dropped");
    assert.deepEqual(
      res.removed.find((r) => r.kind === "bla-custom-section"),
      { kind: "bla-custom-section", count: 1 },
    );
    const hits = recoverXorMaskedPacks(res.text);
    assert.equal(hits.length, 1, "pack must survive stripping");
    const { instance } = await WebAssembly.instantiate(res.text);
    assert.equal(instance.exports.ping(), 42, "behaviour must be preserved");
  });

  test("masked-only pack (round-7 key-dependent style) is not claimed", () => {
    const t = buildTestWasmWithXorMaskPack({ omitMaskSidecar: true });
    assert.deepEqual(recoverXorMaskedPacks(t.bytes), []);
    const res = stripWasm(t.bytes);
    assert.ok(!res.residual || !/recovered/.test(res.residual), "no recovery claim without a mask");
  });

  test("zero region beside a small-integer table is not a pack", () => {
    // BLA lint's own false-positive case: stock Go/Rust LE u32 tables. With
    // zeros in front, the layout holds by construction — only the entropy
    // bars tell it apart.
    const table = Buffer.alloc(32);
    [0x11, 40, 0x33, 0x44, 0x55, 0x66, 57, 0x77].forEach((v, i) => table.writeUInt32LE(v, i * 4));
    const payload = Buffer.concat([Buffer.alloc(26 + 57), table]);
    const t = buildTestWasmWithXorMaskPack({ dataPayload: payload });
    assert.deepEqual(recoverXorMaskedPacks(t.bytes), []);
  });

  test("non-WASM input is not scanned", () => {
    assert.deepEqual(recoverXorMaskedPacks(Buffer.from("not a wasm image at all")), []);
  });
});
