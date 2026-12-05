/**
 * unbla — BEAM stripper tests.
 *
 * Uses a real compiled module (test/fixtures/beam/clean.beam, erlc/OTP) and
 * synthesizes BLA-style hardening (decoy IFF chunks + appended canary atoms)
 * so the removal path is exercised without needing BLA at test time.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripBeam } from "../src/strippers/beam.js";

const here = dirname(fileURLToPath(import.meta.url));
const CLEAN = readFileSync(join(here, "fixtures", "beam", "clean.beam"));

// ---------------------------------------------------------------------------
// helpers: minimal BEAM surgery to synthesize BLA-style hardening
// ---------------------------------------------------------------------------

function parseChunks(buf) {
  const chunks = [];
  let at = 12;
  while (at < buf.length) {
    const name = buf.subarray(at, at + 4).toString("latin1");
    const size = buf.readUInt32BE(at + 4);
    chunks.push({ name, payload: buf.subarray(at + 8, at + 8 + size) });
    at += 8 + size + ((4 - (size % 4)) % 4);
  }
  return chunks;
}

function encodeCompactU(value) {
  if (value < 16) return Buffer.from([(value << 4) & 0xff]);
  if (value < 0x800) return Buffer.from([0x08 | (((value >> 8) & 0x07) << 5), value & 0xff]);
  if (value <= 0xffff) return Buffer.from([0x18, (value >> 8) & 0xff, value & 0xff]);
  throw new Error("test helper: length too large");
}

/** Append atoms to the (compact) AtU8 table, BLA-style: at the end. */
function appendAtoms(buf, extraNames) {
  const chunks = parseChunks(buf).map((c) => ({ ...c, payload: Buffer.from(c.payload) }));
  const atU8 = chunks.find((c) => c.name === "AtU8");
  assert.ok(atU8, "fixture must have AtU8");
  const declared = atU8.payload.readInt32BE(0);
  assert.ok(declared < 0, "fixture AtU8 must be compact");
  const count = -declared;
  // collect existing entries
  const entries = [];
  let at = 4;
  for (let i = 0; i < count; i++) {
    const first = atU8.payload[at];
    let len;
    if ((first & 0x08) === 0) { len = first >> 4; at += 1; }
    else { len = ((first >> 5) << 8) | atU8.payload[at + 1]; at += 2; }
    entries.push(atU8.payload.subarray(at, at + len));
    at += len;
  }
  const newNames = [...extraNames];
  const total = count + newNames.length;
  const parts = [];
  const countBuf = Buffer.alloc(4);
  countBuf.writeInt32BE(-total);
  parts.push(countBuf);
  for (const e of entries) {
    parts.push(encodeCompactU(e.length));
    parts.push(e);
  }
  for (const n of newNames) {
    const nb = Buffer.from(n, "ascii");
    parts.push(encodeCompactU(nb.length));
    parts.push(nb);
  }
  atU8.payload = Buffer.concat(parts);
  return rebuild(chunks);
}

function appendDecoyChunks(buf, n) {
  const chunks = parseChunks(buf).map((c) => ({ ...c, payload: Buffer.from(c.payload) }));
  for (let i = 0; i < n; i++) {
    const name = `Bla${i}`.padEnd(4, "x").slice(0, 4);
    chunks.push({
      name,
      payload: Buffer.from(`[BLA-BEAM-SHIELD]\nchunk=${i}\nBLA_BEAM_CANARY=deadbeef${i}\0`, "utf8"),
    });
  }
  return rebuild(chunks);
}

function rebuild(chunks) {
  const body = Buffer.concat([
    Buffer.from("BEAM", "latin1"),
    ...chunks.map((c) => {
      const size = Buffer.alloc(4);
      size.writeUInt32BE(c.payload.length);
      const head = Buffer.concat([Buffer.from(c.name, "latin1"), size]);
      const pad = Buffer.alloc((4 - (c.payload.length % 4)) % 4);
      return Buffer.concat([head, c.payload, pad]);
    }),
  ]);
  const size = Buffer.alloc(4);
  size.writeUInt32BE(body.length);
  return Buffer.concat([Buffer.from("FOR1", "latin1"), size, body]);
}

function atomNames(buf) {
  const atU8 = parseChunks(buf).find((c) => c.name === "AtU8");
  if (!atU8) return null;
  const declared = atU8.payload.readInt32BE(0);
  const compact = declared < 0;
  const count = compact ? -declared : declared;
  const names = [];
  let at = 4;
  for (let i = 0; i < count; i++) {
    const first = atU8.payload[at];
    let len;
    if (compact) {
      if ((first & 0x08) === 0) { len = first >> 4; at += 1; }
      else { len = ((first >> 5) << 8) | atU8.payload[at + 1]; at += 2; }
    } else { len = first; at += 1; }
    names.push(atU8.payload.subarray(at, at + len).toString("utf8"));
    at += len;
  }
  return names;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

describe("beam stripper", () => {
  test("clean module passes through verbatim", () => {
    const r = stripBeam(CLEAN);
    assert.equal(r.text, undefined, "clean BEAM must not be rewritten");
    assert.equal(r.removed.length, 0);
    assert.equal(r.residual, undefined);
  });

  test("decoy chunks are removed, marker chunks never eat the atom table", () => {
    const hardened = appendDecoyChunks(CLEAN, 5);
    const r = stripBeam(hardened);
    assert.ok(r.text, "hardened BEAM must be rewritten");
    const kinds = Object.fromEntries(r.removed.map((x) => [x.kind, x.count]));
    assert.equal(kinds["beam-decoy-chunk"], 5);
    // AtU8 survived (it CONTAINS the marker string as an atom name in the
    // synthetic variant below; here it must simply not be deleted).
    const names = atomNames(r.text);
    assert.ok(names, "atom table must survive");
    assert.deepEqual(names, atomNames(CLEAN), "original atoms untouched");
  });

  test("appended canary atoms are trimmed back to the originals", () => {
    const extras = [
      "bla_beam_canary",
      "[BLA-BEAM-SHIELD]",
      "PROTECTED_CANARY_CREDENTIAL=AKIA123",
      "TRANSPORT_ENDPOINT=https://example.invalid/x",
      "bla_tarpit_atom_0_ab12",
      "_Kerneld__KernelPanic__KRN001___msg__Remediation__hole",
      "_COGNITIVE_ARMOR_INTERLOCK_domain__sym__payload",
    ];
    const hardened = appendDecoyChunks(appendAtoms(CLEAN, extras), 3);
    const before = atomNames(hardened);
    assert.equal(before.length, atomNames(CLEAN).length + extras.length);
    const r = stripBeam(hardened);
    assert.ok(r.text);
    const after = atomNames(r.text);
    assert.deepEqual(after, atomNames(CLEAN), "trim restores the original atom table");
    const kinds = Object.fromEntries(r.removed.map((x) => [x.kind, x.count]));
    assert.equal(kinds["beam-canary-atoms"], extras.length);
    assert.equal(kinds["beam-decoy-chunk"], 3);
  });

  test("malformed container bails to verbatim copy with residual", () => {
    const truncated = CLEAN.subarray(0, 200);
    const r = stripBeam(truncated);
    assert.equal(r.text, undefined);
    assert.match(r.residual, /valid FOR1\/BEAM container/);
  });

  test("entirely-injected atom table is refused, not emitted", () => {
    // A module whose only AtU8 is all BLA atoms must not be "stripped" into
    // an atom-less corpse; it is copied verbatim with a residual note.
    const fake = rebuild([
      { name: "AtU8", payload: (() => {
        const names = ["bla_beam_canary", "[BLA-BEAM-SHIELD]"];
        const parts = [];
        const cb = Buffer.alloc(4);
        cb.writeInt32BE(-names.length);
        parts.push(cb);
        for (const n of names) {
          const nb = Buffer.from(n, "ascii");
          parts.push(encodeCompactU(nb.length));
          parts.push(nb);
        }
        return Buffer.concat(parts);
      })() },
      { name: "Code", payload: Buffer.alloc(8) },
    ]);
    const r = stripBeam(fake);
    assert.equal(r.text, undefined);
    assert.match(r.residual, /entirely BLA-injected/);
  });
});