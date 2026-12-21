/**
 * unbla — IL2CPP metadata trailer stripper tests.
 *
 * Grounded in real BLA output: the il2cpp-probe fixture family is generated
 * by a real `bla harden` run (harness/gen-fixtures.mjs). Synthetic refusal
 * cases are hand-built to the same container contract (layout verified
 * against BLA's protectIl2cppMetadataBuffer admission rules in
 * src/shields/formats/mobile-game.ts) and must never be stripped — the
 * stripper's contract is "never corrupts a working binary".
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import * as fsMod from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripIl2cppTrailer } from "../src/strippers/il2cpp.js";
import { scanFile } from "../src/detect.js";

const { existsSync, readFileSync } = fsMod;
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(repoRoot, "harness", "fixtures", "il2cpp-probe");
const hasFixtures = existsSync(join(FIXTURES, "hardened", "global-metadata.dat"))
  && existsSync(join(FIXTURES, "clean", "global-metadata.dat"));

// --- synthetic container builders (mirror gen-fixtures.mjs / BLA layout) ---

/** Minimal Unity global-metadata.dat: v29 header + body with a NUL run. */
function buildMeta({ sectionOffset = 0, sectionSize = 0, bodyLen = 320 } = {}) {
  const hdr = Buffer.alloc(256);
  hdr.writeUInt32LE(0xfab11baf, 0);
  hdr.writeUInt32LE(29, 4);
  if (sectionOffset || sectionSize) {
    hdr.writeUInt32LE(sectionOffset, 8);
    hdr.writeUInt32LE(sectionSize, 12);
  }
  const body = Buffer.alloc(bodyLen, 0x5a);
  body.fill(0, 64, 128); // NUL run — the trailer boundary must not bind here
  return Buffer.concat([hdr, body]);
}

/** Append a NUL-framed trailer the way BLA's mobile-game shield does.
 *  The IL2CPP shield is strictly additive: no header field is rewritten. */
function appendTrailer(meta, entries) {
  const trailer = Buffer.from(`\0${entries.join("\0")}\0`, "utf8");
  return Buffer.concat([meta, trailer]);
}

/** Plausible BLA decoy literals: `Enclave.Ring0.Tarpit_<i>_<hex8>:<chaff>`. */
function tarpitEntries(n = 8) {
  const entries = [];
  for (let i = 0; i < n; i++) {
    const hex = (0xa1b2c3d4 + i).toString(16).padStart(8, "0");
    entries.push(`Enclave.Ring0.Tarpit_${i}_${hex}:chaff-payload-${i}`);
  }
  return entries;
}

describe("IL2CPP trailer stripper — fixture round-trip (real BLA output)", () => {
  test("strips the real hardened trailer back to byte-identical clean container", (t) => {
    if (!hasFixtures) return t.skip("il2cpp-probe fixtures not generated");
    const hardened = readFileSync(join(FIXTURES, "hardened", "global-metadata.dat"));
    const clean = readFileSync(join(FIXTURES, "clean", "global-metadata.dat"));
    const result = stripIl2cppTrailer(hardened, { filename: "global-metadata.dat" });
    assert.ok(result.text, "expected a stripped buffer");
    assert.equal(result.confidence, "high");
    assert.ok(result.text.equals(clean), "stripped output must be byte-identical to clean");
    assert.equal(result.removed.length, 1);
    assert.equal(result.removed[0].kind, "il2cpp-decoy-trailer");
    assert.equal(result.removed[0].count, hardened.length - clean.length);
    assert.equal(result.residual, undefined, "pure trailer shield: no residual expected");
    assert.equal(result.stats.trailerBytes, hardened.length - clean.length);
    assert.ok(result.stats.tarpitLiterals >= 1);
  });

  test("detect: hardened → confirmed il2cpp; clean → clean (no false positive)", (t) => {
    if (!hasFixtures) return t.skip("il2cpp-probe fixtures not generated");
    const hardenedPath = join(FIXTURES, "hardened", "global-metadata.dat");
    const cleanPath = join(FIXTURES, "clean", "global-metadata.dat");
    const h = scanFile({ path: hardenedPath, rel: "global-metadata.dat", size: fsMod.statSync(hardenedPath).size });
    assert.equal(h.format, "il2cpp");
    assert.equal(h.formatVia, "magic");
    assert.equal(h.verdict, "confirmed");
    assert.ok(h.structural.il2cppTarpitLiterals >= 1);
    assert.ok(h.categories.includes("format:il2cpp"));
    const c = scanFile({ path: cleanPath, rel: "global-metadata.dat", size: fsMod.statSync(cleanPath).size });
    assert.equal(c.verdict, "clean");
    assert.equal(c.structural.il2cppTarpitLiterals, 0);
  });
});

describe("IL2CPP trailer stripper — refusals (never corrupts)", () => {
  test("wrong magic → copy-through", () => {
    const meta = buildMeta();
    meta.writeUInt32LE(0x12345678, 0);
    const result = stripIl2cppTrailer(appendTrailer(meta, tarpitEntries()));
    assert.equal(result.text, undefined);
    assert.match(result.residual, /bad IL2CPP magic/);
  });

  test("container shorter than the 256-byte header region → copy-through", () => {
    const result = stripIl2cppTrailer(Buffer.alloc(128));
    assert.equal(result.text, undefined);
    assert.match(result.residual, /shorter than/);
  });

  test("clean container (no trailer) → pass-through, no residual", () => {
    const result = stripIl2cppTrailer(buildMeta());
    assert.equal(result.text, undefined);
    assert.equal(result.residual, undefined);
    assert.equal(result.confidence, "medium");
  });

  test("trailing region not NUL-framed → copy-through", () => {
    const meta = buildMeta();
    // Anchor present but the region runs to EOF without a closing NUL.
    const bogus = Buffer.concat([
      meta,
      Buffer.from("\0Enclave.Ring0.Tarpit_0_a1b2c3d4:no-close", "utf8"),
    ]);
    const result = stripIl2cppTrailer(bogus);
    assert.equal(result.text, undefined);
    assert.match(result.residual, /not NUL-framed/);
  });

  test("trailer not starting with a well-formed Tarpit literal → copy-through", () => {
    const meta = buildMeta();
    // NUL-framed and UTF-8, anchored on Tarpit_0, but the first entry is not
    // a well-formed decoy literal (no <hex8>: shape) — not BLA's trailer.
    const bogus = Buffer.concat([
      meta,
      Buffer.from("\0Enclave.Ring0.Tarpit_0_nothex:entry\0Enclave.Ring0.Tarpit_1_a1b2c3d4:x\0", "utf8"),
    ]);
    const result = stripIl2cppTrailer(bogus);
    assert.equal(result.text, undefined);
    assert.match(result.residual, /does not start with/);
  });

  test("anchor embedded in container data (adversarial) → refused, not corrupted", () => {
    const meta = buildMeta();
    // Plant the trailer anchor inside the body: the first occurrence is now
    // a fake trailer start followed by arbitrary container bytes. Frame
    // validation must refuse instead of truncating mid-container.
    Buffer.from("\0Enclave.Ring0.Tarpit_0_", "utf8").copy(meta, 300);
    const hardened = appendTrailer(meta, tarpitEntries());
    const result = stripIl2cppTrailer(hardened);
    assert.equal(result.text, undefined);
    assert.ok(result.residual, "honest residual");
  });

  test("declared section extent valid for input but past EOF after truncation → refused", () => {
    // Extent @0x100 size 0x200 fits the hardened input (trailer pushes EOF
    // past 0x300) but not the 576-byte truncated container — BLA's own
    // admission sanity must refuse the truncation.
    const meta = buildMeta({ sectionOffset: 0x100, sectionSize: 0x200 });
    const result = stripIl2cppTrailer(appendTrailer(meta, tarpitEntries()));
    assert.equal(result.text, undefined);
    assert.match(result.residual, /failed revalidation/);
  });

  test("synthetic trailer strips back to authored bytes (frame contract)", () => {
    const meta = buildMeta();
    const hardened = appendTrailer(meta, tarpitEntries());
    const result = stripIl2cppTrailer(hardened);
    assert.ok(result.text);
    assert.ok(result.text.equals(meta), "truncated container must equal the authored bytes");
    assert.equal(result.confidence, "high");
    assert.equal(result.residual, undefined);
  });
});