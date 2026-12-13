/**
 * unbla — DEX trailer stripper.
 *
 * BLA's mobile-game shield appends a decoy trailer to an Android DEX
 * container: `\0` + entries joined by `\0` + `\0`, where the entries are
 * decoy class descriptors (Lcom/enclave/…), JNI-mangled export names, chaff
 * payloads and deception text records. After appending, BLA updates
 * file_size@32 and recomputes the DEX checksums (sha1@12 over bytes[32:],
 * adler32@8 over bytes[12:]). The trailer is strictly append-only: the
 * original DEX body is left byte-exact (verified against real 3.10.6 runs —
 * the only body difference is the file_size field BLA rewrites).
 *
 * This stripper inverts that additive layer, conservatively:
 *
 *   1. Validates the header against BLA's own container contract (magic,
 *      legacy versions 035–040, header_size, endian tag, file_size ==
 *      length, section bounds) and requires valid DEX checksums. A file
 *      failing either check is not BLA output — copied through.
 *   2. Locates the trailer boundary structurally: the DEX map ends at the
 *      original file's end (map_list is the last structure), so
 *      original_end = map_off + 4 + count*12, and every declared section
 *      must lie entirely before it. When the map is absent (map_off == 0),
 *      falls back to an anchor scan: the trailer's first entry is BLA's
 *      fixed TeeAttestationBridge descriptor.
 *   3. Removes the trailer only when the trailing region validates as BLA's
 *      decoy frame: NUL-framed non-empty entries, strict UTF-8, >= 8
 *      Lcom/enclave/ descriptors including the TeeAttestationBridge anchor —
 *      mirroring BLA's own structural recognizer (inspectAndroidDex), so
 *      removing fixed literals (BLA #588-style de-blinding) cannot hide the
 *      shield from unbla either.
 *   4. Restores file_size, recomputes checksums in BLA's order, and
 *      self-validates the result. Any step failing → copy through unchanged
 *      and name the residual. Never corrupts a working binary.
 *
 * Layers woven INSIDE the DEX (xref decoys, layout rebuilds) are out of
 * scope here — they are transformative and get reported as residual by the
 * marker rescan of the retained body.
 */
import { createHash } from "node:crypto";
import { findBinaryMarkers } from "./binary.js";

const DEX_HEADER_SIZE = 112;
const DEX_ENDIAN_LE = 0x12345678;
// Mirrors BLA's DEX_LEGACY_VERSIONS (dex-layout.ts): 041 is rejected by BLA.
const DEX_LEGACY_VERSIONS = new Set(["035", "037", "038", "039", "040"]);
// (size-field offset, element width) pairs — mirrors BLA's dexHeaderError.
// 44/48 are unused in real containers (size 0 → skipped by the bounds rule).
const SECTION_PAIRS = [[44, 1], [56, 4], [64, 4], [72, 12], [80, 8], [88, 8], [96, 32], [104, 1]];
// BLA's structural recognizer (inspectAndroidDex): >= 8 Lcom/enclave/
// descriptors AND the TeeAttestationBridge anchor ⇒ blaProtected.
const ENCLAVE_DESCRIPTOR_RE = /Lcom\/enclave\/[A-Za-z0-9_\/$]+;/g;
const TEE_BRIDGE_ANCHOR = "Lcom/enclave/sgx/TeeAttestationBridge;";
const MIN_DECOY_DESCRIPTORS = 8;

/** Mirrors BLA's computeAdler32 (dex-layout.ts). */
function adler32(bytes) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/** Mirrors BLA's dexChecksumsValid (dex-layout.ts). */
function dexChecksumsValid(buf) {
  if (buf.length < DEX_HEADER_SIZE) return false;
  if (buf.readUInt32LE(32) !== buf.length) return false;
  const sha1 = createHash("sha1").update(buf.subarray(32)).digest();
  if (!sha1.equals(buf.subarray(12, 32))) return false;
  return buf.readUInt32LE(8) === adler32(buf.subarray(12));
}

/** Header validation mirroring BLA's dexHeaderError (mobile-game.ts). */
function dexHeaderCheck(buf) {
  if (buf.length < DEX_HEADER_SIZE) return "file shorter than a DEX header";
  if (buf.toString("latin1", 0, 4) !== "dex\n" || buf[7] !== 0) return "bad DEX magic";
  const version = buf.toString("latin1", 4, 7);
  if (!DEX_LEGACY_VERSIONS.has(version)) return `unsupported DEX version ${version}`;
  if (buf.readUInt32LE(36) !== DEX_HEADER_SIZE) return "invalid header_size";
  if (buf.readUInt32LE(40) !== DEX_ENDIAN_LE) return "unsupported endian_tag";
  if (buf.readUInt32LE(32) !== buf.length) return "file_size does not match length";
  for (const [at, width] of SECTION_PAIRS) {
    const size = buf.readUInt32LE(at) * width; // number space — no wraparound
    const offset = buf.readUInt32LE(at + 4);
    if (size > 0 && (offset < DEX_HEADER_SIZE || offset + size > buf.length)) {
      return `section at header offset ${at} exceeds file bounds`;
    }
  }
  return null;
}

/**
 * Parse the DEX map — mirrors BLA's parseMap: u32 count followed by
 * 12-byte entries { type u2, unused u2, size u4, offset u4 }.
 * Throws on anything out of bounds or implausible.
 */
function parseDexMap(buf, mapOff) {
  if (mapOff < DEX_HEADER_SIZE || mapOff + 4 > buf.length) throw new Error("map_off out of bounds");
  const count = buf.readUInt32LE(mapOff);
  const mapEnd = mapOff + 4 + count * 12;
  if (mapEnd > buf.length) throw new Error(`map_list (${count} entries) exceeds file bounds`);
  const entries = [];
  for (let i = 0; i < count; i++) {
    const at = mapOff + 4 + i * 12;
    entries.push({
      type: buf.readUInt16LE(at),
      size: buf.readUInt32LE(at + 4),
      offset: buf.readUInt32LE(at + 8),
    });
  }
  return { count, entries, mapEnd };
}

/**
 * Validate a trailing region as BLA's decoy frame. Shape rules are
 * version-resilient (they do not enumerate chaff templates — those change
 * per BLA release); the recognizer thresholds mirror inspectAndroidDex.
 */
function validateTrailer(trailer) {
  if (trailer.length === 0) return { ok: false, reason: "no trailer region" };
  if (trailer[0] !== 0 || trailer[trailer.length - 1] !== 0) {
    return { ok: false, reason: "region is not NUL-framed" };
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(trailer);
  } catch {
    return { ok: false, reason: "region is not valid UTF-8" };
  }
  const parts = text.split("\0");
  if (parts[0] !== "" || parts[parts.length - 1] !== "") {
    return { ok: false, reason: "malformed NUL framing" };
  }
  const entries = parts.slice(1, -1);
  if (entries.length === 0 || entries.some((e) => e.length === 0)) {
    return { ok: false, reason: "empty trailer entry" };
  }
  if (!text.includes(TEE_BRIDGE_ANCHOR)) {
    return { ok: false, reason: "no TeeAttestationBridge anchor" };
  }
  const descriptors = text.match(new RegExp(ENCLAVE_DESCRIPTOR_RE.source, "g")) || [];
  if (descriptors.length < MIN_DECOY_DESCRIPTORS) {
    return { ok: false, reason: `only ${descriptors.length} enclave descriptor(s), below the recognizer threshold of ${MIN_DECOY_DESCRIPTORS}` };
  }
  return { ok: true, entries, descriptors: descriptors.length };
}

function refuse(reason, confidence = "low") {
  return { text: undefined, removed: [], residual: reason, confidence, stats: {} };
}

/**
 * Truncate a validated BLA trailer, restore the header, recompute checksums
 * in BLA's order (sha1 first, then adler32 over the final bytes[12:]), and
 * self-validate. On any internal failure, refuses (copy-through).
 */
function finishStrip(buf, originalEnd, trailer, validation, boundary) {
  const out = Buffer.from(buf.subarray(0, originalEnd));
  out.writeUInt32LE(originalEnd, 32); // restore file_size
  const sha1 = createHash("sha1").update(out.subarray(32)).digest();
  sha1.copy(out, 12);
  out.writeUInt32LE(adler32(out.subarray(12)), 8);
  const hdrErr = dexHeaderCheck(out);
  if (hdrErr) {
    return refuse(`internal error: truncated DEX failed header revalidation (${hdrErr}); copied through unchanged`);
  }
  if (!dexChecksumsValid(out)) {
    return refuse("internal error: recomputed checksums failed self-validation; copied through unchanged");
  }
  // Residual: rescan the retained body for BLA markers. Pure-trailer shields
  // come back clean; a DEX that also carries internal layers (xref decoys,
  // layout rebuilds) names them honestly.
  const markers = findBinaryMarkers(out);
  let residual;
  if (markers.length) {
    residual = `${markers.length} BLA marker string(s) remain inside the DEX body (${markers.slice(0, 6).join(", ")}${markers.length > 6 ? ", …" : ""}); internal layers are transformative — inverting them requires the BLA seed/key and the original artifact`;
  }
  return {
    text: out,
    removed: [
      `DEX decoy trailer removed: ${trailer.length} bytes (${validation.entries.length} decoy entries, ${validation.descriptors} enclave descriptors; boundary via ${boundary})`,
    ],
    residual,
    confidence: "high",
    stats: {
      trailerBytes: trailer.length,
      entries: validation.entries.length,
      descriptors: validation.descriptors,
      boundary,
    },
  };
}

/**
 * Strip BLA's appended DEX decoy trailer, if present and validated.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: string[], residual: string|undefined, confidence: string, stats: object }}
 *   `text === undefined` means "copy through unchanged" (caller's contract).
 */
export function stripDexTrailer(buf, opts = {}) {
  void opts; // filename reserved for report context; parity with other strippers
  const hdrErr = dexHeaderCheck(buf);
  if (hdrErr) {
    return refuse(`not a BLA-shaped DEX (${hdrErr}); copied through unchanged`);
  }
  if (!dexChecksumsValid(buf)) {
    return refuse("DEX checksums invalid — not BLA output or corrupted; copied through unchanged");
  }
  const mapOff = buf.readUInt32LE(52);
  if (mapOff !== 0) {
    let map;
    try {
      map = parseDexMap(buf, mapOff);
    } catch (e) {
      return refuse(`DEX map invalid (${e.message}); copied through unchanged`);
    }
    const originalEnd = map.mapEnd;
    // Every declared section must lie entirely inside the original region —
    // a section reaching into the trailer means this is not a simple append.
    for (const [at, width] of SECTION_PAIRS) {
      const size = buf.readUInt32LE(at) * width;
      const offset = buf.readUInt32LE(at + 4);
      if (size > 0 && offset + size > originalEnd) {
        return refuse("declared DEX section extends into the trailer region — not a simple append; copied through unchanged");
      }
    }
    for (const it of map.entries) {
      if (it.offset !== 0 && it.offset >= originalEnd) {
        return refuse("map item offset lies in the trailer region — not a simple append; copied through unchanged");
      }
    }
    const trailer = buf.subarray(originalEnd);
    if (trailer.length === 0) {
      // Well-formed DEX, no trailer: nothing to remove, nothing suspicious.
      return { text: undefined, removed: [], residual: undefined, confidence: "medium", stats: {} };
    }
    const v = validateTrailer(trailer);
    if (!v.ok) {
      return refuse(`trailing region after the DEX map is not BLA's decoy frame (${v.reason}); copied through unchanged`);
    }
    return finishStrip(buf, originalEnd, trailer, v, "DEX map end");
  }
  // map_off == 0: no map to bound the original file. Anchor scan — the
  // trailer's first entry is BLA's fixed TeeAttestationBridge descriptor, so
  // candidate starts are occurrences of "\0<anchor>\0", tried EOF-first.
  const s = buf.toString("latin1");
  const anchor = `\0${TEE_BRIDGE_ANCHOR}\0`;
  let idx = s.lastIndexOf(anchor);
  const reasons = [];
  while (idx !== -1) {
    const trailer = buf.subarray(idx);
    const v = validateTrailer(trailer);
    if (v.ok) return finishStrip(buf, idx, trailer, v, "anchor scan");
    reasons.push(v.reason);
    idx = s.lastIndexOf(anchor, idx - 1);
  }
  return refuse(
    reasons.length
      ? `no map and the anchored trailer candidate(s) did not validate (${reasons[0]}); copied through unchanged`
      : "no map and no anchored trailer candidate; copied through unchanged",
  );
}
