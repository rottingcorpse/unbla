/**
 * unbla — Unity IL2CPP `global-metadata.dat` trailer stripper.
 *
 * BLA's mobile-game shield appends a decoy trailer to a Unity IL2CPP
 * metadata container: `\0` + literals joined by `\0` + `\0`, where the
 * literals are `Enclave.Ring0.Tarpit_<i>_<hex8>:<chaff>` entries plus
 * deception text records (canaries / diagnostics). The shield is strictly
 * additive: the original container (magic 0xFAB11BAF, version, section
 * header, data) is copied through byte-exact and the trailer is appended
 * after it — no header field is rewritten (unlike the DEX shield, which
 * updates file_size and recomputes checksums).
 *
 * This stripper inverts that additive layer, conservatively:
 *
 *   1. Validates the container against BLA's own admission contract (magic,
 *      >= 256 bytes, declared section extents within EOF). A file failing
 *      either check is not BLA output — copied through, residual named.
 *   2. Locates the trailer at the FIRST occurrence of the `\0Enclave.Ring0.Tarpit_0_`
 *      anchor (BLA's decoy loop starts at i=0, so the first literal is always
 *      Tarpit_0 and the generic stem alone would also match every later entry
 *      boundary). A clean container (no anchor) is "nothing to remove", not a
 *      failure.
 *   3. Removes the trailer only when the trailing region validates as BLA's
 *      decoy frame: NUL-framed, strict UTF-8, non-empty entries, at least
 *      one `Enclave.Ring0.Tarpit_<i>_<hex8>:` literal — the same shape rules
 *      dex.js applies to the DEX trailer.
 *   4. Re-validates the truncated container (magic + declared extents inside
 *      the new EOF, mirroring BLA's own admission sanity) and rescans the
 *      retained body for BLA markers, naming anything left as residual.
 *      Any step failing → copy through unchanged and name the residual.
 *      Never corrupts a working binary.
 *
 * The same routine serves both the standalone `il2cpp` format and the
 * `global-metadata.dat` member path inside archives (archive.js), so the
 * recogniser contract lives in exactly one place.
 */
import { findBinaryMarkers } from "./binary.js";

const IL2CPP_MAGIC = 0xfab11baf;
const IL2CPP_MIN_HEADER = 256;
// BLA builds the trailer as `\0${literals.join("\0")}\0` with literals[0] =
// `Enclave.Ring0.Tarpit_0_<prng.hex(8)>:<chaff>` (the decoy loop starts at
// i=0 for every intensity). Keying on the Tarpit_0 stem pins the boundary to
// the real trailer start: the generic stem also matches every later entry
// boundary, and a clean container never carries the literal at all.
const TARPIT_ANCHOR = Buffer.from("\0Enclave.Ring0.Tarpit_0_", "utf8");
const TARPIT_ENTRY_RE = /^Enclave\.Ring0\.Tarpit_\d+_[0-9a-f]{8}:/;

/** Container sanity mirroring BLA's protectIl2cppMetadataBuffer admission. */
function containerCheck(buf, limit = buf.length) {
  if (buf.length < IL2CPP_MIN_HEADER) return "file shorter than a 256-byte IL2CPP header region";
  if (buf.readUInt32LE(0) !== IL2CPP_MAGIC) return "bad IL2CPP magic (expected 0xFAB11BAF)";
  // v29 layout: version@4, then offset/size u32 pairs from @8. Zeroed pairs
  // declare no extent (historical header-only containers stay admitted).
  for (let at = 8; at + 8 <= IL2CPP_MIN_HEADER; at += 8) {
    const offset = buf.readUInt32LE(at);
    const size = buf.readUInt32LE(at + 4);
    if (size === 0) continue;
    if (offset > limit || size > limit - offset) {
      return `declared section extent at header offset ${at} runs past the container end`;
    }
  }
  return null;
}

/**
 * Validate a trailing region as BLA's decoy frame. Shape rules are
 * version-resilient (they do not enumerate chaff templates — those change
 * per BLA release); the Tarpit literal family is the shield's fixed stem.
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
  // BLA builds the trailer as `\0${literals.join("\0")}\0` with the first
  // literal a Tarpit decoy — requiring entries[0] to match pins the boundary
  // to the real trailer start (an anchor occurrence inside container data
  // would be followed by arbitrary bytes, not a well-formed literal).
  if (!TARPIT_ENTRY_RE.test(entries[0])) {
    return { ok: false, reason: "trailer does not start with an Enclave.Ring0.Tarpit_ decoy literal" };
  }
  const tarpits = entries.filter((e) => TARPIT_ENTRY_RE.test(e));
  if (tarpits.length === 0) {
    return { ok: false, reason: "no Enclave.Ring0.Tarpit_ decoy literal in the trailing region" };
  }
  return { ok: true, entries, tarpits: tarpits.length };
}

function refuse(reason) {
  return { text: undefined, removed: [], residual: reason, confidence: "low", stats: {} };
}

/**
 * Strip BLA's appended IL2CPP decoy trailer, if present and validated.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual: string|undefined, confidence: string, stats: object }}
 *   `text === undefined` means "copy through unchanged" (caller's contract).
 */
export function stripIl2cppTrailer(buf, opts = {}) {
  void opts; // filename reserved for report context; parity with other strippers
  const err = containerCheck(buf);
  if (err) return refuse(`not a BLA-shaped IL2CPP container (${err}); copied through unchanged`);

  const idx = buf.indexOf(TARPIT_ANCHOR);
  if (idx < 0) {
    // Well-formed container, no trailer: nothing to remove, nothing suspicious.
    return { text: undefined, removed: [], residual: undefined, confidence: "medium", stats: {} };
  }
  if (idx === 0) {
    return refuse("IL2CPP trailer anchor starts at offset 0 — not a simple append; copied through unchanged");
  }

  const trailer = buf.subarray(idx);
  const v = validateTrailer(trailer);
  if (!v.ok) {
    return refuse(`trailing region after the container header is not BLA's decoy frame (${v.reason}); copied through unchanged`);
  }

  const out = Buffer.from(buf.subarray(0, idx));
  const outErr = containerCheck(out);
  if (outErr) {
    return refuse(`internal error: truncated container failed revalidation (${outErr}); copied through unchanged`);
  }
  if (out.readUInt32LE(0) !== IL2CPP_MAGIC) {
    return refuse("internal error: truncated container lost its magic; copied through unchanged");
  }

  // Residual: rescan the retained body for BLA markers. The pure-trailer shield
  // comes back clean; should BLA ever add internal layers, they are named.
  const markers = findBinaryMarkers(out);
  let residual;
  if (markers.length) {
    residual = `${markers.length} BLA marker string(s) remain inside the IL2CPP body (${markers.slice(0, 6).join(", ")}${markers.length > 6 ? ", …" : ""}); internal layers are transformative — inverting them requires the BLA seed/key and the original artifact`;
  }

  return {
    text: out,
    removed: [{ kind: "il2cpp-decoy-trailer", count: trailer.length }],
    residual,
    confidence: "high",
    stats: {
      trailerBytes: trailer.length,
      entries: v.entries.length,
      tarpitLiterals: v.tarpits,
    },
  };
}