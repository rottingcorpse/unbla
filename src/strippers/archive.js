/**
 * unbla — ZIP/APK container stripper (BLA's archive-zip / android-apk shields).
 *
 * BLA protects ZIP-shaped archives (generic .zip/.jar, APK-shaped archives with
 * a root AndroidManifest.xml) in three additive layers (see BLA's
 * src/shields/formats/archive.ts):
 *
 *   1. **Decoy entries** appended to the archive: an attestation-manifest JSON
 *      (`schema: "bla-archive-enclave-shield/v1"`), a canary-tokens file, and
 *      N shadow stubs — under `assets/bla-shield/` (APK) or
 *      `assets/enclave/` + `enclave/` (generic zip). Unsigned APKs additionally
 *      get R8 mapping decoys, a decoy `AndroidManifest.xml`/`-decoy.xml`, a
 *      planted `lib/arm64-v8a/libbla_enclave_jni.so`, and a standalone
 *      multidex `classesN.dex` whose caller classes carry the
 *      `BLA-DEX-XREF-V1` marker.
 *   2. **DEX member hardening**: every `.dex` member gets BLA's decoy
 *      trailer appended outside the declared data region (file_size@32
 *      rewritten, checksums recomputed) — the same frame the standalone DEX
 *      shield produces, inverted here by `stripDexTrailer` (recognizer parity).
 *   3. **IL2CPP member hardening**: `global-metadata.dat` members get a
 *      `\0Enclave.Ring0.Tarpit_*` literal trailer appended after the original
 *      bytes — a pure append, truncated back here.
 *
 * BLA only admits a minimal canonical ZIP subset (version ≤ 20, flags 0,
 * methods 0/8, zero timestamps, no extra fields/comments, contiguous entries,
 * ASCII names) and REBUILDS the archive from parsed entries — so the original
 * compressed bytes are gone after hardening and recovery is semantic: every
 * surviving entry's DECODED data is restored byte-exactly (member trailers
 * reversed), decoy entries are excised, and the result is re-serialized as a
 * valid canonical archive. This mirrors the ASAR precedent: entries
 * byte-identical, container rebuilt, self-verified without a clean baseline.
 *
 * Recognition is structural and conservative:
 *   - decoy entries are recognized by BLA's exact decoy names/shape,
 *   - stripping requires the attestation-manifest anchor (decoded content
 *     carries BLA's schema string), so name-impersonation never triggers a
 *     destructive rebuild,
 *   - the developer's own root AndroidManifest.xml, .so files, and classes.dex
 *     are NEVER excised (the planted manifest/dex are recognized by path /
 *     by the BLA-DEX-XREF-V1 marker inside the decoded member),
 *   - anything not invertible with confidence (a member whose trailer does not
 *     validate) is kept and reported honestly as residual.
 */
import { inflateRawSync, deflateRawSync } from "node:zlib";
import { stripDexTrailer } from "./dex.js";

// --- ZIP parsing (mirrors BLA's admitted subset — see archive.ts readZipEntries) ---

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const MAX_ENTRY_DECODED = 64 * 1024 * 1024;
const MAX_TOTAL_DECODED = 256 * 1024 * 1024;

let CRC_TABLE = null;
function crc32(buf) {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const b of buf) crc = CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Parse a canonical ZIP archive (the subset BLA admits and writes).
 * @param {Buffer} buf
 * @returns {{ entries: Array<{ name: string, method: number, compressed: Buffer, data: Buffer }> }}
 *   Throws with a human reason when the archive is outside the admitted subset.
 */
export function parseZipArchive(buf) {
  const reject = (reason) => { throw new Error(reason); };
  const end = buf.length - 22;
  if (end < 0 || buf.readUInt32LE(end) !== EOCD_SIG) reject("missing terminal EOCD, comments, or trailing data");
  if (buf.readUInt16LE(end + 4) || buf.readUInt16LE(end + 6) || buf.readUInt16LE(end + 20)) reject("multi-disk archives or comments");
  const count = buf.readUInt16LE(end + 10);
  const size = buf.readUInt32LE(end + 12);
  const start = buf.readUInt32LE(end + 16);
  if (count === 0xffff || size === 0xffffffff || start === 0xffffffff) reject("ZIP64");
  if (buf.readUInt16LE(end + 8) !== count || start + size !== end) reject("inconsistent central directory");
  const entries = [];
  const names = new Set();
  let local = 0;
  let central = start;
  let decodedTotal = 0;
  for (let i = 0; i < count; i++) {
    if (central + 46 > end || buf.readUInt32LE(central) !== CENTRAL_SIG) reject("truncated central directory");
    const flags = buf.readUInt16LE(central + 8);
    const method = buf.readUInt16LE(central + 10);
    const crc = buf.readUInt32LE(central + 16);
    const compressedSize = buf.readUInt32LE(central + 20);
    const uncompressedSize = buf.readUInt32LE(central + 24);
    const nameLen = buf.readUInt16LE(central + 28);
    if (flags !== 0) reject("flags (encryption, data descriptors, or alternate filename encodings)");
    if (method !== 0 && method !== 8) reject("unsupported compression method");
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff) reject("ZIP64 sizes");
    if (buf.readUInt16LE(central + 6) > 20 || buf.readUInt32LE(central + 12) ||
        buf.readUInt16LE(central + 30) || buf.readUInt16LE(central + 32) || buf.readUInt16LE(central + 34) ||
        buf.readUInt16LE(central + 36) || buf.readUInt32LE(central + 38)) {
      reject("unsupported versions, timestamps, extra fields, comments, disks, or file attributes");
    }
    if (central + 46 + nameLen > end || buf.readUInt32LE(central + 42) !== local) reject("entry offsets or names are inconsistent");
    if (local + 30 > start || buf.readUInt32LE(local) !== LOCAL_SIG) reject("missing local header or unrepresented data");
    if (buf.readUInt16LE(local + 4) !== buf.readUInt16LE(central + 6) ||
        buf.readUInt16LE(local + 6) !== flags || buf.readUInt16LE(local + 8) !== method ||
        buf.readUInt32LE(local + 10) || buf.readUInt32LE(local + 14) !== crc ||
        buf.readUInt32LE(local + 18) !== compressedSize || buf.readUInt32LE(local + 22) !== uncompressedSize ||
        buf.readUInt16LE(local + 26) !== nameLen || buf.readUInt16LE(local + 28)) {
      reject("local/central header mismatch or local metadata");
    }
    const dataStart = local + 30 + nameLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > start) reject("truncated entry data");
    const nameBytes = buf.subarray(local + 30, dataStart);
    if (!nameBytes.equals(buf.subarray(central + 46, central + 46 + nameLen)) ||
        nameBytes.length === 0 || nameBytes.some((v) => v < 32 || v > 126)) {
      reject("unsupported or inconsistent filenames");
    }
    const name = nameBytes.toString("ascii");
    if (names.has(name)) reject("duplicate filenames");
    names.add(name);
    decodedTotal += uncompressedSize;
    if (uncompressedSize > MAX_ENTRY_DECODED || decodedTotal > MAX_TOTAL_DECODED) reject("decoded size exceeds admission limits");
    const compressed = buf.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) {
      if (compressedSize !== uncompressedSize) reject("stored entry size mismatch");
      data = Buffer.from(compressed);
    } else {
      try {
        const result = inflateRawSync(compressed, { maxOutputLength: Math.max(1, uncompressedSize + 1), info: true });
        const decoded = result;
        if (decoded.engine.bytesWritten !== compressedSize) reject("unconsumed compressed bytes");
        data = decoded.buffer;
      } catch {
        reject("invalid or incomplete deflate stream");
      }
    }
    if (data.length !== uncompressedSize || crc32(data) !== crc) reject("decoded size or CRC mismatch");
    entries.push({ name, method, compressed, data });
    local = dataEnd;
    central += 46 + nameLen;
  }
  if (central !== end || local !== start) reject("unrepresented entries, signing structures, or gaps");
  return { entries };
}

// --- BLA decoy recognition (exact names/shape from archive.ts) ---

const MANIFEST_NAMES = new Set([
  "assets/bla-shield/bla-attestation-manifest.json",
  "assets/enclave/bla-attestation-manifest.json",
]);
const CANARY_NAMES = new Set([
  "assets/bla-shield/bla-canary-tokens.txt",
  "assets/enclave/bla-canary-tokens.txt",
]);
const STUB_RE = /^assets\/bla-shield\/tee_bridge_stub_[0-9a-f]{6}\.properties$/;
const SHADOW_RE = /^enclave\/shadow_module_[0-9a-f]{6}\.json$/;
const R8_MAPPING_NAMES = new Set([
  "assets/bla-shield/mapping.txt",
  "assets/bla-shield/proguard-mapping.txt",
]);
const DECOY_MANIFEST_NAMES = new Set([
  "assets/bla-shield/AndroidManifest.xml",
  "assets/bla-shield/AndroidManifest-decoy.xml",
]);
const JNI_SO_NAME = "lib/arm64-v8a/libbla_enclave_jni.so";
const XREF_MARKER = "BLA-DEX-XREF-V1";
const SCHEMA_MARKER = "bla-archive-enclave-shield/v1";
const TARPIT_LITERALS = Buffer.from("\0Enclave.Ring0.Tarpit_", "utf8");

/**
 * Classify archive entries: which are BLA decoys (excisable), and is the
 * attestation-manifest anchor present (decoded content carries BLA's schema)?
 * The planted multidex classesN.dex is recognized by the XREF marker inside
 * its decoded data — the developer's own classes.dex is never a candidate.
 */
export function recognizeDecoys(entries) {
  const decoy = new Array(entries.length).fill(false);
  let anchor = false;
  let anchorIndex = -1;
  entries.forEach((e, i) => {
    const name = e.name;
    let isDecoy = false;
    if (MANIFEST_NAMES.has(name)) {
      isDecoy = true;
      if (e.data.toString("utf8").includes(SCHEMA_MARKER)) { anchor = true; anchorIndex = i; }
    } else if (CANARY_NAMES.has(name)) isDecoy = true;
    else if (STUB_RE.test(name) || SHADOW_RE.test(name)) isDecoy = true;
    else if (R8_MAPPING_NAMES.has(name)) isDecoy = true;
    else if (DECOY_MANIFEST_NAMES.has(name)) isDecoy = true;
    else if (name === JNI_SO_NAME) isDecoy = true;
    else if (/^classes\d+\.dex$/.test(name) && e.data.toString("latin1").includes(XREF_MARKER)) isDecoy = true;
    decoy[i] = isDecoy;
  });
  return { decoy, anchor, anchorIndex };
}

// --- member hardening reversal ---

/**
 * Reverse BLA's per-member hardening.
 * @returns {{ data: Buffer, kind: "dex-trailer"|"il2cpp-trailer"|undefined, residual: string|undefined }}
 *   `kind === undefined` → member not hardened (or not invertible with
 *   confidence): data kept as-is; residual names the failure honestly.
 */
export function reverseMemberHardening(name, data) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".dex")) {
    const r = stripDexTrailer(data);
    if (r.text !== undefined) return { data: r.text, kind: "dex-trailer", residual: undefined };
    // undefined text: either not hardened (no residual) or refused (residual).
    return { data, kind: undefined, residual: r.residual };
  }
  if (lower.endsWith("global-metadata.dat")) {
    if (data.length < 256 || data.readUInt32LE(0) !== 0xfab11baf) {
      return { data, kind: undefined, residual: "global-metadata.dat member is not a valid IL2CPP metadata container" };
    }
    const idx = data.indexOf(TARPIT_LITERALS);
    if (idx < 0) return { data, kind: undefined, residual: undefined }; // no trailer
    if (idx === 0) return { data, kind: undefined, residual: "global-metadata.dat trailer starts at offset 0 — not a simple append" };
    const out = Buffer.from(data.subarray(0, idx));
    // Mirror BLA's own admission sanity: declared section extents must lie
    // inside the truncated container (offset/size u32 pairs from @8).
    for (let at = 8; at + 8 <= 256; at += 8) {
      const offset = out.readUInt32LE(at);
      const size = out.readUInt32LE(at + 4);
      if (size > 0 && offset + size > out.length) {
        return { data, kind: undefined, residual: "global-metadata.dat trailer truncation leaves declared section extents past EOF — kept unchanged" };
      }
    }
    return { data: out, kind: "il2cpp-trailer", residual: undefined };
  }
  return { data, kind: undefined, residual: undefined };
}

// --- canonical re-serialization (matches BLA's admitted writer shape) ---

function rebuildArchive(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const crc = crc32(e.data);
    const comp = e.method === 0 ? e.data : deflateRawSync(e.data);
    const method = e.method === 0 ? 0 : 8;
    const lh = Buffer.alloc(30 + nameBuf.length);
    lh.writeUInt32LE(LOCAL_SIG, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0, 10); // mod time
    lh.writeUInt16LE(0, 12); // mod date
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(e.data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    nameBuf.copy(lh, 30);
    locals.push(lh, comp);
    const ch = Buffer.alloc(46 + nameBuf.length);
    ch.writeUInt32LE(CENTRAL_SIG, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(0, 12);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(e.data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    nameBuf.copy(ch, 46);
    centrals.push(ch);
    offset += lh.length + comp.length;
  }
  const cdSize = Buffer.concat(centrals).length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(EOCD_SIG, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}

// --- the stripper ---

function refuse(buf, reason, confidence = "low") {
  return { text: undefined, removed: [], residual: reason, confidence, stats: {} };
}

/**
 * Strip BLA's archive shield: excise decoy entries, reverse member hardening,
 * re-serialize canonically. Self-verifies (re-parse, zero decoy traits,
 * surviving-entry decoded data preserved) before claiming success.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual: string|undefined, confidence: string, stats: object }}
 *   `text === undefined` means "copy through unchanged" (caller's contract).
 */
export function stripArchive(buf, opts = {}) {
  void opts; // filename reserved for report context; parity with other strippers
  let parsed;
  try {
    parsed = parseZipArchive(buf);
  } catch (e) {
    return refuse(buf, `not a canonical ZIP archive BLA could have produced (${e.message}); copied through unchanged`);
  }
  const { entries } = parsed;
  const { decoy, anchor } = recognizeDecoys(entries);
  const decoyCount = decoy.filter(Boolean).length;
  if (decoyCount === 0) {
    // No BLA decoy traits: nothing to remove, nothing suspicious.
    return { text: undefined, removed: [], residual: undefined, confidence: "medium", stats: { entries: entries.length } };
  }
  if (!anchor) {
    return refuse(buf, `${decoyCount} BLA-named decoy entr(ies) present but no attestation-manifest anchor — archive not stripped (name-impersonation guard)`);
  }
  // Reverse member hardening on the survivors.
  const kept = [];
  const residuals = [];
  let dexReversed = 0;
  let il2cppReversed = 0;
  entries.forEach((e, i) => {
    if (decoy[i]) return;
    const rev = reverseMemberHardening(e.name, e.data);
    if (rev.residual) residuals.push(`${e.name}: ${rev.residual}`);
    if (rev.kind === "dex-trailer") dexReversed++;
    if (rev.kind === "il2cpp-trailer") il2cppReversed++;
    kept.push({ name: e.name, method: e.method, data: rev.data });
  });
  const out = rebuildArchive(kept);
  // --- self-verification (no clean baseline: format invariants only) ---
  let outEntries;
  try {
    outEntries = parseZipArchive(out).entries;
  } catch (e) {
    return refuse(buf, `internal error: rebuilt archive failed re-parse (${e.message}); copied through unchanged`);
  }
  if (outEntries.length !== kept.length) {
    return refuse(buf, `internal error: rebuilt archive entry count mismatch; copied through unchanged`);
  }
  const reDecoy = recognizeDecoys(outEntries);
  if (reDecoy.decoy.some(Boolean)) {
    return refuse(buf, "internal error: BLA decoy traits survived re-serialization; copied through unchanged");
  }
  for (let i = 0; i < outEntries.length; i++) {
    if (!outEntries[i].data.equals(kept[i].data)) {
      return refuse(buf, `internal error: entry ${outEntries[i].name} decoded data changed in re-serialization; copied through unchanged`);
    }
  }
  const removed = [{ kind: "archive-decoy-entries", count: decoyCount }];
  if (dexReversed > 0) removed.push({ kind: "dex-member-trailers", count: dexReversed });
  if (il2cppReversed > 0) removed.push({ kind: "il2cpp-member-trailers", count: il2cppReversed });
  const residual = residuals.length
    ? `${residuals.length} archive member(s) not reversed with confidence: ${residuals.slice(0, 3).join(" | ")}${residuals.length > 3 ? " | …" : ""}`
    : undefined;
  return {
    text: out,
    removed,
    residual,
    confidence: residuals.length ? "medium" : "high",
    stats: { entries: entries.length, decoysRemoved: decoyCount, dexReversed, il2cppReversed, membersKept: kept.length },
  };
}