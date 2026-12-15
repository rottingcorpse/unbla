/**
 * unbla — Apple plist deception stripper.
 *
 * BLA protects plists (apple-plist.ts) by grafting decoy keys onto the root
 * dict. Older builds used fixed `BLA*` key names
 * (`BLAEnclaveAttestationAuthority`, `BLACanaryCredential_<n>`, …). Newer
 * (anti-static-de-blinding) builds seed-derive an Apple-style reverse-DNS
 * namespace and plant a whole entitlement family under it:
 *
 *     <ns>.attestation-authority      = com.apple.security.secure-enclave.ring0.<tag>
 *     <ns>.vsock-delegation-cid       = 16
 *     <ns>.canary-credential.<i>      = <canary token>
 *     <ns>.transport-endpoint.<i>     = <ambiguous credential URL>
 *     <ns>.system-diagnostic.<i>      = [class] (code) message
 *
 * The value prefix of the attestation authority is BLA's seed-independent
 * structural anchor (its own auditor keys on it). Recognition is therefore
 * self-contained — no clean baseline and no fixed key names: find the
 * enclave-authority value, take the namespace from its key, excise that whole
 * namespace plus any legacy `BLA…` keys. XML plists are rewritten in place;
 * binary plists (bplist00) get the same pair surgery with a canonical
 * re-serialization (BLA rebuilds the binary plist itself, so recovery is
 * semantic: surviving pairs restored, decoy objects excised, valid container).
 */
const BLA_KEY_FAMILY_RE = /\bBLA(?:Enclave|Canary|Transport|Diagnostic)[A-Za-z0-9_]*/;
const LEGACY_BLA_KEY_RE = /^BLA[A-Za-z0-9_]*$/;
const SCALAR_VALUE =
  "(?:<string[^>]*>[^<]*</string>|<integer[^>]*>[^<]*</integer>|<real[^>]*>[^<]*</real>|<data[^>]*>[^<]*</data>|<true\\s*/>|<false\\s*/>)";
const BLA_PAIR_RE = new RegExp(
  `\\s*<key>\\s*(BLA(?:EnclaveAttestationAuthority|EnclaveVsockDelegationCID|CanaryCredential_\\d*|TransportEndpoint_\\d*|SystemDiagnostic_\\d*|[A-Za-z0-9_]*))\\s*</key>\\s*${SCALAR_VALUE}`,
  "g",
);
const ANY_BLA_KEY_RE = new RegExp(`<key>\\s*${BLA_KEY_FAMILY_RE.source}`);
// Seed-independent structural anchors for the de-blinded entitlement family.
const ENCLAVE_AUTHORITY_VALUE_PREFIX = "com.apple.security.secure-enclave.ring0.";
const ANY_PAIR_RE = new RegExp(`<key>\\s*([^<]+?)\\s*</key>\\s*(${SCALAR_VALUE})`, "g");
/**
 * Extract the seed-derived entitlement namespace from the attestation-authority
 * value, e.g. key `com.apple.developer.<stem>.attestation-authority` with value
 * `com.apple.security.secure-enclave.ring0.<tag>` -> `com.apple.developer.<stem>`.
 * Returns null when no enclave-authority value is present.
 */
function findDecoyNamespace(text) {
  ANY_PAIR_RE.lastIndex = 0;
  let m;
  while ((m = ANY_PAIR_RE.exec(text))) {
    const key = m[1];
    const value = m[2];
    if (!value.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) continue;
    const dot = key.lastIndexOf(".");
    if (dot <= 0) continue;
    return key.slice(0, dot);
  }
  return null;
}
/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripPlist(buf, opts = {}) {
  const removed = [];
  const copyThrough = (residual) => ({ text: undefined, removed, residual, confidence: "none" });
  // binary plist → structural pair surgery + canonical re-serialization
  if (buf.length >= 8 && buf.subarray(0, 8).toString("latin1") === "bplist00") {
    return stripBinaryPlist(buf, opts);
  }
  const text = buf.toString("utf8");
  if (!text.includes("<plist")) return copyThrough("not an XML plist — copied through");
  const ns = findDecoyNamespace(text);
  let out = text;
  let legacyCount = 0;
  out = out.replace(BLA_PAIR_RE, () => {
    legacyCount++;
    return "";
  });
  let nsCount = 0;
  if (ns) {
    const nsPairRe = new RegExp(
      `\\s*<key>\\s*${ns.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.([^<]+?)\\s*</key>\\s*${SCALAR_VALUE}`,
      "g",
    );
    out = out.replace(nsPairRe, () => {
      nsCount++;
      return "";
    });
  }
  if (legacyCount > 0) removed.push({ kind: "plist-bla-key", count: legacyCount });
  if (nsCount > 0) removed.push({ kind: "plist-enclave-decoy", count: nsCount });
  const leftovers = ANY_BLA_KEY_RE.test(out);
  const structuralLeft =
    ns !== null &&
    new RegExp(`<key>\\s*${ns.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.`).test(out);
  const count = legacyCount + nsCount;
  return {
    text: out,
    removed,
    residual: leftovers || structuralLeft
      ? "plist decoy keys with non-scalar values remain (array/dict) — reported, not removed"
      : count > 0 ? undefined : "no BLA keys found",
    confidence: count > 0 && !leftovers && !structuralLeft ? "high" : null,
  };
}

// ---------------------------------------------------------------------------
// binary plist (bplist00)
//
// BLA's protectBinaryPlist appends decoy key/value OBJECTS to the root dict
// and re-serializes the whole container (objects laid out contiguously from
// offset 8, fresh offset table, updated trailer widths/counts). Recovery is
// therefore semantic, same precedent as ASAR/archives: parse strictly, excise
// the decoy pairs (and their now-unreferenced objects), re-serialize
// canonically, self-verify. Surviving pairs are restored — scalar values byte
// for byte, containers with renumbered references.
// ---------------------------------------------------------------------------

const BPLIST_TRAILER_BYTES = 32;

function plistUIntWidth(value) {
  if (value <= 0xff) return 1;
  if (value <= 0xffff) return 2;
  return value <= 0xffffffff ? 4 : 8;
}
function writePlistUInt(bytes, value, offset, width) {
  if (width === 8) bytes.writeBigUInt64BE(BigInt(value), offset);
  else bytes.writeUIntBE(value, offset, width);
}
function readPlistUInt(bytes, offset, width) {
  if (offset < 0 || offset + width > bytes.length) throw new Error("integer bounds");
  let value = 0;
  for (const byte of bytes.subarray(offset, offset + width)) value = value * 256 + byte;
  if (!Number.isSafeInteger(value)) throw new Error("integer exceeds supported range");
  return value;
}
/** Marker size field: nib < 15 inline, else a following 0x1n integer object. */
function objectSize(object) {
  const count = object[0] & 15;
  if (count < 15) return { count, dataStart: 1 };
  if (object.length < 2 || (object[1] & 0xf0) !== 0x10) throw new Error("missing object length");
  const width = 2 ** (object[1] & 15);
  return { count: readPlistUInt(object, 2, width), dataStart: 2 + width };
}
/** Decode a string object (0x5n ASCII, 0x6n UTF-16BE, 0x7n UTF-8); null if not a string. */
export function decodeStringObject(object) {
  const type = object[0] >> 4;
  if (type !== 0x5 && type !== 0x6 && type !== 0x7) return null;
  let count;
  let dataStart;
  try {
    ({ count, dataStart } = objectSize(object));
  } catch {
    return null;
  }
  const byteCount = type === 0x6 ? count * 2 : count;
  if (byteCount > object.length - dataStart) return null;
  const data = object.subarray(dataStart, dataStart + byteCount);
  if (type === 0x6) return Buffer.from(data).swap16().toString("utf16le");
  return data.toString("utf8");
}
/** Mirror BLA's scalar set for pair excision: string/integer/real/data/bool. */
function isScalarObject(object) {
  const type = object[0] >> 4;
  if (type >= 0x1 && type <= 0x2) return true; // integer, real
  if (type === 0x4) return true; // data
  if (type >= 0x5 && type <= 0x7) return true; // strings
  if (type === 0x0 && (object[0] === 0x08 || object[0] === 0x09)) return true; // false/true
  return false;
}

/**
 * Parse a canonical binary plist, mirroring BLA's admission rules (bplist00
 * header, trailer widths/counts, contiguous unique object offsets, refs in
 * bounds). Also decodes every collection's references — the stripper needs
 * them for reachability, and anything BLA wrote always parses.
 * @param {Buffer} buf
 * @returns {{ objects: Buffer[], refs: Array<number[]|null>, rootId: number, refWidth: number, trailer: Buffer }}
 */
export function parseBplist(buf) {
  const reject = (reason) => { throw new Error(reason); };
  if (buf.length < 8 + BPLIST_TRAILER_BYTES || buf.subarray(0, 8).toString("latin1") !== "bplist00") {
    reject("missing bplist00 header or truncated container");
  }
  const trailerStart = buf.length - BPLIST_TRAILER_BYTES;
  const trailer = buf.subarray(trailerStart);
  const offsetWidth = trailer[6];
  const refWidth = trailer[7];
  const count = Number(trailer.readBigUInt64BE(8));
  const rootId = Number(trailer.readBigUInt64BE(16));
  const offsetsStart = Number(trailer.readBigUInt64BE(24));
  if (offsetWidth < 1 || offsetWidth > 8 || refWidth < 1 || refWidth > 8 ||
      count < 1 || rootId >= count || offsetsStart <= 8 || offsetsStart > trailerStart ||
      count !== (trailerStart - offsetsStart) / offsetWidth ||
      count >= 256 ** refWidth || offsetsStart >= 256 ** offsetWidth) {
    reject("invalid offset table or trailer");
  }
  const offsets = Array.from({ length: count }, (_, i) => readPlistUInt(buf, offsetsStart + i * offsetWidth, offsetWidth));
  const sorted = [...offsets].sort((a, b) => a - b);
  if (sorted[0] < 8 || sorted.at(-1) >= offsetsStart) reject("object offset out of bounds");
  const ends = new Map();
  sorted.forEach((offset, i) => {
    const next = sorted[i + 1] ?? offsetsStart;
    if (next === offset) reject("duplicate object offsets");
    ends.set(offset, next);
  });
  const objects = offsets.map((offset) => buf.subarray(offset, ends.get(offset)));
  const refs = objects.map((object) => {
    const type = object[0] >> 4;
    if (type < 0xa || type > 0xd) return null; // collections only (array/set/dict band)
    let size;
    let dataStart;
    try {
      ({ count: size, dataStart } = objectSize(object));
    } catch (e) {
      reject(`collection length: ${e.message}`);
    }
    const total = size * (type === 0xd ? 2 : 1);
    if (total * refWidth > object.length - dataStart) reject("truncated collection references");
    const list = [];
    for (let i = 0; i < total; i++) {
      const ref = readPlistUInt(object, dataStart + i * refWidth, refWidth);
      if (ref >= count) reject("collection reference out of bounds");
      list.push(ref);
    }
    return list;
  });
  return { objects, refs, rootId, refWidth, trailer: Buffer.from(trailer) };
}

function encodeSizedObject(typeNib, size, data) {
  if (size < 15) return Buffer.concat([Buffer.from([typeNib | size]), data]);
  const width = plistUIntWidth(size);
  const lenObj = Buffer.alloc(1 + width);
  lenObj[0] = 0x10 | Math.log2(width);
  writePlistUInt(lenObj, size, 1, width);
  return Buffer.concat([Buffer.from([typeNib | 15]), lenObj, data]);
}
function encodeRefs(typeNib, refs, width, isDict) {
  const data = Buffer.alloc(refs.length * width);
  refs.forEach((ref, i) => writePlistUInt(data, ref, i * width, width));
  return encodeSizedObject(typeNib, isDict ? refs.length / 2 : refs.length, data);
}
/** Recursive decoded-value equality: scalars byte-for-byte, containers ref-wise. */
function bplistValueEquals(parsedA, idA, parsedB, idB, depth = 0) {
  if (depth > 64) return false;
  const a = parsedA.objects[idA];
  const b = parsedB.objects[idB];
  const ta = a[0] >> 4;
  const tb = b[0] >> 4;
  if (ta !== tb) return false;
  if (ta >= 0xa) {
    const ra = parsedA.refs[idA];
    const rb = parsedB.refs[idB];
    if (!ra || !rb || ra.length !== rb.length) return false;
    // Both sides share the container layout (dicts: keys-then-values), so
    // element-wise recursion covers every key and value ref.
    for (let i = 0; i < ra.length; i++) {
      if (!bplistValueEquals(parsedA, ra[i], parsedB, rb[i], depth + 1)) return false;
    }
    return true;
  }
  return a.equals(b);
}

/**
 * Strip BLA's binary-plist decoys: excise legacy `BLA*` pairs and the
 * seed-derived namespace family (anchored on the enclave-authority value),
 * drop the decoy objects they referenced, re-serialize canonically.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripBinaryPlist(buf, opts = {}) {
  void opts; // filename reserved for report context; parity with other strippers
  const copyThrough = (residual, confidence = "none") => ({ text: undefined, removed: [], residual, confidence });
  let parsed;
  try {
    parsed = parseBplist(buf);
  } catch (e) {
    return copyThrough(`not a canonical binary plist (${e.message}); copied through unchanged`);
  }
  const { objects, refs, rootId, refWidth, trailer } = parsed;
  if ((objects[rootId][0] >> 4) !== 0xd) {
    return copyThrough("root object is not a dictionary — BLA plants nothing here; copied through unchanged");
  }
  const rootRefs = refs[rootId];
  const pairCount = rootRefs.length / 2;
  // bplist dict layout: ALL key refs first, then ALL value refs (BLA's own
  // writer emits [...keyRefs, ...valueRefs]).
  const keyRefs = rootRefs.slice(0, pairCount);
  const valRefs = rootRefs.slice(pairCount);
  const keyStrings = keyRefs.map((ref) => decodeStringObject(objects[ref]));
  // Seed-independent anchor: the enclave-authority value names the namespace.
  let ns = null;
  for (let i = 0; i < pairCount && ns === null; i++) {
    const key = keyStrings[i];
    if (key === null) continue;
    const valStr = decodeStringObject(objects[valRefs[i]]);
    if (valStr && valStr.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) {
      const dot = key.lastIndexOf(".");
      if (dot > 0) ns = key.slice(0, dot);
    }
  }
  const removePair = new Array(pairCount).fill(false);
  let legacyCount = 0;
  let nsCount = 0;
  let nonscalarLeft = 0;
  for (let i = 0; i < pairCount; i++) {
    const key = keyStrings[i];
    if (key === null) continue;
    const isLegacy = LEGACY_BLA_KEY_RE.test(key);
    const isNs = ns !== null && key.startsWith(`${ns}.`);
    if (!isLegacy && !isNs) continue;
    if (isScalarObject(objects[valRefs[i]])) {
      removePair[i] = true;
      if (isLegacy) legacyCount++;
      else nsCount++;
    } else {
      nonscalarLeft++;
    }
  }
  if (legacyCount === 0 && nsCount === 0) {
    return copyThrough(
      nonscalarLeft > 0
        ? "BLA-shaped keys with non-scalar values remain — reported, not removed"
        : "no BLA decoy keys found",
      nonscalarLeft > 0 ? null : "medium",
    );
  }
  // Excise pairs; collect the object references they held.
  const keptKeyRefs = [];
  const keptValRefs = [];
  const candidateRefs = new Set();
  for (let i = 0; i < pairCount; i++) {
    if (removePair[i]) {
      candidateRefs.add(keyRefs[i]);
      candidateRefs.add(valRefs[i]);
    } else {
      keptKeyRefs.push(keyRefs[i]);
      keptValRefs.push(valRefs[i]);
    }
  }
  // Drop a candidate only when NOTHING references it anymore (including
  // unreachable orphans — never dangle a reference, never drop shared content).
  // The root is scanned with its post-removal refs: the pairs being excised
  // are exactly what stops referencing the decoy objects.
  const referencedByKept = new Set();
  const rootSurvivorRefs = [...keptKeyRefs, ...keptValRefs];
  objects.forEach((_, id) => {
    if (candidateRefs.has(id)) return;
    if (id === rootId) {
      for (const ref of rootSurvivorRefs) referencedByKept.add(ref);
    } else {
      for (const ref of refs[id] ?? []) referencedByKept.add(ref);
    }
  });
  const dropped = new Set([...candidateRefs].filter((id) => !referencedByKept.has(id)));
  const idMap = new Map();
  let nextId = 0;
  objects.forEach((_, id) => {
    if (!dropped.has(id)) idMap.set(id, nextId++);
  });
  // Re-encode: scalars byte-for-byte, collections with renumbered refs, root
  // rebuilt from the surviving pairs.
  const encoded = [];
  for (let id = 0; id < objects.length; id++) {
    if (dropped.has(id)) continue;
    if (id === rootId) {
      encoded.push(encodeRefs(0xd0, [...keptKeyRefs, ...keptValRefs].map((ref) => idMap.get(ref)), refWidth, true));
    } else if (refs[id] !== null) {
      const typeNib = objects[id][0] & 0xf0;
      encoded.push(encodeRefs(typeNib, refs[id].map((ref) => idMap.get(ref)), refWidth, typeNib === 0xd0));
    } else {
      encoded.push(Buffer.from(objects[id]));
    }
  }
  let tableStart = 8;
  const newOffsets = encoded.map((object) => {
    const offset = tableStart;
    tableStart += object.length;
    return offset;
  });
  const newOffsetWidth = plistUIntWidth(tableStart);
  const table = Buffer.alloc(newOffsets.length * newOffsetWidth);
  newOffsets.forEach((offset, i) => writePlistUInt(table, offset, i * newOffsetWidth, newOffsetWidth));
  const newTrailer = Buffer.from(trailer);
  newTrailer[6] = newOffsetWidth;
  newTrailer[7] = refWidth; // only shrinks are possible; keep the existing width
  newTrailer.writeBigUInt64BE(BigInt(encoded.length), 8);
  newTrailer.writeBigUInt64BE(BigInt(idMap.get(rootId)), 16);
  newTrailer.writeBigUInt64BE(BigInt(tableStart), 24);
  const out = Buffer.concat([Buffer.from("bplist00", "ascii"), ...encoded, table, newTrailer]);
  // --- self-verification (no clean baseline: format invariants + pair preservation) ---
  let outParsed;
  try {
    outParsed = parseBplist(out);
  } catch (e) {
    return copyThrough(`internal error: rebuilt plist failed re-parse (${e.message}); copied through unchanged`, "low");
  }
  if ((outParsed.objects[outParsed.rootId][0] >> 4) !== 0xd) {
    return copyThrough("internal error: rebuilt root is not a dictionary; copied through unchanged", "low");
  }
  const outRootRefs = outParsed.refs[outParsed.rootId];
  if (outRootRefs.length !== keptKeyRefs.length + keptValRefs.length) {
    return copyThrough("internal error: rebuilt root pair count mismatch; copied through unchanged", "low");
  }
  const outPairCount = outRootRefs.length / 2;
  const outKeyStrings = outRootRefs.slice(0, outPairCount).map((ref) => decodeStringObject(outParsed.objects[ref]));
  const inKeyStrings = keyStrings.filter((_, i) => !removePair[i]);
  for (let i = 0; i < outPairCount; i++) {
    if (outKeyStrings[i] === null || outKeyStrings[i] !== inKeyStrings[i]) {
      return copyThrough("internal error: surviving keys changed in re-serialization; copied through unchanged", "low");
    }
    if (!bplistValueEquals(parsed, keptValRefs[i], outParsed, outRootRefs[outPairCount + i])) {
      return copyThrough("internal error: surviving value changed in re-serialization; copied through unchanged", "low");
    }
  }
  // Decoy-trait scan over the whole object table (shared-content leftovers).
  const leftovers = [];
  for (const object of outParsed.objects) {
    const s = decodeStringObject(object);
    if (s === null) continue;
    if (LEGACY_BLA_KEY_RE.test(s)) leftovers.push(`legacy key "${s.slice(0, 32)}"`);
    else if (s.includes(ENCLAVE_AUTHORITY_VALUE_PREFIX)) leftovers.push("enclave-authority value");
  }
  const removed = [];
  if (legacyCount > 0) removed.push({ kind: "plist-bla-key", count: legacyCount });
  if (nsCount > 0) removed.push({ kind: "plist-enclave-decoy", count: nsCount });
  const residualParts = [];
  if (nonscalarLeft > 0) residualParts.push(`${nonscalarLeft} BLA-shaped pair(s) with non-scalar values kept (reported, not removed)`);
  if (leftovers.length > 0) residualParts.push(`${leftovers.length} BLA-shaped string object(s) remain (shared with surviving content): ${leftovers.slice(0, 3).join(", ")}`);
  return {
    text: out,
    removed,
    residual: residualParts.length ? residualParts.join("; ") : undefined,
    confidence: residualParts.length ? "medium" : "high",
    stats: { pairsBefore: pairCount, pairsRemoved: legacyCount + nsCount, pairsKept: pairCount - legacyCount - nsCount, objectsDropped: dropped.size },
  };
}
