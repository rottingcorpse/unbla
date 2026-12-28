/**
 * unbla — WebAssembly deception stripper.
 *
 * BLA's WASM shield appends custom sections (chaff manifests, canary honeypots,
 * system-diagnostic rabbit holes, a honey "name" section, symbol/ABI decoy
 * indexes). Custom sections do NOT affect WebAssembly.validate() or export
 * execution, so dropping the BLA ones is functionally safe.
 *
 * Additive layers removed: BLA custom sections, export-flood decoy entries,
 * and the opaque-false "bytecode flower" blocks injected into every function
 * body (removed structurally; guarded by WebAssembly.validate()).
 *
 * BLA's transformative WASM protections (export renaming, XOR seals, sealed
 * payloads) are NOT invertible without the seed/key; those are reported as
 * residual, not faked.
 *
 * Tier 4 exception: BLA-lint-shaped XOR-mask sidecar entitlement packs (a
 * masked blob with its plaintext 32-byte mask beside it in a data section)
 * ARE invertible keylessly — unbla unmasks them statically and reports the
 * recovered payload. The data section itself is left byte-exact: the runtime
 * XOR needs the original bytes.
 *
 * Section names BLA writes are seed-derived but share prefixes:
 *   pkg.manifest.*, vendor.attest.*, telemetry.lease.*, runtime.diag.*,
 *   symbol.index.*, abi.descriptor.*, plus a honey "name" section.
 * We match by prefix AND by BLA markers in the payload (belt and braces).
 */

const BLA_SECTION_PREFIXES = [
  "pkg.manifest.", "vendor.attest.", "telemetry.lease.", "runtime.diag.",
  "symbol.index.", "abi.descriptor.",
];
const BLA_PAYLOAD_MARKERS = [
  "bla-wasm-enclave-shield", "TELEMETRY_ATTESTATION_LEASE", "RUNTIME_DIAGNOSTIC_TELEMETRY",
  "canaryTokens", "enclave-delegation", "enclave_build_id", "ENCLAVE-ATTESTATION",
  "verifyEnclaveAttestationSeal_", "assertAbiCompatibilityShim_", "cognitiveArmor",
  "ambiguousTransportEndpoints", "conflictingQueryEndpoints",
  "tee_hardware_enclave_transport_stub",
];

/**
 * BLA 3.15+ honey "name" section: Subsection 0 carries a seed-derived module
 * name `<stem>_<hex6>` (from BLA's fixed stem pool) and Subsection 1 binds
 * decoy function names to defined function indices. With the fixed
 * `bla-wasm-*` schema strings retired, the payload carries no marker, so the
 * honey section is recognized structurally: it is present alongside the other
 * BLA custom sections (prefix/marker matched pre-scan) and its module name has
 * the `<stem>_<hex6>` shape.
 */
function wasmNameSectionModuleName(data) {
  // Subsections: id(1) size(uleb) payload... Subsection 0 = module name.
  let p = 0;
  try {
    while (p < data.length) {
      const id = data[p++];
      const sizeR = decodeLeb128(data, p);
      const size = Number(sizeR.value);
      const end = sizeR.next + size;
      if (!Number.isFinite(size) || end > data.length) return null;
      if (id === 0) {
        const lenR = decodeLeb128(data, sizeR.next);
        const len = Number(lenR.value);
        const start = lenR.next;
        if (!Number.isFinite(len) || start + len > end) return null;
        return decodeUtf8(data, start, len);
      }
      p = end;
    }
  } catch { /* malformed name section: not recognized */ }
  return null;
}
const WASM_HONEY_MODULE_NAME_RE = /^[a-z][a-z0-9_]*_[0-9a-f]{6}$/;

/** Does this module carry any BLA custom section (prefix or payload marker)? */
function wasmHasBlaCustomSection(src) {
  let offset = 8;
  while (offset < src.length) {
    const sectionId = src[offset];
    const sizeRes = decodeLeb128(src, offset + 1);
    const size = Number(sizeRes.value);
    const sectionEnd = sizeRes.next + size;
    if (!Number.isFinite(size) || sectionEnd > src.length) return false;
    if (sectionId === 0) {
      const nameRes = decodeLeb128(src, sizeRes.next);
      const nameLen = Number(nameRes.value);
      const name = decodeUtf8(src, nameRes.next, nameLen);
      const dataStart = nameRes.next + nameLen;
      if (BLA_SECTION_PREFIXES.some((p) => name.startsWith(p))) return true;
      const dataStr = src.subarray(dataStart, sectionEnd).toString("latin1");
      if (BLA_PAYLOAD_MARKERS.some((m) => dataStr.includes(m))) return true;
    }
    offset = sectionEnd;
  }
  return false;
}

// BLA's export-flood decoys (planWasmExportNameDecoys, wasm.ts): names of the
// shape `enclave_export_<4-hex-tag>_<i>_<vocab-padded-name>`, aliasing a real
// function index. At bankrupt intensity each name is padded to ~12 KB, so the
// flood alone can add megabytes to the export section. Real application exports
// never carry this prefix, so dropping these is additive and behaviour-preserving.
const BLA_DECOY_EXPORT_RE = /^enclave_export_[0-9a-f]{4}_\d+_/;
// BLA's bankruptcy rename format (renameWasmExports, wasm.ts): real exports
// renamed to `<prefix>_<4-hex-tag>_<snake_identifier>` where prefix is one of
// BLA's mundane stems (legacy builds used `ops_`). The rename is transformative
// (original names live only in BLA's rename map), so we report, never rewrite.
const BLA_RENAME_RE =
  /^(?:ops|rt|core|sys|drv|util|mod|sub|aux|cfg|io|net|mem|str|buf|tbl|seq|idx|ctx|env|pkg)_[0-9a-f]{4}_[a-z][a-z0-9_]*$/;

// ---------------------------------------------------------------------------
// Tier 4 — XOR-mask sidecar entitlement packs (keyless recovery).
//
// BLA's own lint (wasm-xor-mask-sidecar-lint, round-6 red-team residual)
// documents an entitlement pack stored in a WASM data section as
// `masked_blob || plaintext_mask`: the 32-byte mask sits beside the blob, so
// the pack can be XOR-unmasked with no key and no export call — bankrupt
// export rename does not help against it. unbla performs that static unmask
// and reports the recovered payload (BLA harden only ships this shape under
// --allow-wasm-xor-mask-sidecar; the shield itself is additive, so the pack
// survives hardening untouched).
//
// Layout + entropy bars mirror BLA 3.8.0's lint exactly (ground-truthed):
//   plain = salt_i32LE @0 | rounds_u8 @4 | pad 3 | 4 × word_i32LE @8..23
//           | clen_u16LE @24 | cipher @26..26+clen,  N = 26 + clen
//   masked[i] = plain[i] ^ mask[i % 32]
const MASK_LEN = 32;
const MIN_BLOB = 40;
const MAX_BLOB = 120;

function maskEntropyOk(mask) {
  if (mask.length !== MASK_LEN) return false;
  let zeros = 0;
  for (const b of mask) if (b === 0) zeros++;
  if (zeros > 6) return false;
  return new Set(mask).size >= 16;
}

function maskedBlobEntropyOk(blob) {
  let zeros = 0;
  for (const b of blob) if (b === 0) zeros++;
  if (zeros > Math.floor(blob.length / 8)) return false;
  return new Set(blob).size >= Math.floor(blob.length / 2);
}

/** Numeric unsigned LEB128 at `pos` (data-section sizes/lengths). */
function readUlebAt(buf, pos) {
  let value = 0, shift = 0;
  while (pos < buf.length) {
    const b = buf[pos++];
    value |= (b & 0x7f) << shift;
    shift += 7;
    if (!(b & 0x80)) break;
  }
  return { value, next: pos };
}

/** Signed LEB128 (i32.const offsets in active data segments). */
function decodeI32Leb(buf, offset) {
  let result = 0, shift = 0, pos = offset, byte;
  do {
    byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    shift += 7;
  } while (byte & 0x80 && pos < buf.length);
  if (shift < 32 && (byte & 0x40)) result -= 1 << shift; // sign-extend
  return { value: result, next: pos };
}

/**
 * Extract active data-segment payloads (port of BLA's lint extractor):
 * section id 11, segment count, per segment: flags (0/2 active with a memOff
 * expression; passive/declarative skipped), offset expr, uleb length, payload.
 */
function extractDataPayloads(buf) {
  const out = [];
  let off = 8;
  while (off < buf.length) {
    const id = buf[off++];
    const { value: size, next: afterSize } = readUlebAt(buf, off);
    const start = afterSize;
    const end = afterSize + size;
    if (end > buf.length) break;
    if (id === 11) {
      let p = start;
      try {
        const { value: count, next: afterCount } = readUlebAt(buf, p);
        p = afterCount;
        for (let i = 0; i < count && p < end; i++) {
          const flags = buf[p++];
          let memOff = 0;
          if (flags === 0 || flags === 2) {
            if (flags === 2) p = readUlebAt(buf, p).next; // memory index
            if (buf[p] === 0x41) {
              p++;
              const offRes = decodeI32Leb(buf, p);
              memOff = offRes.value;
              p = offRes.next;
              if (buf[p] === 0x0b) p++;
            } else {
              while (p < end && buf[p] !== 0x0b) p++;
              if (p < end) p++;
            }
          } else {
            p += readUlebAt(buf, p).value; // passive/declarative body
            continue;
          }
          const { value: dlen, next: afterLen } = readUlebAt(buf, p);
          p = afterLen;
          if (p + dlen > end) break;
          out.push({ memOff, payload: Buffer.from(buf.subarray(p, p + dlen)) });
          p += dlen;
        }
      } catch {
        // malformed data section — ignore (mirrors the lint's tolerance)
      }
    }
    off = end;
  }
  return out;
}

/**
 * Detect a pack at payload[base..]; on hit return the fully recovered pack.
 * Layout gates identical to BLA's looksLikeXorMaskedEntitlementPack.
 */
function recoverPackAt(payload, base) {
  const maxN = Math.min(MAX_BLOB, payload.length - base - MASK_LEN);
  for (let n = MIN_BLOB; n <= maxN; n++) {
    const mask = payload.subarray(base + n, base + n + MASK_LEN);
    if (!maskEntropyOk(mask)) continue;
    if (!maskedBlobEntropyOk(payload.subarray(base, base + n))) continue;
    const plain = Buffer.alloc(n);
    for (let i = 0; i < n; i++) plain[i] = payload[base + i] ^ mask[i % MASK_LEN];
    if (plain[5] || plain[6] || plain[7]) continue;
    const rounds = plain[4];
    if (rounds < 8 || rounds > 200) continue;
    const clen = plain.readUInt16LE(24);
    if (clen < 8 || clen > 200) continue;
    if (26 + clen !== n) continue;
    const words = [8, 12, 16, 20].map((o) => plain.readInt32LE(o));
    if (words.filter((w) => w !== 0).length < 2) continue;
    let nonPrint = 0;
    for (let i = 26; i < n; i++) {
      const b = plain[i];
      if (b < 0x20 || b > 0x7e) nonPrint++;
    }
    if (nonPrint < Math.max(2, Math.floor(clen * 0.25))) continue;
    return { blobLen: n, rounds, clen, salt: plain.readInt32LE(0), words, cipher: plain.subarray(26) };
  }
  return null;
}

/**
 * Recover every XOR-masked entitlement pack in a WASM image — keyless, no
 * export call (the mask sits beside the blob). Mirrors BLA's lint scan: base
 * 0 for small payloads, bases [0, 64, 128, 256] beyond 256 bytes.
 */
export function recoverXorMaskedPacks(buf) {
  if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) return [];
  const hits = [];
  const seen = new Set();
  for (const { memOff, payload } of extractDataPayloads(buf)) {
    const bases = payload.length > 256 ? [0, 64, 128, 256] : [0];
    for (const base of bases) {
      if (base >= payload.length) continue;
      const pack = recoverPackAt(payload, base);
      if (!pack) continue;
      const at = memOff + base;
      if (seen.has(at)) continue;
      seen.add(at);
      hits.push({ memOff: at, ...pack });
    }
  }
  return hits;
}

// Fixed deterministic pack bytes (fixture-reproducible), mirroring BLA's lint
// test parameters: 31-byte cipher + 32-byte full-entropy mask.
const TIER4_CIPHER = Buffer.from([
  0x9a, 0x11, 0xf3, 0x07, 0x5c, 0x88, 0x2e, 0xd1, 0x64, 0xbb, 0x09, 0xe7,
  0x35, 0xa2, 0x70, 0x18, 0xcd, 0x4f, 0x96, 0x23, 0x6b, 0xe0, 0x57, 0x8c,
  0xf9, 0x14, 0xa6, 0x3d, 0x72, 0xeb, 0x05,
]);
const TIER4_MASK = Buffer.from([
  0x37, 0xa5, 0x5c, 0xe3, 0x91, 0x28, 0xd6, 0x4b, 0x7f, 0x13, 0xae, 0x60,
  0xc9, 0x35, 0x82, 0x5e, 0x1a, 0xb7, 0x44, 0xef, 0x76, 0x0d, 0xa3, 0x38,
  0x5f, 0xc6, 0x90, 0x2b, 0x67, 0xdc, 0x41, 0x88,
]);

/**
 * Build a minimal valid WASM carrying a BLA-lint-shaped XOR-mask entitlement
 * pack: one active data segment = masked(blob) || plaintext mask (or blob only
 * with `omitMaskSidecar` — round-7 key-dependent style), plus a `ping` export
 * returning 42 so behaviour stays probeable. Ground-truth mirror of BLA's
 * buildTestWasmWithXorMaskSidecar (wasm-xor-mask-sidecar-lint.ts); used by the
 * unit tests, the hardrail, and the wasm-xor-mask fixture recipe. Pass
 * `dataPayload` to override the segment bytes entirely (false-positive cases).
 */
export function buildTestWasmWithXorMaskPack(opts = {}) {
  const salt = opts.salt ?? -1378167267;
  const rounds = opts.rounds ?? 40;
  const words = opts.words ?? [1041213620, -2107783877, -126968763, -156377045];
  const cipher = opts.cipher ?? TIER4_CIPHER;
  const mask = opts.mask ?? TIER4_MASK;
  const omitMaskSidecar = opts.omitMaskSidecar ?? false;
  const n = 26 + cipher.length;
  const plain = Buffer.alloc(n);
  plain.writeInt32LE(salt | 0, 0);
  plain[4] = rounds & 0xff;
  plain.writeInt32LE(words[0] | 0, 8);
  plain.writeInt32LE(words[1] | 0, 12);
  plain.writeInt32LE(words[2] | 0, 16);
  plain.writeInt32LE(words[3] | 0, 20);
  plain.writeUInt16LE(cipher.length, 24);
  cipher.copy(plain, 26);
  const masked = Buffer.alloc(n);
  for (let i = 0; i < n; i++) masked[i] = plain[i] ^ mask[i % 32];
  const dataPayload = opts.dataPayload ?? (omitMaskSidecar ? masked : Buffer.concat([masked, mask]));

  const uleb = (v) => { const out = []; do { let b = v & 0x7f; v >>>= 7; if (v > 0) b |= 0x80; out.push(b); } while (v > 0); return out; };
  const section = (id, body) => [id, ...uleb(body.length), ...body];
  const bytes = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 0, 1, 0x7f]),                        // type: () -> i32
    ...section(3, [1, 0]),                                       // func[0]: type 0
    ...section(5, [1, 0, 1]),                                    // mem: 1 page min
    ...section(7, [1, 4, 0x70, 0x69, 0x6e, 0x67, 0x00, 0x00]),   // export "ping"
    ...section(10, [1, 4, 0, 0x41, 0x2a, 0x0b]),                 // code: i32.const 42
    ...section(11, [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(dataPayload.length), ...dataPayload]),
  ]);
  if (!WebAssembly.validate(bytes)) throw new Error("built test wasm is invalid");
  return { bytes, plain, masked, mask, cipher, salt, rounds, words };
}

function encodeLeb128(value) {
  let v = BigInt(value);
  const bytes = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) b |= 0x80;
    bytes.push(b);
  } while (v > 0n);
  return Buffer.from(bytes);
}

function decodeLeb128(buf, offset) {
  let result = 0n, shift = 0n, pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7n;
  }
  return { value: result, next: pos };
}

function decodeUtf8(buf, offset, length) {
  return buf.subarray(offset, offset + length).toString("utf8");
}

/**
 * Scan/rewrite an export section (id 7): BLA decoy export entries are removed,
 * remaining entries whose names match BLA's rename format are counted so the
 * caller can report them as residual. Returns { buffer, dropped, suspects }
 * where buffer is null when no decoy entries were dropped (caller keeps the
 * section byte-exact).
 */
function rewriteExportSection(buf, sectionStart, sectionEnd) {
  const payloadStart = sectionStart + 1; // section id byte
  let pos = payloadStart;
  // section size LEB
  let sizeRes = decodeLeb128(buf, pos);
  pos = sizeRes.next;
  let countRes = decodeLeb128(buf, pos);
  let count = Number(countRes.value);
  pos = countRes.next;
  const kept = [];
  let dropped = 0;
  let suspects = 0;
  for (let n = 0; n < count && pos < sectionEnd; n++) {
    const nameRes = decodeLeb128(buf, pos);
    const nameLen = Number(nameRes.value);
    const nameStart = nameRes.next;
    const name = decodeUtf8(buf, nameStart, nameLen);
    pos = nameStart + nameLen;
    // kind byte + function index LEB
    const kind = buf[pos];
    pos++;
    const idxRes = decodeLeb128(buf, pos);
    pos = idxRes.next;
    if (BLA_DECOY_EXPORT_RE.test(name)) {
      dropped++;
      continue;
    }
    if (BLA_RENAME_RE.test(name)) suspects++;
    kept.push({ name, kind, index: idxRes.value });
  }
  if (dropped === 0) return { buffer: null, dropped: 0, suspects };
  const parts = [encodeLeb128(count - dropped)];
  for (const e of kept) {
    const nameBuf = Buffer.from(e.name, "utf8");
    parts.push(encodeLeb128(nameBuf.length), nameBuf, Buffer.from([e.kind]), encodeLeb128(e.index));
  }
  const payload = Buffer.concat(parts);
  const header = Buffer.alloc(1 + encodeLeb128(payload.length).length);
  header[0] = 7;
  encodeLeb128(payload.length).copy(header, 1);
  return { buffer: Buffer.concat([header, payload]), dropped, suspects };
}

// ---------------------------------------------------------------------------
// WASM bytecode flower removal (BLA injectWasmBytecodeFlowerInstructions).
//
// BLA sandwiches every hardened function body with stack-neutral opaque-false
// blocks:  <guard expr> if (void) <pure dead body> end.
// The guard is one of a small set of algebraic always-zero identities
// (buildWasmOpaqueFlowerBlock). We decode the instruction stream, verify the
// guard matches one of those identities structurally (constants checked) and
// that the dead body is pure and branch-contained, then remove the block. The
// rewritten module is re-validated with WebAssembly.validate() before use.
// ---------------------------------------------------------------------------
function decodeSleb(buf, pos, bits) {
  let result = 0n, shift = 0n, byte;
  do {
    if (pos >= buf.length) return null;
    byte = buf[pos++];
    result |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
  } while (byte & 0x80);
  if (shift < BigInt(bits) && (byte & 0x40)) result |= -1n << shift;
  const mod = 1n << BigInt(bits);
  result = ((result % mod) + mod) % mod;
  if (result >= mod >> 1n) result -= mod;
  return { value: result, next: pos };
}
function decodeOneWasmInstr(buf, pos) {
  const start = pos;
  const op = buf[pos++];
  const imm = {};
  const uleb = () => {
    const r = decodeLeb128(buf, pos);
    if (r.next > buf.length || r.next === pos && buf[pos] === undefined) return null;
    const byte = buf[pos];
    if (byte === undefined) return null;
    pos = r.next;
    return Number(r.value);
  };
  switch (op) {
    case 0x02: case 0x03: case 0x04: {
      const b = buf[pos];
      if (b === undefined) return null;
      if (b === 0x40 || b === 0x7f || b === 0x7e || b === 0x7d || b === 0x7c || b === 0x7b || b === 0x70 || b === 0x6f) {
        imm.blockType = b; pos++;
      } else {
        const r = decodeSleb(buf, pos, 33);
        if (!r) return null;
        pos = r.next; imm.blockType = r.value;
      }
      break;
    }
    case 0x00: case 0x01: // unreachable, nop
    case 0x05: case 0x0b: case 0x0f: case 0x1a: case 0x1b:
      break;
    case 0x0c: case 0x0d: {
      const d = uleb(); if (d === null) return null;
      imm.depth = d; break;
    }
    case 0x0e: {
      const n = uleb(); if (n === null) return null;
      const targets = [];
      for (let i = 0; i <= n; i++) { const d = uleb(); if (d === null) return null; targets.push(d); }
      imm.targets = targets; break;
    }
    case 0x10: case 0xd2: { const v = uleb(); if (v === null) return null; imm.index = v; break; }
    case 0x11: { const a = uleb(); if (a === null) return null; const b = uleb(); if (b === null) return null; imm.typeIdx = a; imm.tableIdx = b; break; }
    case 0x12: { const v = uleb(); if (v === null) return null; imm.index = v; break; } // return_call
    case 0x13: { const a = uleb(); if (a === null) return null; const b = uleb(); if (b === null) return null; imm.typeIdx = a; imm.tableIdx = b; break; } // return_call_indirect
    case 0x1c: { const n = uleb(); if (n === null || pos + n > buf.length) return null; imm.count = n; pos += n; break; }
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26: {
      const v = uleb(); if (v === null) return null; imm.index = v; break;
    }
    case 0x28: case 0x29: case 0x2a: case 0x2b: case 0x2c: case 0x2d: case 0x2e: case 0x2f:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37:
    case 0x38: case 0x39: case 0x3a: case 0x3b: case 0x3c: case 0x3d: case 0x3e: {
      const a = uleb(); if (a === null) return null; const o = uleb(); if (o === null) return null;
      imm.align = a; imm.offset = o; break;
    }
    case 0x3f: case 0x40: { const v = uleb(); if (v === null) return null; imm.memidx = v; break; }
    case 0x41: { const r = decodeSleb(buf, pos, 32); if (!r) return null; pos = r.next; imm.value = r.value; break; }
    case 0x42: { const r = decodeSleb(buf, pos, 64); if (!r) return null; pos = r.next; imm.value = r.value; break; }
    case 0x43: if (pos + 4 > buf.length) return null; imm.value = buf.readFloatLE(pos); pos += 4; break;
    case 0x44: if (pos + 8 > buf.length) return null; imm.value = buf.readDoubleLE(pos); pos += 8; break;
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: break;
    case 0xd0: { const r = decodeSleb(buf, pos, 33); if (!r) return null; pos = r.next; break; }
    case 0xd1: break;
    case 0xfc: {
      // Bulk-memory / saturating-truncation prefix (wasm 2.0). Parse the
      // subopcode so the tokenizer can walk real compiler-emitted bodies
      // (Rust/Clang emit memory.copy/fill etc.) instead of bailing out and
      // skipping flower removal for every function that contains one.
      const sub = uleb(); if (sub === null) return null;
      imm.subop = sub;
      if (sub <= 7) break; // i32/i64 trunc_sat
      else if (sub === 8) { const d = uleb(); const m = uleb(); if (d === null || m === null) return null; } // memory.init dataidx memidx
      else if (sub === 9) { const d = uleb(); if (d === null) return null; } // data.drop
      else if (sub === 10) { const d = uleb(); const s = uleb(); if (d === null || s === null) return null; } // memory.copy
      else if (sub === 11) { const m = uleb(); if (m === null) return null; } // memory.fill
      else if (sub === 12) { const e = uleb(); const t = uleb(); if (e === null || t === null) return null; } // table.init
      else if (sub === 13) { const e = uleb(); if (e === null) return null; } // elem.drop
      else if (sub === 14) { const d = uleb(); const s = uleb(); if (d === null || s === null) return null; } // table.copy
      else if (sub >= 15 && sub <= 17) { const t = uleb(); if (t === null) return null; } // table.grow/size/fill
      else return null;
      break;
    }
    default:
      if (op >= 0x45 && op <= 0xc4) break; // numeric ops (MVP + sign-extension)
      return null;
  }
  return { op, imm, start, end: pos };
}
function tokenizeWasmBody(body, codeStart) {
  const tokens = [];
  let pos = codeStart;
  let level = 0;
  let closed = false;
  while (pos < body.length) {
    const ins = decodeOneWasmInstr(body, pos);
    if (!ins) return null;
    let tokLevel = level;
    if (ins.op === 0x02 || ins.op === 0x03 || ins.op === 0x04) {
      level++;
    } else if (ins.op === 0x0b) {
      level--;
      tokLevel = level;
      if (level < 0) closed = true;
    }
    tokens.push({ ...ins, level: tokLevel });
    pos = ins.end;
    if (closed) break;
  }
  if (!closed || pos !== body.length) return null;
  return tokens;
}
function wasmTokenKey(t) {
  switch (t.op) {
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26:
      return `${t.op}:${t.imm.index}`;
    case 0x41: case 0x42:
      return `${t.op}:${t.imm.value}`;
    default:
      return `${t.op}`;
  }
}
/**
 * Structural match against buildWasmOpaqueFlowerBlock's algebraic always-zero
 * guard identities. Returns true only when the exact template + constants hold.
 */
function matchFlowerGuard(g, paramTypes) {
  const n = g.length;
  if (n === 0) return false;
  const C = (i, v) => g[i].op === 0x41 && g[i].imm.value === BigInt(v);
  const C64 = (i, v) => g[i].op === 0x42 && g[i].imm.value === BigInt(v);
  const i32Param = (i) => g[i].op === 0x20 && paramTypes[g[i].imm.index] === 0x7f;
  const i64Param = (i) => g[i].op === 0x20 && paramTypes[g[i].imm.index] === 0x7e;
  const K = (i) => wasmTokenKey(g[i]);
  const same = (a, b) => K(a) === K(b);
  // T0 — 0-param: ((oddK^2) & 7) ^ 1 === 0
  if (n === 7 && g[0].op === 0x41 && g[1].op === 0x41 && g[0].imm.value === g[1].imm.value &&
      (g[0].imm.value & 1n) === 1n && g[2].op === 0x6c && C(3, 7) && g[4].op === 0x71 &&
      C(5, 1) && g[6].op === 0x73) return true;
  // T1 — i32 mode 0: (((x^m)|1)^2 & 7) ^ 1 === 0
  if (n === 15 && i32Param(0) && g[1].op === 0x41 && g[2].op === 0x73 && C(3, 1) && g[4].op === 0x72 &&
      same(0, 5) && same(1, 6) && same(2, 7) && same(3, 8) && same(4, 9) &&
      g[10].op === 0x6c && C(11, 7) && g[12].op === 0x71 && C(13, 1) && g[14].op === 0x73) return true;
  // T2 — i32 mode 1: (y*(y+1)) & 1 === 0
  if (n === 11 && i32Param(0) && g[1].op === 0x41 && g[2].op === 0x73 &&
      same(0, 3) && same(1, 4) && same(2, 5) && C(6, 1) && g[7].op === 0x6a && g[8].op === 0x6c &&
      C(9, 1) && g[10].op === 0x71) return true;
  // T3 — i32 mode 2: ((z^4) & 15) ^ 1 === 0
  if (n === 27 && i32Param(0) && g[1].op === 0x41 && g[2].op === 0x73 && C(3, 1) && g[4].op === 0x72 &&
      same(0, 5) && same(1, 6) && same(2, 7) && same(3, 8) && same(4, 9) && g[10].op === 0x6c &&
      same(0, 11) && same(1, 12) && same(2, 13) && same(3, 14) && same(4, 15) &&
      same(0, 16) && same(1, 17) && same(2, 18) && same(3, 19) && same(4, 20) && g[21].op === 0x6c &&
      g[22].op === 0x6c && C(23, 15) && g[24].op === 0x71 && C(25, 1) && g[26].op === 0x73) return true;
  // T4 — i32 mode 3: ((u | (u - 1)) <u (u ^ (u - 1))) === 0
  if (n === 19 && i32Param(0) && g[1].op === 0x41 && g[2].op === 0x73 &&
      same(0, 3) && same(1, 4) && same(2, 5) && C(6, 1) && g[7].op === 0x6b && g[8].op === 0x72 &&
      same(0, 9) && same(1, 10) && same(2, 11) &&
      same(0, 12) && same(1, 13) && same(2, 14) && C(15, 1) && g[16].op === 0x6b &&
      g[17].op === 0x73 && g[18].op === 0x49) return true;
  // T5 — i32 mode 4: ((x ^ k) + ((x & k) << 1)) - (x + k) === 0
  if (n === 13 && i32Param(0) && g[1].op === 0x41 && g[2].op === 0x73 &&
      same(0, 3) && same(1, 4) && g[5].op === 0x71 && C(6, 1) && g[7].op === 0x74 && g[8].op === 0x6a &&
      same(0, 9) && same(1, 10) && g[11].op === 0x6a && g[12].op === 0x6b) return true;
  // T6 — i64: (((x^m)|1)^2 & 7) ^ 1 === 0n -> i64.eqz -> i32.eqz
  if (n === 17 && i64Param(0) && g[1].op === 0x42 && g[2].op === 0x85 && C64(3, 1) && g[4].op === 0x84 &&
      same(0, 5) && same(1, 6) && same(2, 7) && same(3, 8) && same(4, 9) &&
      g[10].op === 0x7e && C64(11, 7) && g[12].op === 0x83 && C64(13, 1) && g[14].op === 0x85 &&
      g[15].op === 0x50 && g[16].op === 0x45) return true;
  return false;
}
/** Dead body must be pure (no calls/memory/global/local mutation) and branch-contained. */
function validFlowerBody(tokens, startIdx, endIdx, ifLevel, paramCount) {
  for (let i = startIdx; i < endIdx; i++) {
    const t = tokens[i];
    const op = t.op;
    if (op === 0x02 || op === 0x03 || op === 0x04 || op === 0x05 || op === 0x0b) continue;
    if (op === 0x1a || op === 0x1b) continue;
    if (op === 0x20) { if (t.imm.index >= paramCount) return false; continue; }
    if (op === 0x41 || op === 0x42 || op === 0x43 || op === 0x44) continue;
    if (op >= 0x45 && op <= 0x8f) continue;
    if (op === 0x0c || op === 0x0d) {
      if (t.imm.depth >= t.level - ifLevel) return false;
      continue;
    }
    if (op === 0x0e) {
      for (const d of t.imm.targets) if (d >= t.level - ifLevel) return false;
      continue;
    }
    return false;
  }
  return true;
}
function stripFlowersFromBody(body, codeStart, paramTypes) {
  const tokens = tokenizeWasmBody(body, codeStart);
  if (!tokens) return null;
  const lesions = [];
  let removed = 0;
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t.op === 0x04 && t.imm.blockType === 0x40 && t.level === 0) {
      let j = -1;
      for (let x = i + 1; x < tokens.length; x++) {
        if (tokens[x].op === 0x0b && tokens[x].level === 0) { j = x; break; }
      }
      if (j > i) {
        let matched = null;
        for (const L of [7, 15, 11, 27, 19, 13, 17]) {
          const s = i - L;
          if (s < 0) continue;
          if (tokens[s].level !== 0) continue;
          if (matchFlowerGuard(tokens.slice(s, i), paramTypes)) { matched = s; break; }
        }
        if (matched !== null && validFlowerBody(tokens, i + 1, j, 0, paramTypes.length)) {
          lesions.push([tokens[matched].start, tokens[j].end]);
          removed++;
          i = j + 1;
          continue;
        }
      }
    }
    i++;
  }
  if (removed === 0) return { body, removed: 0 };
  const parts = [body.subarray(0, codeStart)];
  let cursor = codeStart;
  for (const [s, e] of lesions) {
    parts.push(body.subarray(cursor, s));
    cursor = e;
  }
  parts.push(body.subarray(cursor));
  return { body: Buffer.concat(parts), removed };
}
function parseWasmTypeSection(payload) {
  let pos = 0;
  const countR = decodeLeb128(payload, pos); pos = countR.next;
  const types = [];
  for (let i = 0; i < Number(countR.value); i++) {
    if (payload[pos++] !== 0x60) return null;
    const pc = decodeLeb128(payload, pos); pos = pc.next;
    const params = [];
    for (let k = 0; k < Number(pc.value); k++) params.push(payload[pos++]);
    const rc = decodeLeb128(payload, pos); pos = rc.next;
    pos += Number(rc.value);
    types.push(params);
  }
  return pos === payload.length ? types : null;
}
function parseWasmFunctionSection(payload) {
  let pos = 0;
  const countR = decodeLeb128(payload, pos); pos = countR.next;
  const idxs = [];
  for (let i = 0; i < Number(countR.value); i++) {
    const r = decodeLeb128(payload, pos); pos = r.next;
    idxs.push(Number(r.value));
  }
  return pos === payload.length ? idxs : null;
}
function stripFlowersFromCode(payload, funcTypes, funcTypeIdx) {
  let pos = 0;
  const countR = decodeLeb128(payload, pos); pos = countR.next;
  const count = Number(countR.value);
  if (count !== funcTypeIdx.length) return null;
  const bodies = [];
  let changed = false;
  let removedTotal = 0;
  for (let i = 0; i < count; i++) {
    const sizeR = decodeLeb128(payload, pos);
    const size = Number(sizeR.value);
    const bodyStart = sizeR.next;
    const bodyEnd = bodyStart + size;
    if (bodyEnd > payload.length) return null;
    const body = payload.subarray(bodyStart, bodyEnd);
    pos = bodyEnd;
    let p = 0;
    const lc = decodeLeb128(body, p); p = lc.next;
    let okLocals = true;
    for (let l = 0; l < Number(lc.value); l++) {
      const c = decodeLeb128(body, p); p = c.next;
      if (p >= body.length) { okLocals = false; break; }
      const vt = body[p++];
      if (vt === 0x63 || vt === 0x64) { okLocals = false; break; }
    }
    let newBody = body;
    if (okLocals && p < body.length && body[body.length - 1] === 0x0b) {
      const typeIdx = funcTypeIdx[i];
      const paramTypes = funcTypes[typeIdx];
      if (paramTypes) {
        const res = stripFlowersFromBody(body, p, paramTypes);
        if (res && res.removed > 0) {
          newBody = res.body;
          changed = true;
          removedTotal += res.removed;
        }
      }
    }
    bodies.push(newBody);
  }
  if (pos !== payload.length) return null;
  if (!changed) return { payload, removed: 0 };
  const out = [encodeLeb128(count)];
  for (const b of bodies) out.push(encodeLeb128(b.length), b);
  return { payload: Buffer.concat(out), removed: removedTotal };
}
/** Remove BLA bytecode flower blocks from a WASM binary. Returns { buffer, removed }. */
export function stripWasmFlowers(bytes) {
  if (bytes.length < 8 || bytes.readUInt32LE(0) !== 0x6d736100) return { buffer: bytes, removed: 0 };
  let pos = 8;
  let funcTypes = null, funcTypeIdx = null;
  const sections = [];
  while (pos < bytes.length) {
    const start = pos;
    const id = bytes[pos++];
    const sizeR = decodeLeb128(bytes, pos);
    const size = Number(sizeR.value);
    const payloadStart = sizeR.next;
    const end = payloadStart + size;
    if (end > bytes.length) return { buffer: bytes, removed: 0 };
    const payload = bytes.subarray(payloadStart, end);
    if (id === 1) funcTypes = parseWasmTypeSection(payload);
    else if (id === 3) funcTypeIdx = parseWasmFunctionSection(payload);
    sections.push({ id, start, end, payload });
    pos = end;
  }
  if (!funcTypes || !funcTypeIdx || pos !== bytes.length) return { buffer: bytes, removed: 0 };
  let removed = 0;
  let changed = false;
  const parts = [bytes.subarray(0, 8)];
  for (const s of sections) {
    if (s.id === 10) {
      const r = stripFlowersFromCode(s.payload, funcTypes, funcTypeIdx);
      if (r && r.removed > 0) {
        changed = true;
        removed += r.removed;
        parts.push(Buffer.from([10]), encodeLeb128(r.payload.length), r.payload);
        continue;
      }
    }
    parts.push(bytes.subarray(s.start, s.end));
  }
  if (!changed) return { buffer: bytes, removed: 0 };
  return { buffer: Buffer.concat(parts), removed };
}
/** Count BLA flower blocks that would be removed (for self-verification). */
export function countWasmFlowerBlocks(bytes) {
  return stripWasmFlowers(bytes).removed;
}
/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripWasm(buf, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };

  // Magic + version
  if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) {
    return { text: undefined, removed: [], residual: "not a valid WASM image", confidence: "low" };
  }
  // Bytecode-flower removal (structural opaque-false blocks). The rewrite is
  // accepted only when WebAssembly.validate() still accepts the module.
  let src = buf;
  try {
    const fp = stripWasmFlowers(buf);
    if (fp.removed > 0) {
      const valid =
        typeof WebAssembly === "undefined" ||
        typeof WebAssembly.validate !== "function" ||
        WebAssembly.validate(new Uint8Array(fp.buffer));
      if (valid) {
        src = fp.buffer;
        bump("wasm-bytecode-flower", fp.removed);
      }
    }
  } catch { /* decode surprise: leave the body bytes untouched */ }

  const out = [src.subarray(0, 8)]; // keep magic+version
  let offset = 8;
  let keptCustom = 0, droppedCustom = 0;
  let sealedResidual = false;
  let renameSuspects = 0;
  const blaCustomPresent = wasmHasBlaCustomSection(src);

  while (offset < src.length) {
    const sectionId = src[offset];
    const sizeRes = decodeLeb128(src, offset + 1);
    const size = Number(sizeRes.value);
    const sectionStart = offset;
    const sectionEnd = sizeRes.next + size;
    if (sectionEnd > src.length || !Number.isFinite(size)) {
      // Malformed section: bail out of stripping entirely. Truncating here
      // would silently discard every following section and ship a broken
      // module as a "success" (#review). Caller copies the file unchanged.
      return {
        text: undefined,
        removed: [],
        residual: "malformed WASM section — nothing stripped (original copied)",
        confidence: "low",
      };
    }

    if (sectionId === 0) {
      // custom section: name (leb128 len + utf8) + data
      const nameRes = decodeLeb128(src, sizeRes.next);
      const nameLen = Number(nameRes.value);
      const nameStart = nameRes.next;
      const name = decodeUtf8(src, nameStart, nameLen);
      const dataStart = nameStart + nameLen;
      const data = src.subarray(dataStart, sectionEnd);

      const byPrefix = BLA_SECTION_PREFIXES.some((p) => name.startsWith(p));
      const dataStr = data.toString("latin1");
      const byMarker = BLA_PAYLOAD_MARKERS.some((m) => dataStr.includes(m));
      const honeyName = name === "name"
        && blaCustomPresent
        && WASM_HONEY_MODULE_NAME_RE.test(wasmNameSectionModuleName(data) ?? "");
      const isHoneyName = name === "name" && (byMarker || honeyName);

      if (byPrefix || byMarker || isHoneyName) {
        droppedCustom++;
        bump("bla-custom-section");
        // drop: do not append
      } else {
        keptCustom++;
        out.push(src.subarray(sectionStart, sectionEnd));
      }
    } else if (sectionId === 7) {
      // export section: drop BLA decoy export entries (flood), keep the rest
      const rw = rewriteExportSection(src, sectionStart, sectionEnd);
      renameSuspects += rw.suspects;
      if (rw.buffer) {
        out.push(rw.buffer);
        bump("bla-decoy-export", rw.dropped);
      } else {
        out.push(src.subarray(sectionStart, sectionEnd));
      }
    } else {
      // non-custom section: keep byte-exact
      out.push(src.subarray(sectionStart, sectionEnd));
      // detect sealed/encrypted residual markers in data sections
      const s = src.subarray(sectionStart, sectionEnd).toString("latin1");
      if (/wasm-seal-xor|sealed_payload|enclave_seal|clear-wasm-seal-magic/.test(s)) sealedResidual = true;
    }
    offset = sectionEnd;
  }

  const result = Buffer.concat(out.map((b) => Buffer.from(b)));
  const residualParts = [];
  if (sealedResidual) {
    residualParts.push("WASM contains sealed/XOR-protected payload regions (transformative; requires BLA seed/key to invert)");
  }
  // Tier 4: keyless recovery of XOR-masked entitlement packs (BLA lint shape).
  // Data-section bytes are NOT rewritten (the runtime XOR needs the original
  // bytes); the payload itself is recovered and reported.
  for (const p of recoverXorMaskedPacks(src)) {
    residualParts.push(
      `recovered ${p.blobLen}-byte XOR-masked entitlement pack at memOff=${p.memOff} without a key (data section left byte-exact): salt=${p.salt} rounds=${p.rounds} words=[${p.words.join(", ")}] cipher=${p.cipher.toString("hex")}`,
    );
  }
  if (renameSuspects > 0) {
    residualParts.push(`${renameSuspects} export name(s) match BLA's rename format (<prefix>_xxxx_*); original names are only recoverable from BLA's rename map — function behaviour is preserved`);
  }
  const residual = residualParts.length ? residualParts.join("; ") : null;
  const decoyExportsRemoved = removed.find((r) => r.kind === "bla-decoy-export")?.count ?? 0;

  return {
    text: result,
    removed,
    residual,
    confidence: droppedCustom || decoyExportsRemoved ? "high" : "medium",
    stats: { customSectionsKept: keptCustom, customSectionsDropped: droppedCustom },
  };
}
