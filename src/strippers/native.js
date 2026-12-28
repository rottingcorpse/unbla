/**
 * unbla — native binary stripper (ELF / PE / Mach-O).
 *
 * BLA's native shield (bla-src/src/shields/formats/native.ts) has exactly two
 * additive mechanisms, both reversible, and they are mutually exclusive:
 *
 *   1. Mapped injection (ELF64/32, PE only): BLA appends a page-aligned
 *      PT_LOAD/.enclave segment (or PE section) after the original file and
 *      patches a small, known set of in-place header fields to point at the
 *      new tables. The ENTIRE original file stays byte-exact in the prefix.
 *      BLA's own gates require ET_DYN + PT_DYNAMIC + no PT_INTERP (ELF) or a
 *      zero header slot with sections ending exactly at EOF (PE); anything
 *      else falls through to mechanism 2.
 *
 *   2. EOF trailer (ELF/PE/Mach-O): BLA appends
 *      "\0.dep-v0\0" + rustc decoy lines + Go buildinfo + decoy sentinels +
 *      Dart/Flutter overflow + chaff + canary/diagnostic block + dep-v0
 *      payload, raw, at the original EOF. Removal = truncate at the marker,
 *      gated on (a) the marker sitting at/after the structural end computed
 *      from the format's own tables and (b) trailer-content verification
 *      (rustc lines right after the marker, canary tokens inside the trailer).
 *      A legitimate overlay or a coincidental marker never triggers removal.
 *
 * The dotnet-managed shield (bla-src/src/shields/formats/dotnet-managed.ts)
 * is separate from the native shield: protectDotnetManagedBuffer appends a
 * NUL-separated metadata section (16 decoy P/Invoke imports, REA charge lines,
 * the representation cap, canary/diagnostic records) AFTER the assembly —
 * purely additive, no IL rewrite. Removal = truncate at the section start,
 * gated on the section sitting at/after the structural end and on every record
 * matching a known BLA shape (decoy-import/charge/cap trio + at least one
 * deception record). A coincidental marker never triggers removal.
 *
 * PE slack-planting: when BLA cannot add a section it plants copies of the
 * decoy payload into the first section's all-zero raw-data slack. BLA only
 * plants where the slack was ENTIRELY zeros, so restoring = zeroing the whole
 * slack region — but only when the planted bytes carry BLA payload fingerprints
 * (RSDS/PDB path, enclave RTTI descriptors, win32 API tables). Unfingerprinted
 * non-zero slack is reported, never zeroed.
 *
 * Signed natives (Mach-O LC_CODE_SIGNATURE, PE Authenticode) are BLA hazards:
 * BLA preserves them untouched, so there is nothing to strip; if a trailer is
 * present anyway (Electron-hardening context), truncating it restores the
 * signed original byte-exact. Anything unexpected bails to a verbatim copy
 * with a residual note — a working binary is never corrupted.
 */

import { stripBinaryReport } from "./binary.js";

const TRAILER_MARKER = Buffer.from("\0.dep-v0\0", "latin1");
// Right after the marker BLA emits 68 lines "/rustc/<40hex>/library/core/src/enclave_guard.rs\0".
const TRAILER_HEAD_TOKENS = [
  Buffer.from("/rustc/", "latin1"),
  Buffer.from("enclave_guard.rs", "latin1"),
];
// Canary/diagnostic tokens live near the trailer tail (after ~1 MB of Go buildinfo).
const TRAILER_TAIL_TOKENS = [
  "PROTECTED_CANARY_CREDENTIAL=",
  "TRANSPORT_ENDPOINT=",
  "attestation_interlock(",
  "go1.",
];
// Fingerprints of BLA's PE decoy payload (islands + RSDS + RTTI + API tables).
const PE_PLANT_FINGERPRINTS = [
  "enclave-ring0-runtime",
  "enclave_quorum_",
  "@enclave@aws@@",
  "BCryptOpenAlgorithmProvider",
  "NCryptUnprotectSecret",
  "DpapiMasterKeyShadowProvider",
  "HardwareLicenseLeaseValidator",
];
// BLA dotnet-managed shield records (protectDotnetManagedBuffer): the appended
// section is ["", ...16 decoy P/Invoke imports, "charge:N",
// "maxRepresentationBytes:K", ...canary/diagnostic records, ""].join("\0").
const DOTNET_PINVOKE_PREFIX = "enclave_pinvoke_unseal_ring0_slot_";
const DOTNET_PINVOKE_RE = /^enclave_pinvoke_unseal_ring0_slot_[0-9a-f]{3}_\d{1,2}$/;
const DOTNET_DECEPTION_RES = [
  /^PROTECTED_CANARY_CREDENTIAL=/,
  /^TRANSPORT_ENDPOINT=/,
  /^TRANSPORT_QUERY_CONFLICT=/,
  /^\[/, // system-diagnostic + cognitive-armor records
];

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_PHDR = 6; // BLA repoints this entry at the new ph table inside the enclave
const SHT_PROGBITS = 1;
const SHT_NOBITS = 8;
const SHT_STRTAB = 3;
const ELF_ENCLAVE_NAME = ".enclave";

function alignUp(v, a) {
  return a > 0 ? Math.ceil(v / a) * a : v;
}
function isPow2(v) {
  return v > 0 && (v & (v - 1)) === 0;
}

/**
 * Verify `buf[M..]` looks like a BLA trailer: rustc decoy lines immediately
 * after the marker plus at least one canary/diagnostic token inside it.
 */
function trailerVerified(buf, m) {
  const headEnd = Math.min(buf.length, m + TRAILER_MARKER.length + 4096);
  for (const tok of TRAILER_HEAD_TOKENS) {
    if (buf.indexOf(tok, m + TRAILER_MARKER.length) === -1 ||
        buf.indexOf(tok, m + TRAILER_MARKER.length) >= headEnd) {
      return false;
    }
  }
  const tail = buf.toString("latin1", m, buf.length);
  for (const tok of TRAILER_TAIL_TOKENS) {
    if (tail.includes(tok)) return true;
  }
  return false;
}

/**
 * Locate a BLA EOF trailer at or after the structural end. Returns the marker
 * offset or -1. Scanning starts at `structEnd` so markers embedded in tables
 * or section data (e.g. inside an injected enclave) never match.
 */
function findEofTrailer(buf, structEnd) {
  let m = buf.indexOf(TRAILER_MARKER, Math.max(0, structEnd));
  while (m !== -1) {
    if (trailerVerified(buf, m)) return m;
    m = buf.indexOf(TRAILER_MARKER, m + 1);
  }
  return -1;
}

/**
 * Verify `buf[start..]` is BLA's dotnet-managed metadata section: a run of
 * NUL-separated records to EOF whose first and last records are empty, every
 * record matches a known BLA shape, and the decoy-import / charge / cap trio
 * is present with at least one deception record.
 */
function dotnetSectionVerified(buf, start) {
  const tail = buf.subarray(start);
  if (tail[0] !== 0) return false;
  const records = tail.toString("latin1").split("\0");
  if (records[records.length - 1] !== "") return false;
  let imports = 0, charge = false, cap = false, deception = 0;
  for (const r of records) {
    if (r === "") continue;
    if (DOTNET_PINVOKE_RE.test(r)) { imports++; continue; }
    if (/^charge:\d+$/.test(r)) { charge = true; continue; }
    if (/^maxRepresentationBytes:\d+$/.test(r)) { cap = true; continue; }
    if (DOTNET_DECEPTION_RES.some((re) => re.test(r))) { deception++; continue; }
    return false; // unrecognized record → not the BLA section
  }
  return imports >= 1 && charge && cap && deception >= 1;
}

/**
 * Locate BLA's dotnet-managed metadata section at or after the structural end:
 * the first decoy P/Invoke import preceded by the section's leading NUL, with
 * the whole tail verifying as the section. Returns the section-start offset or
 * -1. Scanning starts at `structEnd` so markers embedded in assembly data
 * never match.
 */
function findDotnetMetadataSection(buf, structEnd) {
  let p = buf.indexOf(DOTNET_PINVOKE_PREFIX, Math.max(0, structEnd));
  while (p !== -1) {
    if (p >= 1 && buf[p - 1] === 0 && dotnetSectionVerified(buf, p - 1)) return p - 1;
    p = buf.indexOf(DOTNET_PINVOKE_PREFIX, p + 1);
  }
  return -1;
}

/**
 * Truncate a verified trailer. `structEnd < m` means the original file carried
 * data beyond its structural end (overlay) — that data is preserved verbatim.
 */
function stripTrailer(buf, m, structEnd) {
  const notes = [];
  if (m > structEnd) {
    notes.push(
      `preserved ${m - structEnd} byte(s) of original data beyond the structural end (overlay)`,
    );
  }
  return {
    text: Buffer.from(buf.subarray(0, m)),
    removed: [{ kind: "eof-trailer", count: buf.length - m }],
    residual: notes.length ? notes.join("; ") : undefined,
    confidence: "high",
  };
}

/** Report-only fallback: markers scanned, file copied through. */
function fallbackReport(buf, opts) {
  return stripBinaryReport(buf, opts);
}

// ---------------------------------------------------------------------------
// BLA mapped native decoy payload (ELF / PE injection)
// ---------------------------------------------------------------------------
// BLA 3.15 retired the fixed `.enclave` section name and the fixed
// `enclave-ring0-runtime` strings in favour of seed-derived 8-byte names.
// Recognition is structural, mirroring BLA's own
// hasStructuralNativeIslandPayload(): >= 8 consecutive 64-byte decoy function
// islands (arch prologue + frame epilogue) followed by the composed
// `.dep-v0` decoy block (rustc decoy paths + canary/diagnostic lines).
const NATIVE_ISLAND_STRIDE = 64;
const NATIVE_MIN_ISLANDS = 8;
const NATIVE_X64_PROLOGUE = Buffer.from([
  0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x30,
]);
const NATIVE_X86_PROLOGUE = Buffer.from([
  0x55, 0x89, 0xe5, 0x83, 0xec, 0x18, 0x8b, 0x45, 0x08, 0xe8, 0x00, 0x00,
  0x00, 0x00, 0x5a, 0x8d, 0x92,
]);
const NATIVE_ARM64_PROLOGUE = Buffer.from([
  0x5f, 0x24, 0x03, 0xd5, 0xfd, 0x7b, 0xbe, 0xa9, 0xfd, 0x03, 0x00, 0x91,
]);
const NATIVE_COMPOSITION_MARKERS = [
  "\0.dep-v0\0", "/rustc/", "library/core/src/enclave_guard.rs",
  "PROTECTED_CANARY_CREDENTIAL=", "TRANSPORT_ENDPOINT=", "attestation_interlock(",
];
const NATIVE_RUSTC_DECOY_RE = /\/rustc\/[0-9a-f]{40}\/library\/core\/src\/enclave_guard\.rs/;

function nativeIslandArchForElf(buf) {
  const machine = buf.readUInt16LE(18);
  return machine === 0xb7 ? "arm64" : machine === 0x03 ? "x86" : "x64";
}
function nativeIslandArchForPe(buf, pe) {
  const machine = buf.readUInt16LE(pe.lfanew + 4);
  return machine === 0x014c ? "x86" : machine === 0xaa64 ? "arm64" : "x64";
}
function nativeIslandPrologue(arch) {
  return arch === "arm64" ? NATIVE_ARM64_PROLOGUE : arch === "x86" ? NATIVE_X86_PROLOGUE : NATIVE_X64_PROLOGUE;
}
function nativeIslandMatchesAt(buf, off, arch) {
  if (off < 0 || off + NATIVE_ISLAND_STRIDE > buf.length) return false;
  const pro = nativeIslandPrologue(arch);
  if (buf.compare(pro, 0, pro.length, off, off + pro.length) !== 0) return false;
  if (arch === "arm64") return buf.readUInt32LE(off + 0x30) === 0xd65f03c0; // ret
  return buf[off + 45] === 0x5d && buf[off + 46] === 0xc3; // pop ebp/rbp; ret
}
function countNativeIslands(buf, off, arch, maxLen) {
  let n = 0;
  while ((n + 1) * NATIVE_ISLAND_STRIDE <= maxLen &&
         nativeIslandMatchesAt(buf, off + n * NATIVE_ISLAND_STRIDE, arch)) n++;
  return n;
}
/** BLA's composed `.dep-v0` block present between `start` and `end`? */
function nativeCompositionPresent(buf, start, end) {
  const text = buf.toString("latin1", start, Math.min(end, buf.length));
  for (const m of NATIVE_COMPOSITION_MARKERS) if (!text.includes(m)) return false;
  return NATIVE_RUSTC_DECOY_RE.test(text);
}
/** Structural mapped-payload check: island run at `alignment` + composition. */
function regionHasNativePayload(buf, regionOff, regionLen, arch, alignment) {
  if (regionOff < 0 || regionLen < NATIVE_MIN_ISLANDS * NATIVE_ISLAND_STRIDE) return false;
  const end = Math.min(buf.length, regionOff + regionLen);
  const pro = nativeIslandPrologue(arch);
  const scanEnd = Math.min(end, regionOff + 4 * 1024 * 1024); // bounded prologue search
  let hit = buf.indexOf(pro, regionOff);
  while (hit !== -1 && hit < scanEnd) {
    if ((hit - regionOff) % alignment === 0) {
      const count = countNativeIslands(buf, hit, arch, end - hit);
      if (count >= NATIVE_MIN_ISLANDS && nativeCompositionPresent(buf, hit + count * NATIVE_ISLAND_STRIDE, end)) {
        return true;
      }
    }
    hit = buf.indexOf(pro, hit + 1);
  }
  return false;
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

function parseElf(buf) {
  if (buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  const cls = buf[4];
  if (cls !== 1 && cls !== 2) return null; // ELFCLASS32 / ELFCLASS64
  if (buf[5] !== 1) return null; // little-endian only (BLA injectors are LE)
  const is64 = cls === 2;
  const phentsz = is64 ? 56 : 32;
  const shentsz = is64 ? 64 : 40;
  const u16 = (off) => buf.readUInt16LE(off);
  const u32 = (off) => buf.readUInt32LE(off);
  const u64 = (off) => Number(buf.readBigUInt64LE(off));
  const eType = u16(16);
  const phoff = is64 ? u64(32) : u32(28);
  const shoff = is64 ? u64(40) : u32(32);
  const phentsize = u16(is64 ? 54 : 42);
  const phnum = u16(is64 ? 56 : 44);
  const shentsize = u16(is64 ? 58 : 46);
  const shnum = u16(is64 ? 60 : 48);
  const shstrndx = u16(is64 ? 62 : 50);
  if (phentsize !== phentsz || shentsize !== shentsz) return null;
  if (phnum > 4096 || shnum > 65000) return null;
  // e_shnum == 0 with e_shoff != 0 means the real count lives in sh_size of
  // the shstrndx section (SHN_XINDEX) — refuse rather than guess.
  if (shnum === 0 && shoff !== 0) return null;
  if (phnum > 0 && (phoff + phnum * phentsz > buf.length || phoff < 16)) return null;
  if (shnum > 0 && (shoff + shnum * shentsz > buf.length || shoff < 16)) return null;
  if (shnum > 0 && shstrndx >= shnum) return null;
  return {
    is64, phoff, shoff, phnum, shnum, phentsz, shentsz, shstrndx, eType,
    u16, u32, u64,
  };
}

// Program header field offsets.
// 64-bit: p_type@0 p_flags@4 p_offset@8 p_vaddr@16 p_paddr@24 p_filesz@32 p_memsz@40 p_align@48
// 32-bit: p_type@0 p_offset@4 p_vaddr@8 p_paddr@12 p_filesz@16 p_memsz@20 p_flags@24 p_align@28
function phOff(elf) { return elf.is64 ? 8 : 4; }
function phFilesz(elf) { return elf.is64 ? 32 : 16; }
function phType(elf, buf, e) { return buf.readUInt32LE(e); }

// Section header field offsets.
// 64-bit: sh_name@0 sh_type@4 sh_flags@8 sh_addr@16 sh_offset@24 sh_size@32 sh_addralign@48 sh_entsize@56
// 32-bit: sh_name@0 sh_type@4 sh_flags@8 sh_addr@12 sh_offset@16 sh_size@20 sh_addralign@32 sh_entsize@36
function shOff(elf) { return elf.is64 ? 24 : 16; }
function shSize(elf) { return elf.is64 ? 32 : 20; }
function shType(elf, buf, e) { return buf.readUInt32LE(e + 4); }
function shOffVal(elf, buf, e) {
  return elf.is64 ? Number(buf.readBigUInt64LE(e + 24)) : buf.readUInt32LE(e + 16);
}
function shSizeVal(elf, buf, e) {
  return elf.is64 ? Number(buf.readBigUInt64LE(e + 32)) : buf.readUInt32LE(e + 20);
}

/** Structural end of the file as described by its own tables. */
function elfStructEnd(buf, elf) {
  let end = 0;
  for (let i = 0; i < elf.phnum; i++) {
    const e = elf.phoff + i * elf.phentsz;
    const off = elf.is64 ? Number(buf.readBigUInt64LE(e + 8)) : buf.readUInt32LE(e + 4);
    const fs = elf.is64 ? Number(buf.readBigUInt64LE(e + 32)) : buf.readUInt32LE(e + 16);
    if (fs > 0 && off <= buf.length && off + fs <= buf.length) end = Math.max(end, off + fs);
  }
  if (elf.phnum > 0) end = Math.max(end, elf.phoff + elf.phnum * elf.phentsz);
  if (elf.shnum > 0) {
    end = Math.max(end, elf.shoff + elf.shnum * elf.shentsz);
    for (let i = 0; i < elf.shnum; i++) {
      const e = elf.shoff + i * elf.shentsz;
      if (shType(elf, buf, e) === SHT_NOBITS) continue;
      const off = shOffVal(elf, buf, e);
      const size = shSizeVal(elf, buf, e);
      if (size > 0 && off <= buf.length && off + size <= buf.length) end = Math.max(end, off + size);
    }
  }
  return end;
}

/**
 * BLA builds its new tables by COPYING the old ones and patching a few fields:
 *   - sh table: the shstrtab entry's sh_offset/sh_size are repointed at the
 *     extended string table inside the enclave; the .enclave entry is appended.
 *   - ph table: the PT_PHDR entry's p_offset/p_vaddr/p_paddr/p_filesz/
 *     p_memsz are repointed at the enclave (skipped when the binary has no
 *     PT_PHDR — common for shared libraries — leaving the old table a byte-exact
 *     copy); the enclave PT_LOAD is appended.
 * The OLD tables remain byte-intact in the prefix. This finds a candidate old
 * table by scanning for regions that match the (table minus its last entry)
 * either exactly (no PT_PHDR case) or with diffs confined to the patched
 * fields of the PT_PHDR entry.
 *
 * Returns the candidate offset, -1 when nothing validates, or when ambiguous
 * (refuse rather than guess).
 */
function scanOldTable(buf, needle, scanLimit, opts) {
  const n = needle.length;
  if (n === 0 || scanLimit < n) return -1;
  const {
    entrySize, typeAt, requiredType, patchedStart, patchedEnd,
    allowZeroDiff, validate, excludeOff,
  } = opts;
  // Anchors: the first 8 bytes of entry 0, entry 1 and the last entry — these
  // are p_type+p_flags (ph) / sh_name+sh_type (sh) fields BLA never patches,
  // so they survive verbatim in the old copy regardless of which entry was
  // repointed. Each anchor yields candidate offsets that validation filters.
  const anchors = [];
  if (n >= entrySize + 8) {
    anchors.push({ pos: 0, slice: needle.subarray(0, 8) });
    if (entrySize * 2 <= n) anchors.push({ pos: entrySize, slice: needle.subarray(entrySize, entrySize + 8) });
    // Last entry's trailing fields (p_align / sh_addralign+sh_entsize) — never
    // patched in either entry class.
    anchors.push({ pos: n - 8, slice: needle.subarray(n - 8, n) });
  }

  const candidates = new Set();
  for (const a of anchors) {
    let p = buf.indexOf(a.slice, 0);
    while (p !== -1) {
      const o = p - a.pos;
      if (o >= 0 && o + n <= scanLimit && o !== excludeOff) candidates.add(o);
      p = buf.indexOf(a.slice, p + 1);
    }
  }

  const valid = [];
  for (const o of candidates) {
    // Count differing bytes with early exit.
    let diff = 0;
    let firstDiff = -1;
    let ok = true;
    for (let k = 0; k < n; k++) {
      if (buf[o + k] !== needle[k]) {
        diff++;
        if (firstDiff === -1) firstDiff = k;
        const entryStart = Math.floor(k / entrySize) * entrySize;
        const withinEntry = k - entryStart;
        if (
          entryStart !== Math.floor(firstDiff / entrySize) * entrySize ||
          withinEntry < patchedStart || withinEntry >= patchedEnd ||
          typeAt(buf, o + entryStart) !== requiredType ||
          diff > patchedEnd - patchedStart
        ) {
          ok = false;
          break;
        }
      }
    }
    if (!ok) continue;
    if (allowZeroDiff) {
      if (diff !== 0) continue; // no-PT_PHDR case: the old copy must be exact
    } else if (diff === 0) {
      continue; // PT_PHDR was repointed: the old copy must differ there
    }
    if (!validate(buf, o)) continue;
    valid.push(o);
  }
  if (valid.length === 0) return -1;
  if (valid.length === 1) return valid[0];
  if (allowZeroDiff) {
    // Multiple exact copies (e.g. a tool that duplicated the ph table): prefer
    // the canonical e_phoff, else the lowest offset (the original precedes
    // any duplicate).
    const canonical = opts.is64 ? 64 : 52;
    if (valid.includes(canonical)) return canonical;
    return Math.min(...valid);
  }
  return -1; // ambiguous — refuse rather than guess
}

function validOldElfShTable(buf, off, num, elf, limit) {
  if (off + num * elf.shentsz > limit) return false;
  // Entry 0 must be SHT_NULL (all zero).
  for (let k = 0; k < elf.shentsz; k++) if (buf[off + k] !== 0) return false;
  for (let i = 1; i < num; i++) {
    const e = off + i * elf.shentsz;
    const type = buf.readUInt32LE(e + 4);
    if (type > 0x6fffffff) return false;
    const alignOff = elf.is64 ? 48 : 32;
    const entsizeOff = elf.is64 ? 56 : 36;
    const addralign = elf.is64 ? Number(buf.readBigUInt64LE(e + alignOff)) : buf.readUInt32LE(e + alignOff);
    const entsize = elf.is64 ? Number(buf.readBigUInt64LE(e + entsizeOff)) : buf.readUInt32LE(e + entsizeOff);
    if (addralign !== 0 && !isPow2(addralign)) return false;
    if (entsize !== 0 && entsize > 64) return false;
    const so = shOffVal(elf, buf, e);
    const ss = shSizeVal(elf, buf, e);
    if (type === SHT_NOBITS) {
      if (so > limit) return false;
    } else if (so + ss > limit) {
      return false;
    }
  }
  return true;
}

function validOldElfPhTable(buf, off, num, elf, limit) {
  if (off + num * elf.phentsz > limit) return false;
  let loads = 0;
  for (let i = 0; i < num; i++) {
    const e = off + i * elf.phentsz;
    const type = buf.readUInt32LE(e);
    if (type > 0x6fffffff) return false;
    if (type === PT_LOAD) loads++;
    const alignOff = elf.is64 ? 48 : 28;
    const addralign = elf.is64 ? Number(buf.readBigUInt64LE(e + alignOff)) : buf.readUInt32LE(e + alignOff);
    if (addralign !== 0 && addralign !== 1 && !isPow2(addralign)) return false;
    const po = elf.is64 ? Number(buf.readBigUInt64LE(e + 8)) : buf.readUInt32LE(e + 4);
    const pfs = elf.is64 ? Number(buf.readBigUInt64LE(e + 32)) : buf.readUInt32LE(e + 16);
    if (pfs > 0 && po + pfs > limit) return false;
  }
  return loads >= 1;
}

/**
 * Reverse BLA's mapped ELF injection. Returns null when the file is not a
 * recognizable BLA-injected ELF (caller falls through / reports).
 */
function stripElfInjection(buf, elf) {
  const len = buf.length;
  if (elf.phnum < 2) return null;
  const lastPh = elf.phoff + (elf.phnum - 1) * elf.phentsz;
  if (buf.readUInt32LE(lastPh) !== PT_LOAD) return null;
  const newSegOff = elf.is64 ? Number(buf.readBigUInt64LE(lastPh + 8)) : buf.readUInt32LE(lastPh + 4);
  const newSegFilesz = elf.is64 ? Number(buf.readBigUInt64LE(lastPh + 32)) : buf.readUInt32LE(lastPh + 16);
  if (newSegOff + newSegFilesz > len || newSegOff < 16) return null;
  // The enclave segment must be page-aligned (BLA aligns to 0x1000/0x10000).
  if (newSegOff % 0x1000 !== 0) return null;

  // Identify the appended section: legacy builds named it `.enclave`; 3.15+
  // seed-derives an 8-byte executable name and is recognized structurally
  // (PROGBITS + SHF_ALLOC|SHF_EXECINSTR inside the appended segment, with a
  // decoy island run + composed .dep-v0 payload).
  let legacyEnclaveSection = false;
  let structuralSection = false;
  if (elf.shnum > 1) {
    const lastSh = elf.shoff + (elf.shnum - 1) * elf.shentsz;
    const lastType = shType(elf, buf, lastSh);
    const lastOff = shOffVal(elf, buf, lastSh);
    const lastSize = shSizeVal(elf, buf, lastSh);
    if (lastType === SHT_PROGBITS && lastOff >= newSegOff && lastOff + lastSize <= len) {
      // Legacy name check via the current shstrtab.
      const shstrE = elf.shoff + elf.shstrndx * elf.shentsz;
      const strOff = shOffVal(elf, buf, shstrE);
      const strSize = shSizeVal(elf, buf, shstrE);
      if (strOff + strSize <= len) {
        const nameOff = buf.readUInt32LE(lastSh);
        if (nameOff < strSize) {
          const end = buf.indexOf(0, strOff + nameOff);
          const name = end !== -1 && end <= strOff + strSize
            ? buf.toString("latin1", strOff + nameOff, end)
            : "";
          if (name === ELF_ENCLAVE_NAME) legacyEnclaveSection = true;
        }
      }
    }
    const lastFlags = elf.is64
      ? Number(buf.readBigUInt64LE(lastSh + 8))
      : buf.readUInt32LE(lastSh + 8);
    if (
      lastType === SHT_PROGBITS &&
      (lastFlags & 6) === 6 && // SHF_ALLOC | SHF_EXECINSTR
      lastSize > 0 &&
      lastOff >= newSegOff &&
      lastOff + lastSize <= newSegOff + newSegFilesz
    ) {
      structuralSection = true;
    }
  }
  const sectionAdded = legacyEnclaveSection || structuralSection;

  // Segment flags R|X + payload check. Legacy named sections keep their
  // pre-3.15 trust path; otherwise the island/composition structure is
  // required (a renamed empty section or random R-X segment is rejected).
  const segFlags = elf.is64 ? buf.readUInt32LE(lastPh + 4) : buf.readUInt32LE(lastPh + 24);
  if ((segFlags & 5) !== 5) return null; // PF_R | PF_X
  if (!legacyEnclaveSection) {
    const islandArch = nativeIslandArchForElf(buf);
    if (!regionHasNativePayload(buf, newSegOff, newSegFilesz, islandArch, 16)) return null;
  }

  // PT_PHDR count in the CURRENT ph table: BLA repoints every PT_PHDR entry
  // at the new table; >1 is invalid ELF. 0 means the old ph table survived as
  // a byte-exact copy (common for shared libraries).
  let phdrCount = 0;
  for (let i = 0; i < elf.phnum; i++) {
    if (buf.readUInt32LE(elf.phoff + i * elf.phentsz) === PT_PHDR) phdrCount++;
  }
  if (phdrCount > 1) return null;

  // Recover the old ph table (differs from the current one's first phnum-1
  // entries only in the PT_PHDR entry's repointed fields — or not at all when
  // the binary has no PT_PHDR).
  const phNeedle = buf.subarray(elf.phoff, elf.phoff + (elf.phnum - 1) * elf.phentsz);
  const phPatchedStart = elf.is64 ? 8 : 4;
  const phPatchedEnd = elf.is64 ? 48 : 24;
  const oldPhoff = scanOldTable(buf, phNeedle, newSegOff, {
    patchedStart: phPatchedStart,
    patchedEnd: phPatchedEnd,
    entrySize: elf.phentsz,
    typeAt: (b, e) => b.readUInt32LE(e),
    requiredType: PT_PHDR,
    allowZeroDiff: phdrCount === 0,
    excludeOff: elf.phoff,
    is64: elf.is64,
    validate: (b, o) => validOldElfPhTable(b, o, elf.phnum - 1, elf, newSegOff),
  });
  if (oldPhoff === -1) return null;
  const oldPhnum = elf.phnum - 1;

  let oldShoff = elf.shoff;
  let oldShnum = elf.shnum;
  if (sectionAdded) {
    const shNeedle = buf.subarray(elf.shoff, elf.shoff + (elf.shnum - 1) * elf.shentsz);
    const shPatchedStart = elf.is64 ? 24 : 16;
    const shPatchedEnd = elf.is64 ? 40 : 24;
    const cand = scanOldTable(buf, shNeedle, newSegOff, {
      patchedStart: shPatchedStart,
      patchedEnd: shPatchedEnd,
      entrySize: elf.shentsz,
      typeAt: (b, e) => b.readUInt32LE(e + 4),
      requiredType: SHT_STRTAB,
      allowZeroDiff: false, // the shstrtab entry is always repointed
      excludeOff: elf.shoff,
      is64: elf.is64,
      validate: (b, o) => validOldElfShTable(b, o, elf.shnum - 1, elf, newSegOff),
    });
    if (cand === -1) return null;
    oldShoff = cand;
    oldShnum = elf.shnum - 1;
  } else if (elf.shnum > 0) {
    // Segment-only variant: e_shoff was never patched; the current table IS
    // the old one — sanity-check it still describes the prefix.
    if (!validOldElfShTable(buf, elf.shoff, elf.shnum, elf, newSegOff)) return null;
  }

  // Structural end of the ORIGINAL layout.
  let eOld = Math.max(oldPhoff + oldPhnum * elf.phentsz);
  if (oldShnum > 0) eOld = Math.max(eOld, oldShoff + oldShnum * elf.shentsz);
  for (let i = 0; i < oldPhnum; i++) {
    const e = oldPhoff + i * elf.phentsz;
    const po = elf.is64 ? Number(buf.readBigUInt64LE(e + 8)) : buf.readUInt32LE(e + 4);
    const pfs = elf.is64 ? Number(buf.readBigUInt64LE(e + 32)) : buf.readUInt32LE(e + 16);
    if (pfs > 0 && po + pfs <= newSegOff) eOld = Math.max(eOld, po + pfs);
  }
  for (let i = 0; i < oldShnum; i++) {
    const e = oldShoff + i * elf.shentsz;
    if (shType(elf, buf, e) === SHT_NOBITS) continue;
    const so = shOffVal(elf, buf, e);
    const ss = shSizeVal(elf, buf, e);
    if (ss > 0 && so + ss <= newSegOff) eOld = Math.max(eOld, so + ss);
  }
  if (eOld > newSegOff) return null;

  const notes = [];
  let truncAt;
  if (eOld === newSegOff || buf.subarray(eOld, newSegOff).every((b) => b === 0)) {
    // Nothing but alignment padding between the structural end and the
    // enclave segment: truncating there is byte-exact.
    truncAt = eOld;
  } else {
    // Original data (overlay/trailing bytes) sits beyond the structural end —
    // keep everything up to the enclave segment rather than risk corruption.
    truncAt = newSegOff;
    notes.push(
      `preserved ${newSegOff - eOld} byte(s) of original trailing data + alignment padding (data beyond structural end)`,
    );
  }

  const out = Buffer.from(buf.subarray(0, truncAt));
  // Restore the four in-place header fields BLA patched.
  if (elf.is64) {
    out.writeBigUInt64LE(BigInt(oldPhoff), 32); // e_phoff
    out.writeBigUInt64LE(BigInt(oldShoff), 40); // e_shoff
    out.writeUInt16LE(oldPhnum, 56); // e_phnum
    out.writeUInt16LE(oldShnum, 60); // e_shnum
  } else {
    out.writeUInt32LE(oldPhoff, 28); // e_phoff
    out.writeUInt32LE(oldShoff, 32); // e_shoff
    out.writeUInt16LE(oldPhnum, 44); // e_phnum
    out.writeUInt16LE(oldShnum, 48); // e_shnum
  }

  return {
    text: out,
    removed: [{ kind: sectionAdded ? "mapped-enclave-injection+section" : "mapped-enclave-injection", count: len - truncAt }],
    residual: notes.length ? notes.join("; ") : undefined,
    confidence: "high",
  };
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

function parsePe(buf) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew < 0x40 || lfanew + 26 > buf.length) return null;
  if (buf.readUInt32LE(lfanew) !== 0x00004550) return null; // PE\0\0
  const optOff = lfanew + 24;
  const optMagic = buf.readUInt16LE(optOff);
  if (optMagic !== 0x10b && optMagic !== 0x20b) return null;
  const numSections = buf.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = buf.readUInt16LE(lfanew + 20);
  if (numSections === 0 || numSections > 96) return null;
  if (sizeOfOptionalHeader < 96) return null;
  const secTableOff = optOff + sizeOfOptionalHeader;
  if (secTableOff + numSections * 40 > buf.length) return null;
  const sectionAlignment = buf.readUInt32LE(optOff + 32);
  const fileAlignment = buf.readUInt32LE(optOff + 36);
  const sizeOfHeaders = buf.readUInt32LE(optOff + 60);
  if (!isPow2(sectionAlignment) || !isPow2(fileAlignment) || sectionAlignment < fileAlignment) return null;
  if (sizeOfHeaders === 0 || sizeOfHeaders > buf.length) return null;
  // Authenticode certificate directory (DataDirectory[4]) — BLA hazard.
  const numRvaOff = optMagic === 0x10b ? optOff + 92 : optOff + 108;
  const ddOff = optMagic === 0x10b ? optOff + 128 : optOff + 144;
  let signed = false;
  if (numRvaOff + 4 <= buf.length && buf.readUInt32LE(numRvaOff) >= 5 && ddOff + 8 <= buf.length) {
    const certOffset = buf.readUInt32LE(ddOff);
    const certSize = buf.readUInt32LE(ddOff + 4);
    if (certOffset > 0 && certSize > 0) signed = true;
  }
  return { lfanew, optOff, optMagic, numSections, secTableOff, sectionAlignment, fileAlignment, sizeOfHeaders, signed };
}

function peSections(buf, pe) {
  const secs = [];
  for (let i = 0; i < pe.numSections; i++) {
    const e = pe.secTableOff + i * 40;
    secs.push({
      idx: i,
      entry: e,
      name: buf.toString("latin1", e, e + 8).replace(/\0+$/, ""),
      virtualSize: buf.readUInt32LE(e + 8),
      virtualAddress: buf.readUInt32LE(e + 12),
      sizeOfRawData: buf.readUInt32LE(e + 16),
      ptrToRawData: buf.readUInt32LE(e + 20),
      characteristics: buf.readUInt32LE(e + 36),
    });
  }
  return secs;
}

/** Structural end of a PE as described by its headers/sections. */
function peStructEnd(buf, pe, secs, upToSection) {
  let end = pe.sizeOfHeaders;
  end = Math.max(end, pe.secTableOff + (upToSection ?? pe.numSections) * 40);
  for (const s of secs) {
    if (upToSection !== undefined && s.idx >= upToSection) continue;
    if (s.ptrToRawData > 0 && s.sizeOfRawData > 0 && s.ptrToRawData <= buf.length) {
      end = Math.max(end, Math.min(s.ptrToRawData + s.sizeOfRawData, buf.length));
    }
  }
  return end;
}

/**
 * Reverse BLA's PE mapped injection: drop the appended `.enclave` section,
 * zero its header entry (written into previously-zero header padding),
 * recompute SizeOfImage, restore NumberOfSections, truncate at the original
 * structural end. Returns null when the file is not a recognizable BLA PE.
 */
function stripPeInjection(buf, pe, secs) {
  const idx = pe.numSections - 1;
  if (idx < 1) return null;
  const last = secs[idx];
  if (last.characteristics !== 0x60000020) return null; // BLA writes R-X PROGBITS
  if (last.ptrToRawData + last.sizeOfRawData !== buf.length) return null; // appended at EOF
  if (last.sizeOfRawData === 0) return null;
  if (last.entry + 40 > pe.sizeOfHeaders) return null; // entry lived in header padding
  if (last.ptrToRawData < pe.sizeOfHeaders) return null;
  // Legacy builds named the section `.enclave`; 3.15+ seed-derives an 8-byte
  // COFF name (no fixed tell), so require the island run + composed .dep-v0
  // payload inside the appended R-X section instead.
  const legacyEnclave = buf.toString("latin1", last.entry, last.entry + 8) === ELF_ENCLAVE_NAME;
  if (!legacyEnclave) {
    const islandArch = nativeIslandArchForPe(buf, pe);
    if (!regionHasNativePayload(buf, last.ptrToRawData, last.sizeOfRawData, islandArch, 1)) return null;
  }

  // Validate + summarize the remaining sections; recompute SizeOfImage exactly
  // the way a linker (and BLA's pre-injection state) would.
  let maxRawEnd = pe.sizeOfHeaders;
  let maxVEnd = alignUp(pe.sizeOfHeaders, pe.sectionAlignment);
  for (const s of secs.slice(0, idx)) {
    if (s.ptrToRawData > 0 && s.sizeOfRawData > 0) {
      if (s.ptrToRawData + s.sizeOfRawData > buf.length) return null;
      maxRawEnd = Math.max(maxRawEnd, s.ptrToRawData + s.sizeOfRawData);
    }
    maxVEnd = Math.max(
      maxVEnd,
      alignUp(s.virtualAddress + Math.max(s.virtualSize, s.sizeOfRawData), pe.sectionAlignment),
    );
  }
  if (maxRawEnd > buf.length) return null;

  const out = Buffer.from(buf.subarray(0, maxRawEnd));
  // Zero the removed 40-byte section entry (it sat in zero padding before BLA).
  out.fill(0, last.entry, last.entry + 40);
  out.writeUInt16LE(idx, pe.lfanew + 6); // NumberOfSections
  out.writeUInt32LE(alignUp(maxVEnd, pe.sectionAlignment), pe.optOff + 56); // SizeOfImage
  // CheckSum: BLA zeroed it in place; the original value is not recoverable.
  return {
    text: out,
    removed: [{ kind: "mapped-enclave-section", count: buf.length - maxRawEnd }],
    residual: "BLA zeroed the PE CheckSum field in place; the original value is not recoverable (most toolchains emit 0)",
    confidence: "high",
  };
}

/**
 * Reverse BLA's PE slack-planting: BLA copies decoy islands into the first
 * section's ENTIRELY-ZERO raw-data slack (virtualSize..sizeOfRawData). Since
 * the original slack was all zeros, restoring = zeroing the whole slack — but
 * only when the planted bytes carry BLA payload fingerprints. Unfingerprinted
 * non-zero slack is reported, never touched.
 */
function stripPeSlackPlants(buf, pe, secs) {
  const notes = [];
  let zeroed = 0;
  const out = Buffer.from(buf);
  const islandArch = nativeIslandArchForPe(buf, pe);
  for (const s of secs) {
    if (s.virtualSize === 0 || s.virtualSize + 64 > s.sizeOfRawData) continue;
    if (s.ptrToRawData + s.sizeOfRawData > out.length) continue;
    const slackStart = s.ptrToRawData + s.virtualSize;
    const slackLen = s.sizeOfRawData - s.virtualSize;
    let anyNonZero = false;
    for (let k = slackStart; k < slackStart + slackLen; k++) {
      if (out[k] !== 0) { anyNonZero = true; break; }
    }
    if (!anyNonZero) continue;
    const slackText = out.toString("latin1", slackStart, slackStart + slackLen);
    // Legacy fixed fingerprints OR a BLA decoy function island at the slack
    // start (BLA 3.15 copies the seed-derived island run into zero slack).
    const fingerprinted = PE_PLANT_FINGERPRINTS.some((fp) => slackText.includes(fp)) ||
      nativeIslandMatchesAt(out, slackStart, islandArch);
    if (!fingerprinted) {
      notes.push(
        `section .${s.name || s.idx} has ${slackLen} byte(s) of non-zero raw-data slack (possible BLA decoy islands) — not zeroed (unconfirmed)`,
      );
      continue;
    }
    out.fill(0, slackStart, slackStart + slackLen);
    zeroed += slackLen;
    notes.push(`zeroed ${slackLen} byte(s) of BLA decoy islands planted in section .${s.name || s.idx} slack`);
  }
  if (zeroed === 0 && notes.length === 0) return null;
  return { out, zeroed, notes };
}

function stripPe(buf, opts) {
  const pe = parsePe(buf);
  if (!pe) return fallbackReport(buf, opts);
  const secs = peSections(buf, pe);

  // 1. EOF trailer (mutually exclusive with section injection, but the slack
  //    path DOES append a trailer — handle it first).
  const structEnd = peStructEnd(buf, pe, secs);
  const trailerAt = findEofTrailer(buf, structEnd);
  if (trailerAt !== -1) {
    const res = stripTrailer(buf, trailerAt, structEnd);
    // Slack plants may accompany the trailer; run the slack scan on the result.
    const slackRes = stripPeSlackPlants(res.text, pe, secs);
    if (slackRes) {
      const notes = [res.residual, ...slackRes.notes].filter(Boolean);
      const removed = [...res.removed];
      if (slackRes.zeroed > 0) removed.push({ kind: "slack-island-plant", count: slackRes.zeroed });
      return { ...res, text: slackRes.out, removed, residual: notes.join("; ") || undefined };
    }
    return res;
  }

  // 1b. dotnet-managed metadata section (purely additive — no IL rewrite):
  //     truncate at the section start; the assembly prefix is byte-exact.
  const dotnetAt = findDotnetMetadataSection(buf, structEnd);
  if (dotnetAt !== -1) {
    const res = stripTrailer(buf, dotnetAt, structEnd);
    res.removed = [{ kind: "dotnet-metadata-section", count: buf.length - dotnetAt }];
    return res;
  }

  // 2. Mapped `.enclave` section injection.
  const inj = stripPeInjection(buf, pe, secs);
  if (inj) {
    if (pe.signed) {
      return {
        ...inj,
        residual: `${inj.residual}; note: this PE carries an Authenticode certificate directory — BLA normally preserves signed binaries untouched`,
      };
    }
    return inj;
  }

  // 3. Defensive slack scan (BLA's slack path always appends a trailer, but a
  //    truncated/odd file may still carry plants).
  const slackRes = stripPeSlackPlants(buf, pe, secs);
  if (slackRes) {
    if (slackRes.zeroed === 0) {
      return { text: undefined, removed: [], residual: slackRes.notes.join("; "), confidence: "medium" };
    }
    return {
      text: slackRes.out,
      removed: [{ kind: "slack-island-plant", count: slackRes.zeroed }],
      residual: slackRes.notes.join("; "),
      confidence: "high",
    };
  }

  if (pe.signed) {
    return {
      text: undefined,
      removed: [],
      residual: "signed PE (Authenticode) — BLA preserves signed binaries untouched; nothing to strip",
      confidence: "medium",
    };
  }
  return fallbackReport(buf, opts);
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

const FAT_MAGIC = 0xcafebabe;
const FAT_CIGAM = 0xbebafeca;
const LC_SEGMENT = 0x1;
const LC_SEGMENT_64 = 0x19;
const LC_CODE_SIGNATURE = 0x1d;

function machoSliceEnd(buf, off, limit) {
  const magicBE = buf.readUInt32BE(off);
  const magicLE = buf.readUInt32LE(off);
  let is64 = false;
  let readU32;
  let hdrSize = 0;
  if (magicBE === 0xfeedfacf || magicBE === 0xcffaedfe) {
    is64 = true; hdrSize = 32;
    readU32 = magicBE === 0xcffaedfe ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  } else if (magicBE === 0xfeedface || magicBE === 0xcefaedfe) {
    hdrSize = 28;
    readU32 = magicBE === 0xcefaedfe ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  } else {
    void magicLE;
    return null;
  }
  void is64;
  const ncmds = readU32(off + 16);
  const sizeofcmds = readU32(off + 20);
  if (ncmds === 0 || ncmds > 10000 || sizeofcmds === 0) return null;
  const cmdStart = off + hdrSize;
  if (cmdStart + sizeofcmds > limit) return null;
  let end = cmdStart + sizeofcmds;
  let cur = cmdStart;
  for (let i = 0; i < ncmds; i++) {
    if (cur + 8 > cmdStart + sizeofcmds) return null;
    const cmd = readU32(cur);
    const cmdsize = readU32(cur + 4);
    if (cmdsize < 8 || cur + cmdsize > cmdStart + sizeofcmds) return null;
    if (cmd === LC_SEGMENT || cmd === LC_SEGMENT_64) {
      const seg64 = cmd === LC_SEGMENT_64;
      const rd64 = seg64
        ? (magicBE === 0xcffaedfe ? (o) => buf.readBigUInt64LE(o) : (o) => buf.readBigUInt64BE(o))
        : null;
      const fileoff = Number(seg64 ? rd64(cur + 40) : readU32(cur + 32));
      const filesize = Number(seg64 ? rd64(cur + 48) : readU32(cur + 36));
      if (fileoff <= limit && fileoff + filesize <= limit) end = Math.max(end, fileoff + filesize);
    } else if (cmd === LC_CODE_SIGNATURE) {
      const dataoff = readU32(cur + 8);
      const datasize = readU32(cur + 12);
      if (dataoff <= limit && dataoff + datasize <= limit) end = Math.max(end, dataoff + datasize);
    }
    cur += cmdsize;
  }
  return end;
}

function machoSliceSigned(buf, off, limit) {
  const magicBE = buf.readUInt32BE(off);
  let readU32;
  let hdrSize = 28;
  if (magicBE === 0xfeedfacf || magicBE === 0xcffaedfe) {
    hdrSize = 32;
    readU32 = magicBE === 0xcffaedfe ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  } else if (magicBE === 0xfeedface || magicBE === 0xcefaedfe) {
    readU32 = magicBE === 0xcefaedfe ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  } else {
    return false;
  }
  const ncmds = readU32(off + 16);
  const sizeofcmds = readU32(off + 20);
  if (ncmds === 0 || ncmds > 10000 || sizeofcmds === 0 || off + hdrSize + sizeofcmds > limit) return false;
  let cur = off + hdrSize;
  for (let i = 0; i < ncmds; i++) {
    const cmd = readU32(cur);
    const cmdsize = readU32(cur + 4);
    if (cmdsize < 8 || cur + cmdsize > off + hdrSize + sizeofcmds) return false;
    // Some toolchains emit a zero-sized LC_CODE_SIGNATURE placeholder; only
    // a non-empty one means the binary is actually signed.
    if (cmd === LC_CODE_SIGNATURE && readU32(cur + 12) > 0) return true;
    cur += cmdsize;
  }
  return false;
}

function stripMacho(buf, opts) {
  if (buf.length < 28) return fallbackReport(buf, opts);
  const magicBE = buf.readUInt32BE(0);
  const magicLE = buf.readUInt32LE(0);

  // Fat binary: structural end = end of the last slice; every slice is walked
  // for code signatures.
  if (magicBE === FAT_MAGIC || magicLE === FAT_CIGAM) {
    const nfat = magicBE === FAT_MAGIC ? buf.readUInt32BE(4) : buf.readUInt32LE(4);
    if (nfat < 1 || nfat > 255 || 8 + nfat * 20 > buf.length) return fallbackReport(buf, opts);
    let end = 8 + nfat * 20;
    let signed = false;
    for (let i = 0; i < nfat; i++) {
      const eo = 8 + i * 20;
      const sliceOff = magicBE === FAT_MAGIC ? buf.readUInt32BE(eo + 8) : buf.readUInt32LE(eo + 8);
      const sliceSize = magicBE === FAT_MAGIC ? buf.readUInt32BE(eo + 12) : buf.readUInt32LE(eo + 12);
      if (sliceOff + sliceSize > buf.length) return fallbackReport(buf, opts);
      end = Math.max(end, sliceOff + sliceSize);
      if (machoSliceSigned(buf, sliceOff, sliceOff + sliceSize)) signed = true;
    }
    const trailerAt = findEofTrailer(buf, end);
    if (trailerAt !== -1) {
      const res = stripTrailer(buf, trailerAt, end);
      if (signed) {
        return { ...res, residual: [res.residual, "note: a slice carries LC_CODE_SIGNATURE — truncating the trailer restores the signed original"].filter(Boolean).join("; ") };
      }
      return res;
    }
    if (signed) {
      return { text: undefined, removed: [], residual: "signed Mach-O (LC_CODE_SIGNATURE) — BLA preserves signed binaries untouched; nothing to strip", confidence: "medium" };
    }
    return fallbackReport(buf, opts);
  }

  // Thin binary.
  const isThin = magicBE === 0xfeedfacf || magicBE === 0xcffaedfe ||
    magicBE === 0xfeedface || magicBE === 0xcefaedfe ||
    magicLE === 0xfeedfacf || magicLE === 0xcffaedfe ||
    magicLE === 0xfeedface || magicLE === 0xcefaedfe;
  if (!isThin) return fallbackReport(buf, opts);
  const end = machoSliceEnd(buf, 0, buf.length);
  if (end === null || end > buf.length) return fallbackReport(buf, opts);
  const signed = machoSliceSigned(buf, 0, buf.length);
  const trailerAt = findEofTrailer(buf, end);
  if (trailerAt !== -1) {
    const res = stripTrailer(buf, trailerAt, end);
    if (signed) {
      return { ...res, residual: [res.residual, "note: LC_CODE_SIGNATURE present — truncating the trailer restores the signed original"].filter(Boolean).join("; ") };
    }
    return res;
  }
  if (signed) {
    return { text: undefined, removed: [], residual: "signed Mach-O (LC_CODE_SIGNATURE) — BLA preserves signed binaries untouched; nothing to strip", confidence: "medium" };
  }
  return fallbackReport(buf, opts);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function isElfMagic(buf) {
  return buf.length >= 5 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
}
function isPeMagic(buf) {
  return buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a;
}
function isMachoMagic(buf) {
  if (buf.length < 4) return false;
  const be = buf.readUInt32BE(0);
  const le = buf.readUInt32LE(0);
  return [0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca].includes(be) ||
    [0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca].includes(le);
}

function stripElf(buf, opts) {
  const elf = parseElf(buf);
  if (!elf) return fallbackReport(buf, opts);
  const structEnd = elfStructEnd(buf, elf);
  if (structEnd > buf.length) return fallbackReport(buf, opts);
  // 1. EOF trailer.
  const trailerAt = findEofTrailer(buf, structEnd);
  if (trailerAt !== -1) return stripTrailer(buf, trailerAt, structEnd);
  // 2. Mapped enclave injection.
  const inj = stripElfInjection(buf, elf);
  if (inj) return inj;
  return fallbackReport(buf, opts);
}

/**
 * Strip BLA additive layers from a native binary (ELF / PE / Mach-O).
 * @param {Buffer} buf
 * @param {{ filename?: string, format?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual?: string, confidence: string }}
 */
export function stripNative(buf, opts = {}) {
  try {
    const fmt = opts.format;
    if (fmt === "elf" && isElfMagic(buf)) return stripElf(buf, opts);
    if (fmt === "pe" && isPeMagic(buf)) return stripPe(buf, opts);
    if (fmt === "macho" && isMachoMagic(buf)) return stripMacho(buf, opts);
    // Mislabeled or unlabeled: trust the magic when present.
    if (isElfMagic(buf)) return stripElf(buf, opts);
    if (isPeMagic(buf)) return stripPe(buf, opts);
    if (isMachoMagic(buf)) return stripMacho(buf, opts);
    return fallbackReport(buf, opts);
  } catch (e) {
    return {
      text: undefined,
      removed: [],
      residual: `native parse failure (${e instanceof Error ? e.message : String(e)}) — copied verbatim`,
      confidence: "low",
    };
  }
}
