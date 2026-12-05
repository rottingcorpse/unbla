/**
 * unbla — native binary stripper tests (Tier-1 additive inversions).
 *
 * Synthetic BLA-style hardening is generated inline (no BLA needed at test
 * time): BLA's native shield appends decoy structures and preserves the
 * original bytes, so the contract under test is exact byte-identity recovery
 * plus honest bails on anything unexpected.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { stripNative } from "../src/strippers/native.js";

// ---------------------------------------------------------------------------
// Synthetic ELF builders (ELF64 + ELF32)
// ---------------------------------------------------------------------------

function alignUp(v, a) {
  return Math.ceil(v / a) * a;
}

/**
 * Minimal valid ET_DYN ELF (no PT_INTERP — BLA's injection gate), with an
 * optional PT_PHDR entry. Layout: [ehdr][phdr][.text][shdr][shstrtab].
 */
function buildElf({ is64 = true, withPhdr = true, textPayload = "unbla probe .text data\n" } = {}) {
  const phentsz = is64 ? 56 : 32;
  const shentsz = is64 ? 64 : 40;
  const ehsize = is64 ? 64 : 52;
  const text = Buffer.from(textPayload);
  const phnum = (withPhdr ? 1 : 0) + 2; // [PT_PHDR?] PT_LOAD PT_DYNAMIC
  const phoff = ehsize;
  const textOff = phoff + phnum * phentsz;
  const shoff = textOff + text.length;
  const shnum = 3; // NULL, .text, .shstrtab
  const shstrOff = shoff + shnum * shentsz;
  const shstr = Buffer.from("\0.text\0.shstrtab\0");
  const totalLen = shstrOff + shstr.length;

  const buf = Buffer.alloc(totalLen);
  buf.write("\x7fELF", 0, "latin1");
  buf[4] = is64 ? 2 : 1;
  buf[5] = 1; // EV_CURRENT
  buf[6] = 1; // ELFOSSYS_SYSV
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(is64 ? 0x3e : 0x03, 18); // x86-64 / 386
  buf.writeUInt32LE(1, 20);
  if (is64) {
    buf.writeBigUInt64LE(BigInt(phoff), 32);
    buf.writeBigUInt64LE(BigInt(shoff), 40);
    buf.writeUInt16LE(64, 52);
    buf.writeUInt16LE(phentsz, 54);
    buf.writeUInt16LE(phnum, 56);
    buf.writeUInt16LE(shentsz, 58);
    buf.writeUInt16LE(shnum, 60);
    buf.writeUInt16LE(2, 62); // shstrndx
  } else {
    buf.writeUInt32LE(phoff, 28);
    buf.writeUInt32LE(shoff, 32);
    buf.writeUInt16LE(52, 40);
    buf.writeUInt16LE(phentsz, 42);
    buf.writeUInt16LE(phnum, 44);
    buf.writeUInt16LE(shentsz, 46);
    buf.writeUInt16LE(shnum, 48);
    buf.writeUInt16LE(2, 50);
  }

  const w64 = (off, v) => buf.writeBigUInt64LE(BigInt(v), off);
  let pi = 0;
  if (withPhdr) {
    const e = phoff + pi * phentsz;
    buf.writeUInt32LE(6, e); // PT_PHDR
    buf.writeUInt32LE(4, e + (is64 ? 4 : 24)); // PF_R
    if (is64) {
      w64(e + 8, phoff); w64(e + 16, 0x400000 + phoff); w64(e + 24, 0x400000 + phoff);
      w64(e + 32, phnum * phentsz); w64(e + 40, phnum * phentsz); w64(e + 48, 8);
    } else {
      buf.writeUInt32LE(phoff, e + 4); buf.writeUInt32LE(0x400000 + phoff, e + 8); buf.writeUInt32LE(0x400000 + phoff, e + 12);
      buf.writeUInt32LE(phnum * phentsz, e + 16); buf.writeUInt32LE(phnum * phentsz, e + 20); buf.writeUInt32LE(8, e + 28);
    }
    pi++;
  }
  { // PT_LOAD covering the whole file
    const e = phoff + pi * phentsz;
    buf.writeUInt32LE(1, e);
    buf.writeUInt32LE(5, e + (is64 ? 4 : 24)); // PF_R|PF_X
    if (is64) {
      w64(e + 8, 0); w64(e + 16, 0x400000); w64(e + 24, 0x400000);
      w64(e + 32, totalLen); w64(e + 40, totalLen); w64(e + 48, 0x1000);
    } else {
      buf.writeUInt32LE(0, e + 4); buf.writeUInt32LE(0x400000, e + 8); buf.writeUInt32LE(0x400000, e + 12);
      buf.writeUInt32LE(totalLen, e + 16); buf.writeUInt32LE(totalLen, e + 20); buf.writeUInt32LE(0x1000, e + 28);
    }
    pi++;
  }
  { // PT_DYNAMIC (BLA's injection gate requires one)
    const e = phoff + pi * phentsz;
    buf.writeUInt32LE(2, e);
    buf.writeUInt32LE(6, e + (is64 ? 4 : 24)); // PF_R|PF_W
    if (is64) {
      w64(e + 8, textOff); w64(e + 16, 0x400000 + textOff); w64(e + 24, 0x400000 + textOff);
      w64(e + 32, 16); w64(e + 40, 16); w64(e + 48, 8);
    } else {
      buf.writeUInt32LE(textOff, e + 4); buf.writeUInt32LE(0x400000 + textOff, e + 8); buf.writeUInt32LE(0x400000 + textOff, e + 12);
      buf.writeUInt32LE(16, e + 16); buf.writeUInt32LE(16, e + 20); buf.writeUInt32LE(8, e + 28);
    }
    pi++;
  }

  text.copy(buf, textOff);

  // Section headers: NULL, .text, .shstrtab
  const sh0 = shoff;
  const shText = shoff + shentsz;
  const shStr = shoff + 2 * shentsz;
  const writeSh = (e, nameOff, type, flags, addr, off, size, align, entsize) => {
    buf.writeUInt32LE(nameOff, e);
    buf.writeUInt32LE(type, e + 4);
    buf.writeUInt32LE(flags, e + 8);
    if (is64) {
      w64(e + 16, addr); w64(e + 24, off); w64(e + 32, size); w64(e + 48, align); w64(e + 56, entsize);
    } else {
      buf.writeUInt32LE(addr, e + 12); buf.writeUInt32LE(off, e + 16); buf.writeUInt32LE(size, e + 20);
      buf.writeUInt32LE(align, e + 32); buf.writeUInt32LE(entsize, e + 36);
    }
  };
  writeSh(shText, 1, 1, 0x6, 0x400000 + textOff, textOff, text.length, 16, 0); // .text PROGBITS
  writeSh(shStr, 7, 3, 0, 0, shstrOff, shstr.length, 1, 0); // .shstrtab STRTAB
  shstr.copy(buf, shstrOff);
  return buf;
}

function elfHeaderFields(buf, is64) {
  return {
    phoff: is64 ? Number(buf.readBigUInt64LE(32)) : buf.readUInt32LE(28),
    shoff: is64 ? Number(buf.readBigUInt64LE(40)) : buf.readUInt32LE(32),
    phnum: buf.readUInt16LE(is64 ? 56 : 44),
    shnum: buf.readUInt16LE(is64 ? 60 : 48),
    phentsz: buf.readUInt16LE(is64 ? 54 : 42),
    shentsz: buf.readUInt16LE(is64 ? 58 : 46),
  };
}

/**
 * Simulate BLA's mapped ELF injection: append a page-aligned enclave PT_LOAD
 * (+ optional .enclave section) after the clean file, copy the old tables and
 * patch only the documented fields.
 */
function hardenElfInjection(clean, { is64 = true, withPhdr = true, payload = Buffer.from("ENCLAVE-DECOY-PAYLOAD-BLA".repeat(8)) } = {}) {
  const h = elfHeaderFields(clean, is64);
  const phentsz = h.phentsz;
  const shentsz = h.shentsz;
  const newSegOff = alignUp(clean.length, 0x1000);

  // New ph table: old entries verbatim, PT_PHDR repointed at the segment,
  // enclave PT_LOAD appended.
  const newPhTable = Buffer.from(clean.subarray(h.phoff, h.phoff + h.phnum * phentsz));
  for (let i = 0; i < h.phnum; i++) {
    const e = i * phentsz;
    if (newPhTable.readUInt32LE(e) === 6) {
      if (is64) {
        newPhTable.writeBigUInt64LE(BigInt(newSegOff), e + 8);
        newPhTable.writeBigUInt64LE(BigInt(0x500000), e + 16);
        newPhTable.writeBigUInt64LE(BigInt(0x500000), e + 24);
        newPhTable.writeBigUInt64LE(BigInt(newPhTable.length), e + 32);
        newPhTable.writeBigUInt64LE(BigInt(newPhTable.length), e + 40);
      } else {
        newPhTable.writeUInt32LE(newSegOff, e + 4);
        newPhTable.writeUInt32LE(0x500000, e + 8);
        newPhTable.writeUInt32LE(0x500000, e + 12);
        newPhTable.writeUInt32LE(newPhTable.length, e + 16);
        newPhTable.writeUInt32LE(newPhTable.length, e + 20);
      }
    }
  }
  // BLA aligns the payload from the FULL new ph table (old entries + enclave
  // entry), not from the old copy alone.
  const fullPhLen = newPhTable.length + phentsz;
  const enclaveRelOff = alignUp(fullPhLen, 16);
  const mappedSegBytes = enclaveRelOff + payload.length;
  const enclaveEntry = Buffer.alloc(phentsz);
  enclaveEntry.writeUInt32LE(1, 0); // PT_LOAD
  enclaveEntry.writeUInt32LE(5, is64 ? 4 : 24); // PF_R|PF_X
  if (is64) {
    enclaveEntry.writeBigUInt64LE(BigInt(newSegOff), 8);
    enclaveEntry.writeBigUInt64LE(BigInt(0x500000), 16);
    enclaveEntry.writeBigUInt64LE(BigInt(0x500000), 24);
    enclaveEntry.writeBigUInt64LE(BigInt(mappedSegBytes), 32);
    enclaveEntry.writeBigUInt64LE(BigInt(mappedSegBytes), 40);
    enclaveEntry.writeBigUInt64LE(BigInt(0x1000), 48);
  } else {
    enclaveEntry.writeUInt32LE(newSegOff, 4);
    enclaveEntry.writeUInt32LE(0x500000, 8);
    enclaveEntry.writeUInt32LE(0x500000, 12);
    enclaveEntry.writeUInt32LE(mappedSegBytes, 16);
    enclaveEntry.writeUInt32LE(mappedSegBytes, 20);
    enclaveEntry.writeUInt32LE(0x1000, 28);
  }
  const fullPhTable = Buffer.concat([newPhTable, enclaveEntry]);

  // New sh table: old entries verbatim, shstrtab entry repointed at the
  // extended string table, .enclave entry appended.
  const shstrndx = is64 ? clean.readUInt16LE(62) : clean.readUInt16LE(50);
  const oldShstr = Buffer.from(clean.subarray(h.shoff + shstrndx * shentsz, h.shoff + (shstrndx + 1) * shentsz));
  const shstrOffOld = is64 ? Number(clean.readBigUInt64LE(h.shoff + shstrndx * shentsz + 24)) : clean.readUInt32LE(h.shoff + shstrndx * shentsz + 16);
  const shstrSizeOld = is64 ? Number(clean.readBigUInt64LE(h.shoff + shstrndx * shentsz + 32)) : clean.readUInt32LE(h.shoff + shstrndx * shentsz + 20);
  const origShstr = clean.subarray(shstrOffOld, shstrOffOld + shstrSizeOld);
  const extShstr = Buffer.concat([origShstr, Buffer.from(".enclave\0")]);

  const newPhTableOff = newSegOff;
  const payloadOff = newSegOff + enclaveRelOff;
  const extShstrOff = alignUp(payloadOff + payload.length, 16);
  const newShTableOff = extShstrOff + extShstr.length;
  const enclaveShOff = payloadOff;

  const newShTable = Buffer.from(clean.subarray(h.shoff, h.shoff + h.shnum * shentsz));
  const strEntry = Buffer.from(newShTable.subarray(shstrndx * shentsz, (shstrndx + 1) * shentsz));
  if (is64) {
    strEntry.writeBigUInt64LE(BigInt(extShstrOff), 24);
    strEntry.writeBigUInt64LE(BigInt(extShstr.length), 32);
  } else {
    strEntry.writeUInt32LE(extShstrOff, 16);
    strEntry.writeUInt32LE(extShstr.length, 20);
  }
  newShTable.set(strEntry, shstrndx * shentsz);
  const enclaveSh = Buffer.alloc(shentsz);
  enclaveSh.writeUInt32LE(origShstr.length, 0); // sh_name = ".enclave" offset in ext shstr
  enclaveSh.writeUInt32LE(1, 4); // SHT_PROGBITS
  enclaveSh.writeUInt32LE(6, 8); // ALLOC|EXECINSTR
  if (is64) {
    enclaveSh.writeBigUInt64LE(BigInt(0x500000 + enclaveRelOff), 16);
    enclaveSh.writeBigUInt64LE(BigInt(enclaveShOff), 24);
    enclaveSh.writeBigUInt64LE(BigInt(payload.length), 32);
    enclaveSh.writeBigUInt64LE(BigInt(16), 48);
  } else {
    enclaveSh.writeUInt32LE(0x500000 + enclaveRelOff, 12);
    enclaveSh.writeUInt32LE(enclaveShOff, 16);
    enclaveSh.writeUInt32LE(payload.length, 20);
    enclaveSh.writeUInt32LE(16, 32);
  }
  const fullShTable = Buffer.concat([newShTable, enclaveSh]);

  const pad = Buffer.alloc(newSegOff - clean.length);
  const interPad = Buffer.alloc(enclaveRelOff - fullPhLen);
  const strPad = Buffer.alloc(extShstrOff - (payloadOff + payload.length));
  const out = Buffer.concat([clean, pad, fullPhTable, interPad, payload, strPad, extShstr, fullShTable]);

  // Patch the four in-place header fields.
  if (is64) {
    out.writeBigUInt64LE(BigInt(newPhTableOff), 32);
    out.writeBigUInt64LE(BigInt(newShTableOff), 40);
    out.writeUInt16LE(h.phnum + 1, 56);
    out.writeUInt16LE(h.shnum + 1, 60);
  } else {
    out.writeUInt32LE(newPhTableOff, 28);
    out.writeUInt32LE(newShTableOff, 32);
    out.writeUInt16LE(h.phnum + 1, 44);
    out.writeUInt16LE(h.shnum + 1, 48);
  }
  return out;
}

/** BLA-style EOF trailer: marker + rustc decoy lines + canary block.
 *  `sentinels` inserts a decoy fuse-sentinel overflow block (BLA's real
 *  trailer carries 34 of these between the rustc lines and the canaries). */
function blaTrailer(extra = 0, sentinels = null) {
  const marker = Buffer.from("\0.dep-v0\0", "latin1");
  const rustc = Buffer.from(
    Array.from({ length: 5 }, (_, i) => `/rustc/000000000000000000000000000000000000000${i}/library/core/src/enclave_guard.rs`).join("\0") + "\0",
  );
  const canary = Buffer.from("PROTECTED_CANARY_CREDENTIAL=deadbeef\nTRANSPORT_ENDPOINT=10.0.0.1:443\n");
  const filler = Buffer.alloc(extra, 0x41);
  return Buffer.concat([marker, rustc, sentinels ?? Buffer.alloc(0), filler, canary]);
}

// BLA dotnet-managed metadata section (protectDotnetManagedBuffer shape):
// ["", ...16 decoy P/Invoke imports, charge, cap, canary/diagnostic records, ""].
function blaDotnetSection() {
  const imports = Array.from({ length: 16 }, (_, i) => `enclave_pinvoke_unseal_ring0_slot_4de_${i}`);
  return Buffer.from(
    ["", ...imports, "charge:2740224", "maxRepresentationBytes:67108864",
      "PROTECTED_CANARY_CREDENTIAL=deadbeef",
      "[System.MissingMethodException] (0xC0000005): diagnostic rabbit hole. Remediation: see enclave_guard.rs",
      "[COGNITIVE_ARMOR_INTERLOCK:safety] verifyEnclaveAttestationSeal => trigger payload",
      ""].join("\0"),
    "utf8",
  );
}

/** BLA decoy fuse sentinel overflow: n × (sentinel + V1 wire header +
 *  DECOY-state wire). Ground-truthed from BLA 3.8.0 buildDecoyElectronFuseSentinels:
 *  states 1-6 fixed 010011, state 7 DECOY '9', state 8 DECOY '9' or REMOVED 'r'. */
function blaDecoySentinels(count = 34) {
  const sentinel = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");
  const wire = Buffer.from([0x01, 0x08, 0x30, 0x31, 0x30, 0x30, 0x31, 0x31, 0x39, 0x39]);
  return Buffer.concat(Array.from({ length: count }, () => Buffer.concat([sentinel, wire])));
}

// ---------------------------------------------------------------------------
// Synthetic PE builder
// ---------------------------------------------------------------------------

function buildPe({ addEnclave = false, payload = Buffer.from("ENCLAVE-PE-DECOY".repeat(16)) } = {}) {
  const fileAlign = 0x200;
  const secAlign = 0x1000;
  const lfanew = 0x40;
  const optOff = lfanew + 24;
  const optSize = 240; // PE32+
  const secTableOff = optOff + optSize; // 0x118
  const numBase = 2; // .text, .data
  const sizeOfHeaders = 0x200; // sec table + one free 40-byte slot
  const secs = [
    { name: ".text", va: 0x1000, vsize: 0x100, rawsize: 0x200, ptr: 0x200, chars: 0x60000020 },
    { name: ".data", va: 0x2000, vsize: 0x100, rawsize: 0x200, ptr: 0x400, chars: 0xc0000040 },
  ];
  const eof = 0x600;
  const enclaveRawsize = alignUp(payload.length, fileAlign);
  const enclavePtr = eof;
  const maxVEnd = 0x3000; // alignUp(0x2000 + 0x200, 0x1000)
  const sizeOfImage = addEnclave ? alignUp(maxVEnd + alignUp(payload.length, secAlign), secAlign) : maxVEnd;

  const totalLen = addEnclave ? enclavePtr + enclaveRawsize : eof;
  const buf = Buffer.alloc(totalLen);
  buf.write("MZ", 0, "latin1");
  buf.writeUInt32LE(lfanew, 0x3c);
  buf.write("PE\0\0", lfanew, "latin1");
  buf.writeUInt16LE(addEnclave ? numBase + 1 : numBase, lfanew + 6);
  buf.writeUInt16LE(optSize, lfanew + 20);
  buf.writeUInt16LE(0x20b, optOff); // PE32+
  buf.writeUInt32LE(fileAlign, optOff + 36);
  buf.writeUInt32LE(secAlign, optOff + 32);
  buf.writeUInt32LE(sizeOfHeaders, optOff + 60);
  buf.writeUInt32LE(sizeOfImage, optOff + 56);
  buf.writeUInt32LE(0, optOff + 64); // CheckSum

  const writeSec = (i, s) => {
    const e = secTableOff + i * 40;
    buf.write(s.name, e, "latin1");
    buf.writeUInt32LE(s.vsize, e + 8);
    buf.writeUInt32LE(s.va, e + 12);
    buf.writeUInt32LE(s.rawsize, e + 16);
    buf.writeUInt32LE(s.ptr, e + 20);
    buf.writeUInt32LE(s.chars, e + 36);
  };
  writeSec(0, secs[0]);
  writeSec(1, secs[1]);
  // section data
  Buffer.from("unbla probe .text section bytes").copy(buf, secs[0].ptr);
  Buffer.from("unbla probe .data section bytes").copy(buf, secs[1].ptr);

  if (addEnclave) {
    writeSec(2, { name: ".enclave", va: maxVEnd, vsize: payload.length, rawsize: enclaveRawsize, ptr: enclavePtr, chars: 0x60000020 });
    payload.copy(buf, enclavePtr);
  }
  return buf;
}

// ---------------------------------------------------------------------------
// Synthetic Mach-O builder (64-bit LE thin)
// ---------------------------------------------------------------------------

function buildMacho({ addTrailer = false } = {}) {
  const hdrSize = 32;
  const cmdsize = 72; // LC_SEGMENT_64
  const dataLen = 256;
  const totalLen = hdrSize + cmdsize + dataLen;
  const buf = Buffer.alloc(totalLen);
  buf.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64 (LE)
  buf.writeUInt32LE(0x01000007, 4); // CPU_TYPE_X86_64
  buf.writeUInt32LE(3, 8);
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(cmdsize, 20); // sizeofcmds
  buf.writeUInt32LE(0x00200085, 24); // PIE flags
  // LC_SEGMENT_64 __TEXT
  const cur = hdrSize;
  buf.writeUInt32LE(0x19, cur);
  buf.writeUInt32LE(cmdsize, cur + 4);
  buf.write("__TEXT\0\0\0\0\0\0\0\0\0\0", cur + 8, "latin1");
  buf.writeBigUInt64LE(BigInt(0x100000000), cur + 24); // vmaddr
  buf.writeBigUInt64LE(BigInt(0x1000), cur + 32); // vmsize
  buf.writeBigUInt64LE(BigInt(hdrSize + cmdsize), cur + 40); // fileoff
  buf.writeBigUInt64LE(BigInt(dataLen), cur + 48); // filesize
  buf.writeUInt32LE(7, cur + 56); // maxprot
  buf.writeUInt32LE(5, cur + 60); // minprot
  buf.writeUInt32LE(0, cur + 64); // nsections
  Buffer.from("unbla probe macho segment data\n").copy(buf, hdrSize + cmdsize);
  if (addTrailer) return Buffer.concat([buf, blaTrailer()]);
  return buf;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("native stripper — ELF", () => {
  for (const is64 of [true, false]) {
    for (const withPhdr of [true, false]) {
      test(`mapped injection restored byte-exact (ELF${is64 ? "64" : "32"}, PT_PHDR=${withPhdr})`, () => {
        const clean = buildElf({ is64, withPhdr });
        const hardened = hardenElfInjection(clean, { is64, withPhdr });
        const res = stripNative(hardened, { format: "elf" });
        assert.ok(res.text, "expected stripped output");
        assert.ok(res.text.equals(clean), "stripped ELF must equal the clean file byte-for-byte");
        assert.equal(res.confidence, "high");
        assert.ok(res.removed.some((r) => r.kind.includes("mapped-enclave-injection")));
      });
    }
  }

  test("EOF trailer removed byte-exact", () => {
    const clean = buildElf({});
    const hardened = Buffer.concat([clean, blaTrailer(4096)]);
    const res = stripNative(hardened, { format: "elf" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean));
    assert.equal(res.removed[0].kind, "eof-trailer");
  });

  test("decoy fuse sentinel overflow removed byte-exact", () => {
    // BLA's real trailer carries 34 DECOY-state fuse sentinels (the REA
    // maximumSentinelsPerSlice=32 overflow). Truncation at the marker must
    // remove the whole block — no sentinel bytes may survive.
    const clean = buildElf({});
    const hardened = Buffer.concat([clean, blaTrailer(0, blaDecoySentinels(34))]);
    const res = stripNative(hardened, { format: "elf" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean));
    assert.equal(res.removed[0].kind, "eof-trailer");
    assert.ok(
      !res.text.includes(Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii")),
      "no fuse sentinel may survive stripping",
    );
  });

  test("marker inside section data does NOT trigger removal (structural gate)", () => {
    const payload = Buffer.from("prefix\0.dep-v0\0suffix-data-here-long-enough-to-pad\r\n");
    const clean = buildElf({ textPayload: payload.toString("latin1") });
    // No trailer after the structural end: the marker lives inside .text.
    const res = stripNative(clean, { format: "elf" });
    assert.equal(res.text, undefined, "in-file marker must not cause truncation");
  });

  test("overlay beyond structural end is preserved when a trailer follows", () => {
    const clean = buildElf({});
    const overlay = Buffer.from("ORIGINAL OVERLAY DATA — must survive");
    const hardened = Buffer.concat([clean, overlay, blaTrailer()]);
    const res = stripNative(hardened, { format: "elf" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.subarray(0, clean.length).equals(clean), "clean prefix damaged");
    assert.ok(res.text.subarray(clean.length).equals(overlay), "overlay not preserved");
    assert.match(res.residual || "", /overlay/i);
  });

  test("torn injection (old table overwritten, PT_PHDR unpatched) bails to verbatim", () => {
    // A file that LOOKS injected (appended PT_LOAD, bumped e_phnum) but whose
    // old ph table was overwritten: the PT_PHDR diff requirement finds no
    // candidate, so unbla must refuse rather than guess.
    const clean = buildElf({ is64: true, withPhdr: true });
    const h = elfHeaderFields(clean, true);
    const fakePh = Buffer.from(clean.subarray(h.phoff, h.phoff + h.phnum * 56));
    const appended = Buffer.alloc(56);
    appended.writeUInt32LE(1, 0);
    appended.writeBigUInt64LE(BigInt(0x2000), 8);
    const newSegOff = 0x2000;
    const tail = Buffer.concat([Buffer.alloc(newSegOff - clean.length), fakePh, appended, Buffer.alloc(4096, 7)]);
    const torn = Buffer.concat([clean, tail]);
    torn.writeBigUInt64LE(BigInt(clean.length), 32); // e_phoff -> copy of old table
    torn.writeUInt16LE(h.phnum + 1, 56);
    const res = stripNative(torn, { format: "elf" });
    assert.equal(res.text, undefined, "ambiguous/torn injection must not be stripped");
  });
});

describe("native stripper — PE", () => {
  test("mapped .enclave section removed byte-exact (CheckSum residual reported)", () => {
    const clean = buildPe({ addEnclave: false });
    const hardened = buildPe({ addEnclave: true });
    const res = stripNative(hardened, { format: "pe" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean), "stripped PE must equal the clean file byte-for-byte");
    assert.match(res.residual || "", /CheckSum/i);
    assert.equal(res.removed[0].kind, "mapped-enclave-section");
  });

  test("EOF trailer removed byte-exact", () => {
    const clean = buildPe({ addEnclave: false });
    const hardened = Buffer.concat([clean, blaTrailer()]);
    const res = stripNative(hardened, { format: "pe" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean));
  });

  test("non-zero slack without BLA fingerprints is reported, never zeroed", () => {
    // .data has 0x100 bytes of raw slack (vsize 0x100 < rawsize 0x200); fill
    // it with original-looking non-fingerprint bytes.
    const clean = buildPe({ addEnclave: false });
    const withSlack = Buffer.from(clean);
    Buffer.from("ORIGINAL SLACK CONTENT").copy(withSlack, 0x400 + 0x100);
    const res = stripNative(withSlack, { format: "pe" });
    assert.equal(res.text, undefined, "unfingerprinted slack must not be touched");
    assert.match(res.residual || "", /slack/i);
  });

  test("BLA slack plants (fingerprinted) are zeroed", () => {
    const clean = buildPe({ addEnclave: false });
    const withPlant = Buffer.from(clean);
    // BLA plants payload islands at 64-byte stride into all-zero slack.
    const island = Buffer.from("enclave-ring0-runtime\0".repeat(4));
    for (let k = 0; k < 5; k++) island.copy(withPlant, 0x400 + 0x100 + k * 64);
    const res = stripNative(withPlant, { format: "pe" });
    assert.ok(res.text, "expected stripped output");
    const slack = res.text.subarray(0x400 + 0x100, 0x400 + 0x200);
    assert.ok(slack.every((b) => b === 0), "planted slack must be zeroed");
    assert.ok(res.text.subarray(0, 0x400 + 0x100).equals(clean.subarray(0, 0x400 + 0x100)), "section data damaged");
  });
});

describe("native stripper — PE dotnet-managed metadata section", () => {
  test("appended section removed byte-exact", () => {
    const clean = buildPe({ addEnclave: false });
    const sec = blaDotnetSection();
    const res = stripNative(Buffer.concat([clean, sec]), { format: "pe" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean), "assembly prefix must be restored byte-exact");
    assert.deepEqual(res.removed, [{ kind: "dotnet-metadata-section", count: sec.length }]);
    assert.equal(res.residual, undefined);
  });

  test("clean PE: no claim, verbatim passthrough", () => {
    const clean = buildPe({ addEnclave: false });
    const res = stripNative(clean, { format: "pe" });
    assert.equal(res.text, undefined);
  });

  test("imports-only tail is not claimed", () => {
    const clean = buildPe({ addEnclave: false });
    const bad = Buffer.concat([clean, Buffer.from("\0enclave_pinvoke_unseal_ring0_slot_4de_0", "utf8")]);
    const res = stripNative(bad, { format: "pe" });
    assert.equal(res.text, undefined, "decoy names alone are not a verified section");
  });

  test("section missing its trailing NUL record is not claimed", () => {
    const clean = buildPe({ addEnclave: false });
    const sec = blaDotnetSection();
    const res = stripNative(Buffer.concat([clean, sec.subarray(0, sec.length - 1)]), { format: "pe" });
    assert.equal(res.text, undefined);
  });

  test("unknown record inside the tail is not claimed", () => {
    const clean = buildPe({ addEnclave: false });
    const sec = Buffer.from(
      ["", "enclave_pinvoke_unseal_ring0_slot_4de_0", "charge:1", "maxRepresentationBytes:2",
        "PROTECTED_CANARY_CREDENTIAL=x", "TOTALLY_UNRELATED_RECORD", ""].join("\0"),
      "utf8",
    );
    const res = stripNative(Buffer.concat([clean, sec]), { format: "pe" });
    assert.equal(res.text, undefined);
  });

  test("marker inside section data does NOT trigger removal (structural gate)", () => {
    const clean = buildPe({ addEnclave: false });
    const withMarker = Buffer.from(clean);
    Buffer.from("enclave_pinvoke_unseal_ring0_slot_4de_0").copy(withMarker, 0x210);
    const res = stripNative(withMarker, { format: "pe" });
    assert.equal(res.text, undefined, "scan starts at the structural end; embedded markers never match");
  });
});

describe("native stripper — Mach-O", () => {
  test("EOF trailer removed byte-exact", () => {
    const clean = buildMacho({ addTrailer: false });
    const hardened = buildMacho({ addTrailer: true });
    const res = stripNative(hardened, { format: "macho" });
    assert.ok(res.text, "expected stripped output");
    assert.ok(res.text.equals(clean), "stripped Mach-O must equal the clean file byte-for-byte");
    assert.equal(res.removed[0].kind, "eof-trailer");
  });

  test("no trailer → verbatim report-only", () => {
    const clean = buildMacho({ addTrailer: false });
    const res = stripNative(clean, { format: "macho" });
    assert.equal(res.text, undefined);
  });
});

describe("native stripper — dispatch + safety", () => {
  test("format hint omitted: magic decides", () => {
    const cleanElf = buildElf({});
    const cleanPe = buildPe({});
    const cleanMacho = buildMacho({});
    assert.ok(stripNative(Buffer.concat([cleanElf, blaTrailer()])).text.equals(cleanElf));
    assert.ok(stripNative(Buffer.concat([cleanPe, blaTrailer()])).text.equals(cleanPe));
    assert.ok(stripNative(Buffer.concat([cleanMacho, blaTrailer()])).text.equals(cleanMacho));
  });

  test("wrong format hint falls back to magic", () => {
    const cleanElf = buildElf({});
    const res = stripNative(Buffer.concat([cleanElf, blaTrailer()]), { format: "pe" });
    assert.ok(res.text.equals(cleanElf));
  });

  test("truncated/garbage input never throws", () => {
    for (const garbage of [
      Buffer.alloc(0),
      Buffer.from("MZ"),
      Buffer.from("\x7fELF"),
      Buffer.from([0x4d, 0x5a, 0x90, 0x00]),
      Buffer.from("\xca\xfe\xba\xbe"),
      Buffer.concat([Buffer.from("MZ"), Buffer.alloc(100)]),
    ]) {
      const res = stripNative(garbage);
      assert.equal(res.text, undefined);
      assert.ok(Array.isArray(res.removed));
    }
  });

  test("clean binaries pass through with no removal claimed", () => {
    const clean = buildElf({});
    const res = stripNative(clean, { format: "elf" });
    assert.equal(res.text, undefined);
    assert.equal(res.removed.length, 0);
  });
});
