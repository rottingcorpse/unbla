/**
 * unbla harness — minimal ZIP container helpers, independent of the production
 * stripper (harness code verifies behaviour, never reuses the implementation
 * under test — same precedent as harness/asar-lib.mjs).
 *
 * Covers BLA's admitted canonical ZIP subset (see BLA archive.ts
 * readZipEntries): version <= 20, flags 0, methods 0/8, zero timestamps, no
 * extra fields/comments, contiguous entries, ASCII names, no ZIP64.
 */
import { inflateRawSync, deflateRawSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;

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
 * Write a canonical ZIP archive.
 * @param {Array<{ name: string, data: Buffer, method?: 0|8, flags?: number, modTime?: number, modDate?: number }>} files
 *   method defaults to 8 (deflate); flags/modTime/modDate exist for synthetic
 *   negative tests (BLA's admitted subset requires flags 0 / zero timestamps).
 */
export function writeZipArchive(files) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const f of files) {
    const nameBuf = Buffer.from(f.name, "utf8");
    const method = f.method === 0 ? 0 : 8;
    const flags = f.flags ?? 0;
    const modTime = f.modTime ?? 0;
    const modDate = f.modDate ?? 0;
    const crc = crc32(f.data);
    const comp = method === 0 ? f.data : deflateRawSync(f.data);
    const lh = Buffer.alloc(30 + nameBuf.length);
    lh.writeUInt32LE(LOCAL_SIG, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(flags, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(modTime, 10);
    lh.writeUInt16LE(modDate, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(f.data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    nameBuf.copy(lh, 30);
    locals.push(lh, comp);
    const ch = Buffer.alloc(46 + nameBuf.length);
    ch.writeUInt32LE(CENTRAL_SIG, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(flags, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt16LE(modTime, 12);
    ch.writeUInt16LE(modDate, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(f.data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    nameBuf.copy(ch, 46);
    centrals.push(ch);
    offset += lh.length + comp.length;
  }
  const cdSize = Buffer.concat(centrals).length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(EOCD_SIG, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}

/**
 * Parse a canonical ZIP into decoded entries (throws on non-canonical input).
 * @returns {Array<{ name: string, method: number, data: Buffer }>}
 */
export function parseZipFiles(buf) {
  const end = buf.length - 22;
  if (end < 0 || buf.readUInt32LE(end) !== EOCD_SIG) throw new Error("missing EOCD");
  const count = buf.readUInt16LE(end + 10);
  const start = buf.readUInt32LE(end + 16);
  const out = [];
  let central = start;
  for (let i = 0; i < count; i++) {
    const method = buf.readUInt16LE(central + 10);
    const csize = buf.readUInt32LE(central + 20);
    const usize = buf.readUInt32LE(central + 24);
    const nameLen = buf.readUInt16LE(central + 28);
    const localOff = buf.readUInt32LE(central + 42);
    const name = buf.subarray(central + 46, central + 46 + nameLen).toString("utf8");
    const lnLen = buf.readUInt16LE(localOff + 26);
    const dataStart = localOff + 30 + lnLen;
    const comp = buf.subarray(dataStart, dataStart + csize);
    const data = method === 0 ? Buffer.from(comp) : inflateRawSync(comp, { maxOutputLength: usize + 1 });
    out.push({ name, method, data });
    central += 46 + nameLen;
  }
  return out;
}

/** Extract a canonical ZIP's entries into dir (mkdir -p per entry path). */
export function extractZipToDir(buf, dir) {
  for (const e of parseZipFiles(buf)) {
    const p = join(dir, e.name);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, e.data);
  }
}

/**
 * BLA archive-shield decoy entry names (harness-side recognition, independent
 * of the production stripper): exact decoy filenames + shadow-stub shapes +
 * the planted JNI .so. The planted multidex classesN.dex is recognised by the
 * BLA-DEX-XREF-V1 marker in its decoded data (caller's responsibility).
 */
export function isBlaDecoyEntryName(name) {
  if (/^assets\/(bla-shield|enclave)\/bla-attestation-manifest\.json$/.test(name)) return true;
  if (/^assets\/(bla-shield|enclave)\/bla-canary-tokens\.txt$/.test(name)) return true;
  if (/^assets\/bla-shield\/tee_bridge_stub_[0-9a-f]{6}\.properties$/.test(name)) return true;
  if (/^enclave\/shadow_module_[0-9a-f]{6}\.json$/.test(name)) return true;
  if (/^assets\/bla-shield\/(proguard-)?mapping\.txt$/.test(name)) return true;
  if (/^assets\/bla-shield\/AndroidManifest(-decoy)?\.xml$/.test(name)) return true;
  if (name === "lib/arm64-v8a/libbla_enclave_jni.so") return true;
  return false;
}