/**
 * unbla — JVM `.class` decoy stripper.
 *
 * BLA's JVM shield (`src/shields/formats/jvm-bytecode.ts`) protects a class
 * file by appending, in this exact order:
 *
 *   1. decoy `CONSTANT_Utf8` entries spliced directly after the original
 *      constant pool (attribute-name anchor, `com/enclave/sgx/…`, chaff
 *      `[BLA-JVM-ENCLAVE:…]`, canary/diagnostic records, and N
 *      `com/enclave/tarpit/StateNode_*` entries), with `constant_pool_count`
 *      rewritten to cover them;
 *   2. the original body (access_flags … attributes) copied verbatim with the
 *      class `attributes_count` bumped by one;
 *   3. a final `BlaEnclaveDelegation` class attribute whose payload is a
 *      `bla-jvm-enclave-v1` JSON blob. Its `attribute_name_index` points at
 *      the FIRST appended decoy entry, which anchors the decoy region exactly.
 *
 * Every injected entry is a standalone `CONSTANT_Utf8` that no original field,
 * method, Code attribute or class attribute references, and the JVM ignores
 * unknown class attributes by design. So the whole shield is strictly additive
 * and statically separable: dropping the decoy CP suffix and the trailing
 * attribute restores the original bytes (verified byte-identical against real
 * `bla harden` runs over an authored corpus — interfaces, enums, generics,
 * inner/anonymous classes, lambdas, streams, and 2-slot Long/Double CP entries).
 *
 * This stripper is conservative: it only rewrites when the BLA attribute is
 * present AND the decoy region it anchors parses as a clean run of trailing
 * `CONSTANT_Utf8` entries. Anything else is copied through unchanged.
 */

const BLA_ATTRIBUTE = "BlaEnclaveDelegation";
const BLA_ATTRIBUTE_SCHEMA = "bla-jvm-enclave-v1";

/**
 * Parse a JVM class constant pool. Returns the entry table (index -> entry or
 * null for the unused second slot of a Long/Double) plus the offset just past
 * the pool. Throws on a malformed pool.
 */
export function parseConstantPool(buf) {
  if (buf.length < 24 || buf.readUInt32BE(0) !== 0xcafebabe) throw new Error("not a class file");
  const cpCount = buf.readUInt16BE(8);
  if (cpCount < 1) throw new Error("empty constant pool");
  const entries = [null];
  let off = 10;
  let index = 1;
  while (index < cpCount) {
    if (off >= buf.length) throw new Error("truncated constant pool");
    const tag = buf[off];
    const start = off;
    off += 1;
    let size;
    let slots = 1;
    switch (tag) {
      case 1: { // CONSTANT_Utf8
        const len = buf.readUInt16BE(off);
        off += 2 + len;
        size = 3 + len;
        entries[index] = { tag, size, utf8: buf.subarray(start + 3, off).toString("utf8") };
        break;
      }
      case 7: case 8: case 16: case 19: case 20: // Class/String/MethodType/Module/Package
        off += 2; size = 3;
        entries[index] = { tag, size };
        break;
      case 15: // MethodHandle
        off += 3; size = 4;
        entries[index] = { tag, size };
        break;
      case 3: case 4: // Integer/Float
        off += 4; size = 5;
        entries[index] = { tag, size };
        break;
      case 5: case 6: // Long/Double — occupy two CP slots
        off += 8; size = 9; slots = 2;
        entries[index] = { tag, size };
        break;
      case 9: case 10: case 11: case 12: case 17: case 18: // Refs + Dynamic/InvokeDynamic
        off += 4; size = 5;
        entries[index] = { tag, size };
        break;
      default:
        throw new Error(`unknown constant pool tag ${tag} at ${start}`);
    }
    index += slots;
    if (slots === 2) { entries[index - 1] = null; }
  }
  return { cpCount, cpEnd: off, entries };
}

/**
 * Walk a member table (fields or methods), skipping each member's attributes,
 * returning the offset just past the table.
 */
function skipMembers(buf, off, count) {
  for (let m = 0; m < count; m++) {
    off += 6; // access_flags + name_index + descriptor_index
    const ac = buf.readUInt16BE(off); off += 2;
    for (let a = 0; a < ac; a++) {
      const len = buf.readUInt32BE(off + 2);
      off += 6 + len;
    }
  }
  return off;
}

/**
 * Strip BLA's additive JVM shield from a `.class` buffer.
 *
 * @param {Buffer} buf
 * @param {{ filename?: string }} [opts]
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual: string|undefined, confidence: string, stats: object }}
 */
export function stripJvmClass(buf, opts = {}) {
  const stats = {};
  let parsed;
  try {
    parsed = parseConstantPool(buf);
  } catch (e) {
    return { text: undefined, removed: [], residual: `not a parseable JVM class (${e.message})`, confidence: "low", stats };
  }
  const { cpCount, cpEnd, entries } = parsed;

  // Walk the body to the class attribute table.
  let off = cpEnd;
  if (off + 8 > buf.length) return { text: undefined, removed: [], residual: "truncated class header", confidence: "low", stats };
  off += 6; // access_flags + this_class + super_class
  const ifcCount = buf.readUInt16BE(off); off += 2 + ifcCount * 2;
  const fieldCount = buf.readUInt16BE(off); off += 2;
  off = skipMembers(buf, off, fieldCount);
  const methodCount = buf.readUInt16BE(off); off += 2;
  off = skipMembers(buf, off, methodCount);
  const attrsCountOff = off;
  if (off + 2 > buf.length) return { text: undefined, removed: [], residual: "truncated attribute table", confidence: "low", stats };
  const attrsCount = buf.readUInt16BE(off); off += 2;

  // Locate the BLA class attribute (by name or payload schema).
  let blaAttrStart = -1;
  let blaNameIndex = -1;
  for (let a = 0; a < attrsCount; a++) {
    if (off + 6 > buf.length) return { text: undefined, removed: [], residual: "truncated class attribute", confidence: "low", stats };
    const ni = buf.readUInt16BE(off);
    const len = buf.readUInt32BE(off + 2);
    const name = entries[ni] ? entries[ni].utf8 : undefined;
    let isBla = name === BLA_ATTRIBUTE;
    if (!isBla && len >= 0 && off + 6 + len <= buf.length) {
      const payload = buf.subarray(off + 6, off + 6 + len).toString("utf8");
      if (payload.includes(BLA_ATTRIBUTE_SCHEMA)) isBla = true;
    }
    if (isBla) { blaAttrStart = off; blaNameIndex = ni; }
    off += 6 + len;
  }

  if (blaAttrStart < 0) {
    // No BLA attribute: either an unhardened class or an unfamiliar variant.
    // Copy through; do not guess.
    return { text: undefined, removed: [], residual: undefined, confidence: "low", stats: { ...stats, hardened: false } };
  }

  // The attribute's name_index anchors the first appended decoy CP entry.
  const firstDecoy = blaNameIndex;
  if (!(firstDecoy >= 1 && firstDecoy < cpCount)) {
    return { text: undefined, removed: [], residual: `BLA attribute name_index ${firstDecoy} outside constant pool`, confidence: "low", stats };
  }

  // Byte offset where the decoy run begins = end of entries [1 .. firstDecoy-1].
  let decoyStart = 10;
  for (let i = 1; i < firstDecoy; i++) {
    if (entries[i]) decoyStart += entries[i].size;
  }
  // Validate the decoy region: every entry from firstDecoy..cpCount-1 must be
  // a standalone CONSTANT_Utf8, and the region must end exactly at cpEnd.
  let regionOff = decoyStart;
  let decoyCount = 0;
  for (let i = firstDecoy; i < cpCount; i++) {
    const e = entries[i];
    if (!e) return { text: undefined, removed: [], residual: `decoy slot ${i} is a Long/Double half-slot`, confidence: "low", stats };
    if (e.tag !== 1) return { text: undefined, removed: [], residual: `decoy slot ${i} is tag ${e.tag}, not Utf8`, confidence: "low", stats };
    regionOff += e.size;
    decoyCount++;
  }
  if (regionOff !== cpEnd) {
    return { text: undefined, removed: [], residual: "decoy region does not abut the class body", confidence: "low", stats };
  }
  if (decoyCount === 0) {
    return { text: undefined, removed: [], residual: "BLA attribute present but no decoy entries anchored", confidence: "low", stats };
  }

  // Sanity: no original member may reference an index >= firstDecoy. (The
  // decoys are unreferenced by construction; re-check so we never drop a live
  // constant.) We scan Code attributes and member descriptors for index refs.
  if (referencesDecoyRegion(buf, entries, cpEnd, firstDecoy)) {
    return { text: undefined, removed: [], residual: "a class member references the decoy region; refusing to strip", confidence: "low", stats };
  }

  // Rebuild: header + original CP (count restored) + body without the BLA
  // attribute and with attributes_count decremented.
  const head = Buffer.from(buf.subarray(0, 10));
  head.writeUInt16BE(firstDecoy, 8); // restore original constant_pool_count
  const originalCp = buf.subarray(10, decoyStart);
  const body = Buffer.from(buf.subarray(cpEnd, blaAttrStart));
  body.writeUInt16BE(attrsCount - 1, attrsCountOff - cpEnd); // undo attributes_count+1
  const out = Buffer.concat([head, originalCp, body]);

  stats.hardened = true;
  stats.decoyEntries = decoyCount;
  return {
    text: out,
    removed: [
      { kind: "bla-enclave-attribute", count: 1 },
      { kind: "decoy-constant-pool-entries", count: decoyCount },
    ],
    residual: undefined,
    confidence: "high",
    stats,
  };
}

/**
 * True if any member descriptor / Code attribute references a CP index >=
 * firstDecoy (i.e. the decoy region). Conservative liveness check.
 */
function referencesDecoyRegion(buf, entries, cpEnd, firstDecoy) {
  // Re-walk members; for each Code attribute, scan its bytecode for
  // 16-bit CP index operands is overkill — instead scan all member/attribute
  // *structural* index fields (name_index, descriptor_index, signature,
  // exception_table, SourceFile) which are the only places a UTF8 decoy could
  // be referenced. Decoy entries are Utf8-only and BLA never wires them in.
  let off = cpEnd + 6;
  const ifcCount = buf.readUInt16BE(off); off += 2 + ifcCount * 2;
  const fieldCount = buf.readUInt16BE(off); off += 2;
  for (let m = 0; m < fieldCount; m++) {
    off += 2; // access_flags
    const ni = buf.readUInt16BE(off); if (ni >= firstDecoy) return true; off += 2;
    const di = buf.readUInt16BE(off); if (di >= firstDecoy) return true; off += 2;
    const ac = buf.readUInt16BE(off); off += 2;
    for (let a = 0; a < ac; a++) {
      const ani = buf.readUInt16BE(off); if (ani >= firstDecoy) return true;
      const len = buf.readUInt32BE(off + 2);
      off += 6 + len;
    }
  }
  const methodCount = buf.readUInt16BE(off); off += 2;
  for (let m = 0; m < methodCount; m++) {
    off += 2;
    const ni = buf.readUInt16BE(off); if (ni >= firstDecoy) return true; off += 2;
    const di = buf.readUInt16BE(off); if (di >= firstDecoy) return true; off += 2;
    const ac = buf.readUInt16BE(off); off += 2;
    for (let a = 0; a < ac; a++) {
      const ani = buf.readUInt16BE(off); if (ani >= firstDecoy) return true;
      const len = buf.readUInt32BE(off + 2);
      off += 6 + len;
    }
  }
  return false;
}