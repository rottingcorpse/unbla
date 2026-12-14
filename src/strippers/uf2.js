/**
 * unbla — UF2 firmware stripper.
 *
 * BLA's firmware-uf2 shield is purely additive (red-line contract in
 * bla-src/src/shields/formats/firmware-uf2.ts):
 *   - existing 512-byte blocks are preserved BYTE-EXACT,
 *   - decoy comment blocks are APPENDED at the end of the image, each a
 *     complete well-formed UF2 block with `UF2_FLAG_NOT_MAIN_FLASH` set and a
 *     payload carrying the "[BLA-UF2-SHIELD]" marker.
 *
 * Removal is therefore honest and reversible: drop every appended block that
 * carries BOTH the not-main-flash/file-container flag AND the shield marker
 * (the same conjunction BLA's own inspector uses to count decoys). Genuine
 * not-main-flash blocks without the marker (real bootloader family comments)
 * are never touched. Anything unexpected (bad block count, invalid magic
 * anywhere, an image that would be left empty) bails to a verbatim copy with
 * a residual note rather than risking a corrupt firmware image.
 */

const UF2_BLOCK_BYTES = 512;
const UF2_DATA_OFFSET = 32;
const UF2_DATA_BYTES = 476;
const UF2_MAGIC_START0 = 0x0a324655;
const UF2_MAGIC_START1 = 0x9e5d5157;
const UF2_MAGIC_END = 0x0ab16f30;
const UF2_FLAG_NOT_MAIN_FLASH = 0x00000001;
const UF2_FLAG_FILE_CONTAINER = 0x00001000;

const SHIELD_MARKER = "[BLA-UF2-SHIELD]";
const MARKER_BUF = Buffer.from(SHIELD_MARKER, "utf8");
// Anti-static-de-blinding builds seed-derive the banner and embed a
// high-entropy `key=<hex>` nonce line in every decoy comment block. Mirrors
// BLA's own structural decoy predicate (format-shield-marker.ts).
const DECOY_NONCE_LINE_RE = /(?:^|\n)[a-z]{2,8}=[0-9a-f]{12,}(?:\n|$)/;

function blockMagicsOk(buf, off) {
  if (off + UF2_BLOCK_BYTES > buf.length) return false;
  return (
    buf.readUInt32LE(off) === UF2_MAGIC_START0 &&
    buf.readUInt32LE(off + 4) === UF2_MAGIC_START1 &&
    buf.readUInt32LE(off + UF2_BLOCK_BYTES - 4) === UF2_MAGIC_END
  );
}

/**
 * Strip BLA additive decoy blocks from a UF2 firmware image.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual?: string, confidence: string }}
 */
export function stripUf2(buf, opts = {}) {
  const removed = [];

  if (buf.length < UF2_BLOCK_BYTES || buf.length % UF2_BLOCK_BYTES !== 0) {
    return {
      text: undefined,
      removed: [],
      residual: "not a complete 512-byte UF2 block container — copied verbatim",
      confidence: "high",
    };
  }
  for (let off = 0; off < buf.length; off += UF2_BLOCK_BYTES) {
    if (!blockMagicsOk(buf, off)) {
      return {
        text: undefined,
        removed: [],
        residual: `invalid UF2 block magic at offset ${off} — copied verbatim`,
        confidence: "high",
      };
    }
  }

  // Drop decoy blocks: not-main-flash/file-container flag AND a decoy trait in
  // the payload — a high-entropy `key=<hex>` nonce line (structural, the only
  // seed-independent tell BLA's own inspector keys on) or the legacy marker
  // (pre-de-blinding artifacts). A real firmware's not-main-flash comment
  // blocks carry neither and are kept.
  const kept = [];
  let decoyBlocks = 0;
  for (let off = 0; off < buf.length; off += UF2_BLOCK_BYTES) {
    const block = buf.subarray(off, off + UF2_BLOCK_BYTES);
    const flags = block.readUInt32LE(8);
    const payloadLen = Math.min(block.readUInt32LE(16), UF2_DATA_BYTES);
    const payload = block.subarray(UF2_DATA_OFFSET, UF2_DATA_OFFSET + payloadLen);
    if (
      (flags & (UF2_FLAG_NOT_MAIN_FLASH | UF2_FLAG_FILE_CONTAINER)) !== 0 &&
      (DECOY_NONCE_LINE_RE.test(payload.toString("latin1")) || payload.includes(MARKER_BUF))
    ) {
      decoyBlocks++;
      continue;
    }
    kept.push(block);
  }

  if (decoyBlocks === 0) {
    return { text: undefined, removed: [], confidence: "high" }; // clean image
  }
  if (kept.length === 0) {
    return {
      text: undefined,
      removed: [],
      residual: `image consists only of ${decoyBlocks} BLA decoy block(s) — copied verbatim (refusing to emit an empty firmware)`,
      confidence: "high",
    };
  }

  removed.push({ kind: "uf2-decoy-block", count: decoyBlocks });
  return {
    text: Buffer.concat(kept), // original blocks, byte-exact, in order
    removed,
    residual: `removed ${decoyBlocks} BLA decoy block(s); ${kept.length} original block(s) preserved byte-exact`,
    confidence: "high",
  };
}
