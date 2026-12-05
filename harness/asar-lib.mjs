/**
 * unbla harness — minimal ASAR (Electron archive) builder/parser.
 *
 * Framing mirrors the Chromium Pickle layout that BLA's asar shield and
 * @electron/asar use (verified against bla-src src/shields/formats/asar.ts
 * packAsarBuffer):
 *
 *   @0   uint32le  4                (outer pickle payload size)
 *   @4   uint32le  headerSize       (8 + innerPickleSize)
 *   @8   uint32le  innerPickleSize  (alignedJsonSize + 4)
 *   @12  uint32le  jsonStringSize   (unpadded JSON byte length)
 *   @16  JSON header (padded to 4 with zeros)
 *   data base = 8 + headerSize; per-file offsets are relative to it.
 */

function pad4(n) {
  return (4 - (n % 4)) % 4;
}

/**
 * Build an archive from a flat map { name: Buffer|string }.
 * @param {Record<string, Buffer|string>} files
 * @returns {Buffer}
 */
export function buildAsar(files) {
  const header = { files: {} };
  const chunks = [];
  let offset = 0;
  for (const [name, raw] of Object.entries(files)) {
    const content = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, "utf8");
    header.files[name] = { offset: String(offset), size: content.length };
    chunks.push(content);
    offset += content.length;
  }
  const jsonBytes = Buffer.from(JSON.stringify(header), "utf8");
  const jsonStringSize = jsonBytes.length;
  const alignedJsonSize = jsonStringSize + pad4(jsonStringSize);
  const innerPickleSize = alignedJsonSize + 4;
  const headerSize = innerPickleSize + 4;
  const headerBuffer = Buffer.alloc(8 + headerSize, 0);
  headerBuffer.writeUInt32LE(4, 0);
  headerBuffer.writeUInt32LE(headerSize, 4);
  headerBuffer.writeUInt32LE(innerPickleSize, 8);
  headerBuffer.writeUInt32LE(jsonStringSize, 12);
  jsonBytes.copy(headerBuffer, 16);
  return Buffer.concat([headerBuffer, ...chunks]);
}

/**
 * Parse an archive. Returns { header, dataBase, files: { path: Buffer } }
 * with nested directories flattened to slash paths.
 * @param {Buffer} buf
 */
export function parseAsar(buf) {
  if (buf.length < 16 || buf.readUInt32LE(0) !== 4) {
    throw new Error("not a valid ASAR archive (bad outer pickle)");
  }
  const headerSize = buf.readUInt32LE(4);
  const jsonStringSize = buf.readUInt32LE(12);
  const dataBase = 8 + headerSize;
  const header = JSON.parse(buf.subarray(16, 16 + jsonStringSize).toString("utf8"));
  const files = {};
  const walk = (node, prefix) => {
    for (const [name, entry] of Object.entries(node.files || {})) {
      const path = prefix ? `${prefix}/${name}` : name;
      if (entry.files) {
        walk(entry, path);
      } else if (entry.offset !== undefined) {
        const off = dataBase + Number(entry.offset);
        files[path] = buf.subarray(off, off + entry.size);
      }
      // unpacked/link entries have no inline content — skipped
    }
  };
  walk(header, "");
  return { header, dataBase, files };
}