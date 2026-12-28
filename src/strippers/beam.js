/**
 * unbla — BEAM (Erlang BEAM module) stripper.
 *
 * BLA's erlang-beam shield is purely additive:
 *   - appends decoy IFF chunks whose payload carries the "[BLA-BEAM-SHIELD]"
 *     marker (past REA's default 64-chunk budget),
 *   - appends canary / tarpit / diagnostic atoms to the END of the first
 *     Atom or AtU8 table — original atom indices are preserved,
 *   - keeps Code/ExpT/ImpT and every original chunk byte-exact.
 *
 * Removal is therefore honest and reversible:
 *   1. drop every IFF chunk containing the shield marker,
 *   2. trim trailing BLA-injected atoms from the atom table — only atoms that
 *      match a known BLA injection signature are trimmed, never originals,
 *   3. rewrite the table count field and rebuild the FOR1 framing.
 * Anything unexpected (malformed framing, unknown trailing atoms) bails to a
 * verbatim copy with a residual note rather than risking a corrupt module.
 */

const FOR1 = Buffer.from("FOR1", "latin1");
const BEAM = Buffer.from("BEAM", "latin1");
const SHIELD_MARKER = "[BLA-BEAM-SHIELD]";
const MARKER_BUF = Buffer.from(SHIELD_MARKER, "utf8");

// A genuine OTP BEAM module only carries these standard IFF chunk names.
// Anti-static-de-blinding builds seed-derive the decoy chunk names, so chunk
// identity moved from a fixed Bla0/Bla1 literal to this structural rule —
// the same one BLA's own inspector uses (format-shield-marker.ts).
const STANDARD_BEAM_CHUNK_NAMES = new Set([
  "AtU8", "Atom", "Code", "StrT", "ImpT", "ExpT", "FunT", "LitT", "LocT",
  "Attr", "CInf", "Dbgi", "Docs", "Line", "Type", "Meta", "ExCk", "ExDc",
  "Abst", "Trac",
]);
function isNonStandardChunk(name) {
  return !STANDARD_BEAM_CHUNK_NAMES.has(name);
}
// Structural BLA 3.15 beam-shield composition (mirrors inspectErlangBeam):
// appended non-OTP vendor chunks carry NUL-delimited record blocks with a
// `<LEASE_KEY>=<16 hex>` record, and the atom table is padded past the floor.
const BEAM_MIN_PROTECTED_ATOMS = 48;
const BEAM_MIN_SURPLUS_VENDOR_CHUNKS = 4;
const VENDOR_LEASE_RECORD_RE = /^[A-Z][A-Z0-9_]{5,31}=[0-9a-f]{16}$/;
function isVendorRecordBlock(payload) {
  if (payload.length < 32 || !payload.includes(0)) return false;
  const records = payload.toString("utf8").split("\0").filter((r) => r.length > 0);
  return records.length >= 3 && records.some((r) => VENDOR_LEASE_RECORD_RE.test(r));
}
/** Structural inspector mirroring BLA's own inspectErlangBeam(). */
export function inspectBeamStructure(buf) {
  const parsed = parseBeam(buf);
  if (!parsed) return { exactFraming: false, atomCount: 0, surplusVendorChunks: 0 };
  let atomCount = 0;
  let validAtoms = true;
  let hasAtomTable = false;
  let surplusVendorChunks = 0;
  const codeIndex = parsed.chunks.findIndex((c) => c.name === "Code");
  for (let i = 0; i < parsed.chunks.length; i++) {
    const chunk = parsed.chunks[i];
    if (chunk.name === "AtU8" || chunk.name === "Atom") {
      const table = decodeAtomTable(chunk.payload, chunk.name);
      if (table) { hasAtomTable = true; atomCount = Math.max(atomCount, table.count); }
      else validAtoms = false;
    }
    if (
      (codeIndex === -1 || i > codeIndex) &&
      isNonStandardChunk(chunk.name) &&
      isVendorRecordBlock(chunk.payload)
    ) {
      surplusVendorChunks++;
    }
  }
  return { exactFraming: true, validAtoms, hasAtomTable, atomCount, surplusVendorChunks };
}
// Exact atom names older BLA builds inject.
const EXACT_INJECTED = new Set(["bla_beam_canary", SHIELD_MARKER]);
// Prefixes of BLA-injected atom names (after BLA's sanitisation to [\w.:/=+-]).
const PREFIX_INJECTED = [
  "PROTECTED_CANARY_CREDENTIAL",
  "TRANSPORT_ENDPOINT",
  "TRANSPORT_QUERY_CONFLICT",
  "bla_tarpit_atom_",
  "_COGNITIVE_ARMOR_INTERLOCK",
];
// Seed-independent shapes of the de-blinded injected atoms:
//   - nonce atom `key=<16 hex>`;
//   - tarpit atom `<stem>_<serial>_<hex4>`;
//   - canary / credential-bait text records;
//   - decorative banner `... rev <hex8>`.
const NONCE_ATOM_RE = /^(?:nonce|seqid|token|tag|cookie|salt|epoch)=[0-9a-f]{16}$/;
const TARPIT_ATOM_RE = /^[A-Za-z_][\w.:/=+-]*_\d+_[0-9a-f]{4}$/;
const CANARY_ATOM_RE = /AKIAIOSFODNN7EXAMPLE|kms_enclave_lease_|scm_quorum_ticket_|https?:\/canary_[0-9a-f]{4}_|:secret_[0-9a-f]{8}_/;
const BANNER_ATOM_RE = /^\w[\w -]* rev [0-9a-f]{8}$/i;
// Diagnostic decoys sanitise to "_<subsystem>__…Remediation_…".
function isDiagnosticDecoy(name) {
  return name.startsWith("_") && name.includes("Remediation");
}
function isBlaInjectedAtom(name) {
  if (EXACT_INJECTED.has(name)) return true;
  for (const p of PREFIX_INJECTED) if (name.startsWith(p)) return true;
  if (NONCE_ATOM_RE.test(name)) return true;
  if (TARPIT_ATOM_RE.test(name)) return true;
  if (CANARY_ATOM_RE.test(name)) return true;
  if (BANNER_ATOM_RE.test(name)) return true;
  return isDiagnosticDecoy(name);
}

function u32be(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0);
  return b;
}

/**
 * Parse the IFF FOR1/BEAM container into chunks. Standard IFF layout:
 * "FOR1" @0, form size u32be @4, "BEAM" @8; chunks are padded to 4-byte
 * boundaries. BLA's own hardened output omits padding (its rebuild does not
 * add it), so — exactly like BLA's parser — we accept the padded layout
 * first and fall back to the unpadded one. Returns null if malformed.
 */
function parseBeam(buf) {
  if (buf.length < 12) return null;
  if (!buf.subarray(0, 4).equals(FOR1)) return null;
  if (!buf.subarray(8, 12).equals(BEAM)) return null;
  const formSize = buf.readUInt32BE(4);
  if (8 + formSize !== buf.length) return null; // truncated or trailing junk
  const padded = readChunks(buf, true);
  const chunks = padded ?? readChunks(buf, false);
  if (!chunks) return null;
  return { chunks, formSize };
}

function readChunks(buf, padded) {
  const chunks = [];
  let at = 12;
  while (at < buf.length) {
    if (at + 8 > buf.length) return null;
    const name = buf.subarray(at, at + 4).toString("latin1");
    const size = buf.readUInt32BE(at + 4);
    const payloadStart = at + 8;
    const end = payloadStart + size;
    const padLen = padded ? (4 - (size % 4)) % 4 : 0;
    const next = end + padLen;
    if (next > buf.length) return null;
    chunks.push({
      name,
      payload: Buffer.from(buf.subarray(payloadStart, end)),
      padBytes: Buffer.from(buf.subarray(end, next)), // preserve original padding
    });
    at = next;
  }
  return chunks;
}

/** Compact unsigned integer (OTP28+ AtU8 encoding). Mirrors BLA's decoder. */
function decodeCompactU(payload, at) {
  if (at >= payload.length) return null;
  const first = payload[at];
  if ((first & 0x07) !== 0) return null;
  if ((first & 0x08) === 0) return { value: first >> 4, next: at + 1 };
  if ((first & 0x10) === 0) {
    if (at + 1 >= payload.length) return null;
    return { value: ((first >> 5) << 8) | payload[at + 1], next: at + 2 };
  }
  const byteCountCode = first >> 5;
  if (byteCountCode === 7) return null;
  const byteCount = byteCountCode + 2;
  const start = at + 1;
  if (start + byteCount > payload.length) return null;
  let value = 0;
  for (let i = 0; i < byteCount; i++) value = value * 256 + payload[start + i];
  if (!Number.isSafeInteger(value)) return null;
  return { value, next: start + byteCount };
}

/**
 * Decode an Atom/AtU8 table payload into entries with byte ranges so the
 * table can be rebuilt after trimming. Returns null if malformed.
 */
function decodeAtomTable(payload, chunkName) {
  if (payload.length < 4) return null;
  const isUtf8 = chunkName === "AtU8";
  const declared = payload.readInt32BE(0);
  const compact = isUtf8 && declared < 0;
  const count = compact ? -declared : declared;
  if (count < 0 || count > payload.length - 4) return null;
  const entries = [];
  let at = 4;
  for (let i = 0; i < count; i++) {
    if (at >= payload.length) return null;
    const size = compact
      ? decodeCompactU(payload, at)
      : { value: payload[at], next: at + 1 };
    if (!size || size.value > payload.length - size.next) return null;
    const nameStart = size.next;
    const nameEnd = nameStart + size.value;
    if (nameEnd > payload.length) return null;
    let name;
    try {
      name = isUtf8
        ? new TextDecoder("utf-8", { fatal: true }).decode(payload.subarray(nameStart, nameEnd))
        : payload.subarray(nameStart, nameEnd).toString("latin1");
    } catch {
      return null;
    }
    entries.push({ offset: at, name, size });
    at = nameEnd;
  }
  return { compact, declared, count, entries };
}

function encodeCompactU(value) {
  if (!Number.isInteger(value) || value < 0) throw new Error("compact u must be non-negative integer");
  if (value < 16) return Buffer.from([(value << 4) & 0xff]);
  if (value < 0x800) return Buffer.from([0x08 | (((value >> 8) & 0x07) << 5), value & 0xff]);
  if (value <= 0xffff) return Buffer.from([0x18, (value >> 8) & 0xff, value & 0xff]);
  if (value <= 0xffffff) return Buffer.from([0x38, (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
  throw new Error("compact u too large for atom length");
}

/**
 * Strip BLA additive layers from a BEAM module.
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 * @returns {{ text: Buffer|undefined, removed: Array<{kind:string,count:number}>, residual?: string, confidence: string }}
 */
export function stripBeam(buf, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n;
    else removed.push({ kind, count: n });
  };

  const parsed = parseBeam(buf);
  if (!parsed) {
    return { text: undefined, removed: [], residual: "not a valid FOR1/BEAM container — copied verbatim", confidence: "high" };
  }

  // 1. Drop decoy IFF chunks. Older builds prefix every decoy payload with
  //    "[BLA-BEAM-SHIELD]"; anti-de-blinding builds seed-derive the chunk
  //    names instead, so a chunk whose 4cc is not a standard OTP chunk name is
  //    injected (a genuine module carries only the standard set). The
  //    Atom/AtU8 table is a standard chunk and is never dropped.
  const keptChunks = [];
  let decoyChunks = 0;
  for (const chunk of parsed.chunks) {
    if (
      chunk.payload.subarray(0, MARKER_BUF.length).equals(MARKER_BUF) ||
      isNonStandardChunk(chunk.name)
    ) {
      decoyChunks++;
      continue;
    }
    keptChunks.push(chunk);
  }
  if (decoyChunks) bump("beam-decoy-chunk", decoyChunks);

  // 2. Trim trailing BLA-injected atoms from the FIRST Atom/AtU8 table.
  let atomsTrimmed = 0;
  let keptAtoms = 0;
  for (let i = 0; i < keptChunks.length; i++) {
    const chunk = keptChunks[i];
    if (chunk.name !== "Atom" && chunk.name !== "AtU8") continue;
    const table = decodeAtomTable(chunk.payload, chunk.name);
    if (!table) {
      return {
        text: undefined,
        removed,
        residual: `malformed ${chunk.name} atom table — copied verbatim`,
        confidence: "high",
      };
    }
    // Scan from the end: only a contiguous run of BLA-signature atoms is trimmed.
    let keepCount = table.count;
    while (keepCount > 0 && isBlaInjectedAtom(table.entries[keepCount - 1].name)) keepCount--;
    if (keepCount === table.count) continue; // nothing injected in this table
    const trimmed = table.entries.slice(keepCount);
    // Any surviving atoms after the injected run would have stopped the scan;
    // if the ENTIRE table was injected, that is not a real module — bail.
    if (keepCount === 0) {
      return {
        text: undefined,
        removed,
        residual: "atom table is entirely BLA-injected — copied verbatim (refusing to emit an atom-less module)",
        confidence: "high",
      };
    }
    // Rebuild: count field + kept entries.
    const parts = [];
    const newDeclared = table.compact ? -keepCount : keepCount;
    const countBuf = Buffer.alloc(4);
    countBuf.writeInt32BE(newDeclared);
    parts.push(countBuf);
    for (let j = 0; j < keepCount; j++) {
      const e = table.entries[j];
      if (table.compact) parts.push(encodeCompactU(e.size.value));
      else parts.push(Buffer.from([e.size.value]));
      // Re-emit the original name bytes verbatim (positions may shift with
      // compact encoding only for trimmed entries; kept entries keep bytes).
      parts.push(chunk.payload.subarray(e.size.next, e.size.next + e.size.value));
    }
    chunk.payload = Buffer.concat(parts);
    atomsTrimmed += trimmed.length;
    keptAtoms = keepCount;
    bump("beam-canary-atoms", trimmed.length);
    break; // BLA injects into the first table only
  }

  // 3. Rebuild the container. Padding is recomputed from each (possibly
  //    resized) payload: IFF chunks are 4-byte aligned, and copying the
  //    original pad bytes would corrupt the framing when a payload changed
  //    size (e.g. a trimmed atom table). Original pad content is kept only
  //    where the pad length is unchanged; padding bytes are otherwise zero
  //    (their content is undefined by the IFF spec).
  const body = Buffer.concat([
    BEAM,
    ...keptChunks.map((c) => {
      const padLen = (4 - (c.payload.length % 4)) % 4;
      const pad =
        c.padBytes && c.padBytes.length === padLen
          ? c.padBytes
          : Buffer.alloc(padLen); // zero fill
      return encodeChunk(c.name, c.payload, pad);
    }),
  ]);
  const out = Buffer.concat([FOR1, u32be(body.length), body]);

  if (!atomsTrimmed && !decoyChunks) {
    return { text: undefined, removed: [], confidence: "high" }; // clean module
  }
  const residualParts = [];
  if (atomsTrimmed) residualParts.push(`trimmed ${atomsTrimmed} BLA atoms (kept ${keptAtoms} atom entries)`);
  if (decoyChunks) residualParts.push(`removed ${decoyChunks} decoy chunks`);
  return { text: out, removed, residual: residualParts.join("; "), confidence: "high" };
}

function encodeChunk(name, payload, padBytes) {
  if (name.length !== 4) throw new Error(`BEAM chunk name must be 4 chars: ${name}`);
  const size = Buffer.alloc(4);
  size.writeUInt32BE(payload.length);
  const head = Buffer.concat([Buffer.from(name, "latin1"), size]);
  return Buffer.concat([head, payload, padBytes || Buffer.alloc(0)]);
}