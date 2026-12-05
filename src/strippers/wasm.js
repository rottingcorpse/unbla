/**
 * unbla — WebAssembly deception stripper.
 *
 * BLA's WASM shield appends custom sections (chaff manifests, canary honeypots,
 * system-diagnostic rabbit holes, a honey "name" section, symbol/ABI decoy
 * indexes). Custom sections do NOT affect WebAssembly.validate() or export
 * execution, so dropping the BLA ones is functionally safe.
 *
 * BLA's transformative WASM protections (export renaming, decoy exports, XOR
 * seals, sealed payloads) are NOT invertible without the seed/key; those are
 * reported as residual, not faked.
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

// BLA's export-flood decoys (planWasmExportNameDecoys, wasm.ts): names of the
// shape `enclave_export_<4-hex-tag>_<i>_<vocab-padded-name>`, aliasing a real
// function index. At bankrupt intensity each name is padded to ~12 KB, so the
// flood alone can add megabytes to the export section. Real application exports
// never carry this prefix, so dropping these is additive and behaviour-preserving.
const BLA_DECOY_EXPORT_RE = /^enclave_export_[0-9a-f]{4}_\d+_/;
// BLA's bankruptcy rename format (renameWasmExports, wasm.ts): real exports
// renamed to `ops_<4-hex-tag>_<snake_identifier>`. The rename is transformative
// (original names live only in BLA's rename map), so we report, never rewrite.
const BLA_RENAME_RE = /^ops_[0-9a-f]{4}_/;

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

  const out = [buf.subarray(0, 8)]; // keep magic+version
  let offset = 8;
  let keptCustom = 0, droppedCustom = 0;
  let sealedResidual = false;
  let renameSuspects = 0;

  while (offset < buf.length) {
    const sectionId = buf[offset];
    const sizeRes = decodeLeb128(buf, offset + 1);
    const size = Number(sizeRes.value);
    const sectionStart = offset;
    const sectionEnd = sizeRes.next + size;
    if (sectionEnd > buf.length || !Number.isFinite(size)) {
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
      const nameRes = decodeLeb128(buf, sizeRes.next);
      const nameLen = Number(nameRes.value);
      const nameStart = nameRes.next;
      const name = decodeUtf8(buf, nameStart, nameLen);
      const dataStart = nameStart + nameLen;
      const data = buf.subarray(dataStart, sectionEnd);

      const byPrefix = BLA_SECTION_PREFIXES.some((p) => name.startsWith(p));
      const dataStr = data.toString("latin1");
      const byMarker = BLA_PAYLOAD_MARKERS.some((m) => dataStr.includes(m));
      const isHoneyName = name === "name" && byMarker;

      if (byPrefix || byMarker || isHoneyName) {
        droppedCustom++;
        bump("bla-custom-section");
        // drop: do not append
      } else {
        keptCustom++;
        out.push(buf.subarray(sectionStart, sectionEnd));
      }
    } else if (sectionId === 7) {
      // export section: drop BLA decoy export entries (flood), keep the rest
      const rw = rewriteExportSection(buf, sectionStart, sectionEnd);
      renameSuspects += rw.suspects;
      if (rw.buffer) {
        out.push(rw.buffer);
        bump("bla-decoy-export", rw.dropped);
      } else {
        out.push(buf.subarray(sectionStart, sectionEnd));
      }
    } else {
      // non-custom section: keep byte-exact
      out.push(buf.subarray(sectionStart, sectionEnd));
      // detect sealed/encrypted residual markers in data sections
      const s = buf.subarray(sectionStart, sectionEnd).toString("latin1");
      if (/wasm-seal-xor|sealed_payload|enclave_seal|clear-wasm-seal-magic/.test(s)) sealedResidual = true;
    }
    offset = sectionEnd;
  }

  const result = Buffer.concat(out.map((b) => Buffer.from(b)));
  const residualParts = [];
  if (sealedResidual) {
    residualParts.push("WASM contains sealed/XOR-protected payload regions (transformative; requires BLA seed/key to invert)");
  }
  if (renameSuspects > 0) {
    residualParts.push(`${renameSuspects} export name(s) match BLA's rename format (ops_xxxx_*); original names are only recoverable from BLA's rename map — function behaviour is preserved`);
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
