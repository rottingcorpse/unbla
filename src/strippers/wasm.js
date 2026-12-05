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
];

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
  const residual = sealedResidual
    ? "WASM contains sealed/XOR-protected payload regions (transformative; requires BLA seed/key to invert)"
    : null;

  return {
    text: result,
    removed,
    residual,
    confidence: droppedCustom ? "high" : "medium",
    stats: { customSectionsKept: keptCustom, customSectionsDropped: droppedCustom },
  };
}
