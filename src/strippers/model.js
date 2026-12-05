/**
 * unbla — AI model (GGUF / safetensors) deception stripper.
 *
 * BLA attaches decoy metadata to model files:
 *   safetensors: __metadata__ keys starting with `bla.` / `enclave.`, plus an
 *     `enclave_topology_seal` property grafted onto a tensor descriptor.
 *   GGUF: decoy KV pairs — `enclave.delegation.manifest`, `enclave.canary.*`,
 *     `enclave.diagnostic.*`, `enclave.topology.slots`, `bla.sidecar.v1`, and
 *     `general.description` carrying `[BLA-MODEL-SHIELD]`.
 *
 * Stripping is format-preserving:
 *   safetensors: drop decoy __metadata__ keys + the topology-seal property;
 *     tensor data_offsets are relative to the data section, so they stay valid.
 *   GGUF: drop decoy KV pairs, keep the entire post-KV region (tensor infos +
 *     padding + tensor data) byte-exact, so relative tensor offsets stay valid.
 *     The rebuilt file is re-parsed to verify tensor_count is preserved; on any
 *     doubt we copy through and report instead of risking a corrupt model.
 */

const BLA_KEY_RE = /^(bla\.|enclave\.)/;
const BLA_VALUE_MARKERS = [
  "[BLA-MODEL-SHIELD]", "BLA-MODEL-SHIELD", "enclave_build_id", "Decompilation Advisory",
  "HARDWARE_TEE_SPLIT_WEIGHTS", "TELEMETRY_ATTESTATION_LEASE", "canary",
];

function valueLooksDecoy(key, stringValue) {
  if (BLA_KEY_RE.test(key)) return true;
  if (key === "general.description" && stringValue && stringValue.includes("BLA-MODEL-SHIELD")) return true;
  if (stringValue && BLA_VALUE_MARKERS.some((m) => stringValue.includes(m))) return true;
  return false;
}

// ---------------- safetensors ----------------

/**
 * @param {Buffer} buf
 */
export function stripSafetensors(buf, opts = {}) {
  const removed = [];
  const bump = (k, n = 1) => { const e = removed.find((r) => r.kind === k); if (e) e.count += n; else removed.push({ kind: k, count: n }); };
  try {
    if (buf.length < 8) return { text: undefined, removed: [], residual: "too small", confidence: "low" };
    const headerSize = Number(buf.readBigUInt64LE(0));
    if (headerSize <= 0 || 8 + headerSize > buf.length) return { text: undefined, removed: [], residual: "invalid header size", confidence: "low" };
    const headerJson = buf.subarray(8, 8 + headerSize).toString("utf8");
    let header;
    try { header = JSON.parse(headerJson); } catch { return { text: undefined, removed: [], residual: "invalid header JSON", confidence: "low" }; }

    let dirty = false;
    // __metadata__ decoy keys
    if (header.__metadata__ && typeof header.__metadata__ === "object") {
      for (const k of Object.keys(header.__metadata__)) {
        const v = header.__metadata__[k];
        if (BLA_KEY_RE.test(k) || (typeof v === "string" && BLA_VALUE_MARKERS.some((m) => v.includes(m)))) {
          delete header.__metadata__[k];
          bump("decoy-metadata-key");
          dirty = true;
        }
      }
    }
    // enclave_topology_seal grafted onto tensor descriptors
    for (const k of Object.keys(header)) {
      if (k === "__metadata__") continue;
      const desc = header[k];
      if (desc && typeof desc === "object" && Object.hasOwn(desc, "enclave_topology_seal")) {
        delete desc.enclave_topology_seal;
        bump("decoy-topology-seal");
        dirty = true;
      }
    }
    if (!dirty) return { text: undefined, removed: [], residual: null, confidence: "high", note: "no BLA model decoys found" };

    const newHeader = Buffer.from(JSON.stringify(header), "utf8");
    const tensorData = buf.subarray(8 + headerSize);
    const sizeBuf = Buffer.alloc(8);
    sizeBuf.writeBigUInt64LE(BigInt(newHeader.length));
    const out = Buffer.concat([sizeBuf, newHeader, Buffer.from(tensorData)]);
    return { text: out, removed, confidence: "high", residual: null };
  } catch (e) {
    return { text: undefined, removed: [], residual: `safetensors strip failed: ${e.message}`, confidence: "low" };
  }
}

// ---------------- GGUF ----------------

const SCALAR_SIZES = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 };

function readU32(buf, off) { return { v: buf.readUInt32LE(off), next: off + 4 }; }
function readU64(buf, off) { return { v: buf.readBigUInt64LE(off), next: off + 8 }; }
function readStr(buf, off) {
  const { v: len, next } = readU64(buf, off);
  const n = Number(len);
  return { s: buf.subarray(next, next + n).toString("utf8"), next: next + n };
}

/** Parse one value of `type` at `off`; returns { next, stringValue? }. Throws on unknown type. */
function skipValue(buf, off, type, depth = 0) {
  if (depth > 8) throw new Error("array nesting too deep");
  if (type === 8) { const r = readStr(buf, off); return { next: r.next, stringValue: r.s }; }
  if (type === 9) {
    const t = readU32(buf, off);
    const c = readU64(buf, t.next);
    let cur = c.next;
    const count = Number(c.v);
    for (let i = 0; i < count; i++) { cur = skipValue(buf, cur, t.v, depth + 1).next; }
    return { next: cur };
  }
  const size = SCALAR_SIZES[type];
  if (!size) throw new Error(`unknown GGUF value type ${type}`);
  return { next: off + size };
}

/**
 * @param {Buffer} buf
 */
export function stripGguf(buf, opts = {}) {
  const removed = [];
  const bump = (k, n = 1) => { const e = removed.find((r) => r.kind === k); if (e) e.count += n; else removed.push({ kind: k, count: n }); };
  try {
    if (buf.length < 24 || buf.toString("latin1", 0, 4) !== "GGUF") {
      return { text: undefined, removed: [], residual: "not a GGUF image", confidence: "low" };
    }
    let off = 4;
    const version = readU32(buf, off); off = version.next;
    const tensorCount = readU64(buf, off); off = tensorCount.next;
    const kvCount = readU64(buf, off); off = kvCount.next;

    // Parse KV pairs, recording byte ranges.
    const kvs = [];
    let cur = off;
    const n = Number(kvCount);
    for (let i = 0; i < n; i++) {
      const start = cur;
      const keyR = readStr(buf, cur); cur = keyR.next;
      const typeR = readU32(buf, cur); cur = typeR.next;
      const valR = skipValue(buf, cur, typeR.v); cur = valR.next;
      const end = cur;
      kvs.push({ key: keyR.s, valueType: typeR.v, stringValue: valR.stringValue, start, end });
    }
    const kvSectionEnd = cur;

    const decoyIdx = [];
    kvs.forEach((kv, i) => { if (valueLooksDecoy(kv.key, kv.stringValue)) decoyIdx.push(i); });

    if (decoyIdx.length === 0) {
      return { text: undefined, removed: [], residual: null, confidence: "high", note: "no BLA GGUF decoy KVs found" };
    }

    // Rebuild: magic + version + tensor_count + new_kv_count + kept KV bytes + original[kvSectionEnd:]
    const kept = kvs.filter((_, i) => !decoyIdx.includes(i));
    const parts = [buf.subarray(0, 4)]; // magic
    const head = Buffer.alloc(4); head.writeUInt32LE(version.v, 0); parts.push(head);
    const tc = Buffer.alloc(8); tc.writeBigUInt64LE(tensorCount.v, 0); parts.push(tc);
    const nkc = Buffer.alloc(8); nkc.writeBigUInt64LE(BigInt(kept.length), 0); parts.push(nkc);
    for (const kv of kept) parts.push(buf.subarray(kv.start, kv.end));
    // Keep tensor infos + padding + tensor data byte-exact.
    parts.push(buf.subarray(kvSectionEnd));
    const out = Buffer.concat(parts.map((b) => Buffer.from(b)));

    // Verify: re-parse header, tensor_count preserved, post-KV region identical.
    let verifyOk = false;
    try {
      let voff = 4;
      const v2 = readU32(out, voff); voff = v2.next;
      const vtc = readU64(out, voff); voff = vtc.next;
      const vkc = readU64(out, voff); voff = vkc.next;
      verifyOk = vtc.v === tensorCount.v && Number(vkc.v) === kept.length;
      // Walk the kept KVs in the rebuilt file; we must land exactly where the
      // byte-exact tensor-info region begins.
      let vc = voff;
      for (let i = 0; i < kept.length; i++) {
        const kr = readStr(out, vc); vc = kr.next;
        const tr = readU32(out, vc); vc = tr.next;
        vc = skipValue(out, vc, tr.v).next;
      }
      // The region after the KVs (tensor infos + padding + tensor data) must be
      // byte-identical in length to the original post-KV region.
      const keptRegionLen = out.length - vc;
      const origRegionLen = buf.length - kvSectionEnd;
      verifyOk = verifyOk && keptRegionLen === origRegionLen;
    } catch { verifyOk = false; }

    if (!verifyOk) {
      return { text: undefined, removed: [], residual: "GGUF rebuild failed verification; copied through to avoid corrupting tensor layout", confidence: "low" };
    }

    for (const i of decoyIdx) bump("decoy-kv");
    return { text: out, removed, confidence: "high", residual: null, stats: { kvTotal: kvs.length, kvDropped: decoyIdx.length } };
  } catch (e) {
    return { text: undefined, removed: [], residual: `GGUF strip failed: ${e.message}`, confidence: "low" };
  }
}
