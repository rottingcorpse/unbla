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
  "HARDWARE_TEE_SPLIT_WEIGHTS", "TELEMETRY_ATTESTATION_LEASE",
];

// BLA 3.15+ retired the `bla.*` / `enclave.*` metadata keys and seed-derived a
// per-run tag (6 hex) instead. Shield composition (mirroring BLA's own
// structural recognizers):
//   safetensors: a run_id `<8hex>-<4hex>-<runTag>` value plus numbered sibling
//     keys `<ns>.<stem>_<runTag>.<i>`; a deep JSON nesting-breaker extension on
//     a tensor descriptor (depth > MODEL_MAX_JSON_NESTING = 32).
//   GGUF: >= 4 numbered sibling STRING KVs sharing `<runTag>` plus a UINT32
//     array KV with the same tag; `general.description` carries `(run <tag>)`.
const MODEL_RUN_TAG_SUFFIX_RE = /_([0-9a-f]{6})(?:\.|$)/;
const SAFETENSORS_RUN_ID_VALUE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-([0-9a-f]{6})$/;
const SAFETENSORS_STRUCTURAL_TENSOR_KEYS = new Set(["dtype", "shape", "data_offsets"]);
const MODEL_MAX_JSON_NESTING = 32;
const GGUF_MIN_NUMBERED_SIBLING_KVS = 4;

function jsonValueDepth(value) {
  if (Array.isArray(value)) {
    let deepest = 0;
    for (const item of value) deepest = Math.max(deepest, jsonValueDepth(item));
    return 1 + deepest;
  }
  if (value && typeof value === "object") {
    let deepest = 0;
    for (const child of Object.values(value)) deepest = Math.max(deepest, jsonValueDepth(child));
    return 1 + deepest;
  }
  return 0;
}

function valueLooksDecoy(key, stringValue, runTags) {
  if (BLA_KEY_RE.test(key)) return true;
  if (runTags) {
    for (const tag of runTags) {
      if (key.includes(`_${tag}`)) return true;
      if (typeof stringValue === "string" &&
          (stringValue === `run ${tag}` || stringValue.endsWith(`-${tag}`) ||
           stringValue.includes(`(run ${tag})`))) return true;
    }
  }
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
    // Seed-derived run tags from the metadata values/keys (BLA 3.15+).
    const runTags = new Set();
    if (header.__metadata__ && typeof header.__metadata__ === "object") {
      for (const [k, v] of Object.entries(header.__metadata__)) {
        const km = MODEL_RUN_TAG_SUFFIX_RE.exec(k);
        if (km) runTags.add(km[1]);
        if (typeof v === "string") {
          const vm = SAFETENSORS_RUN_ID_VALUE_RE.exec(v);
          if (vm) runTags.add(vm[1]);
        }
      }
    }
    // __metadata__ decoy keys
    if (header.__metadata__ && typeof header.__metadata__ === "object") {
      for (const k of Object.keys(header.__metadata__)) {
        const v = header.__metadata__[k];
        if (valueLooksDecoy(k, v, runTags)) {
          delete header.__metadata__[k];
          bump("decoy-metadata-key");
          dirty = true;
        }
      }
    }
    // Tensor descriptor extensions: legacy enclave_topology_seal, or BLA's
    // seed-derived JSON nesting breaker (deep object beyond MODEL_MAX_JSON_NESTING).
    for (const k of Object.keys(header)) {
      if (k === "__metadata__") continue;
      const desc = header[k];
      if (!desc || typeof desc !== "object") continue;
      for (const ek of Object.keys(desc)) {
        if (SAFETENSORS_STRUCTURAL_TENSOR_KEYS.has(ek)) continue;
        const v = desc[ek];
        const deep = (v && typeof v === "object") && (2 + jsonValueDepth(v)) > MODEL_MAX_JSON_NESTING;
        if (ek === "enclave_topology_seal" || deep) {
          delete desc[ek];
          bump(ek === "enclave_topology_seal" ? "decoy-topology-seal" : "decoy-nesting-breaker");
          dirty = true;
        }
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
/** Parse one value of `type` at `off`; returns { next, stringValue?, scalar? }. */
function skipValue(buf, off, type, depth = 0) {
  if (depth > 128) throw new Error("array nesting too deep"); // BLA embeds 35-level nested arrays
  if (type === 8) { const r = readStr(buf, off); return { next: r.next, stringValue: r.s }; }
  if (type === 9) {
    const t = readU32(buf, off);
    const c = readU64(buf, t.next);
    let cur = c.next;
    const count = Number(c.v);
    for (let i = 0; i < count; i++) { cur = skipValue(buf, cur, t.v, depth + 1).next; }
    return { next: cur, arrayElemType: t.v };
  }
  const size = SCALAR_SIZES[type];
  if (!size) throw new Error(`unknown GGUF value type ${type}`);
  let scalar;
  if (type === 4) scalar = buf.readUInt32LE(off);
  else if (type === 0 || type === 7) scalar = buf[off];
  return { next: off + size, scalar };
}
/** Parse one tensor info record; returns { next, offset, bytes } where bytes = dims product × type size.
 *  BLA writes dims as u64 (its gguf-layout convention: `nDims * 8 + 4 + 8`);
 *  the GGUF spec uses u32. `dimsSize` selects the convention. */
function skipTensorInfo(buf, off, dimsSize = 8) {
  const name = readStr(buf, off);
  const nd = readU32(buf, name.next);
  if (nd.v > 64) throw new Error("implausible tensor dims count");
  let dimsProduct = 1;
  let cur = nd.next;
  for (let i = 0; i < nd.v; i++) {
    const d = dimsSize === 8 ? readU64(buf, cur) : readU32(buf, cur);
    dimsProduct *= Number(d.v);
    cur = d.next;
  }
  const type = readU32(buf, cur); cur = type.next;
  const offset = readU64(buf, cur); cur = offset.next;
  const size = SCALAR_SIZES[type.v];
  if (!size) throw new Error(`unknown tensor type ${type.v}`);
  return { next: cur, offset: Number(offset.v), bytes: dimsProduct * size };
}
function alignUp(n, a) { return a > 0 ? Math.ceil(n / a) * a : n; }
/**
 * @param {Buffer} buf
 */
export function stripGguf(buf, opts = {}) {
  const removed = [];
  const bump = (k, n = 1) => { const e = removed.find((r) => r.kind === k); if (e) e.count += n; else removed.push({ kind: k, count: n }); };
  const copyThrough = (residual) => ({ text: undefined, removed, residual, confidence: "none" });
  try {
    if (buf.length < 24 || buf.toString("latin1", 0, 4) !== "GGUF") {
      return copyThrough("not a GGUF image");
    }
    let off = 4;
    const version = readU32(buf, off); off = version.next;
    const tensorCount = readU64(buf, off); off = tensorCount.next;
    const kvCount = readU64(buf, off); off = kvCount.next;
    // Parse KV pairs, recording byte ranges.
    const kvs = [];
    let cur = off;
    const n = Number(kvCount.v);
    for (let i = 0; i < n; i++) {
      const start = cur;
      const keyR = readStr(buf, cur); cur = keyR.next;
      const typeR = readU32(buf, cur); cur = typeR.next;
      const valR = skipValue(buf, cur, typeR.v); cur = valR.next;
      kvs.push({ key: keyR.s, valueType: typeR.v, stringValue: valR.stringValue, scalar: valR.scalar, arrayElemType: valR.arrayElemType, start, end: cur });
    }
    const kvSectionEnd = cur;
    // Parse tensor info records (kept byte-exact; needed to locate the data
    // section). BLA writes dims as u64 (its gguf-layout convention); the GGUF
    // spec uses u32. Try BLA first, then spec — accept the first convention
    // that yields a consistent layout (zero pad + tensors fitting the data).
    let alignment = 32; // GGUF default
    for (const kv of kvs) {
      if (kv.key === "general.alignment" && kv.valueType === 4 && kv.scalar > 0) alignment = kv.scalar;
    }
    let tensorLayout = null;
    for (const dimsSize of [8, 4]) {
      try {
        const tensors = [];
        let cur2 = kvSectionEnd;
        for (let i = 0; i < Number(tensorCount.v); i++) {
          const t = skipTensorInfo(buf, cur2, dimsSize);
          tensors.push(t);
          cur2 = t.next;
        }
        const infosEnd = cur2;
        const dataStart = alignUp(infosEnd, alignment);
        if (dataStart > buf.length) continue;
        let padOk = true;
        for (let i = infosEnd; i < dataStart; i++) { if (buf[i] !== 0) { padOk = false; break; } }
        if (!padOk) continue;
        const dataLen = buf.length - dataStart;
        let fitOk = true;
        for (const t of tensors) { if (t.offset + t.bytes > dataLen) { fitOk = false; break; } }
        if (!fitOk) continue;
        tensorLayout = { dimsSize, tensors, infosEnd, dataStart, dataLen };
        break;
      } catch { /* try the other dims convention */ }
    }
    if (!tensorLayout) return copyThrough("tensor info layout unrecognized (tried u64 and u32 dims)");
    const { dimsSize, tensors, infosEnd, dataStart, dataLen } = tensorLayout;
    // Seed-derived run tags: >= 4 numbered sibling STRING KVs sharing a tag
    // plus a UINT32 array KV carrying the same tag (BLA's structural composition).
    const numberedByTag = new Map();
    const uint32ArrayTags = new Set();
    for (const kv of kvs) {
      const m = MODEL_RUN_TAG_SUFFIX_RE.exec(kv.key);
      if (!m) continue;
      const tag = m[1];
      if (kv.valueType === 8 && /\.\d+$/.test(kv.key)) {
        numberedByTag.set(tag, (numberedByTag.get(tag) ?? 0) + 1);
      } else if (kv.valueType === 9 && kv.arrayElemType === 4) {
        uint32ArrayTags.add(tag);
      }
    }
    const runTags = new Set();
    for (const [tag, count] of numberedByTag) {
      if (count >= GGUF_MIN_NUMBERED_SIBLING_KVS && uint32ArrayTags.has(tag)) runTags.add(tag);
    }
    const decoyIdx = [];
    kvs.forEach((kv, i) => { if (valueLooksDecoy(kv.key, kv.stringValue, runTags)) decoyIdx.push(i); });
    if (decoyIdx.length === 0) {
      return { text: undefined, removed: [], residual: null, confidence: "high", note: "no BLA GGUF decoy KVs found" };
    }
    // Rebuild: magic + version + tensor_count + new_kv_count + kept KV bytes
    // + tensor infos (byte-exact) + RE-PADDED data section boundary + original data.
    // Dropping KVs shrinks the header, so the data section start moves; the pad
    // is recomputed for the new header end so tensor offsets (relative to the
    // data section start) stay valid — the same alignment-safe rewrite BLA's
    // own rebuildGguf performs.
    const kept = kvs.filter((_, i) => !decoyIdx.includes(i));
    const parts = [buf.subarray(0, 4)]; // magic
    const head = Buffer.alloc(4); head.writeUInt32LE(version.v, 0); parts.push(head);
    const tc = Buffer.alloc(8); tc.writeBigUInt64LE(tensorCount.v, 0); parts.push(tc);
    const nkc = Buffer.alloc(8); nkc.writeBigUInt64LE(BigInt(kept.length), 0); parts.push(nkc);
    for (const kv of kept) parts.push(buf.subarray(kv.start, kv.end));
    parts.push(buf.subarray(kvSectionEnd, infosEnd)); // tensor infos byte-exact
    const headerEnd = parts.reduce((s, b) => s + b.length, 0);
    const newPad = alignUp(headerEnd, alignment) - headerEnd;
    parts.push(Buffer.alloc(newPad));
    parts.push(buf.subarray(dataStart)); // original tensor data, byte-exact
    const out = Buffer.concat(parts.map((b) => Buffer.from(b)));
    // Verify: re-parse the rebuilt image end to end.
    let verifyOk = false;
    try {
      let voff = 4;
      const v2 = readU32(out, voff); voff = v2.next;
      const vtc = readU64(out, voff); voff = vtc.next;
      const vkc = readU64(out, voff); voff = vkc.next;
      verifyOk = vtc.v === tensorCount.v && Number(vkc.v) === kept.length;
      let vc = voff;
      for (let i = 0; i < kept.length; i++) {
        const kr = readStr(out, vc); vc = kr.next;
        const tr = readU32(out, vc); vc = tr.next;
        vc = skipValue(out, vc, tr.v).next;
      }
      const vTensors = [];
      for (let i = 0; i < Number(vtc.v); i++) { const t = skipTensorInfo(out, vc, dimsSize); vTensors.push(t); vc = t.next; }
      const vData = alignUp(vc, alignment);
      verifyOk = verifyOk
        && vTensors.length === tensors.length
        && vTensors.every((t, i) => t.offset === tensors[i].offset && t.bytes === tensors[i].bytes)
        && vData + dataLen === out.length
        && out.subarray(vData).equals(buf.subarray(dataStart));
    } catch { verifyOk = false; }
    if (!verifyOk) {
      return copyThrough("GGUF rebuild failed verification; copied through to avoid corrupting tensor layout");
    }
    for (const i of decoyIdx) bump("decoy-kv");
    return { text: out, removed, confidence: "high", residual: null, stats: { kvTotal: kvs.length, kvDropped: decoyIdx.length } };
  } catch (e) {
    return copyThrough(`GGUF strip failed: ${e.message}`);
  }
}