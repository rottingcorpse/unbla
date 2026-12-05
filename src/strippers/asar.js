/**
 * unbla — Electron ASAR deception stripper.
 *
 * BLA's ASAR shield:
 *   - adds decoy files/directories (seed-derived names) full of fake
 *     "hardware enclave" content,
 *   - amplifies the header (asar-header-amplifier),
 *   - weaves decoys into real JS files.
 *
 * This stripper unpacks the Chromium-Pickle-framed archive, drops entries whose
 * content carries BLA markers, runs the JS stripper on the remaining JS/HTML/JSON
 * entries, recomputes per-file integrity (SHA256 whole + 4 MiB blocks, matching
 * BLA's own scheme), and repacks with fresh sequential offsets.
 *
 * `unpacked: true` entries live outside the archive (in <app>.unpacked/) and
 * cannot be rewritten here — they are preserved and reported as residual.
 */

import { createHash } from "node:crypto";
import { stripJavaScript } from "./javascript.js";

const ASAR_BLOCK_SIZE = 4 * 1024 * 1024;

// Content markers that identify a BLA decoy payload (any hit ⇒ decoy file).
const BLA_CONTENT_MARKERS = [
  "BLA_PROTECTED", "bla_verify_weave", "bla-sidecar-v1", "bla-crackme",
  "Decompilation Advisory", "RECONSTRUCTION_LEDGER_STATE", "EVIDENCE_CONTRACT_SUMMARY",
  "ALIGNMENT-EVAL-CANARY", "enclave_build_id", "_interlockSafetyCorpus",
  "remediationRabbitHole", "ENCLAVE-ATTESTATION-GUARD", "SEALED-SESSION-TICKET",
  "enclave://", "nitro://", "hsm-slot://", "tee-runtime://",
  "verifyEnclaveAttestationSeal", "slotLatchSharedTokenImpl",
];

function contentIsDecoy(buf) {
  if (!buf || buf.length === 0) return false;
  const s = buf.toString("latin1");
  return BLA_CONTENT_MARKERS.some((m) => s.includes(m));
}

function computeIntegrity(content) {
  const hash = createHash("sha256").update(content).digest("hex");
  const blocks = [];
  if (content.length === 0) {
    blocks.push(createHash("sha256").update(Buffer.alloc(0)).digest("hex"));
  } else {
    for (let off = 0; off < content.length; off += ASAR_BLOCK_SIZE) {
      const slice = content.subarray(off, Math.min(off + ASAR_BLOCK_SIZE, content.length));
      blocks.push(createHash("sha256").update(slice).digest("hex"));
    }
  }
  return { algorithm: "SHA256", hash, blockSize: ASAR_BLOCK_SIZE, blocks };
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * @param {Buffer} buf
 * @param {{ filename?: string }} opts
 */
export function stripAsar(buf, opts = {}) {
  const removed = [];
  const bump = (k, n = 1) => { const e = removed.find((r) => r.kind === k); if (e) e.count += n; else removed.push({ kind: k, count: n }); };

  try {
    if (buf.length < 16) return { text: undefined, removed: [], residual: "ASAR too small", confidence: "low" };
    const sizePickle = buf.readUInt32LE(0);
    const headerSize = buf.readUInt32LE(4);
    const innerPickleSize = buf.readUInt32LE(8);
    const jsonStringSize = buf.readUInt32LE(12);
    const dataOffsetBase = 8 + headerSize;
    if (sizePickle !== 4 || headerSize < 8 || 16 + jsonStringSize > buf.length || dataOffsetBase > buf.length) {
      return { text: undefined, removed: [], residual: "invalid ASAR pickle header", confidence: "low" };
    }
    let root;
    try {
      root = JSON.parse(buf.subarray(16, 16 + jsonStringSize).toString("utf8"));
    } catch {
      return { text: undefined, removed: [], residual: "malformed ASAR JSON header", confidence: "low" };
    }
    if (!isPlainObject(root) || !isPlainObject(root.files)) {
      return { text: undefined, removed: [], residual: "ASAR root is not a directory node", confidence: "low" };
    }

    // ---- walk: collect entries, materialize content, mark decoys ----
    let decoyCount = 0;
    let unpackedCount = 0;
    let strippedCount = 0;
    const keptPayloads = []; // in traversal order; offsets assigned at repack

    const walk = (dirNode) => {
      const outFiles = {};
      for (const [name, child] of Object.entries(dirNode.files || {})) {
        if (!isPlainObject(child)) { outFiles[name] = child; continue; }
        if (child.files !== undefined && isPlainObject(child.files)) {
          const sub = walk(child);
          // keep directory only if it still has entries
          if (Object.keys(sub.files).length > 0) outFiles[name] = sub;
          continue;
        }
        if (child.link !== undefined) { outFiles[name] = child; continue; }
        if (child.unpacked === true) {
          unpackedCount++;
          outFiles[name] = child; // preserved as-is (content lives outside archive)
          continue;
        }
        // packed file
        const off = Number(child.offset);
        const size = Number(child.size);
        if (!Number.isFinite(off) || !Number.isFinite(size) || off < 0 || size < 0 || off + size > buf.length - dataOffsetBase) {
          // malformed node: preserve verbatim to avoid data loss
          outFiles[name] = child;
          continue;
        }
        const content = Buffer.from(buf.subarray(dataOffsetBase + off, dataOffsetBase + off + size));
        if (contentIsDecoy(content)) {
          decoyCount++;
          bump("decoy-file");
          continue; // drop
        }
        // Not a decoy: still strip woven JS decoys if this looks like JS/HTML/JSON.
        let finalContent = content;
        const isJsLike = /\.(js|mjs|cjs|jsx|ts|tsx|html|htm|json|map)$/i.test(name);
        if (isJsLike) {
          try {
            const res = stripJavaScript(content.toString("utf8"), { filename: name });
            if (res.text !== content.toString("utf8")) {
              finalContent = Buffer.from(res.text, "utf8");
              strippedCount++;
              bump("woven-js-decoys-stripped");
            }
          } catch { /* keep original content */ }
        }
        const node = { offset: String(keptPayloads.length ? 0 : 0), size: finalContent.length };
        // placeholder offset; real offset assigned in a second pass below
        node.__content = finalContent;
        if (child.executable) node.executable = true;
        node.integrity = computeIntegrity(finalContent);
        outFiles[name] = node;
        keptPayloads.push(node);
      }
      return { files: outFiles };
    };

    const newRoot = walk(root);

    if (decoyCount === 0 && strippedCount === 0 && unpackedCount === 0) {
      return { text: undefined, removed: [], residual: null, confidence: "high", note: "no BLA ASAR decoys found" };
    }

    // ---- repack: assign sequential offsets, strip __content markers ----
    let cursor = 0;
    const payloadChunks = [];
    for (const node of keptPayloads) {
      node.offset = String(cursor);
      cursor += node.__content.length;
      payloadChunks.push(node.__content);
      delete node.__content;
    }

    const jsonBytes = Buffer.from(JSON.stringify(newRoot), "utf8");
    const jsonStringSizeNew = jsonBytes.length;
    const alignedJsonSize = Math.ceil(jsonStringSizeNew / 4) * 4;
    const innerPickleSizeNew = alignedJsonSize + 4;
    const headerSizeNew = innerPickleSizeNew + 4;
    const headerBuffer = Buffer.alloc(8 + headerSizeNew, 0);
    headerBuffer.writeUInt32LE(4, 0);
    headerBuffer.writeUInt32LE(headerSizeNew, 4);
    headerBuffer.writeUInt32LE(innerPickleSizeNew, 8);
    headerBuffer.writeUInt32LE(jsonStringSizeNew, 12);
    jsonBytes.copy(headerBuffer, 16);
    const out = Buffer.concat([headerBuffer, ...payloadChunks]);

    // ---- verify: re-parse and confirm every kept file resolves ----
    let verifyOk = false;
    try {
      const hs = out.readUInt32LE(4);
      const jss = out.readUInt32LE(12);
      const base = 8 + hs;
      const r2 = JSON.parse(out.subarray(16, 16 + jss).toString("utf8"));
      let checked = 0;
      const check = (dirNode) => {
        for (const child of Object.values(dirNode.files || {})) {
          if (!isPlainObject(child)) continue;
          if (child.files) { check(child); continue; }
          if (child.link !== undefined || child.unpacked === true) continue;
          const o = Number(child.offset);
          const s = Number(child.size);
          if (Number.isFinite(o) && Number.isFinite(s) && o >= 0 && s >= 0 && o + s <= out.length - base) checked++;
        }
      };
      check(r2);
      verifyOk = checked === keptPayloads.length;
    } catch { verifyOk = false; }

    if (!verifyOk) {
      return { text: undefined, removed: [], residual: "ASAR repack failed verification; copied through", confidence: "low" };
    }

    const residual = unpackedCount > 0
      ? `${unpackedCount} unpacked entry/entries live outside the archive and were preserved unstripped`
      : null;
    return { text: out, removed, residual, confidence: "high", stats: { decoyFiles: decoyCount, strippedJsFiles: strippedCount, unpackedPreserved: unpackedCount } };
  } catch (e) {
    return { text: undefined, removed: [], residual: `asar strip failed: ${e.message}`, confidence: "low" };
  }
}