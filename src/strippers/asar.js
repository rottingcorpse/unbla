/**
 * unbla — Electron ASAR deception stripper.
 *
 * BLA's ASAR shield:
 *   - adds decoy files/directories (seed-derived names) full of fake
 *     "hardware enclave" content,
 *   - amplifies the header (asar-header-amplifier),
 *   - weaves decoys into real JS files,
 *   - with --sidecar-entangle: moves shards under enclave/shards/batch-*
 *     directories, plants a decoy TEE bridge (enclave/hardware-tee-bridge.js), writes a
 *     .bla/sidecar.v1.json entangle note, and weaves a fail-closed integrity
 *     IIFE into the entry JS.
 *
 * This stripper unpacks the Chromium-Pickle-framed archive, drops entries whose
 * content carries BLA markers (plus the path-identified amplifier shards,
 * decoy bridge and sidecar note), runs the JS stripper on the remaining
 * JS/HTML/JSON entries, applies Tier-3 integrity-gate neutralisation to the
 * embedded JS (so the stripped app runs instead of failing closed — labelled
 * in the residual, never silent), recomputes per-file integrity (SHA256 whole
 * + 4 MiB blocks, matching BLA's own scheme), and repacks with fresh
 * sequential offsets.
 *
 * `unpacked: true` entries live outside the archive (in <app>.unpacked/) and
 * cannot be rewritten here — they are preserved and reported as residual.
 */

import { createHash } from "node:crypto";
import * as acorn from "acorn";
import { stripJavaScript } from "./javascript.js";
import { neutralizeIntegrityGates } from "./seal.js";

const ASAR_BLOCK_SIZE = 4 * 1024 * 1024;

// Content markers that identify a BLA decoy payload (any hit ⇒ decoy file).
// Markers a legitimate file would essentially never contain — one hit is
// proof of a BLA decoy payload.
const BLA_CONTENT_MARKERS = [
  "BLA_PROTECTED", "bla_verify_weave", "bla-sidecar-v1", "-seal/v",
  "Decompilation Advisory", "RECONSTRUCTION_LEDGER_STATE", "EVIDENCE_CONTRACT_SUMMARY",
  "ALIGNMENT-EVAL-CANARY", "enclave_build_id", "_interlockSafetyCorpus",
  "remediationRabbitHole", "ENCLAVE-ATTESTATION-GUARD", "SEALED-SESSION-TICKET",
  "verifyEnclaveAttestationSeal", "slotLatchSharedTokenImpl",
];
// Custom URI schemes: BLA's honey maps/decoys use them, but a legitimate app
// can too (a real enclave:// protocol, a TEE SDK README). A single generic
// hit must NOT delete a file; a cluster of them can (#review).
const GENERIC_CONTENT_MARKERS = new Set([
  "enclave://", "nitro://", "hsm-slot://", "tee-runtime://",
]);

// asar-header-amplifier exhaustion decoys. Legacy builds used a fixed path
// (`enclave/shards/batch-<n>/ring0-slot-<tag>-<pad>_<i>.json`), detected by
// PATH. BLA 3.15+ seed-derives the path root/bucket/pad, so the decoy is
// recognized structurally instead: a `batch-<n>/..._<i>.json` file (index i
// batched by 256) whose JSON body is a tiny flat object with `id === i` and
// primitive values. The bodies carry no BLA marker, and content-matching on
// shared field names would delete real files wholesale.
const EXHAUSTION_DECOY_PATH_RE = /(^|\/)enclave\/shards\/batch-\d+\/ring0-slot-[0-9a-f]{3}-a+_\d+\.json$/;
const AMPLIFIER_BATCH_PATH_RE = /(?:^|\/)batch-(\d+)\/[^/]+_(\d+)\.json$/;
function isAsarAmplifierDecoy(relPath, content) {
  const m = AMPLIFIER_BATCH_PATH_RE.exec(relPath);
  if (!m) return false;
  const batch = Number(m[1]);
  const idx = Number(m[2]);
  if (!Number.isSafeInteger(batch) || !Number.isSafeInteger(idx)) return false;
  if (Math.floor(idx / 256) !== batch) return false;
  if (content.length === 0 || content.length > 4096) return false;
  let body;
  try { body = JSON.parse(content.toString("utf8")); } catch { return false; }
  if (!isPlainObject(body)) return false;
  const keys = Object.keys(body);
  if (keys.length < 2 || keys.length > 8) return false;
  if (body.id !== idx) return false;
  for (const k of keys) {
    const v = body[k];
    if (v !== null && typeof v === "object") return false;
  }
  const bucketMatch = /\/([A-Za-z0-9-]+)\/batch-\d+\//.exec(relPath);
  if (typeof body.bucket === "string" && bucketMatch && body.bucket !== bucketMatch[1]) return false;
  return true;
}
// BLA injects a decoy "hardware enclave bridge" module at a FIXED path into
// Electron archives (protector.ts: ASAR_DECOY_BRIDGE_PATH) — unless the
// customer already owns that path, in which case BLA weaves the customer's
// real file instead. Ground truth: the injected file is generated from the
// one-liner `export function verifyHardwareEnclaveLease(token) { return
// Boolean(token); }` and then woven. Guard: drop the entry only when its
// export surface is (a subset of) the decoy bridge's — a customer-owned
// bridge with additional exports is real code and is kept.
const ASAR_DECOY_BRIDGE_PATH = "enclave/hardware-tee-bridge.js";
const DECOY_BRIDGE_EXPORTS = new Set(["verifyHardwareEnclaveLease"]);
function exportSurfaceIsDecoyBridge(src) {
  let ast;
  try {
    ast = acorn.parse(src, {
      ecmaVersion: "latest", sourceType: "module",
      allowReturnOutsideFunction: true, allowHashBang: true, allowAwaitOutsideFunction: true,
    });
  } catch {
    return false; // unparseable: keep, never guess
  }
  let sawExport = false;
  for (const node of ast.body) {
    if (node.type === "ExportNamedDeclaration") {
      if (node.declaration) {
        const d = node.declaration;
        const names =
          (d.id && d.id.name ? [d.id.name] : [])
            .concat(...(d.declarations || []).flatMap((vd) => (vd.id && vd.id.name ? [vd.id.name] : [])));
        for (const nm of names) {
          sawExport = true;
          if (!DECOY_BRIDGE_EXPORTS.has(nm)) return false;
        }
      }
      for (const spec of node.specifiers || []) {
        sawExport = true;
        if (spec.exported && spec.exported.name && !DECOY_BRIDGE_EXPORTS.has(spec.exported.name)) return false;
      }
    } else if (node.type === "ExportDefaultDeclaration" || node.type === "ExportAllDeclaration") {
      return false; // the decoy bridge has no default/re-export surface
    }
  }
  return sawExport; // must actually export the decoy function
}

function contentIsDecoy(buf) {
  if (!buf || buf.length === 0) return false;
  const s = buf.toString("latin1");
  let specific = 0;
  let generic = 0;
  for (const m of BLA_CONTENT_MARKERS) if (s.includes(m)) specific++;
  for (const m of GENERIC_CONTENT_MARKERS) if (s.includes(m)) generic++;
  if (specific > 0) return true; // any BLA-specific identifier = decoy payload
  return generic >= 2; // generic scheme hits alone need a cluster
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
    const embeddedJsResiduals = []; // residual notes from stripped embedded JS
    const keptPayloads = []; // in traversal order; offsets assigned at repack

    const walk = (dirNode, prefix = "") => {
      const outFiles = {};
      for (const [name, child] of Object.entries(dirNode.files || {})) {
        if (!isPlainObject(child)) { outFiles[name] = child; continue; }
        if (child.files !== undefined && isPlainObject(child.files)) {
          const sub = walk(child, prefix + name + "/");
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
        const relPath = prefix + name;
        const content = Buffer.from(buf.subarray(dataOffsetBase + off, dataOffsetBase + off + size));
        if (EXHAUSTION_DECOY_PATH_RE.test(relPath) || isAsarAmplifierDecoy(relPath, content)) {
          decoyCount++;
          bump("exhaustion-decoy-file");
          continue; // drop amplifier decoy (path/body-identified)
        }
        const dirty = contentIsDecoy(content);
        if (relPath === ASAR_DECOY_BRIDGE_PATH && dirty && exportSurfaceIsDecoyBridge(content.toString("utf8"))) {
          decoyCount++;
          bump("asar-decoy-bridge");
          continue; // BLA-injected decoy bridge: path + export-surface fingerprint
        }
        // BLA sidecar-entanglement note (schema bla-sidecar-entangle/v1):
        // pure BLA build metadata describing the binding, never customer
        // code — drop it with the rest of the injected layers.
        if (relPath === ".bla/sidecar.v1.json" && content.toString("utf8", 0, 4096).includes("bla-sidecar-entangle")) {
          decoyCount++;
          bump("asar-sidecar-note");
          continue;
        }
        const isJsLike = /\.(js|mjs|cjs|jsx|ts|tsx|html|htm|json|map)$/i.test(name);
        let finalContent = content;
        let drop = false;
        if (isJsLike) {
          // Woven decoys live INSIDE real files — strip, never delete on a
          // marker hit alone. Only a file that is pure BLA payload (blank
          // after stripping) is dropped.
          try {
            const source = content.toString("utf8");
            const res = stripJavaScript(source, { filename: name, resolve: !!opts.resolve });
            let text = res.text;
            // Tier 3 parity (same treatment as top-level JS files): the
            // embedded entry's self-seal/sidecar gates bind build-time
            // digests that any stripping invalidates — flip the comparisons
            // so the stripped app runs instead of failing closed. This is
            // enforcement disabling, labelled in the residual, never silent.
            const seal = neutralizeIntegrityGates(text);
            if (seal.patches > 0) {
              text = seal.text;
              bump("integrity-gate-neutralized", seal.patches);
              embeddedJsResiduals.push(`${relPath}: ${seal.residual}`);
            }
            if (text !== source) {
              finalContent = Buffer.from(text, "utf8");
              strippedCount++;
              bump("woven-js-decoys-stripped");
            }
            if (res.residual) embeddedJsResiduals.push(`${relPath}: ${res.residual}`);
          } catch { /* keep original content */ }
          if (dirty && finalContent.toString("utf8").trim() === "") drop = true;
        } else if (dirty) {
          drop = true; // non-JS file whose content is BLA decoy payload
        }
        if (drop) {
          decoyCount++;
          bump("decoy-file");
          continue;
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

    const residualParts = [];
    if (unpackedCount > 0) {
      residualParts.push(`${unpackedCount} unpacked entry/entries live outside the archive and were preserved unstripped`);
    }
    residualParts.push(...embeddedJsResiduals);
    const residual = residualParts.length > 0 ? residualParts.join("; ") : null;
    return { text: out, removed, residual, confidence: "high", stats: { decoyFiles: decoyCount, strippedJsFiles: strippedCount, unpackedPreserved: unpackedCount } };
  } catch (e) {
    return { text: undefined, removed: [], residual: `asar strip failed: ${e.message}`, confidence: "low" };
  }
}