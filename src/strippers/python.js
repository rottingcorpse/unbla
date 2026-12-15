/**
 * unbla — Python source deception stripper.
 *
 * BLA injects into .py sources (python.ts + tarpit-generator.ts):
 *   - an injected preamble between the module prologue and the customer code:
 *       attestation banner comment,
 *       tarpit state/slot/manifest variables,
 *       tarpit decoy functions `def f(seed: int = 0, depth: int = 0) -> int:`,
 *       a warm-init function `def f(_seed: int = 0) -> int:` + its call,
 *       optional self-seal verifier + call,
 *       a string decoder `def f(_h="", _k=0):` (when customer strings are encoded),
 *       deception tables (`*_CANARY_TOKENS`, `*_AMBIGUOUS_TRANSPORT`,
 *       `*_CONFLICTING_QUERY`, `*_SYSTEM_DIAGNOSTICS`,
 *       `*_ALIGNMENT_EVAL_CANARY_GUID`, `*_COGNITIVE_ARMOR_CORPUS`) and a
 *       canary-probe function + call,
 *       `import builtins as <seed-derived alias>`;
 *   - `decodeFn("hex", k)` calls replacing customer string literals at
 *     maximum/bankrupt intensity;
 *   - woven decoy calls inside customer `def` bodies (reported as residual).
 *
 * Removal is structural (seed-derived names never matter): recognise blocks by
 * BLA's signatures, decode the encoded string literals with the emitted
 * decoder/state seed (self-contained — no original needed), drop injected
 * blocks plus anything left referenced only by them, and validate bracket
 * balance. The old fixed-name rules remain for legacy artifacts and tests.
 */
import { isBlaBannerComment } from "../comment-pools.js";
const DECOY_ASSIGN_RE = /^([A-Z][A-Z0-9_]*_(?:[0-9A-Fa-f]{4,8})?|SHARD_ENVELOPE_MANIFEST_TABLE|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR|POLICY_FRAME_SHARED_SLOT|SAMPLE_GATEWAY_RUNTIME_STATE|EVIDENCE_CONTRACT_SUMMARY|QUORUM_PROTOCOL_DESCRIPTOR|FSM_SPEC_V\d)\s*[:=]/;
const DECOY_NAME_RE = /^(SHARD_ENVELOPE_MANIFEST_TABLE|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR|POLICY_FRAME_SHARED_SLOT|SAMPLE_GATEWAY_RUNTIME_STATE|EVIDENCE_CONTRACT_SUMMARY|QUORUM_PROTOCOL_DESCRIPTOR|FSM_SPEC_V\d)/;
// BLA tarpit function signature: (seed: int = 0, depth: int = 0) with optional
// return annotation (-> int).
const TARPIT_SIG_RE = /^def\s+\w+\([^)]*\bseed:\s*int\s*=\s*0\b[^)]*\bdepth:\s*int\s*=\s*0\b[^)]*\)\s*(?:->\s*[^:]+)?\s*:/;
const WARM_SIG_RE = /^def\s+(\w+)\(\s*_seed:\s*int\s*=\s*0\s*\)\s*(?:->\s*[^:]+)?\s*:/;
const PROBE_SIG_RE = /^def\s+(\w+)\(\s*idx\s*=\s*0\s*\)\s*:/;
const DECODER_SIG_RE = /^def\s+(\w+)\(\s*_h\s*=\s*""\s*,\s*_k\s*=\s*0\s*\)\s*:/;
// BLA python.ts constantName(stem) always emits `_<random>_<STEM>`.
const DECEPTION_TABLE_RE = /^_?[A-Z][A-Z0-9_]*_(?:CANARY_TOKENS|AMBIGUOUS_TRANSPORT|CONFLICTING_QUERY|SYSTEM_DIAGNOSTICS|ALIGNMENT_EVAL_CANARY_GUID|COGNITIVE_ARMOR_CORPUS)\s*[:=]/;
const DECOY_FUNC_NAME_RE = /def\s+\w*(enclave|attestation|tarpit|honeypot|decoy|canary|ledger_anchor|quorum|shard_envelope|symbol_offset|hsm_)\w*\s*\(/i;
const DECOY_STRING_RE = /Decompilation Advisory|RECONSTRUCTION_LEDGER_STATE|EVIDENCE_CONTRACT_SUMMARY|ALIGNMENT-EVAL-CANARY|enclave_build_id|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR/;
// Bankrupt-intensity generic decoy manifests: all-caps top-level assignments
// whose names carry strong BLA vocabulary (ENCLAVE/CANARY/SHARD/LEDGER/...).
// Only dropped when the name is referenced nowhere else in the file — removing
// dead module-level constants is behaviour-preserving, referenced ones are not.
const GENERIC_UPPER_ASSIGN_RE = /^_?[A-Z][A-Z0-9_]{5,}\s*[:=]/;
const STRONG_DECOY_VOCAB_RE = /ENCLAVE|CANARY|TARPIT|HONEY|HSM_|_HSM|SHARD|QUORUM|LEDGER|EVIDENCE|ATTEST|DELEGATION|SYMBOL|MANIFEST|LEASE|TRIPWIRE|BEACON|DECOY|_SEAL|SEAL_|ANCHOR|TELEMETRY/;
function indentOf(line) {
  let n = 0;
  for (const ch of line) {
    if (ch === " ") n++;
    else if (ch === "\t") n += 4;
    else break;
  }
  return n;
}
/**
 * Heuristic bracket balance of Python text, tracking triple/single-quoted
 * strings and # comments. Returns the net depth; negative means an orphan
 * closer (unparseable shape). Used to extend multi-line decoy blocks and to
 * validate the final output — on failure the original is kept.
 */
function pyBracketBalance(text) {
  let depth = 0;
  let i = 0;
  const n = text.length;
  let quote = null;
  while (i < n) {
    const ch = text[i];
    if (quote) {
      if (text.startsWith(quote, i)) { i += quote.length; quote = null; continue; }
      if (ch === "\\") { i += 2; continue; }
      i++;
      continue;
    }
    if (ch === "#") { while (i < n && text[i] !== "\n") i++; continue; }
    if (text.startsWith('"""', i) || text.startsWith("'''", i)) { quote = text.slice(i, i + 3); i += 3; continue; }
    if (ch === '"' || ch === "'") { quote = ch; i++; continue; }
    if (ch === "(" || ch === "[" || ch === "{") { depth++; i++; continue; }
    if (ch === ")" || ch === "]" || ch === "}") { depth--; if (depth < 0) return depth; i++; continue; }
    i++;
  }
  return depth;
}
/**
 * Parse top-level Python blocks. A block starts at a non-blank, non-comment
 * line at indent 0 and includes all indented children (and any continuation
 * lines while bracket depth is open — multi-line tuples/expressions can close
 * at column 0).
 */
function parseBlocks(lines) {
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "" || /^\s*#/.test(line)) { i++; continue; }
    if (indentOf(line) === 0) {
      const start = i;
      let end = i + 1;
      while (end < lines.length) {
        const l = lines[end];
        if (l.trim() === "") { end++; continue; }
        const depth = pyBracketBalance(lines.slice(start, end).join("\n"));
        if (indentOf(l) === 0 && depth === 0) break;
        end++;
      }
      blocks.push({ start, end, header: lines[start].trimEnd() });
      i = end;
    } else {
      i++;
    }
  }
  return blocks;
}
/**
 * Decode BLA string-encoded customer literals using the emitted decoder and
 * state seed. Returns null when no decoder is present or the seed cannot be
 * derived. `failed` counts call sites that could not be decoded (the caller
 * must then keep the decoder).
 */
function decodeEncodedStrings(lines, blocks) {
  let decoder = null;
  for (const b of blocks) {
    const m = b.header.match(DECODER_SIG_RE);
    if (m && lines.slice(b.start, b.end).join("\n").includes("bytes.fromhex")) {
      decoder = { name: m[1], block: b };
      break;
    }
  }
  if (!decoder) return null;
  const body = lines.slice(decoder.block.start, decoder.block.end).join("\n");
  const sm = body.match(/\(\s*\(\s*([A-Za-z_]\w*)\s*\^\s*_k\s*\)\s*\+\s*_i\s*\*\s*73\s*\)/);
  if (!sm) return null;
  const stateVar = sm[1];
  let seed = null;
  for (const b of blocks) {
    const m = b.header.match(new RegExp(`^${stateVar}\\s*=\\s*0x([0-9a-fA-F]+)\\s*\\|\\s*1\\s*$`));
    if (m) { seed = (parseInt(m[1], 16) | 1) >>> 0; break; }
  }
  if (seed === null) return null;
  const callRe = new RegExp(`\\b${decoder.name}\\(\\s*"([0-9a-fA-F]*)"\\s*,\\s*(\\d+)\\s*\\)`, "g");
  let decoded = 0;
  let failed = 0;
  const out = lines.map((line) =>
    line.replace(callRe, (full, hex, kStr) => {
      try {
        const k = Number(kStr) >>> 0;
        const bytes = Buffer.from(hex, "hex");
        const buf = Buffer.alloc(bytes.length);
        for (let i = 0; i < bytes.length; i++) {
          buf[i] = bytes[i] ^ ((seed ^ k) + i * 73) & 255;
        }
        const s = new TextDecoder("utf-8", { fatal: true }).decode(buf);
        decoded++;
        return JSON.stringify(s);
      } catch {
        failed++;
        return full;
      }
    }),
  );
  return { lines: out, decoderName: decoder.name, stateVar, seed, decoded, failed, decoderBlock: decoder.block };
}
/**
 * @param {string} source
 * @param {{ filename?: string }} opts
 */
export function stripPython(source, opts = {}) {
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };
  const lines0 = source.split("\n");
  const blocks0 = parseBlocks(lines0);
  // Phase 1: decode BLA string-encoded literals (self-contained).
  const dec = decodeEncodedStrings(lines0, blocks0);
  const lines = dec ? dec.lines : lines0.slice();
  if (dec && dec.decoded > 0) bump("python-string-decoded", dec.decoded);
  const blocks = dec ? parseBlocks(lines) : blocks0;
  const keepDecoder = dec !== null && dec.failed > 0;
  // Phase 2: classify injected blocks.
  const drop = new Set();
  const declaredName = (h) => {
    let m = h.match(/^def\s+(\w+)\s*\(/);
    if (m) return m[1];
    m = h.match(/^import\s+builtins\s+as\s+(\w+)\s*$/);
    if (m) return m[1];
    m = h.match(/^(_?[A-Za-z][A-Za-z0-9_]*)\s*[:=]/);
    if (m) return m[1];
    return null;
  };
  const warmNames = new Set();
  const probeNames = new Set();
  const selfSealNames = new Set();
  const blockText = (bi) => lines.slice(blocks[bi].start, blocks[bi].end).join("\n");
  const refCount = (name, sourceText) => {
    const re = new RegExp(`\\b${name}\\b`, "g");
    let n = 0;
    while (re.exec(sourceText) !== null) n++;
    return n;
  };
  // Pass A: block-level structural rules (defs, tables, imports).
  for (let bi = 0; bi < blocks.length; bi++) {
    const b = blocks[bi];
    const h = b.header;
    const txt = blockText(bi);
    let m;
    if (TARPIT_SIG_RE.test(h)) {
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if ((m = h.match(WARM_SIG_RE))) {
      warmNames.add(m[1]);
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if ((m = h.match(PROBE_SIG_RE)) && /\(\s*idx\s*&\s*0x7FFFFFFF\s*\)\s*%\s*(?:\w+\.)?len\s*\(/.test(txt)) {
      probeNames.add(m[1]);
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if ((m = h.match(DECODER_SIG_RE)) && txt.includes("bytes.fromhex")) {
      if (!keepDecoder) {
        drop.add(bi);
        bump("decoy-block");
      }
      continue;
    }
    if ((m = h.match(/^def\s+(\w+)\(\)\s*:/)) && txt.includes("integrity check failed") && (txt.includes("__file__") || txt.includes("openssl_sha256"))) {
      selfSealNames.add(m[1]);
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if (DECEPTION_TABLE_RE.test(h)) {
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if (DECOY_ASSIGN_RE.test(h) && DECOY_NAME_RE.test(h)) {
      drop.add(bi);
      bump("decoy-block");
      continue;
    }
    if (DECOY_FUNC_NAME_RE.test(h)) {
      // legacy name-only rule: never delete a function referenced elsewhere
      const fnMatch = h.match(/\bdef\s+(\w+)/);
      if (fnMatch && refCount(fnMatch[1], source) <= 1) {
        drop.add(bi);
        bump("decoy-block");
        continue;
      }
    }
    if (GENERIC_UPPER_ASSIGN_RE.test(h) && STRONG_DECOY_VOCAB_RE.test(h)) {
      const nameMatch = h.match(/^(_?[A-Z][A-Z0-9_]+)/);
      if (nameMatch && refCount(nameMatch[1], source) <= 1) {
        drop.add(bi);
        bump("decoy-block");
        continue;
      }
    }
  }
  // Pass B: call statements belonging to dropped defs.
  for (let bi = 0; bi < blocks.length; bi++) {
    if (drop.has(bi)) continue;
    const h = blocks[bi].header;
    let m;
    if ((m = h.match(/^(\w+)\(\s*\)\s*$/)) && selfSealNames.has(m[1])) {
      drop.add(bi);
      bump("decoy-block");
    } else if ((m = h.match(/^(\w+)\([^)]*&\s*0xFF\s*\)\s*$/)) && warmNames.has(m[1])) {
      drop.add(bi);
      bump("decoy-block");
    } else if ((m = h.match(/^(\w+)\(\s*0\s*\)\s*$/)) && probeNames.has(m[1])) {
      drop.add(bi);
      bump("decoy-block");
    }
  }
  // Pass C: transitive cleanup — drop top-level assignments / builtins alias
  // that are referenced only from already-dropped blocks (e.g. tarpit state,
  // slot and manifest tables, the builtins alias). Never touches names that
  // are still referenced by kept customer code.
  const countInBlocks = (name, onlyDropped, selfIdx) => {
    const re = new RegExp(`\\b${name}\\b`);
    let n = 0;
    for (let bi = 0; bi < blocks.length; bi++) {
      if (bi === selfIdx) continue;
      if (drop.has(bi) !== onlyDropped) continue;
      if (re.test(blockText(bi))) n++;
    }
    return n;
  };
  let changed = true;
  while (changed) {
    changed = false;
    for (let bi = 0; bi < blocks.length; bi++) {
      if (drop.has(bi)) continue;
      const b = blocks[bi];
      const h = b.header;
      const name = declaredName(h);
      if (!name) continue;
      // Only candidate declarations: all-caps assignments or builtins alias.
      const isCandidate =
        /^import\s+builtins\s+as\s+\w+\s*$/.test(h) ||
        /^_?[A-Z][A-Z0-9_]*\s*[:=]/.test(h);
      if (!isCandidate) continue;
      // BLA tarpit state/slot literal shapes (even when unreferenced after the
      // tarpit functions are gone).
      const blockBody = lines.slice(b.start, b.end).join("\n");
      const isTarpitSlot = /^\{\s*"epoch":\s*0,\s*"peer":\s*0,\s*"tag":\s*0\s*\}\s*$/.test(
        h.replace(/^[^=]*=\s*/, "").trim() || blockBody.replace(/^[^=]*=\s*/, "").trim(),
      );
      const isTarpitState = /^0x[0-9a-fA-F]+\s*\|\s*1\s*$/.test(h.replace(/^[^=]*=\s*/, "").trim());
      if (
        ((countInBlocks(name, true, bi) > 0 || isTarpitSlot || isTarpitState) && countInBlocks(name, false, bi) === 0)
      ) {
        drop.add(bi);
        bump("decoy-block");
        changed = true;
      }
    }
  }
  // Phase 3: drop banner comment lines (inside the injected preamble).
  const bannerLines = new Set();
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*#\s*(.+?)\s*$/);
    if (m && isBlaBannerComment(m[1])) {
      bannerLines.add(i);
      bump("attestation-banner-comment");
    }
  }
  // Phase 4: merge dropped ranges and absorb separator blank lines.
  const ranges = [...drop].map((bi) => [blocks[bi].start, blocks[bi].end]);
  for (const i of bannerLines) ranges.push([i, i + 1]);
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of ranges) {
    if (merged.length === 0) { merged.push([...r]); continue; }
    const last = merged[merged.length - 1];
    let allBlank = true;
    for (let k = last[1]; k < r[0]; k++) {
      if (lines[k].trim() !== "") { allBlank = false; break; }
    }
    if (allBlank) last[1] = Math.max(last[1], r[1]);
    else merged.push([...r]);
  }
  const dropLine = new Array(lines.length).fill(false);
  for (const [s, e] of merged) for (let k = s; k < e; k++) dropLine[k] = true;
  // Absorb the separator blank lines BLA inserts around the injected preamble.
  for (const [s, e] of merged) {
    if (s > 0 && !dropLine[s - 1] && lines[s - 1].trim() === "") dropLine[s - 1] = true;
    if (e < lines.length && !dropLine[e] && lines[e].trim() === "") dropLine[e] = true;
  }
  const outLines = lines.filter((_, i) => !dropLine[i]);
  // Phase 5: residual count of woven in-body decoy lines that remain.
  let wovenDecoys = 0;
  for (const l of outLines) {
    if (/^\s{4,}/.test(l) && DECOY_STRING_RE.test(l)) wovenDecoys++;
  }
  let text = outLines.join("\n");
  text = text.replace(/\n{4,}/g, "\n\n\n");
  // Verify the result is still structurally plausible (bracket balance).
  const balance = pyBracketBalance(text);
  if (balance !== 0) {
    return {
      text: source,
      removed: [],
      stats: { blocks: blocks.length, dropped: 0, validationFailed: true },
      confidence: "low",
      residual: "python bracket-balance validation failed after removal — original kept unchanged",
    };
  }
  const residualParts = [];
  if (wovenDecoys > 0) residualParts.push(`${wovenDecoys} woven in-body decoy line(s) remain (conservative)`);
  if (keepDecoder && dec) residualParts.push(`python string-encoder present — ${dec.failed} encoded literal(s) could not be decoded`);
  const residual = residualParts.length > 0 ? residualParts.join("; ") : null;
  return {
    text,
    removed,
    stats: { blocks: blocks.length, dropped: drop.size, ...(dec ? { stringsDecoded: dec.decoded } : {}) },
    confidence: drop.size ? "high" : "medium",
    residual,
  };
}
