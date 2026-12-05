/**
 * unbla — Python source deception stripper.
 *
 * BLA injects into .py sources:
 *   - uppercase decoy manifest tables (SHARD_ENVELOPE_MANIFEST_TABLE_*,
 *     SYMBOL_OFFSET_MANIFEST_*, HSM_ATTESTATION_DESCRIPTOR_*, ...)
 *   - tarpit decoy functions with the `(seed: int = 0, depth: int = 0)` signature
 *   - woven decoy calls inside customer `def` bodies (reported, not auto-removed)
 *
 * Removal is indentation-based and conservative: only whole top-level blocks
 * whose header clearly matches a BLA decoy pattern are dropped, so real code is
 * never touched. Woven in-body decoys are reported as residual.
 */

const DECOY_ASSIGN_RE = /^([A-Z][A-Z0-9_]*_(?:[0-9A-Fa-f]{4,8})?|SHARD_ENVELOPE_MANIFEST_TABLE|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR|POLICY_FRAME_SHARED_SLOT|SAMPLE_GATEWAY_RUNTIME_STATE|EVIDENCE_CONTRACT_SUMMARY|QUORUM_PROTOCOL_DESCRIPTOR|FSM_SPEC_V\d)\s*[:=]/;
const DECOY_NAME_RE = /^(SHARD_ENVELOPE_MANIFEST_TABLE|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR|POLICY_FRAME_SHARED_SLOT|SAMPLE_GATEWAY_RUNTIME_STATE|EVIDENCE_CONTRACT_SUMMARY|QUORUM_PROTOCOL_DESCRIPTOR|FSM_SPEC_V\d)/;
const TARPIT_SIG_RE = /def\s+\w+\([^)]*seed:\s*int\s*=\s*0[^)]*depth:\s*int\s*=\s*0[^)]*\)\s*:/;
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
 * @param {string} source
 * @param {{ filename?: string }} opts
 */
export function stripPython(source, opts = {}) {
  const lines = source.split("\n");
  const removed = [];
  const bump = (kind, n = 1) => {
    const e = removed.find((r) => r.kind === kind);
    if (e) e.count += n; else removed.push({ kind, count: n });
  };

  // Group into top-level blocks: a block starts at indent 0 and includes all
  // following lines with indent > 0 (plus blank lines that precede them).
  const blocks = []; // { start, end, header }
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
        if (indentOf(l) === 0) break;
        end++;
      }
      blocks.push({ start, end, header: line });
      i = end;
    } else {
      i++; // orphan indent (shouldn't happen at top level)
    }
  }

  const dropRanges = [];
  let wovenDecoys = 0;
  for (const b of blocks) {
    const h = b.header;
    let isDecoy = false;
    if (DECOY_ASSIGN_RE.test(h) && DECOY_NAME_RE.test(h)) isDecoy = true;
    if (TARPIT_SIG_RE.test(h)) isDecoy = true;
    if (DECOY_FUNC_NAME_RE.test(h)) {
      // Name-only match: never delete a function that is referenced elsewhere
      // in the file. A legitimate `verify_attestation()` with callers must
      // survive even though its name looks like a BLA decoy; an unreferenced
      // tarpit/shim function is safe to drop.
      const fnMatch = h.match(/\bdef\s+(\w+)/);
      let referenced = false;
      if (fnMatch) {
        const refRe = new RegExp(`\\b${fnMatch[1]}\\b`, "g");
        let cnt = 0;
        while (refRe.exec(source) !== null) cnt++;
        referenced = cnt > 1; // more than the def line itself
      }
      if (!referenced) isDecoy = true;
    }
    if (!isDecoy && GENERIC_UPPER_ASSIGN_RE.test(h) && STRONG_DECOY_VOCAB_RE.test(h)) {
      // generic all-caps decoy manifest with BLA vocabulary — only safe when dead
      const nameMatch = h.match(/^(_?[A-Z][A-Z0-9_]+)/);
      let referenced = false;
      if (nameMatch) {
        const refRe = new RegExp(`\\b${nameMatch[1]}\\b`, "g");
        let cnt = 0;
        while (refRe.exec(source) !== null) cnt++;
        referenced = cnt > 1; // more than the declaration itself
      }
      if (!referenced) isDecoy = true;
    }
    if (isDecoy) {
      // Multi-line decoys can close at column 0 (wrapped payloads). Extend
      // the block through the closing bracket so no orphan closer survives.
      let end = b.end;
      let guard = 0;
      while (end < lines.length
        && pyBracketBalance(lines.slice(b.start, end).join("\n")) > 0
        && guard++ < 5000) {
        end++;
      }
      dropRanges.push([b.start, end]);
      bump("decoy-block");
    } else if (DECOY_STRING_RE.test(h)) {
      // decoy string literal block (e.g. a manifest tuple) — drop if it's a
      // pure data assignment (starts with UPPER = or ( )
      if (/^[A-Z_][A-Z0-9_]*\s*=/.test(h) || /^\(/.test(h.trim())) {
        dropRanges.push([b.start, b.end]);
        bump("decoy-data-block");
      }
    }
  }

  // Count woven decoy calls inside remaining def bodies (residual, not removed).
  const keptLines = lines.filter((_, idx) => !dropRanges.some(([s, e]) => idx >= s && idx < e));
  for (const l of keptLines) {
    if (/^\s{4,}/.test(l) && DECOY_STRING_RE.test(l)) wovenDecoys++;
  }

  // Apply drops (bottom-up to keep indices valid).
  let out = lines.slice();
  for (let k = dropRanges.length - 1; k >= 0; k--) {
    const [s, e] = dropRanges[k];
    out.splice(s, e - s);
  }
  let text = out.join("\n");
  text = text.replace(/\n{4,}/g, "\n\n\n");

  // Verify the result is still structurally plausible (bracket balance).
  // Python has no in-process parser here; on any imbalance the removals are
  // reverted rather than shipping corrupt output.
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

  const residual = wovenDecoys > 0 ? `${wovenDecoys} woven in-body decoy line(s) remain (conservative)` : null;
  return { text, removed, stats: { blocks: blocks.length, dropped: dropRanges.length }, confidence: dropRanges.length ? "high" : "medium", residual };
}
