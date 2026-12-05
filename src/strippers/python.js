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
    if (DECOY_FUNC_NAME_RE.test(h)) isDecoy = true;
    if (isDecoy) {
      dropRanges.push([b.start, b.end]);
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

  const residual = wovenDecoys > 0 ? `${wovenDecoys} woven in-body decoy line(s) remain (conservative)` : null;
  return { text, removed, stats: { blocks: blocks.length, dropped: dropRanges.length }, confidence: dropRanges.length ? "high" : "medium", residual };
}
