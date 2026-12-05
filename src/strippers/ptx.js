/**
 * unbla — GPU PTX deception stripper.
 *
 * BLA protects PTX (gpu-ptx.ts) by appending tarpit kernel entries:
 *
 *     .visible .entry bla_tarpit_kernel_<N>_<hex>( .param .u64 bla_tarpit_kernel_<N>_<hex>_param_0 )
 *     { ...decoy body... }
 *
 * plus `BLA-PTX-SHIELD` comment banners. Real kernel entries are never named
 * bla_tarpit_kernel_*, so excision is name-scoped and safe:
 *   1. remove every `.visible .entry bla_tarpit_kernel_*` block (brace-matched);
 *   2. remove comment lines carrying the shield marker.
 *
 * No ptxas on the host to compile-verify; the harness verifies structurally:
 * tarpit kernels gone, original entries byte-intact.
 */

const TARPIT_NAME_RE = /\bbla_tarpit_kernel_\d+_[0-9a-fA-F]{4,16}\b/;
const SHIELD_LINE_RE = /BLA-PTX-SHIELD/;
const DIAG_LINE_RE = /^\s*\/\/\s*DIAG:\s/;

/**
 * @param {string} text
 * @param {{ filename?: string }} opts
 */
export function stripPtx(text, opts = {}) {
  const removed = [];
  let out = text;
  let guard = 0;

  // --- 1. brace-matched removal of tarpit kernel entries ---
  while (guard++ < 500) {
    const m = TARPIT_NAME_RE.exec(out);
    if (!m) break;
    // the marker must sit on the entry directive line: `.visible .entry bla_tarpit_kernel_...`
    const start = out.lastIndexOf("\n", m.index) + 1;
    let lineEnd = out.indexOf("\n", m.index);
    if (lineEnd === -1) lineEnd = out.length;
    const line = out.slice(start, lineEnd);
    if (!/\.entry\s+bla_tarpit_kernel_/.test(line)) {
      TARPIT_NAME_RE.lastIndex = m.index + 1; // marker in a string/comment — skip
      continue;
    }
    // walk forward to the matching closing brace of the entry body
    let depth = 0;
    let i = out.indexOf("{", m.index);
    if (i === -1) { TARPIT_NAME_RE.lastIndex = m.index + 1; continue; }
    let end = -1;
    for (; i < out.length; i++) {
      if (out[i] === "{") depth++;
      else if (out[i] === "}") { depth--; if (depth === 0) { end = i + 1; break; } }
    }
    if (end === -1) { TARPIT_NAME_RE.lastIndex = m.index + 1; continue; }
    // swallow the trailing newline too
    if (out[end] === "\r") end++;
    if (out[end] === "\n") end++;
    out = out.slice(0, start) + out.slice(end);
    removed.push({ kind: "ptx-tarpit-kernel", count: 1 });
    TARPIT_NAME_RE.lastIndex = 0;
  }

  // --- 2. drop shield-marker comment lines and BLA DIAG records ---
  // BLA appends `// DIAG: <canary/diagnostic record>` lines (gpu-ptx.ts
  // buildCanaryAndDiagnosticPayloads); PTX has no standard DIAG directive,
  // so any `// DIAG:` comment line is BLA payload.
  const lines = out.split("\n");
  const kept = lines.filter((l) => {
    if (SHIELD_LINE_RE.test(l) && /^\s*(\/\/|\/\*|\*)/.test(l)) return false;
    if (DIAG_LINE_RE.test(l)) return false;
    return true;
  });
  const droppedShield = lines.filter(
    (l) => SHIELD_LINE_RE.test(l) && /^\s*(\/\/|\/\*|\*)/.test(l),
  ).length;
  const droppedDiag = lines.filter((l) => DIAG_LINE_RE.test(l)).length;
  if (droppedShield > 0) {
    out = kept.join("\n");
    removed.push({ kind: "ptx-shield-comment", count: droppedShield });
  }
  if (droppedDiag > 0) {
    out = kept.join("\n");
    removed.push({ kind: "ptx-diag-comment", count: droppedDiag });
  }

  const totalKernels = removed.find((r) => r.kind === "ptx-tarpit-kernel")?.count || 0;
  // residual = something BLA-ish is still in the output after removal
  const remnants =
    out.includes("BLA-PTX-SHIELD") || TARPIT_NAME_RE.test(out) || /^\s*\/\/\s*DIAG:\s/m.test(out);
  return {
    text: out,
    removed,
    residual: remnants ? "PTX shield remnants remain" : undefined,
    confidence: totalKernels > 0 ? "high" : null,
  };
}