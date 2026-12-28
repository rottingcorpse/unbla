/**
 * unbla — GPU PTX deception stripper.
 *
 * BLA protects PTX (gpu-ptx.ts) by appending decoy kernel entries:
 *
 *     .visible .entry <stem>_<N>_<hex>( .param .u64 <stem>_<N>_<hex>_param_0 )
 *     { ...decoy body... }
 *
 * Older builds used `bla_tarpit_kernel_*` names plus a fixed
 * `BLA-PTX-SHIELD` banner. Newer (anti-static-de-blinding) builds seed-derive
 * the stem and the banner/diagnostic tags, so no fixed literal survives.
 * Recognition is therefore STRUCTURAL, mirroring BLA's own inspectGpuPtx():
 * a `.visible .entry` taking a single `.u64` parameter whose name is exactly
 * `<entry>_param_0` is a decoy kernel — real PTX modules never carry a run of
 * those boilerplate single-parameter kernels. Excision is self-contained: it
 * needs no clean baseline, only the hardened artifact.
 *
 *   1. remove every structural decoy entry block (brace-matched);
 *   2. remove the appended decorative banner / diagnostic comment lines
 *      (they are always the tail run after the real module).
 *
 * No ptxas on the host to compile-verify; the harness verifies structurally:
 * decoy kernels gone, original entries byte-intact.
 */
// Entry + parameter back-reference: the seed-independent decoy signature.
const STRUCT_DECOY_RE =
  /\.visible\s+\.entry\s+([A-Za-z_$%][A-Za-z0-9_$%]*)\s*\(\s*\.param\s+\.u64\s+\1_param_0\s*\)/;
// Legacy fixed shapes (pre-de-blinding artifacts).
const TARPIT_NAME_RE = /\bbla_tarpit_kernel_\d+_[0-9a-fA-F]{4,16}\b/;
const SHIELD_LINE_RE = /BLA-PTX-SHIELD/;
const LEGACY_DIAG_RE = /^\s*\/\/\s*DIAG:\s/;
// Seed-derived comment tail: "// <plausible build note> rev <hex8>",
// "// <pass-stem> pass <hex6>: auxiliary launch stubs" (3.15.0+), and
// "// <tag>: <canary/diagnostic record>" with BLA's tag pool.
const BANNER_LINE_RE = /^\s*\/\/\s+\w[\w -]*\s+rev\s+[0-9a-f]{8}\s*$/i;
const PASS_BANNER_LINE_RE = /^\s*\/\/\s+[a-z0-9][a-z0-9-]*\s+pass\s+[0-9a-f]{6,}:\s/;
const TAG_DIAG_LINE_RE = /^\s*\/\/\s+(?:diag|note|trace|audit|probe|perf):\s/;
/**
 * @param {string} text
 * @param {{ filename?: string }} opts
 */
export function stripPtx(text, opts = {}) {
  const removed = [];
  let out = text;
  let guard = 0;
  let decoyKernels = 0;
  let legacyKernels = 0;
  // --- 1. brace-matched removal of structural (+ legacy) decoy kernel entries ---
  while (guard++ < 500) {
    const structural = STRUCT_DECOY_RE.exec(out);
    const legacy = TARPIT_NAME_RE.exec(out);
    // Prefer whichever occurs first in the text.
    const useStructural = structural && (!legacy || structural.index <= legacy.index);
    const m = useStructural ? structural : legacy;
    if (!m) break;
    let start = out.lastIndexOf("\n", m.index) + 1;
    // Swallow separator blank lines that belong to the appended section, so
    // the original module's trailing newline count is preserved.
    while (start > 0 && out[start - 1] === "\n") {
      const prevStart = out.lastIndexOf("\n", start - 2) + 1;
      const prevLine = out.slice(prevStart, start - 1);
      if (/^\s*$/.test(prevLine)) start = prevStart;
      else break;
    }
    let lineEnd = out.indexOf("\n", m.index);
    if (lineEnd === -1) lineEnd = out.length;
    const line = out.slice(start, lineEnd);
    // The match must sit on an entry directive line.
    if (!/\.entry\s+/.test(line)) {
      if (useStructural) STRUCT_DECOY_RE.lastIndex = m.index + 1;
      else TARPIT_NAME_RE.lastIndex = m.index + 1;
      continue;
    }
    // walk forward to the matching closing brace of the entry body
    let depth = 0;
    let i = out.indexOf("{", m.index);
    if (i === -1) {
      if (useStructural) STRUCT_DECOY_RE.lastIndex = m.index + 1;
      else TARPIT_NAME_RE.lastIndex = m.index + 1;
      continue;
    }
    let end = -1;
    for (; i < out.length; i++) {
      if (out[i] === "{") depth++;
      else if (out[i] === "}") { depth--; if (depth === 0) { end = i + 1; break; } }
    }
    if (end === -1) {
      if (useStructural) STRUCT_DECOY_RE.lastIndex = m.index + 1;
      else TARPIT_NAME_RE.lastIndex = m.index + 1;
      continue;
    }
    // swallow the trailing newline too
    if (out[end] === "\r") end++;
    if (out[end] === "\n") end++;
    out = out.slice(0, start) + out.slice(end);
    if (useStructural) decoyKernels++;
    else legacyKernels++;
    STRUCT_DECOY_RE.lastIndex = 0;
    TARPIT_NAME_RE.lastIndex = 0;
  }
  if (decoyKernels > 0) removed.push({ kind: "ptx-decoy-kernel", count: decoyKernels });
  if (legacyKernels > 0) removed.push({ kind: "ptx-tarpit-kernel", count: legacyKernels });
  // --- 2. drop shield-marker / banner / diagnostic comment lines ---
  // BLA appends a build-note banner followed by `// <tag>: <record>` lines
  // after the real module (gpu-ptx.ts), then the decoy kernels. Once the
  // kernels are gone these are a trailing comment run: no PTX directive
  // follows, so dropping them cannot remove application code.
  const lines = out.split("\n");
  let lastDirective = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*(?:\/\/|\/\*|\*)/.test(lines[i]) || lines[i].trim() === "") continue;
    lastDirective = i;
  }
  const kept = [];
  let droppedShield = 0;
  let droppedTail = 0;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    const isComment = /^\s*(\/\/|\/\*|\*)/.test(l);
    if (isComment && SHIELD_LINE_RE.test(l)) { droppedShield++; continue; }
    if (isComment && LEGACY_DIAG_RE.test(l)) { droppedTail++; continue; }
    if (i > lastDirective && isComment && (BANNER_LINE_RE.test(l) || PASS_BANNER_LINE_RE.test(l) || TAG_DIAG_LINE_RE.test(l))) {
      droppedTail++;
      continue;
    }
    kept.push(l);
  }
  if (droppedShield > 0) removed.push({ kind: "ptx-shield-comment", count: droppedShield });
  if (droppedTail > 0) removed.push({ kind: "ptx-diag-comment", count: droppedTail });
  out = kept.join("\n");
  // Removed decoy entries/comments leave extra trailing blank lines. Normalize
  // the appended-section tail back to a single final newline — the decoy
  // section is strictly appended, so the base module's ending is preserved.
  if (removed.length > 0) out = out.replace(/\n{2,}$/, "\n");
  const remnants =
    STRUCT_DECOY_RE.test(out) ||
    out.includes("BLA-PTX-SHIELD") ||
    TARPIT_NAME_RE.test(out) ||
    /^\s*\/\/\s*DIAG:\s/m.test(out);
  const totalKernels = removed.reduce((n, r) => n + (/^ptx-(?:decoy|tarpit)-kernel$/.test(r.kind) ? r.count : 0), 0);
  return {
    text: out,
    removed,
    residual: remnants ? "PTX shield remnants remain" : undefined,
    confidence: totalKernels > 0 ? "high" : null,
  };
}
