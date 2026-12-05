/**
 * unbla — detector.
 *
 * Scans a target tree (or single file) for BLA (Blind LLM Agents) protection
 * signatures across all artifact formats BLA claims to cover. Produces a
 * per-file evidence report with a confidence score and verdict.
 *
 * Scoring model:
 *   score = sum(weight of each matched signature)
 *   verdict: score >= high(10) -> "confirmed" | >= medium(4) -> "likely"
 *            | > 0 -> "suspected" | 0 -> "clean"
 * Structural signals (BLA 4-hex identifier suffixes, decoy-name clusters) are
 * counted separately and can promote a verdict when content markers are thin.
 */

import { readFileSync } from "node:fs";
import { detectFormat, isTextFormat } from "./formats.js";
import { walkTarget } from "./walk.js";
import {
  FILE_MARKERS,
  CONTENT_SIGNATURES,
  CORROBORATING_VOCAB,
  VERDICT_THRESHOLDS,
} from "./signatures.js";

// Precompile regex signatures once.
const COMPILED = CONTENT_SIGNATURES.map((sig) => {
  if (sig.kind === "regex") {
    try {
      return { ...sig, re: new RegExp(sig.value, "i") };
    } catch {
      return { ...sig, re: null, broken: true };
    }
  }
  return { ...sig };
});

const FILE_MARKER_COMPILED = FILE_MARKERS.map((m) => ({
  ...m,
  re: m.kind === "path" ? new RegExp(m.value) : null,
}));

// Structural: identifiers carrying BLA's 4-hex-char suffix, e.g. corpus_f883.
const HEX_SUFFIX_RE = /\b[A-Za-z_][A-Za-z0-9]{2,}_[0-9a-f]{4}\b/g;
// Structural: BLA decoy-name shape — long camelCase words + short random tail.
const DECOY_NAME_RE = /\b(?:resolve|fold|advance|expand|reconcile|sample|collect|verify|assert|quote|forward|derive|attest|seal|slot|latch|split|share|expand|probe)[A-Z][A-Za-z0-9]{4,}\b/g;

function verdictFor(score, structuralHits) {
  if (score >= VERDICT_THRESHOLDS.medium || structuralHits >= 12) return "confirmed";
  if (score >= VERDICT_THRESHOLDS.low) return "likely";
  if (score > 0 || structuralHits >= 4) return "suspected";
  return "clean";
}

/**
 * Scan one file.
 * @param {{path:string, rel:string, size:number}} file
 * @param {{deep?:boolean}} opts deep enables the AST-free structural pass
 */
export function scanFile(file, opts = {}) {
  const result = {
    path: file.path,
    rel: file.rel,
    size: file.size,
    format: null,
    formatVia: null,
    score: 0,
    verdict: "clean",
    matches: [],          // { id, weight, cat, note, sample? }
    categories: [],       // unique cats hit
    structural: { hexSuffixIdents: 0, decoyNames: 0 },
    errors: [],
  };

  let buf;
  try {
    buf = readFileSync(file.path);
  } catch (e) {
    result.errors.push(`read failed: ${e.message}`);
    return result;
  }

  const fmt = detectFormat(file.path, buf);
  result.format = fmt.format;
  result.formatVia = fmt.via;

  // --- path markers ---
  for (const m of FILE_MARKER_COMPILED) {
    if (m.re && m.re.test(file.rel)) {
      result.score += m.weight;
      result.matches.push({ id: m.id, weight: m.weight, cat: m.cat, note: m.note, where: "path" });
      if (!result.categories.includes(m.cat)) result.categories.push(m.cat);
    }
  }

  // --- content scan ---
  const isText = isTextFormat(fmt.format);
  const haystack = isText ? buf.toString("utf8") : buf.toString("latin1");

  for (const sig of COMPILED) {
    let hit = false;
    let sample = null;
    if (sig.kind === "string") {
      const idx = haystack.indexOf(sig.value);
      if (idx >= 0) {
        hit = true;
        sample = haystack.slice(Math.max(0, idx - 20), idx + sig.value.length + 20).replace(/\s+/g, " ");
      }
    } else if (sig.kind === "regex" && sig.re) {
      const m2 = haystack.match(sig.re);
      if (m2) {
        hit = true;
        sample = String(m2[0]).slice(0, 80);
      }
    }
    if (hit) {
      result.score += sig.weight;
      result.matches.push({ id: sig.id, weight: sig.weight, cat: sig.cat, note: sig.note, sample });
      if (!result.categories.includes(sig.cat)) result.categories.push(sig.cat);
    }
  }

  // --- structural pass (text JS-like only; cheap regex, no parse) ---
  if (isText && (fmt.format === "javascript" || fmt.format === "typescript" || fmt.format === "html")) {
    const hexHits = haystack.match(HEX_SUFFIX_RE);
    const decoyHits = haystack.match(DECOY_NAME_RE);
    result.structural.hexSuffixIdents = hexHits ? hexHits.length : 0;
    result.structural.decoyNames = decoyHits ? decoyHits.length : 0;
    // Structural weight is deliberately small per hit; clusters matter.
    result.score += Math.min(result.structural.hexSuffixIdents, 30) * 0.2
      + Math.min(result.structural.decoyNames, 30) * 0.15;
    result.score = Math.round(result.score * 100) / 100;
  }

  // --- corroborating vocabulary (weight 0 alone; clusters promote) ---
  let vocabHits = 0;
  const vocabFound = [];
  for (const v of CORROBORATING_VOCAB) {
    if (haystack.includes(v)) {
      vocabHits++;
      vocabFound.push(v);
    }
  }
  if (vocabHits >= 5) {
    result.score += 1; // small corroboration bonus for a dense jargon cluster
    result.matches.push({ id: "vocab.cluster", weight: 1, cat: "corroborating", note: `security-jargon cluster (${vocabHits}): ${vocabFound.slice(0, 8).join(", ")}`, sample: null });
    if (!result.categories.includes("corroborating")) result.categories.push("corroborating");
  }

  result.score = Math.round(result.score * 100) / 100;
  result.verdict = verdictFor(result.score, result.structural.hexSuffixIdents + result.structural.decoyNames);
  return result;
}

/**
 * Scan a target (file or directory tree).
 * @param {string} target
 * @param {{ all?:boolean, maxBytes?:number, maxFiles?:number, deep?:boolean, onProgress?:Function }} opts
 */
export function scanTarget(target, opts = {}) {
  const { files, skipped, truncated } = walkTarget(target, opts);
  const fileResults = [];
  for (const f of files) {
    fileResults.push(scanFile(f, opts));
    if (opts.onProgress) opts.onProgress(f.rel);
  }
  const detected = fileResults.filter((r) => r.verdict !== "clean");
  const totalScore = fileResults.reduce((a, r) => a + r.score, 0);
  return {
    target,
    filesScanned: fileResults.length,
    filesDetected: detected.length,
    totalScore: Math.round(totalScore * 100) / 100,
    verdict: detected.length === 0 ? "clean"
      : detected.some((r) => r.verdict === "confirmed") ? "confirmed"
      : detected.some((r) => r.verdict === "likely") ? "likely" : "suspected",
    skipped,
    truncated,
    results: fileResults,
    detected,
  };
}
