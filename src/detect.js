/**
 * unbla — detector.
 *
 * Scans a target tree (or single file) for BLA (Blind LLM Agents) protection
 * signatures across all artifact formats BLA claims to cover. Produces a
 * per-file evidence report with a confidence score and verdict.
 *
 * Scoring model:
 *   contentScore = sum(weight of each matched path/content/vocab signature)
 *   structural signals (BLA 4-hex identifier suffixes, decoy-name clusters)
 *   are counted separately.
 *   verdict: contentScore >= medium(10)          -> "confirmed"
 *            contentScore >= low(4)              -> "likely"
 *            structural cluster >= 12 hits       -> "likely" (NEVER confirmed
 *              on its own — naming shape alone is not proof; benign code uses
 *              hex-ish identifiers and multi-hump API names constantly)
 *            contentScore > 0 or 4+ structural   -> "suspected"
 *            otherwise                           -> "clean"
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
    } catch (e) {
      // Fail fast: a regex that doesn't compile would otherwise be silently
      // skipped forever, shrinking detection coverage with no signal.
      throw new Error(`signature "${sig.id}" has an invalid regex: ${sig.value} (${e.message})`);
    }
  }
  return { ...sig };
});

const FILE_MARKER_COMPILED = FILE_MARKERS.map((m) => ({
  ...m,
  re: m.kind === "path" ? new RegExp(m.value) : null,
}));

// Structural: identifiers carrying BLA's 4-hex-char suffix, e.g. corpus_f883.
// The suffix must MIX letters and digits: pure-hex words (color_ffee,
// cafe_dead) and pure numbers (table_2024, row_2024) are common in benign
// code, while BLA's seed-derived suffixes are random hex.
const HEX_SUFFIX_RE = /\b[A-Za-z_][A-Za-z0-9]{2,}_[0-9a-fA-F]{4}\b/g;
// Structural: BLA decoy-name shape — a decoy verb followed by TWO OR MORE
// further capitalized words (verifyEnclaveAttestationSeal,
// slotLatchSharedTokenImpl). Single-hump names (verifyToken, collectMetrics,
// forwardMessage, sealEnvelope) are ordinary API naming and must not count.
const DECOY_NAME_RE = /\b(?:resolve|fold|advance|expand|reconcile|sample|collect|verify|assert|quote|forward|derive|attest|seal|slot|latch|split|share|probe)[A-Z][A-Za-z0-9]{2,}(?:[A-Z][A-Za-z0-9]+)+\b/g;

// Short all-caps vocabulary tokens need word boundaries: plain substring
// matching lets "TEE" hit inside committee/guarantee/between.
const VOCAB_COMPILED = CORROBORATING_VOCAB.map((v) => ({
  v,
  re: /^[A-Z]{2,4}$/.test(v) ? new RegExp(`\\b${v}\\b`) : null,
}));

function verdictFor(contentScore, structuralHits) {
  if (contentScore >= VERDICT_THRESHOLDS.medium) return "confirmed";
  if (contentScore >= VERDICT_THRESHOLDS.low && structuralHits >= 12) return "confirmed";
  if (contentScore >= VERDICT_THRESHOLDS.low) return "likely";
  if (structuralHits >= 12) return "likely"; // structural cluster alone caps at likely
  if (contentScore > 0 || structuralHits >= 4) return "suspected";
  return "clean";
}

/**
 * Scan one file.
 * @param {{path:string, rel:string, size:number}} file
 * @param {object} [opts] reserved; walk-level options apply at scanTarget
 */
export function scanFile(file, opts = {}) {
  const result = {
    path: file.path,
    rel: file.rel,
    size: file.size,
    format: null,
    formatVia: null,
    score: 0,
    contentScore: 0,      // path + content + vocab weights (structural excluded)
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
  let contentScore = 0;
  for (const m of FILE_MARKER_COMPILED) {
    if (m.re && m.re.test(file.rel)) {
      contentScore += m.weight;
      result.matches.push({ id: m.id, weight: m.weight, cat: m.cat, note: m.note, where: "path" });
      if (!result.categories.includes(m.cat)) result.categories.push(m.cat);
    }
  }

  // --- content scan ---
  const isText = isTextFormat(fmt.format);
  const haystack = isText ? buf.toString("utf8") : buf.toString("latin1");
  const haystackLower = haystack.toLowerCase();

  for (const sig of COMPILED) {
    let hit = false;
    let sample = null;
    if (sig.kind === "string") {
      // Case-insensitive: shields emit markers in mixed case.
      const idx = haystackLower.indexOf(sig.value.toLowerCase());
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
      contentScore += sig.weight;
      result.matches.push({ id: sig.id, weight: sig.weight, cat: sig.cat, note: sig.note, sample });
      if (!result.categories.includes(sig.cat)) result.categories.push(sig.cat);
    }
  }

  // --- structural pass (text JS-like only; cheap regex, no parse) ---
  if (isText && (fmt.format === "javascript" || fmt.format === "typescript" || fmt.format === "html")) {
    const hexHits = (haystack.match(HEX_SUFFIX_RE) || []).filter((s) => {
      const suf = s.slice(s.lastIndexOf("_") + 1);
      return /[a-f]/i.test(suf) && /[0-9]/.test(suf); // mixed letter+digit hex only
    });
    const decoyHits = haystack.match(DECOY_NAME_RE);
    result.structural.hexSuffixIdents = hexHits.length;
    result.structural.decoyNames = decoyHits ? decoyHits.length : 0;
  }

  // --- corroborating vocabulary (weight 0 alone; clusters promote) ---
  let vocabHits = 0;
  const vocabFound = [];
  for (const { v, re } of VOCAB_COMPILED) {
    if (re ? re.test(haystack) : haystack.includes(v)) {
      vocabHits++;
      vocabFound.push(v);
    }
  }
  if (vocabHits >= 5) {
    contentScore += 1; // small corroboration bonus for a dense jargon cluster
    result.matches.push({ id: "vocab.cluster", weight: 1, cat: "corroborating", note: `security-jargon cluster (${vocabHits}): ${vocabFound.slice(0, 8).join(", ")}`, sample: null });
    if (!result.categories.includes("corroborating")) result.categories.push("corroborating");
  }

  // Structural weight is deliberately small per hit; clusters matter. It is
  // reported in `score` but kept out of `contentScore` so that naming shape
  // alone can never confirm a verdict.
  const structuralScore = Math.min(result.structural.hexSuffixIdents, 30) * 0.2
    + Math.min(result.structural.decoyNames, 30) * 0.15;
  result.contentScore = Math.round(contentScore * 100) / 100;
  result.score = Math.round((contentScore + structuralScore) * 100) / 100;
  result.verdict = verdictFor(result.contentScore, result.structural.hexSuffixIdents + result.structural.decoyNames);
  return result;
}

/**
 * Scan a target (file or directory tree).
 * @param {string} target
 * @param {{ all?:boolean, maxBytes?:number, maxFiles?:number }} opts
 */
export function scanTarget(target, opts = {}) {
  const { files, skipped, truncated } = walkTarget(target, opts);
  const fileResults = [];
  for (const f of files) {
    fileResults.push(scanFile(f, opts));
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
