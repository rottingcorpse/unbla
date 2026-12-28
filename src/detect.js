/**
 * unbla — detector.
 *
 * Scans a target tree (or single file) for BLA (Blind LLM Agents) protection
 * signatures across all artifact formats BLA claims to cover. Produces a
 * per-file evidence report with a confidence score and verdict.
 *
 * Scoring model:
 *   contentScore = sum(weight of each matched path/content/vocab signature)
 *   structural signals (BLA 4-hex identifier suffixes, decoy-name clusters,
 *   DEX enclave-decoy descriptor counts) are counted separately.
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
import { inspectBeamStructure } from "./strippers/beam.js";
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

// Structural: BLA DEX trailer decoy class descriptors (Lcom/enclave/…).
// Mirrors the count BLA's own inspectAndroidDex uses to recognize its shield.
const DEX_ENCLAVE_DESCRIPTOR_RE = /Lcom\/enclave\/[A-Za-z0-9_\/$]+;/g;
const DEX_TEE_BRIDGE_ANCHOR = "Lcom/enclave/sgx/TeeAttestationBridge;";
// BLA's IL2CPP shield builds every decoy literal as
// `Enclave.Ring0.Tarpit_<i>_<prng.hex(8)>:<chaff>` — the fixed stem is the
// structural recognizer for its appended trailer (a clean container never
// carries it). Mirrors the anchor stripIl2cppTrailer keys on.
const IL2CPP_TARPIT_RE = /Enclave\.Ring0\.Tarpit_\d+_[0-9a-f]{8}:/g;
// Structural decoy-kernel signature (seed-independent). Mirrors BLA's own
// inspectGpuPtx(): a single-.u64-param entry whose parameter is exactly
// `<entry>_param_0`; a run of >= 8 is the shield.
const PTX_DECOY_KERNEL_RE =
  /\.visible\s+\.entry\s+([A-Za-z_$%][A-Za-z0-9_$%]*)\s*\(\s*\.param\s+\.u64\s+\1_param_0\s*\)/g;

// Report hygiene: artifact content quoted back into a report (or an LLM
// context) is an injection surface — BLA plants invisible marks (bidi
// overrides, zero-width chars) and sanitizes its own agent-facing text.
// Escape control/format characters in snippets so quoted evidence is safe
// to display and to feed to agents. Tab/LF/CR are kept (whitespace only).
const INVISIBLE_MARK_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ufff9-\ufffb]/g;
/**
 * Escape invisible/control characters in a quoted snippet as \uXXXX.
 * @param {string} s
 * @returns {string}
 */
export function sanitizeSnippet(s) {
  return String(s).replace(INVISIBLE_MARK_RE, (c) =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

// Short all-caps vocabulary tokens need word boundaries: plain substring
// matching lets "TEE" hit inside committee/guarantee/between.
const VOCAB_COMPILED = CORROBORATING_VOCAB.map((v) => ({
  v,
  re: /^[A-Z]{2,4}$/.test(v) ? new RegExp(`\\b${v}\\b`) : null,
}));

// Minimal definite-length CBOR reader for the Solidity metadata map trailer
// (uint/bytes/text/array/map/simple). Returns null on unsupported encodings.
function readTrailerCbor(data, pos, depth) {
  if (depth > 32 || pos >= data.length) return null;
  const b = data[pos++];
  const major = b >> 5;
  const ai = b & 31;
  let len;
  if (ai < 24) len = ai;
  else if (ai === 24) { if (pos + 1 > data.length) return null; len = data[pos++]; }
  else if (ai === 25) { if (pos + 2 > data.length) return null; len = data.readUInt16BE(pos); pos += 2; }
  else if (ai === 26) { if (pos + 4 > data.length) return null; len = data.readUInt32BE(pos); pos += 4; }
  else return null;
  switch (major) {
    case 0: return { value: len, next: pos };
    case 1: return { value: -1 - len, next: pos };
    case 2:
      if (pos + len > data.length) return null;
      return { value: data.subarray(pos, pos + len), next: pos + len };
    case 3:
      if (pos + len > data.length) return null;
      return { value: data.toString("utf8", pos, pos + len), next: pos + len };
    case 4: {
      const arr = [];
      let p = pos;
      for (let i = 0; i < len; i++) {
        const r = readTrailerCbor(data, p, depth + 1);
        if (!r) return null;
        arr.push(r.value);
        p = r.next;
      }
      return { value: arr, next: p };
    }
    case 5: {
      const map = new Map();
      let p = pos;
      for (let i = 0; i < len; i++) {
        const k = readTrailerCbor(data, p, depth + 1);
        if (!k) return null;
        const v = readTrailerCbor(data, k.next, depth + 1);
        if (!v) return null;
        map.set(k.value, v.value);
        p = v.next;
      }
      return { value: map, next: p };
    }
    case 7: return { value: ai === 21, next: pos };
    default: return null;
  }
}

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
    structural: { hexSuffixIdents: 0, decoyNames: 0, dexDecoyDescriptors: 0, il2cppTarpitLiterals: 0 },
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
        sample = sanitizeSnippet(haystack.slice(Math.max(0, idx - 20), idx + sig.value.length + 20).replace(/\s+/g, " "));
      }
    } else if (sig.kind === "regex" && sig.re) {
      const m2 = haystack.match(sig.re);
      if (m2) {
        hit = true;
        sample = sanitizeSnippet(String(m2[0]).slice(0, 80));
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

  // --- DEX structural pass (mirrors BLA's own inspectAndroidDex recognizer) ---
  // BLA #588 removed the fixed trailer literals, but its inspector still
  // recognizes the shield structurally: >= 8 Lcom/enclave/ decoy descriptors
  // plus the TeeAttestationBridge anchor. Counting the same descriptors keeps
  // detection stable across future de-blinding — the protector must be able
  // to find its own work.
  if (fmt.format === "dex") {
    const dexHits = haystack.match(DEX_ENCLAVE_DESCRIPTOR_RE);
    result.structural.dexDecoyDescriptors = dexHits ? dexHits.length : 0;
    // Recognizer parity: BLA declares a DEX protected exactly when the header
    // is consistent (checksums validated upstream), >= 8 descriptors are
    // present, and the anchor is there. Mirror that rule as a content-score
    // floor so the verdict matches BLA's own admission even if every other
    // literal is stripped from the trailer.
    if (result.structural.dexDecoyDescriptors >= 8 && haystack.includes(DEX_TEE_BRIDGE_ANCHOR)) {
      contentScore = Math.max(contentScore, VERDICT_THRESHOLDS.medium);
      result.matches.push({
        id: "fmt.dex-recognizer-parity",
        weight: VERDICT_THRESHOLDS.medium,
        cat: "format:dex",
        note: `BLA inspectAndroidDex parity: ${result.structural.dexDecoyDescriptors} enclave decoy descriptors + TeeAttestationBridge anchor`,
        sample: null,
      });
      if (!result.categories.includes("format:dex")) result.categories.push("format:dex");
    }
  }

  // --- IL2CPP structural pass (trailer recognizer) ---
  // BLA's mobile-game shield appends `Enclave.Ring0.Tarpit_<i>_<hex8>:<chaff>`
  // decoy literals to global-metadata.dat. There is no BLA-side inspector to
  // mirror (unlike inspectAndroidDex), so the recognizer is unbla's own:
  // at least one well-formed Tarpit literal inside a 0xFAB11BAF container
  // means the trailer is present. Same contract stripIl2cppTrailer strips by.
  if (fmt.format === "il2cpp") {
    const tarpitHits = haystack.match(IL2CPP_TARPIT_RE);
    result.structural.il2cppTarpitLiterals = tarpitHits ? tarpitHits.length : 0;
    if (result.structural.il2cppTarpitLiterals >= 1) {
      contentScore = Math.max(contentScore, VERDICT_THRESHOLDS.medium);
      result.matches.push({
        id: "fmt.il2cpp-trailer-parity",
        weight: VERDICT_THRESHOLDS.medium,
        cat: "format:il2cpp",
        note: `IL2CPP decoy trailer present: ${result.structural.il2cppTarpitLiterals} Enclave.Ring0.Tarpit_ literal(s) in the trailing region`,
        sample: null,
      });
      if (!result.categories.includes("format:il2cpp")) result.categories.push("format:il2cpp");
    }
  }

  // --- PTX structural pass (mirrors BLA's own inspectGpuPtx recognizer) ---
  // De-blinded builds seed-derive the kernel stem and banner, so the fixed
  // `BLA-PTX-SHIELD` / `bla_tarpit_kernel_` signatures no longer fire. BLA's
  // own inspector recognizes the shield structurally: looksLikePtx plus >= 8
  // boilerplate single-u64 kernels whose parameter is `<entry>_param_0`.
  if (fmt.format === "ptx") {
    const ptxHits = haystack.match(PTX_DECOY_KERNEL_RE);
    result.structural.ptxDecoyKernels = ptxHits ? ptxHits.length : 0;
    if (result.structural.ptxDecoyKernels >= 8) {
      contentScore = Math.max(contentScore, VERDICT_THRESHOLDS.medium);
      result.matches.push({
        id: "fmt.ptx-recognizer-parity",
        weight: VERDICT_THRESHOLDS.medium,
        cat: "format:ptx",
        note: `BLA inspectGpuPtx parity: ${result.structural.ptxDecoyKernels} single-u64 decoy kernels`,
        sample: null,
      });
      if (!result.categories.includes("format:ptx")) result.categories.push("format:ptx");
    }
  }

  // --- EVM structural pass (mirrors BLA's own inspectEvmBytecode) ---
  // BLA 3.15 retired the fixed `[BLA-EVM-SHIELD]` / `bla_evm_canary` fields:
  // the solc CBOR metadata map now carries seed-derived `<stem>_<hex>` keys
  // with >= 10 consecutively numbered sibling records plus a 16-hex digest
  // field. Recognize that composition instead of the fixed markers.
  if (fmt.format === "evm" && buf.length >= 5) {
    const n = buf.readUInt16BE(buf.length - 2);
    if (n > 0 && n <= buf.length - 2) {
      const trailer = buf.subarray(buf.length - 2 - n, buf.length - 2);
      if (trailer.length > 0 && ((trailer[0] >> 5) & 7) === 5) {
        const parsed = readTrailerCbor(trailer, 0, 0);
        const fields = parsed && parsed.next === trailer.length && parsed.value instanceof Map
          ? parsed.value : null;
        let evmComposition = false;
        let evmRecords = 0;
        if (fields) {
          const solc = fields.get("solc");
          if (Buffer.isBuffer(solc) && solc.length === 3 && solc[0] === 0x00 && solc[1] === 0x08 &&
              solc[2] >= 0x14 && solc[2] <= 0x28) {
            const indicesByPrefix = new Map();
            for (const [key, value] of fields) {
              if (typeof value !== "string") continue;
              const m = /^([a-z][a-z0-9]{2,15})_([0-9a-f]{4,8})_(\d+)$/.exec(key);
              if (!m) continue;
              const prefix = `${m[1]}_${m[2]}`;
              let list = indicesByPrefix.get(prefix);
              if (!list) { list = []; indicesByPrefix.set(prefix, list); }
              list.push(Number(m[3]));
            }
            for (const [prefix, indices] of indicesByPrefix) {
              if (indices.length < 10) continue;
              const digest = fields.get(prefix);
              if (typeof digest !== "string" || !/^[0-9a-f]{16}$/.test(digest)) continue;
              indices.sort((a, b) => a - b);
              if (indices.every((v, i) => v === i)) {
                evmComposition = true;
                evmRecords = indices.length;
                break;
              }
            }
          }
        }
        if (evmComposition) {
          contentScore = Math.max(contentScore, VERDICT_THRESHOLDS.medium);
          result.matches.push({
            id: "fmt.evm-recognizer-parity",
            weight: VERDICT_THRESHOLDS.medium,
            cat: "format:evm",
            note: `BLA inspectEvmBytecode parity: seed-derived CBOR metadata composition (${evmRecords} numbered records + 16-hex digest)`,
            sample: null,
          });
          if (!result.categories.includes("format:evm")) result.categories.push("format:evm");
        }
      }
    }
  }

  // --- BEAM structural pass (mirrors BLA's own inspectErlangBeam) ---
  // 3.15 retired the fixed `[BLA-BEAM-SHIELD]` / `bla_beam_canary` atoms;
  // recognition is composition: exact FOR1/BEAM framing + atom table padded
  // past the surplus floor + >= 4 appended non-OTP vendor chunks carrying
  // structured record blocks.
  if (fmt.format === "beam") {
    const beamInfo = inspectBeamStructure(buf);
    result.structural.beamAtoms = beamInfo.atomCount;
    result.structural.beamVendorChunks = beamInfo.surplusVendorChunks;
    if (
      beamInfo.exactFraming &&
      beamInfo.atomCount >= 48 &&
      beamInfo.surplusVendorChunks >= 4
    ) {
      contentScore = Math.max(contentScore, VERDICT_THRESHOLDS.medium);
      result.matches.push({
        id: "fmt.beam-recognizer-parity",
        weight: VERDICT_THRESHOLDS.medium,
        cat: "format:beam",
        note: `BLA inspectErlangBeam parity: ${beamInfo.atomCount} atoms + ${beamInfo.surplusVendorChunks} surplus vendor chunks`,
        sample: null,
      });
      if (!result.categories.includes("format:beam")) result.categories.push("format:beam");
    }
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
    + Math.min(result.structural.decoyNames, 30) * 0.15
    + Math.min(result.structural.dexDecoyDescriptors, 30) * 0.15;
  result.contentScore = Math.round(contentScore * 100) / 100;
  result.score = Math.round((contentScore + structuralScore) * 100) / 100;
  result.verdict = verdictFor(result.contentScore,
    result.structural.hexSuffixIdents + result.structural.decoyNames + result.structural.dexDecoyDescriptors);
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
