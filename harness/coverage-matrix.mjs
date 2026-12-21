#!/usr/bin/env node
/**
 * unbla harness — BLA format/shield surface coverage matrix.
 *
 * WHY THIS EXISTS
 * ---------------
 * The original track-bla/sync-signatures flow only diffed BLA against a
 * FIXED allowlist of markers unbla already knew. A genuinely new BLA format,
 * shield, or marker vocabulary was invisible to it: "0 new, 0 gone" could be
 * read as "all good" while BLA shipped protection surface unbla never saw.
 * (Concrete instance: BLA's IL2CPP metadata shield existed since v1.1 and no
 * guardrail ever flagged it; unbla only gained a stripper for it in v0.15.6.)
 *
 * This module diffs BLA's ACTUAL protection surface against unbla's coverage
 * in three complementary nets:
 *
 *   1. FORMAT NET   — BLA's canonical `ArtifactFormat` union (the formats BLA
 *      can protect) vs UNBLA_FORMAT_COVERAGE below. Every format must map to
 *      a stripper, an honest report-only/passthrough entry, or an explicit
 *      n/a. New formats fail hardrails until mapped.
 *
 *   2. SHIELD-FILE NET — every `src/shields/formats/*.ts` must appear in
 *      hardrails' file-granularity MATRIX (enforced there; this module
 *      exposes the parsed surface for track-bla reporting).
 *
 *   3. MARKER NET   — marker-like string literals inside BLA's protection
 *      layer code (shields + engine protector/harden) vs unbla's whole
 *      vocabulary (signatures + strippers + detect/strip/seal). Candidates
 *      unbla does not know must be reviewed into harness/marker-review.json
 *      (or added as signatures) — enforced as a hardrails rail.
 *
 * Usage (standalone audit):  node harness/coverage-matrix.mjs [--bla-src PATH]
 * Exit: 0 = surface fully mapped/reviewed, 1 = gaps found.
 */

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");

// ---------------------------------------------------------------------------
// 1. BLA surface parsers
// ---------------------------------------------------------------------------

/** BLA's canonical protectable-format list: the ArtifactFormat union. */
export function parseBlaArtifactFormats(blaSrc) {
  const typesPath = join(blaSrc, "src", "core", "types.ts");
  if (!existsSync(typesPath)) return null;
  const src = readFileSync(typesPath, "utf8");
  const m = src.match(/export type ArtifactFormat\s*=\s*([^;]+);/);
  if (!m) return null;
  return [...m[1].matchAll(/"([a-z0-9-]+)"/g)].map((x) => x[1]);
}

/** BLA's format-shield files and their exported protect/inspect symbols. */
export function parseBlaShieldSurface(blaSrc) {
  const dir = join(blaSrc, "src", "shields", "formats");
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir).filter((f) => f.endsWith(".ts")).map((f) => f.replace(/\.ts$/, ""));
  const exports = {};
  for (const name of files) {
    const src = readFileSync(join(dir, `${name}.ts`), "utf8");
    exports[name] = [...src.matchAll(/^export (?:async )?(?:function|const|class) ([A-Za-z_]\w+)/gm)].map((x) => x[1]);
  }
  return { files, exports };
}

// ---------------------------------------------------------------------------
// 2. unbla format coverage — THE contract
// ---------------------------------------------------------------------------
// Every BLA ArtifactFormat must appear here. Statuses:
//   stripped     — a real unbla stripper inverts BLA's layers (module named)
//   report-only  — layers are transformative; verbatim copy + named residual
//   passthrough  — detection only, no layer on user files
//   n/a          — not a protectable artifact format (container mode, fallback)
// The `unbla` field must name a module under src/strippers/ for stripped
// entries; hardrails verifies the module exists, is dispatched, and is tested.
export const UNBLA_FORMAT_COVERAGE = {
  javascript: { status: "stripped", unbla: "src/strippers/javascript.js", note: "decoys, dead code, string encryption, honey source maps" },
  typescript: { status: "stripped", unbla: "src/strippers/javascript.js", note: "TS layer via the JS stripper (incl. TS/JSX string encryption)" },
  "html-bundle": { status: "stripped", unbla: "src/strippers/javascript.js", note: "inline scripts via stripHtml" },
  "electron-asar": { status: "stripped", unbla: "src/strippers/asar.js", note: "decoy entries excised + integrity recompute; unpacked entries preserved" },
  sourcemap: { status: "stripped", unbla: "src/strippers/sourcemap.js", note: "honey source maps recognized structurally" },
  wasm: { status: "stripped", unbla: "src/strippers/wasm.js", note: "custom sections + export flood removed; XOR-mask packs recovered keylessly" },
  "python-source": { status: "stripped", unbla: "src/strippers/python.js", note: "decoy manifests + tarpits + AST weave removed" },
  "python-pyc": { status: "stripped", unbla: "src/strippers/pyc.js", note: "marshal trailer truncation + opt-in weave reversal" },
  "native-elf": { status: "stripped", unbla: "src/strippers/native.js", note: ".enclave segment + EOF trailer removed; signed binaries report-only" },
  "native-macho": { status: "stripped", unbla: "src/strippers/native.js", note: "EOF trailer removed; signed binaries report-only" },
  "native-pe": { status: "stripped", unbla: "src/strippers/native.js", note: ".enclave section + EOF trailer removed; signed binaries report-only" },
  "dotnet-managed": { status: "stripped", unbla: "src/strippers/native.js", note: "appended metadata section truncated byte-exact" },
  "apple-plist": { status: "stripped", unbla: "src/strippers/plist.js", note: "decoy keys excised; binary plists re-serialized semantically" },
  "jvm-class": { status: "stripped", unbla: "src/strippers/jvm.js", note: "decoy constant-pool run + BlaEnclaveDelegation attribute removed" },
  sqlite: { status: "stripped", unbla: "src/strippers/sqlite.js", note: "honey tables + trap columns dropped" },
  "model-safetensors": { status: "stripped", unbla: "src/strippers/model.js", note: "decoy __metadata__ entries removed" },
  "model-gguf": { status: "stripped", unbla: "src/strippers/model.js", note: "decoy metadata KV removed" },
  "android-dex": { status: "stripped", unbla: "src/strippers/dex.js", note: "decoy trailer truncated byte-exactly (recognizer parity); internal xref/layout layers report-only" },
  "il2cpp-metadata": { status: "stripped", unbla: "src/strippers/il2cpp.js", note: "appended decoy trailer truncated byte-exactly when the trailing region validates as BLA's decoy frame (Tarpit_0 anchor + frame rules)" },
  "archive-zip": { status: "stripped", unbla: "src/strippers/archive.js", note: "decoy entries excised + member trailers reversed; canonical re-serialization (semantic recovery)" },
  "android-apk": { status: "stripped", unbla: "src/strippers/archive.js", note: "same archive path as zip; .dex/IL2CPP member trailers reversed" },
  "erlang-beam": { status: "stripped", unbla: "src/strippers/beam.js", note: "decoy IFF chunks + canary atoms trimmed" },
  "evm-bytecode": { status: "stripped", unbla: "src/strippers/evm.js", note: "shield trailer/canaries removed" },
  "pcap-capture": { status: "stripped", unbla: "src/strippers/pcap.js", note: "decoy packets removed; pcapng copied verbatim with note" },
  "gpu-ptx": { status: "stripped", unbla: "src/strippers/ptx.js", note: "shield markers + tarpit kernels removed (structural de-blinding)" },
  "firmware-uf2": { status: "stripped", unbla: "src/strippers/uf2.js", note: "NOT_MAIN_FLASH decoy blocks removed; originals byte-exact" },
  directory: { status: "n/a", unbla: null, note: "container traversal mode — BLA protects each child artifact, not the directory as one object" },
  unknown: { status: "n/a", unbla: null, note: "detection fallback label — BLA refuses to harden unsupported targets" },
};

/** Diff BLA's format list against unbla's coverage contract. */
export function formatCoverageGaps(blaSrc) {
  const formats = parseBlaArtifactFormats(blaSrc);
  if (!formats) return { available: false };
  const covered = Object.keys(UNBLA_FORMAT_COVERAGE);
  const unmapped = formats.filter((f) => !covered.includes(f));
  const stale = covered.filter((c) => !formats.includes(c));
  return { available: true, formats, unmapped, stale };
}

// ---------------------------------------------------------------------------
// 3. Generic marker sweep — new marker vocabulary, not just the fixed list
// ---------------------------------------------------------------------------

/** Files whose string literals constitute BLA's protection surface. */
const PROTECTION_LAYER_FILES = [
  "src/engine/protector.ts",
  "src/engine/harden.ts",
];
const SHIELDS_DIR = "src/shields";

function walkFiles(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walkFiles(p, out);
    else if (/\.(ts|mts|cts)$/.test(e) && !/\.test\.|\.spec\./.test(e)) out.push(p);
  }
  return out;
}

/**
 * Marker-likeness heuristics for string literals. Prose (strings with
 * whitespace) and interpolated templates are excluded — markers are tokens.
 */
function markerCandidates(text, relPath, out) {
  const literals = [...text.matchAll(/"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'/g)]
    .map((m) => m[1] ?? m[2])
    .filter((s) => s && !s.includes("${") && !/\s/.test(s));
  for (const s of new Set(literals)) {
    let label = null;
    if (/bla/i.test(s) && s.length >= 4) label = "bla-token";
    else if (/^[A-Z0-9]+(?:-[A-Z0-9]+){1,}$/.test(s) && s.length >= 8) label = "decoy-tag";
    else if (/^[A-Z0-9]+(?:_[A-Z0-9]+){2,}$/.test(s) && s.length >= 10) label = "decoy-const";
    else if (/^__[A-Za-z][A-Za-z0-9]{3,}$/.test(s)) label = "dunder";
    if (label) out.push({ marker: s, label, file: relPath });
  }
}

/** unbla's whole marker vocabulary: signatures + stripper/detect/strip/seal source. */
async function unblaVocabulary() {
  const { allSignatures } = await import(pathToFileURL(join(repoRoot, "src", "signatures.js")).href);
  const files = ["strippers", "detect.js", "strip.js", "formats.js", "seal.js"]
    .flatMap((f) => {
      const p = join(repoRoot, "src", f);
      if (!existsSync(p)) return [];
      if (f === "strippers") return readdirSync(p).filter((x) => x.endsWith(".js")).map((x) => join(p, x));
      return [p];
    });
  const text = files.map((f) => readFileSync(f, "utf8")).join("\n");
  const regexes = allSignatures()
    .filter((s) => s.kind === "regex")
    .map((s) => { try { return new RegExp(s.value); } catch { return null; } })
    .filter(Boolean);
  return { allSignatures, text, regexes };
}

/**
 * Sweep BLA's protection-layer code for marker-like literals unbla does not
 * know. Candidates must be added as signatures OR reviewed into
 * harness/marker-review.json with a reason (hardrails enforces this).
 */
export async function genericMarkerSweep(blaSrc) {
  const shieldsRoot = join(blaSrc, SHIELDS_DIR);
  if (!existsSync(shieldsRoot)) return { available: false };
  const files = [
    ...PROTECTION_LAYER_FILES.map((f) => join(blaSrc, f)).filter((p) => existsSync(p)),
    ...walkFiles(shieldsRoot),
  ];
  const candidates = [];
  for (const p of files) {
    markerCandidates(readFileSync(p, "utf8"), p.slice(blaSrc.length + 1), candidates);
  }
  const { allSignatures, text: unblaText, regexes } = await unblaVocabulary();
  const sigText = JSON.stringify(allSignatures());
  const known = (marker) =>
    unblaText.includes(marker) || sigText.includes(marker) || regexes.some((re) => re.test(marker));
  const fresh = [];
  const seen = new Set();
  for (const c of candidates) {
    if (seen.has(c.marker)) continue;
    seen.add(c.marker);
    if (!known(c.marker)) fresh.push(c);
  }
  return { available: true, scanned: files.length, fresh: fresh.sort((a, b) => a.marker.localeCompare(b.marker)) };
}

// ---------------------------------------------------------------------------
// 4. Marker review ledger
// ---------------------------------------------------------------------------

export function loadMarkerReview() {
  const p = join(repoRoot, "harness", "marker-review.json");
  if (!existsSync(p)) return { reviewed: new Set(), entries: [] };
  try {
    const j = JSON.parse(readFileSync(p, "utf8"));
    return { reviewed: new Set((j.entries || []).map((e) => e.marker)), entries: j.entries || [], doc: j };
  } catch {
    return { reviewed: new Set(), entries: [], broken: true };
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const argIdx = process.argv.indexOf("--bla-src");
  const blaSrc = resolve(
    argIdx > -1 ? process.argv[argIdx + 1] :
    process.env.BLA_SRC ||
    join(repoRoot, "..", "bla-src"),
  );
  const gaps = formatCoverageGaps(blaSrc);
  console.log(`BLA source: ${blaSrc}`);
  if (!gaps.available) {
    console.log("format net:  UNAVAILABLE (no BLA source at " + blaSrc + ")");
    process.exit(1);
  }
  console.log(`format net:  ${gaps.formats.length} BLA formats, ${Object.keys(UNBLA_FORMAT_COVERAGE).length} coverage entries`);
  console.log(`  unmapped (BLA has, unbla does not): ${gaps.unmapped.length ? gaps.unmapped.join(", ") : "none"}`);
  console.log(`  stale (unbla claims, BLA dropped):  ${gaps.stale.length ? gaps.stale.join(", ") : "none"}`);
  const shield = parseBlaShieldSurface(blaSrc);
  if (shield) console.log(`shield files:  ${shield.files.length} (${shield.files.join(", ")})`);
  const sweep = await genericMarkerSweep(blaSrc);
  const review = loadMarkerReview();
  if (sweep.available) {
    const unreviewed = sweep.fresh.filter((c) => !review.reviewed.has(c.marker));
    console.log(`marker net:  ${sweep.scanned} protection-layer files scanned, ${sweep.fresh.length} unknown candidate(s), ${unreviewed.length} unreviewed`);
    for (const c of sweep.fresh) {
      console.log(`  ${review.reviewed.has(c.marker) ? "reviewed " : "FRESH    "} ${c.marker} [${c.label}] (${c.file})`);
    }
  }
  const fail = gaps.unmapped.length || gaps.stale.length ||
    (sweep.available && sweep.fresh.some((c) => !review.reviewed.has(c.marker))) ||
    review.broken;
  console.log(fail ? "\ncoverage: GAPS FOUND" : "\ncoverage: surface fully mapped/reviewed");
  process.exit(fail ? 1 : 0);
}