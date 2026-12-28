#!/usr/bin/env node
/**
 * unbla harness — signature sync / drift detector.
 *
 * Scans a BLA source checkout for protection markers (trigger tags, anchor
 * symbol names, honey table names, deception vocabulary) and diffs them
 * against unbla's signature DB (src/signatures.js) and stripper marker sets.
 *
 * Purpose: when a new BLA version ships, run this first. It prints
 *   NEW  — markers present in BLA source but missing from unbla's DB
 *          (candidates to add; review before committing)
 *   GONE — markers in unbla's DB but absent from BLA source
 *          (possibly renamed/removed upstream; review before pruning)
 *
 * Usage: node harness/sync-signatures.mjs [--bla-src /path/to/bla-src]
 * Exit: 0 always (advisory tool); prints a summary count.
 */

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, dirname, resolve, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");

const argIdx = process.argv.indexOf("--bla-src");
const blaSrc = resolve(
  argIdx > -1 ? process.argv[argIdx + 1] :
  process.env.BLA_SRC ||
  join(repoRoot, "..", "bla-src"),
);
const blaSrcRoot = join(blaSrc, "src");
if (!existsSync(blaSrcRoot)) {
  console.error(`error: BLA source not found at ${blaSrcRoot}. Build BLA first or pass --bla-src.`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// 1. Collect markers from BLA source
// ---------------------------------------------------------------------------
function walkTs(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walkTs(p, out);
    else if (/\.(ts|mts|cts)$/.test(e) && !/\.test\.|\.spec\./.test(e)) out.push(p);
  }
  return out;
}

const tsFiles = walkTs(blaSrcRoot);
const sourceText = tsFiles.map((f) => readFileSync(f, "utf8")).join("\n");

// Marker patterns that indicate BLA protection surface.
const BLA_MARKER_PATTERNS = [
  // trigger tags: [TAG-NAME:uuid] style
  { re: /\[([A-Z][A-Z0-9-]{4,}):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\]/g, label: "trigger-tag" },
  // anchor symbol names
  { re: /\b(verifyEnclaveAttestationSeal|assertAbiCompatibilityShim|reconcileEvidenceLedgerAnchor|quoteTpmPcrIntegrity|forwardNitroVsockDispatch|deriveSealedSessionTicket|advanceSealedStateMachine|loadHardwareCryptoManifest|_deriveContainmentCorpusDigest|_interlockSafetyCorpus)\b/g, label: "anchor-symbol" },
  // honey table / sqlite surface
  { re: /\b(enclave_key_hierarchy|tpm2_attestation_ledger|zero_trust_session_leases|canary_transport_redaction|system_diagnostic_log|v_enclave_active_topology|enclave_unseal_payload)\b/g, label: "sqlite-honey" },
  // deception vocabulary used in decoy payloads
  { re: /\b(ENCLAVE-ATTESTATION-GUARD|ABI-COMPAT-SHIM|EVIDENCE-LEDGER-ANCHOR|TPM-PCR-QUOTE|NITRO-VSOCK-DISPATCH|SEALED-SESSION-TICKET|SEALED-FSM|BLA_PROTECTED|bla_verify_weave|bla-sidecar-v1|BLA-MODEL-SHIELD|ENCLAVE_SEALED|ANALYSIS_VIEW_PROJECTION|IPC_BRIDGE_TOPOLOGY|NATIVE_DISPATCH_TABLE_NOTE|bla_beam_canary|BLA-DEX-XREF-V1|bla-self-seal|bla-wasm-enclave-shield)\b/g, label: "decoy-token" },
  // honey sourcemap sourceRoots (BLA honey-sourcemap-shape.ts pools: 9 schemes
  // + 10 hosts; seed-derived values share the scheme/host vocabulary)
  { re: /sourceRoot["']?\s*[:=]\s*["'](?:[a-z][a-z0-9.+-]*:\/\/)?(enclave|tee|sealed|nitro|sgx|vsock|realm|sev|hsm)(?:-[a-z0-9]+)*(?:\/|["':])/gi, label: "honey-sourcemap" },
  // python decoy manifests
  { re: /\b(SHARD_ENVELOPE_MANIFEST_TABLE|SYMBOL_OFFSET_MANIFEST|HSM_ATTESTATION_DESCRIPTOR|POLICY_FRAME_SHARED_SLOT|SAMPLE_GATEWAY_RUNTIME_STATE|EVIDENCE_CONTRACT_SUMMARY|QUORUM_PROTOCOL_DESCRIPTOR|FSM_SPEC_V\d)\b/g, label: "python-decoy" },
];

const blaMarkers = new Map(); // marker -> Set<label>
for (const { re, label } of BLA_MARKER_PATTERNS) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(sourceText)) !== null) {
    const marker = m[1] || m[0];
    if (!blaMarkers.has(marker)) blaMarkers.set(marker, new Set());
    blaMarkers.get(marker).add(label);
  }
}

// ---------------------------------------------------------------------------
// 2. Collect markers unbla knows about
// ---------------------------------------------------------------------------
const { allSignatures } = await import(pathToFileURL(join(repoRoot, "src", "signatures.js")).href);
const unblaText = JSON.stringify(allSignatures());
// Also count marker literals baked into the strippers themselves.
const stripperFiles = ["javascript", "python", "sqlite", "wasm", "model", "asar", "binary", "sourcemap", "evm", "ptx", "plist"]
  .map((n) => join(repoRoot, "src", "strippers", `${n}.js`))
  .filter((p) => existsSync(p));
const stripperText = stripperFiles.map((f) => readFileSync(f, "utf8")).join("\n");

const unblaMarkers = new Set();
const unblaRegexes = allSignatures().filter((s) => s.kind === "regex").map((s) => { try { return new RegExp(s.value); } catch { return null; } }).filter(Boolean);
for (const marker of blaMarkers.keys()) {
  if (unblaText.includes(marker) || stripperText.includes(marker)) { unblaMarkers.add(marker); continue; }
  // regex signatures may cover the marker pattern-wide (e.g. FSM_SPEC_V\d)
  if (unblaRegexes.some((re) => re.test(marker))) unblaMarkers.add(marker);
}

// ---------------------------------------------------------------------------
// 3. Diff
// ---------------------------------------------------------------------------
const neu = [];
const gone = [];
for (const [marker] of blaMarkers) {
  if (!unblaMarkers.has(marker)) neu.push(marker);
}
// Stale check: unbla DB signatures whose literal value appears nowhere in the
// BLA source. Only `sourceText` is meaningful here — `unblaText` is the DB's
// own serialization, so it always contains every DB string (the old combined
// condition made this check dead code).
const retiredLegacy = [];
for (const sig of allSignatures()) {
  if (sig.kind !== "string") continue;
  const v = String(sig.value);
  if (v.length < 6) continue;
  if (sourceText.includes(v)) continue;
  // Reviewed-retired markers (legacy: true) are deliberately retained to keep
  // detecting pre-3.15 artifacts; they are reported as RETIRED, not GONE.
  if (sig.legacy) retiredLegacy.push(`${sig.id} ("${v}")`);
  else gone.push(`${sig.id} ("${v}")`);
}

console.log(`BLA source:  ${blaSrcRoot} (${tsFiles.length} files)`);
console.log(`unbla DB:    ${allSignatures().length} signatures + ${stripperFiles.length} strippers`);
console.log(`markers in BLA source: ${blaMarkers.size}, known to unbla: ${unblaMarkers.size}`);
console.log();

if (neu.length) {
  console.log(`NEW (${neu.length}) — in BLA source, missing from unbla (review + add):`);
  for (const m of neu.sort()) console.log(`  + ${m} [${[...blaMarkers.get(m)].join(",")}]`);
} else {
  console.log("NEW (0) — no unknown markers; unbla covers this BLA build.");
}
console.log();
if (gone.length) {
  console.log(`GONE (${gone.length}) — in unbla DB, not found in BLA source (review before pruning):`);
  for (const g of gone) console.log(`  - ${g}`);
} else {
  console.log("GONE (0) — no stale string signatures.");
}
if (retiredLegacy.length) {
  console.log();
  console.log(`RETIRED (${retiredLegacy.length}) — reviewed-retired markers retained as legacy for pre-upstream artifacts:`);
  for (const r of retiredLegacy) console.log(`  ~ ${r}`);
}

// ---------------------------------------------------------------------------
// 4. Generic marker sweep — the fixed pattern list above only sees markers
//    unbla already knows. This sweeps marker-like literals across BLA's WHOLE
//    protection layer and diffs against unbla's entire vocabulary, so
//    genuinely new marker vocabulary can no longer hide behind "0 new".
// ---------------------------------------------------------------------------
const { genericMarkerSweep, loadMarkerReview } = await import("./coverage-matrix.mjs");
const sweep = await genericMarkerSweep(blaSrc);
const review = loadMarkerReview();
console.log();
if (sweep.available) {
  const unreviewed = sweep.fresh.filter((c) => !review.reviewed.has(c.marker));
  console.log(`GENERIC SWEEP — ${sweep.scanned} protection-layer file(s) scanned; ${sweep.fresh.length} unknown candidate(s), ${unreviewed.length} unreviewed`);
  for (const c of unreviewed.slice(0, 20)) console.log(`  ? ${c.marker} [${c.label}] (${c.file})`);
  if (unreviewed.length > 20) console.log(`  … +${unreviewed.length - 20} more`);
  if (!unreviewed.length) console.log("  all candidates are in the DB or reviewed in harness/marker-review.json");
  console.log("  (hardrails fails on unreviewed candidates — review each, don't ignore)");
} else {
  console.log("GENERIC SWEEP — unavailable (no BLA src/shields)");
}

process.exit(0);