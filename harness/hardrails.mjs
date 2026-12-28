#!/usr/bin/env node
/**
 * unbla hardrails — completeness gate.
 *
 * "Ensure everything is there": a fast structural gate that fails loudly when
 * a component the project depends on is missing, inconsistent, or unwired.
 * Run it before every commit and in CI (`npm run hardrails`).
 *
 * Checks:
 *   1. signature DB integrity (unique ids, valid kinds/weights, sane thresholds)
 *   2. format matrix completeness — every BLA format shield maps to an honest
 *      unbla coverage status; every "stripped" status has a real stripper;
 *      BLA's canonical ArtifactFormat union is fully mapped in format
 *      coverage; the generic marker sweep has no unreviewed candidates
 *   3. stripper ↔ dispatch ↔ test wiring (no orphan strippers)
 *   4. fixture layout (hardened/ + clean/ where promised)
 *   5. harness tooling present and version-consistent
 *   6. MCP server present, wired, and exportable
 *   7. docs present with the required content (usage, honest scope, license)
 *
 * Usage: node harness/hardrails.mjs [--deep]
 *   --deep  also runs: npm test, npm run harness, npm run track-bla, npm run roundtrip
 * Exit: 0 = all rails held, 1 = at least one violation.
 */
import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  SIGNATURE_SCHEMA_VERSION,
  VALIDATED_FOR,
  CONTENT_SIGNATURES,
  FILE_MARKERS,
  VERDICT_THRESHOLDS,
} from "../src/signatures.js";
import { buildTestWasmWithXorMaskPack, recoverXorMaskedPacks, stripWasm } from "../src/strippers/wasm.js";
import { stripNative } from "../src/strippers/native.js";
import {
  formatCoverageGaps,
  UNBLA_FORMAT_COVERAGE,
  genericMarkerSweep,
  loadMarkerReview,
} from "./coverage-matrix.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const deep = process.argv.includes("--deep");
const blaSrc = process.env.BLA_SRC || resolve(repoRoot, "..", "bla-src");

const violations = [];
const passed = [];
function rail(name, ok, detail = "") {
  if (ok) passed.push(name);
  else violations.push(`${name}${detail ? ` — ${detail}` : ""}`);
  console.log(`  ${ok ? "✓" : "✗"} ${name}${detail && !ok ? ` — ${detail}` : ""}`);
}

// ---------------------------------------------------------------------------
// The format matrix: BLA format shield -> honest unbla coverage.
//
// status:
//   stripped     — reversible additive layers removed + verified
//   report-only  — binary copied verbatim; markers scanned; residual named
//   passthrough  — copied verbatim; detection only (no reversible layer found)
//
// This matrix is the contract track-bla.mjs checks new BLA releases against:
// every shields/formats/*.ts file must appear as a key here.
// ---------------------------------------------------------------------------
const MATRIX = {
  // --- fully stripped (real stripper module) ---
  "apple-plist": { status: "stripped", unbla: "src/strippers/plist.js", note: "decoy plist keys removed; binary plists (bplist00) get pair surgery + canonical re-serialization (semantic recovery). 3.15+: an Electron .app Info.plist carrying ElectronAsarIntegrity is left byte-exact by BLA (protectionSkipped) — copied through, nothing to strip" },
  asar: { status: "stripped", unbla: "src/strippers/asar.js", note: "decoy ASAR entries excised; 3.15+ amplifier decoys recognized structurally (batch-N/..._<i>.json flat body with id===i)" },
  "erlang-beam": { status: "stripped", unbla: "src/strippers/beam.js", note: "decoy IFF chunks + canary atoms trimmed; 3.15+ recognizes non-OTP vendor chunks structurally (no fixed marker)" },
  "evm-bytecode": { status: "stripped", unbla: "src/strippers/evm.js", note: "shield trailer/canaries removed; 3.15+ structural CBOR composition (seed-derived numbered keys) recognized" },
  "firmware-uf2": { status: "stripped", unbla: "src/strippers/uf2.js", note: "appended NOT_MAIN_FLASH decoy blocks removed; originals byte-exact" },
  "pcap-capture": { status: "stripped", unbla: "src/strippers/pcap.js", note: "appended decoy packets (structural HTTP/DNS shapes + answer-flood) removed; originals byte-exact" },
  "gguf-layout": { status: "stripped", unbla: "src/strippers/model.js", note: "decoy GGUF KV pairs removed; 3.15+ structural run-tag composition (numbered siblings + uint32 array)" },
  "gpu-ptx": { status: "stripped", unbla: "src/strippers/ptx.js", note: "structural decoy stub kernels + seed-derived pass banner removed" },
  "honey-sourcemap-shape": { status: "stripped", unbla: "src/strippers/sourcemap.js", note: "honey maps recognized structurally" },
  model: { status: "stripped", unbla: "src/strippers/model.js", note: "safetensors/gguf decoy metadata; 3.15+ structural run tags + deep JSON nesting breaker" },
  python: { status: "stripped", unbla: "src/strippers/python.js", note: "weave decoys + tarpits removed" },
  "python-ast-weave": { status: "stripped", unbla: "src/strippers/python.js", note: "AST weave layer" },
  sourcemap: { status: "stripped", unbla: "src/strippers/sourcemap.js", note: "decoy sourcesContent stripped" },
  sqlite: { status: "stripped", unbla: "src/strippers/sqlite.js", note: "honey tables + trap columns dropped" },
  wasm: { status: "stripped", unbla: "src/strippers/wasm.js", note: "BLA custom sections (seed-derived names + structural honey name section) removed; XOR-mask entitlement packs recovered keylessly (Tier 4)" },
  "jvm-bytecode": { status: "stripped", unbla: "src/strippers/jvm.js", note: "decoy CONSTANT_Utf8 run + BlaEnclaveDelegation attribute removed — class bytes restored byte-exactly (shield is purely additive)" },
  "python-pyc-weave": { status: "stripped", unbla: "src/strippers/pyc.js", note: "co_consts weave reversed byte-exactly (decoys removed, shared tuples reconstructed, refs renumbered); cases not invertible with confidence stay residual" },
  archive: { status: "stripped", unbla: "src/strippers/archive.js", note: "decoy entries excised + .dex/IL2CPP member trailers reversed; canonical re-serialization (semantic recovery — BLA rebuilds the archive, decoded entries byte-identical)" },
  // --- report-only (transformative or container-level; verbatim copy + residual) ---
  "android-dex-xref": { status: "report-only", unbla: "src/strippers/binary.js", note: "DEX decoy xrefs live in compiled artifacts" },
  "android-r8": { status: "report-only", unbla: "src/strippers/binary.js", note: "R8 mapping decoys; DEX report-only" },
  "bun-standalone": { status: "report-only", unbla: "src/strippers/binary.js", note: "BLA leaves bun carriers byte-exact (EOF-relative archives); decoy .bunfs-snapshot sidecars dropped by strip" },
  "dex-layout": { status: "report-only", unbla: "src/strippers/binary.js", note: "DEX transformations are not reversible" },
  "dotnet-managed": { status: "stripped", unbla: "src/strippers/native.js", note: "appended NUL-separated metadata section truncated byte-exact; IL never rewritten (shield is purely additive)" },
  "electron-asar-integrity": { status: "passthrough", unbla: null, note: "Electron .app admission helper (not an artifact format): inspects ElectronAsarIntegrity, warns on stale asar hash, and leaves an Info.plist carrying the integrity table byte-exact — no layer injected on user files; plist strip copies it through" },
  "electron-fuses": { status: "report-only", unbla: "src/strippers/binary.js", note: "fuse flips are transformative" },
  "go-flutter-exhaustion": { status: "report-only", unbla: "src/strippers/binary.js", note: "Go binary exhaustion is transformative" },
  "mobile-game": { status: "stripped", unbla: "src/strippers/dex.js", note: "DEX: appended decoy trailer truncated byte-exactly when the trailing region validates as BLA's decoy frame (recognizer-parity thresholds); internal layers stay residual. IL2CPP side (global-metadata.dat): trailer truncated byte-exactly via src/strippers/il2cpp.js (Tarpit_0 anchor + decoy-frame validation)" },
  native: { status: "stripped", unbla: "src/strippers/native.js", note: "appended mapped R-X segment/section (3.15+ seed-derived names recognized structurally via island cadence + .dep-v0 composition; legacy .enclave still accepted) + EOF trailer removed byte-exactly (unsigned ELF/PE/Mach-O); signed binaries stay report-only" },
  // --- passthrough (detection only) ---
  "android-manifest": { status: "passthrough", unbla: null, note: "counter-manifest artifacts; no layer on user files" },
  headers: { status: "passthrough", unbla: null, note: "C/Rust/Go MBA headers; transformative content, detect only" },
};

// unbla's own formats that BLA protects through its core (JS) pipeline or
// that map onto a shield above — every detectable format must be accounted for.
const UNBLA_CORE_FORMATS = {
  javascript: "stripped via src/strippers/javascript.js (core BLA JS protection)",
  typescript: "stripped via src/strippers/javascript.js",
  html: "stripped via src/strippers/javascript.js (stripHtml)",
  safetensors: "stripped via src/strippers/model.js",
  elf: "stripped via src/strippers/native.js",
  pe: "stripped via src/strippers/native.js",
  macho: "stripped via src/strippers/native.js",
  dex: "DEX trailer stripped via src/strippers/dex.js; internal layers report-only via src/strippers/binary.js",
  pyc: "stripped via src/strippers/pyc.js (trailer truncation + --weave-decoys weave reversal)",
  beam: "stripped via src/strippers/beam.js",
  uf2: "stripped via src/strippers/uf2.js",
  pcap: "stripped via src/strippers/pcap.js",
  jvm: "stripped via src/strippers/jvm.js",
  apk: "stripped via src/strippers/archive.js (decoy entries excised, member trailers reversed)",
  zip: "stripped via src/strippers/archive.js (decoy entries excised, member trailers reversed)",
};

// ---------------------------------------------------------------------------
// 1. signature DB
// ---------------------------------------------------------------------------
console.log("\n[1] signature DB");
{
  const all = [...FILE_MARKERS, ...CONTENT_SIGNATURES];
  const ids = new Set();
  let bad = [];
  for (const sig of all) {
    if (!sig.id || ids.has(sig.id)) bad.push(`dup/missing id: ${sig.id}`);
    ids.add(sig.id);
    if (!["string", "regex", "path", "structural"].includes(sig.kind)) bad.push(`${sig.id}: bad kind ${sig.kind}`);
    // weight 0 is legal for structural signal-only signatures (they contribute
    // detection confidence, not score); scored sigs must be >= 1.
    if (!Number.isInteger(sig.weight) || sig.weight < 0 || sig.weight > 10) bad.push(`${sig.id}: weight ${sig.weight}`);
    if (!sig.cat || !sig.note) bad.push(`${sig.id}: missing cat/note`);
    if (!sig.value) bad.push(`${sig.id}: missing value`);
    if (sig.kind === "regex") {
      try { new RegExp(sig.value, "i"); } catch (e) { bad.push(`${sig.id}: bad regex ${e.message}`); }
    }
  }
  // BLA names the manifest <artifact>.bla-manifest.json (e.g.
  // app.js.bla-manifest.json), not a bare dotfile — the DB regex must match
  // the real naming (the pre-v0.7.1 anchored form let real manifests slip
  // through detection and stripping).
  const manifestSig = all.find((s) => s.id === "file.bla-manifest");
  if (manifestSig) {
    const re = manifestSig.value instanceof RegExp ? manifestSig.value : new RegExp(manifestSig.value);
    for (const name of ["app.js.bla-manifest.json", "dist/app.wasm.bla-manifest.json", ".bla-manifest.json"]) {
      if (!re.test(name)) bad.push(`file.bla-manifest misses real naming: ${name}`);
    }
  }
  // BLA's Electron fuse decoy overflow (34 × sentinel + DECOY-state wire) is
  // the distinctive native-shield marker. The DB regex must match the wire
  // BLA 3.8.0 actually emits and must NOT match a real fuse wire — genuine
  // Electron wires only carry states 0/1/r, never DECOY '9'.
  const fuseSig = all.find((s) => s.id === "fmt.native-electron-fuse-decoy");
  if (fuseSig) {
    const re = fuseSig.value instanceof RegExp ? fuseSig.value : new RegExp(fuseSig.value);
    const decoyWire = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\x01\x0801001199";
    const realWire = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\x01\x0801001101";
    if (!re.test(decoyWire)) bad.push("fmt.native-electron-fuse-decoy misses BLA's emitted DECOY wire");
    if (re.test(realWire)) bad.push("fmt.native-electron-fuse-decoy false-positives on a real fuse wire");
  } else {
    bad.push("fmt.native-electron-fuse-decoy missing from DB");
  }
  rail("signature ids unique + fields valid", bad.length === 0, bad.slice(0, 3).join("; "));
  rail("schema version is integer", Number.isInteger(SIGNATURE_SCHEMA_VERSION));
  rail("VALIDATED_FOR has semver blaVersion", /^\d+\.\d+\.\d+/.test(VALIDATED_FOR.blaVersion || ""), VALIDATED_FOR.blaVersion);
  const t = VERDICT_THRESHOLDS;
  rail("verdict thresholds ordered", Number.isInteger(t.low) && Number.isInteger(t.medium) && t.low < t.medium, JSON.stringify(t));
}

// ---------------------------------------------------------------------------
// 2. format matrix
// ---------------------------------------------------------------------------
console.log("\n[2] format matrix");
{
  const shieldsDir = join(blaSrc, "src", "shields", "formats");
  if (existsSync(shieldsDir)) {
    const shields = readdirSync(shieldsDir).filter((f) => f.endsWith(".ts")).map((f) => f.replace(/\.ts$/, ""));
    const missing = shields.filter((s) => !MATRIX[s]);
    rail("every BLA format shield is in the matrix", missing.length === 0, `unmapped: ${missing.join(", ")}`);
    const extra = Object.keys(MATRIX).filter((k) => !shields.includes(k));
    rail("matrix has no stale entries", extra.length === 0, `stale: ${extra.join(", ")}`);
  } else {
    rail("BLA source available for matrix check", false, `no ${shieldsDir} (set BLA_SRC)`);
  }
  let statusBad = [];
  for (const [k, v] of Object.entries(MATRIX)) {
    if (!["stripped", "report-only", "passthrough"].includes(v.status)) statusBad.push(`${k}: bad status`);
    if (!v.note) statusBad.push(`${k}: no note`);
    if (v.status === "stripped" && !v.unbla) statusBad.push(`${k}: stripped without stripper`);
    if (v.status !== "stripped" && v.unbla && !v.unbla.includes("binary.js")) statusBad.push(`${k}: non-stripped with non-binary stripper`);
  }
  rail("matrix statuses + notes consistent", statusBad.length === 0, statusBad.slice(0, 3).join("; "));

  // every "stripped" entry: module exists, imported by strip.js, referenced by a test
  const stripJs = readFileSync(join(repoRoot, "src", "strip.js"), "utf8");
  const testText = readdirSync(join(repoRoot, "test"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => readFileSync(join(repoRoot, "test", f), "utf8"))
    .join("\n");
  let wireBad = [];
  for (const [k, v] of Object.entries(MATRIX)) {
    if (v.status !== "stripped") continue;
    if (!existsSync(join(repoRoot, v.unbla))) { wireBad.push(`${k}: ${v.unbla} missing`); continue; }
    const modName = v.unbla.split("/").pop().replace(/\.js$/, "");
    if (!stripJs.includes(modName)) wireBad.push(`${k}: ${modName} not imported by strip.js`);
    if (!testText.includes(modName)) wireBad.push(`${k}: ${modName} not referenced by tests`);
  }
  rail("stripped formats wired: module + dispatch + test", wireBad.length === 0, wireBad.slice(0, 4).join("; "));

  // --- format coverage net (coverage-matrix.mjs) ---
  // The file-granularity matrix above cannot see a shield file that covers
  // TWO formats with different coverage (mobile-game.ts = DEX + IL2CPP).
  // BLA's canonical ArtifactFormat union must be fully mapped in
  // UNBLA_FORMAT_COVERAGE: new BLA formats fail here until mapped.
  const fmtGaps = formatCoverageGaps(blaSrc);
  if (fmtGaps.available) {
    rail("every BLA ArtifactFormat mapped in format coverage", fmtGaps.unmapped.length === 0, `unmapped: ${fmtGaps.unmapped.join(", ")}`);
    rail("format coverage has no stale entries", fmtGaps.stale.length === 0, `stale: ${fmtGaps.stale.join(", ")}`);
    let covBad = [];
    for (const [fmt, v] of Object.entries(UNBLA_FORMAT_COVERAGE)) {
      if (!["stripped", "report-only", "passthrough", "n/a"].includes(v.status)) covBad.push(`${fmt}: bad status ${v.status}`);
      if (!v.note) covBad.push(`${fmt}: no note`);
      if (v.status === "stripped" && !v.unbla) covBad.push(`${fmt}: stripped without stripper`);
      if (v.status === "stripped" && !existsSync(join(repoRoot, v.unbla))) covBad.push(`${fmt}: ${v.unbla} missing`);
    }
    rail("format coverage statuses + notes + modules consistent", covBad.length === 0, covBad.slice(0, 3).join("; "));
  } else {
    rail("BLA source available for format coverage check", false, `no ArtifactFormat union under ${blaSrc} (set BLA_SRC)`);
  }

  // --- generic marker net (coverage-matrix.mjs) ---
  // The fixed-pattern scanner in sync-signatures only sees markers unbla
  // already knows. This net sweeps marker-like literals out of BLA's whole
  // protection layer; anything unknown must be reviewed into
  // harness/marker-review.json (or added as a signature) — no more
  // "0 new, 0 gone" blindness to genuinely new marker vocabulary.
  const sweep = await genericMarkerSweep(blaSrc);
  if (sweep.available) {
    const review = loadMarkerReview();
    rail("marker-review.json parses", !review.broken, "harness/marker-review.json unreadable");
    const unreviewed = sweep.fresh.filter((c) => !review.reviewed.has(c.marker));
    rail("generic marker sweep: no unreviewed candidates", unreviewed.length === 0,
      `unreviewed: ${unreviewed.slice(0, 5).map((c) => c.marker).join(", ")}${unreviewed.length > 5 ? ` (+${unreviewed.length - 5} more)` : ""} — add signatures or review into harness/marker-review.json`);
  } else {
    rail("BLA source available for marker sweep", false, `no ${join(blaSrc, "src", "shields")} (set BLA_SRC)`);
  }
}

// ---------------------------------------------------------------------------
// 3. no orphan strippers
// ---------------------------------------------------------------------------
console.log("\n[3] stripper wiring");
{
  const stripJs = readFileSync(join(repoRoot, "src", "strip.js"), "utf8");
  const testText = readdirSync(join(repoRoot, "test"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => readFileSync(join(repoRoot, "test", f), "utf8"))
    .join("\n");
  const strippers = readdirSync(join(repoRoot, "src", "strippers")).filter((f) => f.endsWith(".js"));
  const orphans = [];
  // Dispatched = referenced by strip.js, or referenced by a module that strip.js
  // references (submodule pattern: pyc-weave.js is wired under pyc.js, which
  // avoids a circular import with pyc.js's own marshal parser). A module
  // referenced only by other unreferenced modules is still an orphan.
  const stripSrc = new Map(strippers.map((f) => [f, readFileSync(join(repoRoot, "src", "strippers", f), "utf8")]));
  const wired = new Set(strippers.filter((f) => stripJs.includes(f.replace(/\.js$/, ""))));
  for (const f of strippers) {
    const mod = f.replace(/\.js$/, "");
    const dispatched = wired.has(f) || strippers.some((g) => g !== f && wired.has(g) && stripSrc.get(g).includes(mod));
    if (!dispatched) orphans.push(`${f} not dispatched`);
    if (!testText.includes(mod)) orphans.push(`${f} not tested`);
  }
  rail("every stripper dispatched + tested", orphans.length === 0, orphans.join("; "));

  // Tier 4 ground truth: keyless recovery of BLA-lint-shaped XOR-mask sidecar
  // entitlement packs. Pinned to the same ground truth BLA's own lint uses
  // (buildTestWasmWithXorMaskSidecar parameters) plus its two negative cases.
  {
    const bad = [];
    const t = buildTestWasmWithXorMaskPack({});
    const hits = recoverXorMaskedPacks(t.bytes);
    if (hits.length !== 1) bad.push(`expected 1 pack recovery, got ${hits.length}`);
    else {
      const h = hits[0];
      if (h.salt !== t.salt || h.rounds !== t.rounds || h.blobLen !== 57) bad.push("recovered fields mismatch");
      if (!h.cipher.equals(t.cipher)) bad.push("recovered cipher mismatch");
    }
    if (recoverXorMaskedPacks(buildTestWasmWithXorMaskPack({ omitMaskSidecar: true }).bytes).length !== 0) {
      bad.push("masked-only (round-7 key-dependent) pack claimed");
    }
    // BLA lint's own false-positive case: LE u32 table beside a zero region.
    const table = Buffer.alloc(32);
    [0x11, 40, 0x33, 0x44, 0x55, 0x66, 57, 0x77].forEach((v, i) => table.writeUInt32LE(v, i * 4));
    const fp = buildTestWasmWithXorMaskPack({ dataPayload: Buffer.concat([Buffer.alloc(83), table]) });
    if (recoverXorMaskedPacks(fp.bytes).length !== 0) bad.push("small-integer table claimed as pack");
    const stripped = stripWasm(t.bytes);
    if (!stripped.residual || !/recovered/.test(stripped.residual)) bad.push("strip residual lacks recovery claim");
    if (!stripped.text || !stripped.text.equals(t.bytes)) bad.push("strip altered pack wasm bytes");
    rail("Tier 4 XOR-mask pack recovery ground truth", bad.length === 0, bad.join("; "));
  }

  // dotnet-managed ground truth: BLA's protectDotnetManagedBuffer appends a
  // NUL-separated metadata section after the assembly (purely additive — no IL
  // rewrite), so strip must truncate it byte-exactly. Pinned against the
  // committed fixture (real dotnet build + real BLA harden) plus synthetic
  // negatives for the verification gates.
  {
    const bad = [];
    const fix = join(repoRoot, "harness", "fixtures", "dotnet-managed");
    const clean = readFileSync(join(fix, "clean", "app.dll"));
    const hard = readFileSync(join(fix, "hardened", "app.dll"));
    const res = stripNative(hard, { format: "pe" });
    if (!res.text || !res.text.equals(clean)) bad.push("fixture strip not byte-exact");
    const rm = res.removed.find((r) => r.kind === "dotnet-metadata-section");
    if (!rm || rm.count !== hard.length - clean.length) bad.push("removed kind/count mismatch");
    if (res.residual) bad.push(`unexpected residual: ${res.residual}`);
    if (stripNative(clean, { format: "pe" }).text !== undefined) bad.push("clean assembly claimed");
    const sec = Buffer.from(
      ["", ...Array.from({ length: 16 }, (_, i) => `enclave_pinvoke_unseal_ring0_slot_4de_${i}`),
        "charge:2740224", "maxRepresentationBytes:67108864",
        "PROTECTED_CANARY_CREDENTIAL=deadbeef", "",
      ].join("\0"),
      "utf8",
    );
    const r1 = stripNative(Buffer.concat([clean, sec]), { format: "pe" });
    if (!r1.text || !r1.text.equals(clean)) bad.push("synthetic valid section not restored");
    const r2 = stripNative(Buffer.concat([clean, Buffer.from("\0enclave_pinvoke_unseal_ring0_slot_4de_0")]), { format: "pe" });
    if (r2.text !== undefined) bad.push("imports-only tail claimed");
    const r3 = stripNative(Buffer.concat([clean, sec.subarray(0, sec.length - 1)]), { format: "pe" });
    if (r3.text !== undefined) bad.push("unterminated section claimed");
    rail("dotnet-managed metadata-section ground truth", bad.length === 0, bad.join("; "));
  }
}

// ---------------------------------------------------------------------------
// 4. fixture layout
// ---------------------------------------------------------------------------
console.log("\n[4] fixtures");
{
  const fixturesRoot = join(repoRoot, "harness", "fixtures");
  if (!existsSync(fixturesRoot)) {
    rail("fixtures exist", false, "run: node harness/gen-fixtures.mjs");
  } else {
    const fams = readdirSync(fixturesRoot).filter((n) => !n.startsWith("."));
    const bad = [];
    for (const f of fams) {
      if (!existsSync(join(fixturesRoot, f, "hardened"))) bad.push(`${f}: no hardened/`);
    }
    // challenge fixtures promise a clean counterpart (no-false-positive gate)
    for (const f of fams.filter((n) => n.startsWith("challenge-"))) {
      if (!existsSync(join(fixturesRoot, f, "clean"))) bad.push(`${f}: no clean/`);
    }
    rail("fixture layout complete", bad.length === 0, bad.join("; "));
    rail("enough fixture families (>= 8)", fams.length >= 8, `${fams.length} families`);
  }
}

// ---------------------------------------------------------------------------
// 5. harness tooling + version consistency
// ---------------------------------------------------------------------------
console.log("\n[5] harness tooling");
{
  for (const f of ["run-harness.mjs", "gen-fixtures.mjs", "sync-signatures.mjs", "track-bla.mjs", "hardrails.mjs", "roundtrip.mjs", "coverage-matrix.mjs"]) {
    rail(`harness/${f} exists`, existsSync(join(here, f)));
  }
  const versionsPath = join(here, "bla-versions.json");
  if (existsSync(versionsPath)) {
    try {
      const v = JSON.parse(readFileSync(versionsPath, "utf8"));
      rail("bla-versions.json consistent with VALIDATED_FOR", v.validatedFor === VALIDATED_FOR.blaVersion, `${v.validatedFor} vs ${VALIDATED_FOR.blaVersion}`);
    } catch (e) {
      rail("bla-versions.json parseable", false, e.message);
    }
  } else {
    rail("bla-versions.json exists", false, "run: npm run track-bla");
  }
}

// ---------------------------------------------------------------------------
// 6. MCP server
// ---------------------------------------------------------------------------
console.log("\n[6] MCP server");
{
  const binPath = join(repoRoot, "bin", "unbla-mcp.js");
  rail("bin/unbla-mcp.js exists", existsSync(binPath));
  if (existsSync(binPath)) {
    const mode = statSync(binPath).mode;
    rail("bin/unbla-mcp.js executable", (mode & 0o111) !== 0);
    rail("unbla-mcp.js has shebang", readFileSync(binPath, "utf8").startsWith("#!"));
  }
  const mcpSrc = existsSync(join(repoRoot, "src", "mcp.js")) ? readFileSync(join(repoRoot, "src", "mcp.js"), "utf8") : "";
  rail("src/mcp.js exports startMcpServer", mcpSrc.includes("export function startMcpServer"));
  rail("MCP exposes detect + strip tools", mcpSrc.includes('"detect"') && mcpSrc.includes('"strip"'));
  const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));
  rail("package.json bin wires unbla-mcp", pkg.bin && pkg.bin["unbla-mcp"] === "./bin/unbla-mcp.js");
  rail("test/mcp.test.js exists", existsSync(join(repoRoot, "test", "mcp.test.js")));
}

// ---------------------------------------------------------------------------
// 7. docs + package
// ---------------------------------------------------------------------------
console.log("\n[7] docs + package");
{
  const readmePath = join(repoRoot, "README.md");
  if (!existsSync(readmePath)) {
    rail("README.md exists", false);
  } else {
    const readme = readFileSync(readmePath, "utf8");
    rail("README mentions BLA", /BLA/i.test(readme));
    rail("README documents detect", /unbla detect/.test(readme));
    rail("README documents strip", /unbla strip/.test(readme));
    rail("README states honest scope (sealed/residual)", /sealed|residual/i.test(readme));
    rail("README keeps the vendetta implicit (no literal job-loss narrative)", !/vendetta|lost (my|the|his) job|job over|spite/i.test(readme));
    rail("README carries the 'information must be free' manifest", /information (must|should) be free/i.test(readme));
    rail("README mentions MCP", /MCP/i.test(readme));
  }
  const changelogPath = join(repoRoot, "CHANGELOG.md");
  if (existsSync(changelogPath)) {
    const changelog = readFileSync(changelogPath, "utf8");
    rail("CHANGELOG keeps the manifest implicit (no literal job-loss narrative)", !/vendetta|lost (my|the|his) job|job over|spite/i.test(changelog));
    rail("CHANGELOG carries the 'information must be free' manifest", /information (must|should) be free/i.test(changelog));
  }
  rail("LICENSE exists", existsSync(join(repoRoot, "LICENSE")));
  // Fixtures carry byte-exact baked-in digests (self-seal / sidecar
  // entanglement): an eol-converting checkout (Windows autocrlf LF→CRLF)
  // changes the bytes and trips the baseline's own integrity gate.
  const gitattrPath = join(repoRoot, ".gitattributes");
  const gitattr = existsSync(gitattrPath) ? readFileSync(gitattrPath, "utf8") : "";
  rail(
    ".gitattributes keeps harness/fixtures eol-stable (-text)",
    /harness\/fixtures.*-text/.test(gitattr),
    existsSync(gitattrPath) ? "fixture -text rule missing" : "no .gitattributes",
  );
  const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));
  rail("package version is semver", /^\d+\.\d+\.\d+/.test(pkg.version || ""), pkg.version);
  rail("package license is CC0-1.0 (maximum permissive)", pkg.license === "CC0-1.0", pkg.license);
  for (const s of ["test", "harness", "sync-sigs", "track-bla", "hardrails", "mcp"]) {
    rail(`package.json script "${s}"`, !!pkg.scripts[s]);
  }
  const cliBin = join(repoRoot, "bin", "unbla.js");
  rail("bin/unbla.js exists + executable", existsSync(cliBin) && (statSync(cliBin).mode & 0o111) !== 0);
}

// ---------------------------------------------------------------------------
// [8] release ritual — a released version is tagged
// ---------------------------------------------------------------------------
// This was maintainer habit, never a rule: every release commit carried an
// annotated tag (v0.4.0 … v0.7.6) and nothing checked it, so v0.7.7 shipped
// untagged. The rail below makes the convention self-enforcing.
//
// Only *released* trees are checked. `package.json` carries the version a
// commit would ship, and the tag is cut after the commit — so a missing tag on
// an unpushed bump is normal mid-release. The rail therefore only fires when
// the bump has actually landed on the remote (`origin/master`), which is
// exactly the state where a forgotten tag is a real defect.
console.log("\n[8] release ritual");
{
  const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));
  const version = pkg.version || "";
  const git = (...args) => {
    const r = spawnSync("git", args, { cwd: repoRoot, encoding: "utf8", timeout: 30_000 });
    return r.status === 0 ? (r.stdout || "").trim() : null;
  };

  if (git("rev-parse", "--git-dir") === null) {
    rail("release ritual checkable (git repo)", false, "not a git checkout — cannot verify the tag");
  } else {
    const remoteHas = git("rev-parse", "--verify", "--quiet", "origin/master");
    if (remoteHas === null) {
      // No remote-tracking ref (fresh clone without fetch, or no remote): the
      // bump may not be published yet, so there is nothing to enforce.
      rail("release ritual: version published, so a tag is required", true, "origin/master not reachable — skipped");
    } else {
      // Does the published tree already carry this version?
      const published = git("show", "origin/master:package.json");
      let publishedVersion = "";
      try { publishedVersion = JSON.parse(published).version || ""; } catch { /* unparseable */ }

      const localTags = (git("tag", "--list") || "").split("\n").map((t) => t.trim()).filter(Boolean);
      const hasTag = localTags.includes(`v${version}`);
      const annotated = hasTag && git("cat-file", "-t", `v${version}`) === "tag";

      if (publishedVersion !== version) {
        rail(
          "release ritual: unpublished bump needs no tag yet",
          true,
          `origin/master is at ${publishedVersion || "?"}, local is ${version} — tag comes after the push`,
        );
      } else if (!hasTag) {
        rail(
          `release ritual: v${version} is published but has no tag`,
          false,
          "cut it with: git tag -a " + `v${version}` + " -m \"v" + version + "\" && git push origin " + `v${version}`,
        );
      } else if (!annotated) {
        rail(`release ritual: v${version} tag is annotated`, false, "lightweight tag — this repo cuts annotated tags");
      } else {
        rail(`release ritual: v${version} is tagged (annotated) and published`, true);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// deep mode: run the real verification stack
// ---------------------------------------------------------------------------
if (deep) {
  console.log("\n[deep] npm test");
  const t = spawnSync("npm", ["test", "--silent"], { cwd: repoRoot, encoding: "utf8", timeout: 300_000 });
  rail("unit tests pass", t.status === 0, `exit=${t.status}`);
  console.log("\n[deep] npm run harness");
  const h = spawnSync("npm", ["run", "harness", "--silent"], { cwd: repoRoot, encoding: "utf8", timeout: 600_000 });
  rail("harness passes", h.status === 0, `exit=${h.status}`);
  console.log("\n[deep] npm run track-bla");
  const tb = spawnSync("npm", ["run", "track-bla", "--silent"], { cwd: repoRoot, encoding: "utf8", timeout: 180_000 });
  rail("track-bla reports no action required", tb.status === 0, `exit=${tb.status} (BLA update needed?)`);
  console.log("\n[deep] npm run roundtrip");
  const rt = spawnSync("npm", ["run", "roundtrip", "--silent"], { cwd: repoRoot, encoding: "utf8", timeout: 1_200_000 });
  rail("roundtrip (protect->unprotect, our own originals) passes", rt.status === 0, `exit=${rt.status} (see npm run roundtrip)`);
}

// ---------------------------------------------------------------------------
console.log("\n" + "=".repeat(60));
if (violations.length === 0) {
  console.log(`hardrails: ALL ${passed.length} RAILS HELD${deep ? " (deep)" : ""}`);
  process.exit(0);
} else {
  console.log(`hardrails: ${violations.length} VIOLATION(S):`);
  for (const v of violations) console.log(`  ✗ ${v}`);
  process.exit(1);
}