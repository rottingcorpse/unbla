#!/usr/bin/env node
/**
 * unbla harness — BLA version tracker.
 *
 * Knows the LATEST published bla-agents version, compares it against the
 * version unbla is validated for (src/signatures.js VALIDATED_FOR), diffs the
 * BLA source marker surface (via sync-signatures.mjs) and the format matrix,
 * and writes a precise, machine-readable task list for a coding agent that
 * must update unbla for a new BLA release.
 *
 * Outputs:
 *   harness/bla-versions.json        — version state (latest / validated / last check)
 *   harness/bla-update-tasks.json    — machine-readable agent task list
 *   harness/bla-update-tasks.md      — human-readable mirror
 *
 * Usage: node harness/track-bla.mjs [--bla-src /path/to/bla-src] [--offline]
 * Exit:  0 = up to date (or advisory-only drift), 1 = behind a newer BLA
 *        release or marker drift found — action required.
 */
import { readFileSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { VALIDATED_FOR } from "../src/signatures.js";
import { formatCoverageGaps, genericMarkerSweep, loadMarkerReview } from "./coverage-matrix.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const argv = process.argv.slice(2);
const argIdx = argv.indexOf("--bla-src");
const blaSrc = resolve(
  argIdx > -1 ? argv[argIdx + 1] : process.env.BLA_SRC || join(repoRoot, "..", "bla-src"),
);
const offline = argv.includes("--offline");

const VERSIONS_PATH = join(here, "bla-versions.json");
const TASKS_JSON = join(here, "bla-update-tasks.json");
const TASKS_MD = join(here, "bla-update-tasks.md");

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function semverCompare(a, b) {
  const pa = String(a).split(".").map(Number);
  const pb = String(b).split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

function registryLatest() {
  if (offline) return { ok: false, reason: "--offline" };
  const r = spawnSync("npm", ["view", "bla-agents", "version"], { encoding: "utf8", timeout: 30_000 });
  const v = (r.stdout || "").trim();
  if (r.status !== 0 || !/^\d+\.\d+\.\d+/.test(v)) {
    return { ok: false, reason: (r.stderr || "").trim().split("\n")[0] || "npm view failed" };
  }
  return { ok: true, version: v.split("\n")[0] };
}

function loadVersions() {
  if (existsSync(VERSIONS_PATH)) {
    try { return JSON.parse(readFileSync(VERSIONS_PATH, "utf8")); } catch { /* fall through */ }
  }
  return { latestKnown: VALIDATED_FOR.blaVersion, registryChecked: false };
}

/** Run sync-signatures.mjs and parse its NEW/GONE marker lists. */
function markerDrift() {
  if (!existsSync(join(blaSrc, "src"))) {
    return { available: false, reason: `no BLA source at ${blaSrc}` };
  }
  const r = spawnSync(process.execPath, [join(here, "sync-signatures.mjs"), "--bla-src", blaSrc], {
    encoding: "utf8", timeout: 120_000,
  });
  const out = (r.stdout || "") + (r.stderr || "");
  const newM = [];
  const goneM = [];
  let section = null;
  for (const line of out.split("\n")) {
    if (/^NEW \(/.test(line)) { section = "new"; continue; }
    if (/^GONE \(/.test(line)) { section = "gone"; continue; }
    if (/^[A-Z]/.test(line) && line.trim()) section = null;
    const m = line.match(/^\s+([+-])\s+(\S+)/);
    if (m) {
      if (m[1] === "+" && section === "new") newM.push(m[2]);
      if (m[1] === "-" && section === "gone") goneM.push(m[2]);
    }
  }
  return { available: true, new: [...new Set(newM)], gone: [...new Set(goneM)] };
}

/** BLA's shipped format shields vs unbla's known format matrix. */
function formatDrift() {
  const fmtDir = join(blaSrc, "src", "shields", "formats");
  if (!existsSync(fmtDir)) return { available: false };
  const blaFormats = readdirSync(fmtDir).filter((f) => f.endsWith(".ts")).map((f) => f.replace(/\.ts$/, ""));
  // unbla dispatch matrix lives in src/strip.js + harness/hardrails.mjs
  const stripJs = readFileSync(join(repoRoot, "src", "strip.js"), "utf8");
  const hardrailsPath = join(here, "hardrails.mjs");
  const hardrails = existsSync(hardrailsPath) ? readFileSync(hardrailsPath, "utf8") : "";
  const unknown = blaFormats.filter((f) => !stripJs.includes(f) && !hardrails.includes(f));
  return { available: true, blaFormats, unknown };
}

function formatChanges(validated) {
  // Which BLA protection surfaces changed since the validated release tag?
  const tag = `bla-agents-${validated}`;
  const r = spawnSync(
    "git",
    ["-C", blaSrc, "diff", "--name-only", `${tag}..HEAD`, "--", "src/shields", "src/engine", "src/core"],
    { encoding: "utf8", timeout: 30_000 },
  );
  if (r.status !== 0) return null;
  const files = (r.stdout || "").split("\n").map((x) => x.trim()).filter(Boolean);
  const formats = [
    ...new Set(
      files
        .filter((f) => f.startsWith("src/shields/formats/"))
        .map((f) => f.replace(/^.*\/|\.ts$/g, "")),
    ),
  ].sort();
  return { files, formats };
}
// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const validated = VALIDATED_FOR.blaVersion;
const reg = registryLatest();
const prev = loadVersions();

let latest = prev.latestKnown || validated;
if (reg.ok) latest = semverCompare(reg.version, latest) > 0 ? reg.version : latest;

const behind = semverCompare(latest, validated) > 0;
const drift = markerDrift();
const fmt = formatDrift();
const changed = formatChanges(validated);

// Coverage nets (coverage-matrix.mjs): BLA's canonical ArtifactFormat union
// vs unbla's per-format coverage contract, and a generic sweep of marker-like
// literals in BLA's protection layer vs unbla's whole vocabulary. These catch
// what the fixed-pattern scanner cannot: genuinely NEW formats/shields and
// NEW marker vocabulary.
const fmtCov = formatCoverageGaps(blaSrc);
const sweep = await genericMarkerSweep(blaSrc);
const review = loadMarkerReview();
const unreviewedMarkers = sweep.available
  ? sweep.fresh.filter((c) => !review.reviewed.has(c.marker))
  : [];

const tasks = [];
if (behind) {
  tasks.push({
    id: "confirm-new-release",
    priority: 1,
    action: `BLA ${latest} is published but unbla is validated for ${validated}. Update a BLA checkout (git -C ${blaSrc} pull && npm ci && npm run build in bla-src) and re-validate.`,
  });
}
if (drift.available && drift.new.length) {
  tasks.push({
    id: "add-new-signatures",
    priority: 1,
    action: "Add signatures for NEW markers found in the BLA source (review each: decoy names, carrier markers, format markers, honey tables).",
    markers: drift.new,
    file: "src/signatures.js",
  });
}
if (drift.available && drift.gone.length) {
  tasks.push({
    id: "review-gone-signatures",
    priority: 2,
    action: "Review GONE markers (renamed/removed upstream). Prune or keep with a note — do not prune blindly.",
    markers: drift.gone,
    file: "src/signatures.js",
  });
}
if (fmt.available && fmt.unknown.length) {
  tasks.push({
    id: "cover-new-formats",
    priority: 1,
    action: "BLA ships format shields unbla does not know yet. Add dispatch + stripper (or an explicit binary report-only entry) and extend the hardrails format matrix.",
    formats: fmt.unknown,
    files: ["src/strip.js", "harness/hardrails.mjs"],
  });
}
if (fmtCov.available && fmtCov.unmapped.length) {
  tasks.push({
    id: "map-new-bla-formats",
    priority: 1,
    action: "BLA's ArtifactFormat union has formats unbla's coverage contract does not map. Add a stripper (or an honest report-only/passthrough/n-a entry) to UNBLA_FORMAT_COVERAGE in harness/coverage-matrix.mjs, plus dispatch + fixture + roundtrip family where strippable.",
    formats: fmtCov.unmapped,
    files: ["harness/coverage-matrix.mjs", "src/formats.js", "src/strip.js"],
  });
}
if (unreviewedMarkers.length) {
  tasks.push({
    id: "review-new-marker-candidates",
    priority: 1,
    action: "The generic marker sweep found marker-like literals in BLA's protection layer that unbla neither carries as signatures nor has reviewed. Review each against real BLA output: add signatures for stable embedded markers, or record the decision in harness/marker-review.json.",
    markers: unreviewedMarkers.map((c) => `${c.marker} [${c.label}] (${c.file})`),
    files: ["src/signatures.js", "harness/marker-review.json"],
  });
}
if (changed && changed.files.length) {
  tasks.push({
    id: "roundtrip-changed-formats",
    priority: 1,
    action: `BLA protection surfaces changed since ${validated}. Re-run the protect->unprotect round-trip gate on fresh authored originals (npm run roundtrip) and inspect the changed formats.`,
    ...(changed.formats.length ? { formats: changed.formats } : {}),
    files: changed.files.slice(0, 40),
    commands: ["npm run roundtrip"],
  });
}
tasks.push({
  id: "bump-validated-for",
  priority: 2,
  action: `After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (${latest}).`,
  file: "src/signatures.js",
});
tasks.push({
  id: "re-run-verification",
  priority: 1,
  action: "Full verification gate must pass before committing any BLA update.",
  commands: ["npm test", "npm run harness", "npm run roundtrip", "npm run hardrails -- --deep"],
});

const state = {
  latestKnown: latest,
  validatedFor: validated,
  behind,
  registryChecked: reg.ok,
  registryNote: reg.ok ? null : reg.reason,
  lastCheckedAt: new Date().toISOString(),
  markerDrift: drift.available ? { new: drift.new.length, gone: drift.gone.length } : null,
  formatDrift: fmt.available ? { unknown: fmt.unknown.length } : null,
  formatCoverage: fmtCov.available ? { formats: fmtCov.formats.length, unmapped: fmtCov.unmapped.length, stale: fmtCov.stale.length } : null,
  markerSweep: sweep.available ? { fresh: sweep.fresh.length, unreviewed: unreviewedMarkers.length } : null,
  formatChanges: changed ? { formats: changed.formats, files: changed.files.length } : null,
};
writeFileSync(VERSIONS_PATH, JSON.stringify(state, null, 2) + "\n");
writeFileSync(TASKS_JSON, JSON.stringify({ generatedAt: state.lastCheckedAt, ...state, tasks }, null, 2) + "\n");

const md = [
  "# BLA update task list",
  "",
  `Generated: ${state.lastCheckedAt}`,
  `- latest bla-agents: **${latest}**${reg.ok ? "" : ` (registry unreachable: ${reg.reason}; using last known)`}`,
  `- unbla validated for: **${validated}**`,
  `- behind: **${behind ? "YES — update required" : "no"}**`,
  `- marker drift: ${drift.available ? `${drift.new.length} new / ${drift.gone.length} gone` : "unavailable (no BLA source)"}`,
  `- format drift: ${fmt.available ? (fmt.unknown.length ? fmt.unknown.join(", ") : "none") : "unavailable"}`,
  `- format coverage: ${fmtCov.available ? (fmtCov.unmapped.length || fmtCov.stale.length ? `UNMAPPED: ${fmtCov.unmapped.join(", ")}${fmtCov.stale.length ? `; stale: ${fmtCov.stale.join(", ")}` : ""}` : `all ${fmtCov.formats.length} BLA formats mapped`) : "unavailable"}`,
  `- marker sweep: ${sweep.available ? (unreviewedMarkers.length ? `${unreviewedMarkers.length} UNREVIEWED candidate(s) of ${sweep.fresh.length} unknown` : `clean (${sweep.fresh.length} unknown, all reviewed)`) : "unavailable"}`,
  `- format changes since ${validated}: ${changed ? (changed.files.length ? (changed.formats.length ? changed.formats.join(", ") : `${changed.files.length} file(s)`) : "none") : "unavailable"}`,
  "",
  "## Tasks",
  "",
];
for (const t of tasks) {
  md.push(`### [P${t.priority}] ${t.id}`, "", t.action);
  if (t.markers) md.push("", "Markers:", "", ...t.markers.map((m) => `- \`${m}\``));
  if (t.formats) md.push("", "Formats:", "", ...t.formats.map((f) => `- \`${f}\``));
  if (t.commands) md.push("", "Commands:", "", ...t.commands.map((c) => `- \` ${c}\``));
  if (t.file) md.push("", `File: \`${t.file}\``);
  md.push("");
}
writeFileSync(TASKS_MD, md.join("\n"));

console.log(`latest bla-agents: ${latest}${reg.ok ? "" : ` (registry: ${reg.reason})`}`);
console.log(`validated for:     ${validated}${behind ? "  ← BEHIND" : ""}`);
console.log(`marker drift:      ${drift.available ? `${drift.new.length} new, ${drift.gone.length} gone` : "n/a"}`);
console.log(`format drift:      ${fmt.available ? (fmt.unknown.length ? fmt.unknown.join(", ") : "none") : "n/a"}`);
console.log(`format coverage:   ${fmtCov.available ? (fmtCov.unmapped.length ? `UNMAPPED: ${fmtCov.unmapped.join(", ")}` : `all ${fmtCov.formats.length} mapped`) : "n/a"}`);
console.log(`marker sweep:      ${sweep.available ? (unreviewedMarkers.length ? `${unreviewedMarkers.length} UNREVIEWED` : "clean") : "n/a"}`);
console.log(`format changes:    ${changed ? (changed.files.length ? (changed.formats.join(", ") || `${changed.files.length} file(s)`) : "none") : "n/a"}`);
console.log(`tasks:             ${tasks.length} (written to harness/bla-update-tasks.{json,md})`);

const requireAction = behind
  || (drift.available && (drift.new.length > 0 || drift.gone.length > 0))
  || (fmt.available && fmt.unknown.length > 0)
  || (fmtCov.available && (fmtCov.unmapped.length > 0 || fmtCov.stale.length > 0))
  || unreviewedMarkers.length > 0;
process.exit(requireAction ? 1 : 0);