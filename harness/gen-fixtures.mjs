#!/usr/bin/env node
/**
 * unbla harness — fixture generator.
 *
 * Regenerates harness/fixtures/ from a BLA source checkout. Every fixture is a
 * (clean/, hardened/) pair so the harness can verify detect → strip →
 * functional-equivalence end to end.
 *
 * Usage:
 *   node harness/gen-fixtures.mjs [--bla-src /path/to/bla-src]
 *
 * Requires BLA built (dist/cli.js). BLA source is located via --bla-src,
 * $BLA_SRC, or ../bla-src relative to this repo.
 */

import { mkdirSync, cpSync, rmSync, writeFileSync, existsSync, readdirSync, statSync, readFileSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { buildAsar } from "./asar-lib.mjs";
import { writeZipArchive } from "./zip-lib.mjs";
import { buildTestWasmWithXorMaskPack } from "../src/strippers/wasm.js";
import { findWeavablePython3 } from "./weavable-python.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const fixturesRoot = join(repoRoot, "harness", "fixtures");

// --- locate BLA ---
const argIdx = process.argv.indexOf("--bla-src");
const blaSrc = resolve(
  argIdx > -1 ? process.argv[argIdx + 1] :
  process.env.BLA_SRC ||
  join(repoRoot, "..", "bla-src"),
);
const blaCli = join(blaSrc, "dist", "cli.js");
if (!existsSync(blaCli)) {
  console.error(`error: BLA CLI not found at ${blaCli}. Build BLA first (npm install && npm run build) or pass --bla-src.`);
  process.exit(1);
}

function harden(dir, seed, destDir, extraArgs = []) {
  // BLA refuses backups/outputs inside the project dir — use a system temp
  // dir, then copy the hardened tree into the fixture.
  const out = mkdtempSync(join(tmpdir(), "unbla-harden-"));
  execFileSync(process.execPath, [blaCli, "harden", ".", "--intensity", "bankrupt", "--seed", seed, ...extraArgs, "--output", out], {
    cwd: dir,
    stdio: "pipe",
    env: { ...process.env, BLA_STATE_DIR: join(out, ".bla-state") },
  });
  try {
    rmSync(destDir, { recursive: true, force: true });
    cpSync(out, destDir, { recursive: true });
    // BLA internal artifacts are not part of the protected app — drop them.
    rmSync(join(destDir, ".bla-state"), { recursive: true, force: true });
    rmSync(join(destDir, "bla-harden-summary.json"), { force: true });
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
  return destDir;
}

function freshFixture(name) {
  const dir = join(fixturesRoot, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  return dir;
}

/** Locate a working zig (PATH first, then mise installs). Null when absent. */
function findZig() {
  try {
    execFileSync("zig", ["version"], { stdio: "pipe" });
    return "zig";
  } catch { /* not on PATH */ }
  try {
    const miseDir = join(homedir(), ".local", "share", "mise", "installs", "zig");
    if (!existsSync(miseDir)) return null;
    const versions = readdirSync(miseDir).sort().reverse();
    for (const v of versions) {
      const bin = join(miseDir, v, "bin", "zig");
      if (!existsSync(bin)) continue;
      try {
        execFileSync(bin, ["version"], { stdio: "pipe" });
        return bin;
      } catch { /* broken install, try next */ }
    }
  } catch { /* ignore */ }
  return null;
}

/** Locate a working dotnet SDK on PATH. Null when absent. */
function findDotnet() {
  try {
    execFileSync("dotnet", ["--version"], { stdio: "pipe" });
    return "dotnet";
  } catch { /* not on PATH */ }
  return null;
}
/** Locate a working python3 on PATH. Null when absent. */
function findPython3() {
  try {
    execFileSync("python3", ["--version"], { stdio: "pipe" });
    return "python3";
  } catch { /* not on PATH */ }
  return null;
}
/** Locate a working javac on PATH. Null when absent. */
function findJavac() {
  try {
    execFileSync("javac", ["-version"], { stdio: "pipe" });
    return "javac";
  } catch { /* not on PATH */ }
  return null;
}

console.log(`BLA source: ${blaSrc}`);
console.log(`Fixtures:   ${fixturesRoot}\n`);

// Fresh state dir per run so harden never reads stale registries.
const stateRoot = join(fixturesRoot, ".state");
rmSync(stateRoot, { recursive: true, force: true });

// ---------------------------------------------------------------------------
// 1. js-toyapp — small Node app with a pure function + license key derivation
// ---------------------------------------------------------------------------
{
  const name = "js-toyapp";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(join(clean, "dist"), { recursive: true });
  writeFileSync(join(clean, "package.json"), JSON.stringify({ name: "toyapp", version: "1.0.0", main: "dist/index.js", type: "commonjs" }, null, 2) + "\n");
  writeFileSync(join(clean, "dist", "app.js"), `'use strict';
function computePrice(base, taxRate) {
  return Math.round(base * (1 + taxRate) * 100) / 100;
}
function licenseKey(input) {
  let h = 0xcbf29ce484222325n;
  for (const ch of String(input)) {
    h ^= BigInt(ch.charCodeAt(0));
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h.toString(16).toUpperCase().padStart(16, "0");
}
module.exports = { computePrice, licenseKey };
`);
  writeFileSync(join(clean, "dist", "index.js"), `'use strict';
const { computePrice, licenseKey } = require("./app");
console.log("price: " + computePrice(825, 0.09).toFixed(2));
console.log("key: " + licenseKey("unbla-fixture-2026"));
`);
  // harden a copy
  const work = join(dir, ".work");
  cpSync(clean, work, { recursive: true });
  harden(work, "unbla-toyapp-seed-1", join(dir, "hardened"));
  // BLA emits only hardened files — the app manifest must be carried over so
  // the hardened tree stays runnable (module scope) on its own.
  cpSync(join(clean, "package.json"), join(dir, "hardened", "package.json"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 2. challenge-v6 / v7 / v9 — RE-HARDENED from the in-repo clean trees.
//
// The hardened side is produced by running `bla harden` (the BLA build under
// validation) on harness/challenge-clean/<v>, NOT copied from BLA's published
// challenge snapshots — those are frozen at older engine versions (v6 = 1.6.1,
// v7 = never re-hardened with 2.x, v9 = 3.0), so strip checks against them
// don't exercise the shape the current BLA actually emits. Each version keeps
// its published hardening recipe where one exists:
//   v6 — BLA's teaching fixture: the lane-independent gate is deliberate, so
//        harden's default refusal is overridden (as BLA's own crackme build
//        does) and the mix/seal WASM ABI exports are preserved.
//   v7 — no published recipe (snapshot era); plain bankrupt intensity.
//   v9 — Sovereign: the published 3.0 playbook recipe
//        (--weave-decoys --self-seal --sidecar-entangle).
// BLA's --output is a PARTIAL mirror (hardened files only), so unhardened
// support files (e.g. v7's data/catalog.json) are overlaid from the clean
// tree — the fixture app must run as a whole.
// The clean trees double as the no-false-positive detect baseline; they are
// faithful reconstructions in the same formats (v6 from BLA's public template
// + demo secrets), vendored under harness/challenge-clean/ so fixture
// consumption stays bla-src-free.
// ---------------------------------------------------------------------------
const challengeRecipes = {
  v6: ["--allow-lane-independent", "--wasm-preserve-exports", "mix,seal"],
  v7: [],
  v9: ["--weave-decoys", "--self-seal", "--sidecar-entangle"],
};
for (const v of ["v6", "v7", "v9"]) {
  const cleanSrc = join(repoRoot, "harness", "challenge-clean", v);
  if (!existsSync(cleanSrc)) {
    console.log(`- ${v}: no clean reconstruction under harness/challenge-clean/, skipped`);
    continue;
  }
  const name = `challenge-${v}`;
  const dir = freshFixture(name);
  cpSync(cleanSrc, join(dir, "clean"), { recursive: true });
  // Stage the clean tree so BLA can never write state into the in-repo copy.
  const work = mkdtempSync(join(tmpdir(), "unbla-challenge-"));
  const app = join(work, "app");
  cpSync(cleanSrc, app, { recursive: true });
  harden(app, `unbla-challenge-${v}-seed-1`, join(dir, "hardened"), challengeRecipes[v]);
  rmSync(work, { recursive: true, force: true });
  // Overlay unhardened support files the partial mirror omits.
  const overlayMissing = (src, dest) => {
    for (const e of readdirSync(src)) {
      if (e.startsWith(".")) continue;
      const s = join(src, e);
      const d = join(dest, e);
      if (statSync(s).isDirectory()) {
        mkdirSync(d, { recursive: true });
        overlayMissing(s, d);
      } else if (!existsSync(d)) {
        cpSync(s, d);
      }
    }
  };
  overlayMissing(cleanSrc, join(dir, "hardened"));
  console.log(`✓ ${name} (re-hardened from harness/challenge-clean/${v})`);
}

// ---------------------------------------------------------------------------
// 3. sqlite — database with a real table; BLA adds honey tables + trap columns
// ---------------------------------------------------------------------------
{
  const name = "sqlite-products";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(join(clean, "data.sqlite"));
  db.exec("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)");
  db.exec("INSERT INTO products VALUES (1, 'widget', 899.55), (2, 'gadget', 12.25), (3, 'doohickey', 0.5)");
  db.close();
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  cpSync(join(clean, "data.sqlite"), join(work, "data.sqlite"));
  mkdirSync(join(dir, "hardened"), { recursive: true });
  harden(work, "unbla-sqlite-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 4. safetensors — model file with one tensor; BLA grafts decoy metadata
// ---------------------------------------------------------------------------
{
  const name = "safetensors-model";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const data = Buffer.alloc(64);
  for (let i = 0; i < 16; i++) data.writeFloatLE(i * 1.5, i * 4);
  const header = { weight: { dtype: "F32", shape: [4, 4], data_offsets: [0, 64] }, __metadata__: { format: "pt" } };
  const hj = Buffer.from(JSON.stringify(header), "utf8");
  const sb = Buffer.alloc(8);
  sb.writeBigUInt64LE(BigInt(hj.length));
  writeFileSync(join(clean, "model.safetensors"), Buffer.concat([sb, hj, data]));
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  cpSync(join(clean, "model.safetensors"), join(work, "model.safetensors"));
  mkdirSync(join(dir, "hardened"), { recursive: true });
  harden(work, "unbla-model-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 5. native-elf — compiled binaries; BLA appends an EOF trailer (executable)
//    or injects a mapped .enclave PT_LOAD + section (shared library, no
//    PT_INTERP). Both paths must strip back to the clean bytes.
// ---------------------------------------------------------------------------
{
  const name = "native-elf";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const cFile = join(dir, "probe.c");
  writeFileSync(cFile, 'int main(void){return 42;}\n');
  const libFile = join(dir, "libprobe.c");
  writeFileSync(libFile, 'int probe42(void){return 42;}\n');
  try {
    execFileSync("gcc", ["-o", join(clean, "probe-bin"), cFile], { stdio: "pipe" });
    execFileSync("gcc", ["-shared", "-fPIC", "-o", join(clean, "libprobe.so"), libFile], { stdio: "pipe" });
    rmSync(cFile);
    rmSync(libFile);
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "probe-bin"), join(work, "probe-bin"));
    cpSync(join(clean, "libprobe.so"), join(work, "libprobe.so"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-elf-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: gcc unavailable (${e.message.slice(0, 60)}), skipped`);
    rmSync(join(dir, "probe.c"), { force: true });
    rmSync(join(dir, "libprobe.c"), { force: true });
  }
}

// ---------------------------------------------------------------------------
// 5c. android-dex — Android DEX container; BLA's mobile-game shield appends
//     a decoy trailer (strictly additive: body byte-exact, file_size and
//     checksums rewritten). The trailer must strip back to the clean bytes.
//
//     The clean fixture is a minimal-but-real DEX built to the container
//     layout verified against a real toolchain classes.dex and BLA's own
//     parser (dex-layout.ts): 112-byte header, map_off@52, u32 map count +
//     12-byte map entries, map_list as the last structure ending at EOF,
//     checksums in BLA's recompute order (sha1 over bytes[32:], then adler32
//     over bytes[12:]).
// ---------------------------------------------------------------------------
function dexAdler32(bytes) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

function buildCleanDex() {
  const HEADER = 112;
  // Small non-zero data blob after the header (realistic content; keeps
  // trailer-boundary scans unambiguous against NUL runs).
  const data = Buffer.alloc(64, 0x41); // 'A' filler — stands in for a data section
  const dataOff = HEADER;
  const mapOff = dataOff + data.length;
  // Map entries: header_item + map_list (mirrors a real container's first
  // and last entries; MAP_LIST = 0x1000 per BLA's DEX_MAP_TYPE).
  const entries = [
    { type: 0x0000, size: 1, off: 0 },
    { type: 0x1000, size: 1, off: mapOff },
  ];
  const mapBytes = Buffer.alloc(4 + entries.length * 12);
  mapBytes.writeUInt32LE(entries.length, 0);
  entries.forEach((e, i) => {
    const at = 4 + i * 12;
    mapBytes.writeUInt16LE(e.type, at);
    mapBytes.writeUInt32LE(e.size, at + 4);
    mapBytes.writeUInt32LE(e.off, at + 8);
  });
  const total = mapOff + mapBytes.length;
  const b = Buffer.alloc(total);
  Buffer.from("dex\n039\0", "latin1").copy(b, 0);
  b.writeUInt32LE(total, 32); // file_size
  b.writeUInt32LE(HEADER, 36); // header_size
  b.writeUInt32LE(0x12345678, 40); // endian_tag
  b.writeUInt32LE(mapOff, 52); // map_off
  b.writeUInt32LE(data.length, 104); // data_size
  b.writeUInt32LE(dataOff, 108); // data_off
  data.copy(b, dataOff);
  mapBytes.copy(b, mapOff);
  // Checksums last, in BLA's recomputeDexChecksums order: sha1 first, then
  // adler32 over the final bytes[12:] (signature included).
  const sha1 = createHash("sha1").update(b.subarray(32)).digest();
  sha1.copy(b, 12);
  b.writeUInt32LE(dexAdler32(b.subarray(12)), 8);
  return b;
}

{
  const name = "android-dex";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  writeFileSync(join(clean, "classes.dex"), buildCleanDex());
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  cpSync(join(clean, "classes.dex"), join(work, "classes.dex"));
  harden(work, "unbla-dex-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 5a-il2cpp. Unity IL2CPP global-metadata.dat — BLA's mobile-game shield
//     appends a decoy trailer (strictly additive: the container is copied
//     through byte-exact, no header field rewritten). The body carries NUL
//     runs so the fixture proves trailer boundaries come from decoy-frame
//     validation, not from the first NUL byte.
// ---------------------------------------------------------------------------
{
  const name = "il2cpp-probe";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const hdr = Buffer.alloc(256);
  hdr.writeUInt32LE(0xfab11baf, 0); // Unity IL2CPP metadata magic
  hdr.writeUInt32LE(29, 4); // metadata version v29; section pairs stay zeroed
  const body = Buffer.concat([
    Buffer.from("unbla-il2cpp-probe-stringpool\0", "utf8"),
    Buffer.alloc(64, 0), // NUL run — trailer must not bind here
    Buffer.from("class-table-fake-entry\0", "utf8"),
    Buffer.alloc(128, 0x5a),
  ]);
  writeFileSync(join(clean, "global-metadata.dat"), Buffer.concat([hdr, body]));
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  cpSync(join(clean, "global-metadata.dat"), join(work, "global-metadata.dat"));
  harden(work, "unbla-il2cpp-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 5b. native-pe — Windows PE executable (zig cc); BLA appends a mapped
//     `.enclave` section into the zero header padding at EOF.
// ---------------------------------------------------------------------------
{
  const name = "native-pe";
  const zig = findZig();
  if (!zig) {
    console.log(`- ${name}: zig unavailable, skipped`);
  } else {
    const dir = freshFixture(name);
    const clean = join(dir, "clean");
    mkdirSync(clean, { recursive: true });
    const cFile = join(dir, "probe.c");
    writeFileSync(cFile, 'int main(void){return 42;}\n');
    try {
      execFileSync(zig, ["cc", "-target", "x86_64-windows-gnu", "-o", join(clean, "probe.exe"), cFile], { stdio: "pipe" });
      rmSync(join(clean, "probe.pdb"), { force: true }); // zig debug info, not part of the fixture
      rmSync(cFile);
      const work = join(dir, ".work");
      mkdirSync(work, { recursive: true });
      cpSync(join(clean, "probe.exe"), join(work, "probe.exe"));
      mkdirSync(join(dir, "hardened"), { recursive: true });
      harden(work, "unbla-pe-seed-1", join(dir, "hardened"));
      rmSync(work, { recursive: true, force: true });
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: zig build failed (${e.message.slice(0, 60)}), skipped`);
      rmSync(join(dir, "probe.c"), { force: true });
    }
  }
}

// ---------------------------------------------------------------------------
// 5c. native-macho — macOS Mach-O executable (zig cc); BLA appends an EOF
//     trailer (no mapped injection for Mach-O).
// ---------------------------------------------------------------------------
{
  const name = "native-macho";
  const zig = findZig();
  if (!zig) {
    console.log(`- ${name}: zig unavailable, skipped`);
  } else {
    const dir = freshFixture(name);
    const clean = join(dir, "clean");
    mkdirSync(clean, { recursive: true });
    const cFile = join(dir, "probe.c");
    writeFileSync(cFile, 'int main(void){return 42;}\n');
    try {
      execFileSync(zig, ["cc", "-target", "x86_64-macos-none", "-o", join(clean, "probe-macho"), cFile], { stdio: "pipe" });
      rmSync(cFile);
      const work = join(dir, ".work");
      mkdirSync(work, { recursive: true });
      cpSync(join(clean, "probe-macho"), join(work, "probe-macho"));
      mkdirSync(join(dir, "hardened"), { recursive: true });
      harden(work, "unbla-macho-seed-1", join(dir, "hardened"));
      rmSync(work, { recursive: true, force: true });
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: zig build failed (${e.message.slice(0, 60)}), skipped`);
      rmSync(join(dir, "probe.c"), { force: true });
    }
  }
}

// ---------------------------------------------------------------------------
// 6. beam-calc — compiled Erlang module; BLA appends decoy IFF chunks and
//    canary atoms (purely additive: Code/ExpT/ImpT stay byte-exact)
// ---------------------------------------------------------------------------
{
  const name = "beam-calc";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const erlFile = join(dir, "calc.erl");
  writeFileSync(erlFile, [
    "-module(calc).",
    "-export([add/2, mul/2]).",
    "add(A, B) -> A + B.",
    "mul(A, B) -> A * B.",
    "",
  ].join("\n"));
  try {
    execFileSync("erlc", ["-o", clean, erlFile], { stdio: "pipe" });
    rmSync(erlFile);
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "calc.beam"), join(work, "calc.beam"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-beam-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: erlc unavailable (${e.message.slice(0, 60)}), skipped`);
    rmSync(erlFile, { force: true });
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 7. plist-entitlements — XML + binary property lists; BLA grafts decoy
//    BLA* keys (and, on newer builds, a seed-derived namespace family)
// ---------------------------------------------------------------------------
{
  const name = "plist-entitlements";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  writeFileSync(
    join(clean, "Info.plist"),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      "<dict>",
      "  <key>CFBundleIdentifier</key>",
      "  <string>com.example.calc</string>",
      "  <key>CFBundleName</key>",
      "  <string>Calc</string>",
      "  <key>LSMinimumSystemVersion</key>",
      "  <string>13.0</string>",
      "  <key>NSHighResolutionCapable</key>",
      "  <true/>",
      "</dict>",
      "</plist>",
      "",
    ].join("\n"),
  );
  // Binary counterpart: same content as bplist00, so the runner's plistlib
  // equivalence check exercises the binary re-serialization path too.
  const binScript = [
    "import plistlib, sys",
    "d = {",
    "    'CFBundleIdentifier': 'com.example.calc',",
    "    'CFBundleName': 'Calc',",
    "    'LSMinimumSystemVersion': '13.0',",
    "    'NSHighResolutionCapable': True,",
    "}",
    "with open(sys.argv[1], 'wb') as f:",
    "    plistlib.dump(d, f, fmt=plistlib.FMT_BINARY)",
  ].join("\n");
  execFileSync("python3", ["-c", binScript, join(clean, "probe-binary.plist")]);
  try {
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "Info.plist"), join(work, "Info.plist"));
    cpSync(join(clean, "probe-binary.plist"), join(work, "probe-binary.plist"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-plist-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: BLA harden failed (${e.message.slice(0, 60)}), skipped`);
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 8. asar-app — Electron archive; BLA adds decoy entries + weaves JS decoys
// ---------------------------------------------------------------------------
{
  const name = "asar-app";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  try {
    const archive = buildAsar({
      "main.js": 'console.log("asar-hello", 6 * 7);\n',
      "package.json": '{"name":"calc-app","version":"1.0.0","main":"main.js"}\n',
    });
    writeFileSync(join(clean, "app.asar"), archive);
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "app.asar"), join(work, "app.asar"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-asar-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: asar build/harden failed (${e.message.slice(0, 60)}), skipped`);
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 9. evm-vault — Solidity runtime bytecode; BLA appends a canary CBOR trailer
// ---------------------------------------------------------------------------
{
  const name = "evm-vault";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  try {
    const require = createRequire(import.meta.url);
    const solc = require("solc");
    const out = JSON.parse(
      solc.compile(
        JSON.stringify({
          language: "Solidity",
          sources: {
            "Vault.sol": {
              content: "contract Vault { function ping() external pure returns (uint256) { return 42; } }\n",
            },
          },
          settings: {
            optimizer: { enabled: true },
            outputSelection: { "*": { "*": ["evm", "bytecode", "deployedBytecode"] } },
          },
        }),
      ),
    );
    const err = (out.errors || []).find((x) => x.severity === "error");
    if (err) throw new Error(err.formattedMessage.slice(0, 80));
    const c = out.contracts["Vault.sol"].Vault;
    const obj = c.evm.deployedBytecode.object;
    const hex = obj.startsWith("0x") ? obj.slice(2) : obj;
    writeFileSync(join(clean, "vault.evm"), Buffer.from(hex, "hex"));
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "vault.evm"), join(work, "vault.evm"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-evm-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: solc/harden failed (${e.message.slice(0, 60)}), skipped`);
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 10. ptx-kernels — NVIDIA PTX text; BLA appends tarpit kernels + DIAG comments
// ---------------------------------------------------------------------------
{
  const name = "ptx-kernels";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const ptx = [
    "//",
    "// unbla fixture — vector add kernel",
    "//",
    ".version 8.0",
    ".target sm_75",
    ".address_size 64",
    "",
    ".visible .entry vec_add(",
    "\t.param .u64 param_a,",
    "\t.param .u64 param_b,",
    "\t.param .u64 param_c",
    ")",
    "{",
    "\t.reg .u64 %rd<7>;",
    "",
    "\tld.param.u64 \t%rd1, [param_a];",
    "\tld.param.u64 \t%rd2, [param_b];",
    "\tld.param.u64 \t%rd3, [param_c];",
    "\tld.global.u64 \t%rd4, [%rd1];",
    "\tld.global.u64 \t%rd5, [%rd2];",
    "\tadd.u64 \t   %rd6, %rd4, %rd5;",
    "\tst.global.u64 \t[%rd3], %rd6;",
    "\tret;",
    "}",
    "",
  ].join("\n");
  try {
    writeFileSync(join(clean, "kernels.ptx"), ptx);
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "kernels.ptx"), join(work, "kernels.ptx"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-ptx-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: ptx harden failed (${e.message.slice(0, 60)}), skipped`);
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// 13. wasm-weave — minimal WASM module at project root. BLA's wasm shield
//     renames the export, floods ~250 decoy export aliases (bankrupt pads each
//     name to ~12 KB) and grafts BLA custom sections.
// ---------------------------------------------------------------------------
{
  const name = "wasm-weave";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  // (module (func (export "ping") (result i32) (i32.const 42)))
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x03, 0x02, 0x01, 0x00, // func[0]: type 0
    0x07, 0x08, 0x01, 0x04, 0x70, 0x69, 0x6e, 0x67, 0x00, 0x00, // export "ping" func 0
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // code: i32.const 42; end
  ]);
  writeFileSync(join(clean, "core.wasm"), wasm);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "core.wasm"), wasm);
  harden(work, "unbla-wasm-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}
// ---------------------------------------------------------------------------
// 14. gguf-weave — minimal valid GGUF v3 (one F32 tensor) at project root.
//     BLA's model shield grafts decoy KVs (enclave.*/bla.*, BLA-MODEL-SHIELD
//     description) and rewrites the header around the tensor data.
// ---------------------------------------------------------------------------
{
  const name = "gguf-weave";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const i64 = (v) => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v)); return b; };
  const kvStr = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(8), u64(v.length), Buffer.from(v)]);
  const kvU32 = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(4), u32(v)]);
  const kvs = Buffer.concat([
    kvStr("general.name", "unbla-fixture"),
    kvStr("general.architecture", "llama"),
    kvU32("general.alignment", 32),
  ]);
  const tname = Buffer.from("token_embd");
  // tensor info: name, nDims(u32)=2, dims(u64 each, BLA's gguf-layout
  // convention) = [2,2], type(u32)=0 (F32), offset(i64)=0
  const tinfo = Buffer.concat([u64(tname.length), tname, u32(2), u64(2), u64(2), u32(0), i64(0)]);
  const head = Buffer.concat([Buffer.from("GGUF"), u32(3), u64(1), u64(3), kvs, tinfo]);
  const pad = (32 - (head.length % 32)) % 32;
  const data = Buffer.alloc(16);
  data.writeFloatLE(1.0, 0); data.writeFloatLE(2.0, 4);
  data.writeFloatLE(3.0, 8); data.writeFloatLE(4.0, 12);
  const gguf = Buffer.concat([head, Buffer.alloc(pad), data]);
  writeFileSync(join(clean, "model.gguf"), gguf);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "model.gguf"), gguf);
  harden(work, "unbla-gguf-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}
// ---------------------------------------------------------------------------
// 15. python-weave — runnable license-policy probe at project root. BLA weaves
//     decoy manifests + in-body decoy lines into .py sources.
// ---------------------------------------------------------------------------
{
  const name = "python-weave";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const py = `#!/usr/bin/env python3
"""unbla fixture — license policy probe."""
import sys


def policy_ok(key):
    if not key or not key.isprintable():
        return False
    return len(key) == 8


def main():
    if len(sys.argv) != 2:
        print("usage: policy.py <key>")
        return 2
    print("ok" if policy_ok(sys.argv[1]) else "denied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
`;
  writeFileSync(join(clean, "policy.py"), py);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "policy.py"), py);
  harden(work, "unbla-py-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}
// ---------------------------------------------------------------------------
// 16. sourcemap-weave — app.js with a real app.map. BLA replaces the whole
//     .map file with a honey source map and appends an inline honey data-URI
//     directive to the .js.
// ---------------------------------------------------------------------------
{
  const name = "sourcemap-weave";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  writeFileSync(join(clean, "app.js"), `'use strict';
function greet(name) {
  return "hello " + name;
}
console.log(greet("unbla"));
`);
  writeFileSync(join(clean, "app.map"), JSON.stringify({
    version: 3, file: "app.js", sourceRoot: "", sources: ["app.ts"], names: [], mappings: "AAAA;ACCA",
  }) + "\n");
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  cpSync(clean, work, { recursive: true });
  harden(work, "unbla-map-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}
// ---------------------------------------------------------------------------
// 17. uf2-firmware — synthetic valid UF2 container (6 main-flash blocks).
//     BLA appends NOT_MAIN_FLASH decoy blocks carrying [BLA-UF2-SHIELD];
//     original blocks are preserved byte-exact, so the strip must restore the
//     clean image byte-for-byte.
// ---------------------------------------------------------------------------
{
  const name = "uf2-firmware";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const uf2 = buildUf2Fixture(6);
  writeFileSync(join(clean, "firmware.uf2"), uf2);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "firmware.uf2"), uf2);
  harden(work, "unbla-uf2-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}
// ---------------------------------------------------------------------------
// 18. pcap-capture — synthetic classic libpcap capture (3 Ethernet records:
//     HTTP-like, DNS query, ack). BLA appends marker-carrying decoy packets
//     (bankrupt intensity also adds answer floods); original records are
//     preserved byte-exact, so the strip must restore the clean capture
//     byte-for-byte.
// ---------------------------------------------------------------------------
{
  const name = "pcap-capture";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const pcap = buildPcapFixture();
  writeFileSync(join(clean, "probe.pcap"), pcap);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "probe.pcap"), pcap);
  harden(work, "unbla-pcap-seed-1", join(dir, "hardened"));
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 19. wasm-xor-mask — minimal WASM whose data segment carries a BLA-lint-shaped
//     XOR-mask entitlement pack (masked blob || adjacent plaintext mask). BLA
//     harden refuses this shape at bankrupt unless
//     --allow-wasm-xor-mask-sidecar; the wasm shield is additive, so the pack
//     survives hardening untouched. Tier 4: unbla recovers the pack keylessly
//     on strip (data section left byte-exact).
// ---------------------------------------------------------------------------
{
  const name = "wasm-xor-mask";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const { bytes } = buildTestWasmWithXorMaskPack({});
  writeFileSync(join(clean, "core.wasm"), bytes);
  const work = join(dir, ".work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "core.wasm"), bytes);
  harden(work, "unbla-wasm-xor-mask-seed", join(dir, "hardened"), ["--allow-wasm-xor-mask-sidecar"]);
  rmSync(work, { recursive: true, force: true });
  console.log(`✓ ${name}`);
}

// ---------------------------------------------------------------------------
// 20. dotnet-managed — a real managed console assembly (dotnet build) run
//     through BLA's dotnet-managed shield. protectDotnetManagedBuffer appends
//     a NUL-separated metadata section (16 decoy P/Invoke imports, REA charge
//     lines, the representation cap, canary/diagnostic records) AFTER the
//     assembly — purely additive, no IL rewrite. BLA's detector routes the
//     .dll automatically (no extra harden flags); unbla truncates the section
//     byte-exactly back to the original assembly.
// ---------------------------------------------------------------------------
{
  const name = "dotnet-managed";
  const dir = freshFixture(name);
  const dotnet = findDotnet();
  if (!dotnet) {
    console.log(`- ${name}: dotnet SDK unavailable, skipped`);
  } else {
    const work = join(dir, ".work", "app"); // project dir MUST be named "app":
    // dotnet names the assembly after the directory (app.dll, not .work.dll)
    const work2 = join(dir, ".work2");
    try {
      mkdirSync(work, { recursive: true });
      execFileSync(dotnet, ["new", "console", "-o", ".", "--force"], { cwd: work, stdio: "pipe" });
      execFileSync(dotnet, ["build", "-c", "Release"], { cwd: work, stdio: "pipe" });
      let dll = null;
      for (const tfm of readdirSync(join(work, "bin", "Release"))) {
        const p = join(work, "bin", "Release", tfm, "app.dll");
        if (existsSync(p)) { dll = p; break; }
      }
      if (!dll) throw new Error("no built app.dll under bin/Release");
      const clean = join(dir, "clean");
      mkdirSync(clean, { recursive: true });
      cpSync(dll, join(clean, "app.dll"));
      mkdirSync(work2, { recursive: true });
      cpSync(dll, join(work2, "app.dll"));
      harden(work2, "unbla-dotnet-managed-seed", join(dir, "hardened"));
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: dotnet build failed (${e.message.slice(0, 60)}), skipped`);
    } finally {
      rmSync(join(dir, ".work"), { recursive: true, force: true });
      rmSync(work2, { recursive: true, force: true });
    }
  }
}
// ---------------------------------------------------------------------------
// 21. pyc-probe — a real CPython .pyc compiled from an authored source. BLA's
//     python shield appends a marshal decoy trailer after the root code object
//     (root written back byte-for-byte); truncation recovers it exactly. The
//     runner executes the probe so the hardened⇒stripped functional guardrail
//     is exercised here too.
// ---------------------------------------------------------------------------
{
  const name = "pyc-probe";
  const dir = freshFixture(name);
  const python = findPython3();
  if (!python) {
    console.log(`- ${name}: python3 unavailable, skipped`);
  } else {
    const work = join(dir, ".work");
    try {
      mkdirSync(work, { recursive: true });
      const src = join(work, "probe.py");
      writeFileSync(
        src,
        `"""unbla fixture — deterministic bytecode probe."""\n` +
        `def compute(x):\n    t = 0\n    for i in range(x):\n        t += i * 2\n    return t\n` +
        `class Widget:\n    def __init__(self, n):\n        self.n = n\n` +
        `    def greet(self):\n        return "hello " + self.n\n` +
        `print(compute(5), Widget("world").greet())\n`,
      );
      const pyc = join(work, "probe.pyc");
      execFileSync(
        python,
        ["-c", `import py_compile; py_compile.compile(${JSON.stringify(src)}, cfile=${JSON.stringify(pyc)}, doraise=True)`],
        { stdio: "pipe" },
      );
      rmSync(src); // the tree holds only the bytecode artifact BLA protects
      const clean = join(dir, "clean");
      mkdirSync(clean, { recursive: true });
      cpSync(pyc, join(clean, "probe.pyc"));
      harden(work, "unbla-pyc-probe-seed", join(dir, "hardened"));
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: pyc compile failed (${e.message.slice(0, 60)}), skipped`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}
// ---------------------------------------------------------------------------
// 22. pyc-weave-probe — a real CPython .pyc compiled with a WEAVABLE CPython
//     (3.11/3.12) from an authored source whose constants are shared across
//     functions, then hardened with BLA's opt-in `--weave-decoys`. BLA splices
//     decoy `return None` CODE objects into every code object's co_consts and
//     reconstructs the shared tuples (one inline-registered owner + backward
//     TYPE_REF holders, with every non-singleton element promoted). The pyc-weave
//     stripper reverses this byte-exactly. The runner executes the probe with the
//     same weavable interpreter so the hardened⇒stripped functional guardrail is
//     exercised. Skipped when no weavable CPython is present (the structural
//     reversal stays covered by unit tests + the self-contained verifier).
// ---------------------------------------------------------------------------
{
  const name = "pyc-weave-probe";
  const dir = freshFixture(name);
  const py = findWeavablePython3();
  if (!py) {
    console.log(`- ${name}: no weavable CPython (3.11/3.12) available, skipped`);
  } else {
    const work = join(dir, ".work");
    try {
      mkdirSync(work, { recursive: true });
      const src = join(work, "probe.py");
      writeFileSync(
        src,
        `"""unbla fixture — deterministic bytecode probe with shared constants."""\n` +
        `def label():\n    return "unbla-weave-probe"\n` +
        `def ratio():\n    return 2.5\n` +
        `def coords():\n    return (7, 11)\n` +
        `def compute(x):\n    t = 0\n    for i in range(x):\n        t += i * 2\n    return t\n` +
        `def same_label():\n    return "unbla-weave-probe"\n` +
        `def same_ratio():\n    return 2.5\n` +
        `def same_coords():\n    return (7, 11)\n` +
        `if __name__ == "__main__":\n` +
        `    print(label(), same_label(), ratio(), same_ratio(), coords(), same_coords(), compute(5))\n`,
      );
      const pyc = join(work, "probe.pyc");
      execFileSync(
        py,
        ["-c", `import py_compile; py_compile.compile(${JSON.stringify(src)}, cfile=${JSON.stringify(pyc)}, doraise=True)`],
        { stdio: "pipe" },
      );
      rmSync(src); // the tree holds only the bytecode artifact BLA protects
      const clean = join(dir, "clean");
      mkdirSync(clean, { recursive: true });
      cpSync(pyc, join(clean, "probe.pyc"));
      harden(work, "unbla-pyc-weave-probe-seed", join(dir, "hardened"), ["--weave-decoys"]);
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: pyc weave fixture failed (${e.message.slice(0, 60)}), skipped`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}
// ---------------------------------------------------------------------------
// 23. jvm-probe — a real .class compiled from an authored source with a nested
//     helper (two class files). BLA's JVM shield appends decoy CONSTANT_Utf8
//     entries after the original constant pool plus a trailing
//     BlaEnclaveDelegation class attribute; removal restores the class bytes.
//     The runner executes the probe so the functional guardrail is exercised.
// ---------------------------------------------------------------------------
{
  const name = "jvm-probe";
  const dir = freshFixture(name);
  const javac = findJavac();
  if (!javac) {
    console.log(`- ${name}: javac unavailable, skipped`);
  } else {
    const work = join(dir, ".work");
    try {
      mkdirSync(work, { recursive: true });
      const src = join(work, "RtMain.java");
      writeFileSync(
        src,
        `public class RtMain {\n` +
        `    static class Helper {\n        String tag() { return "sub"; }\n    }\n` +
        `    public static void main(String[] args) {\n` +
        `        int t = 0;\n        for (int i = 0; i < 5; i++) t += i * 2;\n` +
        `        System.out.println("rt " + t + " " + new Helper().tag());\n    }\n}\n`,
      );
      execFileSync(javac, [src], { cwd: work, stdio: "pipe" });
      rmSync(src); // the tree holds only the .class artifacts
      const clean = join(dir, "clean");
      mkdirSync(clean, { recursive: true });
      for (const f of readdirSync(work)) {
        if (f.endsWith(".class")) cpSync(join(work, f), join(clean, f));
      }
      harden(work, "unbla-jvm-probe-seed", join(dir, "hardened"));
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: javac compile failed (${e.message.slice(0, 60)}), skipped`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}

// ---------------------------------------------------------------------------
// 24. archive-shield — a canonical ZIP + an APK-shaped ZIP, each carrying a
//     real .dex member. BLA's archive shield appends decoy entries (attestation
//     manifest, canary tokens, shadow stubs; unsigned APKs additionally get R8
//     mapping decoys, a decoy AndroidManifest pair, a planted JNI .so, and a
//     standalone classesN.dex carrying the BLA-DEX-XREF-V1 marker) and hardens
//     .dex members by appending a decoy trailer outside the declared data
//     region. The archive stripper excises the decoys, reverses the member
//     trailer, and re-serializes canonically (semantic recovery — BLA rebuilds
//     the archive, so decoded-entry equality is the contract). The runner
//     extracts each archive and runs its entry script, so the hardened⇒stripped
//     functional guardrail is exercised here too.
// ---------------------------------------------------------------------------
{
  const name = "archive-shield";
  const dir = freshFixture(name);
  const dexSrc = join(fixturesRoot, "android-dex", "clean", "classes.dex");
  if (!existsSync(dexSrc)) {
    console.log(`- ${name}: android-dex fixture missing (classes.dex member), skipped`);
  } else {
    const work = join(dir, ".work");
    try {
      mkdirSync(work, { recursive: true });
      const dex = readFileSync(dexSrc);
      // Minimal valid IL2CPP global-metadata.dat container (magic 0xFAB11BAF,
      // v29 layout, zeroed section pairs — BLA admits it and appends its
      // Tarpit-literal trailer; the stripper truncates back).
      const il2cpp = Buffer.alloc(256);
      il2cpp.writeUInt32LE(0xfab11baf, 0);
      il2cpp.writeUInt32LE(29, 4); // metadata version v29
      writeFileSync(
        join(work, "probe.zip"),
        writeZipArchive([
          { name: "main.js", data: Buffer.from('console.log("zip-probe-ok");\n', "utf8"), method: 8 },
          { name: "config/settings.json", data: Buffer.from(JSON.stringify({ probe: "archive-shield", level: 7 }), "utf8"), method: 8 },
          { name: "classes.dex", data: dex, method: 8 },
          { name: "global-metadata.dat", data: il2cpp, method: 8 },
        ]),
      );
      writeFileSync(
        join(work, "probe.apk"),
        writeZipArchive([
          { name: "AndroidManifest.xml", data: Buffer.from('<?xml version="1.0" encoding="utf-8"?>\n<manifest package="com.unbla.probe"/>\n', "utf8"), method: 8 },
          { name: "main.js", data: Buffer.from('console.log("apk-probe-ok");\n', "utf8"), method: 8 },
          { name: "classes.dex", data: dex, method: 8 },
          { name: "global-metadata.dat", data: il2cpp, method: 8 },
        ]),
      );
      const clean = join(dir, "clean");
      mkdirSync(clean, { recursive: true });
      cpSync(join(work, "probe.zip"), join(clean, "probe.zip"));
      cpSync(join(work, "probe.apk"), join(clean, "probe.apk"));
      harden(work, "unbla-archive-shield-seed", join(dir, "hardened"));
      console.log(`✓ ${name}`);
    } catch (e) {
      console.log(`- ${name}: archive fixture failed (${e.message.slice(0, 60)}), skipped`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}

// --- synthetic container builders (shared by the two fixtures above) ---

/** A valid UF2 image: `nBlocks` main-flash blocks, RP2040 family id. */
function buildUf2Fixture(nBlocks) {
  const blocks = [];
  for (let i = 0; i < nBlocks; i++) {
    const block = Buffer.alloc(512, 0);
    const payload = Buffer.from(
      `unbla-uf2-probe block ${i} — RP2040 flash content, deterministic filler.\n`,
      "utf8",
    );
    block.writeUInt32LE(0x0a324655, 0); // magic start0
    block.writeUInt32LE(0x9e5d5157, 4); // magic start1
    block.writeUInt32LE(0x00000000, 8); // flags: main flash
    block.writeUInt32LE(i * 256, 12); // target address
    block.writeUInt32LE(payload.length, 16); // payload size
    block.writeUInt32LE(i, 20); // blockNo
    block.writeUInt32LE(nBlocks, 24); // numBlocks
    block.writeUInt32LE(0xe48bff56, 28); // familyID: RP2040
    payload.copy(block, 32);
    block.writeUInt32LE(0x0ab16f30, 508); // magic end
    blocks.push(block);
  }
  return Buffer.concat(blocks);
}

function ipv4Checksum(header) {
  let sum = 0;
  for (let i = 0; i < header.length; i += 2) sum += header.readUInt16BE(i);
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

/** Minimal valid Ethernet + IPv4 frame; `l4` is the transport segment. */
function buildEthernetFrame(l4, protocol) {
  const eth = Buffer.alloc(14);
  eth.write("aaaaaaaaaaaa", 0, "hex"); // dst MAC
  eth.write("bbbbbbbbbbbb", 6, "hex"); // src MAC
  eth.writeUInt16BE(0x0800, 12); // IPv4
  const ip = Buffer.alloc(20);
  ip[0] = 0x45; // v4, 20-byte header
  ip[1] = 0;
  ip.writeUInt16BE(20 + l4.length, 2); // total length
  ip.writeUInt16BE(0x4000, 4); // id
  ip[8] = 64; // ttl
  ip[9] = protocol;
  ip.write("0a000001", 12, "hex"); // src 10.0.0.1
  ip.write("0a000002", 16, "hex"); // dst 10.0.0.2
  ip.writeUInt16BE(ipv4Checksum(ip), 10);
  return Buffer.concat([eth, ip, l4]);
}

function buildTcpSegment(payload, sport, dport) {
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(sport, 0);
  tcp.writeUInt16BE(dport, 2);
  tcp.writeUInt32BE(1234, 4); // seq
  tcp.writeUInt32BE(0, 8); // ack
  tcp[12] = 5 << 4; // data offset
  tcp[13] = 0x18; // PSH+ACK
  tcp.writeUInt16BE(65535, 14); // window
  return Buffer.concat([tcp, payload]);
}

function buildUdpSegment(payload, sport, dport) {
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(sport, 0);
  udp.writeUInt16BE(dport, 2);
  udp.writeUInt16BE(8 + payload.length, 4); // length
  return Buffer.concat([udp, payload]);
}

/** Classic libpcap (LE, microsecond) with 3 benign probe records. */
function buildPcapFixture() {
  const global = Buffer.alloc(24);
  global.writeUInt32LE(0xa1b2c3d4, 0); // magic, microsecond, LE
  global.writeUInt16LE(2, 4); // version major
  global.writeUInt16LE(4, 6); // version minor
  global.writeUInt32LE(0, 8); // thiszone
  global.writeUInt32LE(0, 12); // sigfigs
  global.writeUInt32LE(65535, 16); // snaplen
  global.writeUInt32LE(1, 20); // linktype: Ethernet
  const records = [
    { ts: 1_700_000_000, frame: buildEthernetFrame(buildTcpSegment(Buffer.from("GET /probe HTTP/1.1\r\nHost: probe.internal\r\n\r\n", "utf8"), 40000, 80), 6) },
    { ts: 1_700_000_001, frame: buildEthernetFrame(buildUdpSegment(Buffer.from("probe unbla", "utf8"), 40001, 53), 17) },
    { ts: 1_700_000_002, frame: buildEthernetFrame(buildTcpSegment(Buffer.from("unbla-probe-ack", "utf8"), 80, 40000), 6) },
  ];
  const parts = [global];
  for (const rec of records) {
    const hdr = Buffer.alloc(16);
    hdr.writeUInt32LE(rec.ts, 0);
    hdr.writeUInt32LE(0, 4); // usec
    hdr.writeUInt32LE(rec.frame.length, 8); // incl_len
    hdr.writeUInt32LE(rec.frame.length, 12); // orig_len
    parts.push(hdr, rec.frame);
  }
  return Buffer.concat(parts);
}

rmSync(stateRoot, { recursive: true, force: true });
console.log("\nFixture generation complete.");