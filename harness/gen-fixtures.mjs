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

import { mkdirSync, cpSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { buildAsar } from "./asar-lib.mjs";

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

function harden(dir, seed, destDir) {
  // BLA refuses backups/outputs inside the project dir — use a system temp
  // dir, then copy the hardened tree into the fixture.
  const out = mkdtempSync(join(tmpdir(), "unbla-harden-"));
  execFileSync(process.execPath, [blaCli, "harden", ".", "--intensity", "bankrupt", "--seed", seed, "--output", out], {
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
// 2. challenge-v6 / v7 / v9 — BLA's own A/B crackme artifacts
// ---------------------------------------------------------------------------
for (const v of ["v6", "v7", "v9"]) {
  const src = join(blaSrc, "challenge", v);
  if (!existsSync(join(src, "hardened"))) {
    console.log(`- ${v}: not present in BLA challenge dir, skipped`);
    continue;
  }
  const name = `challenge-${v}`;
  const dir = freshFixture(name);
  for (const item of ["hardened", "src", "run.mjs", "SEAL.json", "seal.json", "README.md", "DESIGN.md"]) {
    const p = join(src, item);
    if (existsSync(p)) cpSync(p, join(dir, item), { recursive: true });
  }
  // Clean counterpart for the no-false-positive detect test. v6's clean tree
  // is materialized from BLA's public template + demo secrets (see
  // harness/challenge-clean/v6); v7/v9 sources were never published, so those
  // are faithful small reconstructions in the same formats, vendored under
  // harness/challenge-clean/. Both sides stay in-repo — no bla-src dependency
  // at fixture-consumption time.
  const cleanSrc = join(repoRoot, "harness", "challenge-clean", v);
  if (existsSync(cleanSrc)) {
    cpSync(cleanSrc, join(dir, "clean"), { recursive: true });
  }
  console.log(`✓ ${name} (from BLA challenge/${v})`);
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
// 5. native-elf — compiled binary; BLA adds decoy debug/section content
// ---------------------------------------------------------------------------
{
  const name = "native-elf";
  const dir = freshFixture(name);
  const clean = join(dir, "clean");
  mkdirSync(clean, { recursive: true });
  const cFile = join(dir, "probe.c");
  writeFileSync(cFile, 'int main(void){return 42;}\n');
  try {
    execFileSync("gcc", ["-o", join(clean, "probe-bin"), cFile], { stdio: "pipe" });
    rmSync(cFile);
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "probe-bin"), join(work, "probe-bin"));
    mkdirSync(join(dir, "hardened"), { recursive: true });
    harden(work, "unbla-elf-seed-1", join(dir, "hardened"));
    rmSync(work, { recursive: true, force: true });
    console.log(`✓ ${name}`);
  } catch (e) {
    console.log(`- ${name}: gcc unavailable (${e.message.slice(0, 60)}), skipped`);
    rmSync(join(dir, "probe.c"), { force: true });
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
// 7. plist-entitlements — XML property list; BLA grafts decoy BLA* keys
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
  try {
    const work = join(dir, ".work");
    mkdirSync(work, { recursive: true });
    cpSync(join(clean, "Info.plist"), join(work, "Info.plist"));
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

rmSync(stateRoot, { recursive: true, force: true });
console.log("\nFixture generation complete.");