#!/usr/bin/env node
/**
 * unbla harness — full automated verification.
 *
 * For every fixture under harness/fixtures:
 *   1. detect(hardened)  → must confirm BLA (exit 2, verdict confirmed/likely)
 *   2. detect(clean)     → must be clean (exit 0)            [when clean/ exists]
 *   3. strip(hardened)   → must succeed (exit 0), write a tree
 *   4. equivalence       → stripped app behaves identically, OR the app's own
 *                          integrity/self-seal rejects the modification, which
 *                          the harness classifies honestly as `sealed` (never
 *                          a fake pass).
 *   5. additive-layer removal → BLA decoy markers absent from stripped output
 *                          for formats where removal is reversible.
 *
 * Usage: node harness/run-harness.mjs [--fixtures <dir>] [--keep]
 * Exit: 0 = all expectations held, 1 = unexpected failure.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, rmSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { parseAsar } from "./asar-lib.mjs";
import { findWeavablePython3 } from "./weavable-python.mjs";
import { extractZipToDir, parseZipFiles, isBlaDecoyEntryName } from "./zip-lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const unbla = join(repoRoot, "bin", "unbla.js");

const argIdx = process.argv.indexOf("--fixtures");
const fixturesRoot = resolve(argIdx > -1 ? process.argv[argIdx + 1] : join(here, "fixtures"));
const keep = process.argv.includes("--keep");
const workRoot = mkdtempSync(join(tmpdir(), "unbla-harness-"));

// The work root holds every fixture's unpacked + stripped tree, so an aborted
// run (a fixture that throws, a full temp filesystem) would otherwise leave
// hundreds of MiB behind — and the next run then fails on ENOSPC/EDQUOT for a
// reason that looks like a stripper bug. Clean up on any exit path.
if (!process.argv.includes("--keep")) {
  const cleanup = () => { try { rmSync(workRoot, { recursive: true, force: true }); } catch { /* best effort */ } };
  process.on("exit", cleanup);
  for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { cleanup(); process.exit(1); });
}

// ---------------------------------------------------------------------------
// result plumbing
// ---------------------------------------------------------------------------
const results = [];
function record(fixture, step, status, detail = "") {
  results.push({ fixture, step, status, detail });
  const mark = status === "pass" ? "✓" : status === "fail" ? "✗" : "◌";
  console.log(`  ${mark} ${fixture.padEnd(18)} ${step.padEnd(28)} ${status}${detail ? " — " + detail : ""}`);
}

function runUnbla(args, opts = {}) {
  const r = spawnSync(process.execPath, [unbla, ...args], { encoding: "utf8", ...opts });
  return { status: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function runNode(script, args, opts = {}) {
  const r = spawnSync(process.execPath, [script, ...args], { encoding: "utf8", timeout: 60_000, ...opts });
  return { status: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function unpackDir(fixtureName) {
  return mkdtempSync(join(workRoot, `${fixtureName}-`));
}

// ---------------------------------------------------------------------------
// fixture specs
// ---------------------------------------------------------------------------
const WRONG_KEY = "ABCDEFGH12345678"; // 16 chars, never the real key

const fixtures = [];
for (const name of readdirSync(fixturesRoot).sort()) {
  const p = join(fixturesRoot, name);
  if (statSync(p).isDirectory() && !name.startsWith(".")) fixtures.push(name);
}

// Per-fixture behavior: how to run the app in a given tree. `tree` is a
// directory whose contents mirror the hardened app (strip --out mirrors the
// target contents directly, no intermediate dir).
// runner(tree) => { status, stdout, stderr } | null (no runner)
const runners = {
  "js-toyapp": (tree) => runNode(join(tree, "dist", "index.js"), [], { cwd: tree }),

  // js-stringenc: BLA's string encryption is TRANSFORMATIVE (literals are
  // replaced by decoder calls), and unbla's Phase S restores them — so the
  // honest baseline is the CLEAN tree: the stripped app must behave exactly
  // like the pre-BLA source.
  "js-stringenc": Object.assign(
    (tree) => runNode(join(tree, "license.cjs"), [], { cwd: tree }),
    { baseline: "clean" },
  ),

  "challenge-v6": (tree) => {
    const dir = unpackDir("v6");
    // vault.cjs expects core.wasm (+ panel.html) beside it. BLA's published
    // snapshot ships the wasm gzipped; our re-hardened fixtures ship it raw.
    for (const f of ["vault.cjs", "panel.html"]) {
      const p = join(tree, f);
      if (existsSync(p)) writeFileSync(join(dir, f), readFileSync(p));
    }
    const gz = join(tree, "core.wasm.gz");
    const raw = join(tree, "core.wasm");
    if (existsSync(gz)) writeFileSync(join(dir, "core.wasm"), gunzipSync(readFileSync(gz)));
    else if (existsSync(raw)) writeFileSync(join(dir, "core.wasm"), readFileSync(raw));
    return runNode(join(dir, "vault.cjs"), [WRONG_KEY], { env: { ...process.env } });
  },

  "challenge-v7": (tree) => {
    const base = join(tree, "cli", "meridian.cjs");
    const a = runNode(base, ["calc", "1+1"], { cwd: tree });
    const b = runNode(base, ["convert", "10", "mi", "km"], { cwd: tree });
    return { status: a.status === 0 && b.status === 0 ? 0 : a.status || b.status, stdout: a.stdout + b.stdout, stderr: a.stderr + b.stderr };
  },

  "challenge-v9": (tree) => {
    const dir = unpackDir("v9");
    for (const f of ["license.cjs", "panel.html", "policy.py", "seal.json"]) {
      const p = join(tree, f);
      if (existsSync(p)) writeFileSync(join(dir, f), readFileSync(p));
    }
    // Published snapshot ships the wasm gzipped; re-hardened fixtures raw.
    const gz = join(tree, "core.wasm.gz");
    const raw = join(tree, "core.wasm");
    if (existsSync(gz)) writeFileSync(join(dir, "core.wasm"), gunzipSync(readFileSync(gz)));
    else if (existsSync(raw)) writeFileSync(join(dir, "core.wasm"), readFileSync(raw));
    return runNode(join(dir, "license.cjs"), [WRONG_KEY], { env: { ...process.env } });
  },
};

// Sealed-fixture classification: fixtures whose integrity bindings reject ANY
// modification (including ours) classify as an honest `sealed` outcome rather
// than a harness failure. challenge-v9 no longer needs this — seal.js parity
// (Tier 3) neutralizes its gates, so it must now match the hardened baseline
// exactly; a reversion fails the equivalence check instead of passing sealed.
const sealedTolerant = new Set([]);

// Erlang availability gate: the beam-calc equivalence check runs the module
// under erl. Without a toolchain the fixture still gets detect/strip/additive
// checks, and equivalence degrades to "no runner" (report-only), never a fail.
const hasErlang = (() => {
  try {
    const r = spawnSync("erl", ["-noshell", "-eval", "halt()."], { encoding: "utf8", timeout: 15_000 });
    return r.status === 0;
  } catch {
    return false;
  }
})();
if (hasErlang) {
  runners["beam-calc"] = (tree) => {
    const r = spawnSync(
      "erl",
      ["-noshell", "-pa", tree, "-eval", 'io:format("~p ~p~n",[calc:add(2,3),calc:mul(4,5)]),halt().'],
      { encoding: "utf8", timeout: 60_000 },
    );
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: r.stderr || "" };
  };
}

// Node TS-strip availability gate: js-ts-stringenc runs .ts with node's
// native type stripping (default since node 23.6). On older node (CI matrix
// includes 20.x/22.x) the fixture still gets detect/strip/additive checks and
// equivalence degrades to "no runner" — never a fail. unbla itself does not
// need TS execution; this is a harness-runner constraint only.
const hasNodeTsStrip = (() => {
  const [maj, min] = process.versions.node.split(".").map(Number);
  return maj > 23 || (maj === 23 && min >= 6);
})();
if (hasNodeTsStrip) {
  // Baseline is the clean tree (same rationale as js-stringenc).
  runners["js-ts-stringenc"] = Object.assign(
    (tree) => runNode(join(tree, "app.ts"), [], { cwd: tree }),
    { baseline: "clean" },
  );
}

// Clean-baseline runners: BLA's additive layers are OBSERVABLE in these
// formats (plist decoy keys, ptx tarpit kernels, asar decoy entries), so the
// honest equivalence question is "does the STRIPPED tree behave like the
// ORIGINAL clean tree?" — the harness runs runner(cleanDir) as `before`.
function findFile(tree, re) {
  let found = null;
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (e === ".bla-state") continue;
      if (statSync(p).isDirectory()) walk(p);
      else if (re.test(e) && !found) found = p;
    }
  };
  walk(tree);
  return found;
}

runners["plist-entitlements"] = Object.assign(
  (tree) => {
    const plists = readdirSync(tree).filter((f) => f.endsWith(".plist")).sort();
    if (plists.length === 0) return { status: 2, stdout: "no plist", stderr: "" };
    const script = [
      "import plistlib, json, sys",
      "for path in sys.argv[1:]:",
      "    with open(path, 'rb') as f:",
      "        obj = plistlib.load(f)",
      "    print(json.dumps(obj, sort_keys=True, default=str))",
    ].join("\n");
    const r = spawnSync("python3", ["-c", script, ...plists.map((f) => join(tree, f))], { encoding: "utf8", timeout: 30_000 });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: r.stderr || "" };
  },
  { baseline: "clean" },
);

runners["asar-app"] = Object.assign(
  (tree) => {
    const r = spawnSync(process.execPath, [join(here, "asar-inspect.mjs"), tree], {
      encoding: "utf8",
      timeout: 60_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);

runners["evm-vault"] = Object.assign(
  (tree) => {
    const r = spawnSync(process.execPath, [join(here, "evm-run.mjs"), tree], {
      encoding: "utf8",
      timeout: 60_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);

// PTX runner: compile with ptxas (CUDA 13 toolchain from the unbla venv) and
// hash the resulting cubin — identical PTX text must yield an identical cubin.
const PTXAS =
  process.env.UNBLA_PTXAS ||
  "/home/maximov/.local/share/unbla-tools/lib/python3.12/site-packages/nvidia/cu13/bin/ptxas";
const hasPtxas = existsSync(PTXAS);
if (hasPtxas) {
  runners["ptx-kernels"] = Object.assign(
    (tree) => {
      const ptx = findFile(tree, /\.ptx$/);
      if (!ptx) return { status: 2, stdout: "no ptx", stderr: "" };
      const cubin = join(workRoot, `ptx-${Math.random().toString(36).slice(2)}.cubin`);
      const r = spawnSync(PTXAS, ["--compile-only", ptx, "-o", cubin], {
        encoding: "utf8",
        timeout: 120_000,
      });
      if (r.status !== 0) return { status: r.status, stdout: "", stderr: (r.stderr || "").trim() };
      const hash = createHash("sha256").update(readFileSync(cubin)).digest("hex");
      rmSync(cubin, { force: true });
      return { status: 0, stdout: `cubin sha256 ${hash}`, stderr: "" };
    },
    { baseline: "clean" },
  );
}

// SQLite runner: query the database with python3's sqlite3. BLA's additive
// layers (honey tables) are observable, so the honest baseline is the CLEAN
// tree: the stripped database must return exactly the clean data.
//
// node:sqlite availability gate: the sqlite stripper degrades to report-only
// passthrough when node:sqlite is unavailable (Node < 22.5 — unbla supports
// Node >= 18 and degrades honestly there). On those versions the equivalence
// question is moot (the stripped tree IS the hardened tree), so the runner is
// not registered and equivalence degrades to "no runner" — never a fail, same
// contract as the erlang/ts-strip gates above.
const hasNodeSqlite = (() => {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return true;
  } catch {
    return false;
  }
})();
if (hasNodeSqlite) {
  runners["sqlite-products"] = Object.assign(
    (tree) => {
      const db = findFile(tree, /\.sqlite$/);
      if (!db) return { status: 2, stdout: "no sqlite db", stderr: "" };
      const script = [
        "import sqlite3, sys",
        "db = sqlite3.connect(sys.argv[1])",
        "tables = [r[0] for r in db.execute(\"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name\")]",
        "print('tables:', tables)",
        "rows = list(db.execute('SELECT * FROM products ORDER BY id'))",
        "print('products:', rows)",
      ].join("\n");
      const r = spawnSync("python3", ["-c", script, db], { encoding: "utf8", timeout: 30_000 });
      return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
    },
    { baseline: "clean" },
  );
}

// safetensors runner: parse the header, print it canonically + hash the data
// section. BLA grafts `bla.`/`enclave.` metadata keys and an
// `enclave_topology_seal` property onto tensor descriptors; the stripped model
// must present exactly the clean header and byte-identical tensor data.
runners["safetensors-model"] = Object.assign(
  (tree) => {
    const model = findFile(tree, /\.safetensors$/);
    if (!model) return { status: 2, stdout: "no safetensors model", stderr: "" };
    const script = [
      "import json, struct, hashlib, sys",
      "buf = open(sys.argv[1], 'rb').read()",
      "hlen = struct.unpack('<Q', buf[:8])[0]",
      "header = json.loads(buf[8:8+hlen])",
      "print(json.dumps(header, sort_keys=True))",
      "print('data sha256:', hashlib.sha256(buf[8+hlen:]).hexdigest())",
    ].join("\n");
    const r = spawnSync("python3", ["-c", script, model], { encoding: "utf8", timeout: 30_000 });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);

// ELF structural fingerprint: header fields + program/section tables. Fully
// deterministic and path-free, so the clean and stripped trees produce identical
// output on any host. Covers everything BLA's mapped injection touches (phnum/
// shnum, PT_LOAD extents, the appended .enclave section).
function elfFingerprint(buf, label) {
  if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    return [`${label}: not ELF`];
  }
  const is64 = buf[4] === 2;
  const u16 = (o) => buf.readUInt16LE(o);
  const u32 = (o) => buf.readUInt32LE(o);
  const u64 = (o) => Number(buf.readBigUInt64LE(o));
  const eType = u16(16), eMachine = u16(18);
  const phoff = is64 ? u64(32) : u32(28);
  const shoff = is64 ? u64(40) : u32(32);
  const phentsz = u16(is64 ? 54 : 42);
  const phnum = u16(is64 ? 56 : 44);
  const shentsz = u16(is64 ? 58 : 46);
  const shnum = u16(is64 ? 60 : 48);
  const shstrndx = u16(is64 ? 62 : 50);
  const lines = [`${label}: class=${is64 ? 64 : 32} type=${eType} machine=${eMachine} phnum=${phnum} shnum=${shnum} shstrndx=${shstrndx}`];
  for (let i = 0; i < phnum; i++) {
    const e = phoff + i * phentsz;
    if (e + phentsz > buf.length) { lines.push(`ph ${i}: OOB`); continue; }
    const type = u32(e), flags = u32(e + 4);
    const off = is64 ? u64(e + 8) : u32(e + 4);
    const vaddr = is64 ? u64(e + 16) : u32(e + 8);
    const filesz = is64 ? u64(e + 32) : u32(e + 16);
    const memsz = is64 ? u64(e + 40) : u32(e + 20);
    lines.push(`ph ${i} type=${type} flags=${flags} off=0x${off.toString(16)} vaddr=0x${vaddr.toString(16)} filesz=${filesz} memsz=${memsz}`);
  }
  let shstrOff = 0, shstrSize = 0;
  if (shstrndx < shnum) {
    const se = shoff + shstrndx * shentsz;
    if (se + shentsz <= buf.length) {
      shstrOff = is64 ? u64(se + 24) : u32(se + 16);
      shstrSize = is64 ? u64(se + 32) : u32(se + 20);
    }
  }
  for (let i = 0; i < shnum; i++) {
    const e = shoff + i * shentsz;
    if (e + shentsz > buf.length) { lines.push(`sh ${i}: OOB`); continue; }
    const nameOff = u32(e), type = u32(e + 4), flags = u32(e + 8);
    const off = is64 ? u64(e + 24) : u32(e + 16);
    const size = is64 ? u64(e + 32) : u32(e + 20);
    let name = "";
    if (nameOff < shstrSize && shstrOff + nameOff < buf.length) {
      const end = buf.indexOf(0, shstrOff + nameOff);
      if (end !== -1) name = buf.toString("latin1", shstrOff + nameOff, end);
    }
    lines.push(`sh ${i} ${name} type=${type} flags=${flags} off=0x${off.toString(16)} size=${size}`);
  }
  return lines;
}

// native-elf runner: structural ELF fingerprint (equivalence basis on every
// host) plus a behavioral bonus on Linux, where the fixture is executable. The
// committed probe-bin/libprobe.so are Linux x86-64 ELFs and cannot run on
// macOS/Windows, so — mirroring the native-pe/native-macho runners — the
// stripped tree must be structurally identical to the clean one; on Linux we
// additionally require probe-bin to exit 42 and dlopen libprobe.so to yield
// probe42() == 42.
runners["native-elf"] = (tree) => {
  const bin = findFile(tree, /^probe-bin$/);
  if (!bin) return { status: 2, stdout: "no binary", stderr: "" };
  let lines = elfFingerprint(readFileSync(bin), "probe-bin");
  const lib = findFile(tree, /^libprobe\.so$/);
  if (lib) lines = lines.concat(elfFingerprint(readFileSync(lib), "libprobe.so"));
  if (process.platform === "linux") {
    const r = spawnSync(bin, [], { encoding: "utf8", timeout: 30_000 });
    lines.push(`probe-bin exit=${r.status}`);
    if (lib) {
      const script = `import ctypes\nlib = ctypes.CDLL(${JSON.stringify(lib)})\nprint("probe42 =", lib.probe42())\n`;
      const lr = spawnSync("python3", ["-c", script], { encoding: "utf8", timeout: 30_000 });
      lines.push(`libprobe ctypes exit=${lr.status} ${(lr.stdout || "").trim()}`);
    }
  }
  return { status: 0, stdout: lines.join("\n"), stderr: "" };
};
runners["native-elf"].baseline = "clean"; // additive shield: stripped == clean

// native-pe runner: structural PE fingerprint (section table + SizeOfImage).
// Windows exes cannot execute on non-win32 hosts; on win32 the exe also runs.
// The stripped PE must be structurally identical to the clean one.
runners["native-pe"] = (tree) => {
  const exe = findFile(tree, /\.exe$/);
  if (!exe) return { status: 2, stdout: "no exe", stderr: "" };
  const buf = readFileSync(exe);
  if (buf.length < 0x40) return { status: 2, stdout: "too small", stderr: "" };
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew + 26 > buf.length || buf.readUInt32LE(lfanew) !== 0x00004550) {
    return { status: 2, stdout: "bad PE signature", stderr: "" };
  }
  const optOff = lfanew + 24;
  const numSections = buf.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = buf.readUInt16LE(lfanew + 20);
  const lines = [`sections=${numSections}`, `sizeOfImage=0x${buf.readUInt32LE(optOff + 56).toString(16)}`];
  for (let i = 0; i < numSections; i++) {
    const e = optOff + sizeOfOptionalHeader + i * 40;
    if (e + 40 > buf.length) { lines.push(`sec ${i}: OUT OF BOUNDS`); continue; }
    const name = buf.toString("latin1", e, e + 8).replace(/\0+$/, "");
    lines.push(`sec ${name} vsize=${buf.readUInt32LE(e + 8)} rawsize=${buf.readUInt32LE(e + 16)} rawoff=0x${buf.readUInt32LE(e + 20).toString(16)}`);
  }
  if (process.platform === "win32") {
    const r = spawnSync(exe, [], { encoding: "utf8", timeout: 30_000 });
    lines.push(`run exit=${r.status}`);
  }
  return { status: 0, stdout: lines.join("\n"), stderr: "" };
};
runners["native-pe"].baseline = "clean"; // additive shield: stripped == clean

// native-macho runner: structural Mach-O fingerprint (load-command walk:
// segment extents). Mach-O cannot execute on non-macOS hosts; the stripped
// slice must be structurally identical to the clean one.
runners["native-macho"] = (tree) => {
  const bin = findFile(tree, /^probe-macho$/);
  if (!bin) return { status: 2, stdout: "no macho", stderr: "" };
  const buf = readFileSync(bin);
  if (buf.length < 32) return { status: 2, stdout: "too small", stderr: "" };
  const magicBE = buf.readUInt32BE(0);
  const is64 = magicBE === 0xfeedfacf || magicBE === 0xcffaedfe;
  const isLE = magicBE === 0xcffaedfe || magicBE === 0xcefaedfe;
  if (!is64 && magicBE !== 0xfeedface && magicBE !== 0xcefaedfe) {
    return { status: 2, stdout: "bad macho magic", stderr: "" };
  }
  const r32 = isLE ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  const hdrSize = is64 ? 32 : 28;
  const ncmds = r32(16);
  const sizeofcmds = r32(20);
  const lines = [`ncmds=${ncmds}`, `sizeofcmds=${sizeofcmds}`];
  let cur = hdrSize;
  for (let i = 0; i < ncmds && cur + 8 <= buf.length; i++) {
    const cmd = r32(cur);
    const cmdsize = r32(cur + 4);
    if (cmdsize < 8 || cur + cmdsize > buf.length) { lines.push(`cmd ${i}: OUT OF BOUNDS`); break; }
    if (cmd === 0x19 || cmd === 0x1) { // LC_SEGMENT_64 / LC_SEGMENT
      const seg64 = cmd === 0x19;
      const name = buf.toString("latin1", cur + 8, cur + 24).replace(/\0.*$/, "");
      const fileoff = Number(seg64 ? (isLE ? buf.readBigUInt64LE(cur + 40) : buf.readBigUInt64BE(cur + 40)) : r32(cur + 32));
      const filesize = Number(seg64 ? (isLE ? buf.readBigUInt64LE(cur + 48) : buf.readBigUInt64BE(cur + 48)) : r32(cur + 36));
      lines.push(`seg ${name} fileoff=${fileoff} filesize=${filesize}`);
    }
    cur += cmdsize;
  }
  lines.push(`cmdregion-end=${hdrSize + sizeofcmds}`);
  return { status: 0, stdout: lines.join("\n"), stderr: "" };
};
runners["native-macho"].baseline = "clean"; // additive shield: stripped == clean

// android-dex runner: structural DEX fingerprint. BLA's mobile-game shield is
// append-only (decoy trailer after the DEX map; file_size + checksums
// recomputed), so the honest baseline is the CLEAN tree: the stripped DEX must
// be byte-identical to the pre-BLA artifact. The fingerprint proves the
// stripped file is still a *valid* DEX (magic, checksums, map bounds) rather
// than merely copied — a truncation that corrupts the container fails here.
function dexFingerprint(buf) {
  if (buf.length < 112 || buf.toString("latin1", 0, 4) !== "dex\n") {
    return { status: 2, stdout: "bad dex magic", stderr: "" };
  }
  const lines = [`magic=ok version=${buf.toString("latin1", 4, 7)}`];
  lines.push(
    `file_size=${buf.readUInt32LE(32) === buf.length ? "ok" : "BAD"}`,
    `header_size=${buf.readUInt32LE(36) === 112 ? "ok" : "BAD"}`,
    `endian=${buf.readUInt32LE(40) === 0x12345678 ? "ok" : "BAD"}`,
  );
  // Checksums (BLA recompute order): sha1 over bytes[32:], adler32 over bytes[12:].
  const sha1 = createHash("sha1").update(buf.subarray(32)).digest();
  lines.push(`sha1=${sha1.equals(buf.subarray(12, 32)) ? "ok" : "BAD"}`);
  let a = 1;
  let b = 0;
  for (let i = 12; i < buf.length; i++) {
    a = (a + buf[i]) % 65521;
    b = (b + a) % 65521;
  }
  const adler = ((b << 16) | a) >>> 0;
  lines.push(`adler32=${adler === buf.readUInt32LE(8) ? "ok" : "BAD"}`);
  const mapOff = buf.readUInt32LE(52);
  if (mapOff === 0) {
    lines.push("map=absent");
  } else if (mapOff + 4 > buf.length) {
    lines.push("map=BAD");
  } else {
    const count = buf.readUInt32LE(mapOff);
    const mapEnd = mapOff + 4 + count * 12;
    lines.push(`map_off=${mapOff} map_count=${count} map_end=${mapEnd} map=${mapEnd <= buf.length ? "ok" : "BAD"}`);
  }
  const desc = buf.toString("latin1").match(/Lcom\/enclave\/[A-Za-z0-9_\/$]+;/g);
  lines.push(`descriptors=${desc ? desc.length : 0}`);
  lines.push(`sha256=${createHash("sha256").update(buf).digest("hex").slice(0, 16)}`);
  return { status: 0, stdout: lines.join("\n"), stderr: "" };
}
runners["android-dex"] = Object.assign(
  (tree) => {
    const dex = findFile(tree, /^classes\.dex$/);
    if (!dex) return { status: 2, stdout: "no classes.dex", stderr: "" };
    return dexFingerprint(readFileSync(dex));
  },
  { baseline: "clean" },
);

// WASM runner: instantiate and call zero-arg function exports. BLA's wasm
// shield floods ~250 decoy export aliases and renames the real export, so the
// honest baseline is the CLEAN tree: the stripped module must be callable and
// return exactly the clean results (flood removed, behavior preserved).
runners["wasm-weave"] = Object.assign(
  (tree) => {
    const r = spawnSync(process.execPath, [join(here, "wasm-inspect.mjs"), tree], {
      encoding: "utf8",
      timeout: 60_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);
// wasm-xor-mask: same probe (behaviour, not export names). The XOR-mask
// entitlement pack lives in the data section; strip leaves it byte-exact and
// reports the keyless recovery, so the honest baseline is the clean tree.
runners["wasm-xor-mask"] = Object.assign(
  (tree) => {
    const r = spawnSync(process.execPath, [join(here, "wasm-inspect.mjs"), tree], {
      encoding: "utf8",
      timeout: 60_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);
// dotnet-managed runner: structural PE probe (pure Node — CI has no dotnet
// runtime, and the shield never rewrites IL). BLA appends a NUL-separated
// metadata section after the assembly; strip truncates it byte-exactly, so the
// honest baseline is the clean tree: the stripped PE must fingerprint
// identically to the clean assembly.
runners["dotnet-managed"] = Object.assign(
  (tree) => {
    const r = spawnSync(process.execPath, [join(here, "dotnet-inspect.mjs"), tree], {
      encoding: "utf8",
      timeout: 60_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);
// GGUF runner: structural probe (counts, KV keys, tensor-data hash). BLA
// grafts decoy KVs around the tensor data; the stripped model must present the
// clean KV surface and byte-identical tensor data.
runners["gguf-weave"] = Object.assign(
  (tree) => {
    const model = findFile(tree, /\.gguf$/);
    if (!model) return { status: 2, stdout: "no gguf model", stderr: "" };
    const r = spawnSync("python3", [join(here, "gguf-inspect.py"), model], {
      encoding: "utf8",
      timeout: 30_000,
    });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);
// Python runner: execute the policy probe with valid / invalid / missing keys.
// BLA's python weave is additive (decoy manifests + in-body decoy lines); the
// stripped module must behave exactly like the clean one.
runners["python-weave"] = Object.assign(
  (tree) => {
    const py = findFile(tree, /^policy\.py$/);
    if (!py) return { status: 2, stdout: "no policy.py", stderr: "" };
    let status = 0;
    let out = "";
    let err = "";
    for (const args of [["abcdefgh"], ["x"], []]) {
      const r = spawnSync("python3", [py, ...args], { encoding: "utf8", timeout: 30_000 });
      status = status || (r.status ?? 1);
      out += (r.stdout || "").trim() + "|";
      err += (r.stderr || "").trim() + "|";
    }
    return { status, stdout: out, stderr: err };
  },
  { baseline: "clean" },
);
// Sourcemap runner: run the app + probe the map. BLA replaces the whole .map
// file with a honey map and appends an inline honey data-URI directive to the
// .js; the stripped tree must run identically and the map must be valid JSON
// with no honey markers left.
runners["sourcemap-weave"] = Object.assign(
  (tree) => {
    const js = findFile(tree, /^app\.js$/);
    const map = findFile(tree, /^app\.map$/);
    if (!js || !map) return { status: 2, stdout: "missing app.js/app.map", stderr: "" };
    const r = spawnSync(process.execPath, [js], { encoding: "utf8", timeout: 30_000 });
    let mapOut;
    try {
      const txt = readFileSync(map, "utf8");
      const m = JSON.parse(txt);
      const honey = /nitro:|enclave:|Architecture Notice|enclave_build_id|EVIDENCE_CONTRACT/.test(txt);
      mapOut = `v${m.version} mappings=${(m.mappings || "").length > 0} honey=${honey}`;
    } catch {
      mapOut = "map-parse-error";
    }
    return {
      status: r.status,
      stdout: (r.stdout || "").trim() + " " + mapOut,
      stderr: (r.stderr || "").trim(),
    };
  },
  { baseline: "clean" },
);
// PYC runner: execute the compiled probe. BLA's python shield appends a
// marshal decoy trailer after the root code object (root written back
// byte-for-byte); truncation recovers it, so stripped == clean byte-for-byte
// and runs identically.
runners["pyc-probe"] = Object.assign(
  (tree) => {
    const pyc = findFile(tree, /^probe\.pyc$/);
    if (!pyc) return { status: 2, stdout: "no probe.pyc", stderr: "" };
    const r = spawnSync("python3", [pyc], { encoding: "utf8", timeout: 30_000 });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);
// PYC-WEAVE runner: execute the compiled probe with a WEAVABLE CPython (3.11/
// 3.12) — a .pyc is version-specific, so only the matching interpreter loads it.
// BLA's opt-in --weave-decoys splices decoy CODE objects into co_consts and
// reconstructs the shared tuples; the pyc-weave stripper reverses this
// byte-exactly, so stripped == clean and runs identically. Registered only when
// a weavable interpreter is present; otherwise equivalence degrades to
// "no runner" (report-only) — the structural reversal stays covered by the
// detect/strip/additive-removal checks and the unit tests, never a fail.
const weavablePy = findWeavablePython3();
if (weavablePy) {
  runners["pyc-weave-probe"] = Object.assign(
    (tree) => {
      const pyc = findFile(tree, /^probe\.pyc$/);
      if (!pyc) return { status: 2, stdout: "no probe.pyc", stderr: "" };
      const r = spawnSync(weavablePy, [pyc], { encoding: "utf8", timeout: 30_000 });
      return { status: r.status ?? 1, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
    },
    { baseline: "clean" },
  );
}
// ARCHIVE-SHIELD runner: extract each canonical archive and run its entry
// script. BLA's archive shield is entry-additive (decoy entries) + member
// trailer based (.dex decoy frame outside the declared data region); the
// stripper excises the decoys and reverses the member trailer, so the entry
// script runs identically from the hardened and stripped trees.
runners["archive-shield"] = (tree) => {
  let status = 0;
  let out = "";
  let err = "";
  for (const f of ["probe.zip", "probe.apk"]) {
    const p = join(tree, f);
    if (!existsSync(p)) return { status: 2, stdout: `no ${f}`, stderr: "" };
    let buf;
    try {
      buf = readFileSync(p);
    } catch (e) {
      return { status: 2, stdout: "", stderr: `read ${f}: ${e.message}` };
    }
    let dir;
    try {
      dir = mkdtempSync(join(tmpdir(), "unbla-arch-"));
      extractZipToDir(buf, dir);
    } catch (e) {
      return { status: 2, stdout: "", stderr: `${f}: ${e.message}` };
    }
    const r = spawnSync(process.execPath, [join(dir, "main.js")], { encoding: "utf8", timeout: 30_000 });
    status = status || (r.status ?? 1);
    out += (r.stdout || "").trim() + "|";
    err += (r.stderr || "").trim() + "|";
    rmSync(dir, { recursive: true, force: true });
  }
  return { status, stdout: out, stderr: err };
};
// JVM runner: execute the class probe. BLA's JVM shield is strictly additive
// (decoy CP entries + unknown trailing class attribute); removal restores the
// class bytes, so stripped == clean and runs identically.
runners["jvm-probe"] = Object.assign(
  (tree) => {
    const main = findFile(tree, /^RtMain\.class$/);
    if (!main) return { status: 2, stdout: "no RtMain.class", stderr: "" };
    const r = spawnSync("java", ["-cp", tree, "RtMain"], { encoding: "utf8", timeout: 30_000 });
    return { status: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
  },
  { baseline: "clean" },
);

function isIntegrityRejection(res) {
  const text = (res.stdout || "") + (res.stderr || "");
  return /integrity binding mismatch|self-seal|seal verification failed|hash mismatch/i.test(text);
}

// ---------------------------------------------------------------------------
// per-format additive-layer removal checks
// ---------------------------------------------------------------------------
function checkAdditiveRemoval(name, strippedDir, stripReport) {
  // Checks what unbla PROMISES to remove: the reversible additive deception
  // layers. Woven-in declarations (reachable from live code) are allowed to
  // remain — but the strip report must then list them as residual (contract
  // checked below).
  const problems = [];
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) { walk(p); continue; }
      if (!/\.(js|cjs|mjs|html|ts)$/.test(e)) continue;
      const text = readFileSync(p, "utf8");
      if (/sourceMappingURL=(enclave|nitro):\/\//.test(text)) problems.push(`${e}: honey sourcemap`);
      if (/\(function _initRuntimeContextService[A-Za-z0-9_]*\(\)/.test(text)) problems.push(`${e}: runtime carrier IIFE`);
      // void decoy discards: pure/BLA-named/confined ones MUST be removed.
      // State-mutating decoys woven into live code may remain, but only when
      // the strip report lists them as residual (honest-residual contract).
      const voidLines = (text.match(/^\s*void\s+[A-Za-z_]/gm) || []).length;
      if (voidLines > 0 && !(stripReport && Array.isArray(stripReport.residual) && stripReport.residual.some((r) => /void-decoy/i.test(r)))) {
        problems.push(`${e}: ${voidLines} void decoy discard(s) remain and are not reported as residual`);
      }
    }
  };
  walk(strippedDir);

  // Residual-report contract: if BLA-shaped woven declarations or
  // register-machine code remain in stripped JS, the report must say so.
  const wovenRemain = [];
  const walk2 = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) { walk2(p); continue; }
      if (!/\.(js|cjs|mjs)$/.test(e)) continue;
      const text = readFileSync(p, "utf8");
      if (/_interlockSafetyCorpus|_reg\s*\[|Math\.imul\s*\(/.test(text)) wovenRemain.push(e);
    }
  };
  walk2(strippedDir);
  if (wovenRemain.length > 0 && !(stripReport && stripReport.residual && stripReport.residual.length > 0)) {
    problems.push(`woven BLA code remains in ${wovenRemain.join(", ")} but strip report lists no residual`);
  }

  if (name === "sqlite-products") {
    let DatabaseSync = null;
    try { DatabaseSync = createRequire(import.meta.url)("node:sqlite").DatabaseSync; } catch { /* Node < 22.5 */ }
    if (!DatabaseSync) {
      recordNote(`${name}: node:sqlite unavailable — honey-table check skipped`);
    } else {
      const db = new DatabaseSync(join(strippedDir, "data.sqlite"));
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
      db.close();
      const honey = tables.filter((t) => /enclave|attestation|lease|redaction|diagnostic|canary/i.test(t));
      if (honey.length) problems.push(`honey tables remain: ${honey.join(", ")}`);
    }
  }
  if (name === "safetensors-model") {
    const buf = readFileSync(join(strippedDir, "model.safetensors"));
    const hlen = Number(buf.readBigUInt64LE(0));
    const header = JSON.parse(buf.subarray(8, 8 + hlen).toString("utf8"));
    const decoyKeys = Object.keys(header).filter((k) => /^bla\.|^enclave\./.test(k) || (header[k] && header[k].enclave_topology_seal));
    if (decoyKeys.length) problems.push(`decoy keys remain: ${decoyKeys.join(", ")}`);
  }
  if (name === "beam-calc") {
    const beamPath = join(strippedDir, "calc.beam");
    if (!existsSync(beamPath)) {
      problems.push("calc.beam missing from stripped tree");
    } else {
      const buf = readFileSync(beamPath);
      // Chunk walk: no decoy chunk (payload starting with the shield marker),
      // no BLA canary/tarpit atoms left in the atom table.
      const MARKER = Buffer.from("[BLA-BEAM-SHIELD]", "utf8");
      let at = 12;
      let atomPayload = null;
      let atomIsUtf8 = false;
      while (at + 8 <= buf.length) {
        const cname = buf.subarray(at, at + 4).toString("latin1");
        const size = buf.readUInt32BE(at + 4);
        const payload = buf.subarray(at + 8, at + 8 + size);
        if (payload.subarray(0, MARKER.length).equals(MARKER)) problems.push(`decoy chunk ${cname} remains`);
        if (cname === "AtU8" || cname === "Atom") { atomPayload = payload; atomIsUtf8 = cname === "AtU8"; }
        at += 8 + size + ((4 - (size % 4)) % 4);
      }
      if (atomPayload) {
        const declared = atomPayload.readInt32BE(0);
        const compact = atomIsUtf8 && declared < 0;
        const count = compact ? -declared : declared;
        let a = 4;
        for (let i = 0; i < count && a < atomPayload.length; i++) {
          const first = atomPayload[a];
          let len;
          if (compact) {
            if ((first & 0x08) === 0) { len = first >> 4; a += 1; }
            else { len = ((first >> 5) << 8) | atomPayload[a + 1]; a += 2; }
          } else { len = first; a += 1; }
          const nm = atomPayload.subarray(a, a + len).toString("latin1");
          if (/^bla_beam_canary$|^\[BLA-BEAM-SHIELD\]$|^bla_tarpit_atom_|^PROTECTED_CANARY_CREDENTIAL|^TRANSPORT_ENDPOINT|^TRANSPORT_QUERY_CONFLICT|^_COGNITIVE_ARMOR_INTERLOCK/.test(nm) || (nm.startsWith("_") && nm.includes("Remediation"))) {
            problems.push(`BLA atom remains: ${nm.slice(0, 40)}`);
          }
          a += len;
        }
      }
    }
  }
  if (name === "android-dex") {
    const dex = findFileLoose(strippedDir, /^classes\.dex$/);
    if (!dex) {
      problems.push("classes.dex missing from stripped tree");
    } else {
      const buf = readFileSync(dex);
      const s = buf.toString("latin1");
      const desc = s.match(/Lcom\/enclave\/[A-Za-z0-9_\/$]+;/g);
      if (desc && desc.length) problems.push(`${desc.length} enclave decoy descriptor(s) remain`);
      if (s.includes("Lcom/enclave/sgx/TeeAttestationBridge;")) problems.push("TeeAttestationBridge anchor remains");
      if (s.includes("ENCLAVE-ATTESTATION-GUARD") || s.includes("verifyEnclaveAttestationSeal")) {
        problems.push("deception markers remain in DEX");
      }
    }
  }
  if (name === "plist-entitlements") {
    const plists = readdirSync(strippedDir).filter((f) => f.endsWith(".plist")).sort();
    if (plists.length === 0) {
      problems.push("no plists in stripped tree");
    }
    for (const f of plists) {
      const p = join(strippedDir, f);
      const buf = readFileSync(p);
      if (buf.subarray(0, 8).toString("latin1") === "bplist00") {
        // binary plist: check via plistlib (independent parser)
        const script = [
          "import plistlib, json, sys",
          "with open(sys.argv[1], 'rb') as fh:",
          "    print(json.dumps(sorted(plistlib.load(fh).keys())))",
        ].join("\n");
        const r = spawnSync("python3", ["-c", script, p], { encoding: "utf8", timeout: 30_000 });
        if (r.status !== 0) {
          problems.push(`${f}: plistlib failed on stripped binary plist: ${r.stderr.slice(0, 80)}`);
          continue;
        }
        const keys = JSON.parse(r.stdout.trim());
        if (keys.some((k) => /^BLA/.test(k))) problems.push(`${f}: BLA keys remain: ${keys.filter((k) => /^BLA/.test(k)).slice(0, 3).join(", ")}`);
        for (const k of ["CFBundleIdentifier", "CFBundleName", "LSMinimumSystemVersion", "NSHighResolutionCapable"]) {
          if (!keys.includes(k)) problems.push(`${f}: original key lost: ${k}`);
        }
      } else {
        const text = buf.toString("utf8");
        const blaKeys = text.match(/<key>\s*BLA[A-Za-z0-9_]*/g) || [];
        if (blaKeys.length) problems.push(`${f}: BLA plist keys remain: ${blaKeys.slice(0, 3).join(", ")}`);
        // original keys must survive
        for (const k of ["CFBundleIdentifier", "CFBundleName", "LSMinimumSystemVersion", "NSHighResolutionCapable"]) {
          if (!text.includes(`<key>${k}</key>`)) problems.push(`${f}: original key lost: ${k}`);
        }
      }
    }
  }
  if (name === "asar-app") {
    const asar = findFileLoose(strippedDir, /\.asar$/);
    if (!asar) {
      problems.push("app.asar missing from stripped tree");
    } else {
      let parsed;
      try {
        parsed = parseAsar(readFileSync(asar));
      } catch (e) {
        problems.push(`stripped asar unparseable: ${e.message}`);
        parsed = null;
      }
      if (parsed) {
        const paths = Object.keys(parsed.files);
        if (!paths.includes("main.js")) problems.push("main.js lost from archive");
        const EXHAUSTION_RE = /(^|\/)enclave\/shards\/batch-\d+\/ring0-slot-/;
        const decoyPaths = paths.filter((p) => EXHAUSTION_RE.test(p) || /BLA|enclave/i.test(p));
        if (decoyPaths.length) problems.push(`decoy entries remain: ${decoyPaths.slice(0, 3).join(", ")} (+${Math.max(0, decoyPaths.length - 3)})`);
        const MARKERS = ["BLA_PROTECTED", "bla_verify_weave", "-seal/v", "RECONSTRUCTION_LEDGER_STATE"];
        for (const [p, buf] of Object.entries(parsed.files)) {
          const s = buf.toString("latin1");
          if (MARKERS.some((m) => s.includes(m))) problems.push(`BLA marker remains in ${p}`);
        }
      }
    }
  }
  if (name === "archive-shield") {
    // BLA's archive shield is entry-additive + member-trailer based: the
    // stripped archives must keep every original entry (decoded bytes
    // identical — the DEX member trailer reversed) and carry zero decoy
    // entries / planted-xref markers.
    for (const f of ["probe.zip", "probe.apk"]) {
      const p = join(strippedDir, f);
      if (!existsSync(p)) {
        problems.push(`${f} missing from stripped tree`);
        continue;
      }
      let entries;
      try {
        entries = parseZipFiles(readFileSync(p));
      } catch (e) {
        problems.push(`stripped ${f} unparseable: ${e.message}`);
        continue;
      }
      for (const e of entries) {
        if (isBlaDecoyEntryName(e.name)) problems.push(`${f}: decoy entry ${e.name} remains`);
        if (/^classes\d+\.dex$/.test(e.name) && e.data.toString("latin1").includes("BLA-DEX-XREF-V1")) {
          problems.push(`${f}: planted xref dex ${e.name} remains`);
        }
      }
      if (!entries.some((e) => e.name === "main.js")) problems.push(`${f}: main.js lost from archive`);
      if (!entries.some((e) => e.name === "classes.dex")) problems.push(`${f}: classes.dex lost from archive`);
    }
  }
  if (name === "native-elf" || name === "native-pe" || name === "native-macho") {
    // BLA's native shield is additive for unsigned binaries: the appended
    // trailer / mapped .enclave segment/section is removed byte-exactly, so
    // the stripped file must equal the clean fixture.
    const pairs = name === "native-elf"
      ? [["probe-bin", /^probe-bin$/], ["libprobe.so", /^libprobe\.so$/]]
      : name === "native-pe" ? [["probe.exe", /\.exe$/]] : [["probe-macho", /^probe-macho$/]];
    for (const [file, re] of pairs) {
      const p = findFileLoose(strippedDir, re);
      if (!p) { problems.push(`${file} missing from stripped tree`); continue; }
      const buf = readFileSync(p);
      const s = buf.toString("latin1");
      if (s.includes("\0.dep-v0\0")) problems.push(`${file}: BLA trailer marker remains`);
      if (s.includes("enclave_guard.rs")) problems.push(`${file}: BLA rustc decoy lines remain`);
      if (name === "native-pe" && /\.enclave/.test(s)) problems.push(`${file}: .enclave section name remains`);
      const cleanPath = join(fixturesRoot, name, "clean", file);
      if (existsSync(cleanPath)) {
        if (!buf.equals(readFileSync(cleanPath))) {
          problems.push(`stripped ${file} differs from clean fixture (additive layers not fully removed or original damaged)`);
        }
      }
      // Structural sanity: the stripped file must still parse as its format.
      if (name === "native-elf" && (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45)) {
        problems.push(`stripped ${file} lost its ELF magic`);
      }
      if (name === "native-pe" && (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a)) {
        problems.push(`stripped ${file} lost its PE magic`);
      }
      if (name === "native-macho" && buf.length < 28) {
        problems.push(`stripped ${file} is truncated`);
      }
    }
  }
  if (name === "uf2-firmware") {
    const uf2 = findFileLoose(strippedDir, /\.uf2$/);
    if (!uf2) {
      problems.push("firmware.uf2 missing from stripped tree");
    } else {
      const buf = readFileSync(uf2);
      const s = buf.toString("latin1");
      if (s.includes("[BLA-UF2-SHIELD]")) problems.push("BLA UF2 shield marker remains");
      // Additive contract: BLA preserved the original blocks byte-exact, so
      // the stripped image must be byte-identical to the clean fixture.
      const cleanPath = join(fixturesRoot, name, "clean", "firmware.uf2");
      if (existsSync(cleanPath)) {
        if (!buf.equals(readFileSync(cleanPath))) problems.push("stripped firmware differs from clean fixture (additive layers not fully removed or original damaged)");
      }
      // Structural: every remaining block must have valid magics.
      if (buf.length === 0 || buf.length % 512 !== 0) {
        problems.push(`stripped firmware is not a 512-byte block container (${buf.length} bytes)`);
      }
    }
  }
  if (name === "pcap-capture") {
    const pcap = findFileLoose(strippedDir, /\.pcap$/);
    if (!pcap) {
      problems.push("probe.pcap missing from stripped tree");
    } else {
      const buf = readFileSync(pcap);
      const s = buf.toString("latin1");
      if (s.includes("[BLA-PCAP-SHIELD]")) problems.push("BLA pcap shield marker remains");
      if (s.includes("BLA-PCAP-Shield/1.0")) problems.push("BLA pcap user-agent remains");
      // Additive contract: BLA preserved the original records byte-exact, so
      // the stripped capture must be byte-identical to the clean fixture.
      const cleanPath = join(fixturesRoot, name, "clean", "probe.pcap");
      if (existsSync(cleanPath)) {
        if (!buf.equals(readFileSync(cleanPath))) problems.push("stripped capture differs from clean fixture (additive layers not fully removed or original damaged)");
      }
      // Structural: global header magic + record table must tile the file.
      if (buf.length < 24) {
        problems.push("stripped capture is truncated");
      } else {
        const magic = buf.readUInt32LE(0);
        if (magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) problems.push("stripped capture lost its global header magic");
        let at = 24;
        while (at + 16 <= buf.length) {
          const incl = buf.readUInt32LE(at + 8);
          if (at + 16 + incl > buf.length) { problems.push("stripped capture record table does not tile"); break; }
          at += 16 + incl;
        }
        if (at !== buf.length) problems.push("stripped capture has trailing bytes outside the record table");
      }
    }
  }
  if (name === "evm-vault") {
    const evm = findFileLoose(strippedDir, /\.evm$/);
    if (!evm) {
      problems.push("vault.evm missing from stripped tree");
    } else {
      const buf = readFileSync(evm);
      const s = buf.toString("latin1");
      if (s.includes("[BLA-EVM-SHIELD]")) problems.push("BLA EVM shield marker remains");
      if (s.includes("bla_evm_canary")) problems.push("BLA EVM canary field remains");
      if (buf.length > 4096) problems.push(`stripped artifact suspiciously large: ${buf.length} bytes`);
    }
  }
  if (name === "ptx-kernels") {
    const ptx = findFileLoose(strippedDir, /\.ptx$/);
    if (!ptx) {
      problems.push("kernels.ptx missing from stripped tree");
    } else {
      const text = readFileSync(ptx, "utf8");
      if (text.includes("BLA-PTX-SHIELD")) problems.push("PTX shield marker remains");
      if (/bla_tarpit_kernel_/.test(text)) problems.push("tarpit kernels remain");
      if (/^\/\/ DIAG: /m.test(text)) problems.push("DIAG comments remain");
      const entries = (text.match(/\.entry\s+\w+/g) || []);
      if (entries.length !== 1) problems.push(`expected exactly 1 .entry, found ${entries.length}`);
      if (!text.includes("vec_add")) problems.push("original vec_add kernel lost");
    }
  }
  return problems;
}
function findFileLoose(dir, re) {
  let found = null;
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (e === ".bla-state") continue;
      if (statSync(p).isDirectory()) walk(p);
      else if (re.test(e) && !found) found = p;
    }
  };
  walk(dir);
  return found;
}

function recordNote(msg) { console.log(`  ◌ note: ${msg}`); }

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
console.log(`unbla harness — fixtures: ${fixturesRoot}`);
console.log(`work dir: ${workRoot}\n`);

let failures = 0;
let sealedCount = 0;

for (const name of fixtures) {
  const fixtureDir = join(fixturesRoot, name);
  const hardenedDir = join(fixtureDir, "hardened");
  const cleanDir = join(fixtureDir, "clean");
  console.log(`\n[${name}]`);
  if (!existsSync(hardenedDir)) { record(name, "layout", "fail", "no hardened/ dir"); failures++; continue; }

  // 1. detect hardened
  const det = runUnbla(["detect", hardenedDir, "--json"]);
  let detReport = null;
  try { detReport = JSON.parse(det.stdout); } catch { /* not json */ }
  if (det.status === 2 && detReport && /confirmed|likely/.test(detReport.verdict || "")) {
    record(name, "detect-hardened", "pass", `verdict=${detReport.verdict} score=${detReport.totalScore}`);
  } else {
    record(name, "detect-hardened", "fail", `exit=${det.status} verdict=${detReport?.verdict}`);
    failures++;
    continue; // no point stripping what we can't detect
  }

  // 2. detect clean (false-positive gate)
  if (existsSync(cleanDir)) {
    const detClean = runUnbla(["detect", cleanDir, "--json"]);
    let cleanReport = null;
    try { cleanReport = JSON.parse(detClean.stdout); } catch { /* */ }
    if (detClean.status === 0 && cleanReport?.verdict === "clean") {
      record(name, "detect-clean", "pass");
    } else {
      record(name, "detect-clean", "fail", `exit=${detClean.status} verdict=${cleanReport?.verdict}`);
      failures++;
    }
  }

  // 3. strip (JSON report for the residual contract)
  const strippedDir = join(workRoot, `${name}-stripped`);
  const stripRes = runUnbla(["strip", hardenedDir, "--out", strippedDir, "--json", "--resolve"]);
  if (stripRes.status !== 0) {
    record(name, "strip", "fail", `exit=${stripRes.status} ${stripRes.stderr.slice(0, 120)}`);
    failures++;
    continue;
  }
  let stripReport = null;
  try { stripReport = JSON.parse(stripRes.stdout); } catch { /* */ }
  const strippedFiles = countFiles(strippedDir);
  record(name, "strip", "pass", `${strippedFiles.files} files`);
  // 3b. self-verification — the stripped artifact must prove success on its
  // own (format invariants + decoy-trait absence). This is the release gate;
  // clean-fixture comparisons below are additional experiment oracles, never
  // the criterion. Real users have no clean baseline.
  const unverified = (stripReport?.filesWritten || []).filter((f) => f.verified !== true);
  if (unverified.length === 0 && (stripReport?.filesWritten || []).length > 0) {
    record(name, "self-verify", "pass");
  } else {
    record(name, "self-verify", "fail", unverified.map((f) => `${f.rel}: ${(f.verification || []).join("; ")}`).join(" | ") || "no files verified");
    failures++;
  }

  // 4. additive-layer removal + residual-report contract
  const additiveProblems = checkAdditiveRemoval(name, strippedDir, stripReport);
  if (additiveProblems.length === 0) {
    record(name, "additive-removal", "pass");
  } else {
    record(name, "additive-removal", "fail", additiveProblems.join("; "));
    failures++;
  }

  // 5. equivalence
  const runner = runners[name];
  if (!runner) {
    record(name, "equivalence", "pass", "no runner (report-only format)");
    continue;
  }
  // Clean-baseline runners compare the stripped tree against the ORIGINAL
  // clean tree (see runner notes above); default baseline is the hardened tree.
  let baseDir = hardenedDir;
  if (runner.baseline === "clean") {
    if (!existsSync(cleanDir)) {
      record(name, "equivalence", "pass", "no clean tree for baseline (degraded)");
      continue;
    }
    baseDir = cleanDir;
  }
  const before = runner(baseDir);
  if (before == null) { record(name, "equivalence", "fail", "runner returned null"); failures++; continue; }
  const after = runner(strippedDir);
  if (after == null) { record(name, "equivalence", "fail", "runner returned null on stripped"); failures++; continue; }

  const sameOut = before.stdout === after.stdout;
  const sameStatus = before.status === after.status;
  if (sameOut && sameStatus) {
    record(name, "equivalence", "pass", `exit=${after.status}`);
  } else if (sealedTolerant.has(name) && isIntegrityRejection(after)) {
    record(name, "equivalence", "pass", "sealed (integrity binding rejects modification — honest outcome)");
    sealedCount++;
  } else {
    // Include truncated stdout snippets — a bare "stdout DIFFERS" is not
    // diagnosable from CI logs alone (e.g. crashing baseline vs running
    // artifact both exit 1 but print different things).
    const snip = (s) => JSON.stringify((s || "").slice(0, 100));
    const detail = sameOut
      ? "same"
      : `DIFFERS before=${snip(before.stdout)} after=${snip(after.stdout)}`;
    record(name, "equivalence", "fail", `before exit=${before.status} after exit=${after.status}; stdout ${detail}`);
    failures++;
  }
}

function countFiles(dir) {
  let files = 0;
  const walk = (d) => { for (const e of readdirSync(d)) { const p = join(d, e); statSync(p).isDirectory() ? walk(p) : files++; } };
  walk(dir);
  return { files };
}

// ---------------------------------------------------------------------------
// summary
// ---------------------------------------------------------------------------
const total = results.length;
const passed = results.filter((r) => r.status === "pass").length;
console.log("\n" + "=".repeat(72));
console.log(`harness result: ${passed}/${total} checks passed, ${failures} failures, ${sealedCount} sealed-by-design`);
if (!keep) rmSync(workRoot, { recursive: true, force: true });
else console.log(`work dir kept: ${workRoot}`);
process.exit(failures === 0 ? 0 : 1);