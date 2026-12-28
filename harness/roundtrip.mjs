#!/usr/bin/env node
/**
 * unbla — protect → unprotect round-trip gate.
 *
 * Users never have the original artifact, and BLA's own example trees are not
 * authoritative originals. This gate therefore authors its OWN pristine inputs
 * (never copied from BLA's challenge/examples and never read from the fixture
 * matrix), runs BLA protect (`harden`) on them itself, runs `unbla strip`, and
 * proves recovery without trusting any baseline BLA ships:
 *
 *   our authored original → bla harden (fresh seed) → unbla strip → compare
 *
 * Per format it asserts:
 *   1. detect-original   — unbla does not false-positive on our original
 *   2. detect-hardened   — our BLA-hardened output is detected (fresh seed)
 *   3. strip + verified  — unbla strip succeeds and every file self-verifies
 *   4. recovery          — additive formats restore our original BYTE-EXACT;
 *                          woven/transformative formats restore the authored
 *                          content/behaviour and must list an honest residual
 *
 * Run on every BLA update (and before every release):
 *   npm run roundtrip
 *   node harness/roundtrip.mjs [--bla-src <path>] [--family <id>] [--verbose] [--keep]
 */
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  cpSync,
  rmSync,
  existsSync,
  readdirSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { findWeavablePython3 } from "./weavable-python.mjs";
import { writeZipArchive, parseZipFiles, extractZipToDir } from "./zip-lib.mjs";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { buildAsar } from "./asar-lib.mjs";
import { buildTestWasmWithXorMaskPack } from "../src/strippers/wasm.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const argv = process.argv.slice(2);
const argVal = (flag) => {
  const i = argv.indexOf(flag);
  return i >= 0 ? argv[i + 1] : undefined;
};
const blaSrc = resolve(argVal("--bla-src") || process.env.BLA_SRC || resolve(repoRoot, "..", "bla-src"));
const blaCli = join(blaSrc, "dist", "cli.js");
const unblaCli = join(repoRoot, "bin", "unbla.js");
const onlyFamily = argVal("--family");
const verbose = argv.includes("--verbose");
const keep = argv.includes("--keep");

if (!existsSync(blaCli)) {
  console.error(`error: BLA CLI not found at ${blaCli}. Build BLA (npm install && npm run build) or pass --bla-src.`);
  process.exit(1);
}
const workRoot = mkdtempSync(join(tmpdir(), "unbla-roundtrip-"));
let failures = 0;
let skipped = 0;
let passed = 0;
const rows = [];

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
function runNode(args, opts = {}) {
  return spawnSync(process.execPath, args, {
    encoding: "utf8",
    timeout: opts.timeout ?? 180_000,
    cwd: opts.cwd,
    env: opts.env ?? process.env,
  });
}
function listFiles(root) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d).sort()) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(p.slice(root.length + 1));
    }
  };
  walk(root);
  return out;
}
function readRel(root, rel) {
  const p = join(root, rel);
  return existsSync(p) ? readFileSync(p) : null;
}
function detect(tree) {
  const r = runNode([unblaCli, "detect", tree, "--json"]);
  let report = null;
  try { report = JSON.parse(r.stdout); } catch { /* not json */ }
  return { status: r.status, verdict: report?.verdict, score: report?.totalScore };
}
/** Harden a copy of our original with BLA; overlay untouched support files. */
function hardenTree(originalDir, seed, extraArgs = []) {
  const work = join(workRoot, `work-${seed}`);
  rmSync(work, { recursive: true, force: true });
  cpSync(originalDir, work, { recursive: true });
  const out = mkdtempSync(join(tmpdir(), "unbla-rt-harden-"));
  const args = [blaCli, "harden", ".", "--intensity", "bankrupt", "--seed", seed, ...extraArgs, "--output", out];
  const r = runNode(args, { cwd: work, env: { ...process.env, BLA_STATE_DIR: join(out, ".bla-state") }, timeout: 600_000 });
  if (r.status !== 0) {
    rmSync(work, { recursive: true, force: true });
    throw new Error(`bla harden failed (exit ${r.status}): ${(r.stderr || r.stdout || "").trim().slice(0, 300)}`);
  }
  const hardenedDir = join(workRoot, `hardened-${seed}`);
  rmSync(hardenedDir, { recursive: true, force: true });
  cpSync(out, hardenedDir, { recursive: true });
  rmSync(out, { recursive: true, force: true });
  rmSync(join(hardenedDir, ".bla-state"), { recursive: true, force: true });
  rmSync(join(hardenedDir, "bla-harden-summary.json"), { force: true });
  // BLA's --output is a partial mirror: carry over untouched support files.
  const overlay = (src, dest) => {
    for (const e of readdirSync(src)) {
      if (e.startsWith(".")) continue;
      const s = join(src, e);
      const d = join(dest, e);
      if (statSync(s).isDirectory()) {
        mkdirSync(d, { recursive: true });
        overlay(s, d);
      } else if (!existsSync(d)) {
        cpSync(s, d);
      }
    }
  };
  overlay(originalDir, hardenedDir);
  rmSync(work, { recursive: true, force: true });
  return hardenedDir;
}
// BLA >= 3.10.15 refuses to harden an Authenticode-signed .NET assembly
// (appending decoy metadata past EOF would invalidate the signature): it
// reports a skipped protection (CLI exit 2) and writes a byte-exact copy.
// This helper runs the real BLA CLI and asserts exactly that contract.
function hardenExpectSkip(originalDir, seed) {
  const work = join(workRoot, `work-skip-${seed}`);
  rmSync(work, { recursive: true, force: true });
  cpSync(originalDir, work, { recursive: true });
  const out = mkdtempSync(join(tmpdir(), "unbla-rt-skip-"));
  const args = [blaCli, "harden", ".", "--intensity", "bankrupt", "--seed", seed, "--output", out];
  const r = runNode(args, { cwd: work, env: { ...process.env, BLA_STATE_DIR: join(out, ".bla-state") }, timeout: 600_000 });
  const hardenedDir = join(workRoot, `hardened-skip-${seed}`);
  rmSync(hardenedDir, { recursive: true, force: true });
  cpSync(out, hardenedDir, { recursive: true });
  rmSync(join(hardenedDir, ".bla-state"), { recursive: true, force: true });
  rmSync(join(hardenedDir, "bla-harden-summary.json"), { force: true });
  rmSync(work, { recursive: true, force: true });
  rmSync(out, { recursive: true, force: true });
  const byteIdentical = bytesIdentical(originalDir, hardenedDir).ok;
  return {
    ok: r.status !== 0 && byteIdentical,
    exitStatus: r.status,
    byteIdentical,
    hardenedDir,
    detail: `bla exit=${r.status}, byte-identical=${byteIdentical}`,
  };
}
function stripTree(hardenedDir, tag) {
  const out = join(workRoot, `stripped-${tag}`);
  rmSync(out, { recursive: true, force: true });
  const r = runNode([unblaCli, "strip", hardenedDir, "--out", out, "--resolve", "--json"]);
  let report = null;
  try { report = JSON.parse(r.stdout); } catch { /* not json */ }
  return { status: r.status, report, stderr: r.stderr, out };
}
function runTool(cmd, args, opts = {}) {
  return spawnSync(cmd, args, { encoding: "utf8", timeout: 300_000, ...opts });
}
function hasTool(cmd) {
  try {
    const r = spawnSync("sh", ["-c", `command -v ${cmd}`], { encoding: "utf8" });
    return r.status === 0;
  } catch { return false; }
}
function findZig() {
  // PATH shim first, but verify it actually runs (mise shims may have no version)
  const probe = (bin) => {
    try {
      const r = spawnSync(bin, ["version"], { encoding: "utf8", timeout: 20_000 });
      return r.status === 0 && !!r.stdout;
    } catch { return false; }
  };
  if (hasTool("zig") && probe("zig")) return "zig";
  try {
    const base = join(process.env.HOME || "", ".local", "share", "mise", "installs", "zig");
    if (existsSync(base)) {
      const versions = readdirSync(base).sort().reverse();
      for (const v of versions) {
        const p = join(base, v, "bin", "zig");
        if (existsSync(p) && probe(p)) return p;
      }
    }
  } catch { /* ignore */ }
  return null;
}
function hasNpm(mod) {
  try { createRequire(import.meta.url)(mod); return true; } catch { return false; }
}
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
function bytesIdentical(originalDir, strippedDir, ignore = []) {
  const orig = listFiles(originalDir).filter((f) => !ignore.includes(f));
  const got = listFiles(strippedDir);
  const missing = orig.filter((f) => !got.includes(f));
  const extra = got.filter((f) => !orig.includes(f));
  if (missing.length || extra.length) {
    return { ok: false, detail: `missing=[${missing.join(",")}] extra=[${extra.join(",")}]` };
  }
  for (const rel of orig) {
    const a = readFileSync(join(originalDir, rel));
    const b = readFileSync(join(strippedDir, rel));
    if (!a.equals(b)) {
      return { ok: false, detail: `${rel} differs (${a.length}B original vs ${b.length}B stripped)` };
    }
  }
  return { ok: true, detail: `${orig.length} file(s) byte-identical` };
}
function compareCommand(cmd, args, originalDir, strippedDir) {
  const a = runTool(cmd, args(originalDir), { cwd: originalDir });
  const b = runTool(cmd, args(strippedDir), { cwd: strippedDir });
  if (a.status !== b.status || a.stdout !== b.stdout) {
    return { ok: false, detail: `behaviour differs: original exit=${a.status} ${JSON.stringify(a.stdout)} vs stripped exit=${b.status} ${JSON.stringify(b.stdout)}` };
  }
  return { ok: true, detail: `behaviour identical (exit=${b.status})` };
}
// Hard functional guardrail: if the HARDENED (protected) artifact runs, the
// STRIPPED (un-bloated) artifact must run with identical behaviour. Stripping
// must never break runnable code. A family opts in with a `runner(tree)` that
// returns { status, stdout } (or null when it cannot run the artifact).
function functionalGuardrail(fam, hardenedDir, strippedDir) {
  if (!fam.runner) return { ok: true, detail: "no runner" };
  let H = null;
  let S = null;
  try { H = fam.runner(hardenedDir); } catch { H = null; }
  try { S = fam.runner(strippedDir); } catch { S = null; }
  if (H === null || S === null) return { ok: true, detail: "runner unavailable" };
  if (H.status !== 0) return { ok: true, detail: `hardened not runnable (exit=${H.status}); guardrail vacuous` };
  if (S.status !== H.status || S.stdout !== H.stdout) {
    return { ok: false, detail: `GUARDRAIL VIOLATION: hardened runs (exit=${H.status}) but stripped differs (exit=${S.status} ${JSON.stringify(S.stdout)})` };
  }
  return { ok: true, detail: `hardened+stripped run identically (exit=${S.status})` };
}
function anchorsPresent(strippedDir, anchors) {
  const all = listFiles(strippedDir).map((f) => readFileSync(join(strippedDir, f))).map((b) => b.toString("latin1")).join("\n");
  const missing = anchors.filter((a) => !all.includes(a));
  return missing.length === 0 ? { ok: true } : { ok: false, missing };
}

// ---------------------------------------------------------------------------
// fresh authored inputs (not BLA-provided, not the fixture matrix)
// ---------------------------------------------------------------------------
const RT = "unbla-roundtrip-authored"; // provenance marker in our own content

function buildJsApp(dir) {
  mkdirSync(join(dir, "dist"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "rt-calc", version: "2.0.0", main: "dist/run.js" }, null, 2) + "\n");
  writeFileSync(
    join(dir, "dist", "calc.js"),
    `'use strict';\n// ${RT}\nfunction mix(x) {\n  return ((x * 2654435761) >>> 0).toString(16).padStart(8, "0");\n}\nfunction total(items) {\n  return items.reduce((a, b) => a + b, 0);\n}\nmodule.exports = { mix, total };\n`,
  );
  writeFileSync(
    join(dir, "dist", "run.js"),
    `'use strict';\nconst { mix, total } = require("./calc");\nconsole.log("total=" + total([4, 8, 15, 16]));\nconsole.log("mix=" + mix(123456));\n`,
  );
}
function buildJsLiterals(dir) {
  writeFileSync(
    join(dir, "vault.js"),
    `#!/usr/bin/env node\n'use strict';\nconst ENDPOINT = "https://rt-gate.example.test/api/verify";\nconst FALLBACK = "https://rt-gate.example.test/api/backup";\nconst TOKEN = "rt-token-7c1e9a4d2f8b3c60";\nconsole.log(ENDPOINT, FALLBACK, TOKEN, 6 * 7);\n`,
  );
}
function buildTsLiterals(dir) {
  writeFileSync(
    join(dir, "check.ts"),
    `interface Gate { host: string; port: number; }\nconst HOST = "https://rt-ts.example.test/status";\nfunction uri(g: Gate): string { return g.host + ":" + String(g.port); }\nconsole.log(uri({ host: HOST, port: 8443 }), "rt-ts-secret-9182".length);\n`,
  );
}
function buildHtmlPanel(dir) {
  writeFileSync(
    join(dir, "panel.html"),
    `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>rt panel</title></head>\n<body><div id="out">ready</div>\n<script>\n'use strict';\nvar PANEL_URL = "https://rt-html.example.test/p";\nvar PANEL_KEY = "rt-html-token-5521";\ndocument.getElementById("out").textContent = PANEL_URL + PANEL_KEY;\n</script>\n</body></html>\n`,
  );
}
function buildBrowserSeal(dir) {
  // Browser bundle (JS referenced from HTML, uses browser globals) so BLA's
  // opt-in --browser-self-seal binding is installed (3.15+).
  writeFileSync(
    join(dir, "index.html"),
    `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>rt browser seal</title><script src="app.js"></script></head><body></body></html>\n`,
  );
  writeFileSync(
    join(dir, "app.js"),
    `'use strict';\nfunction add(a, b) { return a + b; }\nfunction tag() { return "rt-browser-seal"; }\nvar out = tag() + ":" + add(20, 22);\nwindow.__probe = out;\ndocument.title = out;\n`,
  );
}
function buildPython(dir) {
  writeFileSync(
    join(dir, "policy.py"),
    `#!/usr/bin/env python3\n"""${RT} — python policy probe."""\nimport sys\ndef accepts(code):\n    return code == "rt-9081" or len(code) == 8\ndef main():\n    print("accept" if accepts(sys.argv[1]) else "reject")\n    return 0\nif __name__ == "__main__":\n    sys.exit(main())\n`,
  );
}
function buildPyc(dir) {
  // Author a .py, compile it to a real .pyc with the host CPython, then drop
  // the source so the tree holds only the bytecode artifact BLA protects.
  const src = join(dir, "probe.py");
  writeFileSync(
    src,
    `"""${RT} — python bytecode probe."""\n` +
    `def compute(x):\n    t = 0\n    for i in range(x):\n        t += i * 2\n    return t\n` +
    `class Widget:\n    def __init__(self, n):\n        self.n = n\n    def greet(self):\n        return "hello " + self.n\n` +
    `if __name__ == "__main__":\n    print(compute(5), Widget("world").greet())\n`,
  );
  execFileSync(
    "python3",
    ["-c", `import py_compile; py_compile.compile(${JSON.stringify(src)}, cfile=${JSON.stringify(join(dir, "probe.pyc"))}, doraise=True)`],
    { stdio: "pipe" },
  );
  rmSync(src);
}
function buildPycWeave(dir) {
  // Author a .py whose constants are SHARED across functions (so BLA's weave
  // reconstructs owner/holder tuples), compile it with a WEAVABLE CPython
  // (3.11/3.12 — the only magics BLA weaves), then drop the source. The tree
  // holds only the bytecode artifact BLA protects.
  const py = findWeavablePython3();
  if (!py) throw new Error("no weavable CPython (3.11/3.12)");
  const src = join(dir, "probe.py");
  writeFileSync(
    src,
    `"""${RT} — python bytecode weave probe."""\n` +
    `def label():\n    return "unbla-weave-probe"\n` +
    `def ratio():\n    return 2.5\n` +
    `def coords():\n    return (7, 11)\n` +
    `def compute(x):\n    t = 0\n    for i in range(x):\n        t += i * 2\n    return t\n` +
    `def same_label():\n    return "unbla-weave-probe"\n` +
    `def same_ratio():\n    return 2.5\n` +
    `def same_coords():\n    return (7, 11)\n` +
    `if __name__ == "__main__":\n    print(label(), same_label(), ratio(), same_ratio(), coords(), same_coords(), compute(5))\n`,
  );
  execFileSync(
    py,
    ["-c", `import py_compile; py_compile.compile(${JSON.stringify(src)}, cfile=${JSON.stringify(join(dir, "probe.pyc"))}, doraise=True)`],
    { stdio: "pipe" },
  );
  rmSync(src);
}
function buildArchiveShield(dir) {
  // Author a canonical ZIP + an APK-shaped ZIP, each carrying a real .dex
  // member (our own compiled artifact from the android-dex fixture family).
  // BLA's archive shield appends decoy entries and hardens .dex members with
  // an appended trailer; the stripper excises the decoys and reverses the
  // member trailer, re-serializing canonically (semantic recovery).
  const dexSrc = join(repoRoot, "harness", "fixtures", "android-dex", "clean", "classes.dex");
  const dex = readFileSync(dexSrc);
  writeFileSync(
    join(dir, "probe.zip"),
    writeZipArchive([
      { name: "main.js", data: Buffer.from('console.log("zip-probe-ok");\n', "utf8"), method: 8 },
      { name: "config/settings.json", data: Buffer.from(JSON.stringify({ probe: RT, level: 7 }), "utf8"), method: 8 },
      { name: "classes.dex", data: dex, method: 8 },
    ]),
  );
  writeFileSync(
    join(dir, "probe.apk"),
    writeZipArchive([
      { name: "AndroidManifest.xml", data: Buffer.from('<?xml version="1.0" encoding="utf-8"?>\n<manifest package="com.unbla.probe"/>\n', "utf8"), method: 8 },
      { name: "main.js", data: Buffer.from('console.log("apk-probe-ok");\n', "utf8"), method: 8 },
      { name: "classes.dex", data: dex, method: 8 },
    ]),
  );
}
function runArchiveShield(tree) {
  // Extract each archive and run its entry script — the functional
  // guardrail's "runs" for a container artifact.
  let status = 0;
  let out = "";
  for (const f of ["probe.zip", "probe.apk"]) {
    const p = join(tree, f);
    if (!existsSync(p)) return { status: 2, stdout: `no ${f}` };
    const dir = mkdtempSync(join(tmpdir(), "unbla-rt-arch-"));
    try {
      extractZipToDir(readFileSync(p), dir);
      const r = spawnSync(process.execPath, [join(dir, "main.js")], { encoding: "utf8", timeout: 60_000 });
      status = status || (r.status ?? 1);
      out += (r.stdout || "").trim() + "|";
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return { status, stdout: out };
}
function buildJvm(dir) {
  // Author a .java with a nested helper (two class files), compile with javac,
  // then drop the source so the tree holds only the .class artifacts.
  const src = join(dir, "RtMain.java");
  writeFileSync(
    src,
    `public class RtMain {\n` +
    `    static class Helper {\n        String tag() { return "sub"; }\n    }\n` +
    `    public static void main(String[] args) {\n` +
    `        int t = 0;\n        for (int i = 0; i < 5; i++) t += i * 2;\n` +
    `        System.out.println("rt " + t + " " + new Helper().tag());\n` +
    `    }\n` +
    `}\n`,
  );
  execFileSync("javac", [src], { stdio: "pipe" });
  rmSync(src);
}
function buildSourcemap(dir) {
  writeFileSync(
    join(dir, "app.js"),
    `'use strict';\n// ${RT}\nfunction shout(name) {\n  return "hi " + name;\n}\nconsole.log(shout("roundtrip"));\n`,
  );
  writeFileSync(
    join(dir, "app.js.map"),
    JSON.stringify({ version: 3, file: "app.js", sourceRoot: "", sources: ["app.js"], names: [], mappings: "AAAA;ACCA" }) + "\n",
  );
}
function buildPlistElectronSkip(dir) {
  // Electron .app bundle Info.plist pinning ElectronAsarIntegrity: BLA 3.15+
  // leaves it byte-exact (protectionSkipped, CLI exit 2) so the ASAR-integrity
  // table and bundle code signature stay intact. unbla must report it clean
  // and strip nothing.
  mkdirSync(join(dir, "Probe.app", "Contents"), { recursive: true });
  writeFileSync(
    join(dir, "Probe.app", "Contents", "Info.plist"),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      "<dict>",
      "  <key>CFBundleIdentifier</key>",
      "  <string>com.roundtrip.probe</string>",
      "  <key>CFBundleExecutable</key>",
      "  <string>Probe</string>",
      "  <key>ElectronAsarIntegrity</key>",
      "  <dict>",
      "    <key>Resources/app.asar</key>",
      "    <dict>",
      "      <key>algorithm</key>",
      "      <string>SHA256</string>",
      "      <key>hash</key>",
      "      <string>0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</string>",
      "    </dict>",
      "  </dict>",
      "</dict>",
      "</plist>",
      "",
    ].join("\n"),
  );
}
function buildPlist(dir) {
  writeFileSync(
    join(dir, "Info.plist"),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      "<dict>",
      "  <key>CFBundleIdentifier</key>",
      "  <string>com.roundtrip.tool</string>",
      "  <key>CFBundleName</key>",
      "  <string>RoundtripTool</string>",
      "  <key>LSMinimumSystemVersion</key>",
      "  <string>14.2</string>",
      "  <key>NSHighResolutionCapable</key>",
      "  <true/>",
      "</dict>",
      "</plist>",
      "",
    ].join("\n"),
  );
  // Binary counterpart: BLA re-serializes bplist00 containers, so the
  // stripped result is checked semantically (plistlib content equality).
  const script = [
    "import plistlib, sys",
    "d = {",
    "    'CFBundleIdentifier': 'com.roundtrip.tool',",
    "    'CFBundleName': 'RoundtripTool',",
    "    'LSMinimumSystemVersion': '14.2',",
    "    'NSHighResolutionCapable': True,",
    "}",
    "with open(sys.argv[1], 'wb') as f:",
    "    plistlib.dump(d, f, fmt=plistlib.FMT_BINARY)",
  ].join("\n");
  runTool("python3", ["-c", script, join(dir, "probe-binary.plist")]);
}
function buildPtx(dir) {
  const ptx = [
    "//",
    `// ${RT} — probe kernel`,
    "//",
    ".version 8.1",
    ".target sm_86",
    ".address_size 64",
    "",
    ".visible .entry rt_probe(",
    "\t.param .u64 rt_in,",
    "\t.param .u64 rt_out",
    ")",
    "{",
    "\t.reg .u64 %rd<4>;",
    "\tld.param.u64 \t%rd1, [rt_in];",
    "\tld.global.u64 \t%rd2, [%rd1];",
    "\tst.global.u64 \t[%rd1], %rd2;",
    "\tret;",
    "}",
    "",
  ].join("\n");
  writeFileSync(join(dir, "probe.ptx"), ptx);
}
function buildUf2(dir) {
  const blocks = [];
  const n = 5;
  for (let i = 0; i < n; i++) {
    const b = Buffer.alloc(512, 0);
    const payload = Buffer.from(`${RT} uf2 block ${i} payload\n`, "utf8");
    b.writeUInt32LE(0x0a324655, 0);
    b.writeUInt32LE(0x9e5d5157, 4);
    b.writeUInt32LE(0, 8);
    b.writeUInt32LE(i * 512, 12);
    b.writeUInt32LE(payload.length, 16);
    b.writeUInt32LE(i, 20);
    b.writeUInt32LE(n, 24);
    b.writeUInt32LE(0xe48bff56, 28);
    payload.copy(b, 32);
    b.writeUInt32LE(0x0ab16f30, 508);
    blocks.push(b);
  }
  writeFileSync(join(dir, "image.uf2"), Buffer.concat(blocks));
}
function ipv4Checksum(header) {
  let sum = 0;
  for (let i = 0; i < header.length; i += 2) sum += header.readUInt16BE(i);
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
}
function ethernetFrame(proto, l4) {
  const eth = Buffer.alloc(14);
  eth.write("aaaaaaaaaaaa", 0, "hex");
  eth.write("bbbbbbbbbbbb", 6, "hex");
  eth.writeUInt16BE(0x0800, 12);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(20 + l4.length, 2);
  ip[8] = 64;
  ip[9] = proto;
  ip.write("0a000001", 12, "hex");
  ip.write("0a000002", 16, "hex");
  ip.writeUInt16BE(ipv4Checksum(ip), 10);
  return Buffer.concat([eth, ip, l4]);
}
function buildPcap(dir) {
  const global = Buffer.alloc(24);
  global.writeUInt32LE(0xa1b2c3d4, 0);
  global.writeUInt16LE(2, 4);
  global.writeUInt16LE(4, 6);
  global.writeUInt32LE(65535, 16);
  global.writeUInt32LE(1, 20);
  const frames = [
    (() => {
      const tcp = Buffer.alloc(20);
      tcp.writeUInt16BE(41000, 0);
      tcp.writeUInt16BE(80, 2);
      tcp[12] = 5 << 4;
      tcp[13] = 0x18;
      return ethernetFrame(6, Buffer.concat([tcp, Buffer.from(`GET /rt-probe HTTP/1.1\r\nHost: rt.internal\r\n\r\n`, "utf8")]));
    })(),
    (() => {
      const udp = Buffer.alloc(8);
      udp.writeUInt16BE(41001, 0);
      udp.writeUInt16BE(53, 2);
      udp.writeUInt16BE(8 + 12, 4);
      return ethernetFrame(17, Buffer.concat([udp, Buffer.from("rt-dns-probe", "utf8")]));
    })(),
  ];
  const parts = [global];
  frames.forEach((frame, i) => {
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1800000000 + i, 0);
    h.writeUInt32LE(frame.length, 8);
    h.writeUInt32LE(frame.length, 12);
    parts.push(h, frame);
  });
  writeFileSync(join(dir, "capture.pcap"), Buffer.concat(parts));
}
function buildEvm(dir) {
  const require = createRequire(import.meta.url);
  const solc = require("solc");
  const out = JSON.parse(
    solc.compile(
      JSON.stringify({
        language: "Solidity",
        sources: {
          "Meter.sol": {
            content: `contract Meter { function value() external pure returns (uint256) { return 17; } }\n`,
          },
        },
        settings: {
          optimizer: { enabled: true },
          outputSelection: { "*": { "*": ["evm", "deployedBytecode"] } },
        },
      }),
    ),
  );
  const err = (out.errors || []).find((e) => e.severity === "error");
  if (err) throw new Error(err.formattedMessage.slice(0, 120));
  const hex0 = out.contracts["Meter.sol"].Meter.evm.deployedBytecode.object;
  const hex = hex0.startsWith("0x") ? hex0.slice(2) : hex0;
  writeFileSync(join(dir, "meter.evm"), Buffer.from(hex, "hex"));
}
function buildBeam(dir) {
  const erl = join(workRoot, "rt_health.erl");
  writeFileSync(erl, ["-module(rt_health).", "-export([pulse/1]).", "pulse(X) -> X * 3 + 1.", ""].join("\n"));
  try {
    execFileSync("erlc", ["-o", dir, erl], { stdio: "pipe" });
  } finally {
    rmSync(erl, { force: true });
  }
}
function buildSqlite(dir) {
  const db = new DatabaseSync(join(dir, "notes.sqlite"));
  db.exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, score REAL)");
  db.exec("INSERT INTO notes VALUES (1, 'first authored note', 1.5), (2, 'second authored note', 2.25), (3, 'third authored note', 3.75)");
  db.close();
}
function buildSafetensors(dir) {
  const data = Buffer.alloc(48);
  for (let i = 0; i < 12; i++) data.writeFloatLE(i * 0.5 + 0.25, i * 4);
  const header = { board: { dtype: "F32", shape: [3, 4], data_offsets: [0, 48] }, __metadata__: { format: "pt", note: RT } };
  const hj = Buffer.from(JSON.stringify(header), "utf8");
  const sb = Buffer.alloc(8);
  sb.writeBigUInt64LE(BigInt(hj.length));
  writeFileSync(join(dir, "model.safetensors"), Buffer.concat([sb, hj, data]));
}
function buildGguf(dir) {
  const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const i64 = (v) => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v)); return b; };
  const kvStr = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(8), u64(v.length), Buffer.from(v)]);
  const kvU32 = (k, v) => Buffer.concat([u64(k.length), Buffer.from(k), u32(4), u32(v)]);
  const kvs = Buffer.concat([
    kvStr("general.name", "roundtrip-model"),
    kvStr("general.architecture", "llama"),
    kvU32("general.alignment", 32),
  ]);
  const tname = Buffer.from("proj_weight");
  const tinfo = Buffer.concat([u64(tname.length), tname, u32(2), u64(3), u64(2), u32(0), i64(0)]);
  const head = Buffer.concat([Buffer.from("GGUF"), u32(3), u64(1), u64(3), kvs, tinfo]);
  const pad = (32 - (head.length % 32)) % 32;
  const data = Buffer.alloc(24);
  for (let i = 0; i < 6; i++) data.writeFloatLE(i + 1.0, i * 4);
  writeFileSync(join(dir, "model.gguf"), Buffer.concat([head, Buffer.alloc(pad), data]));
}
function buildAsarArchive(dir) {
  const archive = buildAsar({
    "main.js": `console.log("rt-asar", 8 + 9);\n`,
    "package.json": `{"name":"rt-asar","version":"0.3.0","main":"main.js"}\n`,
    "data.json": `{"mode":"roundtrip"}\n`,
  });
  writeFileSync(join(dir, "app.asar"), archive);
}
function buildWasm(dir) {
  // (module (func (export "answer") (result i32) (i32.const 7)))
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x0a, 0x01, 0x06, 0x61, 0x6e, 0x73, 0x77, 0x65, 0x72, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x07, 0x0b,
  ]);
  writeFileSync(join(dir, "counter.wasm"), wasm);
}
function buildWasmXor(dir) {
  const { bytes } = buildTestWasmWithXorMaskPack({
    salt: 0x13572468,
    rounds: 37,
    words: [0x11111111, 0x22222222, 0x33333333, 0x44444444],
  });
  writeFileSync(join(dir, "masked.wasm"), bytes);
}
function dexAdler32(bytes) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}
function buildDex(dir) {
  const HEADER = 112;
  const data = Buffer.alloc(64, 0x42);
  const dataOff = HEADER;
  const mapOff = dataOff + data.length;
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
  b.writeUInt32LE(total, 32);
  b.writeUInt32LE(HEADER, 36);
  b.writeUInt32LE(0x12345678, 40);
  b.writeUInt32LE(mapOff, 52);
  b.writeUInt32LE(data.length, 104);
  b.writeUInt32LE(dataOff, 108);
  data.copy(b, dataOff);
  mapBytes.copy(b, mapOff);
  const sha1 = createHash("sha1").update(b.subarray(32)).digest();
  sha1.copy(b, 12);
  b.writeUInt32LE(dexAdler32(b.subarray(12)), 8);
  writeFileSync(join(dir, "classes.dex"), b);
}
function buildIl2cppProbe(dir) {
  // Unity IL2CPP global-metadata.dat: v29-style header (magic + version,
  // zeroed section pairs) + a body with NUL runs. BLA's mobile-game shield
  // appends a decoy trailer; stripping must restore the container byte-exact.
  const hdr = Buffer.alloc(256);
  hdr.writeUInt32LE(0xfab11baf, 0);
  hdr.writeUInt32LE(29, 4);
  const body = Buffer.concat([
    Buffer.from(`${RT} il2cpp probe stringpool\0`, "utf8"),
    Buffer.alloc(64, 0),
    Buffer.from("class-table-fake-entry\0", "utf8"),
    Buffer.alloc(128, 0x5a),
  ]);
  writeFileSync(join(dir, "global-metadata.dat"), Buffer.concat([hdr, body]));
}
function buildNativeElf(dir) {
  const src = join(workRoot, "rt_probe.c");
  const lib = join(workRoot, "rt_lib.c");
  writeFileSync(src, "int rt_probe(void){return 9;}\nint main(void){return rt_probe();}\n");
  writeFileSync(lib, "int rt_lib(void){return 9;}\n");
  execFileSync("gcc", ["-o", join(dir, "probe-bin"), src], { stdio: "pipe" });
  execFileSync("gcc", ["-shared", "-fPIC", "-o", join(dir, "libprobe.so"), lib], { stdio: "pipe" });
  rmSync(src, { force: true });
  rmSync(lib, { force: true });
}
function zigTargets() {
  return findZig();
}
function buildNativePe(dir) {
  const src = join(workRoot, "rt_probe_pe.c");
  writeFileSync(src, "int rt_probe(void){return 9;}\nint main(void){return rt_probe();}\n");
  execFileSync(zigTargets(), ["cc", "-target", "x86_64-windows-gnu", "-o", join(dir, "probe.exe"), src], { stdio: "pipe" });
  rmSync(join(dir, "probe.pdb"), { force: true });
  rmSync(src, { force: true });
}
function buildNativeMacho(dir) {
  const src = join(workRoot, "rt_probe_macho.c");
  writeFileSync(src, "int rt_probe(void){return 9;}\nint main(void){return rt_probe();}\n");
  execFileSync(zigTargets(), ["cc", "-target", "x86_64-macos-none", "-o", join(dir, "probe-macho"), src], { stdio: "pipe" });
  rmSync(src, { force: true });
}
function buildDotnet(dir) {
  // dotnet names the assembly after the project directory -> must be "app"
  const work = join(workRoot, "dotnet-app", "app");
  rmSync(join(workRoot, "dotnet-app"), { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  execFileSync("dotnet", ["new", "console", "-o", ".", "--force"], { cwd: work, stdio: "pipe" });
  execFileSync("dotnet", ["build", "-c", "Release"], { cwd: work, stdio: "pipe" });
  let dll = null;
  for (const tfm of readdirSync(join(work, "bin", "Release"))) {
    const p = join(work, "bin", "Release", tfm, "app.dll");
    if (existsSync(p)) { dll = p; break; }
  }
  if (!dll) throw new Error("no built app.dll");
  cpSync(dll, join(dir, "app.dll"));
  rmSync(join(workRoot, "dotnet-app"), { recursive: true, force: true });
}
// Synthetic Authenticode-signed managed assembly: a minimal, structurally
// valid PE32 carrying a CLR header (BSJB metadata root) plus a certificate
// directory entry (Data Directory 4) pointing at a fake cert table at EOF.
// BLA >= 3.10.15 refuses to harden it — appending decoy metadata past EOF
// would invalidate the Authenticode digest — and passes it through byte-exact
// with a protectionSkipped report (CLI exit 2). Pure Node: no dotnet SDK and
// no signing tool required, mirroring BLA's own dotnet-authenticode-append-guard
// fixture. Ground-truthed against a real `bla harden` run.
function buildDotnetSignedSkip(dir) {
  const rawDataOffset = 0x200;
  const buf = Buffer.alloc(Math.max(0x400, rawDataOffset + 0x200), 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x14c, 0x84); // Machine = I386
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt16LE(0xe0, 0x94); // SizeOfOptionalHeader = 224
  const opt = 0x98;
  buf.writeUInt16LE(0x10b, opt); // PE32 magic
  buf.writeUInt32LE(0x1000, opt + 32); // SectionAlignment
  buf.writeUInt32LE(0x200, opt + 36); // FileAlignment
  buf.writeUInt32LE(0x400, opt + 56); // SizeOfImage
  buf.writeUInt32LE(0x200, opt + 60); // SizeOfHeaders
  buf.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
  const clrDir = opt + 96 + 14 * 8; // Data Directory 14 = CLR runtime header
  buf.writeUInt32LE(0x2000, clrDir);
  buf.writeUInt32LE(0x48, clrDir + 4);
  const sec = opt + 0xe0; // section table
  buf.write(".text\0\0\0", sec, "latin1");
  buf.writeUInt32LE(0x200, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x2000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // SizeOfRawData
  buf.writeUInt32LE(rawDataOffset, sec + 20); // PointerToRawData
  // IMAGE_COR20_HEADER at the raw data offset; metadata root 0x48 bytes in.
  buf.writeUInt32LE(0x48, rawDataOffset); // cb
  buf.writeUInt16LE(2, rawDataOffset + 0x04); // MajorRuntimeVersion
  buf.writeUInt16LE(5, rawDataOffset + 0x06); // MinorRuntimeVersion
  buf.writeUInt32LE(0x2048, rawDataOffset + 0x08); // MetaData RVA
  buf.writeUInt32LE(0x40, rawDataOffset + 0x0c); // MetaData size
  buf.writeUInt32LE(0x01, rawDataOffset + 0x10); // COMIMAGE_FLAGS_ILONLY
  buf.write("BSJB", rawDataOffset + 0x48, "ascii"); // metadata root
  // Authenticode certificate directory (Data Directory 4): file offset + size.
  const certDir = opt + 96 + 4 * 8;
  buf.writeUInt32LE(buf.length, certDir);
  buf.writeUInt32LE(8, certDir + 4);
  writeFileSync(join(dir, "app.dll"), Buffer.concat([buf, Buffer.alloc(8, 0x5a)]));
}

function checkPlist({ originalDir, strippedDir }) {
  const script = ["import plistlib, json, sys", "for path in sys.argv[1:]:", "    with open(path, 'rb') as f:", "        print(json.dumps(plistlib.load(f), sort_keys=True, default=str))"].join("\n");
  const files = ["Info.plist", "probe-binary.plist"];
  const a = runTool("python3", ["-c", script, ...files.map((f) => join(originalDir, f))]);
  const b = runTool("python3", ["-c", script, ...files.map((f) => join(strippedDir, f))]);
  if (a.status !== 0 || b.status !== 0) return { ok: false, detail: `plistlib failed: ${b.stderr.slice(0, 120)}` };
  const same = a.stdout.trim() === b.stdout.trim();
  return { ok: same, detail: same ? "plist content identical (XML + binary)" : "plist content differs" };
}
function checkSqlite({ originalDir, strippedDir }) {
  const dump = (p) => {
    const db = new DatabaseSync(p, { readOnly: true });
    const objs = db.prepare("SELECT type,name,sql FROM sqlite_master ORDER BY type,name").all();
    const tables = {};
    for (const o of objs.filter((x) => x.type === "table")) {
      tables[o.name] = db.prepare(`SELECT * FROM "${o.name}" ORDER BY rowid`).all();
    }
    db.close();
    return JSON.stringify({ objs, tables });
  };
  const a = dump(join(originalDir, "notes.sqlite"));
  const b = dump(join(strippedDir, "notes.sqlite"));
  return a === b ? { ok: true, detail: "sqlite schema + rows identical" } : { ok: false, detail: "sqlite logical content differs" };
}
function checkWasmBehavior(extra) {
  return ({ originalDir, strippedDir }) => {
    const probe = (p) => {
      const script = [
        "const fs=require('fs');",
        "const b=fs.readFileSync(process.env.RT_WASM);",
        "(async()=>{",
        "  const {instance}=await WebAssembly.instantiate(b,{});",
        "  const ex=Object.keys(instance.exports);",
        "  const fn=ex.find(k=>typeof instance.exports[k]==='function');",
        "  const out={exports:ex.length, call: fn ? instance.exports[fn]() : null};",
        "  console.log(JSON.stringify(out));",
        "})().catch(e=>{console.error(String(e));process.exit(1);});",
      ].join("\n");
      const r = runTool(process.execPath, ["-e", script], { env: { ...process.env, RT_WASM: join(p) } });
      return { status: r.status, stdout: (r.stdout || "").trim(), stderr: r.stderr };
    };
    const findWasm = (d) => join(d, readdirSync(d).find((f) => f.endsWith(".wasm")));
    const a = probe(findWasm(originalDir));
    const b = probe(findWasm(strippedDir));
    if (a.status !== 0 || b.status !== 0) return { ok: false, detail: `wasm run failed: ${b.stderr.slice(0, 120)}` };
    const parse = (s) => { try { return JSON.parse(s); } catch { return null; } };
    const ja = parse(a.stdout), jb = parse(b.stdout);
    if (!ja || !jb || ja.call !== jb.call) return { ok: false, detail: `wasm behaviour differs: ${a.stdout} vs ${b.stdout}` };
    if (extra) return extra({ originalDir, strippedDir, behavior: `${ja.call}` });
    return { ok: true, detail: `wasm behaviour identical (export returned ${jb.call})` };
  };
}
function extractAsarFiles(asarPath) {
  const b = readFileSync(asarPath);
  const headerSize = b.readUInt32LE(4);
  const jsonLen = b.readUInt32LE(12);
  const root = JSON.parse(b.subarray(16, 16 + jsonLen).toString("utf8"));
  const base = 8 + headerSize;
  const files = {};
  const walk = (dir, prefix) => {
    for (const [name, node] of Object.entries(dir.files || {})) {
      if (node.files) { walk(node, prefix + name + "/"); continue; }
      if (node.link !== undefined || node.unpacked) continue;
      files[prefix + name] = Buffer.from(b.subarray(base + Number(node.offset), base + Number(node.offset) + Number(node.size)));
    }
  };
  walk(root, "");
  return files;
}

// ---------------------------------------------------------------------------
// round-trip family table
// ---------------------------------------------------------------------------
const FAMILIES = [
  {
    id: "js-app", format: "javascript", build: buildJsApp, mode: "woven",
    check: ({ originalDir, strippedDir }) =>
      compareCommand(process.execPath, (d) => [join(d, "dist", "run.js")], originalDir, strippedDir),
    runner: (tree) => runTool(process.execPath, [join(tree, "dist", "run.js")], { cwd: tree }),
  },
  {
    // Stage-2 recipe from BLA's own crackme playbook (discussion #170):
    // self-seal + sidecar entanglement + structural weave decoys. The
    // stripped app must still RUN (integrity gates neutralised, labelled)
    // and the coupled string decodes must resolve in the sandbox.
    id: "js-stage2", format: "javascript", build: buildJsApp, mode: "woven",
    hardenArgs: ["--self-seal", "--sidecar-entangle", "--weave-decoys"],
    check: ({ originalDir, strippedDir }) =>
      compareCommand(process.execPath, (d) => [join(d, "dist", "run.js")], originalDir, strippedDir),
    runner: (tree) => runTool(process.execPath, [join(tree, "dist", "run.js")], { cwd: tree }),
  },
  {
    id: "js-literals", format: "javascript", build: buildJsLiterals, mode: "woven",
    check: ({ originalDir, strippedDir }) =>
      compareCommand(process.execPath, (d) => [join(d, "vault.js")], originalDir, strippedDir),
    runner: (tree) => runTool(process.execPath, [join(tree, "vault.js")], { cwd: tree }),
  },
  {
    id: "ts-literals", format: "typescript", build: buildTsLiterals, mode: "woven",
    check: ({ originalDir, strippedDir }) =>
      compareCommand(process.execPath, (d) => [join(d, "check.ts")], originalDir, strippedDir),
  },
  {
    id: "html-panel", format: "html", build: buildHtmlPanel, mode: "woven",
    check: ({ originalDir, strippedDir }) => {
      const probe = (d) => {
        const html = readFileSync(join(d, "panel.html"), "utf8");
        const m = html.match(/<script>([\s\S]*?)<\/script>/);
        if (!m) return { status: 1, stdout: "", stderr: "no inline script" };
        const script =
          "global.document={getElementById:()=>({set textContent(v){global.__out=v}})};\n" +
          m[1] + "\nconsole.log(global.__out);\n";
        const f = join(workRoot, `html-probe-${createHash("sha256").update(script).digest("hex").slice(0, 12)}.js`);
        writeFileSync(f, script);
        return runTool(process.execPath, [f]);
      };
      const a = probe(originalDir);
      const b = probe(strippedDir);
      if (a.status !== 0 || b.status !== 0) return { ok: false, detail: `inline script failed: ${String(b.stderr || b.error || "unknown").slice(0, 160)}` };
      if (a.stdout !== b.stdout) return { ok: false, detail: `panel output differs: ${JSON.stringify(a.stdout)} vs ${JSON.stringify(b.stdout)}` };
      return { ok: true, detail: `inline script result identical (${b.stdout.trim()})` };
    },
  },
  {
    id: "js-browser-seal", format: "javascript", build: buildBrowserSeal, mode: "woven",
    hardenArgs: ["--browser-self-seal"],
    check: ({ originalDir, strippedDir }) => {
      const probe = (d) => {
        const runner = join(workRoot, `browser-seal-probe-${createHash("sha256").update(d).digest("hex").slice(0, 12)}.js`);
        writeFileSync(
          runner,
          "global.window = {};\nglobal.document = { title: '', head: { textContent: '' } };\nrequire(process.argv[2]);\nconsole.log(global.window.__probe, global.document.title);\n",
        );
        return runTool(process.execPath, [runner, join(d, "app.js")]);
      };
      const a = probe(originalDir);
      const b = probe(strippedDir);
      if (a.status !== 0 || b.status !== 0) return { ok: false, detail: `browser-seal app failed: ${String(b.stderr || b.error || "unknown").slice(0, 160)}` };
      if (a.stdout !== b.stdout) return { ok: false, detail: `browser-seal output differs: ${JSON.stringify(a.stdout)} vs ${JSON.stringify(b.stdout)}` };
      return { ok: true, detail: `browser-self-seal output identical (${b.stdout.trim()})` };
    },
  },
  {
    id: "python-probe", format: "python", build: buildPython, mode: "bytes",
    check: null,
  },
  {
    id: "sourcemap-pair", format: "sourcemap", build: buildSourcemap, mode: "woven",
    check: ({ originalDir, strippedDir }) => {
      const cmd = compareCommand(process.execPath, (d) => [join(d, "app.js")], originalDir, strippedDir);
      if (!cmd.ok) return cmd;
      try {
        const m = JSON.parse(readFileSync(join(strippedDir, "app.js.map"), "utf8"));
        if (m.version !== 3) return { ok: false, detail: "map version invalid" };
      } catch (e) {
        return { ok: false, detail: `map unparseable: ${e.message}` };
      }
      return { ok: true, detail: "behaviour identical; map parses" };
    },
  },
  {
    id: "plist-info", format: "plist", build: buildPlist, mode: "semantic",
    check: checkPlist,
  },
  {
    id: "ptx-probe", format: "ptx", build: buildPtx, mode: "bytes",
    check: null,
  },
  {
    id: "uf2-image", format: "uf2", build: buildUf2, mode: "bytes",
    check: null,
  },
  {
    id: "pcap-probe", format: "pcap", build: buildPcap, mode: "bytes",
    check: null,
  },
  {
    id: "evm-contract", format: "evm", build: buildEvm, mode: "bytes", toolCheck: () => hasNpm("solc"), toolName: "solc (npm)",
    check: null,
  },
  {
    id: "beam-module", format: "beam", build: buildBeam, mode: "bytes", tool: "erlc",
    check: null,
  },
  {
    id: "sqlite-notes", format: "sqlite", build: buildSqlite, mode: "semantic",
    check: checkSqlite,
  },
  {
    id: "safetensors-board", format: "safetensors", build: buildSafetensors, mode: "bytes",
    check: null,
  },
  {
    id: "gguf-model", format: "gguf", build: buildGguf, mode: "bytes",
    check: null,
  },
  {
    id: "asar-archive", format: "asar", build: buildAsarArchive, mode: "semantic",
    check: ({ originalDir, strippedDir }) => {
      try {
        const a = extractAsarFiles(join(originalDir, "app.asar"));
        const b = extractAsarFiles(join(strippedDir, "app.asar"));
        const keys = Object.keys(a).sort();
        const got = Object.keys(b).sort();
        if (JSON.stringify(keys) !== JSON.stringify(got)) return { ok: false, detail: `asar entries differ: ${keys.join(",")} vs ${got.join(",")}` };
        for (const k of keys) {
          if (!a[k].equals(b[k])) {
            // embedded JS may retain woven decoys; JSON metadata must match
            return { ok: false, detail: `asar entry ${k} differs (${a[k].length}B original vs ${b[k].length}B stripped)` };
          }
        }
        return { ok: true, detail: `asar entries byte-identical (${keys.length})` };
      } catch (e) {
        return { ok: false, detail: `asar parse failed: ${e.message}` };
      }
    },
  },
  {
    // Sidecar-entangled Electron archive (discussion #170 layout): BLA moves
    // shards under enclave/shards/batch-*/, plants a decoy TEE bridge and a
    // .bla/sidecar.v1.json note, and weaves a fail-closed integrity IIFE into
    // the entry JS. After stripping: BLA artifacts gone, customer entries
    // intact, embedded app still runs.
    id: "asar-entangled", format: "asar", build: buildAsarArchive, mode: "semantic",
    hardenArgs: ["--sidecar-entangle"],
    check: ({ originalDir, strippedDir }) => {
      try {
        const a = extractAsarFiles(join(originalDir, "app.asar"));
        const b = extractAsarFiles(join(strippedDir, "app.asar"));
        const artifacts = Object.keys(b).filter(
          (n) => n.startsWith("enclave/shards/") || n === ".bla/sidecar.v1.json" || n === "enclave/hardware-tee-bridge.js",
        );
        if (artifacts.length > 0) return { ok: false, detail: `${artifacts.length} BLA artifact entries remain` };
        for (const k of Object.keys(a)) {
          if (!(k in b)) return { ok: false, detail: `customer entry ${k} missing after strip` };
        }
        for (const k of ["package.json", "data.json"]) {
          if (a[k] && !a[k].equals(b[k])) return { ok: false, detail: `asar entry ${k} differs` };
        }
        // embedded main.js must still run and print the same thing
        const tmp = mkdtempSync(join(workRoot, "asar-beh-"));
        const runMain = (files, tag) => {
          const d = join(tmp, tag);
          mkdirSync(d, { recursive: true });
          writeFileSync(join(d, "main.js"), files["main.js"]);
          return runTool(process.execPath, [join(d, "main.js")], { cwd: d });
        };
        const ra = runMain(a, "orig");
        const rb = runMain(b, "stripped");
        if (ra.status !== rb.status || ra.stdout !== rb.stdout) {
          return { ok: false, detail: `embedded app behaviour differs: ${JSON.stringify(ra.stdout)} vs ${JSON.stringify(rb.stdout)}` };
        }
        return { ok: true, detail: `asar entangled: artifacts removed, ${Object.keys(a).length} customer entries intact, embedded app behaviour identical` };
      } catch (e) {
        return { ok: false, detail: `asar check failed: ${e.message}` };
      }
    },
  },
  {
    id: "wasm-module", format: "wasm", build: buildWasm, mode: "woven",
    check: checkWasmBehavior(),
  },
  {
    id: "wasm-xor-mask", format: "wasm", build: buildWasmXor, mode: "woven", hardenArgs: ["--allow-wasm-xor-mask-sidecar"],
    check: checkWasmBehavior(({ behavior }) => {
      return { ok: true, detail: `wasm behaviour identical (export returned ${behavior})` };
    }),
  },
  {
    id: "android-dex", format: "dex", build: buildDex, mode: "bytes",
    check: null,
  },
  {
    id: "il2cpp-probe", format: "il2cpp", build: buildIl2cppProbe, mode: "bytes",
    check: null,
  },
  {
    id: "native-elf", format: "elf", build: buildNativeElf, mode: "bytes", tool: "gcc",
    check: null,
  },
  {
    id: "native-pe", format: "pe", build: buildNativePe, mode: "bytes", toolCheck: () => findZig() !== null, toolName: "zig",
    check: null,
  },
  {
    id: "native-macho", format: "macho", build: buildNativeMacho, mode: "bytes", toolCheck: () => findZig() !== null, toolName: "zig",
    check: null,
  },
  {
    id: "dotnet-managed", format: "dotnet", build: buildDotnet, mode: "bytes", tool: "dotnet",
    check: null,
  },
  {
    // BLA >= 3.10.15 keeps an Authenticode-signed .NET assembly byte-exact
    // instead of appending decoy metadata that would invalidate its signature
    // (protectionSkipped, CLI exit 2). unbla must report it clean and strip
    // nothing — no false positive, no corruption. Pure Node fixture.
    id: "dotnet-signed-skip", format: "dotnet", build: buildDotnetSignedSkip, mode: "bytes", expectSkip: true,
    check: null,
  },
  {
    // BLA 3.15+: an Electron .app Info.plist carrying ElectronAsarIntegrity is
    // left byte-exact (protectionSkipped, CLI exit 2) to preserve the ASAR
    // integrity contract / code signature. unbla must report it clean and strip
    // nothing — same honest skip contract as the signed .NET family.
    id: "plist-electron-skip", format: "plist", build: buildPlistElectronSkip, mode: "bytes", expectSkip: true,
    check: null,
  },
  {
    // BLA's Python shield appends a marshal decoy trailer after the root code
    // object (root written back byte-for-byte). Truncation recovers it exactly;
    // the runner enforces the functional guardrail (hardened .pyc runs => the
    // stripped .pyc runs identically).
    id: "pyc-probe", format: "pyc", build: buildPyc, mode: "bytes", tool: "python3",
    check: null,
    runner: (tree) => runTool("python3", [join(tree, "probe.pyc")], { cwd: tree }),
  },
  {
    // BLA's opt-in --weave-decoys splices decoy CODE objects into co_consts and
    // reconstructs the shared tuples (owner + backward-REF holders, elements
    // promoted). The pyc-weave stripper reverses this byte-exactly, so recovery
    // is bytes-identical. A .pyc is version-specific: the guardrail runs it with
    // a WEAVABLE CPython (3.11/3.12). Skipped when none is present.
    id: "pyc-weave-probe", format: "pyc", build: buildPycWeave, mode: "bytes",
    toolCheck: () => findWeavablePython3() !== null,
    toolName: "weavable CPython 3.11/3.12",
    hardenArgs: ["--weave-decoys"],
    check: null,
    runner: (tree) => runTool(findWeavablePython3(), [join(tree, "probe.pyc")], { cwd: tree }),
  },
  {
    // BLA's archive shield appends decoy entries (attestation manifest, canary
    // tokens, shadow stubs; unsigned APKs: R8 mapping decoys, decoy manifests,
    // planted JNI .so, planted classesN.dex) and hardens .dex members with a
    // trailer appended outside the declared data region. BLA rebuilds the
    // archive, so recovery is semantic: decoded entries byte-identical, decoys
    // excised. The runner extracts + runs the entry script (guardrail).
    id: "archive-shield", format: "zip", build: buildArchiveShield, mode: "semantic",
    toolCheck: () => existsSync(join(repoRoot, "harness", "fixtures", "android-dex", "clean", "classes.dex")),
    toolName: "android-dex fixture (classes.dex member)",
    hardenArgs: [],
    check: ({ originalDir, strippedDir }) => {
      try {
        for (const f of ["probe.zip", "probe.apk"]) {
          const a = parseZipFiles(readFileSync(join(originalDir, f)));
          const b = parseZipFiles(readFileSync(join(strippedDir, f)));
          const anames = a.map((e) => e.name).sort();
          const bnames = b.map((e) => e.name).sort();
          if (JSON.stringify(anames) !== JSON.stringify(bnames)) {
            return { ok: false, detail: `${f} entries differ: ${anames.join(",")} vs ${bnames.join(",")}` };
          }
          for (const e of a) {
            const s = b.find((x) => x.name === e.name);
            if (!s || !s.data.equals(e.data)) {
              return { ok: false, detail: `${f} entry ${e.name} differs (${e.data.length}B original vs ${s ? s.data.length : 0}B stripped)` };
            }
          }
        }
        return { ok: true, detail: "archive entries byte-identical (2 archives)" };
      } catch (e) {
        return { ok: false, detail: e.message };
      }
    },
    runner: (tree) => runArchiveShield(tree),
  },
  {
    // BLA's JVM shield appends decoy constant-pool entries + a trailing
    // BlaEnclaveDelegation class attribute. Removal restores the class bytes;
    // the runner enforces the functional guardrail (hardened classes run =>
    // the stripped classes run identically).
    id: "jvm-probe", format: "jvm", build: buildJvm, mode: "bytes", tool: "javac",
    check: null,
    runner: (tree) => runTool("java", ["-cp", tree, "RtMain"], { cwd: tree }),
  },
];

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------
const selected = onlyFamily ? FAMILIES.filter((f) => f.id === onlyFamily || f.format === onlyFamily) : FAMILIES;
if (selected.length === 0) {
  console.error(`no roundtrip family matches "${onlyFamily}"`);
  process.exit(2);
}
const seedBase = `unbla-roundtrip-${Date.now()}`;
for (const fam of selected) {
  const avail = fam.toolCheck ? fam.toolCheck() : fam.tool ? hasTool(fam.tool) : true;
  if (!avail) {
    skipped++;
    const label = fam.toolName || fam.tool || "tool";
    rows.push({ id: fam.id, format: fam.format, result: "SKIP", detail: `${label} unavailable` });
    console.log(`- ${fam.id} [${fam.format}]: SKIPPED (${label} unavailable)`);
    continue;
  }
  try {
    const originalDir = join(workRoot, `orig-${fam.id}`);
    mkdirSync(originalDir, { recursive: true });
    fam.build(originalDir);

    // 1. our original must not be detected as BLA-protected
    const dOrig = detect(originalDir);
    const detOrigOk = dOrig.status === 0 && dOrig.verdict === "clean";
    if (!detOrigOk) {
      failures++;
      rows.push({ id: fam.id, format: fam.format, result: "FAIL", detail: `detect-original verdict=${dOrig.verdict} score=${dOrig.score}` });
      console.log(`✗ ${fam.id} [${fam.format}]: false positive on authored original (verdict=${dOrig.verdict})`);
      continue;
    }

    // 2. harden our original with BLA ourselves
    const seed = `${seedBase}-${fam.id}`;

    // Skip family: BLA must refuse to harden (Authenticode-signed) and pass the
    // artifact through byte-exact. unbla then reports it clean and strips nothing.
    if (fam.expectSkip) {
      const skip = hardenExpectSkip(originalDir, seed);
      if (!skip.ok) {
        failures++;
        rows.push({ id: fam.id, format: fam.format, result: "FAIL", detail: `expected BLA skip, got ${skip.detail}` });
        console.log(`✗ ${fam.id} [${fam.format}]: expected BLA protectionSkipped, got ${skip.detail}`);
        continue;
      }
      const dHard = detect(skip.hardenedDir);
      const detHardOk = dHard.status === 0 && dHard.verdict === "clean";
      const strip = stripTree(skip.hardenedDir, fam.id);
      const stripOk = strip.status === 0 && strip.report !== null;
      const unverified = (strip.report?.filesWritten || []).filter((f) => f.verified !== true);
      const removedAny = (strip.report?.filesWritten || []).some((f) => (f.removed || []).length > 0);
      const recovery = bytesIdentical(originalDir, strip.out);
      const ok = detHardOk && stripOk && unverified.length === 0 && !removedAny && recovery.ok;
      if (ok) passed++;
      else failures++;
      const detail = [
        `bla-skip=${skip.detail}`,
        `detect-hardened=${dHard.verdict}/${dHard.score}`,
        `strip=${stripOk ? (removedAny ? "FAIL-removed-something" : "ok-nothing-removed") : "FAIL"}`,
        `recovery=${recovery.ok ? "ok" : "FAIL"} (${recovery.detail || ""})`,
      ].join("; ");
      rows.push({ id: fam.id, format: fam.format, result: ok ? "PASS" : "FAIL", detail });
      console.log(`${ok ? "✓" : "✗"} ${fam.id} [${fam.format}] ${detail}`);
      continue;
    }

    const hardenedDir = hardenTree(originalDir, seed, fam.hardenArgs || []);

    // 3. detect our freshly hardened artifact
    const dHard = detect(hardenedDir);
    const detHardOk = dHard.status === 2 && /confirmed|likely/.test(dHard.verdict || "");

    // 4. strip with unbla
    const strip = stripTree(hardenedDir, fam.id);
    const stripOk = strip.status === 0 && strip.report !== null;
    const unverified = (strip.report?.filesWritten || []).filter((f) => f.verified !== true);

    // 5. recovery check
    let recovery;
    if (!stripOk || unverified.length > 0) {
      recovery = { ok: false, mode: "strip-failed", detail: `exit=${strip.status} unverified=${unverified.length}` };
    } else if (fam.mode === "bytes") {
      recovery = { mode: "bytes", ...bytesIdentical(originalDir, strip.out) };
    } else {
      const base = fam.check
        ? fam.check({ originalDir, strippedDir: strip.out, report: strip.report })
        : { ok: true, detail: "no custom check" };
      // Woven/semantic families may differ from the original, but only with an
      // honest residual naming what could not be undone.
      const residual = strip.report.residual || [];
      const strictEqual = bytesIdentical(originalDir, strip.out).ok;
      if (base.ok && !strictEqual && fam.mode === "woven" && residual.length === 0) {
        recovery = { ok: false, mode: "silent-diff", detail: `${base.detail}; output differs from original but report lists NO residual` };
      } else {
        recovery = { mode: fam.mode, ...base };
      }
    }

    // Hard functional guardrail: hardened runs => stripped must run identically.
    const guardrail = functionalGuardrail(fam, hardenedDir, strip.out);
    const ok = detHardOk && stripOk && unverified.length === 0 && recovery.ok && guardrail.ok;
    if (ok) passed++;
    else failures++;
    const detail = [
      `detect-hardened=${dHard.verdict}/${dHard.score}`,
      `recovery=${recovery.ok ? "ok" : "FAIL"} (${recovery.mode}${recovery.detail ? `: ${recovery.detail}` : ""})`,
      `guardrail=${guardrail.ok ? "ok" : "FAIL"}${guardrail.detail !== "no runner" ? ` (${guardrail.detail})` : ""}`,
    ].join("; ");
    rows.push({ id: fam.id, format: fam.format, result: ok ? "PASS" : "FAIL", detail });
    console.log(`${ok ? "✓" : "✗"} ${fam.id} [${fam.format}] ${detail}`);
    if (!ok && verbose && strip.report) {
      console.log("    removed:", JSON.stringify((strip.report.filesWritten || []).flatMap((f) => f.removed || [])));
      console.log("    residual:", JSON.stringify(strip.report.residual || []));
    }
  } catch (e) {
    failures++;
    rows.push({ id: fam.id, format: fam.format, result: "FAIL", detail: e.message.slice(0, 200) });
    console.log(`✗ ${fam.id} [${fam.format}]: ERROR ${e.message.slice(0, 200)}`);
  }
}
console.log(
  `\nroundtrip: ${passed}/${selected.length} families passed, ${skipped} skipped, ${failures} failed (our originals → BLA ${existsSync(join(blaSrc, "package.json")) ? JSON.parse(readFileSync(join(blaSrc, "package.json"), "utf8")).version : "?"} harden → unbla strip)`,
);
if (keep) console.log(`workdir kept: ${workRoot}`);
else rmSync(workRoot, { recursive: true, force: true });
process.exit(failures === 0 ? 0 : 1);
