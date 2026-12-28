#!/usr/bin/env node
/**
 * unbla harness — non-baseline artifact probe.
 *
 * Our fixtures are our OWN authored inputs. BLA behavior drift can only break
 * real-world artifacts (3.15's WASM tokenizer gap surfaced only on a
 * Rust-compiled module; the DCE dangling-helper bug only on an HTML
 * browser-seal bundle). This optional (not deep-gate) probe runs INDEPENDENT
 * system artifacts / freshly compiled programs through
 *     original → bla harden → unbla strip → compare
 * and checks the reverse too: a clean independent artifact must detect
 * `clean` and strip to a byte-identical no-op.
 *
 * Usage: node harness/non-baseline-probe.mjs [--bla-src PATH]
 * Tools/fixtures that are absent are skipped (report says SKIP).
 * Exit: 0 = no failures; 1 = at least one failure.
 */
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync, statSync, copyFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const argv = process.argv.slice(2);
const ip = argv.indexOf("--bla-src");
const blaSrc = resolve(ip > -1 ? argv[ip + 1] : process.env.BLA_SRC || join(repoRoot, "..", "bla-src"));
const blaCli = join(blaSrc, "dist", "cli.js");
const unblaCli = join(repoRoot, "bin", "unbla.js");
const workRoot = mkdtempSync(join(tmpdir(), "unbla-nonbasis-"));

const rows = [];
let failed = 0;
const record = (name, status, detail) => {
  if (status === "FAIL") failed++;
  rows.push({ name, status, detail });
  console.log(`${status === "PASS" ? "✓" : status === "SKIP" ? "-" : "✗"} ${name}${detail ? ` — ${detail}` : ""}`);
};
const run = (cmd, args, opts = {}) => spawnSync(cmd, args, { encoding: "utf8", timeout: 300_000, ...opts });
const have = (cmd) => run("sh", ["-c", `command -v ${cmd}`]).status === 0;
function findZig() {
  if (have("zig") && run("zig", ["version"]).status === 0) return "zig";
  const base = join(process.env.HOME || "", ".local", "share", "mise", "installs", "zig");
  if (existsSync(base)) {
    for (const v of readdirSync(base).sort().reverse()) {
      const p = join(base, v, "bin", "zig");
      if (existsSync(p) && run(p, ["version"]).status === 0) return p;
    }
  }
  return null;
}
function findFile(paths) {
  for (const p of paths) if (existsSync(p)) return p;
  return null;
}
function unblaDetect(dir) {
  const r = run(process.execPath, [unblaCli, "detect", dir, "--json"]);
  try { const j = JSON.parse(r.stdout); return { verdict: j.verdict, score: j.totalScore }; }
  catch { return { verdict: "ERR", score: -1 }; }
}
function bytesIdenticalTree(a, b) {
  const list = (root, rel = "") => readdirSync(join(root, rel)).flatMap((n) => {
    const p = join(root, rel, n);
    return statSync(p).isDirectory() ? list(root, join(rel, n)) : [join(rel, n)];
  });
  const fa = list(a).sort(), fb = list(b).sort();
  if (JSON.stringify(fa) !== JSON.stringify(fb)) return false;
  for (const f of fa) if (!readFileSync(join(a, f)).equals(readFileSync(join(b, f)))) return false;
  return true;
}
function stripDir(hardenedDir, tag, extra = []) {
  const out = join(workRoot, `stripped-${tag}`);
  const r = run(process.execPath, [unblaCli, "strip", hardenedDir, "--out", out, "--json", ...extra]);
  let report = null;
  try { report = JSON.parse(r.stdout); } catch { /* not json */ }
  return { status: r.status, report, out };
}
function hardenDir(srcDir, tag, seed, intensity = "balanced") {
  const out = join(workRoot, `hardened-${tag}`);
  const r = run(process.execPath, [blaCli, "harden", srcDir, "--output", out, "--seed", seed, "--intensity", intensity]);
  return { status: r.status, dir: out, log: (r.stdout || "") + (r.stderr || "") };
}
/** Full round trip: original → harden → strip → compare. */
function roundTrip(name, srcDir, { expect = "bytes", intensity = "balanced", stripArgs = [], check } = {}) {
  const detOrig = unblaDetect(srcDir);
  if (detOrig.verdict !== "clean") {
    record(`${name} (clean reverse)`, "FAIL", `original detected ${detOrig.verdict}/${detOrig.score}`);
    return;
  }
  const cleanNoop = stripDir(srcDir, `${name}-clean`);
  if (!cleanNoop.report || !bytesIdenticalTree(srcDir, cleanNoop.out)) {
    record(`${name} (clean reverse)`, "FAIL", "strip altered or failed on clean artifact");
    return;
  }
  const h = hardenDir(srcDir, name, `nonbasis-${name}`, intensity);
  if (h.status !== 0) { record(name, "FAIL", `harden exit=${h.status}`); return; }
  const detHard = unblaDetect(h.dir);
  const detOk = detHard.verdict === "confirmed" || detHard.verdict === "likely";
  const s = stripDir(h.dir, name, stripArgs);
  const stripOk = s.status === 0 && s.report !== null;
  const residual = (s.report?.residual || []).join("; ");
  let ok = detOk && stripOk;
  let detail = `detect=${detHard.verdict}/${detHard.score}`;
  if (ok) {
    if (expect === "bytes") {
      ok = bytesIdenticalTree(srcDir, s.out);
      detail += `; bytes=${ok ? "identical" : "DIFFER"}`;
    } else if (check) {
      const r = check({ srcDir, strippedDir: s.out, hardenedDir: h.dir, report: s.report });
      ok = r.ok;
      detail += `; ${r.detail}`;
    } else if (expect === "residual") {
      ok = residual.length > 0;
      detail += `; residual=${ok ? "present" : "MISSING"}`;
    }
  }
  record(name, ok ? "PASS" : "FAIL", detail);
}

if (!existsSync(blaCli)) {
  console.log(`BLA CLI not found at ${blaCli} — set --bla-src or BLA_SRC`);
  process.exit(1);
}
console.log(`non-baseline probe — BLA source ${blaSrc}\n`);

// 1. System ELF executable
{
  const bin = findFile(["/bin/ls", "/usr/bin/ls", "/bin/cat"]);
  if (!bin) record("elf-system binary", "SKIP", "no /bin/ls-like binary");
  else {
    const dir = join(workRoot, "elf-bin", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(bin, join(dir, "probe-bin"));
    roundTrip("elf-system binary", dir, {
      check: ({ strippedDir }) => {
        const a = run(join(dir, "probe-bin"), ["--version"]);
        const b = run(join(strippedDir, "probe-bin"), ["--version"]);
        return { ok: b.status === 0 && a.stdout.split("\n")[0] === b.stdout.split("\n")[0], detail: `runs: ${b.stdout.split("\n")[0]}` };
      },
    });
  }
}

// 2. System shared library (mapped R-X segment injection path)
{
  const lib = findFile(["/usr/lib/libz.so.1", "/usr/lib/x86_64-linux-gnu/libz.so.1", "/lib/x86_64-linux-gnu/libz.so.1"]);
  if (!lib) record("elf-system shared library", "SKIP", "no libz.so.1 on host");
  else {
    const dir = join(workRoot, "elf-lib", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(lib, join(dir, "libz.so.1"));
    roundTrip("elf-system shared library", dir, {
      check: ({ strippedDir }) => {
        const py = run("python3", ["-c", `import ctypes;c=ctypes.CDLL(${JSON.stringify(join(strippedDir, "libz.so.1"))});c.zlibVersion.restype=ctypes.c_char_p;print(c.zlibVersion().decode())`]);
        return { ok: py.status === 0, detail: py.status === 0 ? `ctypes load ok (${py.stdout.trim()})` : "ctypes load failed" };
      },
    });
  }
}

// 3. Fresh mingw PE (run under wine when available)
if (!have("x86_64-w64-mingw32-gcc")) record("pe-mingw fresh program", "SKIP", "no x86_64-w64-mingw32-gcc");
else {
  const dir = join(workRoot, "pe-mingw", "src"); mkdirSync(dir, { recursive: true });
  const c = join(workRoot, "pe-mingw", "hello.c");
  writeFileSync(join(workRoot, "pe-mingw", "hello.c"), '#include <stdio.h>\nstatic int mul(int a,int b){return a*b;}\nint main(void){printf("nonbasis-pe:%d\\n",mul(6,7));return 0;}\n');
  const cc = run("x86_64-w64-mingw32-gcc", ["-O2", "-o", join(dir, "hello.exe"), c]);
  if (cc.status !== 0) record("pe-mingw fresh program", "SKIP", "mingw compile failed");
  else roundTrip("pe-mingw fresh program", dir, {
    check: ({ strippedDir }) => {
      if (!have("wine")) return { ok: true, detail: "stripped bytes ok (no wine to execute)" };
      const r = run("wine", [join(strippedDir, "hello.exe")], { env: { ...process.env, WINEDEBUG: "-all" } });
      return { ok: r.status === 0 && r.stdout.includes("nonbasis-pe:42"), detail: `wine ${r.stdout.trim() || "failed"}` };
    },
  });
}

// 4. Fresh Mach-O via zig
{
  const zig = findZig();
  if (!zig) record("macho-zig fresh program", "SKIP", "no zig toolchain");
  else {
    const top = join(workRoot, "macho-zig"), dir = join(top, "src"); mkdirSync(dir, { recursive: true });
    writeFileSync(join(top, "hello.c"), 'int main(void){return 42;}\n');
    const cc = run(zig, ["cc", "-target", "x86_64-macos-none", "-o", join(dir, "hello"), join(top, "hello.c")]);
    if (cc.status !== 0) record("macho-zig fresh program", "SKIP", "zig compile failed");
    else roundTrip("macho-zig fresh program", dir);
  }
}

// 5. Real host SQLite database (DELETE-mode export) or a freshly built realistic DB
{
  const skipOnly = () => {};
  let hostDb = findFile([
    join(process.env.HOME || "", ".local/share/app.yaak.desktop/db.sqlite"),
    join(process.env.HOME || "", ".local/share/superwhisper/database/superwhisper.sqlite"),
  ]);
  if (!hostDb && !have("sqlite3")) record("sqlite real database", "SKIP", "no sqlite3 / host db");
  else {
    const top = join(workRoot, "sqlite-real"), dir = join(top, "src"); mkdirSync(dir, { recursive: true });
    const dst = join(dir, "db.sqlite");
    if (hostDb) {
      const tmp = join(top, "host.copy.sqlite");
      copyFileSync(hostDb, tmp);
      const prep = run("sqlite3", [tmp, `PRAGMA journal_mode=DELETE; VACUUM INTO '${dst}';`]);
      if (prep.status !== 0 || !existsSync(dst)) copyFileSync(tmp, dst);
    }
    if (!existsSync(dst)) {
      const sql = "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, score INT); CREATE INDEX idx_users_name ON users(name); CREATE VIEW leaders AS SELECT name, score FROM users ORDER BY score DESC LIMIT 5; BEGIN;" +
        Array.from({ length: 200 }, (_, i) => `INSERT INTO users VALUES(${i + 1}, 'user-${i}', ${(i * 37) % 1000});`).join("") + "COMMIT;";
      const mk = run("sqlite3", [dst, sql]);
      if (mk.status !== 0) { record("sqlite real database", "SKIP", "sqlite3 build failed"); skipOnly(); }
    }
    if (existsSync(dst)) {
      roundTrip("sqlite real database", dir, {
        expect: "check",
        check: ({ srcDir, strippedDir }) => {
          const probe = `const {DatabaseSync}=require('node:sqlite');const list=(p)=>{const q=new DatabaseSync(p,{readOnly:true});const m=q.prepare("select type,name,sql from sqlite_master where name not like 'sqlite_%' order by type,name").all().map(r=>r.type+':'+r.name+':'+(r.sql||'').length);const ts=q.prepare("select name from sqlite_master where type='table' and name not like 'sqlite_%'").all().map(r=>r.name);const rc={};for(const t of ts)rc[t]=q.prepare('select count(*) c from "'+t+'"').get().c;return {m,rc};};const a=list(process.argv[1]),b=list(process.argv[2]);console.log(JSON.stringify(a)===JSON.stringify(b));const q=new DatabaseSync(process.argv[2],{readOnly:true});console.log(q.prepare('pragma integrity_check').get().integrity_check);`;
          const r = run(process.execPath, ["-e", probe, join(srcDir, "db.sqlite"), join(strippedDir, "db.sqlite")]);
          const out = (r.stdout || "").trim().split("\n");
          return { ok: r.status === 0 && out[0] === "true" && out[1] === "ok", detail: `schema/rows equal=${out[0]}, integrity=${out[1] || "?"}` };
        },
      });
    }
  }
}

// 6. Real Python stdlib source + compiled PYC
{
  const pyFiles = [];
  for (const v of ["3.14", "3.13", "3.12", "3.11"]) {
    const p = `/usr/lib/python${v}/json/decoder.py`;
    if (existsSync(p)) { pyFiles.push(p); break; }
  }
  const py = pyFiles[0];
  if (!py) record("python stdlib source", "SKIP", "no stdlib json/decoder.py found");
  else {
    const dir = join(workRoot, "py-real", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(py, join(dir, "decoder.py"));
    roundTrip("python stdlib source", dir);
  }
  if (!py || !have("python3")) record("pyc compiled stdlib", "SKIP", "no python3 / stdlib file");
  else {
    const dir = join(workRoot, "pyc-real", "src"); mkdirSync(dir, { recursive: true });
    const r = run("python3", ["-c", `import py_compile; py_compile.compile(${JSON.stringify(py)}, cfile=${JSON.stringify(join(dir, "decoder.pyc"))}, doraise=True)`]);
    if (r.status !== 0) record("pyc compiled stdlib", "SKIP", "py_compile failed");
    else roundTrip("pyc compiled stdlib", dir, {
      check: ({ strippedDir }) => {
        const t = run("python3", ["-c", `import importlib.util;s=importlib.util.spec_from_file_location('dec',${JSON.stringify(join(strippedDir, "decoder.pyc"))});m=importlib.util.module_from_spec(s);s.loader.exec_module(m);print(hasattr(m,'JSONDecoder'))`]);
        return { ok: t.status === 0 && t.stdout.trim() === "True", detail: "pyc module loads" };
      },
    });
  }
}

// 7. Real plist
{
  const p = findFile(["/usr/share/cmake/Templates/AppleInfo.plist"]);
  if (!p || !have("python3")) record("plist real system sample", "SKIP", "no host plist / python3");
  else {
    const dir = join(workRoot, "plist-real", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(p, join(dir, "AppleInfo.plist"));
    roundTrip("plist real system sample", dir, {
      expect: "check",
      check: ({ srcDir, strippedDir }) => {
        const t = run("python3", ["-c", `import plistlib,sys;a=plistlib.load(open(sys.argv[1],'rb'));b=plistlib.load(open(sys.argv[2],'rb'));print(a==b)`, join(srcDir, "AppleInfo.plist"), join(strippedDir, "AppleInfo.plist")]);
        return { ok: t.status === 0 && t.stdout.trim() === "True", detail: `plist content equal=${t.stdout.trim()}` };
      },
    });
  }
}

// 8. Fresh JVM class
if (!have("javac") || !have("java")) record("jvm fresh class", "SKIP", "no javac/java");
else {
  const top = join(workRoot, "jvm-real"), dir = join(top, "src"); mkdirSync(dir, { recursive: true });
  writeFileSync(join(top, "Hello.java"), 'public class Hello { static int mul(int a,int b){return a*b;} public static void main(String[] a){System.out.println("nonbasis-jvm:"+mul(6,7));} }\n');
  const c = run("javac", ["--release", "17", "-d", dir, join(top, "Hello.java")]);
  if (c.status !== 0) record("jvm fresh class", "SKIP", "javac failed");
  else roundTrip("jvm fresh class", dir, {
    check: ({ strippedDir }) => {
      const r = run("java", ["-cp", strippedDir, "Hello"]);
      return { ok: r.status === 0 && r.stdout.includes("nonbasis-jvm:42"), detail: (r.stdout || "").trim() };
    },
  });
}

// 9. Fresh BEAM module
if (!have("erlc") || !have("erl")) record("beam fresh module", "SKIP", "no erlc/erl");
else {
  const top = join(workRoot, "beam-real"), dir = join(top, "src"); mkdirSync(dir, { recursive: true });
  writeFileSync(join(top, "nonbasis.erl"), '-module(nonbasis).\n-export([sum_to/1]).\nsum_to(0)->0;\nsum_to(N)->N+sum_to(N-1).\n');
  const c = run("erlc", ["-o", dir, join(top, "nonbasis.erl")]);
  if (c.status !== 0) record("beam fresh module", "SKIP", "erlc failed");
  else roundTrip("beam fresh module", dir, {
    check: ({ strippedDir }) => {
      const r = run("erl", ["-noshell", "-pa", strippedDir, "-eval", 'io:format("~p~n",[nonbasis:sum_to(10)]),halt().']);
      return { ok: r.status === 0 && r.stdout.trim() === "55", detail: `erl sum_to(10)=${r.stdout.trim()}` };
    },
  });
}

// 10. Fresh EVM contract via repo's solc
{
  let solc = null;
  try { solc = createRequire(import.meta.url)("solc"); } catch { /* absent */ }
  if (!solc) record("evm fresh contract", "SKIP", "solc npm not installed");
  else {
    const top = join(workRoot, "evm-real"), dir = join(top, "src"); mkdirSync(dir, { recursive: true });
    const out = JSON.parse(solc.compile(JSON.stringify({
      language: "Solidity",
      sources: { "Counter.sol": { content: "pragma solidity ^0.8.20; contract Counter { uint256 public n; function bump(uint256 k) external { n += k; } }" } },
      settings: { optimizer: { enabled: true }, outputSelection: { "*": { "*": ["evm", "deployedBytecode"] } } },
    })));
    const err = (out.errors || []).find((e) => e.severity === "error");
    if (err) record("evm fresh contract", "SKIP", "solc compile failed");
    else {
      const obj = out.contracts["Counter.sol"].Counter.evm.deployedBytecode.object.replace(/^0x/, "");
      writeFileSync(join(dir, "counter.evm"), Buffer.from(obj, "hex"));
      roundTrip("evm fresh contract", dir);
    }
  }
}

// 11. Real JS library (acorn) — behavioral equivalence (JS weaving is transformative)
{
  const acorn = join(repoRoot, "node_modules", "acorn", "dist", "acorn.js");
  if (!existsSync(acorn)) record("js real library (acorn)", "SKIP", "node_modules/acorn not installed");
  else {
    const dir = join(workRoot, "js-real", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(acorn, join(dir, "acorn.js"));
    const probeJs = join(workRoot, "js-real", "probe.js");
    writeFileSync(probeJs, 'const a=require(process.argv[2]);const t=a.parse("function f(x){return x+1;}",{ecmaVersion:2020});console.log(a.version,t.type,t.body.length,t.body[0].type);\n');
    roundTrip("js real library (acorn)", dir, {
      intensity: "balanced",
      stripArgs: ["--resolve"],
      expect: "check",
      check: ({ strippedDir }) => {
        const r = run(process.execPath, [probeJs, join(strippedDir, "acorn.js")]);
        return { ok: r.status === 0 && (r.stdout || "").startsWith("8."), detail: `stripped acorn parses: ${(r.stdout || "").trim()}` };
      },
    });
  }
}

// 12. Real WASM binary
{
  const wasm = findFile([
    "/opt/lampa/web/vender/jassub/jassub-worker.wasm",
    "/opt/lampa/web/vender/jassub/jassub-worker-modern.wasm",
  ]);
  if (!wasm) record("wasm real binary", "SKIP", "no host wasm sample");
  else {
    const dir = join(workRoot, "wasm-real", "src"); mkdirSync(dir, { recursive: true });
    copyFileSync(wasm, join(dir, "worker.wasm"));
    roundTrip("wasm real binary", dir, {
      expect: "check",
      check: ({ srcDir, strippedDir }) => {
        const nodeProbe = `const fs=require('fs');const a=fs.readFileSync(process.argv[1]),b=fs.readFileSync(process.argv[2]);const ex=(x)=>WebAssembly.Module.exports(new WebAssembly.Module(x)).map(e=>e.kind+':'+e.name);console.log(WebAssembly.validate(b),JSON.stringify(ex(a))===JSON.stringify(ex(b)),a.equals(b));`;
        const r = run(process.execPath, ["-e", nodeProbe, join(srcDir, "worker.wasm"), join(strippedDir, "worker.wasm")]);
        const [valid, exOk, same] = (r.stdout || "").trim().split(" ");
        return { ok: r.status === 0 && valid === "true" && exOk === "true", detail: `valid=${valid}, exports equal=${exOk}, byte-identical=${same}` };
      },
    });
  }
}

console.log(`\nnon-baseline probe: ${rows.filter((r) => r.status === "PASS").length} passed, ${failed} failed, ${rows.filter((r) => r.status === "SKIP").length} skipped`);
rmSync(workRoot, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
