#!/usr/bin/env node
/**
 * unbla — CLI entry.
 *
 * Commands:
 *   unbla detect <target> [options]   Scan for BLA protection
 *   unbla strip <target> [options]    Neutralize BLA deception layers (writes cleaned copy)
 *   unbla version                     Print version + signature DB validation info
 *   unbla help
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { scanTarget } from "./detect.js";
import { stripTarget } from "./strip.js";
import { VALIDATED_FOR, SIGNATURE_SCHEMA_VERSION } from "./signatures.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__dirname, "..", "package.json"), "utf8"));

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        args.flags[key] = next;
        i++;
      } else {
        args.flags[key] = true;
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

function help() {
  process.stdout.write(`unbla v${pkg.version} — detect & neutralize BLA (Blind LLM Agents) protection

Usage:
  unbla detect <target>            Scan a file or directory tree for BLA protection
  unbla strip <target>             Write a cleaned copy with BLA deception layers removed
  unbla version                    Print version + signature DB info
  unbla help                       This help

detect options:
  --json                  Emit machine-readable JSON report to stdout
  --all                   Do not skip node_modules/.git/etc during directory walks
  --max-files <n>         Cap files scanned (default 20000)
  --quiet                 Only print the summary line

strip options:
  --out <dir>             Output directory for cleaned copy (default: <target>.unbla-clean)
  --json                  Emit machine-readable JSON report to stdout
  --keep-sidecars          Keep .bla-hardened / seal / sidecar files in the cleaned copy

Exit codes:
  0  success (detect: ran; strip: wrote output)
  1  usage / IO error
  2  detect: BLA protection confirmed/likely found (useful in CI gates)

Security-research tool. Analyze software you own or have permission to test.
`);
}

function fmtMatch(m) {
  const w = m.weight >= 6 ? "HIGH" : m.weight >= 4 ? "med " : "low ";
  const s = m.sample ? `  « ${m.sample.slice(0, 60)} »` : "";
  return `    [${w}] ${m.id} (+${m.weight})${s}`;
}

function cmdDetect(args) {
  const target = args._[1];
  if (!target) {
    process.stderr.write("error: detect requires a <target> path\n");
    return 1;
  }
  const report = scanTarget(resolve(target), {
    all: !!args.flags.all,
    maxFiles: args.flags["max-files"] ? Number(args.flags["max-files"]) : undefined,
  });

  if (args.flags.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return report.verdict === "clean" ? 0 : 2;
  }

  const lines = [];
  lines.push(`unbla detect — ${report.target}`);
  lines.push(`  scanned: ${report.filesScanned} file(s)   detected: ${report.filesDetected}   verdict: ${report.verdict.toUpperCase()}   score: ${report.totalScore}`);
  if (report.truncated) lines.push(`  ⚠ file cap reached; results truncated`);
  if (report.skipped.length) lines.push(`  skipped: ${report.skipped.length} file(s)`);
  for (const r of report.detected) {
    lines.push(``);
    lines.push(`  ${r.rel}  [${r.format}]  verdict=${r.verdict}  score=${r.score}`);
    for (const m of r.matches.slice(0, 12)) lines.push(fmtMatch(m));
    if (r.matches.length > 12) lines.push(`    … +${r.matches.length - 12} more matches`);
    if (r.structural.hexSuffixIdents || r.structural.decoyNames) {
      lines.push(`    structural: ${r.structural.hexSuffixIdents} hex-suffixed idents, ${r.structural.decoyNames} decoy-shaped names`);
    }
  }
  if (report.detected.length === 0) {
    lines.push(`  No BLA protection signatures found.`);
  }
  if (!args.flags.quiet) process.stdout.write(lines.join("\n") + "\n");
  else process.stdout.write(lines[0] + "\n" + lines[1] + "\n");
  return report.verdict === "clean" ? 0 : 2;
}

function cmdStrip(args) {
  const target = args._[1];
  if (!target) {
    process.stderr.write("error: strip requires a <target> path\n");
    return 1;
  }
  const report = stripTarget(resolve(target), {
    out: args.flags.out ? resolve(args.flags.out) : undefined,
    keepSidecars: !!args.flags["keep-sidecars"],
  });
  if (args.flags.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return 0;
  }
  process.stdout.write(`unbla strip — ${report.target}\n`);
  process.stdout.write(`  output: ${report.outDir}\n`);
  process.stdout.write(`  files written: ${report.filesWritten.length}   decoy lines removed: ${report.totals.linesRemoved}   bytes: ${report.totals.bytesBefore} -> ${report.totals.bytesAfter}\n`);
  for (const f of report.filesWritten) {
    if (f.removed.length) {
      process.stdout.write(`  ${f.rel}: removed ${f.removed.map((r) => `${r.kind}(${r.count})`).join(", ")}\n`);
    }
  }
  if (report.residual.length) {
    process.stdout.write(`  residual (needs key/seed or out of scope): ${report.residual.join(", ")}\n`);
  }
  return 0;
}

function cmdVersion() {
  process.stdout.write(`unbla v${pkg.version}\n`);
  process.stdout.write(`signature DB schema v${SIGNATURE_SCHEMA_VERSION}, validated against BLA ${VALIDATED_FOR.blaVersion} (${VALIDATED_FOR.syncedAt})\n`);
  return 0;
}

export function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const cmd = args._[0];
  switch (cmd) {
    case "detect": return cmdDetect(args);
    case "strip": return cmdStrip(args);
    case "version": case "--version": case "-v": return cmdVersion();
    case "help": case "--help": case "-h": case undefined: help(); return 0;
    default:
      process.stderr.write(`error: unknown command '${cmd}'\n\n`);
      help();
      return 1;
  }
}

// Run when executed directly.
const invokedDirectly = process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (invokedDirectly) {
  process.exitCode = main();
}
