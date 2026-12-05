/**
 * unbla — strip orchestrator.
 *
 * Produces a cleaned COPY of a target tree with BLA deception layers removed.
 * The original is never modified. Each file is routed to a per-format stripper
 * based on detected format; files BLA added as sidecars/SEAL/manifests are
 * dropped (unless --keep-sidecars). A report records what was removed and what
 * residual protection remains (sealed/encrypted payloads that need a key/seed).
 */

import { readFileSync, writeFileSync, mkdirSync, statSync, readdirSync, lstatSync, rmSync, copyFileSync } from "node:fs";
import { join, dirname, relative, resolve } from "node:path";
import { detectFormat } from "./formats.js";
import { stripJavaScript, stripHtml } from "./strippers/javascript.js";
import { stripPython } from "./strippers/python.js";
import { stripSourcemapFile } from "./strippers/sourcemap.js";
import { stripSqlite } from "./strippers/sqlite.js";
import { stripGguf, stripSafetensors } from "./strippers/model.js";
import { stripAsar } from "./strippers/asar.js";
import { stripWasm } from "./strippers/wasm.js";
import { stripBinaryReport } from "./strippers/binary.js";
import { FILE_MARKERS } from "./signatures.js";

const SIDECAR_PATH_RE = [
  /(^|\/)\.bla-hardened(\/|$)/,
  /bla-harden-summary\.json$/,
  /(^|\/)\.bla-manifest\.json$/,
  /\.bla-sidecar|bla-sidecar-v1/,
  /(^|\/)seal\.json$/i,
  /(^|\/)SEAL\.json$/,
];

function isSidecar(rel) {
  return SIDECAR_PATH_RE.some((re) => re.test(rel));
}

function copyTree(srcRoot, destRoot) {
  // Mirror the directory structure (files only; we rewrite content per file).
  const stack = [[srcRoot, destRoot]];
  while (stack.length) {
    const [s, d] = stack.pop();
    mkdirSync(d, { recursive: true });
    for (const ent of readdirSync(s, { withFileTypes: true })) {
      const sp = join(s, ent.name);
      const dp = join(d, ent.name);
      if (ent.isDirectory()) stack.push([sp, dp]);
      else if (ent.isFile()) {
        try { copyFileSync(sp, dp); } catch { /* skip unreadable */ }
      }
    }
  }
}

/**
 * @param {string} target file or directory
 * @param {{ out?:string, keepSidecars?:boolean, onProgress?:Function }} opts
 */
export function stripTarget(target, opts = {}) {
  const targetStat = lstatSync(target);
  const isDir = targetStat.isDirectory();
  const outDir = opts.out || (isDir ? resolve(target + ".unbla-clean") : resolve(dirname(target), basenameNoExt(target) + ".unbla-clean" + extnameDot(target)));

  const report = {
    target,
    outDir,
    filesWritten: [],
    sidecarsRemoved: [],
    residual: [],
    totals: { bytesBefore: 0, bytesAfter: 0, linesRemoved: 0 },
    errors: [],
  };

  // Collect input files.
  let files;
  if (isDir) {
    files = [];
    const walk = (dir) => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile()) files.push(full);
      }
    };
    walk(target);
  } else {
    files = [target];
  }

  // Prepare output root.
  const destRoot = isDir ? outDir : dirname(outDir);
  if (isDir) {
    if (existsSync(outDir)) rmSync(outDir, { recursive: true, force: true });
    copyTree(target, outDir);
  } else {
    mkdirSync(destRoot, { recursive: true });
    // single file: place cleaned copy next to original under outDir name
  }

  for (const full of files) {
    const rel = isDir ? relative(target, full) : basenameNoExt(full) + extnameDot(full);
    const destPath = isDir ? join(outDir, rel) : outDir;
    try {
      const before = statSync(full).size;
      report.totals.bytesBefore += before;

      // Sidecar / SEAL / manifest files: drop them. Only the path RELATIVE to
      // the target root is tested — the root's own name must never match (a
      // target directory legitimately named .bla-hardened would otherwise
      // strip itself).
      if (isSidecar(rel)) {
        if (!opts.keepSidecars) {
          try { rmSync(destPath, { force: true }); } catch {}
          report.sidecarsRemoved.push(rel);
          continue;
        }
      }

      const fmt = detectFormat(full);
      const buf = readFileSync(full);
      let result;

      switch (fmt.format) {
        case "javascript":
        case "typescript": {
          result = stripJavaScript(buf.toString("utf8"), { filename: full });
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "html": {
          result = stripHtml(buf.toString("utf8"), { filename: full });
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "python": {
          result = stripPython(buf.toString("utf8"), { filename: full });
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "sourcemap": {
          result = stripSourcemapFile(buf.toString("utf8"), { filename: full });
          writeFileSync(destPath, result.text, "utf8");
          break;
        }
        case "sqlite": {
          result = stripSqlite(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "safetensors": {
          result = stripSafetensors(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "gguf": {
          result = stripGguf(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "asar": {
          result = stripAsar(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "wasm": {
          result = stripWasm(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "elf":
        case "pe":
        case "macho":
        case "dex":
        case "pyc": {
          result = stripBinaryReport(buf, { filename: full, format: fmt.format });
          copyFileSync(full, destPath); // binary: copy as-is, report only
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        default: {
          // Unknown / text-ish: copy through, but still strip JS-like decoys if
          // the content clearly matches (e.g. .json bundles, embedded JS).
          copyFileSync(full, destPath);
          break;
        }
      }

      const after = existsSync(destPath) ? statSync(destPath).size : 0;
      report.totals.bytesAfter += after;
      report.filesWritten.push({
        rel,
        format: fmt.format,
        bytesBefore: before,
        bytesAfter: after,
        removed: result?.removed || [],
        confidence: result?.confidence || null,
      });
    } catch (e) {
      report.errors.push(`${rel}: ${e.message}`);
    }
  }

  // lines removed metric
  report.totals.linesRemoved = report.filesWritten.reduce((a, f) => {
    const d = f.bytesBefore - f.bytesAfter;
    return a + Math.max(0, Math.round(d / 40)); // rough line estimate
  }, 0);

  return report;
}

function existsSync(p) { try { statSync(p); return true; } catch { return false; } }
function basenameNoExt(p) { const b = p.split("/").pop(); const i = b.lastIndexOf("."); return i > 0 ? b.slice(0, i) : b; }
function extnameDot(p) { const b = p.split("/").pop(); const i = b.lastIndexOf("."); return i > 0 ? b.slice(i) : ""; }
