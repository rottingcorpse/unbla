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
import { stripEvm } from "./strippers/evm.js";
import { stripPtx } from "./strippers/ptx.js";
import { stripPlist } from "./strippers/plist.js";
import { stripBeam } from "./strippers/beam.js";
import { stripUf2 } from "./strippers/uf2.js";
import { stripPcap } from "./strippers/pcap.js";
import { stripBinaryReport } from "./strippers/binary.js";
import { stripNative } from "./strippers/native.js";
import { stripDexTrailer } from "./strippers/dex.js";
import { stripIl2cppTrailer } from "./strippers/il2cpp.js";
import { stripPyc } from "./strippers/pyc.js";
import { stripArchive } from "./strippers/archive.js";
import { stripJvmClass } from "./strippers/jvm.js";
import { verifyStripped } from "./strippers/verify.js";
import { neutralizeIntegrityGates } from "./strippers/seal.js";
import { FILE_MARKERS } from "./signatures.js";

const SIDECAR_PATH_RE = [
  /(^|\/)\.bla-hardened(\/|$)/,
  /bla-harden-summary\.json$/,
  // BLA names the manifest <artifact>.bla-manifest.json (e.g. app.js.bla-manifest.json),
  // NOT a bare dotfile — match the suffix, not a path-boundary dotfile. (The old
  // anchored form missed every real manifest, which then survived into the RE tree.)
  /\.bla-manifest\.json$/,
  /\.bla-sidecar|bla-sidecar-v1/,
  // BLA sidecar-entanglement note written inside/next to Electron archives
  // (schema bla-sidecar-entangle/v1) and the self-seal coverage matrix
  // (schema bla-integrity-coverage/v1) — pure BLA build metadata.
  /(^|\/)\.bla\/sidecar\.v1\.json$/,
  /integrity-coverage\.json$/,
  // Bun standalone decoy-graph sidecar (BLA leaves the real binary byte-exact
  // for code-signed / EOF-relative carriers and plants this honeypot beside it).
  /\.bunfs-snapshot$/,
  /(^|\/)seal\.json$/i,
  /(^|\/)SEAL\.json$/,
];

function isSidecar(rel) {
  return SIDECAR_PATH_RE.some((re) => re.test(rel));
}

function copyTree(srcRoot, destRoot, errors) {
  // Mirror the directory structure (files only; we rewrite content per file).
  // statSync follows symlinks: symlinked dirs are walked, symlinked files
  // copied, broken links skipped. Copy failures are reported, never silent:
  // a file missing from the cleaned copy must surface in report.errors.
  const stack = [[srcRoot, destRoot]];
  while (stack.length) {
    const [s, d] = stack.pop();
    mkdirSync(d, { recursive: true });
    for (const ent of readdirSync(s, { withFileTypes: true })) {
      const sp = join(s, ent.name);
      const dp = join(d, ent.name);
      let st;
      try { st = statSync(sp); } catch { continue; /* broken symlink */ }
      if (st.isDirectory()) stack.push([sp, dp]);
      else if (st.isFile()) {
        try { copyFileSync(sp, dp); } catch (e) {
          if (errors) errors.push(`${relative(srcRoot, sp)} (copy failed: ${e.message})`);
        }
      }
    }
  }
}

/**
 * @param {string} target file or directory
 * @param {{ out?:string, keepSidecars?:boolean }} opts
 */
export function stripTarget(target, opts = {}) {
  const targetStat = lstatSync(target);
  const isDir = targetStat.isDirectory();
  const outDir = opts.out || (isDir ? resolve(target + ".unbla-clean") : resolve(dirname(target), basenameNoExt(target) + ".unbla-clean" + extnameDot(target)));

  // The output path must never overlap the target: for directories the out
  // root is removed recursively before copying (that would delete the input
  // tree), and for a single file the output would overwrite the input in
  // place. Both are refused rather than silently destroying user data.
  const targetAbs = resolve(target);
  const outAbs = resolve(outDir);
  if (outAbs === targetAbs || outAbs.startsWith(targetAbs + "/") || targetAbs.startsWith(outAbs + "/")) {
    throw new Error(`refusing to strip: output path overlaps the target (${outDir} vs ${target})`);
  }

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
        let st;
        try { st = statSync(full); } catch { continue; /* broken symlink */ }
        if (st.isDirectory()) walk(full);
        else if (st.isFile()) files.push(full);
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
    copyTree(target, outDir, report.errors);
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

      const buf = readFileSync(full);
      const fmt = detectFormat(full, buf);
      let result;

      switch (fmt.format) {
        case "javascript":
        case "typescript": {
          result = stripJavaScript(buf.toString("utf8"), { filename: full, resolve: !!opts.resolve });
          // Tier 3: self-seal / sidecar-entanglement parity — flip BLA's
          // integrity-gate comparisons so the stripped artifact runs instead
          // of being rejected by its own build-time digest binding.
          const seal = neutralizeIntegrityGates(result.text);
          if (seal.patches > 0) {
            result.text = seal.text;
            result.residual = [result.residual, seal.residual].filter(Boolean).join("; ");
            result.removed = [...(result.removed || []), { kind: "integrity-gate-neutralized", count: seal.patches }];
          }
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "html": {
          result = stripHtml(buf.toString("utf8"), { filename: full, resolve: !!opts.resolve });
          const seal = neutralizeIntegrityGates(result.text);
          if (seal.patches > 0) {
            result.text = seal.text;
            result.residual = [result.residual, seal.residual].filter(Boolean).join("; ");
            result.removed = [...(result.removed || []), { kind: "integrity-gate-neutralized", count: seal.patches }];
          }
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "python": {
          result = stripPython(buf.toString("utf8"), { filename: full });
          // Tier 3: sidecar-entanglement fail-closed parity — BLA binds .py
          // entries to build-time sibling digests and fail-closes with
          // "integrity binding mismatch"; flip the gate comparison like the
          // JS families so the stripped module imports again.
          const seal = neutralizeIntegrityGates(result.text);
          if (seal.patches > 0) {
            result.text = seal.text;
            result.residual = [result.residual, seal.residual].filter(Boolean).join("; ");
            result.removed = [...(result.removed || []), { kind: "integrity-gate-neutralized", count: seal.patches }];
          }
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
          result = stripAsar(buf, { filename: full, resolve: !!opts.resolve });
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
        case "evm": {
          result = stripEvm(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "ptx": {
          result = stripPtx(buf.toString("utf8"), { filename: full });
          writeFileSync(destPath, result.text, "utf8");
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "plist": {
          result = stripPlist(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text); // string (XML) or Buffer (bplist00)
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "beam": {
          // BLA's BEAM shield is additive (decoy chunks + appended canary
          // atoms); removal is reversible, so beam gets a real stripper.
          result = stripBeam(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "uf2": {
          // BLA's UF2 shield is additive (appends NOT_MAIN_FLASH decoy blocks
          // carrying [BLA-UF2-SHIELD]; original blocks byte-exact); removal is
          // reversible, so uf2 gets a real stripper.
          result = stripUf2(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "pcap": {
          // Same additive contract as UF2: BLA appends marker-carrying decoy
          // packets (plus bankrupt-only answer floods) and preserves the
          // original record table byte-exact; removal is reversible.
          result = stripPcap(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "elf":
        case "pe":
        case "macho": {
          // BLA's native shield has two reversible additive mechanisms: a
          // mapped .enclave segment/section (ELF/PE) and an EOF trailer
          // ("\0.dep-v0\0" + decoy payloads). Both are removed byte-exactly;
          // signed natives are BLA hazards it never modifies (report-only).
          result = stripNative(buf, { filename: full, format: fmt.format });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath);
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "dex": {
          // BLA's mobile-game shield appends a decoy trailer (strictly
          // additive: body byte-exact, file_size + checksums rewritten).
          // The trailer is truncated byte-exactly when the trailing region
          // validates as BLA's decoy frame; internal layers (xref decoys,
          // layout rebuilds) are transformative and named as residual.
          result = stripDexTrailer(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath); // unvalidated: copy as-is
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "il2cpp": {
          // BLA's mobile-game shield appends a decoy trailer to Unity
          // global-metadata.dat (strictly additive: the original container
          // is copied through byte-exact, nothing rewritten). The trailer is
          // truncated byte-exactly when the trailing region validates as
          // BLA's decoy frame; anything unvalidated is copied through with
          // the residual named.
          result = stripIl2cppTrailer(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath); // unvalidated: copy as-is
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "pyc": {
          // BLA's Python shield appends a marshal decoy trailer after the root
          // object (strictly additive: root written back byte-for-byte). The
          // trailer is truncated byte-exactly. The opt-in structural co_consts
          // weave (--weave-decoys) modifies the root object and is detected and
          // named as residual rather than faked.
          result = stripPyc(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath); // unparseable: copy as-is
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "jvm": {
          // BLA's JVM shield appends decoy CONSTANT_Utf8 entries after the
          // original constant pool plus a trailing BlaEnclaveDelegation class
          // attribute (unknown attrs are ignored by the JVM). Both are strictly
          // additive; removal restores the original class bytes.
          result = stripJvmClass(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath); // unparseable/not hardened: copy as-is
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        case "apk":
        case "zip": {
          result = stripArchive(buf, { filename: full });
          if (result.text !== undefined) writeFileSync(destPath, result.text);
          else copyFileSync(full, destPath); // not hardened / not invertible: copy as-is
          if (result.residual) report.residual.push(`${rel}: ${result.residual}`);
          break;
        }
        default: {
          // Unknown format: copy through unchanged (no stripper exists for
          // this format; detection may still have flagged its content).
          copyFileSync(full, destPath);
          break;
        }
      }

      const after = existsSync(destPath) ? statSync(destPath).size : 0;
      // Self-contained verification: prove the result from the written
      // artifact itself (format invariants + decoy-trait absence). Clean
      // baselines are never consulted here — users do not have them.
      let verification = null;
      if (existsSync(destPath)) {
        try {
          verification = verifyStripped(fmt.format, readFileSync(destPath));
        } catch (e) {
          verification = { ok: false, notes: [`verification failed: ${e.message}`] };
        }
        if (verification && verification.ok === false) {
          report.residual.push(`${rel}: self-verification failed — ${verification.notes.join("; ")}`);
        }
      }
      report.totals.bytesAfter += after;
      report.filesWritten.push({
        rel,
        format: fmt.format,
        bytesBefore: before,
        bytesAfter: after,
        removed: result?.removed || [],
        confidence: result?.confidence || null,
        verified: verification ? verification.ok : null,
        verification: verification ? verification.notes : [],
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
