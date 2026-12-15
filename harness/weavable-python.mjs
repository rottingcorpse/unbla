/**
 * unbla harness — locate a CPython whose .pyc magic BLA can weave.
 *
 * BLA's opt-in `--weave-decoys` shield only rewrites the marshal streams of
 * CPython 3.11 (magic 3495) and 3.12 (magic 3531) — see WEAVABLE_MAGIC in
 * python-pyc-weave.ts. A `.pyc` is also version-specific: only the matching
 * interpreter can load it, so the pyc-weave fixture family must be compiled
 * AND executed with one of these interpreters. This helper finds one (PATH
 * first, then uv-managed installs) and verifies its magic authoritatively via
 * `importlib.util.MAGIC_NUMBER`, never by version string alone.
 *
 * Returns the interpreter path/command, or null when no weavable CPython is
 * present (callers then skip the family — the structural reversal is still
 * covered by unit tests and the self-contained verifier).
 */
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

const WEAVABLE_MAGICS = new Set(["3495", "3531"]); // CPython 3.11 / 3.12
let cached;

function probeMagic(cmd) {
  try {
    const r = spawnSync(
      cmd,
      ["-c", "import importlib.util,sys; sys.stdout.write(str(int.from_bytes(importlib.util.MAGIC_NUMBER[:2],'little')))"],
      { encoding: "utf8", timeout: 10_000 },
    );
    return r.status === 0 ? (r.stdout || "").trim() : null;
  } catch {
    return null;
  }
}

export function findWeavablePython3() {
  if (cached !== undefined) return cached;
  const candidates = ["python3.11", "python3.12"];
  // uv-managed interpreters: ~/.local/share/uv/python/cpython-3.1X-*/bin/
  const uvRoot = join(homedir(), ".local/share/uv/python");
  try {
    if (existsSync(uvRoot)) {
      for (const d of readdirSync(uvRoot)) {
        if (!/^cpython-3\.1[12](?:\.|$)/.test(d)) continue;
        for (const b of ["python3.11", "python3.12", "python3"]) {
          const p = join(uvRoot, d, "bin", b);
          if (existsSync(p)) candidates.push(p);
        }
      }
    }
  } catch { /* no uv root */ }
  for (const c of candidates) {
    if (WEAVABLE_MAGICS.has(probeMagic(c))) { cached = c; return cached; }
  }
  cached = null;
  return cached;
}