/**
 * unbla — target walker.
 *
 * Resolves a target (file or directory) into a flat list of candidate files to
 * scan. Directory walks skip noise (node_modules, .git, build caches) unless
 * --all is set, and respect a size cap so a giant artifact can't hang the run.
 */

import { statSync, readdirSync, lstatSync } from "node:fs";
import { join, relative } from "node:path";

const DEFAULT_SKIP_DIRS = new Set([
  ".git", "node_modules", ".cache", ".parcel-cache", ".next", ".nuxt",
  "coverage", ".turbo", ".svelte-kit", "vendor", "__pycache__",
]);

const DEFAULT_MAX_BYTES = 64 * 1024 * 1024; // 64 MiB per file

/**
 * @param {string} target file or directory
 * @param {{ all?: boolean, maxBytes?: number, maxFiles?: number }} opts
 * @returns {{ files: Array<{ path: string, rel: string, size: number }>, skipped: string[], truncated: boolean }}
 */
export function walkTarget(target, opts = {}) {
  const { all = false, maxBytes = DEFAULT_MAX_BYTES, maxFiles = 20000 } = opts;
  const skip = all ? new Set() : DEFAULT_SKIP_DIRS;
  const files = [];
  const skipped = [];
  let truncated = false;

  let st;
  try {
    st = lstatSync(target);
  } catch (e) {
    throw new Error(`cannot stat target '${target}': ${e.message}`);
  }

  if (st.isFile()) {
    files.push({ path: target, rel: target, size: st.size });
    return { files, skipped, truncated };
  }

  const stack = [target];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      skipped.push(`${dir} (unreadable: ${e.message})`);
      continue;
    }
    for (const ent of entries) {
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!skip.has(ent.name)) stack.push(full);
        continue;
      }
      if (!ent.isFile() && !ent.isSymbolicLink()) continue;
      let fst;
      try {
        fst = statSync(full); // follow symlinks for size
      } catch {
        skipped.push(`${full} (stat failed)`);
        continue;
      }
      if (fst.isDirectory()) {
        // Symlink pointing at a directory: deliberately not traversed (loop
        // avoidance). Recorded as skipped so the coverage gap stays visible
        // instead of surfacing later as a read error.
        skipped.push(`${full} (directory symlink; not traversed)`);
        continue;
      }
      if (fst.size > maxBytes) {
        skipped.push(`${full} (>${maxBytes} bytes)`);
        continue;
      }
      files.push({ path: full, rel: relative(target, full) || full, size: fst.size });
      if (files.length >= maxFiles) {
        truncated = true;
        break;
      }
    }
    if (truncated) break;
  }

  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { files, skipped, truncated };
}
