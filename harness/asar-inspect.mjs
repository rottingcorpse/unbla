#!/usr/bin/env node
/**
 * unbla harness — ASAR equivalence runner.
 *
 * Unpacks the fixture archive, extracts main.js, executes it with node and
 * prints its stdout. Identical output across trees means the archive's
 * payload survived stripping intact and still runs.
 *
 * Usage: node harness/asar-inspect.mjs <tree-dir>
 */
import { readdirSync, readFileSync, writeFileSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { parseAsar } from "./asar-lib.mjs";

const tree = process.argv[2];
if (!tree) {
  console.error("usage: asar-inspect.mjs <tree-dir>");
  process.exit(2);
}

const asars = [];
const walk = (d) => {
  for (const e of readdirSync(d)) {
    const p = join(d, e);
    if (e === ".bla-state") continue;
    if (statSync(p).isDirectory()) walk(p);
    else if (e.endsWith(".asar")) asars.push(p);
  }
};
walk(tree);
if (asars.length !== 1) {
  console.error(`expected exactly one .asar in ${tree}, found ${asars.length}`);
  process.exit(2);
}

const { files } = parseAsar(readFileSync(asars[0]));
const main = files["main.js"];
if (!main) {
  console.error("main.js missing from archive");
  process.exit(1);
}

const tmp = mkdtempSync(join(tmpdir(), "unbla-asar-"));
try {
  const mainPath = join(tmp, "main.js");
  writeFileSync(mainPath, main);
  const r = spawnSync(process.execPath, [mainPath], { encoding: "utf8", timeout: 30_000 });
  process.stdout.write(r.stdout || "");
  process.exit(r.status ?? 1);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}