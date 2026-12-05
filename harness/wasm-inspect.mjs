#!/usr/bin/env node
// unbla harness — WASM behavior probe.
//
// Instantiates the first .wasm found under a tree and prints the multiset of
// results from zero-argument function exports. Export NAMES are deliberately
// not printed: BLA renames exports (transformative — the original names live
// only in BLA's rename map), so functional equivalence is about behavior, not
// identifiers. Usage: node wasm-inspect.mjs <tree>
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

function findWasm(dir) {
  let found = null;
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (e === ".bla-state") continue;
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.wasm$/.test(e) && !found) found = p;
    }
  };
  walk(dir);
  return found;
}

const tree = process.argv[2];
const wasmPath = tree && findWasm(tree);
if (!wasmPath) {
  console.log("no wasm");
  process.exit(2);
}
try {
  const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath));
  const fns = Object.entries(instance.exports).filter(([, v]) => typeof v === "function");
  const calls = [];
  for (const [, v] of fns) {
    if (v.length === 0) {
      try {
        calls.push(String(v()));
      } catch (e) {
        calls.push(`throw:${e.message}`);
      }
    }
  }
  calls.sort();
  console.log(`callables: ${fns.length}`);
  console.log(`results: ${calls.join(",")}`);
} catch (e) {
  console.log(`instantiate failed: ${e.message}`);
  process.exit(1);
}
