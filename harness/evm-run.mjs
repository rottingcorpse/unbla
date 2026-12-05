#!/usr/bin/env node
/**
 * unbla harness — EVM equivalence runner.
 *
 * Deploys nothing: executes the fixture's runtime bytecode directly under
 * @ethereumjs/vm with the calldata for `ping()` (selector 5c36b186 =
 * keccak256("ping()")[0:4]) and prints the return value. The harness
 * compares this across trees — identical output means the stripped contract
 * behaves exactly like the original.
 *
 * Usage: node harness/evm-run.mjs <tree-dir>
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { createVM } = require("@ethereumjs/vm");

const tree = process.argv[2];
if (!tree) {
  console.error("usage: evm-run.mjs <tree-dir>");
  process.exit(2);
}

const evmFiles = [];
const walk = (d) => {
  for (const e of readdirSync(d)) {
    const p = join(d, e);
    if (e === ".bla-state") continue;
    const st = require("node:fs").statSync(p);
    if (st.isDirectory()) walk(p);
    else if (/\.(evm|bin-evm|solidity-bin)$/.test(e)) evmFiles.push(p);
  }
};
walk(tree);
if (evmFiles.length !== 1) {
  console.error(`expected exactly one EVM artifact in ${tree}, found ${evmFiles.length}`);
  process.exit(2);
}

const vm = await createVM();
const res = await vm.evm.runCode({
  code: readFileSync(evmFiles[0]),
  data: Buffer.from("5c36b186", "hex"), // ping()
  gasLimit: 1_000_000n,
});
if (res.exceptionError) {
  console.error(`execution reverted: ${res.exceptionError}`);
  process.exit(1);
}
// deterministic rendering: hex, zero-padded to 32 bytes
const rv = Buffer.from(res.returnValue || Buffer.alloc(0));
const padded = Buffer.alloc(32);
rv.copy(padded, 32 - rv.length);
console.log(`ping() => 0x${padded.toString("hex")}`);