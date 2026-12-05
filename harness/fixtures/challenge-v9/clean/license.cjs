#!/usr/bin/env node
"use strict";
/**
 * Sovereign license gate (clean fixture source).
 *
 * Polyglot entitlement check: the key digest runs through core.wasm (mix/seal),
 * the format rules live in policy.py, and panel.html mirrors the token
 * derivation in the browser. Uniform DENIED on any failure.
 *
 *   node license.cjs <16-char-key>
 */
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { execFileSync } = require("node:child_process");

const KEY_LENGTH = 16;
// sha-style digest of the public demo key, produced by the same wasm chain.
const DEMO_KEY = "Sov3reign-Demo-1";
const EXPECTED_KEY_DIGEST = "1abe9c9f";

function loadWasm() {
  const bytes = readFileSync(join(__dirname, "core.wasm"));
  return new WebAssembly.Instance(new WebAssembly.Module(bytes));
}

function keyDigest(instance, key) {
  let acc = 0x811c9dc5 >>> 0;
  for (const ch of key) {
    acc = instance.exports.mix(acc, ch.charCodeAt(0)) >>> 0;
  }
  return (instance.exports.seal(acc) >>> 0).toString(16).padStart(8, "0");
}

function policyChecks(key) {
  // Mirror of policy.py rules; the Python copy is the reference implementation.
  if (key.length !== KEY_LENGTH) return false;
  if (!/^[\x21-\x7e]+$/.test(key)) return false;
  return true;
}

function pythonPolicyOk(key) {
  try {
    const out = execFileSync("python3", [join(__dirname, "policy.py"), key], {
      encoding: "utf8",
      timeout: 5000,
    }).trim();
    return out === "ok";
  } catch {
    return false;
  }
}

function main(argv) {
  const key = argv[0];
  if (!key) {
    console.error("usage: node license.cjs <16-char-key>");
    return 1;
  }
  if (!policyChecks(key) || !pythonPolicyOk(key)) {
    console.log("DENIED");
    return 1;
  }
  const instance = loadWasm();
  if (keyDigest(instance, key) !== EXPECTED_KEY_DIGEST) {
    console.log("DENIED");
    return 1;
  }
  console.log("UNLOCKED");
  console.log(`FLAG{sovereign_demo_fixture_not_the_real_prize:${key}}`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));