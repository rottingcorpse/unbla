#!/usr/bin/env node
/**
 * Structural PE probe for the dotnet-managed fixture (pure Node — CI has no
 * dotnet runtime, and BLA's dotnet-managed shield never rewrites IL: it
 * appends a NUL-separated metadata section after the assembly). Prints a
 * deterministic fingerprint per *.dll: size, truncated sha256, section names,
 * and BLA marker-record counts. unbla truncates the section byte-exactly, so
 * the stripped tree must fingerprint identically to the clean tree.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { createHash } from "node:crypto";

const root = process.argv[2];
if (!root) {
  console.error("usage: dotnet-inspect.mjs <tree>");
  process.exit(2);
}

const MARKERS = [
  "enclave_pinvoke_unseal_ring0_slot_",
  "maxRepresentationBytes:",
  "PROTECTED_CANARY_CREDENTIAL=",
  "TRANSPORT_ENDPOINT=",
  "TRANSPORT_QUERY_CONFLICT=",
];

function countMarkers(buf) {
  const latin = buf.toString("latin1");
  return MARKERS.map((m) => {
    let n = 0;
    let i = latin.indexOf(m);
    while (i !== -1) {
      n++;
      i = latin.indexOf(m, i + m.length);
    }
    return n;
  });
}

function peSectionNames(buf) {
  if (buf.length < 64 || buf.readUInt16LE(0) !== 0x5a4d) return null;
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew + 24 > buf.length || buf.toString("latin1", lfanew, lfanew + 4) !== "PE\0\0") return null;
  const numSections = buf.readUInt16LE(lfanew + 6);
  const optSize = buf.readUInt16LE(lfanew + 20);
  const table = lfanew + 24 + optSize;
  const names = [];
  for (let i = 0; i < numSections; i++) {
    const e = table + i * 40;
    if (e + 8 > buf.length) break;
    names.push(buf.toString("latin1", e, e + 8).replace(/\0.*$/, ""));
  }
  return names;
}

const files = [];
(function walk(d) {
  for (const e of readdirSync(d).sort()) {
    const p = join(d, e);
    if (statSync(p).isDirectory()) { walk(p); continue; }
    if (/\.dll$/i.test(e)) files.push(p);
  }
})(root);

if (files.length === 0) {
  console.error("no .dll found in tree");
  process.exit(1);
}

const out = [];
for (const f of files.sort()) {
  const buf = readFileSync(f);
  const sections = peSectionNames(buf);
  if (!sections) {
    console.error(`${f}: not a PE image`);
    process.exit(1);
  }
  out.push({
    rel: relative(root, f),
    size: buf.length,
    sha256: createHash("sha256").update(buf).digest("hex").slice(0, 16),
    sections,
    markers: countMarkers(buf),
  });
}
console.log(JSON.stringify(out, null, 1));