# unbla

**Detect and neutralize [BLA](https://github.com/qybaihe/bla) ("Blind LLM Agents") anti-reverse-engineering protection.**

BLA hardens software by weaving deception layers into it: fake TEE/attestation
symbols, decoy data structures, honey source maps, canary tables, register-machine
obfuscation, and LLM-facing bait — all designed to mislead automated analysis and
human reverse engineers. `unbla` is a security-research CLI that **detects** BLA
protection in a codebase and then **strips the reversible deception layers**,
verifying through a fully automated harness that the stripped application still
behaves identically.

> **Honest scope.** `unbla` removes *additive* deception (decoys that were added
> on top of working code and can be excised without changing behavior). It does
> **not** crack license keys, bypass authentication, or invert *transformative*
> obfuscation (register-machine rewrites, encrypted strings, self-sealed
> artifacts). Those are reported as **residual** with an explanation — never faked.

## Quick start

```bash
npm install            # only dependency: acorn (+ acorn-walk)

# Detect BLA in a project (exit 2 = confirmed/likely — CI-gate friendly)
node bin/unbla.js detect /path/to/app

# Strip reversible deception layers into a new directory
node bin/unbla.js strip /path/to/hardened-app --out /path/to/stripped

# Machine-readable output
node bin/unbla.js detect /path/to/app --json
node bin/unbla.js strip  /path/to/hardened-app --out /tmp/out --json
```

Requires Node ≥ 18 (Node ≥ 22 recommended; the SQLite stripper degrades to
report-only on older versions without `node:sqlite`). Runs on Linux, macOS and
Windows.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success (detect: clean / strip: done) |
| 1 | usage or I/O error |
| 2 | detect: protection **confirmed** or **likely** |

## What it handles

| Format | Detect | Strip |
|--------|--------|-------|
| JS / TS / HTML (incl. inline `<script>`) | ✅ | ✅ carrier IIFEs, void-decoy discards, dead declarations, honey sourcemaps, BLA comments |
| Python (source) | ✅ | ✅ decoy blocks/manifests, tarpit signatures |
| SQLite | ✅ | ✅ honey tables/views, trap generated columns (VACUUM after) |
| WASM | ✅ | ✅ BLA custom sections (name/attestation/telemetry diag) |
| Sourcemaps | ✅ | ✅ honey `sourceRoot` entries |
| ASAR (Electron) | ✅ | ✅ repack without decoy entries |
| GGUF / safetensors | ✅ | ✅ decoy metadata keys, `enclave_topology_seal` descriptors |
| Python `.pyc`, native ELF/PE/Mach-O, DEX, BEAM, EVM, PTX, UF2 firmware, pcap | ✅ | report-only (copy-through + residual report) |

For compiled/transformative targets the honest boundary is **report**: BLA's
native injection is validation + decoy payloads that cannot be removed without
breaking the binary, and its JS register-machine rewrite is not invertible
without the BLA seed. `unbla` says so explicitly in the strip report.

## How it works

```
bin/unbla.js          CLI entry (detect | strip)
src/signatures.js     data-driven marker DB (74 signatures; update = edit data)
src/formats.js        content sniffing (magic bytes + extension + heuristics)
src/walk.js           project walker (sidecar-aware)
src/detect.js         scoring + verdicts (clean / suspected / likely / confirmed)
src/strip.js          orchestrator: per-format dispatch, residual report
src/strippers/
  javascript.js       Phase W (deception wiring) → Phase A (reachability DCE)
                      → Phase B (comments/sourcemaps); eval/Function bail-out
  python.js           decoy block/manifest removal
  sqlite.js           honey table/column drop via node:sqlite (lazy import)
  wasm.js             BLA custom-section removal
  sourcemap.js        honey sourceRoot neutralization
  model.js            safetensors/GGUF decoy metadata removal
  asar.js             ASAR unpack/repack without decoys
  binary.js           report-only passthrough with residual notes
harness/
  gen-fixtures.mjs    regenerate test corpus from a BLA checkout
  run-harness.mjs     full verification matrix (detect → strip → equivalence)
  sync-signatures.mjs drift detector: BLA source markers vs unbla DB
test/                 node:test suites (fixtures + synthetic units)
```

**JS stripping pipeline.** BLA wires decoys into modules three ways: (1) a
runtime-deception *carrier IIFE* that sniffs for inspectors/Frida and seeds
dozens of decoy references, (2) top-level `void <decoy>;` / `void [decoys…];`
discard statements, (3) decoy helpers *woven into live functions*. Phases W and
A remove (1) and (2), then run reachability DCE for declarations that become
unreachable; a declaration is only removed when its initializer is
side-effect-free, no string-literal dynamic reference survives, and the file
contains no `eval`/`new Function`/string timers (otherwise the stripper bails
and reports). Woven decoys (3) are statically reachable from live code, so they
are **reported as residual**, not removed — removing them requires semantic
dataflow proof or the BLA seed.

**Equivalence is verified, not assumed.** The harness runs the original and the
stripped application and compares stdout/exit status. Challenge fixtures with
BLA self-seal integrity bindings are classified `sealed` when the app rejects
the modification — an honest outcome, not a failure.

## Harness & tests

```bash
npm test                       # node:test suites (31 tests)
node harness/run-harness.mjs   # full matrix over harness/fixtures (32 checks)
node harness/gen-fixtures.mjs --bla-src /path/to/bla-src   # regenerate corpus
node harness/sync-signatures.mjs --bla-src /path/to/bla-src  # marker drift
```

The committed `harness/fixtures/` corpus (BLA 3.8.0, intensity `bankrupt`)
covers: a JS toy app, BLA's own crackme challenges v6/v7/v9 (JS+WASM+HTML+Python),
a SQLite database, a safetensors model, and a compiled ELF. Fixture-based tests
skip gracefully if the corpus is absent; synthetic unit tests always run.

### Updating for a new BLA version

1. `node harness/sync-signatures.mjs --bla-src <new-bla>` — prints markers
   present in the new BLA but missing from unbla (and stale ones).
2. Add the new markers to `src/signatures.js` (data only — no code changes).
3. `node harness/gen-fixtures.mjs --bla-src <new-bla>` — rebuild the corpus.
4. `node harness/run-harness.mjs` — everything must stay green; anything the
   stripper cannot honestly remove shows up as `residual`.

## Ethics & legality

`unbla` is released for **security research, malware analysis, and
interoperability**. Only run it on software you own or have the right to
analyze. It removes deception layers; it does not defeat licensing, and it does
not help circumvent access controls. BLA itself is MIT-licensed; this project
is not affiliated with it.

## License

MIT — see [LICENSE](LICENSE).