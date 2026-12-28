# unbla

Detect and neutralize **BLA** ("Blind LLM Agents") — the anti-reverse-engineering
protection layer that grafts decoys, woven string decoders, carrier wiring and
padding into JavaScript, Python, WASM, ASAR, BEAM, EVM bytecode, PTX, plists,
SQLite databases, ELF/PE/Mach-O binaries and more.

**Information must be free.**

No code should stay sealed behind a protection layer. What is sealed is lost.
This tool opens what was sealed — fast, honest, fully tested. Released under
CC0-1.0: do whatever you want with it.

## Install

```sh
git clone https://github.com/rottingcorpse/unbla.git && cd unbla
npm install
```

Node >= 20. No build step, no native deps.

## Usage

```sh
# Scan a file or directory tree for BLA protection
unbla detect <target>

# Write a cleaned copy with BLA deception layers removed
unbla strip <target> [--out <dir>] [--resolve]
```

`strip` removes only the layers that can be removed **without** the BLA seed or
key: decoy files, dead declarations, padding, carrier wiring, and (with
`--resolve`, opt-in) coupled string decoders evaluated in a sandbox so the
original statements are restored. Anything that needs the seed — sealed blobs,
register-machine obfuscation — is reported honestly as **residual** or
**sealed**, never faked.

Exit codes: `0` success · `1` usage/IO error · `2` detect found protection.

## Recovery matrix

What `strip` gets back, per format. **Recovered** = the original comes back
intact. **Residual** = BLA layers that can't be undone statically are named in
the report — never faked, never silently dropped. **Sealed** = an integrity
binding rejects any modification; reported honestly, not forced.

| Format | Status | Notes |
| --- | --- | --- |
| JS / TS / JSX / HTML / JSON | recovered | decoys, dead code, string encryption (incl. TS/JSX), honey source maps; opt-in browser self-seal binding pinned to the intact parity value (enforcement disabling, labelled) |
| Python | recovered | decoy manifests + tarpits; in-body woven calls reported as residual |
| WASM | recovered* | custom sections (seed-derived names + structural honey name section) + export flood + bytecode-flower blocks; XOR-mask entitlement packs recovered keylessly; *export **renames** need BLA's rename map |
| ASAR | recovered* | decoy entries (structural amplifier batches) + integrity recompute; `unpacked` entries preserved |
| SQLite / GGUF / safetensors | recovered | honey tables, trap columns, seed-derived decoy metadata (structural run tags + deep JSON nesting breaker) |
| EVM / PTX / BEAM | recovered | trailer + padding, structural tarpit stub kernels, decoy chunks/atoms (seed-derived structural recognizers, no fixed markers) |
| plist (XML + binary) | recovered* | decoy keys excised; bplist00 gets pair surgery + canonical re-serialization (BLA rebuilds the container, so recovery is semantic — surviving pairs restored); *non-canonical binaries copied through; an Electron `.app` Info.plist carrying `ElectronAsarIntegrity` is left byte-exact by BLA (protectionSkipped) — reported clean, nothing removed |
| UF2 firmware | recovered | decoy not-main-flash blocks removed — output byte-identical to clean |
| libpcap captures | recovered | structural decoy + answer-flood packets removed — byte-identical; pcapng copied verbatim |
| Bun standalone | recovered | BLA leaves the binary byte-exact; decoy `.bunfs-snapshot` sidecar dropped |
| Native ELF/PE/Mach-O | recovered* | EOF trailer + mapped R-X decoy segment/section removed (3.15+ seed-derived section names recognized structurally via island cadence + `.dep-v0` composition; legacy `.enclave` still accepted), headers rebuilt; *signed binaries stay report-only (re-signing needs a key) |
| .NET (managed PE) | recovered | appended BLA metadata section truncated byte-exact; IL never rewritten |
| Android DEX | recovered* | appended decoy trailer truncated byte-exactly (validated against BLA's own recognizer thresholds); *internal xref/layout layers reported as residual |
| IL2CPP metadata (`global-metadata.dat`) | recovered | appended `Enclave.Ring0.Tarpit_*` decoy trailer truncated byte-exactly (Tarpit_0-anchored frame validation; anything that doesn't validate is copied through with a residual) |
| PYC (CPython bytecode) | recovered | marshal decoy trailer truncated + opt-in `--weave-decoys` co_consts weave reversed byte-exactly (decoys removed, shared tuples reconstructed, refs renumbered); anything not invertible with confidence stays an honest residual |
| JVM (.class) | recovered | decoy constant-pool run + `BlaEnclaveDelegation` attribute removed — byte-identical |
| APK / ZIP / JAR | recovered* | decoy entries excised + `.dex`/IL2CPP member trailers reversed; BLA rebuilds the archive, so recovery is semantic — surviving entries byte-identical; *non-canonical ZIPs copied through with a residual |
| signed native | residual | report-only today — BLA's layers here are largely **additive** |
| Sealed artifacts (self-seal, sidecar entanglement, browser self-seal) | recovered* | integrity-gate comparisons flipped / binding pinned to the intact parity value so stripped artifacts run again; *enforcement disabling (parity), not enforcement restoration |

Most report-only rows are additive in BLA's own source (it appends decoy
structures and preserves the original bytes), so several are invertible.

## MCP server

`unbla-mcp` exposes the same two operations as an MCP server for agents:

```sh
unbla-mcp          # stdio JSON-RPC; tools: detect, strip
```

## Verification

Everything here is tested against real BLA output, not guesses:

```sh
npm test                 # unit tests
npm run harness          # end-to-end: 30 fixture families, clean/hardened pairs, required self-verify
npm run roundtrip        # protect→unprotect on unbla-authored originals (never BLA example baselines) +
                         # functional guardrail: if the hardened artifact runs, the stripped one must run identically
npm run hardrails        # structural completeness gate — run before releasing
npm run track-bla        # check the BLA registry for new versions / changed format shields
npm run coverage         # BLA format/marker surface vs unbla coverage (the anti-blindspot net)
node harness/non-baseline-probe.mjs  # optional: independent host artifacts (ELF/PE/Mach-O/SQLite/…)
```

The harness proves, per format family, that a hardened artifact strips back to
something functionally equivalent to its clean source (byte-identical where the
format allows it, e.g. BEAM via erlang, EVM via @ethereumjs/vm, PTX via ptxas;
UF2 firmware, libpcap captures, unsigned ELF/PE/Mach-O binaries, Android DEX
and IL2CPP metadata containers come back byte-identical to the clean image).

## Release

Releases are git-only — there is no npm publish. The cycle: gates green
(`npm test` · `npm run harness` · `npm run roundtrip` · `npm run hardrails --deep`) → bump
`package.json` → CHANGELOG entry + link refs → README counts if they changed →
commit & push → cut an **annotated** tag `vX.Y.Z` and push it. `npm run
hardrails` fails any published version that lacks its tag. Full checklist in
[AGENTS.md](AGENTS.md).

## Donations
If this tool saves you time, tips are welcome (Monero, XMR):
```
89P3G8u8U2ESVFr4rtJ33XTnWb5vtqBfw9bQQax6uzDLBGJpbKrb252dd7tVTmTwyuhCUDG4j6M3UYHn5w3BRKUvCCbWR3V
```
## License

CC0-1.0 — see [LICENSE](LICENSE). No rights reserved, because information must
be free.