# Changelog

All notable changes to unbla are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.1] - 2026-12-30
### Fixed
- **BPE amplifier comment recognition for BLA 3.15.1+** — upstream dropped
  the greppable `collationSlot_<tag>` stem from the exhaustion suite's object
  keys, so per-entry decoy comments now emit `ref:c<tag><i>_<subwords>`.
  `BLA_COLLATION_COMMENT_RE` accepts both stems. Without the fix the CJK
  `ref:` comments inside a surviving `Object.freeze` decoy table (the table
  is referenced by a live conditional, so DCE cannot remove it) were left
  behind, and the strict self-verification gate went blind to them. Pinned in
  `test/deblind.test.js` against real 3.15.2 output.

### Changed
- **Re-validated for BLA 3.15.2** (3.15.0 → 3.15.2: upstream bugfix/security
  release — bounded-file readers, sidecar digest binding, lint path
  containment, REA drift-gate re-map). No new ArtifactFormat (28-format union
  unchanged; coverage net 28/28 mapped). Surface changes verified against real
  output: EVM STOP-guard bytes before the CBOR trailer (already handled by the
  existing trailing-`0x00`-run removal — semantics-preserving), apple-plist
  byte-exact skip paths, python weave epoch touch `sum(map(ord, …))` (decoy
  block content; the tarpit `{"epoch": 0, "peer": 0, "tag": 0}` slot literal
  unbla keys on is unchanged), sidecar-entangle top-level soft-fold digest
  (`asar-entangled` roundtrip green), chaff symbol-name collision redraws
  (names are not part of any recognizer surface). Marker drift 0 new / 0 gone;
  sync-signatures NEW(0)/GONE(0)/RETIRED(9); marker sweep clean (139 reviewed).
  Roundtrip 33/33, harness 180/180, unit tests 340/340, non-baseline probe
  13/13, deep gate all rails.

## [0.16.0] - 2026-12-28
### Added
- **BLA 3.15 structural recognizers** — 3.15 retired fixed `bla_*` /
  `[BLA-*-SHIELD]` markers across many shields and seed-derived mundane names
  instead. Detection and stripping now key on BLA's own structural
  composition recognizers (no fixed marker):
  - EVM: CBOR metadata map composition (`solc` 0.8.x triple + seed-derived
    `<stem>_<hex>` 16-hex digest key + >= 10 consecutively numbered sibling
    records); minimal definite-length CBOR reader in `detect.js`.
  - BEAM: exact FOR1/BEAM framing + atom table past the surplus floor (>= 48)
    + >= 4 appended non-OTP vendor chunks carrying structured lease-record
    blocks (`inspectBeamStructure`).
  - WASM: structural honey `name` custom section (subsection 0 module name
    `<stem>_<hex6>` alongside other BLA custom sections); export-rename
    residual recognizes the new seed-derived prefixes.
  - ASAR: amplifier decoy entries recognized structurally
    (`batch-<n>/..._<i>.json` flat JSON body with `id === i`) instead of the
    retired fixed path — bankrupt 48,000-entry archives strip cleanly.
  - GGUF / safetensors: run-tag composition (numbered sibling KVs + matching
    UINT32 array; deep JSON nesting breaker beyond depth 32) replaces
    `bla.*` / `enclave.*` keys.
  - Native ELF/PE: seed-derived 8-byte R-X decoy segment/section recognized by
    64-byte island cadence (arch prologues + frame epilogue) plus the composed
    `.dep-v0` block; PE slack-planted islands recognized structurally; legacy
    `.enclave` names remain accepted.
  - PTX: seed-derived pass banner (`// <stem> pass <hex6>: ...`).
- **Browser self-seal support** (BLA 3.15 opt-in `--browser-self-seal`,
  `sync-tostring` and `async-module`): `seal.js` pins the binding variable to
  the intact soft-skip word (`0x40000100`) so stripped bundles keep a valid
  seed/opaque predicates (enforcement disabling, labelled in the residual).
  Also fixed a DCE reachability unsoundness: a retained (impure-bail)
  declaration's referenced helpers were still treated as dead, leaving
  dangling identifiers in BLA's injected HTML bootstrap. New roundtrip family
  `js-browser-seal`.
- **Electron `.app` Info.plist skip parity** (BLA 3.15 leaves an Info.plist
  carrying `ElectronAsarIntegrity` byte-exact with `protectionSkipped`):
  unbla reports it clean and strips nothing. New roundtrip family
  `plist-electron-skip`; the new `electron-asar-integrity` admission helper
  (not an ArtifactFormat) is mapped in the hardrails matrix.
- **Non-baseline probe** (`harness/non-baseline-probe.mjs`) — optional
  independent-artifact round-trip suite (system ELF binary + shared library,
  fresh mingw PE run under wine, zig Mach-O, real SQLite DB, stdlib
  Python/PYC, real plist, compiled JVM/BEAM/EVM, real JS library, real WASM)
  plus the clean-reverse check (clean independent artifacts must detect clean
  and strip byte-identically). 13/13 pass on this host.

### Fixed
- WASM body tokenizer now decodes `unreachable`/`nop` (0x00/0x01) and the
  `0xfc` bulk-memory/saturating prefix. Previously any function containing one
  made the tokenizer bail and skip bytecode-flower removal entirely — a
  real Rust-compiled 1.97 MB WASM kept ~13 KB of flowers (464/1616 functions
  skipped); now all 1616 functions are processed, 256 flowers removed, and the
  stripped module is byte-identical to the original.
- Retired 3.15 markers are kept in the DB with `legacy: true` (still detect
  pre-3.15 artifacts); `sync-signatures` reports them under RETIRED instead of
  GONE.

### Changed
- **Re-validated for BLA 3.15.0** (223 commits over 3.10.18; 3.11–3.15).
  No new ArtifactFormat: the canonical union is byte-identical (28 formats);
  format net 28/28 mapped. New surface: `electron-asar-integrity` admission
  helper, opt-in browser self-seal, and seed-derived de-fingerprinting across
  evm/beam/pcap/wasm/gguf/safetensors/native/asar. Marker sweep 142 reviewed
  (1 new internal schema id); fixed-list sync-signatures NEW(0)/RETIRED(9)/
  GONE(0). Roundtrip 33/33, harness 180/180 (30 fixture families), unit tests
  340/340, non-baseline probe 13/13, deep gate 58/58 rails.

## [0.15.6] - 2026-12-21
### Added
- **IL2CPP metadata stripper** (`src/strippers/il2cpp.js`) — standalone
  `global-metadata.dat` files now strip, not just detect: BLA's strictly
  additive `\0Enclave.Ring0.Tarpit_<i>_<hex>:<chaff>` trailer is truncated
  byte-exactly when the trailing region validates as BLA's decoy frame
  (Tarpit_0-anchored start, NUL-framed strict-UTF-8 entries, section-extent
  revalidation post-truncation). Anything that doesn't validate is copied
  through with an honest residual — never truncated on a guess. This closes a
  pre-existing gap: detection confirmed the shield (score 175) while strip
  passed the file through byte-identical with zero layers removed. The archive
  path (APK/ZIP members) now shares the same stripper as its single source of
  truth. New fixture family `il2cpp-probe` (roundtrip 31/31).
- **Coverage guardrails** (`harness/coverage-matrix.mjs`) — after the 3.10.16
  cycle exposed that the fixed-pattern marker scan could only see markers
  unbla already knew, the BLA update cycle now diffs two coverage nets that
  cannot be blind to new surface:
  - *format net* — BLA's canonical `ArtifactFormat` union (parsed from
    `src/core/types.ts`) vs `UNBLA_FORMAT_COVERAGE`; any new BLA format fails
    hardrails until mapped to a stripper or an honest report-only/passthrough/
    n-a entry. Verified on 3.10.18: all 28 formats mapped, none stale.
  - *marker net* — generic sweep of marker-like string literals across BLA's
    whole protection layer (`src/shields/**` + engine protector/harden) vs
    unbla's entire vocabulary. The 3.10.18 sweep surfaced 141 candidates the
    old scanner never saw; every one is reviewed in
    `harness/marker-review.json` with a reason grounded in real hardened
    output (embedded vs internal, fixture-probed). New unreviewed candidates
    fail hardrails and `track-bla`.
  - `track-bla` and `sync-signatures` report both nets; hardrails gained five
    rails (format mapping, stale entries, status/module consistency, review
    ledger parse, unreviewed-candidate sweep). Negative-tested: a fake BLA
    tree with a new format + new marker makes every net scream.

### Changed
- **Re-validated for BLA 3.10.18** (PRs #801–#805 over 3.10.17: `bla doctor`
  probes for JVM/PCAP/PTX/plist/.NET and UF2/IL2CPP — diagnostics for
  pre-existing shields, `bla_verify_weave` strict mode, `self_seal_sibling_globs`
  MCP parameter, browser WASM loader auto-wire). None of it adds formats or
  marker strings: the `ArtifactFormat` union is byte-identical to 3.10.16's
  and sidecar/gate token counts are unchanged. Fixed-pattern `sync-signatures`
  reports NEW(0)/GONE(0) (30 markers known); roundtrip 31/31 on our own
  originals against the 3.10.18 CLI. Harness 180/180 (30 families), unit
  tests 336/336, deep gate 58/58 rails.

## [0.15.5] - 2026-12-19
### Changed
- **Re-validated for BLA 3.10.16** (PR batch #778–#796 over 3.10.15: setup
  MCP binary-ownership narrowed to the `mcp` subcommand (#792), Codex TOML
  literal/escaped quoted-key parsing (#791), raised-precision JS string
  red-team probe budgets (#788), dependency patches). None of it touches the
  protection surface: `sync-signatures` reports NEW(0)/GONE(0), `track-bla`
  marker drift 0/0, format changes none — no stripper or signature changes
  were needed. Roundtrip 30/30 on our own originals against the 3.10.16 CLI;
  fixtures regenerated from our own inputs (locally-compiled dotnet/PE/Mach-O/
  pyc artifacts churned); harness 174/174, unit tests 323/323, deep gate
  52/52 rails.

## [0.15.4] - 2026-12-19
### Changed
- **Re-validated for BLA 3.10.15** (4 commits over 3.10.14: PR #768, #769 +
  release chore). Upstream change touching the protection surface: the
  dotnet-managed shield now keeps an Authenticode-signed assembly byte-exact
  with a `protectionSkipped` report (CLI exit 2) instead of appending decoy
  metadata past EOF that would silently invalidate the signature (#769); the
  remaining seal/WASM lint discovery loops report per-file unreadable
  candidates honestly instead of throwing (#768, verifier-side). No stripper
  or signature changes were needed — `sync-signatures` reports NEW(0)/GONE(0),
  `track-bla` marker drift 0/0, format changes none. unbla already meets the
  new signed-.NET pass-through honestly (detect=clean, strip=nothing-to-strip
  with the signed-PE residual); pinned it with a new BLA-grounded roundtrip
  family `dotnet-signed-skip` (roundtrip now 30/30 on our originals). Fixtures
  regenerated from our own inputs against the 3.10.15 CLI (locally-compiled
  dotnet/PE/Mach-O/pyc artifacts churned); harness 174/174, unit tests
  323/323, deep gate 52/52 rails.

## [0.15.3] - 2026-12-18
### Changed
- **Re-validated for BLA 3.10.14** (6 commits over 3.10.13: PR #762 +
  direct fixes). Upstream: native audit verdicts now require composed
  shield evidence (marker-spoof guard), `harden --self-seal --apply`
  promotes the integrity-coverage matrix with the build output, asar and
  directory audits propagate member parse status, inspect-release JSON
  reports are versioned. No stripper or signature changes were needed —
  `sync-signatures` reports NEW(0)/GONE(0), `track-bla` marker drift
  0/0, format changes none. Fixtures regenerated from our own inputs
  against the 3.10.14 CLI (locally-compiled dotnet/PE/Mach-O/pyc
  artifacts churned); roundtrip 29/29 on our originals, harness
  174/174, unit tests 323/323, deep gate 52/52 rails.

## [0.15.2] - 2026-12-17
### Changed
- **Re-validated for BLA 3.10.13** (14 commits over 3.10.12: PRs #753,
  #759, #760, #761 + direct fixes). Upstream changes touching the
  protection surface: encrypt-strings refuses a target that already owns
  the stub names (collision guard), deception parses the assembled
  runtime before it ships, harden keeps the original of a file restore
  had to leave alone, verify-weave gains `--strict`; the rest is
  verifier/CLI-side (JSON report envelope schema version, audit verdict
  honesty, REA constant resolver). No stripper or signature changes were
  needed — `sync-signatures` reports NEW(0)/GONE(0), `track-bla` marker
  drift 0/0. Fixtures regenerated from our own inputs against the
  3.10.13 CLI (locally-compiled dotnet/PE/Mach-O/pyc artifacts churned);
  roundtrip 29/29 on our originals, harness 174/174, unit tests
  323/323, deep gate 52/52 rails.

## [0.15.1] - 2026-12-16
### Changed
- **Re-validated for BLA 3.10.12** (17 commits over 3.10.11: PRs #704,
  #713, #728, #734, #735, #749, #751 + release chore). Upstream changes
  touching the protection surface: python self-seal imports now qualify
  through a builtins alias, challenge-panel derive symbols rewrite by
  identifier offset, pyc protector reports the actual decoy code-object
  count, honey source-map inline base64 decode capped; the rest is
  verifier/lint-side. No stripper or signature changes were needed —
  `sync-signatures` reports NEW(0)/GONE(0), `track-bla` marker drift 0/0.
  Fixtures regenerated from our own inputs against the 3.10.12 CLI
  (seed-derived tokens and embedded timestamps churned); roundtrip
  29/29 on our originals, harness 174/174, unit tests 323/323, deep gate
  52/52 rails.

## [0.15.0] - 2026-12-15
### Added
- **Binary plist (bplist00) stripper — BLA's apple-plist shield reversed on
  the binary representation too.** BLA's `protectBinaryPlist` appends decoy
  key/value objects to the root dict and re-serializes the whole container
  (objects contiguous from offset 8, fresh offset table, updated trailer).
  `src/strippers/plist.js` now parses the binary form strictly (mirroring
  BLA's admission rules: header/trailer widths, contiguous unique offsets,
  refs in bounds), excises the same decoy pairs the XML path removes —
  legacy `BLA*` keys unconditionally, seed-derived namespace families
  anchored on the enclave-authority value — drops the decoy objects they
  referenced (never dangling a reference, never dropping content shared with
  surviving data), and re-serializes canonically: scalars byte for byte,
  containers with renumbered references, self-verified by re-parse, pair
  preservation, and a whole-table decoy-trait scan. BLA rebuilds the binary
  plist itself, so recovery is semantic (same precedent as ASAR/archives);
  on the fixture shape it lands byte-identical to the clean original.
- **Binary-plist branch in the `plist` verifier**: strict re-parse + per-
  object decoy-trait scan (legacy key shapes, enclave-authority value).
- **`plist-entitlements` fixture family gains `probe-binary.plist`** — the
  same content as the XML probe in bplist00 form. The harness runner and
  roundtrip check both plists through python3 `plistlib` (independent
  parser); the harness additive-removal check is now format-aware.
### Notes
- Non-canonical binaries (broken trailer, out-of-bounds refs), non-dict
  roots, and BLA-shaped keys with non-scalar values are copied through with
  honest residuals — never bricked.
- Detection needed no new signatures: decoy keys are ASCII string objects,
  plaintext in the container; the existing `fmt.plist.*` signatures already
  detect hardened binaries (verified: confirmed, score 54).

## [0.14.0] - 2026-12-15
### Added
- **ZIP/APK archive shield stripper — semantic recovery of BLA's
  archive-zip / android-apk shields.** BLA protects ZIP-shaped archives in
  three additive layers: decoy entries appended under
  `assets/enclave/` + `enclave/` (generic) or `assets/bla-shield/` (APK:
  additionally R8 mapping decoys, a decoy `AndroidManifest.xml`/`-decoy.xml`
  pair, a planted `lib/arm64-v8a/libbla_enclave_jni.so`, and a standalone
  `classesN.dex` whose caller classes carry the `BLA-DEX-XREF-V1` marker);
  `.dex` members hardened with a decoy trailer appended outside the declared
  data region; `global-metadata.dat` members with an IL2CPP Tarpit trailer.
  The new `src/strippers/archive.js` parses BLA's admitted canonical ZIP
  subset (mirroring its admission rules), recognizes decoys by BLA's exact
  entry names/shape anchored on the attestation-manifest schema (name
  impersonation never triggers a destructive rebuild; the planted multidex is
  recognized by the XREF marker inside its decoded data, never by name — a
  developer's own `classes.dex` is never a candidate), reverses member
  hardening (DEX trailers via the standalone stripper's recognizer parity,
  IL2CPP trailers by validated truncation), and re-serializes canonically.
  BLA rebuilds the archive itself, so the original compressed bytes are gone
  after hardening and recovery is semantic — every surviving entry's decoded
  data is restored byte-exactly (same precedent as ASAR). Self-verified from
  the hardened artifact alone: re-parse, zero decoy traits, member data
  preserved; anything not invertible with confidence stays an honest residual.
- **Detection signatures for archive shields.** Decoy entry names are
  plaintext in the local/central headers even when entry data is deflated, so
  name/shape string signatures are the detection floor: attestation manifest,
  canary tokens, shadow stubs, R8 mapping decoys, JNI decoy `.so`, decoy
  manifests (weights 4–7; hardened archives detect confirmed).
- **New fixture family `archive-shield`** — a canonical ZIP + an APK-shaped
  ZIP, each carrying a real `.dex` member and a minimal valid IL2CPP
  `global-metadata.dat` container; hardened with BLA at bankrupt intensity.
  New `harness/zip-lib.mjs` (independent of the production stripper) provides
  the canonical ZIP writer/parser/extractor the harness and roundtrip use;
  the harness runner and roundtrip guardrail extract each archive and run its
  entry script, so the hardened⇒stripped functional guardrail is exercised.
### Changed
- Matrix honesty: `jvm-bytecode` and `python-pyc-weave` moved into the
  stripped section of the hardrails matrix (their strippers shipped in
  v0.12.0/v0.13.0); `UNBLA_CORE_FORMATS.pyc/.jvm` updated to match.
- hardrails matrix: `archive` (and `UNBLA_CORE_FORMATS.zip/.apk`) now report
  stripped via `src/strippers/archive.js`.
### Notes
- `.jar` files need no special routing: PK magic routes them through the zip
  container path, which is exactly how BLA classifies them (archive-zip).
  Non-canonical ZIPs (real timestamps, extra fields, data descriptors — i.e.
  anything the system `zip` writes) are refused by BLA itself and copied
  through by unbla with an honest residual.
- Signed APKs (`META-INF/*.(SF|RSA|DSA|EC)`) are refused by BLA and were
  never hardened; unbla leaves them untouched.

## [0.13.0] - 2026-12-15
### Added
- **PYC stripper — byte-exact reversal of the `--weave-decoys` co_consts
  weave.** BLA's opt-in weave splices decoy `return None` CODE objects into
  every code object's `co_consts` and reconstructs shared tuples (one
  inline-registered owner + backward `TYPE_REF` holders, with every
  non-singleton element promoted). The new `src/strippers/pyc-weave.js`
  reverses this structurally: it parses the marshal tree, identifies
  owner/holder tuple groups by REF direction plus positional-mirror
  verification, re-derives each owner's original registration set from
  CPython's intrinsic-registration rule (grounded empirically: ints −5..256,
  interned strings, len≤1 bytes — everything else unregistered), removes the
  decoys, renumbers the reference table in CPython order, and re-serializes.
  The result is validated against the format's own invariants (re-parse to
  EOF, zero decoy traits by the same byte detector the stripper reports with,
  real-code count preserved) before `fullyReversed` is claimed; anything not
  invertible with confidence (e.g. BLA's equal-tuple Q case) stays an honest
  residual. Verified byte-identical across a 15-artifact corpus (4 fixture
  shapes + 11 stress shapes incl. multi-group, deep nesting, nested code,
  diverse data, edge cases) over multiple seeds.
- **New fixture family `pyc-weave-probe`** — a real CPython 3.11/3.12 .pyc
  compiled from an authored source with shared constants, hardened with
  `--weave-decoys`. New `harness/weavable-python.mjs` locates a weavable
  interpreter by magic number (never by version string); the harness runner
  and roundtrip functional guardrail execute the probe with it
  (clean == hardened == stripped). Skipped gracefully where no weavable
  CPython is present — the structural reversal stays covered by unit tests
  and the self-contained verifier.
### Changed
- hardrails rail [3] now recognizes submodule wiring: a stripper module
  referenced by another dispatcher-wired module counts as dispatched (the
  weave module is wired under `pyc.js` to avoid a circular import); modules
  referenced only by other orphans still fail.
### Evidence
- 300 unit tests (+4 fixture-driven weave tests; the per-family detect/strip
  tests pick the new family up automatically), 168/168 harness, 28/28
  roundtrip, 52 hardrails (deep), track-bla clean.

## [0.12.1] - 2026-12-15
### Fixed
- **PYC weave detector no longer false-positives on genuine `return None`
  functions.** BLA's weave decoys are hand-built code objects whose `co_code`
  (`RESUME 0; LOAD_CONST 0; RETURN_VALUE`) is byte-identical to what the
  CPython compiler emits for a plain `def f(): return None` — so the previous
  body-only byte scan misreported any clean module with 3+ trivial functions
  as "structural co_consts weave: N decoys" (an honesty violation: claiming a
  protection layer that isn't there). The reliable discriminator is the CODE
  header's `flags` field, which sits immediately before `co_code` in every
  marshal layout: BLA builds decoys with `flags=0x40` (CO_NOFREE only), while
  the compiler ALWAYS sets CO_OPTIMIZED|CO_NEWLOCALS (`0x3`) on generated code.
  The detector now requires CO_NOFREE set with the compiler bits clear.
  Verified: genuine-4-function module now reports 0 decoys / high confidence;
  real woven corpus still detects 30/27/24/26; trailer-only recovery unchanged.
### Evidence
- 293 unit tests (+1 regression: genuine `return None` must not be misreported;
  detector test now pins the flags discriminator incl. 0x43 negative), 162/162
  harness, 27/27 roundtrip, 52 hardrails (deep), track-bla clean.

## [0.12.0] - 2026-12-15
### Added
- **PYC stripper — byte-exact marshal-trailer recovery.** BLA's python shield
  appends a run of marshal string decoys (advisory/canary/transport records)
  after the root code object and writes the root back byte-for-byte. The new
  stripper walks the marshal stream (CODE layouts for CPython 3.7–3.15, keyed
  by magic number exactly as BLA's own layout table does) and truncates the
  trailer — recovering the original bytes. The opt-in `--weave-decoys` layer
  (decoy `return None` code objects spliced into `co_consts`) is detected by
  its byte signature and reported as residual — reversing it needs marshal
  re-serialization, which is never faked.
- **JVM stripper — byte-exact class recovery.** BLA's JVM shield appends a run
  of unreferenced `CONSTANT_Utf8` decoys after the original constant pool plus
  a trailing `BlaEnclaveDelegation` class attribute whose `name_index` anchors
  the decoy region. The stripper validates the region (trailing-Utf8-only,
  abuts the body, unreferenced by any member) and removes it, restoring the
  original class bytes; anything it cannot prove additive is copied through.
- **Hard functional guardrail in the roundtrip gate.** If the hardened
  (protected) artifact runs, the stripped (un-bloated) artifact must run with
  identical behaviour — a violation fails the gate. Wired for `js-app`,
  `js-stage2`, `js-literals`, and the new `pyc-probe` / `jvm-probe` families.
- **`pyc-probe` + `jvm-probe` fixture families** (harness now 27): authored
  sources compiled with the real toolchain (CPython `py_compile`, `javac`),
  hardened by real `bla harden` runs; detect-clean, self-verify, and clean-
  baseline equivalence all pass.
- Self-contained verifiers for `pyc` (root parses to EOF, no trailer markers,
  no weave code objects) and `jvm` (well-formed CP, no enclave/tarpit decoy
  traits), so a successful strip is provable from the hardened artifact alone.
### Evidence
- 292 unit tests (19 new: fixture-backed byte identity + synthetic refusal
  cases for both strippers), 162/162 harness checks, 27/27 roundtrip families
  against BLA 3.10.11, 52 structural hardrails (deep), track-bla clean.
- PYC: 4/4 authored corpus shapes + fixture strip byte-identical (7.4 KB
  trailer recovered); weave mode detects 24–30 decoys, strips the trailer,
  reports residual honestly. JVM: 11/11 authored corpus shapes (interfaces,
  enums, generics, inner/anonymous classes, lambdas, streams, 2-slot
  Long/Double CP entries) + fixture strip byte-identical (84 decoy entries +
  attribute removed).
### Changed
- `pyc` and `jvm` move from report-only to recovered in the strip dispatch;
  `apk`/`zip` stay report-only. README recovery matrix updated.

## [0.11.2] - 2026-12-15

### Changed

- **Re-validated for BLA 3.10.11.** Upstream cut 3.10.11 as a
  version-bump-only release over 3.10.10 — the protection surface
  (`src/shields`, `src/engine`) is byte-identical to the 3.10.10 code
  already validated in v0.11.1 (the shadow-decoy verdict variance, the ASAR
  sidecar fail-closed fix, and the UF2 `decoyFamilies` metric that shipped
  in it were re-validated then). `VALIDATED_FOR.blaVersion` bumped
  3.10.10 -> 3.10.11; no stripper or signature changes were needed.

### Evidence

- `track-bla`: registry 3.10.11, marker drift 0 new / 0 gone, format drift
  none. `sync-signatures`: NEW(0) / GONE(0) - unbla covers the 3.10.11 build.
- Gates: 267 unit tests, 150/150 harness checks, 25/25 roundtrip families
  against the 3.10.11 CLI, 52 structural hardrails (deep), track-bla clean.

## [0.11.1] - 2026-12-15

### Fixed

- **Sidecar-entangled Electron ASARs no longer fail closed after stripping.**
  BLA's `--sidecar-entangle` layout (discussion #170: shards under
  `enclave/shards/batch-*`, decoy TEE bridge, `.bla/sidecar.v1.json` note,
  fail-closed integrity IIFE woven into the entry JS) left the stripped
  archive throwing `integrity binding mismatch` at runtime: the decoy bridge
  was (correctly) dropped, but the IIFE that hashes it survived and the
  sidecar note was kept. Now: the note is dropped (`asar-sidecar-note`), and
  embedded JS gets the same Tier-3 gate neutralisation as top-level files
  (`integrity-gate-neutralized`, labelled in the residual). The stripped app
  runs and prints its original output.
- **`--resolve` coupled-decode sandbox no longer trips BLA's own integrity
  gates.** The woven seed chain can transitively reference BLA's self-seal
  measure helpers, which threw `integrity check failed` inside the sandbox.
  The sandbox now carries the target file's real runtime environment (path,
  `node:`-builtin-only `require` + the file's own module graph, `Buffer`,
  `process`), and gate comparisons are neutralised **in the eval copy only**.
  Stage-2 hardened JS (`--self-seal --sidecar-entangle --weave-decoys`) now
  resolves its coupled string decodes (`coupled-decode-resolved`) instead of
  leaving them as unresolved-woven-chain residuals. Behaviour verified
  identical for correct and wrong keys.
- **BLA build metadata dropped as sidecars**: `integrity-coverage.json`
  (self-seal coverage matrix, `bla-integrity-coverage/v1`) and top-level
  `.bla/sidecar.v1.json` are now removed like `bla-harden-summary.json`.

### Added

- Round-trip gate families `js-stage2` (BLA crackme Stage-2 recipe:
  `--self-seal --sidecar-entangle --weave-decoys`) and `asar-entangled`
  (`--sidecar-entangle` shard layout): 25 families total. Both pin the
  discussion-#170 layouts with our own authored originals.
- Unit tests for the entangled-ASAR strip (note/bridge dropped, gate
  neutralised, stripped app runs; customer-owned bridges with extra exports
  are NOT dropped): 267 tests total.

### Evidence

- Discussion #170 audit (BLA 3.10.10, our own hardened originals):
  Python seed-derived templates (#326) and EVM STOP-padding (#335) already
  byte-identical; ELF `.enclave` mapped sections byte-identical; ASAR shard
  amplification (48,000 decoy entries) removed 24.3 MB -> 150 KB; Stage-2 JS
  behaviour identical; entangled ASAR now runs post-strip.
- Gates: 267 unit tests, 150/150 harness checks, 25/25 roundtrip families,
  48 structural hardrails, track-bla clean (3.10.10, drift 0/0).

## [0.11.0] - 2026-12-15

### Added

- **Protect -> unprotect round-trip gate (`npm run roundtrip`,
  `harness/roundtrip.mjs`).** The gate authors its **own fresh pristine
  inputs** for 23 format families — never BLA's challenge/example baselines
  and never the fixture matrix — runs `bla harden` on them itself with a fresh
  seed, strips with unbla, and asserts recovery:
  - additive formats (PTX, UF2, pcap, EVM, BEAM, DEX, SQLite, safetensors,
    GGUF, native ELF/PE/Mach-O, .NET, ...) must come back **byte-exact**
    against our own original;
  - woven/transformative formats (JS/TS/HTML/Python/sourcemap/ASAR/WASM) must
    preserve our authored content or behaviour AND carry an honest residual
    whenever the output differs from the original;
  - every case also requires detect-clean on the original, detect-confirmed on
    our freshly hardened output, and self-verification on every stripped file.
  Wired into `hardrails --deep` and the release cycle.
- **`track-bla` reports format shield changes** since the last validated
  release (`git diff` on `src/shields` since `bla-agents-<validated>`) and adds
  a round-trip task for changed formats. `re-run-verification` now includes
  `npm run roundtrip`.
- **Python structural de-blinded stripping**: tarpit functions are recognized
  with the `(seed: int = 0, depth: int = 0) -> int` return annotation; the
  seed-derived deception tables, canary probe function, attestation-banner
  comment, string decoder and tarpit state/slot/manifest variables are
  removed; BLA's string-encoded customer literals are decoded back to plain
  strings using the emitted decoder + state seed. The round-trip recovers our
  authored Python source **byte-identically** (previously ~40 KB of tarpit
  remained as "residual").
- **WASM bytecode flower removal**: BLA's opaque-false `if (void)` blocks
  injected into function bodies are decoded, validated against the six
  algebraic zero-guard templates + pure dead-body checks, removed, and the
  rewritten module re-validated with `WebAssembly.validate()`. Code section
  matches the original again; the export rename stays as the documented
  residual. WASM self-verification now fails on surviving flower blocks.
- Shared `src/strippers/comment-pools.js` for BLA decoy comment pools.
- Regression tests `test/roundtrip-fixes.test.js` (Python structural strip +
  literal decoding, WASM flower removal + negative guard case).

### Fixed

- Python stripper missed tarpit functions with return annotations and left
  ~40 KB of injected preamble in stripped output without a byte-exact recovery.
- WASM stripper silently left BLA bytecode flower blocks (and did not report
  them in the residual).

### Evidence

- `npm run roundtrip`: **23/23 families passed, 0 skipped, 0 failed** — our
  authored originals -> BLA 3.10.10 `harden` -> unbla strip.
- Gates: 265 unit tests, 150/150 harness checks, deep hardrails incl.
  round-trip, track-bla 3.10.10.

## [0.10.2] - 2026-12-15

### Fixed

- **JS decoy comments were left in stripped output (strict-verification find).**
  BLA 3.10.x injects recognisable decoy block comments — tarpit engineering
  notes, BPE `ref:collationSlot_*` comments, the prompt-completion-poison
  comment, and attestation banners. The JS stripper removed none of them and
  reported no residual; in ASAR carriers this showed up as stripped `main.js`
  at 4012 B vs the original 34 B. The JS stripper now removes these pools
  (`bla-comment-decoy`) and leaves genuine comments and BLA's deliberately
  indistinguishable comment-scramble rewrites untouched.
- **ASAR embedded-JS residual is now propagated** into the ASAR strip report
  instead of being dropped.
- **PTX tail whitespace**: removed decoy entries/comments no longer leave
  trailing blank lines — stripped PTX is byte-identical to the original
  module.
- **plist pair removal** swallows the indentation/newlines of the excised
  entries (stripped file is the hardened input minus decoys; the 1-byte
  difference from the clean oracle is BLA's hardened plist itself lacking the
  trailing newline).

### Added

- **JS/ASAR self-verification hardening**: the JS verifier fails if any BLA
  decoy block comment remains; the ASAR verifier now parses the header,
  validates each entry's SHA-256 block-integrity metadata when present, and
  checks embedded JS for honey sourcemaps, carrier IIFEs and decoy comments.
  Regression tests in `test/deblind.test.js` cover the comment pools and the
  inverse (surviving decoy comment → verification failure).

### Strict audit results (BLA 3.10.10 matrix, clean used only as an oracle)

- All 25 families self-verify. Byte-identical to clean: android-dex,
  beam-calc, dotnet-managed, evm-vault, gguf-weave, native-elf,
  native-macho, native-pe, pcap-capture, ptx-kernels, safetensors-model,
  uf2-firmware.
- ASAR: embedded `main.js` is byte-identical to clean (34 B); the archive
  differs only by BLA's recomputed SHA-256 `integrity` metadata (retained and
  validated by the self-check).
- Remaining diffs are woven residuals (JS/Python/WASM/challenges/sourcemap)
  and SQLite page layout — reported honestly, not stripped.
- Gates: 260 unit tests, 150/150 harness checks, 50 deep rails.

## [0.10.1] - 2026-12-15

### Changed

- **Re-validated against BLA 3.10.10.** `VALIDATED_FOR.blaVersion` moves
  3.10.9 → 3.10.10 (`bla-agents-3.10.10`, main@a3f086c; ~25 PRs merged).
  258 unit tests, 150 harness checks and 50 deep rails green.

### Investigation notes (BLA 3.10.10 — no unbla change required)

- **Artifact-neutral by re-hardening:** all 25 fixture families were
  regenerated with BLA 3.10.10's own `harden` and are **byte-identical** to
  the committed 3.10.9 fixtures (`git status harness/fixtures/` empty).
  Marker drift is 0/0 (30/30 BLA markers known to unbla, 0 new, 0 gone).
- **What changed, all non-shape:**
  - `native.ts` — ELF extended-numbering resolution (e_phnum/e_shnum/
    e_shstrndx sentinels resolved from section header 0) and PE u32
    virtual-range overflow guards; injection declines extended-numbered
    ELF/overflowing PE instead of rewriting sentinels. Plus a file-backed
    twin of the EOF-hazard probe for the MCP write planner.
  - `mobile-game.ts` — DEX auditor composition floor (tarpit serial run ≥12
    + TeeAttestationBridge + Tpm2 KeyUnsealerStub); IL2CPP admission
    refuses declared sections overrunning EOF. Trailer bytes unchanged.
  - `erlang-beam.ts` — auditor now requires the decoded marker atom;
    `bun-standalone.ts` — file-backed graph-detection twin.
  - `ast-shield.ts` — opt-in per-call `llmDirectives` override +
    `deceptionNodesInjected` count; `deception/index.ts` —
    `diagnosticPlatform` option (no call site passes it yet, default
    catalog unchanged).
  - `protector.ts` / `auditor.ts` — rename-skip warnings, deception-node
    totals and structural recognizer reporting.
  - Remaining merges: docs, CI hardening, tests, release-hygiene/filecap,
    site-sync and manifest-verification checks.

## [0.10.0] - 2026-12-14

### Added

- **Seed-independent structural recognition for the de-blinded formats.** BLA
  PR #685 (`YusufTaha-Kurt/bla`, open against upstream main@3.10.9 at the time
  of writing) replaces fixed format-shield literals with seed-derived
  vocabulary and switches BLA's own inspectors to structural predicates.
  unbla now mirrors those predicates instead of grepping markers:
  - **PTX**: decoy kernels are recognized by the single-`.u64`-parameter
    back-reference `<entry>_param_0` (≥8 kernels = recognizer-parity
    confirmed); the seed-derived banner/diagnostic comment tail is removed.
  - **UF2**: decoy blocks are recognized by the not-main-flash flag plus the
    `key=<long-hex>` nonce line (structure only, no marker).
  - **pcap**: decoy frames are recognized by the dense long-hex HTTP header
    run (≥8 headers) or the deep DNS QNAME (≥6 labels); answer-flood removal
    is unchanged.
  - **plist**: the seed-derived `com.apple.developer.<stem>` entitlement
    namespace is excised by anchoring on the fixed enclave-authority VALUE
    (`com.apple.security.secure-enclave.ring0.`), not on key names.
  - **EVM**: seed-derived CBOR metadata keys are recognized by the 16-hex
    canary value plus canary-credential bait (`AKIA…`, ambiguous credential
    URL, legacy label); the trailer and STOP padding are removed.
  - **BEAM**: non-standard IFF chunks (a genuine OTP module carries only
    standard chunk names) and the injected nonce/canary/banner/tarpit atom run
    are removed structurally.
- **Self-contained strip verification (`src/strippers/verify.js`).** Every
  strip now proves success from the stripped artifact alone: format invariants
  (container framing, checksums, JSON/CBOR/atom-table validity) plus absence
  of the structural decoy traits. The strip report carries `verified` and
  `verification` notes per file, and a failure is surfaced as a residual.
  Real users do not have the original artifact, so clean fixtures are
  experiment oracles only — never the success criterion. The harness enforces
  this with a required `self-verify` check for every family (clean-baseline
  comparisons remain additional oracles).
- Regression tests (`test/deblind.test.js`) pin all six de-blinded shapes,
  including inverse cases where a surviving decoy trait must fail verification.

### Fixed

- **ASAR self-verification layout**: the verifier reads the header JSON length
  at offset 12 (the ASAR pickle layout) instead of mis-reading the JSON payload
  as a length.
- **PTX blank-line retention**: separator blank lines belonging to the appended
  decoy section are swallowed, preserving the original module's trailing
  newline count.

### Validation notes

- `VALIDATED_FOR` stays at 3.10.9: PR #685 is open/unmerged (and based on
  3.10.7), so the committed fixture matrix remains generated from the official
  3.10.9 build. Against that matrix: 258 tests, 150/150 harness checks, 50
  deep rails.
- Evidence for the de-blinded shapes: a full fixture regeneration from the PR
  build (`YusufTaha-Kurt/bla@6f0faba`) passed all 25 families —
  detect → strip → self-verify → equivalence — with byte-identical results on
  the additive-only formats. When the PR lands in an official BLA release the
  fixtures will be regenerated and `VALIDATED_FOR` bumped.
- Harness checks grow 125 → 150 (the required `self-verify` check per family).

## [0.9.4] - 2026-12-14

### Changed

- **Re-validated against BLA 3.10.9.** `VALIDATED_FOR.blaVersion` moves
  3.10.8 → 3.10.9. 246 unit tests, 125 harness checks and 50 deep rails green.

### Investigation notes (BLA 3.10.9 — no unbla change required)

- **#637 harden output-root admission.** `hardenProject` now runs the shared
  `assertSafeOutDir` gate on caller-supplied output roots (mirror *and*
  staging): filesystem roots, paths inside `.git`/`node_modules`/`.hg`/`.svn`
  and non-directory paths are refused; an empty/whitespace-only
  `outputDirectory` now means "use the default" instead of `process.cwd()`.
  CLI admission hardening only — the sole source file touched is
  `src/engine/harden.ts`; no shield, protector or format surface changed.
- **Degradation check, grounded in re-hardened output (not BLA-provided
  examples):** every fixture family was regenerated by running BLA 3.10.9
  harden itself (challenge families re-harden the in-repo clean trees since
  v0.9.3; all other families were always generator-built). The 3.10.9 output
  is **byte-identical** to the committed 3.10.8 fixtures across all 25
  families — `git status` on `harness/fixtures/` is empty — confirming the
  release carries zero artifact-shape change. Marker drift 0/0; unbla's
  `harden()` helper (output to a temp dir outside the project) passes the new
  admission gate unchanged.

## [0.9.3] - 2026-12-14

### Changed

- **Challenge fixtures are now re-hardened, not copied from BLA's published
  snapshots.** `harness/gen-fixtures.mjs` runs `bla harden` (the BLA build
  under validation) on `harness/challenge-clean/<v>` for v6/v7/v9, each with
  its published recipe: v6 keeps BLA's teaching-fixture lane override
  (`--allow-lane-independent`) plus the `mix,seal` WASM export preservation
  (mirroring BLA's own crackme build); v7 uses plain bankrupt intensity (no
  published recipe — its snapshot was never re-hardened with 2.x); v9 uses
  the Sovereign 3.0 playbook (`--weave-decoys --self-seal
  --sidecar-entangle`). BLA's `--output` is a partial mirror (hardened files
  only), so unhardened support files (v7's `data/catalog.json`) are overlaid
  from the clean tree — the fixture app must run as a whole.
- **Why:** BLA's published challenge snapshots are frozen at older engine
  versions (v6 = 1.6.1, v7 = pre-2.x, v9 = 3.0), so strip checks against them
  never exercised the shapes the current BLA actually emits. The re-hardened
  fixtures ground detect → strip → equivalence in exactly what BLA 3.10.8
  produces. Stripping behaviour is unchanged and still honest: woven residuals
  are reported (v6 panel.html, v7/v9 register-machine), and the wrong-key
  rejection contract holds on both sides (v6/v9 DENIED, exit 1, hardened and
  stripped alike).
- The harness v6/v9 runners now accept raw `core.wasm` alongside BLA's
  published `core.wasm.gz` packaging.
- BLA snapshot metadata that no longer describes the fixtures (pre-built
  `hardened/`, `src/`, `run.mjs`, `SEAL.json`, `README.md`, `DESIGN.md`) was
  dropped from the challenge fixture dirs; they are fully self-contained
  (clean + re-hardened hardened).
- Gates: 246 unit tests, 125/125 harness checks, ALL 50 deep rails against
  the regenerated fixtures.

## [0.9.2] - 2026-12-14

### Changed

- **Re-validated against BLA 3.10.8.** `VALIDATED_FOR.blaVersion` moves
  3.10.7 → 3.10.8 and every fixture family is regenerated from a BLA 3.10.8
  build (`bla-agents-3.10.8`, main@8823462, PRs #620/#621/#622/#629/#632).
  Marker drift is zero in both directions (30/30 BLA markers known to unbla,
  0 new, 0 gone). 246 unit tests, 125 harness checks and 50 deep rails green
  against the regenerated fixtures.

### Investigation notes (BLA 3.10.8 — no unbla change required)

- **Only artifact-shape change: CDP shape-budget breaker (#622).** BLA removed
  the phantom `consoleDrainChunkSize` field from the emitted JS decoy
  function — it only ever synthesized the deep-JSON envelope; no console drain
  was performed. The regenerated js-toyapp / sourcemap-weave fixtures show
  exactly that one-line removal. unbla carries no template keyed on the shape
  (zero references to `consoleDrainChunkSize` / `overBudgetJsonEnvelope`), and
  the harness confirms the new shape still strips — additive-removal and
  equivalence stay green.
- **JVM decoy count reporting (#620).** `protectJvmClassBuffer` now reports
  the actual `decoyCount` instead of the protector's hardcoded 18 —
  report-only accuracy; JVM artifact bytes unchanged.
- **The rest (#621 release-plan symlink guard + TOCTOU re-check, #629
  gitignore hygiene, #632 redteam probe temp-dir cleanup, plus the test
  coverage commit)** are tooling/hygiene/tests — no artifact surface touched.
- Note: the challenge-v6/v7/v9 fixtures are copied from BLA's pre-built
  challenge directories; their hardened artifacts still carry the old CDP
  shape (BLA bumped only the SEAL version). Harmless — unbla's excision is
  shape-agnostic here — and the gates pass against them as-is.

## [0.9.1] - 2026-12-13

### Changed

- **Re-validated against BLA 3.10.7.** `VALIDATED_FOR.blaVersion` moves
  3.10.6 → 3.10.7 and every fixture family is regenerated from a BLA 3.10.7
  build (`bla-agents-3.10.7`, main@4d187c2, PRs #599–#615). Marker drift is
  zero in both directions (30/30 BLA markers known to unbla, 0 new, 0 gone)
  and no format shield changed (`src/shields/formats/` is byte-identical
  between the two releases), so no stripper gained or lost a format. 246 unit
  tests, 125 harness checks and 50 deep rails green against the regenerated
  fixtures; the DEX trailer stripper round-trips real 3.10.7 `harden` output
  byte-identically (detect CONFIRMED 177.5, 16782 → 204 bytes).

### Investigation notes (BLA 3.10.7 — no unbla change required)

- **Decompiler illusion now really aliases (#610).** BLA fixed its woven JS
  decoy so the two typed-array views write distinct indices (the old body
  wrote both at `[0]`, making the product dead code). unbla's excision is
  reachability-based and carries no template keyed on the emitted expression
  (zero references to `_viewA`/`_viewB`/`_rawBuf` repo-wide), and the harness
  confirms the new shape is still removed — js-toyapp additive-removal and
  equivalence stay green.
- **BLA sanitizes its own MCP tool output (#612).** Control characters are
  now escaped in BLA's MCP tool results/errors — the same injection-surface
  concern unbla addressed in v0.9.0 with `sanitizeSnippet` for report
  samples. No action needed; both sides now treat artifact text quoted into
  agent contexts as hostile.
- **harden refuses to re-harden BLA output given as a single file (#614).**
  A double-shielding guard; fixtures harden clean sources, so no impact.
- **The rest (#599–#609, #611, #613, #615)** are report/tooling/docs/lint
  honesty fixes (audit truncation verdicts, manifest timing-safe compares,
  wasm decoy count reporting, defense-score flags, CLI docs, build scripts).
  None touch artifact surfaces.

## [0.9.0] - 2026-12-13

### Added

- **DEX trailer stripper (`src/strippers/dex.js`).** BLA's mobile-game shield
  appends a decoy trailer to Android DEX containers — strictly additive: the
  body stays byte-exact and only `file_size` + the DEX checksums are rewritten
  (verified against real 3.10.6 `harden` runs). unbla now truncates that
  trailer byte-exactly when the trailing region validates as BLA's decoy
  frame: header + checksum validation against BLA's own container contract,
  structural trailer boundary at the DEX map end (anchor-scan fallback when
  `map_off == 0`), and shape validation mirroring BLA's `inspectAndroidDex`
  recognizer (NUL-framed strict-UTF-8 entries, ≥ 8 `Lcom/enclave/` descriptors
  incl. the TeeAttestationBridge anchor). `file_size` is restored, checksums
  recomputed in BLA's order, and the result self-validated. Layers woven
  *inside* the DEX (xref decoys, layout rebuilds) stay reported as residual.
  Any step failing validation copies through unchanged — never corrupts a
  working binary.
- **`android-dex` fixture family.** A minimal-but-real DEX container (layout
  verified against a real toolchain `classes.dex` and BLA's parser) hardened
  by a real `bla harden` run; the harness gates detect → strip →
  additive-removal → byte-identical equivalence on it.
- **DEX structural detection.** The detector counts `Lcom/enclave/` decoy
  descriptors as a structural signal and applies BLA-recognizer parity:
  ≥ 8 descriptors + the TeeAttestationBridge anchor confirms the verdict,
  matching BLA's own `inspectAndroidDex` admission — so #588-style literal
  de-blinding cannot hide the shield from unbla either. New content signature
  `fmt.dex-enclave-decoy-anchor`.
- **Snippet hygiene.** Report samples escape invisible/control characters
  (bidi overrides, zero-width chars, C0/C1 controls) as `\uXXXX`, so quoted
  artifact content is safe to display or feed to agents — countering the
  #558-class agent-text sanitization tactics from the artifact side.

### Changed

- hardrails MATRIX: `mobile-game` moves report-only → stripped; the `dex`
  core-format mapping now names the trailer stripper.
- 246 unit tests, 125 harness checks (25 fixture families), 50 deep rails
  green against BLA 3.10.6.

## [0.8.1] - 2026-12-13

### Changed

- **Re-validated against BLA 3.10.6.** `VALIDATED_FOR.blaVersion` moves
  3.10.4 → 3.10.6 and every fixture family is regenerated from a BLA 3.10.6
  build (`bla-agents-3.10.6`, main@7e00cf9, PRs #562–#598 across 3.10.5 and
  3.10.6). Marker drift is zero in both directions (30/30 BLA markers known
  to unbla, 0 new, 0 gone) and no new format shield ships, so no stripper
  gained a format. 226 unit tests, 120 harness checks and 50 deep rails green
  against the regenerated fixtures.

### Investigation notes (BLA 3.10.6 — no unbla change required)

- **Fixed DEX/IL2CPP trailer markers dropped (#588).** BLA stopped emitting
  the static `[BLA-DEX-SHIELD-V1]` / `[BLA-IL2CPP-SHIELD]` trailer literals
  (anti static de-blinding) and now recognises both shields structurally.
  unbla never keyed on those literals — zero references in the signature DB
  or strippers — and its DEX/IL2CPP layers are report-only, so neither
  detect nor strip is affected.
- **Deception predicates made reachable (#580).** Decoy `ok`/`valid`
  comparisons switched from constant-false to seed-derived reachable
  residues. unbla excises decoys structurally (reachability + template
  matching), and the marker scan confirms no signature keyed on the old
  literals (0 gone).
- **Generated Python pyc strip parity (#579).** BLA's generated `_sc_strip_`
  loader snippet now returns unframed-marker bodies byte-identical, matching
  the TS side. unbla carries no text dependency on the generated `_sc_*`
  helpers, so the snippet change is transparent.
- **Streaming digests/hashes (#590, #596).** SQLite business-table digest and
  apply/restore hashing moved from buffered to streamed; artifact shapes are
  unchanged and fixture equivalence stayed green.
- **softFold forwarding (#565).** The sidecar entanglement wrappers forward
  an existing `softFold` option — API plumbing, no artifact format change.
- **The remaining ~25 PRs** are report-counter honesty (#589, #591),
  nextSteps naming (#567, #582, #586), lint/walk cut-off reporting, input
  caps (#572, #574, #577, #598), terminal sanitization (#595), audit verdict
  logic (#593), and dependabot bumps. None emits a new artifact shape.

## [0.8.0] - 2026-12-12

### Added

- **Release ritual rail (hardrails `[8]`).** Every released version carried an
  annotated tag by maintainer habit — nothing checked it, and v0.7.7 was
  tagged only after the fact. `hardrails` now enforces the convention: once
  `origin/master` carries the local `package.json` version, that version must
  have an annotated `v<version>` tag; an unpublished local bump is exempt,
  because the tag is cut after the push. v0.7.7 is tagged (`a7774f8`), so the
  rail holds and the gate now runs 47 rails.
- **Release cycle documented for agents and humans.** New `AGENTS.md` carries
  the standard release checklist (gates → bump → CHANGELOG + link refs →
  README counts → push → annotated tag → hardrails re-check) plus the ground
  rules and the BLA-update cycle; the README gained a short Release section
  pointing at it. The ritual is now written down, not just enforced.

### Changed

- **Re-validated against BLA 3.10.4.** `VALIDATED_FOR.blaVersion` moves
  3.8.1 → 3.10.4 and every fixture family is regenerated from a BLA 3.10.4
  build (`bla-agents-3.10.4`, main@349bc96, PRs #458–#561 — roughly 100
  merged PRs across 3.9.0 → 3.10.4). Marker drift is zero in both directions
  (30/30 BLA markers known to unbla, 0 new, 0 gone) and no new format shield
  ships, so no stripper gained a format. 226 unit tests, 120 harness checks
  and 50 deep rails green against the regenerated fixtures.

### Investigation notes (BLA 3.10.4 — no unbla change required)

- **encrypt-strings odd additive term (#538).** BLA now draws the per-entry
  keystream multiplier `a` odd so two table rows a keystream-length apart can
  no longer share a byte-0 pad. The mix constants (s1, s2, a, b) are
  wildcoded into the generated decoder and unbla extracts them from the
  function source by regex — it never re-derives them from the seed — so the
  derivation change is transparent.
- **JS shield seed identifier collisions (#529).** The injected `runtimeSeed*`
  / `runtimeEpoch*` bindings are now drawn clear of every identifier in the
  customer program, so their names are no longer fixed per seed. unbla's
  coupled-decode phase evaluates the decoder together with the file's own
  top-level declarations in a sandbox — name-agnostic by construction.
- **Python octal escape fidelity (#517).** BLA's *source-literal* parser keeps
  `\400`–`\777` escapes at their full code point instead of truncating to one
  byte when XOR-encoding customer strings. The encoding scheme unbla decodes
  is unchanged; only which character BLA extracts from the source was fixed.
- **Browser WASM sidecar loader (#459, #501).** The browser-safe sidecar
  loader hook is a host-opt-in package-root export — `harden`/`protect` never
  emit it into an artifact — so there is nothing new to strip. Its fail-closed
  behaviour on stripped sidecar notes is BLA's intended runtime contract.
- **ASAR sidecar module extraction (#458, batch #468).** Internal refactor
  into `sidecar-loaders/asar.ts` with re-exports kept; artifact shapes
  unchanged.
- **The remaining ~90 PRs** are BLA-internal lint/detect/audit/verify honesty
  fixes (walk cut-off reporting, bounded reads, SARIF levels, unreadable
  artifacts), CLI gating (`--fail-under` #513, dry-run validation #486/#541),
  terminal sanitization, and report text. None emits a new artifact shape;
  `sync-signatures` against the 3.10.4 source confirms 0 new / 0 gone
  markers.

## [0.7.7] - 2026-12-06

### Changed

- **Re-validated against BLA 3.8.1.** `VALIDATED_FOR.blaVersion` moves
  3.8.0 → 3.8.1 and every fixture family is regenerated from a BLA 3.8.1 build
  (`bla-agents-3.8.1`, main@63f74a0, PRs #436–#457). Marker drift is zero in
  both directions — no new BLA protection marker and none removed — and no new
  format shield ships, so no stripper gained a format. Ground-truthed beyond
  the fixtures with three real 3.8.1 runs: a `--self-seal` JS pair, a
  `--sidecar-entangle` Python+SQLite tree (stripped output still runs, same
  stdout as hardened), and a non-Ethernet capture.

### Added

- **pcap pass-through contract pinned (BLA 3.8.1).** BLA's pcap shield now
  reports honestly about what it does not touch: `protectPcapCaptureBuffer`
  returns `applied:false` with a `skipReason` when the link type is not
  Ethernet or the snaplen is 0, and the protector logs a skip instead of a
  patched section. Those captures come back byte-exact, and unbla already
  treated them that way — three unit tests now pin it: a Linux-SLL capture and
  a zero-snaplen capture strip byte-identically, and an answer-flood-shaped
  frame riding a non-Ethernet capture is **kept** (BLA never plants one there,
  so deleting it would destroy genuine traffic).

### Investigation notes (BLA 3.8.1 — no unbla change required)

- **self-seal soft sentinel.** BLA replaced the soft-mode measure function's
  unmeasurable-seal value `digest = 0` with `digest = 0x40000100`, so a failed
  measurement no longer reads as a stripped binding to ast-shield. unbla's
  parity is a comparison flip and is sentinel-agnostic. The catch-block form is
  library-only — the shipped harden pipeline always passes
  `hardFailOnSiblingMismatch: true` — while the `if (digest === 0)` normalization
  does ship; both shapes are now pinned so a future key on `digest = 0` cannot
  slip in unnoticed.
- **`.pyc` note marker.** BLA stopped truncating a `.pyc` from a guessed offset
  when the marker is not a framed record. unbla has always passed `.pyc` bytes
  through unchanged, so the tools now agree by construction; the passthrough is
  pinned by a unit test.
- **SQLite sidecar short-write helper.** BLA's generated Python loader grew an
  `_sc_write_all_<tag>` helper. It is additive inside the snippet and unbla
  flips the surrounding comparison, so behaviour is unchanged — confirmed
  against a real 3.8.1 entangled tree.
- **Remaining 3.8.1 diffs** (DEX MUTF-8 chunked decode, exclude-glob
  catastrophic backtracking, output-registry fingerprinting, auditor
  unreadable-directory handling, EIP-170 warning, lint/report honesty) are
  BLA-internal tooling or report text; none emits a new artifact shape.

### Fixed

- **Harness no longer leaks its work root on an aborted run.** A fixture that
  threw — or a full temp filesystem — left hundreds of MiB of unpacked/stripped
  trees behind, and the next run then failed `strip` with a bare
  `Unknown system error -122` that read like a stripper bug. The work root is
  now removed on every exit path (including SIGINT/SIGTERM) unless `--keep`.
- README's verification block quoted stale counts (192 tests / 22 families);
  it now reads 226 tests / 24 families.


## [0.7.6] - 2026-12-06

### Changed

- **dotnet-managed: report-only → stripped.** BLA's `dotnet-managed` shield
  (`protectDotnetManagedBuffer`) is purely additive — it appends a
  NUL-separated metadata section (16 decoy P/Invoke imports, REA charge lines,
  the representation cap, canary/diagnostic records) after the assembly and
  never rewrites IL; the previous MATRIX note ("IL weave is transformative")
  was stale. `strip` now recognizes that section on the PE path and truncates
  it byte-exactly, gated on the section sitting at/after the structural end
  and on every record matching a known BLA shape (decoy-import/charge/cap
  trio + at least one deception record) — a coincidental marker never
  triggers removal. Ground-truthed against a real `dotnet build` assembly
  hardened by BLA 3.8.0: the strip restores the original bytes exactly, and
  the hardened assembly runs ("Hello, World!"). New `dotnet-managed` fixture
  (clean + hardened pair from a real dotnet SDK build), a structural PE probe
  runner (pure Node — CI has no dotnet runtime), 6 unit tests (byte-exact
  restore, clean passthrough, imports-only / unterminated / unknown-record
  negatives, structural gate), and a hardrail pinning the fixture round-trip
  plus the verification gates.

## [0.7.5] - 2026-12-06

### Added

- **Tier 4 — keyless recovery of XOR-masked WASM entitlement packs.** BLA's
  own lint (`wasm-xor-mask-sidecar-lint`, round-6 red-team residual) documents
  entitlement packs stored in a WASM data section as `masked_blob ||
  plaintext_mask`: the 32-byte mask sits beside the blob, so the pack can be
  XOR-unmasked with no key and no export call — bankrupt export rename does
  not help against it. `strip` now performs that static unmask and reports the
  recovered salt/rounds/expected-words/cipher; the data section is left
  byte-exact (the runtime XOR needs the original bytes, so rewriting would not
  be behaviour-preserving). Ground-truthed against a real BLA 3.8.0 harden run
  — harden refuses this shape at bankrupt unless
  `--allow-wasm-xor-mask-sidecar`, and the additive shield leaves the pack
  intact — via a new `wasm-xor-mask` fixture (clean + hardened pair; BLA's own
  lint fires on the hardened side), 6 unit tests (recovery round-trip,
  byte-exact data section, chaff coexistence, masked-only round-7 negative,
  small-integer-table false-positive negative), and a hardrail pinning
  recovery to BLA's lint ground truth. Scope note: challenge-v9 does not carry
  this shape — its WASM keystream is key-dependent (SHA-256(key) KDF), which
  stays an honest dead end without the key.

## [0.7.4] - 2026-12-06

### Added

- **Electron fuse decoy-overflow detection + strip proof.** BLA's native
  shield plants 34 DECOY-state fuse sentinels (`dL7pKGdn…` + V1 wire header +
  states `0100119`) to trip REA's `maximumSentinelsPerSlice = 32` limit; they
  ride inside the mapped `.enclave` segment/section, the PE slack plant, or the
  EOF trailer. Ground-truthed against a real BLA 3.8.0 harden run: `strip`
  already removes them byte-exactly on every path (trailer truncation restores
  the original size exactly and the binary runs), but nothing pinned the
  sentinel block at unit level and `detect` only caught these artifacts via
  chaff/canary collateral. Now: `fmt.native-electron-fuse-decoy` regex
  signature (matches BLA's emitted DECOY wire; a real fuse wire only carries
  states 0/1/r, never '9', so genuine Electron binaries never fire it), a
  native unit test asserting 34 sentinels leave no trace after stripping, a
  detect test (decoy wire fires / real wire stays clean), and a hardrail pinning
  the regex to both ground truths. Investigation note: BLA's in-place fuse-wire
  flip (`hardenElectronFusesWithContext`) is library-only — the shipped harden
  pipeline never passes `electronHardeningContext`, so there is no wire mutation
  to reverse.

## [0.7.3] - 2026-12-06

### Fixed

- **Python sidecar-entanglement fail-closed artifacts now survive `strip`.**
  BLA binds `.py` entries to build-time sibling digests
  (`generateSidecarPythonPreamble`) and fail-closes with `RuntimeError:
  integrity binding mismatch` when the binding breaks — but `strip` wired the
  seal neutralizer only into the JavaScript/TypeScript path, so a stripped,
  entangled Python artifact crashed on import. `strip` now runs
  `neutralizeIntegrityGates` on Python sources too; the comparison
  `if _sc_hex_<tag> != _sc_expected_<tag>:` flips to `if False:` (hard raise
  and soft-fold variants share the condition), leaving the indented body as a
  dead block. The optional `.pyc` loader-hook family is deliberately not
  flipped: unbla passes `.pyc` bytes through unchanged, so that binding still
  measures valid bytes. Ground-truthed against a real BLA 3.8.0
  `--sidecar-entangle` run; behavioral proof covers intact-pass →
  modified-reject → parity-restored.

## [0.7.2] - 2026-12-06

### Removed

- **ROADMAP.md retired from the repo**; the README link to it is dropped.
  Released changes remain documented in this changelog.

## [0.7.1] - 2026-12-06

### Fixed

- **BLA manifest sidecars escaped stripping and detection.** BLA names the
  manifest `<artifact>.bla-manifest.json` (e.g. `app.js.bla-manifest.json`),
  but the sidecar-drop and detect path regexes were anchored to a bare
  dotfile, so every real manifest survived `strip` into the RE tree —
  leaking the artifact SHA-256 and ed25519 public key — and scored 0 in
  `detect`. Both regexes now match the suffix form (bare dotfiles still
  match). Investigation note: ed25519 manifest *verification* is
  supply-chain tooling (`bla verify-manifest` / the BLA MCP server), never
  emitted into artifacts — there is no runtime verify gate to disable. This
  closes the "manifest ed25519 verify call-path" work item by fixing the
  real defect its investigation uncovered. Covered by strip/detect
  regression tests plus a hardrail pinning the real naming.

## [0.7.0] - 2026-12-06

### Added

- **Self-seal / sidecar-entanglement parity** (`src/strippers/seal.js`): BLA
  binds artifacts to build-time digests — a sidecar-entanglement preamble
  ("integrity binding mismatch") plus self-seal measure helpers hashing the
  host's own canonical bytes and sibling files ("integrity check failed") —
  so any byte change made by stripping is rejected at runtime. `strip` now
  flips BLA's three gate comparisons (sidecar digest, canonical self-digest,
  sibling expected-hash) to dead conditions, in both hard-fail and soft
  (digest-poisoning) variants: hardened artifacts run again after stripping
  instead of crashing on their own integrity binding. Only files carrying
  BLA's own gate markers are touched; fail-closed behaviour for genuinely
  missing files is preserved. This is enforcement disabling (parity), not
  enforcement restoration — the strip report says so honestly. challenge-v9
  flips from sealed-by-design to a harness equivalence pass against the
  hardened baseline (13 new unit tests, including a behavioral proof that a
  gated script modified like a stripped artifact is rejected before the patch
  and runs after it).

### Fixed

- `.gitattributes` marks `harness/fixtures/**` as `-text`: checkouts on every
  platform now preserve the byte-exact fixture bytes the baked-in integrity
  digests were computed over. Windows checkouts default to `core.autocrlf=true`
  (LF→CRLF), which changed the fixture bytes and tripped the hardened
  baseline's own gate — equivalence then compared a crashing baseline against a
  running stripped artifact. The equivalence fail message now carries truncated
  stdout snippets, and a hardrail keeps the fixture eol protection in place.

## [0.6.0] - 2026-12-06

### Added

- **Native binary stripper** (`src/strippers/native.js`): BLA's native shield is
  additive for unsigned ELF/PE/Mach-O binaries — it appends an EOF decoy
  trailer (dep-v0 marker + rustc/Go buildinfo lines + canary block) and/or
  maps a page-aligned `.enclave` PT_LOAD segment (with a matching section)
  while repointing the header tables in place. `strip` now inverts both: the
  trailer is truncated only when the marker sits at/after the structural end
  computed from the format tables and its content verifies; a mapped injection
  is reconstructed by diff-scanning the old ph/sh tables out of the intact
  prefix (BLA's in-place diffs are confined to the repointed PT_PHDR/shstrtab
  entries and four header fields), restoring the original headers and
  truncating the appended segment — unsigned binaries come back byte-identical
  to the clean image. PE slack carrying BLA fingerprints is zeroed;
  unfingerprinted slack is reported, never touched. Signed binaries and
  anything that cannot be proven additive pass through verbatim with an honest
  residual note — BLA zeroed the PE CheckSum in place, and that value is not
  recoverable.

### Changed

- CI matrix trimmed to one Node version (24.x — exercises every version gate
  without skips) across the three OSes; older-Version degrade paths (sqlite
  passthrough, TS-strip skip) are verified locally on Node 20/22 instead.

## [0.5.0] - 2026-12-06

### Added

- **UF2 firmware stripper** (`src/strippers/uf2.js`): BLA's firmware shield is
  purely additive — it appends 512-byte decoy blocks flagged
  `UF2_FLAG_NOT_MAIN_FLASH`/`FILE_CONTAINER` carrying `[BLA-UF2-SHIELD]` and
  preserves the original blocks byte-exact. `strip` now removes exactly the
  decoy blocks (flag + marker conjunction — BLA's own decoy rule, so genuine
  not-main-flash blocks are kept), rebuilds the image byte-for-byte, and bails
  to a verbatim copy with a residual note on malformed, partial, or
  all-decoy images.
- **libpcap capture stripper** (`src/strippers/pcap.js`): BLA appends decoy
  records whose frames carry `[BLA-PCAP-SHIELD]` (HTTP-like + DNS packets) and,
  at `bankrupt` intensity, DNS answer-flood responses (≥1000 answers, no
  marker). `strip` drops every marker-carrying record plus answer-flood frames
  matched by BLA's own structural predicate (Ethernet/IPv4/UDP:53, standard
  DNS response, ≥1000 answers, first answer via compression pointer to the
  question), and rebuilds the capture byte-for-byte — original record framing
  included, both byte orders supported. Damaged/truncated record tables,
  pcapng sections, and all-decoy captures bail verbatim with a residual note.
- **Bun standalone sidecar drop**: BLA leaves bun carriers byte-exact (it never
  appends to EOF-relative archives) and plants a `.bunfs-snapshot` decoy-graph
  sidecar beside them. `strip` now detects and drops that sidecar
  (`file.bunfs-snapshot` path marker) while keeping the untouched binary;
  detect flags the sidecar by path.
- Signature DB: `fmt.uf2-shield-marker`, `fmt.pcap-shield-marker`,
  `fmt.pcap-user-agent` content signatures + `file.bunfs-snapshot` file marker
  (113 signatures total; advisory sync against BLA source reports 0 new / 0
  gone).
- Harness: new `uf2-firmware` and `pcap-capture` fixture families generated
  from genuine BLA hardening (272 decoy UF2 blocks; 160 marker packets + 10
  answer floods); additive-removal checks prove byte-identity of the stripped
  output against the clean fixture plus structural invariants (512-byte block
  tiling; global-header magic + record-table tiling).

### Fixed

- CI: `node --test` with no path argument — Node 22+ rejects directory
  arguments (`Cannot find module '<repo>/test'`), and the no-arg form
  discovers the same 155 tests on Node 20/22/24 across the OS matrix.
- Harness: the sqlite-products equivalence runner now gates on `node:sqlite`
  availability, like the erlang/ts-strip gates — on Node < 22.5 the sqlite
  stripper degrades to report-only passthrough, so equivalence degrades to
  "no runner" instead of failing against a verbatim copy.
- Windows CI: dynamic `import()` of absolute paths (`detect.test.js`,
  `strip.test.js`, `sync-signatures.mjs`) now goes through `pathToFileURL` —
  the ESM loader rejects bare `D:\...` specifiers (`ERR_UNSUPPORTED_ESM_URL_SCHEME`).
  Pre-existing, previously masked because the Windows unit-test step died
  earlier on the directory-argument bug.
- Windows CI: `looksPyc` no longer misclassifies CRLF text files whose first
  line is two characters (`//\r\n` → `2f 2f 0d 0a` matched the old
  bytes-2-3 == `0d 0a` check) as Python bytecode; the pyc header check now
  also requires the 16-byte header and zero flags bytes 5-7. This misrouted
  the CRLF-checked-out PTX fixture to the report-only path on Windows.

### Changed

- hard-rail MATRIX: `firmware-uf2` and `pcap-capture` moved from report-only
  to stripped; `bun-standalone` note corrected (sidecar drop, not a carrier
  rewrite).
- Tests: 155 (was 128) — 18 dedicated UF2/pcap unit tests, fixture
  byte-identity + sidecar-drop integration tests, and loop-derived coverage
  for the 2 new fixture families and 4 new signatures; harness now 100/100
  checks across 20 families; hardrails 43 fast / 46 deep.

## [0.4.0] - 2026-12-05

### Added

- **TypeScript/JSX sources decode like plain JS**: `parseSource` now falls back
  to a lazily-built `acorn-typescript` + `acorn-jsx` parser when plain acorn
  rejects a source — plugin order ts-before-jsx, both factories called,
  `locations: true` (required by acorn-typescript). The plugins are loaded
  through `createRequire` on the CJS acorn build they bind to (mixing the ESM
  and CJS acorn instances breaks every parse). BLA's `encryptStrings` parses
  with TS+JSX plugins in single-file mode, so `.ts`/`.tsx`/`.jsx` files can
  carry string stubs — Phase S now decodes them: annotations, generics,
  `satisfies`, `as` casts, JSX attributes and expression-container call sites,
  legacy decorators, enums. Type-level declarations are never DCE candidates.
  New deps: `acorn-typescript`, `acorn-jsx` (both zero-dependency).
- Harness fixture family `js-ts-stringenc`: genuine BLA `encryptStrings`
  single-file output on a TypeScript app (seed `unbla-tsfix-seed-1`,
  `includeUrls: true`) — URL + hex-token literals encrypted, below-threshold
  label plaintext, TS surface (interface/type/generics/as-cast) preserved
  through the strip; runner executes the tree with node's native type
  stripping (dev harness needs node >= 23.6; unbla itself does not).
- Tests: TS/JSX/decorator/enum decode paths, JSX attribute + expression
  containers, enum DCE-survival, genuine TS fixture (CLI strip + behavioral
  equivalence). 128 tests.

### Changed

- The fallback stripper's residual wording no longer blames TypeScript/JSX —
  those parse now; only Flow, malformed, or exotic syntax reaches the fallback
  (the stub is still named honestly in the residual).

## [0.3.1] - 2026-12-05

### Fixed

- **Honest residuals for unparseable sources.** BLA's `encryptStrings` parses
  with TypeScript + JSX plugins, so `.ts`/`.tsx`/`.jsx` files can carry the
  string-encryption stub (single-file mode). unbla's plain-acorn parser
  cannot parse those, so the fallback stripper runs — it now names the stub
  in the residual instead of staying silent, and `stripHtml` propagates
  inline-script residuals (previously dropped) so the report reaches the CLI
  and MCP output.

### Added

- Three tests: TS fallback residual names the stub, HTML propagates the
  inline-script stub residual, HTML plain-JS inline stub decodes.

## [0.3.0] - 2026-12-05

### Added

- **String-encryption decoding (Phase S)** — unbla now *restores* BLA's
  XOR string encryption instead of leaving it as a residual. BLA's
  `encrypt-strings` emits the complete key material next to the code (the
  encoded table, the keystream itself, and the decoder function with
  seed-derived constants), so decryption is a pure data transformation:
  unbla re-implements BLA's own `entryPadByte` arithmetic, recognizes both
  decoder shapes (inline and temp-for-pad), replaces every decoder call
  site with the original plaintext literal, and excises the
  `_blaS`/`_blaT` stub. No target code is executed. Hardened files come
  back behaving — and reading — like the pre-BLA source.
- Three detection signatures for the string-encryption stub
  (`id.bla-string-stub-pair`, `id.bla-string-stub-s`,
  `id.bla-string-stub-t`) — BLA's own idempotency markers, now visible to
  `unbla detect`.
- `js-stringenc` fixture family: genuine bla-agents 3.8.0 `encryptStrings`
  output (seed `unbla-strfix-seed-1`) covering both decoder variants, a
  deduplicated literal with two call sites, an inline-script HTML stub,
  and below-threshold literals that must stay untouched. Harness verifies
  clean/hardened/stripped behavioral equivalence plus literal restoration.
- `CHANGELOG.md` (this file).
- README: Donations section with a cryptographically verified Monero
  subaddress (mainnet, tag 42).

### Changed

- README: the historical note is replaced by a short manifest —
  information must be free — and a hardrail now enforces that no such
  narrative ships in the docs.
- Packaging: `files` whitelist in package.json — `npm pack` drops from
  ~38 MB (fixtures included) to ~64 kB / 24 files.

### Fixed

- Code-review pass (all findings fixed): invalid regex signatures now
  throw at compile time instead of being silently skipped; `strip` reports
  copy failures in `report.errors` instead of dropping files; each file is
  read once (single buffer to detect + strip); `readHead` reads 16 bytes
  instead of slurping; dead API surface removed (`deep` option,
  `onProgress` hook); MCP server version read from package.json and
  `initialize` echoes the client's `protocolVersion` per spec; directory
  symlinks recorded as skipped instead of leaking as read errors.

## [0.2.0] - 2026-12-05

### Added

- BEAM stripper: decoy IFF chunks (prefix-identified), atom trim + padding
  recompute; verified byte-identical to clean via Erlang.
- EVM, PTX, and plist (Info entitlements) strippers.
- Phase R coupled-decode resolution (`--resolve`, opt-in node:vm sandbox):
  evaluates BLA's seeded decoder chains in a sandbox and restores the
  original literals.
- Recursive pure-expression DCE (Object.freeze / typed arrays / pure data
  methods), carrier-IIFE escape hatch, confinement pass no longer seeded by
  removed statements.
- ASAR stripper: BLA-injected decoy bridge drop (path + export surface
  fingerprint), resolve pass-through.
- MCP server (`unbla-mcp`): detect/strip tools over stdio.
- `--resolve` CLI flag.
- License: CC0-1.0 (maximum permissive).

## [0.1.0] - 2026-12-05

### Added

- Initial release: detect + strip BLA anti-RE protection.
- Detector: data-driven signature DB (74 signatures), content sniffing for
  JS/TS/HTML/Python/pyc/SQLite/WASM/ASAR/GGUF/safetensors/ELF/PE/Mach-O/DEX/
  BEAM/EVM/PTX/UF2/pcap; verdicts clean/suspected/likely/confirmed; exit 2
  on detection (CI gate).
- Strippers (reversible additive layers only, honest residual reports):
  JS/HTML deception-wiring removal → reachability DCE → comment/sourcemap
  strip; Python decoy blocks; SQLite honey tables/trap columns; WASM custom
  sections; sourcemap honey sourceRoots; safetensors/GGUF decoy metadata;
  ASAR repack; compiled binaries report-only (copy-through).
- Harness: fully automated fixture generation from a BLA checkout and a
  detect → strip → functional-equivalence matrix with give-up/blocker proof.

[Unreleased]: https://github.com/rottingcorpse/unbla/compare/v0.16.1...HEAD
[0.16.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.16.1
[0.16.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.16.0
[0.15.6]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.6
[0.15.5]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.5
[0.15.4]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.4
[0.15.3]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.3
[0.15.2]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.2
[0.15.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.1
[0.15.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.15.0
[0.14.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.14.0
[0.13.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.13.0
[0.12.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.12.1
[0.12.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.12.0
[0.11.2]: https://github.com/rottingcorpse/unbla/releases/tag/v0.11.2
[0.11.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.11.1
[0.11.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.11.0
[0.10.2]: https://github.com/rottingcorpse/unbla/releases/tag/v0.10.2
[0.10.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.10.1
[0.10.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.10.0
[0.9.4]: https://github.com/rottingcorpse/unbla/releases/tag/v0.9.4
[0.9.3]: https://github.com/rottingcorpse/unbla/releases/tag/v0.9.3
[0.9.2]: https://github.com/rottingcorpse/unbla/releases/tag/v0.9.2
[0.9.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.9.1
[0.9.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.9.0
[0.8.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.8.1
[0.8.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.8.0
[0.7.7]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.7
[0.7.6]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.6
[0.7.5]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.5
[0.7.4]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.4
[0.7.3]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.3
[0.7.2]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.2
[0.7.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.1
[0.7.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.7.0
[0.6.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.6.0
[0.5.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.5.0
[0.4.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.4.0
[0.3.1]: https://github.com/rottingcorpse/unbla/releases/tag/v0.3.1
[0.3.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.3.0
[0.2.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.2.0
[0.1.0]: https://github.com/rottingcorpse/unbla/releases/tag/v0.1.0