# AGENTS.md — unbla

Guidance for coding agents working in this repository. Humans: `README.md` is
the front door.

## What this is

`unbla` detects and neutralizes the anti-reverse-engineering protection ("BLA")
that the `bla-agents` project grafts onto artifacts (JS, Python, WASM, ASAR,
BEAM, EVM, PTX, plists, SQLite, GGUF, UF2, pcap, native binaries, .NET).
Security-research CLI, CC0-1.0, distributed by git only — there is no npm
publish step; installs are `git clone`.

## Ground rules

- **Ground everything in real BLA output.** Signatures, fixtures and claims
  are validated against real `bla harden` runs, never guessed. The BLA source
  checkout lives at `../bla-src` (npm package `bla-agents`); CI checks it out
  fresh for the advisory signature-sync job.
- **Fixtures are generated, not hand-edited.**
  `node harness/gen-fixtures.mjs` regenerates `harness/fixtures/` (clean +
  hardened pairs per family) from a built BLA (`../bla-src/dist/cli.js`).
  Binary fixtures are `-text` in `.gitattributes` — never let an editor
  renormalize them.
- **Honesty over completeness.** Layers that cannot be undone statically are
  reported as `residual` or `sealed` in the strip report — never faked, never
  silently dropped. Enforcing disabling (integrity-gate parity) is allowed and
  must be labelled as such.
- **Strippers verify self-contained.** Clean fixtures exist only as experiment
  oracles (tests/harness). Real users run unbla on a hardened artifact and have
  no original to compare against, so a successful strip must be provable from
  the hardened artifact alone: structurally recognize the injected layers,
  remove them, then validate the result against the format's own invariants
  (valid container, no decoy traits left, original content preserved). Never
  use a clean baseline as the criterion for a successful strip — for every
  format, on every BLA update.

## Verification gates

All must pass before committing anything:

```sh
npm test                    # unit tests
npm run harness             # per-family detect → strip → functional equivalence
npm run hardrails           # structural completeness gate (release ritual included)
node harness/hardrails.mjs --deep   # hardrails + test + harness + track-bla + roundtrip
```

**Never skip `--deep` after any change to unbla** — not just before releasing.
Invoke it as `node harness/hardrails.mjs --deep` (npm swallows the `--deep`
flag); it re-runs the full stack itself, so a single deep run is the complete
gate. Deep runs take several minutes; do not parallelise them with other heavy
gates.

## BLA update cycle

When BLA ships new versions or merged PRs change its behaviour:

1. `npm run track-bla` — compares the registry version and the marker/format
   surface against `VALIDATED_FOR` in `src/signatures.js`; writes the task
   list to `harness/bla-update-tasks.{json,md}`. Exit 1 = action required.
2. Update the checkout: `git -C ../bla-src pull && npm ci && npm run build`.
3. `node harness/sync-signatures.mjs --bla-src ../bla-src` — review NEW/GONE
   markers; add signatures for genuinely new protection markers (review each:
   decoy names, carrier markers, honey tables).
4. `npm run roundtrip` — protect→unprotect on our own freshly authored
   originals for every format. Pay special attention to the formats `track-bla`
   lists as changed since the last validated version; any output that differs
   from our original must be either fully recovered or honestly reported as a
   residual (and additive layers must come back byte-exact).
5. Regenerate fixtures, re-run all gates, then set
   `VALIDATED_FOR.blaVersion` in `src/signatures.js` to the re-validated
   version. Behaviour drift that needs no code change still gets pinned with
   tests ground-truthed against a real BLA run.

## Standard release cycle

A release is a version bump + CHANGELOG entry + annotated tag. Never skip the
tag: hardrails rail `[8]` fails any published version that lacks one.

1. Gates green: `npm test`, `npm run harness`, `npm run roundtrip`, `npm run hardrails --deep`.
2. Bump `package.json` → `version` (semver `X.Y.Z`).
3. `CHANGELOG.md`: move the `[Unreleased]` bullets into a
   `## [X.Y.Z] - YYYY-MM-DD` section; add that section's link ref to the
   bottom block; repoint `[Unreleased]` at the new tag. Keep a Changelog
   format — the link-ref block has to stay complete or versions render as
   bare text.
4. `README.md`: update if any fact changed — test/family counts in the
   Verification block, the recovery matrix, behaviour changes users see.
5. Commit in the repo's style (`vX.Y.Z: <summary>` for the bump; separate
   commits for harness/docs follow-ups), then push `master`.
6. Cut an **annotated** tag on the release commit and push it:
   `git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`.
7. Re-run `npm run hardrails` — the release-ritual rail must report
   "vX.Y.Z is tagged (annotated) and published".
