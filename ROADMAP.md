# unbla — Roadmap

Move every format from report-only to recovered. Never fake a result, never corrupt a working artifact.

## Tier 1 — Additive protection (append-only)

BLA appends decoys; original bytes stay intact. Remove the appendage.

- [x] UF2 decoy blocks — v0.5.0
- [x] pcap decoy packets — v0.5.0
- [x] bun `.bunfs-snapshot` sidecar — v0.5.0
- [x] Native ELF/PE/Mach-O — v0.6.0: drop the appended `.enclave` segment/section or EOF trailer, rebuild headers. Unsigned only; signed binaries stay report-only (BLA preserves them, re-signing needs a key).

## Tier 2 — Additive, needs container rewrite

- [ ] JVM: strip appended CP entries + class attributes
- [ ] PYC: remove spliced decoy `co_consts` entries
- [ ] DEX: remove appended sidecar strings + trailer
- [ ] R8 mapping: remove decoy lines

## Tier 3 — Enforcement disabling (not byte recovery)

Neutralize gates so artifacts run. No re-signing, no seed brute force.

- [x] Self-seal parity — v0.7.0: flip BLA's integrity-gate comparisons (sidecar-entanglement preamble + self-seal measure helpers); challenge-v9 sealed → recovered
- [x] Manifest ed25519 verify call-path — v0.7.1: verify is tooling-only (no runtime gate in artifacts); fixed the real defect it uncovered: `<artifact>.bla-manifest.json` escaped sidecar-drop + detection
- [ ] Sidecar entanglement fail-closed
- [ ] Electron fuses

## Tier 4 — Keyless cryptanalysis

- [ ] WASM XOR-mask sidecar unmask (only where the mask/masked split is present)

## Not recoverable (report honestly)

- Register-machine obfuscation — needs the BLA seed
- WASM export renaming — names lost without the rename map
- Signed binaries — signature invalidation, no key
- Root-seed brute force — standing non-goal
- .NET IL weave — unverified; re-examine if proven append-only

## Rules

- Order: Tier 1 → Tier 3 → Tier 2 → Tier 4.
- Each step lands as: stripper → genuine BLA fixture → harness equivalence check → hard-rail MATRIX bump → CHANGELOG. Nothing is "recovered" until the harness proves it.
