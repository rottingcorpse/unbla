# unbla — Recovery Roadmap

Goal: invert the [recovery matrix](README.md#recovery-matrix). Move every format
unbla can honestly strip from **report-only** to **recovered**, without ever
faking a result, corrupting a working artifact, or guessing.

**Information must be free.** What BLA seals, unbla opens — as far as it can be
opened honestly.

## The dividing line: additive vs. transformative

Verified against BLA's own source (`bla-src/src/shields/formats/*`), BLA's
protections split into two kinds:

- **Additive** — BLA *appends* decoy structures (extra sections, trailer bytes,
  decoy entries, spliced constants) and **preserves the original bytes**. BLA's
  own engineering red line says it never decodes/re-encodes the customer's
  objects. These are **invertible**: remove the appendage, the original is back.
- **Transformative** — BLA *rewrites or destroys* original content, or binds it
  to a seed/key that is not recoverable statically. These are **not invertible**;
  unbla reports them as residual and never fakes a recovery.

The key finding this roadmap is built on: **most of today's report-only rows are
additive.** unbla's current report-only stance on them is more conservative than
BLA's actual behavior requires. The hard-rail notes ("JVM transformations are not
reversible", "compiled PYC weave is transformative") are stale relative to what
the BLA code does.

Every inversion below is gated by the existing harness: a format only moves to
`stripped` when it ships a real stripper **and** passes detect → strip →
equivalence (stripped output behaves identically to the clean source) →
additive-removal, with the hard-rail `MATRIX` status updated to match. No format
is ever marked recovered on inspection alone.

---

## Tier 1 — Additive inversion, high confidence

BLA appends identifiable decoy structures; original bytes untouched. Removal is
mechanical; the risk is low and the equivalence gate is strict.

| Format | BLA does | Inversion |
| --- | --- | --- |
| **Native ELF/PE/Mach-O** (unsigned) | appends a mapped `PF_R\|PF_X` `PT_LOAD` + `.enclave` `SHT_PROGBITS` decoy segment/section, or rides an EOF trailer; original code never references it (the "adr/RTTI/dispatch" strings live *inside* the decoy to fool RE tools) | drop the appended segment/section/trailer; rebuild section + program header tables; verify the binary still executes |
| **UF2** | appends 512-byte comment blocks flagged `UF2_FLAG_NOT_MAIN_FLASH` carrying `[BLA-UF2-SHIELD]` | remove flag-not-main-flash decoy blocks by marker |
| **pcap** (classic libpcap) | appends decoy Ethernet packets (HTTP-like + DNS carrying BLA markers; bankrupt intensity adds ≥1000-answer DNS response floods) to the capture | remove marker-carrying records + answer-flood frames matched by BLA's own structural predicate; originals byte-exact; pcapng copied verbatim (BLA doesn't touch it) |
| **bun-standalone** | leaves the carrier binary byte-exact (EOF-relative archives are never appended to) and plants a `.bunfs-snapshot` decoy-graph sidecar beside it | drop the sidecar; the binary needs no work |

**Exclusion (stays report-only):** *signed* natives — Mach-O with
`LC_CODE_SIGNATURE`, PE with Authenticode. BLA itself detects these as
`NativeEofAppendHazard`. Removing an appended layer would invalidate the
signature, and re-signing needs a key we don't have. Report, don't touch.

**Verification gate:** execute the stripped binary/container and diff against the
clean fixture (the harness already runs `native-elf` this way); plus a structural
check that the section/program tables are well-formed and no BLA marker remains.

## Tier 2 — Additive, needs a structural rewrite + equivalence proof

Also additive in BLA's source, but removal requires rebuilding a container
structure, so each needs a careful rewriter and a byte-level equivalence proof
before it earns a `stripped` status.

| Format | BLA does | Inversion |
| --- | --- | --- |
| **JVM class** | appends `CONSTANT_Utf8` entries + class-attribute framing past EOF; adds custom attributes ("structural" mode); original constant pool + code untouched | strip the added attributes + appended CP entries; keep original CP/code byte-identical |
| **PYC** | splices decoy `TYPE_CODE` entries into `co_consts` pools — "additions only", originals written back byte-for-byte | remove the spliced decoy code objects from `co_consts`; re-marshal |
| **DEX** | appends unreferenced sidecar strings (sort last) + a separable trailer; keeps existing string indices stable | remove appended sidecar strings + trailer; skip header-only stubs (not structurally rewritable) |
| **android-r8 mapping** | R8 mapping decoys are additive text | remove decoy mapping lines |

**Verification gate:** re-parse the rewritten container (JVM/PYC/DEX) and confirm
the original structures are byte-identical to the clean fixture and only the BLA
additions are gone; where a runtime exists, execute and diff behavior.

## Tier 3 — Enforcement disabling (not byte recovery)

Some artifacts aren't "damaged" — they're *gated*: a runtime check fails closed if
something was modified or a sidecar is missing. The win here is to **neutralize
the gate** so the artifact runs, rather than to restore destroyed bytes. This is
the same lever Phase S pulls for string encryption.

| Target | Gate | Neutralization |
| --- | --- | --- |
| **Self-seal** (challenge-v9 today) | SHA-256 digest bound to an opaque-predicate seed; any modification flips parity → guards fail | patch the digest/parity comparison in the emitted preamble so the guard no longer fails closed |
| **Manifest signature** | embedded ed25519 `signature` + `verifyManifestSignature` call paths | disable the verification call path (we cannot re-sign — ed25519 is unforgeable — so disabling enforcement is the only honest move) |
| **Sidecar entanglement** (PYC/DEX/JS) | entry fail-closes if sibling sidecars are absent | disable the fail-closed binding |
| **Electron fuses** | fuse bytes flipped to DISABLED | flip back (niche; only meaningful with runtime control) |

This tier flips **challenge-v9 from `sealed` to recovered** — the headline win.
It must stay honest: if a gate can't be safely neutralized, it remains `sealed`.

## Tier 4 — Keyless cryptanalysis (BLA's own red team confirms it)

BLA's lints document reversible cases that need **no key**:

- **WASM XOR-mask sidecar** — entitlement packs stored as `masked_blob ||
  plaintext_mask` in a data section can be XOR-unmasked with no key and no export
  call (BLA's `wasm-xor-mask-sidecar-lint` says bankrupt export rename "does not
  help" against this). Static unmask + invertible expected-state compare recovers
  the payload.

Only pursued where BLA's source shows the mask/masked split is actually present.

---

## Honest dead ends (stay report-only, documented)

These are **not** on the roadmap. Reporting them honestly is the correct
behavior, not a gap to paper over:

- **Register-machine obfuscation (JS/other)** — transformative; inverting needs
  the BLA seed. No static inversion.
- **WASM export renaming** — original names live only in BLA's rename map; without
  that metadata the names are lost. (If a rename-map sidecar ever ships beside the
  module, names become recoverable — metadata-only, worth a look then.)
- **Signed-binary layer removal** — breaks code signature / Authenticode;
  re-signing needs a key.
- **Root-seed brute force** — a standing non-goal. The strategy is always
  *disable enforcement / extract embedded key material*, never *break the crypto*.
- **.NET IL weave** (`dotnet-managed`) — marked transformative; not yet verified
  as additive. Re-examine only if evidence shows it's append-only.

## Sequencing

1. **Tier 1** — biggest win, clearest path (native unsigned, UF2, pcap, bun).
2. **Tier 3** — flips the sealed fixture; reuses existing enforcement-disable machinery.
3. **Tier 2** — JVM / PYC / DEX rewriters (more effort, strict equivalence gates).
4. **Tier 4** — WASM keyless unmask, only where BLA's source confirms the split.

Each step lands as: stripper module → fixture (clean/hardened pair, genuine BLA
output) → harness runner + equivalence check → hard-rail `MATRIX` status bump →
CHANGELOG entry. Nothing is declared recovered until the harness proves it.

---

## Progress tracker

Work log — updated as each step lands. `[x]` = stripper + genuine fixture +
harness equivalence + hard-rail MATRIX bump + tests, all green.

### Tier 1 — additive inversion
- [x] UF2 decoy blocks (`firmware-uf2`) — done v0.5.0: `src/strippers/uf2.js`, marker+flag conjunction (BLA's own decoy rule), byte-identical recovery proven on a genuine fixture
- [x] pcap decoy packets (`pcap-capture`) — done v0.5.0: `src/strippers/pcap.js`, marker records + BLA's answer-flood predicate, byte-identical recovery proven; pcapng/damaged → verbatim
- [x] bun decoy sidecar (`bun-standalone`) — done v0.5.0: BLA never appends to bun binaries (red-line); fix is dropping the `.bunfs-snapshot` sidecar (`file.bunfs-snapshot` marker + `SIDECAR_PATH_RE`)
- [ ] native ELF/PE/Mach-O `.enclave` segment/trailer (unsigned only)

### Tier 2 — structural rewrites
- [ ] JVM appended CP/attributes (`jvm-bytecode`)
- [ ] PYC spliced `co_consts` (`python-pyc-weave`)
- [ ] DEX appended sidecar strings + trailer (`dex-layout`)
- [ ] R8 mapping decoys (`android-r8`)

### Tier 3 — enforcement disabling
- [ ] self-seal parity neutralization (flips challenge-v9 sealed → recovered)
- [ ] manifest signature verify call-path disable
- [ ] sidecar entanglement fail-closed disable

### Tier 4 — keyless cryptanalysis
- [ ] WASM XOR-mask sidecar unmask