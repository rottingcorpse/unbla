# BLA update task list

Generated: 2026-12-05T19:08:19.056Z
- latest bla-agents: **3.8.0**
- unbla validated for: **3.8.0**
- behind: **no**
- marker drift: 0 new / 0 gone
- format drift: android-dex-xref, android-manifest, android-r8, apple-plist, archive, bun-standalone, dex-layout, dotnet-managed, electron-fuses, erlang-beam, evm-bytecode, firmware-uf2, gguf-layout, go-flutter-exhaustion, gpu-ptx, headers, honey-sourcemap-shape, jvm-bytecode, mobile-game, native, pcap-capture, python-ast-weave, python-pyc-weave

## Tasks

### [P1] cover-new-formats

BLA ships format shields unbla does not know yet. Add dispatch + stripper (or an explicit binary report-only entry) and extend the hardrails format matrix.

Formats:

- `android-dex-xref`
- `android-manifest`
- `android-r8`
- `apple-plist`
- `archive`
- `bun-standalone`
- `dex-layout`
- `dotnet-managed`
- `electron-fuses`
- `erlang-beam`
- `evm-bytecode`
- `firmware-uf2`
- `gguf-layout`
- `go-flutter-exhaustion`
- `gpu-ptx`
- `headers`
- `honey-sourcemap-shape`
- `jvm-bytecode`
- `mobile-game`
- `native`
- `pcap-capture`
- `python-ast-weave`
- `python-pyc-weave`

### [P2] bump-validated-for

After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (3.8.0).

File: `src/signatures.js`

### [P1] re-run-verification

Full verification gate must pass before committing any BLA update.

Commands:

- ` npm test`
- ` npm run harness`
- ` npm run hardrails`
