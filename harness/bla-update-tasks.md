# BLA update task list

Generated: 2026-12-21T15:14:55.160Z
- latest bla-agents: **3.10.18**
- unbla validated for: **3.10.18**
- behind: **no**
- marker drift: 0 new / 0 gone
- format drift: none
- format coverage: all 28 BLA formats mapped
- marker sweep: clean (141 unknown, all reviewed)
- format changes since 3.10.18: none

## Tasks

### [P2] bump-validated-for

After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (3.10.18).

File: `src/signatures.js`

### [P1] re-run-verification

Full verification gate must pass before committing any BLA update.

Commands:

- ` npm test`
- ` npm run harness`
- ` npm run roundtrip`
- ` npm run hardrails -- --deep`
