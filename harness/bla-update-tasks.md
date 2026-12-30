# BLA update task list

Generated: 2026-12-30T11:27:06.343Z
- latest bla-agents: **3.15.2**
- unbla validated for: **3.15.2**
- behind: **no**
- marker drift: 0 new / 0 gone
- format drift: none
- format coverage: all 28 BLA formats mapped
- marker sweep: clean (139 unknown, all reviewed)
- format changes since 3.15.2: none

## Tasks

### [P2] bump-validated-for

After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (3.15.2).

File: `src/signatures.js`

### [P1] re-run-verification

Full verification gate must pass before committing any BLA update.

Commands:

- ` npm test`
- ` npm run harness`
- ` npm run roundtrip`
- ` npm run hardrails -- --deep`
