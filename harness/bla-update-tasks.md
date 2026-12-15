# BLA update task list

Generated: 2026-12-15T16:22:27.463Z
- latest bla-agents: **3.10.11**
- unbla validated for: **3.10.11**
- behind: **no**
- marker drift: 0 new / 0 gone
- format drift: none
- format changes since 3.10.11: none

## Tasks

### [P2] bump-validated-for

After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (3.10.11).

File: `src/signatures.js`

### [P1] re-run-verification

Full verification gate must pass before committing any BLA update.

Commands:

- ` npm test`
- ` npm run harness`
- ` npm run roundtrip`
- ` npm run hardrails -- --deep`
