# BLA update task list

Generated: 2026-12-06T09:32:31.753Z
- latest bla-agents: **3.8.0**
- unbla validated for: **3.8.0**
- behind: **no**
- marker drift: 0 new / 0 gone
- format drift: none

## Tasks

### [P2] bump-validated-for

After updating signatures/strippers, set VALIDATED_FOR.blaVersion in src/signatures.js to the re-validated BLA version (3.8.0).

File: `src/signatures.js`

### [P1] re-run-verification

Full verification gate must pass before committing any BLA update.

Commands:

- ` npm test`
- ` npm run harness`
- ` npm run hardrails`
