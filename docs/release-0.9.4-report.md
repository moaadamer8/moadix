# 0.9.4: pins (increment 4)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 4, ruled 2026-12-04, and the operator's second ruling the same day, given while this was being built:
- the helper's proposal for a product pin is applied by the agent's own commit, and the gate checks the commit matches it;
- the stale-pin preflight is built now;
- bundled-library detection (MF-78) stays direction.

The same ruling confirmed critic exception (b) from 0.9.3 (recorded in design §11.1) and decided Amendment 4 proposal 9 for increment 5. task-tracker MF-81 and MF-82.

**Why:** task-tracker lost runs to a pinned Alpine package the branch had dropped. The build failed late, after the long steps, and a cached layer could hide it (MF-81, MF-82). Its scans also ran against a vulnerability database of unknown age.

## What was decided while building

- **Where the age limit applies.** check-trivy is the scanner with a local database. Its date (`db/metadata.json` `UpdatedAt`) is read right after the database download. check-osv queries osv.dev live, so its database is as of the query, and the evidence says so. The limit follows the ruling: 3 days in phase 9 and at release, 7 elsewhere (`toolrun.db_age_limit`). Today check-trivy runs only in phase 9.
- **Too old fails, no date is UNKNOWN.** A database past the limit is a FAIL naming its age and the limit. A missing or unreadable date is UNKNOWN, never fresh.
- **When the preflight runs.** In the validator worker, before any validator, when the phase has a validator that builds an image (an executing gate, or check-trivy). A stale pin replaces the run's result with one failing row, `preflight-pins`, and nothing else runs. request-review starts the same worker, so it is covered too.
- **Where the index comes from.**
  - Only https, and only the hosts the build proxy already allows: `confined.OS_PACKAGE_HOSTS` (dl-cdn.alpinelinux.org, deb.debian.org, security.debian.org).
  - Alpine reads main and community. Debian reads security, updates and main.
  - The architecture is the host's, which is what the engine builds for.
  - Indexes are cached per user for six hours.
- **The branch.** It comes from the stage's FROM tag: `alpine:3.20`, `*-alpine3.20`, or a Debian codename. A tag such as `node:24-slim` does not say, so the stage can carry `# moadix-os: debian bookworm`. A stage whose branch is unknown is noted, never failed. So is an index the gate cannot fetch. The build stays the final check, and a network outage never blocks a run.
- **The helper's proposal.**
  - `.sdlc-proposals/pins.yaml` covers OS packages (the index's current version), exact npm versions (the newest release at least 14 days old, as `managed/propose_pins.py` does for gate tools) and FROM digests (the registry's digest for the tag today), each with its basis.
  - ADOPT ignores the file.
  - The preflight checks that a pin the proposal names is at its current or proposed version at HEAD, so "apply it as written" is enforced on the commit.
  - Gate tool pins stay with `managed/propose_pins.py`, as a report for a MOADIX release.
- **The helper is the agent's tool.** It runs with the agent's own network, so its npm and registry lookups are not a new gate egress path. The gate's own new network use is the preflight's index fetch, from the three allowlisted hosts.

## The fixes

**1. The vulnerability database age limit** (`gate/v1/toolrun.py` `DB_MAX_AGE_DAYS`, `db_age_limit`, `db_age`; `gate/v1/check_scanners.py`). check-trivy fails past the limit and is UNKNOWN with no date. The trivy and osv evidence records `vulnerability_db`, and the notes name it.

**2. The stale-pin preflight** (`gate/pins.py` `preflight`; `gate/validate.py` `pin_preflight`; `gate/confined.py` `os_package_problems(..., pins)`, which now also returns every exact pin it reads).

**3. The pin helper and its check** (`gate/pins.py` `propose`, `proposal_problems`; `gate/adopt.py` `PINS`).

**4. The agent's guide** (`commands/coverage.md`):
- the preflight, and the `moadix-os` line;
- `--no-cache` before evidence (MF-82);
- the helper, applied by commit and never adopted;
- the database age limit.

**5. A private cache for fake tools.** A fixture gate's per-user tool cache can be redirected with `MOADIX_FIXTURE_CACHE`, which an installed gate ignores. The suites whose fake trivy writes database metadata (rel082, rel083, rel094) use their own, so the real trivy's shared fixture cache is never touched.

## Tests

**`tests/rel094`, new, 34 checks.** The control compares with 0.9.3 (`c9e4672`). Groups:
- **age (14):**
  - the limits by phase;
  - both boundaries in phase 9 and phase 8;
  - three undated or unreadable dates UNKNOWN;
  - check-trivy with a 1-day-old database (passes, named in the notes, recorded in the evidence), a 4-day-old one (fails) and an undated one (UNKNOWN);
  - check-osv's live note;
  - the control.
- **preflight (8):**
  - superseded, present, Debian across the security index, and withdrawn;
  - an unknown branch noted, then checked with a `moadix-os` line;
  - an unreadable index noted;
  - the worker stopping a phase 9 run before check-trivy, with REVIEW naming `preflight-pins`.
- **helper (7):**
  - the apk proposal with its basis;
  - the npm proposal at a release at least 14 days old;
  - nothing changed but the proposal;
  - ADOPT ignoring it;
  - not yet applied (fine), applied as written (fine), and a version the proposal does not name (fails).
- **docs (4)** and **guard (1).**

Every index is a fixture (`MOADIX_FIXTURE_INDEX`); the suite never touches the network.

**Regression (in this session), all passing.** rel093 24, rel092 48, rel090 65, rel091 71, mainguard 281, gate2 300, verifiers 97, release 9, skills 43, rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped), rel082 58, rel083 35, rel084 44, inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151, inc8 72. check-static and check-hardcoded-state are clean.

**Terminal-only.**
- `tests/rel094/run.py`.
- `tests/tools/run.py`, with the real trivy: its freshly downloaded database must pass the age limit.
- `gate/pins.py check <product>`, read-only, which fetches a real index.
- `tests/corpus/run.py` and `tests/install/dryrun.py`, as before.

## Limits and what is left

- **MF-78, bundled-library detection, is not built** (direction, by ruling).
- **The real index fetch, the npm registry lookup and the image digest lookup are not tested in-session.** The suite reads fixture indexes. The Terminal step runs the real fetch.
- **Debian versions are compared as strings.** A pin resolves when the exact version string is in an index. The helper proposes the version from the newest source (security, then updates, then main) and does not order Debian versions itself.
- **The branch is read from the tag or a `moadix-os` line.** A wrong line makes the preflight check the wrong index. The build itself still fails on a missing pin, so a wrong line costs a late failure, not a bad image.
- **The age limit's 7-day default** applies only when a scanner with a local database runs outside phase 9 and release; today none does.
