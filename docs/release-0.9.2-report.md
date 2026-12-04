# 0.9.2: the fix lane (increment 2)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 2; Amendment 4 proposal 8 (a) and (b), whose open questions were ruled on 2026-12-04 as recommended; task-tracker MF-42, MF-43, MF-44, MF-73 and MF-75. **Why:** in task-tracker, most of the 11 `REOPEN 7` and 3 `REOPEN 8` (each with its own `APPROVE 7` or `PROCEED-PAST 8`) were a later phase finding a defect in phase 7's code and being unable to fix it.

Nothing changes in a product until a lane phase is current and the agent commits outside the phase's own paths.

## What was decided while building

- **What a lane commit is.** A commit in the phase's range that changes a path the current phase does not own, for example phase 7's code in phase 8, or the tests in phase 9. The gate's own state (`.sdlc/`, `.sdlc-proposals/`) never counts. A phase 8 commit that changes only `tests/**` is not a lane commit, because phase 8 owns the tests.
- **Where the check happens.** The hook lets a lane phase write phase 7's code paths and the tests (`pathmap.LANE_GLOBS`). The trailer, the limits and the proof are judged on the commit, by a validator (`check-lane-<phase>`), and not at write time: the hook cannot know what a write will be committed with. A lane commit that fails holds its phase. There is no way past it except a fix commit or `REOPEN 7`.
- **What "names a register entry" means.** The commit message carries `Fix-Lane: <entry>`, and at that commit the phase's documents define the entry as a heading (`### DEF-1 ...`) or a table row (`| SF-2 | ...`):
  - phases 8 and 10: DEF-n, in phase 8's documents or the phase's own;
  - phase 9: SF-n, SEC-n or a CVE, in phase 9's.

  Whether the entry describes the defect is the gap critic's to judge.
- **How the proof runs.** It uses the existing confined `tests` gate (`product-tools.yaml tests.command`). `run_gate` now takes the tree to export.
  - The parent run uses a tree the gate builds in a temporary index: the parent with the commit's test files. Nothing in the work tree changes.
  - The tests must fail there and pass at the commit.
  - Each decided proof is cached by commit in `.sdlc/cache/lane/`.
- **A pin's proof.** A pin is a dependency override, a lockfile change or a Dockerfile pin, and the commit carries `Fix-Lane-Check: <validator>`. The gate now keeps a check history (`.sdlc/cache/check-history.jsonl`, each validator's result on each clean commit, written by the worker). The named check must have failed on an ancestor and pass on the commit or a descendant.
  - No earlier FAIL: the check fails, and the result is not cached, because the history may still gain one.
  - An earlier FAIL but no PASS yet: UNKNOWN, waiting for the next run.
- **The ledger line.** The ruling said "a signed FIX-LANE line". Since 0.9.0 (R10), a gate action goes to the journal and the operator's next code signs it. So `FIX-LANE <phase>` is a gate action like AUTO-CLOSE. Its payload records:
  - the commit, the entry and where the entry is defined;
  - the kind (test or check);
  - the tests, the file and line counts, and the proof.

  `auto.advance` writes it only from a cached proof, so the Stop hook never starts a test run.
- **"Phase 7's exec checks re-run on the commit."** When the phase has a lane commit, check-lane runs phase 7's tsc, eslint, knip and dependency-cruiser again at HEAD. Each runs as phase 7's COVERAGE.md decided it, so an N/A there is N/A here. This is one validator rather than one registry entry per check and phase, and it runs nothing when there is no lane commit.
- **Reviewers.** The code reviewer and TypeScript reviewer roles carry `lane: true`. In a lane phase, `verify.scheduled` schedules them, for that phase, on the files the lane commits changed, but only when there are some. Their evidence is checked by the phase's existing `check-verifiers-<phase>`.
- **Auth, payment and tenancy.** These are recognised by path (auth, login, session, password, credential, oauth, token, payment, billing, checkout, invoice, stripe, refund, payout, tenant). The operator's `WAIVE FIX-LANE-<commit, at least 7 hex digits> reason=... <code>` lets that one commit through.

## The fixes

**1. The lane's writes** (`gate/pathmap.py` `IMPL`, `LANE`, `LANE_GLOBS`, `classify`).
- In 8, 9, 10a, 10b and 10c, a path whose owners are all earlier phases, and which `LANE_GLOBS` covers, is allowed as class `fix-lane`. The hook's reason says what the commit needs.
- `LANE_GLOBS` holds phase 7's non-document globs plus `ui-tests/**`, `pytest.ini` and `stryker.config.json`.
- Phase 7's documents stay frozen, and phase 11 and later have no lane.
- **MF-73:** phase 9 may write the tests its findings need.

**2. The commit's shape** (`gate/lane.py` `judge`). A lane commit is refused when:
- it has no trailer;
- the entry has the wrong form, or is not defined at the commit;
- it carries only tests, or no test (and is not a pin with its check);
- it changes more than 10 files or 300 lines;
- package.json changes outside `devDependencies` and `overrides` (MF-44: no runtime dependency);
- it touches an auth, payment or tenancy path without the commit's WAIVE.

**3. The proof** (`gate/lane.py` `prove`; `gate/v1/check_lane.py`; registry `check-lane-8`, `-9`, `-10a`, `-10b`, `-10c`, timeout 3600 s). The result is OK, FAIL or UNKNOWN for each lane commit. An UNKNOWN is never a pass: the run could not happen, or the history is waiting.

**4. FIX-LANE** (`gate/auto.py` `fix_lane`; `gate/state.py` replay, `_fix_lane`). The action is written once for each proven commit and countersigned by the next code. STATUS lists it until then.

**5. The reviewers on the lane** (`gate/verify.py` `scheduled`; `gate/config/verifiers.yaml` `lane: true`).

**6. The check history** (`gate/validate.py`; `gate/lane.py` `record_history`). After a clean-tree run, each validator's pass or fail is recorded with the commit.

**7. Small fixes.**
- **MF-43:** `stryker.config.json` is in phase 8's map.
- **MF-75** (`gate/bashcls.py` `_restores_committed`): `git restore <paths>` with no other source, and `git checkout [HEAD] -- <paths>`, put back committed content and are no longer treated as writes. `--source`, `-s`, `--patch` and a checkout from another commit still are.

**8. The agent's guide** (`commands/coverage.md`, generated) explains the lane: record the entry first, one defect per commit with its test and trailer, the limits and the WAIVE, what check-lane runs, and that a larger change is `REOPEN 7`.

## Tests

**`tests/rel092`, new, 48 checks.** The control compares with 0.9.1 plus the GF-1 note (`6f6c3dd`). Groups:
- **write (13):**
  - phase 7's code, package.json and stryker.config.json writable in phase 8;
  - phase 7's documents frozen;
  - the `fix-lane` class;
  - phase 9's tests;
  - five MF-75 cases (three restores allowed, two from another commit refused);
  - phase 11 has no lane;
  - the control.
- **judge (12):**
  - eight refusals: no trailer, wrong form, entry not defined, only tests, no test, over the limits, a runtime dependency, auth without WAIVE;
  - a waived auth commit accepted;
  - a devDependencies change accepted;
  - a Dockerfile pin with its check;
  - a phase 9 SF-n entry.
- **proof (10):**
  - fails-then-passes is OK, and cached;
  - phase 7's four exec checks re-run on the lane;
  - no lane commit runs nothing;
  - a test that passes on the parent fails the check;
  - a pin with no earlier FAIL fails, uncached;
  - with an earlier FAIL it is UNKNOWN until its PASS, then OK;
  - check-lane is in every lane phase.
- **record (3):** a FIX-LANE 8 action with its entry, recorded once, shown in STATUS.
- **review (3):** no lane, no code reviewer in phase 8; with one, the code reviewer on the lane's files, and the TypeScript reviewer on its code files.
- **weak (1):** a lane commit that drops an assertion is flagged.
- **docs (5)** and **guard (1):** no test touched a real product, keychain or ~/.claude.

All of them use the engine double, which now also takes a product tree's own canned test outputs (`.double-tests/`), so the parent run and the commit run can differ as they do on an engine.

**Regression (in this session), all passing.**
- rel090 65, rel091 71;
- gate2 300 (one more check: the phase 11 case), with check-static clean and check-hardcoded-state clean;
- verifiers 97, release 9, skills 43, mainguard 281;
- rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped, as before), rel082 58, rel083 35, rel084 44;
- inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151 (it exercises `run_gate`, which now takes a tree), inc8 72.

**Terminal-only.** `tests/rel092/run.py` (it passes in-session, but it is listed so the operator sees it run). `tests/corpus/run.py` and `tests/install/dryrun.py` are listed as before; nothing they test changed.

## Limits and what is left

- **oasdiff and squawk** (no breaking API change, additive migrations only) are the hotfix lane's limits. They come with it (round 0.9, row 10). The lane checks the other limits today.
- **The check history starts with 0.9.2.** A failure recorded before the update is not in it, so a pin made for such a failure has no proof until the check fails again on a commit before the pin. In that case, fix it with a test, or use `REOPEN 7`.
- **Auth, payment and tenancy are recognised by path.** A module named otherwise is not caught. A harmless path such as `tokenizer.js` needs the WAIVE. The code reviewer reviews every lane file either way.
- **The proof runs the whole test command twice per lane commit.** Because it is cached by commit, a phase pays for it once.
- **The entry check is textual:** the entry is defined at the commit. Whether the test exercises that defect is the reviewers' and the gap critic's to judge.
- **A product mid-phase when it updates.** Under 0.9.1 the hook refused phase 7's paths in phases 8 to 10c, so a product's current range should hold no commit that 0.9.2 reads as a lane commit. One that does (written outside the hook) fails check-lane until it is fixed or the phase 7 work is reopened.
- **Earlier suites changed.**
  - verifiers and rel082 used to build a phase 8 product by committing `src/` after `APPROVE 7`. That commit is now a lane commit, so the code reviewer was scheduled in phase 8 and their controls failed. The fixtures now commit the code before `APPROVE 7`, as a product does.
  - gate2 now expects phase 9 to write tests (MF-73), adds a phase 11 case (still refused), and counts check-lane apart from v1's validators.
- **Not tested in-session:** a lane proof on a real engine (the engine double stands in), and the reviewers' evidence written by a live agent on a lane diff.
