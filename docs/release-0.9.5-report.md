# 0.9.5: the preflight before the critic (increment 5)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 5. The operator's second ruling of 2026-12-04 said to build it as written, with Amendment 4 proposal 9 decided as recommended. task-tracker findings: SI-4, MF-41, MF-47, MF-48, MF-32, MF-33, MF-74, MF-80, MF-73, and seq 70.

**Why.** task-tracker found format and shape errors late:
- Phase 7's task format was checked only by phase 8, which cost two reopens (MF-47, MF-48).
- Operator codes were spent on malformed proposals (MF-32, MF-33, MF-80).
- Tests that cited no story kept check-traceability failing at phase 8 (seq 70).
- The linters ran only after the critic, so critic runs were spent on what a linter would have found (MF-41).

The agent had adopted SI-4 ("before every gap-critic run, run all the gate's linters and fix their FAILs") as a standing instruction. The gate now runs it itself.

## What was decided while building

- **What the preflight runs** (`gate/preflight.py`):
  - the phase's contract lints, as REVIEW runs them (`contract.run`);
  - static traceability, from phase 7 on;
  - the proposal lints.

  Only FAIL lines refuse. MINOR and UNKNOWN never refuse. A lint that cannot run is a FAIL line of its own.
- **When it runs.**
  - When the agent launches the gap critic (in `verify.on_agent_launch`, after the clean-tree check).
  - When the agent calls /moadix:request-review (in `pretool`, before the validators start).

  Each refusal prints every FAIL line, up to 40. `contract.py preflight . <phase>` prints the same lines. The other verifiers are not preflighted, because their scope is code, not the phase's documents.
- **Static traceability reads the source, not a test run.**
  - The task checks are check-traceability's own, now shared functions (`task_problems`, `story_task_problems`), so phase 7 and phase 8 apply the same rule.
  - A task list with no `### T-n` task fails with the form phase 8 reads (a table is the MF-47 case).
  - Test cases are read from the committed test files: `it(`/`test(` inside `describe(` blocks (JavaScript and TypeScript), and `def test_*` inside classes (Python). A case is traced when its title, or a block around it, names a story, an SF-n or a SEC-ID, which matches how a JUnit report names it.
  - The `untraced-case` and `unknown-story` exemptions apply as in phase 8.
  - In a feature cycle, static traceability is not run (see the limits below).
- **The proposal lints** (`adopt.lint`).
  - Each file in `.sdlc-proposals/` is checked as ADOPT checks it. ADOPT's per-file validation is now one function (`_plan_one`) used by both, so the two cannot drift.
  - `waivers.yaml` is checked as WITH-WAIVERS reads it. Every field error names the field and its rule, all of them at once: the old message was "owner, expiry or scope is malformed", given one at a time. The rules are `opcmd.WAIVER_FIELDS`, and the guide prints them from there.
  - An expiry must be a real date (2026-13-45 was accepted as a shape before).
  - `policies.yaml` is checked for shape even in phase 0 or 4, where APPROVE adopts it.
  - `product-surface.yaml` gains a shape check, in ADOPT too: `cannot_see` must be a list of strings, `enumerate` a mapping, `registered` a list of `surface:` mappings, and `contract` a path.
- **Checked when written, by the preflight and a command, not a write hook.** The plan allowed either. A hook on every write would refuse a half-written file. The agent runs `contract.py proposals . <phase>` after writing, and the preflight refuses the critic and request-review until the proposals are well formed.
- **Proposal 9: SEC-IDs in the coverage map.**
  - Each SEC-ID whose owner phase is not the security phase (today 5 and 7, computed from check-threat-model's `OWNER_PHASES`) is a criterion of the ac-coverage critic's map, and the brief lists it with its verification method.
  - Unmapped, the evidence is malformed. Mapped to no test, it blocks.
  - The threat model joins the critic's document set, so a changed SEC-ID makes the result stale.
- **"Reaches a route".**
  - The surface enumerator runs product code and runs in phase 9, so phase 8 uses the routes of the OpenAPI contract `product-surface.yaml` names. check-surface-coverage diffs the enumerator against that same contract.
  - A SEC-ID is flagged (blocking) when none of its cited test cases contains a call to one of those routes. Path parameters (`{id}`, `:id`) match any segment.
  - With no contract declared, the route check is not applied.
  - `kind: untested-sec` (`sec`, `reason`) in traceability-exemptions.yaml exempts a SEC-ID.

## Tests

**`tests/rel095`, new, 33 checks.** Groups:
- **si4 (5):**
  - a critic launch refused with every FAIL line printed;
  - request-review refused the same way;
  - both go through once the phase is clean;
  - the fixture-only switch (below) is inert in a gate without `_testguard.py`.
- **trace (9):**
  - phase 7: no Design, a design that does not exist, no Satisfies SEC-IDs line, a story no task implements, a test citing nothing, a test naming a story the PRD lacks, and a task list in table form;
  - fixed: a describe block names the story, and an SF-n traces a test;
  - phase 6 does not run it.
- **props (7):**
  - waivers: the reason's alphabet; expiry and owner each named with their rule; a 301-character reason and a scope with a space;
  - a scalar `cannot_see`;
  - `policies.yaml`;
  - the critic's launch refused on a proposal error;
  - a well-formed proposal passes.
- **sec (6):**
  - owner phase 7 is a criterion, owner phase 9 is not;
  - the brief lists the method;
  - unmapped fails;
  - a test reaching no route is flagged, and one calling the route passes;
  - no surface means no route check.
- **docs (5)** and **guard (1).**

**Changed suites.** The suites written before 0.9.5 build fixtures whose linters fail on purpose (a phase 1 with no research document, a phase 7 with no task list) and then launch the critic or call request-review to test something else. With the preflight on, nine of them (gate2, verifiers, skills, rel073, rel082, rel084, inc6, inc7, inc7b) were refused at that step. `tests/lib/fixtures.py` now sets `MOADIX_FIXTURE_NO_PREFLIGHT` unless a suite sets `E.preflight = True`, as rel095 does. `gate/preflight.py` honours the switch only in a fixture's copy of the gate, the one with `_testguard.py`; `managed/install.sh` refuses to install a gate that has one, and rel095 checks the switch is inert without it. So the older suites test what they tested before, and only rel095 tests the preflight.

**Regression (in this session), all passing.** rel095 33, rel094 34, rel093 24, rel092 48, rel090 65, rel091 71, mainguard 281, gate2 300, verifiers 97, release 9, skills 43, rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped), rel082 58, rel083 35, rel084 44, inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151, inc8 72. check-static and check-hardcoded-state are clean.

**Terminal-only:** `tests/rel095/run.py`, `tests/corpus/run.py` and `tests/install/dryrun.py`.

## Limits and what is left

- **Static traceability reads test titles with a pattern, not a parser.** A title built at run time (`it(name, …)`, `test.each` tables) is not read. Such a case is neither traced nor failed, and phase 8's JUnit check still sees it.
- **A feature cycle is not checked statically.** Its tasks live under `sdlc/features/<id>/`, which check-traceability does not read either. Phase 8 still checks it.
- **The route check is textual.** A test that builds its URL from parts (`base + "/notes"`) is not seen as reaching the route, and needs an `untested-sec` exemption or a literal path. Against that, a SEC-ID verified by a test that calls nothing, which is MF-73, is caught.
- **The preflight costs the lint run** on each critic launch and each request-review: seconds, the same lints REVIEW runs.
