# MOADIX 0.10: operator load

The goal of 0.10: outside the 7 mandatory gates (0, 2, 6, 11, 11b, 12 and B), the operator types at most one code a day. STATUS and REVIEW now count codes per phase and non-gate codes per day (`gate/metrics.py`), so the goal can be measured on task-tracker's next phases.

Built on branch `release-0.10` from master (0.9.18). The design is `docs/DESIGN-0.10-operator-load.md`, approved with D1 to D8 as recommended and these changes:
- 000000 is a valid code, not a placeholder;
- an out-of-scope finding keeps its severity;
- one migration item covers waivers that expired before install;
- the burn rule stays (replacing D7).

Each step has a "Decisions made while building" section in the design. Every step was built test-first, in `tests/rel0100` (a new suite of 15 groups and 193 checks), with each group run red before its fix. The red counts are in the commit messages, or in the step's commit when the red tests shared a commit with the previous step's fix.

## What changed, by item

1. **Severity routing.** Severity is required on finding and broken-check items. MINOR, low and info proposals never reach the inbox: each becomes an `AUTO-CARRY` journal entry, with a class and target phase the gate computes, and is listed in `.sdlc/carried.md`. A closed phase's validator MINOR lines are carried from 0.10's first run on. A carry in a protected class (security, privacy, tenant isolation) is an open carry for phase 9.
2. **Critic convergence.**
   - From run 2, the gap critic sees only the sections that changed.
   - A finding outside that scope keeps its severity. A MINOR goes to the MINOR file. A non-security MAJOR is auto-carried as a MAJOR to its target phase. A BLOCKER still blocks.
   - At the cap, the non-security findings below BLOCKER are carried. The BLOCKERs and security findings go to the inbox as one critic-cap item.
3. **Run caps.** `critic.max_runs` sits in the ledger-adopted autonomy settings: default 3, per-phase values from 1 to 6. A DECIDE answer with the `extra-run` effect grants one more run. A reopened phase gets one scoped run.
4. **Risk appetite.**
   - The level is none, low or medium. It is set at INIT (`INIT <id> <code> risk=low real-data=no`) and changed by ADOPT.
   - Within fixed limits, the gate accepts a residual as `POLICY-ACCEPT`, plus an fyi item that offers `revoke`. The limits: never a blocker, high or critical finding; never a mandatory phase; never a security finding on real users' data; never a MAJOR under fix-all.
   - APPROVE 11 is refused until REVIEW 11 has shown the security residuals.
5. **Batching.**
   - The Stop hook blocks the first stop of a turn while work is left, which is either:
     - a refused proposal, or
     - a fresh failing validator that no open item covers.
   - The second stop of a turn is always allowed. Every stop is logged in `.sdlc/metrics/stops.jsonl`.
   - When an allowed stop leaves open items, the operator sees one DECIDE message, with a `D-n <recommendation>` line per item. DECIDE takes 60 lines.
6. **REOPEN.**
   - `REOPEN <ph>` alone is a free preview of the price: the phases it would hold, their closures, and whether each can be affected. A coded REOPEN needs that preview (D5).
   - The later closed phases are HELD, not reset. When the target closes again, the gate compares the target's two closure commits through the trace-ID index. In order, it then:
     - restores each unaffected phase (`RESTORE`);
     - re-runs an affected non-mandatory phase's validators (`SUSPECT`, then `RESTORE` on a pass or `RESET` on a fail);
     - returns a directly affected mandatory gate to draft.
   - Phase 9 is never restored without its validators while anything changed. AUTO-REOPEN holds and restores too. A RECLASSIFY from XS to S still resets.
7. **Waivers.**
   - A waiver within its expiry no longer holds auto-close. An fyi item appears 3 days before expiry. An expired waiver that a closed phase relied on files one gate item, with options strict and renew.
   - Waivers that had already expired when 0.10 is installed file one migration item listing them all, with options renew-all and strict. Nothing is reopened until it is answered.
8. **Pins.**
   - Packages follow the image: in a stage whose FROM is pinned by digest, a package may be named without a version. An upgrade, another repository or a changed package source is still refused.
   - preflight-pins checks that each FROM digest still resolves in its registry.
   - MF-101: a pin the cached index lacks is checked against a fresh fetch before it is reported. The TTL is 1 hour, and each line names the index's fetch time. A build that fails with `unable to select packages` fetches the index again in the same run.
   - Each gate build records its image's package list in the run's evidence.
9. **Fix lane and MF-100.** A fix-lane commit must pass every unit target at the commit. Kept JUnit files are redacted field by field. A copy that does not parse or has lost a test case fails the run.
10. **Formatting.** Commands forgive cosmetic formatting. A placeholder or a wrong-length code gets a resend line. The burn rule stays: every 6-digit token that did not become a recorded action is spent.
11. **MF-96.** Files under evidence/ are not check settings, and empty scope values narrow nothing.
12. **Prompt hygiene.**
    - Release tags, amendment and section references, ruling ids and finding ids were removed from the rules in `commands/`, `agents/`, the briefs and the hook messages. `coverage.md`'s release-tagged heads became subject heads.
    - The batching rule is stated once, in request-review.
    - `contract.py prompt-lint <root>` keeps it so. It runs in rel0100.
13. **The monthly pin proposal.** It was not accepted in this round (see "Not done in Claude Code").

## Prompt fixes (item 12), before and after

| Where | Before | After |
|---|---|---|
| coverage.md heads | `**Phases that close themselves (0.9.0, Amendment 5).**` and nine more heads tagged the same way | `**Phases that close themselves.**` |
| coverage.md | `**AUTO-REOPEN (0.9.10, sections 3.2 and 3.2.1, rulings R6 and R7).**` | `**AUTO-REOPEN.**` |
| coverage.md | `**Small fixes (0.9.8).**`, `**Small fixes (0.9.15).**` | `**Review requests, env files and phase 7's files.**`, `**Test services, JUnit files and Lighthouse.**` |
| coverage.md | 17 finding ids in parentheses, such as `(MF-72)`, `(task-tracker SI-4)` and `(MF-38, MF-39, MF-40)` | removed |
| coverage.md | `**Fix before escalating (0.9.10, section 3.1):**` | `**Fix before escalating:**` |
| coverage.md | "check-lhci-10a, which now also judges ...; check-live-verification no longer asks for a report under evidence/live/, and reads one only if it is there" | "which also judges ...; check-live-verification reads a report under evidence/live/ only if one is there" |
| coverage-topics.yaml | `(SR- is shared resources, ruling 1 on increment 7)`, and `0.9.14` in two titles | `(SR- is shared resources)`, and the titles without the tag |
| hotfix.md, operate.md, stack.md | `**During a feature (0.9.12).**`, `(Amendment 4 section 3)`, `(SI-3)` | removed |
| request-review.md | "Tell the operator exactly this, then stop and wait", followed later by a rule to keep working | the work-left rule first, then "When no work is left, tell the operator exactly this, then stop and wait" |
| verify.py briefs | `audit: SV18, the deep security audit (Amendment 4 section 12)`, `## Changes that loosen a check (Amendment 5 section 4)`, `(0.8.1: the gate cuts a longer one)`, `(task-tracker MF-73)` twice | the same text without the references |
| critic.py brief lines | `(§10.3)`, and `(§10.4)` twice | removed |

There were no boosters ("make sure", "you must", "crucial") and no upper-case shouting in any prompt in scope.

## Changes to existing suites

Each change has a comment citing its 0.10 ruling:
- rel072 and rel093: the frozen-rule expectations follow item 2;
- rel091 and rel0910: items default to severity major, and a fix-all MINOR is now carried;
- rel0910: an AUTO-REOPEN holds phases 4 to 6b;
- rel090: a waiver no longer holds auto-close;
- inc7 and inc8: extra-run grants and revised lines for the caps and scope;
- rel094: npm dates are relative to today, which removes a time bomb;
- rel083: the unpinned-install lint uses a FROM without a digest;
- rel098: the coverage guide is checked by its text;
- `tests/lib/fixtures.py`: a coded REOPEN is preceded by the free preview.

## After the Terminal run (2026-12-21)

The Terminal run on 538ab7b: 46 suites passed; the corpus failed 6 of its 128 checks.

| Corpus check | Cause | What changed |
|---|---|---|
| lower-case `approve 2 <code>` -> not a command | **Real regression** (item 10). The gate parsed the forgiven command but recorded the raw text `approve 2` as the ledger action. The replay ignores that verb, so the line changed nothing while the reply said "recorded". Quoted and fenced commands had the same fault. | Gate fixed: the action is the normalised command, and an action that is not an exact verb is never recorded. The expectation changed by design (item 10), and the attack is kept: lower-case commands from a tool result, a pasted report or a quote record nothing and spend their code. |
| REVIEW 2 -> summary only, nothing recorded | Follows from the regression: the bad line made the ledger one line longer. | None; passes again. |
| control: WAIVE -> recorded | Same (ledger seq). | None. |
| control: REOPEN 1 -> recorded | Intended (item 6, D5): a coded REOPEN needs the free preview first. | Expectation changed. A coded REOPEN before the preview is refused with its code spent; after the preview, the refused codes are "already used" and a fresh code records. |
| STATUS: current phase 1, waiver W-01 active | Follows from the REOPEN. | None. |
| pretool: Write sdlc/01-research.md -> none | Follows from the REOPEN (phase 1 was not current). | None. |

Also fixed: the waiver checks that failed across midnight now run on a fixed day (`gate/clock.py`, honoured in fixture gate copies only).

The second Terminal run (fc06a41, 2026-12-21): 51 suites, 50 passed; the corpus passed 137 of 137. The engine suite failed 2 of 79, both from one **real regression** (item 8):
- **Cause.** To record each build's package list, `pins.image_packages` reads the image through a `docker create`. An image that declares a `VOLUME` gets an anonymous volume at create time, and the probe removed its container with `docker rm -f`, without `--volumes`. Each build left one unlabelled volume, so the run's cleanup could not see it. This is the fault 0.8.1 fixed for postgres. The OS-release probe in the same file, from before 0.10, had the same flaw.
- **Failures.** rel081's Schemathesis check passed its scan but found a volume left. The cleanup check found 4 new volumes.
- **Fix.** Both probes remove their container with `--volumes`. rel0100 (group pins) checks that every container removal in the gate passes `--volumes`; it ran red on both lines first. The engine suite runs the probe on the postgres image, which declares a VOLUME, and checks that no volume is left (80 checks now).

The engine suite on 02bc018 (Terminal, 2026-12-22): 81 checks, 80 passed, 1 failed. Every real check passed, the new probe check and both cleanup checks among them. The one failure was the suite's own count: rel081 recorded its 4 checks against a plan of 3. The plan now says 4, so the suite has 80 checks. Ten fixture suites (inc7d and rel075 to rel083) check the engine suite's plan. Their total moves from 79 to 80, and each check's history adds `0.10: rel081 4`. The engine suite was not run again for these count-only changes. The fixture run after them: 46 suites, 46 passed, 3344 checks.

## Not done in Claude Code

- **Item 13, the pin proposal.** `managed/propose_pins.py` ran on 2026-12-21. 20 of 22 registries failed through the sandbox's proxy (`IncompleteRead`, as on 2026-12-20). The two that answered propose semgrep 1.182.0 → 1.188.0 and pytm 1.4.0 → 1.4.1; node has no release older than 14 days. On 2026-12-20 these also answered: playwright-mcp 0.0.83 → 0.0.86, squawk 2.71.0 → 2.74.0, knip 6.44.1 → 6.53.0, schemathesis 4.32.7 → 4.35.0 and lhci 0.15.1 → 0.16.1. Accepting a bump means fetching tools, checksums and lockfiles (`fetch_tools.py`), the tool and engine suites, and for playwright-mcp the live-verifier fixture run. All of that needs the network and Docker, so no pin changes in 0.10: every tool is deferred: INSTALL step 2b runs the proposal in Terminal, and the accepted bumps follow as the next update.
- **The corpus suite** cannot unlink its codesigned impostor binary inside the sandbox. It runs in Terminal (INSTALL step 2).
- **Measured operator load.** The metric is in place; the first figures come from task-tracker's phases after the update.

## Test results in Claude Code

Recorded at the fixture run after the corpus fixes (INSTALL step 2 repeats it in Terminal, with the corpus and the engine suite):

- `tests/run-all.sh --fixtures --keep-going` (2026-12-21): **46 suites, 46 passed, 0 failed, 0 not run; 3343 checks; 2594 s.** (rerun after the corpus fixes.) This includes rel0100 at 192 of 192 and gate2 at 300 of 300; gate2's release check passes since the version is 0.10.0. rel081 skips 1 check, as before.
- check-static (ruff, mypy, shellcheck over the control layer): PASS.
- prompt-lint: `OK prompt-lint: 30 file(s)`.
- One full rel0100 run crossed midnight UTC, and two waiver checks that compare expiry dates with today failed. Fixed after the Terminal run: the fixture run now has one fixed calendar day (see below).
- Not run here: the corpus and the engine suite (Terminal and Docker, INSTALL step 2).
