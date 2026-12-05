# 0.9.6: every suite in one command (row 13)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, row 13, and Amendment 4 proposal 13. The operator ruled on 2026-12-05 to build `tests/run-all.sh` now, before row 6, with no CI (plan section 5, ruling 4).

**Why.** Each release asks the operator to run a list of Terminal-only suites by hand, one command at a time, and to compare each last line with the one INSTALL expects. Each later increment adds to that list. Running the fixture suites in-session was also a hand-made loop of some thirty commands.

## What was built

`tests/run-all.sh` (bash 3.2, shellcheck clean).

- **Modes.**
  - With no option it runs every suite: the fixture suites first, then the Terminal-only ones in the order `docs/INSTALL.md` gives (rel083, rel081, the attack corpus, policy rendering, the install dry run, the tool suite after `fetch_tools.py`, the real-engine suite).
  - `--fixtures` runs only the suites that also run inside Claude Code.
  - `--terminal` runs only the Terminal-only suites.
  - Other options: `--only a,b`, `--skip a,b` (for example `--skip engine`), `--keep-going` and `--list`.
- **One summary line**, always last: `run-all: <n> suites, <n> passed, <n> failed, <n> not run; <checks> checks; <s> s; log <dir>`, followed by `; failed: <names>` when a suite failed. Before it comes one PASS or FAIL line per suite, holding that suite's own last line. A FAIL line names the suite's log and shows its first five `FAIL` lines. The exit code is 0 when all pass, 1 when one fails, and 2 when a precondition or an argument stopped the run.
- **The plan is one table in the script.** rel096 fails if a `tests/<dir>/run.py` in the repository is missing from it, so a new suite cannot be forgotten.

## Answers to proposal 13's open questions

- **Checking preconditions before it starts.** Yes. Before the first suite, the script checks what the chosen suites need and stops with one line and exit 2:
  - The Terminal-only suites cannot run inside Claude Code's sandbox. The probe is a nested `sandbox-exec`, the same one rel081 uses; the sandbox refuses it. The line says to run the script in Terminal or use `--fixtures`.
  - The real-engine suite needs Docker running (`docker info`) and no other container (`docker ps -q` empty). The line says to start Docker, stop the containers, or use `--skip engine`.
  - The Keychain is not probed separately. Making a probe keychain would touch the user's keychain search list, which the corpus and the dry run take care to avoid. Those suites already print a Keychain diagnosis on their first failure.
- **Stop at the first failing suite or the first failing check?** At the first failing suite, as Amendment 4 proposal 13 says. A suite always runs to its own end, so its log is complete. `--keep-going` runs the remaining suites too.
- **Logs.** Each run writes to `~/.cache/moadix-run-all/<UTC time>-<pid>/`: one log per suite plus `run.log`, which holds every suite's output in order. `latest` points at the newest run. The suites' own logs stay where they are (the engine suite's `~/.cache/moadix-engine-suite/last-run.log`), and the engine suite's FAIL line names it.
- **Hosted runners, and CI as evidence.** Not built, by the ruling. The script stays the way to run the suites.
- **The tool suite** runs `managed/fetch_tools.py ~/.cache/moadix-tools` and then `tests/tools/run.py` as one step. If the fetch fails, the step fails.

rel081 and rel083 run in both modes. Under `--fixtures` their sandbox-exec cases are SKIPPED, as they were in-session before. Under `--terminal` or with no option they run in INSTALL's Terminal position, under the real sandbox-exec.

## Tests

**`tests/rel096`, new, 31 checks.** The suite builds stub suites and a stub docker under `$TMPDIR` and never runs a real suite. Groups:
- **plan (10):**
  - every `tests/<dir>/run.py` is in the plan, and so are the install suites and the guard self-test;
  - the Terminal-only suites come last, in INSTALL's order, and the tool suite fetches first;
  - `--fixtures` and `--terminal` choose the right suites, and `--only` and `--skip` work;
  - an unknown suite name or argument gives exit 2.
- **run (9):**
  - a run where every suite passes prints one summary line with the checks added up;
  - each suite gets its own log, `run.log` holds all of them, and `latest` points at the run;
  - the run stops at the first failing suite, names that suite's log and shows its FAIL lines;
  - `--keep-going` runs the rest;
  - a two-part command runs both parts, and fails if the first part fails.
- **pre (7):**
  - the sandbox, Docker not running and another container running each stop the run in one line, before any suite starts and before a log is written;
  - `--fixtures` needs neither precondition, and `--skip` removes the Docker one;
  - in this session, the real probe stops `--terminal` at once.
- **docs (5).**

**Regression (in this session).** `tests/run-all.sh --fixtures --keep-going` from a clean clone at b47df13: `run-all: 33 suites, 33 passed, 0 failed, 0 not run; 2321 checks; 1462 s`.

**Terminal-only.** `/bin/bash tests/run-all.sh`. It replaces the separate commands of step 2.

## Limits

- The summary adds up only the checks of suites that print the usual `<n> checks, <n> passed` line. Every current suite does.
- The sandbox probe recognises Claude Code's sandbox, not every restricted environment. A Terminal with no Keychain access still fails in the corpus, which then prints its own diagnosis.
- The script does not merge, push, reinstall or tag. Those steps stay in INSTALL as before (row 14, pushes without Terminal, is undecided).
