# MOADIX 0.10.1: old ledgers replay under the rules they were recorded under

0.10.0 broke task-tracker on its first STATUS:

```
INTEGRITY FAILURE: phase.yaml differs from the state the ledger replays to (drift)
```

STATUS also showed phases 8 and 9 as HELD. The Codes per phase table, the risk appetite and the expired-waivers item were missing.

0.10.1 fixes this. A ledger line now always replays under the rules in force when it was recorded. Signed lines are not rewritten, the drift check is unchanged, and phase.yaml is not regenerated to match. Built on branch `release-0.10.1` from master (0.10.0). Every change was written test-first, and each test ran red first.

## The cause

The hypothesis was checked, not assumed: replay the ledger with the 0.9.18 gate and with the 0.10.0 gate, unverified, and compare each result with task-tracker's phase.yaml. 0.9.18's replay matches phase.yaml byte for byte. 0.10.0's does not.

- **The line.** Ledger seq 96, `REOPEN 6b add the GF-5 line Live verifier account: ...`, recorded by 0.9.18 on 2026-12-20T09:23:14Z. Phases 7, 8 and 9 were closed then:
  - 7: APPROVE 7 WITH-WAIVERS on the 0.9.x lines before it;
  - 8: PROCEED-PAST at seq 70;
  - 9: APPROVE at seq 76.
- **The rule it was recorded under (0.9).** A REOPEN returns the target and every later phase to draft.
- **The rule 0.10.0 applied to it.** `state._apply` holds every later closed phase until the target closes again (item 6). The old line carries no flag to tell it apart, so 0.10.0 held 7, 8 and 9. APPROVE 7 at seq 108 cleared phase 7's hold. Phases 8 and 9 stayed HELD.
- **The fields that differ.** In phase.yaml, for phases 8 and 9 only:
  - `status`: draft becomes HELD;
  - added: `seq`, `at`, `note`, `commit` and `evidence` (the PROCEED-PAST at seq 70 and the APPROVE at seq 76);
  - added: a `held` block (target 6b, target_commit fc51bb7, reopen_seq 96).
- **Also wrong, not rendered.** 0.10.0 also voided only 6b's carries at seq 96, where 0.9 voided the carries of every reset phase. Six phase 7 carries (CARRY-7-36 to CARRY-7-41) came out closed instead of voided.
- **Why the new STATUS lines were missing.** When integrity fails, STATUS prints only the integrity line and the summary (`gate/opcmd.py`, STATUS). The migration item is filed by `waiverwatch.run`, which does nothing while the state has problems. The STATUS wrote only `.sdlc/cache/claude-code.json`. task-tracker's ledger (113 lines) and phase.yaml were not changed.

## The git status in task-tracker

Neither of these comes from 0.10:
- **The 7 deleted `.sdlc-proposals/` files.** The agent committed them on 2026-12-20, and 0.9.18 consumed them the same day, as it is designed to:
  - `config/product-tools.yaml` was adopted by ADOPT at seq 109 (11:57Z). `adopt.apply` removes an adopted proposal. `.sdlc/config/product-tools.yaml` is byte-identical to the committed file.
  - The six `inbox/*.yaml` files were filed as inbox items. `inbox.ingest` removes each filed proposal. Each key is in `.sdlc/inbox.jsonl`. The last one, `8-paused`, was committed at 20:48:33, and inbox.jsonl was written in the same minute.
  - The deletions were never committed, so git still reports them.
- **The untracked `.sdlc/`.** task-tracker has never tracked `.sdlc/` (`git log --all -- .sdlc` is empty), and its `.gitignore` does not exclude it. It has shown as untracked since INIT on 2026-11-16. The agent cannot write `.sdlc/`, so committing it is the operator's choice. MOADIX does not need it in git.

## The fix

**Each line carries its rules** (`gate/state.py`, `gate/opcmd.py`, `gate/auto.py`):
- Every ledger line and journal entry the gate writes now has `rules: "0.10"` in its payload.
- For a ledger line, the checker signs the payload with the line.
- A journal entry is covered by the operator line that countersigns it.
- The key is set last, after every other part of the payload, so no command text reaches it.

**A line without rules** was recorded before 0.10.1. `state.recorded_rules` decides which rules it replays under:
- the 0.9 rules;
- unless a line only a 0.10 gate writes came before it, or is that line. Those lines are:
  - an INIT whose payload has `risk`;
  - AUTO-CARRY, MIGRATE, RESTORE, SUSPECT or RESET;
  - a DECIDE with `revoked`, `renew_refused` or `reopen_needs_code`;
  - an APPROVE with `security_residuals`;
  - a POLICY-ACCEPT with a `residual`.
- An unknown value is not trusted: the line is decided as if it had none.

Every input to this decision is in signed lines, or in the gate-owned journal that the next signed line countersigns. Nothing in phase.yaml, the cache or the work tree counts. Editing a line's rules breaks its signature (tested).

**Under the 0.9 rules, these replay as 0.9.18 replays them:**
- the operator's REOPEN;
- a countersigned or pending AUTO-REOPEN;
- a DECIDE answer's reopen.

Each resets every later phase and voids every later phase's carries. A line recorded under 0.10 still holds, restores and resets as 0.10 designed.

## The other 0.10 rules, checked for the same fault

| Rule | On an old ledger | Change |
|---|---|---|
| REOPEN hold (item 6) | **The fault.** Old REOPEN, AUTO-REOPEN and DECIDE reopen lines held later phases. | They reset, as recorded. |
| Carries on REOPEN (item 6) | **Same fault.** An old REOPEN voided only the target's carries. On task-tracker, 6 carries were wrong. | Under the 0.9 rules it voids every reset phase's carries, and reopens carries those phases had closed. |
| Waivers and auto-close (item 7) | **Same fault.** A waiver the operator recorded with WAIVE under 0.9 held its phase's auto-close. 0.10.0 dropped that for old waivers too, so a phase could close itself on a waiver granted under a rule that said it would not. | The waiver payload keeps the rules of the line that recorded it. `auto.waiver_hold` holds auto-close for a 0.9 WAIVE waiver, but not for a DECIDE answer's waiver, which never held it. Waivers recorded from 0.10 on do not hold auto-close. task-tracker has no such waiver in phase 8. |
| Run caps and epochs (item 3) | **Same fault.** Runs archived before caps existed have no `epoch`. 0.10.0 counted them in epoch 0. A phase never reopened, with 3 or more pre-0.10 runs, was at its cap before its first 0.10 run. A reopened phase's old runs were not counted. | A run without `epoch` counts toward no allowance, because no cap was in force when it ran (`runcap.run_epoch`). The gate tags every run it ingests. The first 0.10 run of an epoch-0 phase is a full run, which is the stricter choice. task-tracker is not affected: phase 8 is in epoch 15, with 1 run allowed in both 0.10.0 and 0.10.1. Epochs themselves come from the reopen lines and are the same under both rules. |
| Waiver expiry, warnings and the migration item (item 7) | No fault. This is the designed migration: it acts only from the update on. Waivers that expired before the update file one item. Nothing is reopened until it is answered. | None. |
| Auto-close of HELD phases, AUTO-CARRY, POLICY-ACCEPT residuals, MIGRATE | No fault: these are new verbs, and no old line has them. | None. |
| Inbox (item 1: severity) | No fault. Stored items are not validated again. `inbox.read`, `check` and `check_against` are byte-identical to 0.9.18's. Severity is required only on new proposals. | None. |

## managed/propose_pins.py

- **The fault.** It proposed k6 2.3.0 → 1.8.3, a downgrade. For GitHub releases it picked the release with the latest date, and k6 published 1.8.3, a patch of its old major, after 2.3.0. It also proposed any candidate that differed from the pin, a lower one included. npm and PyPI had the same fault when the pin was newer than every release old enough to propose.
- **The fix.** A candidate is the highest release version at least 14 days old, never the latest date. It is proposed only when it is a higher version than the pin. A lower one is reported as `current: the newest release at least 14 days old (X) is older than the pin`.
- **No pin changes in 0.10.1.** rel0101 checks that `gate/config/tools.yaml` is unchanged since v0.10.0.

## Tests

- **`tests/upgrade` (new, permanent): 66 checks.**
  - **What it does.** For each baseline release, it builds that release's gate from its git tag and drives a product with it:
    - INIT and REOPEN 6b, with 7, 8 and 9 closed, through the released gate's own prompt hook;
    - APPROVE with carries, WAIVE (one expired, one current) and a DECIDE with a reopen and a waiver, as signed lines;
    - two AUTO-REOPENs journaled by the released gate: one countersigned, one left pending.
  - **The update.** It then installs this repository's gate, as an update does.
  - **What it requires:**
    - INTEGRITY OK;
    - phase.yaml byte for byte, and the same phases, carries, waivers, decisions, reopen cycles and history, prior commits and pending and refused journal entries;
    - STATUS with Codes per phase and risk appetite;
    - one migration item;
    - the old waiver holds auto-close, and the DECIDE waiver does not;
    - pre-cap runs count toward no allowance, and a tagged run counts;
    - a new REOPEN holds, and its line and journal entries carry `rules`;
    - a real drift still fails: a changed phase.yaml, and a signed line with edited rules (signature invalid).
  - **The baselines.** v0.9.18 is always one. The other is the newest tag older than plugin.json's version, now v0.10.0, so every future release is checked against the one before it. A missing tag fails the suite.
  - **Red first.** On the 0.10.0 gate: 14 of 64 failed, the same failure as task-tracker. Two more checks were added red: the epoch-0 run-cap check failed on 0.10.0 with "used 4 of 3".
- **`tests/rel0101` (new): 13 checks.**
  - pins: 3 of 7 red first (k6 1.8.3 proposed, 2.5.0 masked by 1.8.3, a young pin's downgrade);
  - rules: the line-rules decision.
- **`tests/lib/fixtures.py`.** `Env.build(src=...)` builds a fixture gate from another tree.

## The proof on task-tracker (scratch copy)

The copy is in the session scratchpad, without node_modules or `env/.env.keys`. The sandbox cannot reach the Keychain, and the hook refuses the agent any call to the real checker. So the copy's 113 ledger bodies were kept byte for byte (seq, prev, ts, action, payload) and given a fixture key's HMAC and anchor. STATUS and a Stop then ran through the gate's own hooks.

**On 0.10.0:**
- `INTEGRITY FAILURE: phase.yaml differs from the state the ledger replays to (drift)`;
- no Codes per phase, no policies or risk appetite line;
- no waiver item after a Stop.

**On 0.10.1:**
- STATUS: `INTEGRITY OK (ledger chain, signatures, Keychain anchor, phase.yaml)`, current phase 8, ledger seq 113.
- Phases as in phase.yaml: 6b APPROVED, 7 APPROVED, 8 draft, 9 draft, 10a draft.
- `Codes per phase (...): 0: gate 1, other 3, ...`.
- `Policies: fix-all on, no-skipping on, risk appetite: none (auto-accept none).` task-tracker has adopted policies, so the risk appetite is part of this line. A product without adopted policies shows `Risk appetite: ...` on its own.
- After a Stop, one inbox item, D-32 waiver-migration, lists the 14 waivers that had expired by the update day: `14 waiver(s) had already expired when MOADIX 0.10 was installed (2026-12-24): code-reviewer.P1 (expired 2026-12-22, relied on by closed phase 7); gap-critic.B11 ...`.
- The ledger is still 113 lines. MIGRATE waits in the journal for the next operator code.

The same replay without any key is byte-identical to task-tracker's own phase.yaml. INSTALL step 6 repeats the check on the real product with the real key.

## Not done in Claude Code

- **The pin proposal.** The fixed script was run on 2026-12-24. 20 of 22 registries failed through the sandbox proxy (`IncompleteRead`). pytm 1.4.0 → 1.4.1 and schemathesis 4.32.7 → 4.35.3 answered, both higher versions. No pin changes in 0.10.1. INSTALL step 2b runs the proposal in Terminal.
- **The corpus and the engine suite** run in Terminal (INSTALL step 2).
- **STATUS on the real task-tracker** needs the real checker and Keychain (INSTALL step 6).

## Known limit

A line 0.10.0 recorded carries no rules. It replays under 0.10 only after a line that only a 0.10 gate writes. Two kinds of product are covered:
- a product INIT'ed by 0.10.0: its INIT carries `risk`;
- a product whose 0.10.0 run left any AUTO-CARRY, MIGRATE, RESTORE, SUSPECT, RESET, residual or revoke line.

One case is not covered. A product started under 0.9.x whose first line under 0.10.0 was a REOPEN with closed later phases would replay that REOPEN as a reset. STATUS would then report drift: it fails closed, and does not pass silently.

No such ledger exists here. 0.10.0 refused every command on task-tracker, and the fixture products are rebuilt on each run. Every line from 0.10.1 on carries its rules, so the case cannot arise again.

## Test results in Claude Code

- `tests/run-all.sh --fixtures --keep-going` (2026-12-24): **48 suites, 48 passed, 0 failed, 0 not run; 3423 checks; 2264 s.** This includes upgrade 66 of 66, rel0101 13 of 13, rel0100 193 of 193 and gate2 300 of 300. rel081 skips 1 check, as before.
- check-static (ruff, mypy, shellcheck over the control layer): PASS.
- Not run here: the corpus and the engine suite (Terminal and Docker, INSTALL step 2).
