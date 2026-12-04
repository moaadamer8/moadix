# 0.9.0: clean phases close themselves, countersigned by the next code (Amendment 5 part 1, increment 1a)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 1a; Amendment 5 sections 2, 3.3, 3.4 and 4, rulings R1 to R7, R9 (precondition waived) and R10 (countersign, 2026-12-04). task-tracker's ledger shows why: 70 lines, of which 11 REOPEN 7, 20 PROCEED-PAST and 15 ADOPT, each an operator command and a code.

Everything here is **off** until the operator adopts `autonomy.yaml` for a product. A ledger without it replays exactly as on 0.8.4.

## What was decided while building

- **R10, countersign (operator, 2026-12-04).** Amendment 5 asked for "signed" AUTO-CLOSE lines with no code. The checker's own invariant is that a ledger line exists only after a valid operator code ("There is no standalone sign"). The operator chose to keep it: the gate's actions go to a journal and take effect at once, and the next operator code signs them.
- **Size collapses are chosen in advance.** §3.4 allows AUTO-COLLAPSE "from the size ruling", but the size profile says a phase *may* collapse at S, "the operator chooses each collapse". So a size collapse happens by itself only for a phase the operator lists under `collapse_by_size` in the adopted `autonomy.yaml`, which is itself a ruling in the ledger. A platform ruling that retires a phase (11b under WEB) needs no list.
- **Already fixed before this round.** MF-2 (one size S definition) and MF-3 (11b on a WEB ruling) were fixed in 0.7.1, and MF-21 (carries of every run) in 0.7.2. The plan listed them for 1a; this report corrects that. MF-30 was still open and is fixed here.

## The fixes

**1. `autonomy.yaml`, adopted** (`gate/auto.py` `validate_settings`, `settings`; `gate/adopt.py`; `gate/v1/hlib.py` `PRODUCT_CONFIG`).
- Keys: `auto_close` (`on`, `off` or a list of phases), `auto_collapse` (`on` or `off`), `collapse_by_size` (a list), `orchestration` (only `off`).
- ADOPT refuses a mandatory gate (0, 2, 6, 11, 11b, 12, B) under `auto_close` or `collapse_by_size`, an unknown key, a value that is not on, off or a list, and `orchestration: on` (section 6 is not built).
- A file that stops validating after adoption counts as not adopted: nothing closes.

**2. AUTO-CLOSE** (`gate/auto.py` `clean`, `advance`).
- **When the gate checks:** the validator worker calls `advance()` after its result is written and its lock removed. The Stop hook and every recorded operator command call it too. The agent has no way to request it.
- **What it checks (section 2.1):**
  - a fresh result for the current commit, every validator PASS or n/a-by-profile;
  - no frozen BLOCKER, and no unfixed scanner finding without an operator acceptance;
  - no waiver recorded while the phase was current;
  - every carry addressed to the phase settled with a section in COVERAGE.md that the critic raised nothing on (not N/A), and in phase 9 no open security carry at all;
  - nothing pending in `.sdlc-proposals/`, including `waivers.yaml`;
  - no weakening flag without an ADR (fix 5).

  Questions are covered by the validators: discovery-lint fails a question with no logged answer.
- **Never closed:** a mandatory gate.
- **What the entry records:** the validator result it rests on (digest, verdict, results, MINOR count and file), the settings' sha256, the source commit, the carries it settles (CARRY-SETTLED, with the COVERAGE line and sections) and the accepted weakening flags.
- **Not checked:** the critic-run limit and the cost budget. The gate has neither yet (Amendment 4 section 6 is not built); the condition becomes active when one is built.
- **Where it shows:** `AUTO-CLOSED` is a status of its own (`state.DECIDED`), never APPROVED. It freezes the phase's paths like an approval, REOPEN works on it, the scorecard counts it as closed, and check-approvals lists it as "auto-closed by the gate".
- **REVIEW** of the current phase ends with `Auto-close: ready` or `not clean:` and the reasons. For a mandatory gate it says `APPROVE <ph> <code>`.

**3. AUTO-COLLAPSE** (`gate/auto.py` `collapse_ruling`).
- With `auto_collapse: on`, the current phase collapses when the platform ruling retires it. This is `opcmd._ruling_collapse`, as `COLLAPSE` uses: 11b under WEB.
- A phase listed under `collapse_by_size` collapses when the size profile allows it (`opcmd._collapse_gate`).
- The entry records the ruling or size, the reason and the checks not run.

**4. The journal and the countersign (R10)** (`gate/auto.py` `check`, `countersign_prepare`, `load_signed`; `gate/state.py` `_expand`, `replay`, `current_state`; `gate/opcmd.py`).
- **Journal lines.** Each line of `.sdlc/auto.jsonl` holds `n`, `after_seq` (the ledger's length), `prev` (chained from the hash of the ledger's last line), `ts`, `action`, `payload` and `hash` (sha256 of the rest). Writes hold a file lock.
- **Integrity.** `current_state` checks the journal against the ledger. Each of these is an INTEGRITY FAILURE:
  - a line that is not JSON;
  - a hash that does not match;
  - a broken chain;
  - an `after_seq` that is not the ledger's length;
  - an action that is not a gate action.
- **Replay.** Pending lines are replayed after the ledger. Replay applies an auto line only to the current phase of its scope, and AUTO-CLOSE never to a mandatory gate. Anything else is an integrity failure (`_auto_rejected`), even for a well-chained line.
- **Countersign.** Every operator command the gate records countersigns the pending lines:
  - the entries are written to `.sdlc/auto-signed/<seq>.jsonl` before the checker is called;
  - the line's payload carries `countersigned: {file, sha256, count, actions, hashes}`;
  - the journal is emptied after the line is appended;
  - if the checker refuses, the archive is removed.

  A reference is used because the checker caps a payload at 16 KiB.
- **Replaying signed entries.** Replay reads each archive, checks its sha256 and its hashes against the signed line, and applies the entries just before that line's own action. A missing or changed archive is an INTEGRITY FAILURE.
- **Crash between append and emptying.** If the gate stops after appending the line but before emptying the journal, the leftover lines are ones the last line signed: ignored, then removed by the next `advance()`.
- **What the operator sees.** STATUS lists the actions awaiting countersignature. The reply to the countersigning command names them, and names any action the gate took right after it.
- **Errors.** An error inside `advance()` is written to `.sdlc/cache/auto.log` with a short traceback, never swallowed silently (the lesson of MF-56).

**5. The weakening check** (`gate/weakening.py`; `gate/verify.py` `weakening_section`).
- **What it reads.** Every commit of the phase's range, the previous closed phase's commit to HEAD, first-parent, at most 400 commits and 200 flags.
- **What it flags:**
  - a deleted test file;
  - a test file losing more assertion lines than it gains;
  - an assertion replaced by a weaker matcher;
  - an added skip, todo, xit, xfail or `.only`;
  - a number in a setting moved the loose way (a threshold, minimum, score or coverage down; a timeout, maximum, budget or retry up);
  - an exclude or ignore key, or a negated mutate entry, added to a configuration file;
  - a line added to an allow, ignore, exemption, baseline or suppression file;
  - an inline suppression (nosemgrep, eslint-disable, @ts-ignore, noqa, istanbul and c8 ignore, Stryker disable, nosec, gitleaks:allow, ...).
- **What it skips:** gate state and proposals (an allowlist there is the operator's ADOPT), lockfiles, `.gitignore`, `.dockerignore` and similar files, documents and images.
- **Acceptance.** A flag is accepted when an ADR at HEAD (under an `adr/` folder, or `ADR-*.md`) names the commit with 7 or more hex digits.
- **Who sees the flags.** The gap critic's brief lists every flag under "Changes that loosen a check". REVIEW shows the open ones in the auto-close line. A flag blocks only AUTO-CLOSE, never the operator's APPROVE.
- **Limit.** This is a heuristic on diff lines. A test rewritten to assert less, in words it does not match, is not flagged. The critic is the backstop.

**6. MF-30** (`gate/v1/check_exec.py` `applies`). At size S or XS, check-exec-pytm-4 does not run unless the phase has `tm/model.py`, and it says why. At M, at L and with an undeclared size, it runs as before.

**7. The coverage guide** (`commands/coverage.md`, generated) gains a paragraph telling the agent:
- phases close themselves only once the operator has adopted the settings;
- REVIEW says why a phase doesn't close;
- carries are settled by a section, never by N/A;
- a change that loosens a check needs an ADR naming the commit.

## Tests

**`tests/rel090`, new, 65 checks.** The controls compare with 0.8.4 (`ad088f3`) through `git show`. Groups:
- **adopt (8):** the five refusals, a valid adoption, the settings read back, and a control.
- **close (10):**
  - phase 1 closes with no ledger line;
  - the journal entry's chain, validation and policy digest;
  - STATUS lists the entry, and phase.yaml shows AUTO-CLOSED;
  - phase 2, a mandatory gate, stays open;
  - nothing closes without the adopted file, or with a waiver in the phase, a pending proposal or a failing validator.
- **sign (4):**
  - the next operator line's payload carries the reference;
  - the archive exists, the journal is empty and integrity is OK;
  - the state replays from the ledger and the archive alone;
  - REOPEN works on an AUTO-CLOSED phase.
- **carry (2):** settled by a section, the carry is closed; settled by N/A, the phase stays open.
- **weak (15):**
  - each of the nine kinds is flagged in a scratch repository, and a plain change is not;
  - the range is read oldest first;
  - an ADR accepts only its commit's flags;
  - in a product, a flagged phase stays open and the critic's brief lists the flag, and the ADR lets the phase close.
- **collapse (5):**
  - 11b collapses under WEB with `auto_collapse` on and waits with it off;
  - 10c collapses by size only when `collapse_by_size` lists it.
- **corpus (9):**
  - the agent's Write and Bash to the journal and the archive are denied;
  - each of these is an integrity failure: a well-chained journal AUTO-CLOSE of phase 2, a changed line, a line the next ledger line did not countersign, a changed archive and a missing archive;
  - control: integrity is restored.
- **mf30 (4),** **v1 (2),** **docs (5),** and the **guard.**

**Regression (in this session), all passing.**
- gate2 299 (with check-static: ruff, mypy and shellcheck clean; check-hardcoded-state clean after the mandatory list became one declared definition in `gate/state.py`);
- verifiers 97, release 9, skills 43, mainguard 281;
- rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped, as before), rel082 58, rel083 35, rel084 44;
- inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151, inc8 72.

Two older checks changed with the behaviour:
- inc7d's "pytm: needs tm/model.py" now runs at size M; a new check asserts N/A at size S (MF-30);
- rel084's version check accepts 0.8.4 or later, as rel083's does.

**Terminal-only.**
- `tests/corpus/run.py` and `tests/install/dryrun.py` need test keychains. This release changes nothing they test (the checker, the Keychain, the policy), but the operator runs them before the push.
- The real-engine suite does not need a rerun: no confined run changed.

## Limits and what is left

- **Not checked yet:** the critic-run limit and the cost budget (2.1 "Budget"). They need Amendment 4 section 6.
- **Residual risk in phase 9.** "No residual risk added or changed since the last acceptance" is checked through the unfixed image set (0.8.2), the gate's only record of residual risk. Lines under `## Residual risk` in the security report are documentation and are not read.
- **Weakening is a heuristic** (fix 5).
- **Between codes,** the state rests on the journal, which the agent cannot write (the hook and the sandbox refuse it; tested). A process outside the agent's sandbox that can write `.sdlc/` can also write the validator cache, as before.
- **Increment 1b** (the policies, the decision inbox, `DECIDE`) is next. `POLICY-ACCEPT` and `FIX-LANE` will use the same journal.
