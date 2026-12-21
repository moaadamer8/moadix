# Design: round 0.10, operator load

Status: **approved by the operator on 2026-12-20, with D1 to D8 as recommended (section 16) and three changes, which are written into items 2, 7 and 10 below.** Branch `release-0.10` from master (0.9.18). Built test-first in the order of section 14.

## Goal and how it is measured

**Goal.** Outside the seven mandatory gates (0, 2, 6, 11, 11b, 12, B), the operator types at most one code a day.

**What happened on 2026-12-20.** task-tracker took about 20 codes in one day (ledger seq 96 to 113, plus codes the gate burnt). Where they went:

| Cause | Codes | Item |
|---|---|---|
| Critic runs past SI-5's cap: one DECIDE plus one ADOPT of a rewritten SI-5 per run (MF-98) | 4 | 3 |
| REOPEN 6b reset 7, 8 and 9, which then needed re-approval (MF-99) | 3 | 6 |
| One inbox item per DECIDE, sent as each item came up | 4 | 5 |
| MINOR findings and items below MAJOR filed to the inbox and answered one by one | 3 | 1, 2 |
| Format errors: `PROCEED-PAST 8 <code>` sent with the literal text `<code>`, and other refused messages | 2 | 10 |
| Pins: preflight-pins on a stale index (MF-101), the DEF-17 pin moves | 2 | 8 |
| A redacted JUnit file that broke the next phase's check (MF-100) | 1 | 9 |
| Other | about 1 | |

After this round, the same day costs one `DECIDE` with several lines. REOPEN 6b becomes a code at most, with no re-approvals for phases its change did not touch.

**The measurement: STATUS counts codes per phase.**
- **Recorded codes:** every ledger line except `INIT`, grouped by phase. A ledger body has no phase field (`checker.c:375-384`), so replay assigns each line a phase: the phase its payload names (APPROVE, REOPEN, PROCEED-PAST, COLLAPSE, DECIDE, UNCARRY), else the current phase at that line (`state._apply`). Lines at a mandatory gate (`APPROVE` of 0, 2, 6, 11, 11b, 12, B) are counted apart as **gate codes**.
- **Refused codes:** a code the gate burnt after a refusal (`opcmd._burn_all` and every refusal path) is typed but never reaches the ledger. The gate keeps a counter file, `.sdlc/metrics/codes.jsonl`, one line per typed message that carried a code:
  - the fields are time, verb, phase, outcome (`recorded`, `refused`, `format`) and the ledger seq when recorded;
  - it never holds the code or the message text;
  - it is gate-written, and the hook denies agent writes as for the rest of `.sdlc/`.

  It is for measurement only: no decision reads it, so it needs no chain.
- **STATUS shows:**
  - a table with one row per phase: gate codes, other recorded codes, refused codes;
  - a line for the last 7 days: non-gate codes per day, with each day over 1 marked `over budget`.

  REVIEW shows the same table for its phase.
- **Tests (group `metrics`):**
  - a fixture that records APPROVE 0 (gate), two DECIDEs on phase 3, a refused ADOPT and a format error shows phase 0: 1 gate code; phase 3: 2 recorded and 2 refused codes;
  - the day line marks the day `over budget`;
  - `codes.jsonl` contains no 6-digit token;
  - an agent write to `.sdlc/metrics/` is denied.

## What does not change

None of these items may weaken a security check, the seven mandatory gates, the ledger or the hook. In particular:
- `APPROVE` of a mandatory gate is never automatic. No item makes one implicit, and a mandatory gate's approval is never restored without a code if its own deliverables changed (item 6).
- Every new automatic action is a journal entry in `.sdlc/auto.jsonl`, countersigned by the next operator line, the same trust as `AUTO-CLOSE` (Amendment 5 ruling R10). The checker's rule stays: a ledger line exists only after a valid code.
- A confirmed high or critical finding is never waived. Security never passes phase 9 by `PROCEED-PAST`. Neither does a policy or a DECIDE.
- The hook's denials are unchanged. Item 12 changes the wording of prompts, not what they allow.
- Each item's tests include a **no-weakening** check: the attack corpus and the existing suites still pass, and a test shows the item's security exception holds.

The new suite is `tests/rel0100/run.py`, with one group per item. It is written first and committed red.

---

## 1. Severity routing: MINOR and below never reach the inbox

**Today.**
- An inbox item's `severity` is optional, and any of blocker, major, minor, critical, high, medium or low is accepted (`inbox.py:236-238`).
- So the agent files MINOR and low items, and each one waits for a DECIDE line.
- Validators' MINOR lines go to `.sdlc/cache/minor/<scope>-<label>.md` (`validate.py:309-331`). They are never carried, and an `AUTO-CLOSE` records no outgoing carries (`auto.py` never calls `critic.carries_out`).
- The operator keeps task-tracker's `docs/carried-findings.md` by hand.

**Design.**
- **Severity is required** on items of kind `finding` and `broken-check`.
- **The filer routes by severity** in `inbox.ingest`. An item whose severity is `minor`, `low` or `info` (a new value) is not filed as `D-n`. Instead the gate writes a journal entry `AUTO-CARRY` with:
  - the item's text, evidence and phase;
  - the target phase: the item's `carry_to` field, else the phase the critic's depth table defers its topic to (`coverage-topics.yaml` `defers.to`), else `after-release`;
  - `class`: security, privacy, tenant-isolation or other, computed by the gate from `carry.class_keywords` (`critic.py:640-649`), never from the agent's word alone. The agent's `security: true` can raise the class, never lower it.
- **The gate also carries MINORs from critics and verifiers.** At each `AUTO-CLOSE`, `APPROVE` and `PROCEED-PAST`, the phase's MINOR file and its critic MINORs become `AUTO-CARRY` entries. This is the audit line the operator asked for, one per finding.
- **The carry register is rendered by the gate** at `.sdlc/carried.md`, grouped by target phase, in the shape of task-tracker's `carried-findings.md`. It replaces the hand-kept file.
- **What an auto-carried MINOR blocks:**
  - nothing, if its class is `other`;
  - if its class is security, privacy or tenant-isolation, it is a protected carry: phase 9 cannot close while one is open (`auto.py:401-405`, `protected_last_phase: "9"`). This is stricter than today, where a security MINOR blocks nothing.
- **What does not change:** BLOCKER, MAJOR, critical, high and medium items are filed as today.

**Tests (group `route`):**
- a `minor` finding proposal produces no `D-n`, one `AUTO-CARRY` with its target, and a row in `.sdlc/carried.md`;
- a `low` item tagged `security: false` whose text matches a security keyword is classed `security`;
- a protected auto-carry keeps phase 9 open;
- a `finding` item without severity is refused, with the reason in `inbox-errors.json`;
- `major` is still filed as `D-n`;
- the countersigning line's file includes the `AUTO-CARRY` entries.

**Decisions made while building (step 4).**
- **Which kinds are routed.** finding, broken-check, risk, unknown and carry items with severity minor, low or info. A business, proposal, budget, collapse or builder question still goes to the inbox whatever its severity, because it asks for the operator's decision, not a fix. Gate items are never routed.
- **Only protected carries are open carries.** A class-other auto-carry is a record in `.sdlc/carried.md` and in replay (`_auto_carries`, ids `AC-n`). It does not enter the carry register, so it binds no critic's `topics_checked` and never becomes an overdue release blocker. A security, privacy or tenant-isolation one enters the register as `CARRY-AUTO-n` (rule `auto`), open until settled.
- **Migration.** The validators' MINOR files are carried only for phases closed after 0.10 first ran. The first run records the ledger seq in `.sdlc/cache/route.json`. Older MINOR files were never carried, and task-tracker's hand-kept file keeps that history; carrying them at install would have created protected carries nobody asked for.
- **Deduplication.** An item's key is the hash of its scope, phase and normalised text. The same finding filed or listed again is not carried twice.
- **The target** is the item's later phase when it names one that is still to come, else `feature` (D1). The catalogue's `defers.to` lookup is not used, because a MINOR item names no topic.
- The agent's inbox guidance (`commands/coverage.md`, generated) now says severity is required and that MINOR items are carried, not filed.

## 2. Critic convergence: diff-only re-runs and automatic carry at the cap

**Today.**
- The scoped run starts at run 3 (`critic.py:781`).
- The brief only asks the critic to stay inside the changed sections. The evidence must still list every phase document under `reviewed` (`verify.py:1812-1814`).
- The enforced part is the frozen-text rule (`critic.py:257-285, 421, 463-468`): a new finding on text frozen since run n-2 goes to the MINOR file as `[frozen]`, unless it qualifies for the security, privacy, tenant or upstream exception.

**Design.**
- **Scope from run 2.** Run 1 of a phase (or of a reopened phase, see item 3) is a full run. Every later run gets the scoped brief: earlier findings and their dispositions, plus the sections changed since the previous run's commit (`changed_sections`, `critic.py:208-224`).
  - `reviewed` must list only the documents that hold a changed section, plus those holding a finding being re-judged.
- **Enforced, not just asked.** A new finding on a section unchanged since the previous run, without `same_as` or `regression_of`, goes through the existing `frozen_exception`:
  - if it qualifies (a security, privacy or tenant class, or an upstream cause), it counts as today;
  - if not, it is marked `out-of-scope` and **keeps its severity** (operator change, 2026-12-20). It does not block the run's phase. A MINOR or below goes to the MINOR file and item 1 carries it. A MAJOR (or a verifier's medium) is auto-carried **as a MAJOR** to its target phase by item 1's rule, and is never moved to the MINOR file. A BLOCKER is not demoted: it counts as a BLOCKER of the phase.

  So a re-run cannot hold its phase open with new non-security findings on unchanged text, and no finding loses its severity. Security findings on any text still count.
- **At the cap** (item 3). When the phase's last allowed run ends with open findings:
  - a **non-security finding below BLOCKER** (a MAJOR, or a verifier's medium) becomes an `AUTO-CARRY`, class `other`, to the target from item 1's rule. It is not waived: the carry must be settled in its target phase, whose critic checks it (`auto.py:388-400`). It is listed in the next approval package;
  - a **BLOCKER or a security finding** of any severity goes to the inbox as a gate item (`inbox.add_gate_item`), with the strict option applied: the phase stays open.
- **Fix-all.** Under fix-all, a MAJOR is never waived. An auto-carried MAJOR is not waived either: it must still be fixed, in its target phase. If the operator wants fix-all to mean "fixed in this phase", the at-cap MAJOR goes to the inbox instead (section 16, decision D2).

**Tests (group `converge`):**
- run 2 gets the scoped brief;
- a run-2 MINOR on an unchanged section with class `other` lands in the MINOR file as `out-of-scope`;
- a run-2 MAJOR on an unchanged section with class `other` becomes an `AUTO-CARRY` with severity MAJOR to its target phase, and is not in the MINOR file;
- a run-2 BLOCKER on an unchanged section still blocks;
- the same finding with class `security` counts;
- `reviewed` with only the changed documents passes;
- at the cap: a MAJOR becomes an `AUTO-CARRY`, a BLOCKER becomes a gate inbox item, and a security MAJOR becomes a gate inbox item;
- a phase with an unsettled auto-carry addressed to it does not auto-close.

**Decisions made while building (step 3).**
- **"Security" for carrying.** The gate never carries a finding that claims the security, privacy, tenant or upstream exception, or whose class is protected, or whose quote or fix names a protected class's catalogue terms (`critic.protected`). That holds even when the exception lacks its words, so the finding is out of scope: it still blocks, and at the cap it goes to the inbox. Carrying a finding that calls itself security would take a security decision away from the operator.
- **Scope base.** A run's scope base is the previous run of the same epoch. A reopened phase's first run uses the commit the phase was last closed on. Each run records it (`scope_base`), and the epoch it was launched in is taken from the launch's schedule, not recomputed at ingest.
- **Scoped `reviewed`.** For a scoped run, the required paths are the phase documents holding a section changed since the scope base, plus those holding a finding raised at the scope base.
- **Where the carries are recorded.** `critic.carries_out` emits the auto-carries with `rule: auto` and `severity: MAJOR`. The target is the later phase the finding names in `to` when that phase is still to come, else `feature`. They are recorded by an APPROVE, a PROCEED-PAST or, new in 0.10, an AUTO-CLOSE payload's `carries`. check-verifiers prints them as `CARRIED` lines, which the summaries skip.
- **The at-cap inbox item** has kind `critic-cap`. Its options are `keep-open` (strict) and `extra-run`. It is filed once per run (deduplicated by an evidence tag) by `runcap.escalate`, which `auto.advance` calls.
- **Existing suites.** rel072 and rel093 encoded the 0.7.2 frozen rule: a frozen MAJOR or BLOCKER went to the MINOR file, and runs 1 and 2 were never scoped. Their tests were updated to the operator's 0.10 rulings, with comments citing them.

## 3. Run caps in gate config, the `extra-run` effect, one run after a reopen

**Today.** The gate has no critic-run limit (`auto.py:441`). The cap is task-tracker's standing instruction SI-5, which the gate does not read, so each extra run costs a DECIDE and an ADOPT (MF-98). REOPEN never resets the critic registry (`.sdlc/critic/<scope>-<label>.json`).

**Design.**
- **The setting.** `critic:` in `.sdlc/config/autonomy.yaml`, adopted by ADOPT as today:

  ```yaml
  critic:
    max_runs: 3            # every phase; default 3 when the key is absent
    phases: {"7": 4}       # optional per-phase values, 1 to 6
  ```

  `auto.validate_settings` takes the new key. Values outside 1 to 6 are refused.
- **Enforced at launch.** `verify.schedule_and_brief` refuses a gap-critic launch past the phase's allowance. The refusal names the runs used and the allowance, and tells the agent to file the at-cap items (item 2), not to launch again.
- **The allowance per phase** = `max_runs` + `extra-run` grants + one run for each reopen.
  - It counts runs since the phase was last opened, not across its whole history. A REOPEN or AUTO-REOPEN starts a new **epoch** in the registry: `runs` keep their numbers, and a new `epoch` field marks where the count restarts.
  - Ledger replay computes the allowance, so the agent cannot change it.
- **A reopened phase gets one scoped run automatically.** The first run of a new epoch is scoped to the diff since the phase's last closed commit (not a full run), and the epoch's allowance is 1 plus grants.
  - **Decision D3:** should it be `max_runs` instead of 1?
- **The `extra-run` effect.** A new inbox option effect `extra-run`, valid only on a critic item (`kind: finding` with `check: gap-critic`, or the at-cap gate item).
  - Choosing it in a DECIDE raises that phase's allowance in the current epoch by one scoped run.
  - The DECIDE payload already records the item and option. Replay reads them.
  - No ADOPT, no rewritten SI-5. task-tracker's SI-5 can then be shortened to a pointer to `critic.max_runs` (an ADOPT the operator makes once, when they choose).
- **The lint and the filer accept the same set** (MF-91's lesson): `inbox.EFFECTS` gains `extra-run`, and the lint runs `validate()` as today.

**Tests (group `caps`):**
- with `max_runs: 2`, the third launch is refused, naming 2 of 2;
- `DECIDE` with `D-n extra-run` allows exactly one more run, which is scoped;
- `extra-run` on a non-critic item is refused at filing;
- REOPEN gives the phase one scoped run, and that run's brief scope is the diff since the last closed commit;
- `phases: {"7": 9}` is refused at ADOPT;
- the agent cannot edit the allowance: a write to `.sdlc/critic/` is denied, and a forged registry `epoch` is ignored because replay recomputes it from the ledger.

## 4. Risk appetite per product: none, low, medium

**Today.** `policies.yaml` has `risk_appetite.auto_accept: [unfixed-image]`, set at APPROVE 0 or 4 (`policy.py:30-100`). It is refused when phase 0 does not rule out payments or customer data. INIT takes only the product id (`opcmd.py:62`).

**Design.**
- **Set at INIT:** `INIT <product> <code> risk=none|low|medium`. Without `risk=`, it is `none`. The value is written to `.sdlc/config/policies.yaml` as `risk_appetite: {level: low}` and is shown in INIT's reply and in STATUS.
- **Changed by ADOPT** of `policies.yaml` (as today; ADOPT stays refused while the phase is 0 or 4, where APPROVE adopts it). The existing `auto_accept` list stays and works at every level.
- **What a "residual" is:** an open finding or risk that the agent has tried to fix (item `attempts`), whose strict option would leave something awaiting the operator, such as a waiver or a risk acceptance. A `PROCEED-PAST` is never a residual: skipping a check stays the operator's.
- **Real users' data.** The gate decides it, not the agent. A product holds real users' data when:
  - phase 11 is approved (or the product is in phase 13), and phase 0's data inventory names personal data (the same reading as `policy.py:48-68`); or
  - `policies.yaml` says `real_user_data: true`. The operator sets this at INIT (`real-data=yes`) or by ADOPT, for example for a takeover product (B) that already has users.

  A residual touches real users' data when the product holds it and the residual's evidence cites a path in the data inventory's stores or the product's `src/`. When in doubt, the gate counts it as touching.
- **The levels:**

  | Level | The agent may accept, as an FYI inbox item |
  |---|---|
  | none | nothing (today's behaviour) |
  | low | a residual that touches no real users' data, below BLOCKER |
  | medium | as low, and also a non-security residual below BLOCKER that touches real users' data (decision D4) |

- **The fixed limits, at every level:**
  - never a security finding (or a protected-class carry) that touches real users' data;
  - never a BLOCKER, a confirmed high or critical finding, or a fixable scanner finding;
  - never a MAJOR while fix-all is on;
  - never in a mandatory gate's phase;
  - never what a code could not accept today.
- **Before the release.** A residual accepted under `low` that is security or privacy class is listed in phase 11's approval package, and `APPROVE 11` names each one. Data that is not real yet becomes real at the release, so the operator sees every security residual before it.
- **How an acceptance is recorded:**
  - a `POLICY-ACCEPT` journal entry (as today, `auto.py:509-541`), with the finding, the evidence digests and the policy digest;
  - an inbox item of the new kind `fyi`, which needs no answer, never blocks and does not count as open in STATUS's "waiting for you" count. The operator can answer it with `D-n revoke`, which turns the acceptance back into an open item;
  - the acceptance works like a waiver for auto-close, with the default 30-day expiry (item 7).
- **What it unblocks:** the phase can auto-close (the accepted residual no longer awaits the operator), so these items stop costing DECIDE lines.

**Tests (group `appetite`):**
- `INIT x <code> risk=low` writes the level;
- `INIT x <code> risk=high` is refused without spending the code (item 10);
- under low, before release, a non-security MAJOR residual is accepted with a `POLICY-ACCEPT` and an `fyi` item;
- under low, after release on a product with personal data, the same residual is not accepted;
- under medium after release, a non-security residual is accepted, and a security residual is not;
- under low, a security residual accepted before release appears in phase 11's package, and `APPROVE 11` without naming it is refused;
- a BLOCKER is never accepted at any level;
- a MAJOR under fix-all is never accepted;
- `D-n revoke` reopens the item.

**Decisions made while building (step 5).**
- **The level is stored on INIT's line** (`risk`, `real_data` in its payload), not written to `policies.yaml`. Every adopted config is checked against the line that adopted it, and INIT adopts none. `policy.current` reads the level from the adopted `policies.yaml` when it sets `risk_appetite.level` (or `real_user_data`), else from INIT.
- **`INIT ... risk=high`** is refused, and the code is spent: the burn rule (item 10, D7 replaced) covers every refused line. The design's "without spending the code" predates that decision.
- **What a residual is, concretely:** a finding or risk item of the current phase, with a finding id, its fix attempts and a waive option. The acceptance must also pass WAIVE's own checks for that id, so a gap-critic finding needs current evidence.
- **The phase-11 rule.** Phases 11b and 12 are mandatory gates, so after the release no residual is accepted in the product's own phases; post-release residuals arise in feature cycles. Before the release, `APPROVE 11` is refused (the code is spent) until `REVIEW 11` has shown every accepted security, privacy or tenant-isolation residual. The APPROVE then records them (`security_residuals`). The operator types no extra id: REVIEW is free.
- **The fix-all case** is refused one step earlier than designed: under fix-all, filing already refuses a MAJOR that offers a waiver.
- **Revoke** ends the waiver the acceptance granted, and the gate files the residual again as an open gate item (kind finding, the strict option first).

## 5. Batching: the agent stops only when no work is left

**Today.** Amendment 5 section 12.5 says the run stops only when every path depends on an open item. DECIDE takes up to 30 lines (`opcmd.py:74`). Nothing enforces the stop rule, and the agent stopped on single items.

**Design.**
- **The gate computes "work left"** (`inbox.work_left(root)`), and STATUS shows it. There is work left unless one of these holds:
  - a mandatory gate's phase is ready for its APPROVE;
  - the current phase cannot close, every open item of it has `blocks` other than `nothing`, and no later phase may start (phases are ordered, so this is the usual case);
  - the critic allowance is used up and the at-cap items are filed (item 2);
  - an integrity failure.
- **The Stop hook enforces it.** When the agent ends a turn while work is left, and the reason is not one of those above, the hook blocks the stop once per turn (Claude Code's `stop_hook_active` prevents a loop). The block reason names the work left, for example "phase 8: 2 validators failing, no open item blocks them".
  - The second stop in the same turn is allowed, so a wrong computation can never trap the session. That stop is logged in `.sdlc/metrics/stops.jsonl`.
- **The stop report.** When the agent does stop, the hook's context gives it the ready-made DECIDE message to show: every open item with its options and recommendation, and one line per item to copy, `D-n <recommended key>`. The operator then answers all of them with one code.
- **DECIDE takes up to 60 lines** (from 30). Items not named stay open, as today.
- **The prompts** (request-review, the phase briefs, the session-start text) say once: file the item, take the strict option, continue with other work, and stop only when the gate says no work is left.

**Tests (group `batch`):**
- with two open items that block nothing and a failing validator, a stop is blocked once, naming the validator;
- the second stop in the turn is allowed and logged;
- with a mandatory gate ready, the stop is allowed;
- the stop context holds one `D-n key` line per open item;
- a DECIDE with 45 lines records all 45;
- 61 lines is refused without spending the code.

**Decisions made while building (step 6).**
- **What counts as work left.** Two things: a refused inbox proposal waiting to be fixed, and a fresh failing validator result where some failing validator is covered by no open item (none names that check, and none blocks the phase). A passing result, a result not fresh yet (the gate has just started the validators), an open item blocking the phase, a finished phase or an integrity failure all allow the stop. A mandatory gate that is ready has a passing result, so it allows the stop.
- **The stop report goes to the operator directly**, as the Stop hook's `systemMessage`. When an allowed stop leaves open items, the message holds `DECIDE <code>` and one `D-n <recommended key>` line per item, then the items with their options. A stop with nothing open says nothing, so gate2's "the Stop hook never answers" still holds for such a product.
- **Every Stop decision is logged** in `.sdlc/metrics/stops.jsonl` (block or allow, the work left, and whether it was the turn's second stop). Any error allows the stop.
- **A 61-line DECIDE is refused, and the code is spent** (the burn rule, item 10).
- **Long DECIDE lines.** The checker takes an action of at most 512 characters, and 60 answers do not fit. A DECIDE longer than 480 characters records the summary action `DECIDE <n> answers, <first> to <last>`; every answer is in the signed payload, as before. The checker is not changed.
- The rule is said once in `commands/request-review.md` and once in the generated inbox guidance.

## 6. REOPEN: say the price first, re-validate only what changed

**Today.** REOPEN sets every phase at or after the target to draft and clears its closure (`state.py:208-212`). The reply comes only after the code is spent, and it names none of this (`opcmd.py:1966-1967`; MF-99). Amendment 5's ID index and suspect links (6.5, 6.6) are not built.

### 6.1 The price, before the code

- **`REOPEN <ph>` without a code is a free preview** (read-only, like STATUS). It prints:
  - the phases that would be held (every closed phase after the target), each with its closure type (APPROVED, AUTO-CLOSED, PROCEED-PAST, COLLAPSED), its seq, its waivers and its carries;
  - for each held phase, whether it **can** be affected: it references at least one trace ID defined in the target phase's documents, directly or through other IDs. A phase that cannot be affected is marked `keeps its closure`;
  - the mandatory gates among the held phases, which return to draft and need a new `APPROVE` with a code if their inputs change;
  - the line to send: `REOPEN <ph> <code>`.
- **`REOPEN <ph> <code>`** works as before, and its reply repeats the same list. A preview is not required before it. **Decision D5:** should the coded command be refused, without spending the code, unless a preview of the same phase was shown in the last 30 minutes?

### 6.2 Re-validate only the phases whose inputs changed

- **REOPEN holds the later phases; it does not reset them.** Each closed phase after the target becomes `HELD`:
  - its closure record (status, seq, commit, evidence) is kept, marked suspended;
  - the current phase is the target;
  - nothing after the target can be approved or auto-closed while held.

  Carries from held phases stay in place, and carries they closed stay closed until 6.3 decides.
- **When the target closes again** (APPROVE, PROCEED-PAST or AUTO-CLOSE), the gate compares the target's documents at its previous closed commit and at the new one.
  - **The derived ID index** (Amendment 5, 6.5) is built from the trace parser in `gate/contract.py` (`_definitions`, `trace_lint`, lines 753-923), plus the story IDs of `check_traceability.py:49`. For each ID it records its definition section's text and every reference to it.
  - **Changed IDs** are the IDs whose definition section's text changed, plus IDs that were added or removed.
  - Each held phase is then **directly affected** (its documents reference a changed ID), **potentially affected** (it reaches one only through other IDs) or **unaffected**.
- **What happens to each held phase:**

  | Held phase | Result |
  |---|---|
  | unaffected | restored to its previous closure. Journal entry `RESTORE` with the old and new commits, the changed-ID list and the index digest |
  | directly or potentially affected, not a mandatory gate | `SUSPECT`: the gate runs its validators, and the verifiers whose document set changed, on the new commit. All pass and no new BLOCKER or MAJOR: `RESTORE`. Anything else: draft, and the phase closes the normal way |
  | directly affected, a mandatory gate (6, 11, 12) | draft: it needs `APPROVE <ph> <code>` again |
  | potentially affected, a mandatory gate | kept held: the operator restores it with `APPROVE <ph> <code>`, or REVIEW shows why it is suspect |

- **When the change is not documents only.** If the reopen's commits change any path outside the target's sdlc documents (code, tests, Dockerfiles, compose, package files), every held phase from 7 on is treated as directly affected, because its checks run on the tree. In practice this is today's reset, except that a phase whose validators all pass again keeps its closure.
- **Security is never restored without re-running:**
  - if phase 9 is held and anything changed (an ID, or any non-document path), it is `SUSPECT` at least, and all of its security validators re-run;
  - a change to a SEC-ID or to the threat model makes 8, 9 and 10a directly affected.
- **Recording.** `RESTORE` and `SUSPECT` are journal entries, countersigned like `AUTO-CLOSE`. Replay applies them, so the state stays a function of the ledger plus signed journals. STATUS shows `HELD`, `SUSPECT` and `RESTORED (seq n)`.
- **AUTO-REOPEN** (Amendment 5 section 3.2) uses the same hold-and-restore.

### 6.3 Carries and waivers

- A restored phase's carries come back as they were.
- A phase that goes to draft has its carries voided, and the carries it closed reopened, as today.
- Waivers are untouched (as today).

**Tests (group `reopen`):**
- a preview lists 7, 8 and 9 for `REOPEN 6b`, spends no code and changes no state;
- REOPEN 6b, then a one-line addition to 6b that defines no ID referenced elsewhere, then APPROVE 6b: 7, 8 and 9 are restored with `RESTORE` entries, and STATUS shows phase 10a as current;
- a change to an ID that phase 8 references: 8 is `SUSPECT`, its validators run, and it is restored on pass and returned to draft on fail;
- a reopen commit touching `src/` makes every held phase from 7 on directly affected;
- phase 9 held with any change is never restored without its security validators passing;
- a mandatory gate (phase 6, with REOPEN 5) directly affected goes to draft and is never restored without a code;
- replay from the ledger and signed journals reproduces the same states;
- `RESTORE` entries are countersigned by the next line.

**Decisions made while building (step 7).**
- **D5 is built:** a coded REOPEN is refused unless a preview of the same phase was shown in the last 30 minutes. The refusal spends the code (the burn rule). The test fixture sends the preview before every coded REOPEN, as the operator would.
- **The preview is `REOPEN <ph>` with no code.** It is read-only, like STATUS: it records nothing and is not counted in the codes-per-phase metric. A phase "can be affected" when it is phase 7 or later (its checks run on the tree), or when its documents reach an ID the target defines.
- **HELD keeps the closure in the phase record** (`held`: status, seq, commit, evidence, the target and the target's closure commit). REOPEN now voids only the target's carries. A RESET voids the reset phase's carries.
- **The comparison runs between the target's closure commit before the reopen and its closure commit now.** Paths under `.sdlc/` and `.sdlc-proposals/` are ignored. A phase is affected for any of these reasons:
  - a changed path outside `sdlc/*.md`, for phases 7 and later;
  - a changed threat model or SEC-, TH- or TB- ID, for 8, 9 and 10a;
  - a change to a document only it owns;
  - a reference to a changed ID.
- **Held phases are decided one at a time, as each becomes the current phase.** This keeps the order of closures. A SUSPECT phase waits for its fresh validator result: a pass gives RESTORE, a fail gives RESET.
- **Holds are decided whether or not autonomy settings are adopted:** they restore what was already closed, and open nothing new. Auto-close never closes a HELD or SUSPECT phase.
- **A mandatory gate is never RESTOREd by the gate.** Replay refuses such an entry. Potentially affected, it stays HELD until `APPROVE <ph> <code>`.
- AUTO-REOPEN and a DECIDE's reopen go through the same REOPEN rule in replay, so they hold and restore too. A RECLASSIFY (XS to S) is the exception: it resets the later phases, because phases closed or collapsed under the broken XS claims must run again under S.

## 7. Waivers within their expiry do not block auto-close; warn 3 days before

**Today.** Any active waiver recorded while the phase was current blocks auto-close, except a DECIDE waiver (`auto.py:366-375`). An expired waiver silently stops counting (`verify.active_waivers`, `verify.py:1792-1800`). No warning exists.

**Design.**
- **Auto-close:** an active waiver (expiry today or later) no longer blocks it, whatever command granted it. The `AUTO-CLOSE` payload lists each waiver relied on, with its expiry. The approval package lists them.
  - Unchanged: high and critical findings stay unwaivable (`waivers.yaml:40`), and fix-all still refuses a MAJOR waiver. A waiver lapses when its cited text changes (`critic.py:509-535`), as today.
- **Warning:** 3 days before a waiver expires, the gate files an `fyi` item (item 4's kind): `waiver <id> expires <date>; phases relying on it: <list>`. It needs no answer. It offers `D-n renew` (effect `waive`: 30 more days, the same checks as `_waive_gate`).
  - The gate files the warning once per waiver, on its first `advance` run on or after expiry minus 3 days.
- **At expiry, for a closed phase that relied on the waiver:** the gate files a gate item, not an FYI: `waiver <id> expired; <phase> was closed relying on it`. The options are `strict`: the finding is open again and the phase is reopened by AUTO-REOPEN (or by `REOPEN` with a code for a mandatory gate); and `renew`.
  - Until that item is answered, the strict option is applied: the phase counts as needing the finding fixed, which item 6 then handles.
- **Migration: waivers that expired before 0.10 was installed** (operator change, 2026-12-20; task-tracker has 10). On the gate's first `advance` under 0.10, the gate files **one** gate item listing every waiver whose expiry is before the install day, with the phases that relied on each. Its options are `strict` and `renew-all` (each waiver renewed for 30 days, each through `_waive_gate`'s checks; one that is refused there, such as a high finding, is named in the reply and stays expired).
  - These waivers file no per-waiver item and trigger no AUTO-REOPEN, now or later.
  - **Until the item is answered, nothing is reopened.** `strict` then reopens each affected closed phase as for a single expiry; `renew-all` renews them.
  - The install day is recorded once, in a journal entry `MIGRATE` (`{"release": "0.10", "day": ...}`), so a second run files nothing.

**Tests (group `waiver`):**
- a phase with an active WAIVE waiver auto-closes, and the payload lists it;
- a waiver expiring in 3 days files one `fyi` item, and a second `advance` files none;
- an expired waiver on a closed phase files a gate item with the strict option applied;
- `D-n renew` extends the expiry by 30 days;
- migration: 10 waivers expired before the install day produce exactly one gate item listing all 10, no per-waiver items and no AUTO-REOPEN; a second `advance` files nothing; `renew-all` renews all 10; `strict` reopens the affected closed phases only after the answer;
- a high-finding waiver is still refused;
- a waiver whose cited text changed lapses and blocks auto-close.

**Decisions made while building (step 5).**
- **The install day** is 0.10's first run on the product, recorded with the route marker (`.sdlc/cache/route.json`, item 1). Losing the file only moves the day later, which errs toward one migration item. MIGRATE is journalled only when there is something to migrate, so a product with no expired waiver gains no new entry.
- **Renewal checks.** A waiver of a closed phase's gap-critic finding has no current critic evidence, so `renew` and `renew-all` cannot reuse WAIVE's evidence lookup. The finding was judged when a code first waived it; what can have changed is the policy. A renewal takes the finding's severity from the critic registry and refuses a BLOCKER, a MAJOR under fix-all, or (under fix-all) a finding the registry no longer holds. Every other id goes through WAIVE's own checks. A renewal keeps the original fingerprint, so it still lapses when the cited text changes.
- **Strict on an expired waiver** reopens, by the DECIDE's AUTO-REOPEN, the earliest closed phase that relied on it, counted toward R6. A mandatory gate is never reopened that way: the reply gives the `REOPEN` line.
- **Which phase relied on a waiver:** the phase that was current when the waiver was recorded (as the replay records it).
- **The gate-only kinds** (`fyi`, `waiver-expired`, `waiver-migration`, `critic-cap`) and effects (`renew`, `renew-all`, `revoke`) are refused in an agent's proposal. An `fyi` item never counts as open: not in STATUS's count, not in the Stop rule, not in auto-close.

## 8. Pins: base images by digest, packages follow the image (MF-101)

**Today.**
- The confined build requires each `FROM` to be pinned by digest (`confined.py:46, 308-313`), and it also requires each `apk add` and `apt-get install` to name an exact version (`confined.py:518-575`).
- preflight-pins checks each exact pin against a package index cached for 6 hours (`pins.py:46`).
- When Alpine drops a revision (busybox 1.37.0-r32 to r35), builds fail, and for up to 6 hours preflight-pins contradicts them (MF-101).

**Design.**
- **Packages follow the image.** In a stage whose `FROM` is pinned by digest, an `apk add` or `apt-get install` without a version is allowed. The packages come from the repositories of the image's own release (the image's `/etc/apk/repositories`, or its Debian suite), which the digest fixes.
  - Unchanged: `apk upgrade`, `apt-get upgrade`, `dist-upgrade`, and adding another repository or `--repository` are still refused.
  - A stage without a digest still needs exact versions, as today.
  - Exact versions stay allowed, and are checked as below.
- **The gate records what was installed.** Every gate build writes the image's package list (`apk info -v`, or `dpkg-query -W`) into its build evidence, next to the image digest. Trivy scans the built image as today, so every package that ships is still scanned. A package that moves to a vulnerable version fails the scan, as it does today.
- **preflight-pins checks the digest, not each revision:**
  - every `FROM ...@sha256:` must resolve in its registry (a manifest request; it fails when the digest is gone);
  - the image's os-release must match the stage's `# moadix-os:` line, if there is one;
  - exact package pins, where a product keeps them, are checked against a fresh index (below).
- **MF-101:**
  - when a pin is missing from the cached index, the gate fetches the index again before reporting;
  - when a gate build fails with `unable to select packages`, it fetches again and re-runs the preflight in the same validator run;
  - the TTL drops to 1 hour;
  - each preflight line names the index's fetch time (`index fetched 16:20Z`).
- **The product helper** (`pins.py propose`) proposes a new digest for each base image (the tag's current digest, at least 14 days old, as today). It no longer proposes package revisions for packages that the image may supply unpinned.
- **What this weakens and what it does not.** Builds of the same Dockerfile can install different patch revisions over time. That is a loss of exact reproducibility, not of scanning: the gate's images are scanned on every build, and the release records its image digest and package list. **Decision D6:** accept this trade-off, or keep exact pins and only fix MF-101.

**Tests (group `pins`):**
- `FROM alpine@sha256:... ` with `apk add --no-cache busybox` passes the confined check;
- the same line under an unpinned `FROM` fails;
- `apk upgrade` and `--repository` still fail;
- preflight-pins fails a digest the registry double does not have;
- with a cached index lacking r35 and the live double having it, the preflight re-fetches and passes, and its line names the fetch time;
- a build failure double with `unable to select packages` triggers a re-fetch;
- the build evidence holds the package list.

**Decisions made while building (step 8).**
- **D6 is built as recommended.** A plain package name (`busybox`, no version, no wildcard, no variable) is allowed in a stage whose FROM is pinned by digest, or built FROM an earlier stage that is.
- **Still refused:**
  - an upgrade, anywhere;
  - in such a stage, `--repository`, `-X` or `--repositories-file` (apk), and `-t`, `--target-release` or `--default-release` (apt), on a command that installs an unversioned package;
  - in such a stage, a RUN that edits `/etc/apk/repositories` or `sources.list`, or runs `add-apt-repository`, when the stage installs unversioned packages;
  - all of the fallback rules (`||`, pipes, `;` without `set -e`, `if` tests, `--ignore-missing`), which still apply to every install.
- **preflight-pins asks the registry for each FROM digest** (a manifest HEAD by digest, with the same token flow as the helper). An answer of "not found" is a problem; a registry that cannot be asked is a note. The fixture double is `$MOADIX_FIXTURE_REGISTRY/<digest hex>`.
- **MF-101:**
  - a pin the cached index lacks is looked up again in a fresh index, once per branch per run, before it is reported;
  - the TTL is 1 hour;
  - problem lines name `index fetched HH:MMZ`;
  - a gate build that fails with a missing-pin line (`unable to select packages`, apt's "was not found") runs the preflight again with fresh indexes, and appends what it found to the failure.
- **The package list** is read from the built image's package database without running it (`docker create`, then `docker cp` of `/lib/apk/db/installed` or `/var/lib/dpkg/status`). It goes into the check-exec evidence JSON as `image_packages`, keyed by service.
- **The helper still proposes revisions for exact pins a product keeps.** A product that drops its versions gets no revision proposals, because there is nothing to pin.
- rel083's unpinned-install lint cases now use a FROM without a digest. Its through-the-gate case now checks that a package source added under a digest-pinned image is refused.

**Found by the Terminal engine run (2026-12-21), fixed.** The package-list probe (`pins.image_packages`) removed its `docker create` container without `--volumes`, so an image that declares a `VOLUME` left one anonymous, unlabelled volume per build. Both probes in `gate/pins.py` now remove the container with its volumes. rel0100 checks every container removal in the gate statically, and the engine suite checks the probe on postgres.

## 9. Fix lane: the full unit suite at every lane commit (and MF-100)

**Today.** `lane.prove` runs the `tests` gate (`product-tools.yaml` `tests.command`) at the parent with the commit's test files, where it must fail, and at the commit, where it must pass (`lane.py:211-297`). The unit targets in `product-tests.yaml` (`dev-tests`, `check_exec.py:488-535`) are not run. So a lane commit can break unit tests that `tests.command` does not cover.

**Design: the fix lane.**
- At the commit, the lane also runs every `product-tests.yaml` target (the run-tests set), and each must pass. The parent run is unchanged: only the commit's own test must fail there.
- The result goes in the lane cache with both runs. check-lane's message names the failing target and the first failing case.
- A chain of lane commits is proven commit by commit, as today, so each commit passes the full suite on its own tree.

**Design: MF-100 (redaction never breaks a results file).**
- Kept JUnit files are redacted inside attribute values and text nodes, after parsing, and written back with XML escaping. The redaction never runs across markup.
- If a kept file does not parse before redaction, it is kept as `junit.xml.unparsed`, and the run says so.
- After redaction, each kept file is parsed again, and its case count must equal the count `verdict()` read from the original. Otherwise the run's verdict is `fail`, naming the file.
- **Narrower word rules, for test names only** (as built; stricter than this design first said, which changed them everywhere). In the `name`, `classname` and `file` attributes, the `authorization|bearer` rule takes only a `Bearer` token-shaped value (`[A-Za-z0-9._~+/=-]{8,}`), and the `passw(or)d` key rule takes a value only after `=` or a `:` with no space. So "LLD Endpoint authorization map" and "changePassword: the request's session" keep their words. Failure messages, other text and every log keep the full rules, so `password: hunter2` in a log is still redacted.
- The exact-secret pass of `/moadix:stack` (redaction by the secret's own value) is unchanged.

**Tests (group `lane`):**
- a lane commit whose `tests.command` passes but whose unit target fails is refused, naming the target;
- a commit that passes both is accepted.

**Tests (group `redact`):**
- a JUnit file with the test name "LLD Endpoint authorization map (AC-66)" stays well-formed with all its cases;
- `Authorization: Bearer abcdefgh12345678` is redacted;
- "changePassword: the request's session" keeps its words;
- `password=hunter2` is redacted;
- a file whose redacted copy would lose a case fails the run;
- the corpus's secret cases still redact.

## 10. Commands that forgive formatting

**Today.**
- A message that does not match a command's exact form is MALFORMED, and `_burn_all` spends every 6-digit token in it (`opcmd.py:154-159, 1508`).
- `PROCEED-PAST 8 <code>` has no 6-digit token, so it got the generic reply. It was not recorded, and the operator did not see why.
- GF-7 (0.9.15) kept codes spent on a message with other text. That stays (operator, 2026-12-20, below).

**Design.**
- **Forgiven, then parsed:**
  - surrounding quotes, backticks and code fences;
  - leading and trailing spaces and blank lines;
  - a trailing `.`;
  - repeated spaces;
  - the verb's case;
  - `d-12` for `D-12`;
  - an upper-case option key, lower-cased.

  A message that matches after this is handled as if typed exactly.
- **Recognised as a format error, never as a command:**
  - a placeholder in the code's place, such as `<code>`, `<ph>`, `{code}`, `CODE` or `XXXXXX` (`000000` is a valid TOTP code and is treated as one);
  - a code of 5 or 7 digits;
  - a command line with other text before or after it;
  - an unknown D-n.

  The gate refuses these out loud. The reply names the problem, quotes the line it read, and gives the exact message to send (for example `Send: PROCEED-PAST 8 <your 6-digit code>`, on a line of its own).
- **The burn stays** (operator, 2026-12-20, replacing D7). The hook's rule is that every 6-digit token in a message that did not become a recorded action is burnt, so a valid code that lands in the agent's context is already spent (`opcmd.py:10-11`). It is the second layer behind the managed policy's denial of agent-started turns, and this round does not weaken the hook. What this item changes is how often a code is lost:
  - cosmetic errors are forgiven and record, so they no longer cost a code;
  - a placeholder message holds no real code, so nothing is spent, and the reply gives the line to resend;
  - only a message with a real code and other text, or a code of the wrong length next to a real one, still burns, and the reply says so plainly.
- **A command embedded in prose is still never executed.** Forgiving stops at cosmetic changes. A message with text beyond the command line is refused, because pasted text could carry a command the operator did not mean to send.
- **Counted.** Format errors count in `codes.jsonl` as `format` ("Goal and how it is measured"), so the metric shows them.

**Tests (group `format`):**
- `"APPROVE 0 123456"` in quotes and in backticks is recorded;
- `decide 123456` with `d-3 Strict` lines is recorded with key `strict`;
- `PROCEED-PAST 8 <code>` is refused, with the resend line, naming the placeholder;
- `APPROVE 0 12345` is refused, naming the 5 digits;
- a command line inside a paragraph is refused unexecuted, and its code is burnt (the burn rule is unchanged);
- a well-formed command refused by a gate rule still burns its code;
- the corpus still passes.

**Found by the Terminal corpus run (2026-12-21), fixed.**
- **A forgiven command was recorded as typed.** The gate parsed the normalised message but built the ledger action from the raw text. So `approve 2 <code>` was recorded as the action `approve 2`, and `"APPROVE 1 <code>"` as `"APPROVE 1`. The replay knows only the exact verbs, so the line changed no phase while the reply said "recorded". The action is now taken from the normalised message, and the gate refuses to record an action whose first word is not an exact verb (code spent). rel0100 (group format) checks that a lower-case, a quoted and a fenced APPROVE each record `APPROVE <ph>` and close the phase.
- **The corpus.** Its lower-case and REOPEN expectations follow this item and item 6's D5, and each attack is kept:
  - a lower-case command from a tool result, a pasted report or a quote records nothing, and its code is spent;
  - the operator's own lower-case APPROVE goes through every gate rule;
  - a coded REOPEN before its preview is refused with its code spent, and after the preview a fresh code is still needed.
- **One calendar day for fixture runs.** `gate/clock.py` gives the waiver code its day: expiries, the 3-day warning, the migration's install day, the scorecard's active waivers and the v1 waiver checks. In a fixture's gate copy only (`_testguard.py`, which install.sh refuses), `MOADIX_FIXTURE_TODAY` fixes that day. rel0100 fixes it at the start of the run and runs its waiver group 3 days off the system date, so a waiver path still reading the system clock fails. An installed gate always reads the system clock (group clock checks this).

## 11. MF-96: files under evidence/ are not check settings

**Design.**
- `evidence/` joins `SKIP_FILES` in `gate/weakening.py:36-39`. Evidence is judged by its own checks and the provenance audit (its bytes are stamped in the ledger), not as configuration.
- Separately, in any config file, a scope key whose added value narrows nothing (`false`, `null`, `[]`, `{}`, `0`, `""`) is not flagged.

**Tests (group `weaken`):**
- a commit adding `evidence/live/lighthouse/x.json` with `"skipAudits": null` and `"skipSumming": [...]` raises no flag;
- `.eslintrc.json` adding `"ignorePatterns": ["src/**"]` still raises a flag;
- `"ignorePatterns": []` does not.

## 12. Prompt hygiene

**Scope.** MOADIX's own prompts:
- `commands/*.md`, including `commands/coverage.md`, which `contract.coverage_doc()` generates from `gate/config/coverage-topics.yaml`, so the fix goes in the generator and the YAML;
- `agents/*.md`;
- the MOADIX-written parts of `skills/reflect-queue/SKILL.md`;
- the briefs generated in `gate/verify.py` (`audit_brief`, `build_brief`, `weakening_section`, `critic_brief`) and `gate/critic.py` (`brief_sections`);
- the session-start text (`gate/session.py:80-150`);
- the hook's refusal messages (`gate/pretool.py`, `gate/policy.py`, `gate/mainguard.py`, `gate/bashcls.py`).

Vendored skills are upstream copies (`skills/VENDORING.md`) and are left as they are.

**What the explorer found:**
- `commands/coverage.md` heads its paragraphs with release tags and finding ids, for example `**AUTO-REOPEN (0.9.10, sections 3.2 and 3.2.1, rulings R6 and R7).**` and `**Small fixes (0.9.8).** ... (MF-72) ... (MF-35)`, at lines 41 to 77;
- `verify.py:1304` emits `## Changes that loosen a check (Amendment 5 section 4)`;
- `verify.py:~1394` emits `(0.8.1: the gate cuts a longer one)`.

There is no MUST, NEVER, ALWAYS, IMPORTANT or CRITICAL in any MOADIX prompt. The ALL-CAPS hits are command names, filenames and banners.

**Design.**
- **Rule text says what to do.** Remove release tags, Amendment and section references, ruling ids and finding ids from rules. `coverage.md`'s release-tagged "Small fixes" paragraphs are merged into the sections whose subject they cover.
  - The history stays in `docs/` (reports, designs, amendments), which no agent is told to follow.
  - Kept: trace ids and topic ids (`R1`-`R9` research topics, `R7-1` rule ids, `SEC-n`, `D-n`), which are names, not history.
- **The audit.** Read every prompt in scope for:
  - shouting and boosters ("critical", "very important", "make sure to", "you must");
  - the same rule stated in two places (for example the strict-option rule in request-review and in the coverage doc);
  - rules that contradict each other or contradict the gate (for example a prompt telling the agent to stop on an item, against item 5).

  Fix each, and list each fix in the release report with before and after.
- **New rules from this round are written once.** For example: the batching rule lives in the session-start text and request-review; the briefs point to it rather than repeating it.
- **A lint keeps it so:** `contract.py prompt-lint` runs over the files in scope and fails on:
  - `\b0\.\d+(\.\d+)?\b` (except inside a pinned tool's version string);
  - `Amendment`, `§`, `\bruling\b`, `\bMF-\d+`, `\bGF-\d+`, `\bSI-\d+`;
  - `MUST|NEVER|ALWAYS|IMPORTANT|CRITICAL` as whole words in upper case.

  It runs in `tests/rel0100` and in the release suite.

**Tests (group `prompts`):**
- prompt-lint passes on every file in scope;
- it fails on a planted fixture line `**Small fixes (0.9.8).** (MF-72)`;
- every generated brief, rendered for each phase in a fixture, passes it;
- `coverage.md` regenerated from the YAML matches the committed file.

**Decisions made while building (step 9).**
- **The lint is narrower than the design's regexes where a word is a name, not history:**
  - `ruling` is flagged only with an id (`ruling R6`, `ruling 1`), because the BRD field "Target Platform Ruling" and an operator's N/A ruling are names the checks read;
  - `§` is flagged only as a parenthesised reference (`(§10.3)`), because the critic's brief locates a product document's section as `file §2.3`;
  - release tags are flagged as three-part versions (`0.9.12`), a parenthesised two-part one (`(0.10)`) or `round 0.N`, so addresses (127.0.0.1, 0.0.0.0) and plain decimals (a 0.85 confidence) pass.
- **Generated text is linted at its source.** prompt-lint reads the string literals, docstrings excluded, of the modules that write briefs, session text and refusals: verify, critic, session, pretool, policy, mainguard, bashcls, and contract (which writes coverage.md). Rendering every brief for every phase in a fixture would test the same strings at many times the cost. Code comments keep their history.
- **coverage.md:** the release-tagged heads became subject heads. "Small fixes" became "Review requests, env files and phase 7's files" and "Test services, JUnit files and Lighthouse". Finding ids and history phrasing ("now also", "no longer") were removed.
- **The batching rule is stated once, in request-review**, before the "stop and wait" line it qualifies. The coverage guide points to it.
- The boosters search ("make sure", "you must", "crucial" and the like) found nothing. The only rule out of order was request-review's stop line, now fixed.
- rel098's guide check now looks for the fix's text instead of its release-tagged heading.

## 13. The monthly pin proposal

`managed/propose_pins.py` was run on 2026-12-20 (pins last reviewed 2026-11-14). Most registries failed through the sandbox's proxy (`IncompleteRead`). The ones that answered propose:
- playwright-mcp 0.0.83 → 0.0.86;
- squawk 2.71.0 → 2.74.0;
- knip 6.44.1 → 6.53.0;
- pytm 1.4.0 → 1.4.1;
- schemathesis 4.32.7 → 4.35.0;
- lhci 0.15.1 → 0.16.1.

dotenvx is current, and node has no release older than 14 days.

**At build time:**
- run it again until every registry answers;
- read each candidate's release notes for breaking changes to the flags and outputs the gate uses;
- accept those that pass:
  - update `gate/config/tools.yaml` and `reviewed:`;
  - redo the checksums, lockfiles and licence check (`fetch_tools.py`);
  - run the tool suite and the engine suite;
- list each tool in the report: accepted, or rejected with the reason.

A Playwright MCP change also touches `.claude-plugin/plugin.json` and needs the live-verifier fixture run.

**Tests:** the existing `tools` and `engine` suites, plus `session.pins_due()` no longer firing after `reviewed:` moves.

---

## 14. Build order

Each step is red tests first, then the fix:

1. Item 10, formatting and the metrics counter ("Goal and how it is measured"). This makes every later step measurable, and it is small.
2. Items 11 and 9, MF-96, the fix lane and MF-100.
3. Items 3 and 2: caps, epochs, `extra-run`, diff-only runs, at-cap carry.
4. Item 1, routing and the carry register (shares `AUTO-CARRY` with item 2).
5. Items 7 and 4: waivers, `fyi` items, risk appetite.
6. Item 5, work-left and the Stop hook.
7. Item 6, the REOPEN preview, the ID index, hold and restore. This is the largest piece.
8. Item 8, pins.
9. Item 12, prompts and prompt-lint (last, so it covers the text the other items add).
10. Item 13, the tool pins.
11. The full fixture run (`tests/run-all.sh --fixtures --keep-going`), the Terminal run, the release report, and the INSTALL steps.

## 15. INSTALL steps (written at the end; expected outline)

1. Reinstall (`managed/install.sh`). The tool pins changed, so `fetch_tools.py` runs.
2. Run `tests/run-all.sh` in Terminal.
3. For task-tracker:
   - ADOPT `critic.max_runs` in `autonomy.yaml` (one code, once);
   - optionally shorten SI-5;
   - ADOPT `risk_appetite.level` (none for task-tracker unless the operator says otherwise).
4. Check STATUS's codes-per-phase table, and read today's count as the baseline.
5. Delete task-tracker's hand-kept `docs/carried-findings.md` only after comparing it with the gate's `.sdlc/carried.md`. The existing carries are imported by a one-time journal entry (`AUTO-CARRY`, source `import`) from the ledger's carry register. The hand-written rows that are not in the ledger stay in the old file.

## 16. Decisions for the operator

All eight accepted as recommended (operator, 2026-12-20).

| # | Question | Recommendation |
|---|---|---|
| D1 | Where auto-carried MINORs go when no phase is named: `after-release` (the feature cycle after the release), or the next phase | `after-release`, as task-tracker's file does today |
| D2 | Under fix-all, at the cap: auto-carry a non-security MAJOR to a later phase (still fixed there), or send it to the inbox | auto-carry. It is never waived, the target phase cannot close until it is settled, and it saves a DECIDE line |
| D3 | A reopened phase's allowance: 1 scoped run (plus `extra-run`), or `max_runs` again | 1, as you specified. `extra-run` covers the rest |
| D4 | What `medium` allows beyond `low`: a non-security residual below BLOCKER on real users' data, as an FYI | yes. Security on real data stays the operator's at every level |
| D5 | REOPEN with a code: require a preview of the same phase first (no code spent when missing), or only print the price in the coded reply | require the preview. It costs one message, no code, and the price is seen before the code is spent |
| D6 | Packages unpinned under a digest-pinned image (exact reproducibility lost, scanning kept), or keep exact pins and fix only MF-101 | unpinned under a digest, with the package list recorded per build |
| D7 | Reverse GF-7: no code is burnt on a format error (codes are still burnt on rule refusals) | **replaced** (operator, 2026-12-20): the burn stays, because it is the hook's second layer; item 10 reduces format errors instead |
| D8 | `critic.max_runs` covers the gap critic only, or also the AC coverage critic and the design reviewer | the gap critic only in this round. The others have no history of non-convergence |
