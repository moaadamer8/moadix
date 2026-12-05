# 0.9.10: fix before escalating and AUTO-REOPEN (row 18)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, row 18: Amendment 5 part 2 (section 10, item 2), sections 3.1, 3.2 and 3.2.1, rulings R6 and R7 (decided 2026-11-28). The build order of 2026-12-05 puts it after 0.9.9 and before row 10. It waited for the fix lane, built in 0.9.2.

**Status before.** Checked against the code on 2026-12-05:
- **Built in 0.9.1:** the AUTO-REOPEN that a `DECIDE` relaxation needs (12.4), carried on the DECIDE line, with R6's count per issue. A fourth cycle is refused.
- **Not built:**
  - the agent's own AUTO-REOPEN request and its rules;
  - the phase 4 rules of 3.2.1;
  - the fix-attempts check of 3.1.

## What was decided while building

- **AUTO-REOPEN is opt-in** (confirmed by the operator, 2026-12-05). It needs `auto_reopen: on` in `autonomy.yaml`, adopted by the operator, like `auto_close` in 0.9.0. A product that adopted autonomy before 0.9.10 does not get it until the operator adopts the key. So that this costs no extra step, every autonomy proposal the agent writes states the key (the operator's ruling):
  - the guide tells the agent to put `auto_reopen: on` in every autonomy proposal, including a new one for a product that adopted autonomy before;
  - the proposal lint (0.9.5, run when a proposal is written and by the preflight) flags an autonomy proposal that does not state the key;
  - ADOPT itself does not refuse one, because `auto_reopen: off` stays the operator's choice.
- **AUTO-REOPEN requests are not proposals.** `.sdlc-proposals/reopen/` is left out of the files ADOPT adopts and the lint reads, as `inbox/` is. Otherwise a request still waiting would count as a proposal awaiting the operator, and would hold the phase.
- **The request** is a file, `.sdlc-proposals/reopen/<name>.yaml`, taken in when the agent's turn ends. This is the same channel as inbox items, because there is no code-free command path for the agent. One request at a time.
- **Two kinds of refusal.**
  - A request that breaks a rule of 3.2 is refused and becomes an escalation (section 3: "A request that breaks a rule is refused and becomes an escalation"). The gate writes an inbox item itself (kind auto-refused, `source: gate`) and removes the request.
  - A request the gate cannot judge stays, and REVIEW says why. That covers a malformed request, a finding the gate does not know, a target that is not a closed earlier phase, and autonomy not adopted. Those are the agent's to fix, not the operator's to decide.
- **"The gate's path map confirms the fix touches the target phase's paths."** The request declares every file the fix will change. Each one must be owned by the target phase in the scope's phase table, and by no mandatory gate. The hook already limits writes to the current phase's paths. While the target is open again, it auto-closes only if its commits since the reopen changed the declared paths, its own `sdlc/<label>/` contract files, the always-allowed paths and nothing else. Anything more needs the operator's APPROVE or a new request.
- **"Inside the approved requirements."** The gate checks what it can mechanically:
  - a PRD acceptance criterion is phase 2's and a UX decision is phase 6's, both mandatory gates, so neither a target nor a path can be theirs;
  - a collapsed phase is not reopened, because its collapse was a ruling;
  - an inbox item the operator answered cannot be a request's finding, because the answer is a ruling.

  Whether a fix inside a phase 3 or 5 document changes a requirement in substance is still the gap critic's to judge.
- **R6's count.** "A cycle is one fix attempt with its re-run checks, and every AUTO-REOPEN for that issue counts as one cycle." The issue is the request's `finding`. A request's cycle number is:
  - the reopens already counted for the issue (DECIDE's and the agent's, one budget);
  - plus the attempts the request lists;
  - plus one.

  A request whose cycle would be more than three is refused. The inbox item it becomes carries the issue's history: every earlier reopen, with its ledger seq, phase and cycle.
- **The fix lane is preferred.** A request to reopen phase 7 for code only, from a lane phase (8 to 10c), stays unless it says `why_not_lane`. For example, the fix adds a runtime dependency, which the lane forbids.
- **Phase 4, which threat model to compare.** The one phase 4 was last closed on. The replay keeps the commit each reset phase was closed on, for any reopen (the operator's, DECIDE's or the agent's). So the comparison runs whenever phase 4 closes by itself after a reopen. It does not run only after the agent's reopen.
  - **Weakening** (3.2.1: removing, narrowing or downgrading a SEC-ID, a threat's severity or a mitigation):
    - a SEC-ID removed;
    - a severity lowered or dropped;
    - a mitigation requirement or threat removed, or rewritten rather than extended (the old text is no longer part of the new);
    - a trust boundary or STRIDE category dropped.

    A rewrite may be harmless. The gate cannot tell, so it escalates.
  - **Unresolved critical or high risk:** a SEC-ID added, or whose severity rose, that is critical or high and whose status is not mitigated (or resolved, closed, fixed). A SEC-ID added with no `**Severity:**` counts too, because the gate cannot tell (UNKNOWN counts as FAIL). The operator already approved the SEC-IDs that did not get worse, so they are not re-escalated.
  - **What either does:** it keeps phase 4 from closing by itself. The operator's APPROVE 4 still works and sees the reason in REVIEW. The agent proposes an inbox item (kind risk).
  - **Field names** (confirmed by the operator, 2026-12-05). The threat model format has no severity field, so the gate reads the first of `Severity`, `Risk`, `Risk rating` and `Residual risk`. The status is `Current status` (phase B) or `Status`. The plan logs GF-4: add a `Severity` field to the template and to check-threat-model, so the gate no longer depends on wording.
- **"Mandatory security checks are never bypassed."** A check a DECIDE ruled broken passes a phase by itself (0.9.1), but not a phase 4 the agent reopened. Security findings are already never waived without the operator: DECIDE refuses a confirmed high, and nothing waives by itself.
- **The audit trail:**
  - the journal line, then the ledger line that countersigns it, with the finding, the paths, the attempts, the cycle, the commit it was taken on and the commit the phase was closed on;
  - the commits;
  - a "Gate actions: AUTO-REOPEN" section in `.sdlc/decisions.md`, the registry the gate renders. DECIDE's reopens are listed there too.

  A phase 4 that closes by itself after a reopen records `threat_model_changes` (the base, the SEC-IDs added and the ones strengthened) in its AUTO-CLOSE.

## The fixes

**1. Fix attempts (3.1)** (`gate/inbox.py` `attempts_of`, `validate`, `ingest`, `render`).
- An item with an option of effect `waive` or `proceed-past` needs `attempts`, a list of `{fix, rerun, failed}`, with an optional `commit`. A commit must exist in the repository.
- Under fix-all, an item with a waive option and severity MAJOR is refused when the gate takes it in. DECIDE's own refusal stays.
- `.sdlc/DECISIONS-PENDING.md` lists the attempts, and marks the items the gate wrote.

**2. The request** (`gate/reopen.py` `parse`, `judge`, `process`; `gate/auto.py` `advance` calls it under the journal lock; `gate/inbox.py` `add_gate_item`, `review_text`).
- **What the gate checks:**
  - the target: not mandatory; a phase of the scope, closed (APPROVED, PROCEED-PAST or AUTO-CLOSED, never COLLAPSED), earlier than the current one;
  - the finding: a verifier or critic finding with a severity in its evidence, SF-n or SEC-n in the phase 9 report, SEC-nnn in the threat model at HEAD, a carry, a validator failing in the current phase's fresh result, or an open inbox item. For phase 4 only, also `new-risk:<slug>`, with `evidence` cited as path:line at HEAD;
  - the paths: no gate state or other protected path; owned by the target and by no mandatory gate;
  - the lane rule;
  - R6.
- **When it passes:** `AUTO-REOPEN <phase>` goes in the journal, and phase.yaml and the registry are rendered again.

**3. The replay** (`gate/state.py`).
- `AUTO-REOPEN` is a gate verb. Its integrity rule differs from the other gate verbs': the target must be a closed (not collapsed) phase earlier than the current one, never a mandatory gate, and the line's `from_phase` must be the current phase. Anything else is an integrity failure.
- It resets the phases as REOPEN does, carries included, and counts `1 + attempts` toward R6.
- The state gains:
  - `_reopen_history`: the history per issue, from DECIDE reopens too;
  - `_auto_reopen`: the open request, cleared when its phase closes or the operator reopens;
  - `_prior_commits`: what each reset phase was closed on.

**4. Clean** (`gate/auto.py` `clean`; `gate/reopen.py` `undeclared`, `threat_model_changes`). Three changes:
- the declared-paths rule;
- the phase 4 comparison;
- no ruled-broken check for a phase 4 the agent reopened.

**5. Settings** (`gate/auto.py`): `auto_reopen: on|off` in `autonomy.yaml`. ADOPT refuses any other value.

**6. The agent's guide** (`commands/coverage.md`, generated from `gate/contract.py`): fix attempts; the request, its fields, its refusals and R6; phase 4's rules.

## Tests

**`tests/rel0910`, new, 63 checks, all passing (run on its own, 56 s).** Groups:
- **attempts (7):**
  - a PROCEED-PAST item with no attempts refused, with what to list;
  - a nonexistent commit refused;
  - an item with attempts taken in, with them;
  - an item offering neither needs none;
  - the pending file shows them;
  - under fix-all, a MAJOR offered for waiver refused, while a MAJOR without a waiver option, and a MINOR with one, are taken in.
- **request (26):**
  - not adopted: the request stays, and REVIEW says so;
  - ADOPT refuses `auto_reopen: maybe`;
  - the proposal lint flags an autonomy proposal without `auto_reopen`, and not one with it (a waiting reopen request is not read as a proposal);
  - five requests that stay with their reason (a glob path, an unknown finding, an unknown inbox item, a later phase, an unknown field), and REVIEW naming them;
  - escalations for a mandatory gate (2), a path that is phase 7's, gate state, an answered item and a collapsed phase, each a gate-written inbox item;
  - a passed request:
    - AUTO-REOPEN 3, cycle 2 of 3 with one attempt listed;
    - phases 4 to 7 draft;
    - phase 3's file writable, where it was denied before, and phase 2's still denied;
    - the registry entry;
    - countersigned by the next DECIDE, with the state unchanged;
    - the R6 count and history;
  - a forged AUTO-REOPEN 2 in the journal is an integrity failure;
  - the fix lane: the request stays, and is taken with `why_not_lane`;
  - the Stop hook takes a request.
- **scope (4):**
  - the declared path and `sdlc/3/` are not counted;
  - an undeclared phase 3 file is counted, and keeps the phase from closing by itself;
  - no other phase has an open reopen.
- **r6 (4):**
  - cycle 3 of 3 allowed (two attempts listed, then this reopen);
  - the next refused and escalated, with the history;
  - one budget shared with DECIDE.
- **tm (15):**
  - a new risk with evidence past a file's end stays;
  - phase 4 reopened for `new-risk:`, and its closed commit kept;
  - weakenings: removed, downgraded, mitigation narrowed, trust boundary dropped, STRIDE dropped;
  - unresolved: a new high risk not mitigated, a new SEC-ID with no severity, a severity raised to critical;
  - the control (a mitigation extended, a new high risk mitigated, a new low one);
  - `clean()` on phase 4: a weakening keeps it open, a ruled-broken check does not pass it, and with only additions it records `threat_model_changes` and has no threat-model reason.
- **docs (7).**

`clean()` needs a fresh validator result, which the fixtures cannot produce for phases 3 and 4. The scope and tm groups give `clean()` a fresh result in process (they replace `gate.validation.read`), and every other check of `clean()` runs as it does in the gate.

**Changed.** `tests/rel091` (71 checks, all passing): its fixture items that offer a waiver or a PROCEED-PAST now list one fix attempt. Its decide group adopts fix-all after taking in its items, because a MAJOR offered for waiver is now refused when the gate takes it in. DECIDE's own fix-all refusal is still what that check tests.

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree (in this session, before the commit): `run-all: 37 suites, 37 passed, 0 failed, 0 not run; 2523 checks; 1519 s`. Among them gate2 300 (check-static and check-hardcoded-state clean), rel090 65, rel091 71, rel095 33 and rel0910 63.

**Terminal-only.** `/bin/bash tests/run-all.sh` (step 2 of the INSTALL section). Nothing in 0.9.10 touches what the Terminal-only suites test (the checker, the Keychain, the managed policy, the real engine); they were not run in this session. The first real AUTO-REOPEN on task-tracker, after `auto_reopen: on` is adopted, is the end-to-end test.

## Limits and what is left

- **Whether a fix changes a requirement in substance.** A rewrite of a phase 3 or 5 sentence that changes what the product does is not caught mechanically. The gate checks ownership; the gap critic judges the text.
- **Threat model reading is by fields.** A weakening written as a new SEC-ID that replaces an old one is caught (the old one is removed). A severity written in prose, or a mitigation moved to another field, is not read as one.
- **Single request.** A second request waits until the first is taken or refused.
- **Not in this increment:** Amendment 5's critic-run limit and cost budget for fix attempts ("within the phase's critic-run limit and cost budget", 3.1). Those wait for Amendment 4 section 6, the cost and status work in row 12.
