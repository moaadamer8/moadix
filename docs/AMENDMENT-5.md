# Amendment 5 (2026-11-21, revised 2026-11-28, 2026-12-04 and 2026-12-05) — Autonomy: the operator directs, MOADIX runs the workflow

Extends DESIGN.md and Amendments 1–4; overrides them where they differ. Proposed by the operator on 2026-11-21; revised with the operator's rulings and autonomy direction on 2026-11-28; operator policies and the decision inbox (section 12) added on 2026-12-04. Nothing here is built.

Build only after one product has passed every phase on the current design. Every part is off by default and is turned on per product through ADOPT.

## 0. Goal and principles

Goal, in the operator's words: "I initialize a product, provide its initial business context, approve the seven mandatory milestones, and let MOADIX execute the remaining SDLC work independently. I want to direct the engineering team, not operate the engineering workflow."

Three levels of autonomy:
- **Execution:** the agent does routine work without asking.
- **Validation:** the agent checks its own work, fixes failures and re-verifies. Passing must never come from weakening a check (section 4).
- **Escalation:** the agent escalates only a business decision, a significant architectural trade-off, an unresolved risk, a mandatory gate, or an authorization outside its scope. Apart from the mandatory gates, an escalation goes to the decision inbox and does not pause the run (section 12).

Unchanged: the agent never silently waives a finding, bypasses a mandatory check, invents a business decision, or acts on production. Accepting a risk, skipping a failing check and changing the gate's governance stay operator decisions with a code. The operator may make the first of these in advance, through the risk-appetite policy approved at phase 0 or 4 (12.1).

## 1. The seven mandatory gates

Always an explicit `APPROVE <ph> <code>`, never automatic, whatever any policy file says (ADOPT refuses such a file):

| Phase | Name | The operator decides |
|---|---|---|
| 0 | BRD | Vision, target users, purpose |
| 2 | PRD | Feature scope and behaviour |
| 6 | UX | Experience, screens, design |
| 11 | Release | Shipping to real users |
| 11b | Store release | App Store / Google Play publishing (mobile only) |
| 12 | Retro | Lessons learned and improvements |
| B | Baseline | The takeover assessment of an existing product |

Ruling R1 (2026-11-28): phase 9 is not on this list.

### 1.1 The approval package

At a mandatory gate, the agent prepares one package: the deliverables, the decisions taken since the last gate (including every auto-closed phase with its counts and MINORs file, every `POLICY-ACCEPT`, and every inbox item answered since the last gate), the inbox items still open, the assumptions, the open risks, and the exact line the operator must send. Reporting progress never needs an approval.

## 2. Clean phases close themselves

Policy in `.sdlc-proposals/autonomy.yaml`, adopted with `ADOPT <code>` into `.sdlc/autonomy.yaml`. Default when adopted: every phase not in section 1.

### 2.1 What "clean" means

All must hold on the current commit (ruling R2: clean means clean):

| Condition | Detail |
|---|---|
| Validators | Every validator PASS. One FAIL or UNKNOWN is not clean. |
| Verifiers | Every scheduled verifier has current evidence. |
| Findings | No open BLOCKER or MAJOR, no high or medium design-review finding. MINORs do not count. |
| No exception | No waiver, no PROCEED-PAST, no frozen BLOCKER in this phase. |
| Risk acceptance | Nothing awaits operator acceptance: in phase 9, no unaccepted unfixed scanner finding (0.8.2) and no residual risk added or changed since the last acceptance. |
| Carries | Every carry addressed to this phase is settled. |
| Questions | Every question has an operator answer, or is an inbox item whose strict option the phase's deliverables apply (12.6). |
| Proposals | Nothing pending in `.sdlc-proposals/` that the phase relies on. A policy proposal in phase 4 always needs `APPROVE 4` (12.1). |
| Decision inbox | No open item leaves something awaiting the operator in this phase: an unaccepted risk, a waiver or a `PROCEED-PAST` (12.6). |
| Budget | Inside the critic-run limit and the cost budget. |

If any fails, the phase needs one operator command, and only one (section 5).

### 2.2 Recording

The gate's worker closes the phase; the agent cannot request it. Ledger line type `AUTO-CLOSE`, signed, with validator and evidence digests, the policy digest and finding counts.

Ruling R10 (2026-12-04): **countersigned, not signed without a code.** The checker keeps its rule that a ledger line exists only after a valid operator code. The gate writes `AUTO-CLOSE`, `AUTO-COLLAPSE` (and later `POLICY-ACCEPT` and `FIX-LANE`) to the gate-only journal `.sdlc/auto.jsonl`, and they take effect at once. The next operator command the gate records signs every pending journal entry: the entries go to `.sdlc/auto-signed/<seq>.jsonl`, and the line's payload carries that file's sha256 (the checker caps a payload at 16 KiB). Between codes the state rests on files the agent cannot write, the same trust APPROVE places in validator results. Built in 0.9.0. It can never be read as an `APPROVE`. `STATUS` shows `AUTO-CLOSED`. `REOPEN` works on it as on an approved phase.

Ruling R3 (2026-11-28): no `pause_after`. The run keeps going until something needs the operator.

## 3. Actions the agent may take without a code

Each is requested by the agent with a code-free command, checked by the gate against the rules below, and recorded as a signed ledger line of its own type. A request that breaks a rule is refused and becomes an escalation. Manual operator use of each command stays.

### 3.1 Fix before escalating

On any finding, the agent first tries to fix it, re-runs the checks and re-verifies, within the phase's critic-run limit and cost budget. A waiver or PROCEED-PAST request to the operator, written as an inbox item (section 12), must list the fix attempts and why each failed. Under the fix-all policy, a MAJOR is never offered for waiver (12.1).

### 3.2 AUTO-REOPEN

The agent may reopen an earlier phase when a correction belongs there, only if all hold:
- the target is not a mandatory gate (0, 2, 6, 11, 11b, 12, B): reopening one of those is always the operator's `REOPEN` with a code;
- the reopen names the finding that needs it, and the gate's path map confirms the fix touches the target phase's paths;
- the fix stays inside the approved requirements: it does not change a PRD acceptance criterion, a UX decision or an operator ruling;
- the issue's correction budget is not used up (ruling R6): at most three unsuccessful correction cycles per issue, where a cycle is one fix attempt with its re-run checks, and every AUTO-REOPEN for that issue counts as one cycle. After the third, the agent escalates with the history of all three.

Phases reset by the reopen go to draft as today and may auto-close again when clean. The fix lane (Amendment 4 proposal 8) is preferred when it applies, because it avoids the reopen.

### 3.2.1 Phase 4 (threat model)

Ruling R7 (2026-11-28): the agent may AUTO-REOPEN phase 4 whenever needed, including when implementation changes reveal new risks. It updates the threat model, investigates, fixes where the rules allow, and re-runs the security validations. Limits:
- it counts toward R6 like any other reopen;
- it may add or strengthen a security requirement (SEC-ID), never remove or weaken one: removing, narrowing or downgrading a SEC-ID, a threat's severity or a mitigation is a weakening (section 4) and is escalated;
- security findings are never waived automatically and mandatory security checks are never bypassed;
- an unresolved critical or high risk is escalated to the operator;
- every change keeps its audit trail: the ledger line, the commit, and the decision registry entry (6.5).

### 3.3 CARRY-SETTLED (replaces most UNCARRY)

A carry is settled automatically when the target phase's evidence shows the carried item resolved, cited by file and line and checked by that phase's critic. Dropping a carry that is not resolved stays the operator's `UNCARRY` with a code. A carry of a security item can never pass phase 9 either way.

### 3.4 AUTO-COLLAPSE

A phase that demonstrably does not apply is collapsed from an operator ruling already in the ledger: the platform profile from phase 0 (for example 11b for WEB) or the size ruling (for example 10c where the size defaults say so). Any other collapse stays the operator's `COLLAPSE` with a code.

### 3.5 Routine technical decisions

The agent decides technical questions inside the approved BRD, PRD, UX and rulings, recorded as ADRs. A decision that changes cost, scope, a user-visible behaviour or a significant architectural trade-off is escalated as a question.

### 3.6 Questions

Questions are collected into one round per phase where possible and answered with code-free `ANSWER <phase> <round> <text>`, logged by the gate with its hash; the builder's brief quotes the gate's copy (ruling R4).

## 4. Validation must not be weakened

A fix may not pass by loosening a check. The gate flags, and the phase's critic must review, any commit in the phase that: deletes or skips a test or assertion, widens an accepted value, raises a threshold or timeout in a check, narrows a scan or mutation scope, or adds an allowlist entry. A flagged change with no ADR and no critic acceptance blocks auto-close. Allowlists and scope changes stay ADOPT.

## 5. Final behaviour of the commands

| Command | Behaviour |
|---|---|
| `STATUS` | Read-only, no code. |
| `REVIEW <ph>` | Read-only, no code. Lists everything that awaits the operator, including the open inbox items (section 12). |
| `APPROVE <ph>` | Automatic for clean non-mandatory phases (AUTO-CLOSE). Explicit, with a code, at the seven mandatory gates, and for phase 4 when it sets or changes a policy (12.1). `APPROVE 0` and `APPROVE 4` adopt the policies the phase proposes. |
| `APPROVE <ph> WITH-WAIVERS` | Explicit acceptance of unresolved findings. One code also accepts every pending ADOPT, waiver and risk REVIEW listed (Amendment 4 proposal 11). Refused for a MAJOR under the fix-all policy. |
| `WAIVE` | Explicit risk acceptance, after the agent's fix attempts (3.1). Refused for a MAJOR under the fix-all policy. |
| `PROCEED-PAST <ph>` | Explicit authorization. Under the no-skipping policy, only for a check that is itself broken (12.1). Never for security in phase 9. |
| `DECIDE <code>` | New. Answers the decision inbox in one batch: one `D-n <option>` line per item, with one code. An answer may relax a strict choice, and the agent applies it (12.4). |
| `POLICY-ACCEPT` | Not a command. A signed ledger line written by the gate when a risk is accepted under the risk-appetite policy (12.1). |
| `ADOPT` | Explicit approval of governance changes, including a change to a policy after phase 0 or 4. |
| `REOPEN <ph>` | AUTO-REOPEN under 3.2; the operator's code for mandatory gates and anything outside 3.2. |
| `UNCARRY` | CARRY-SETTLED under 3.3; the operator's code to drop an unresolved carry. |
| `COLLAPSE` | AUTO-COLLAPSE under 3.4; the operator's code otherwise. |
| `INIT` | Operator-initiated, once per product. |
| `ANSWER` | Code-free answers to questions, one round per phase where possible. Cannot relax a strict choice (12.4). |

Target: clean phases need no command; any other non-mandatory phase needs at most one code. Outside the mandatory gates, the operator's routine is one `DECIDE` a day.

## 6. Orchestrated phase agents (optional execution mode)

Revised by ruling R11 (2026-12-05). The aim is more reliable autonomous execution with less supervision, not more agents for their own sake. The gate is the workflow engine: it already replays phase state from the signed ledger, schedules verifiers and checks their evidence. This section extends that engine to builders. It adds no new control plane.

### 6.1 Mode

`orchestration: on` in `autonomy.yaml`, off by default. Single-agent execution stays the default for sizes XS and S. Builders are offered for M and L, and for a smaller product when the measured signals call for them:
- the phase's document set, in bytes (the gate already computes it for verifier briefs);
- the number of stories in scope in phase 7;
- critic rounds in the phase;
- compactions in the session.

The thresholds are set by the measurement (6.11). Every autonomy rule in sections 1 to 5 applies the same way in both modes.

### 6.2 Roles

| Role | Does | May not |
|---|---|---|
| Gate | Schedules builders and verifiers, writes every brief, computes the next action, checks every commit and every piece of evidence, decides completion | Rely on any agent's claim that work is done |
| Coordinator (main session) | Thin and stateless: asks the gate for the next action, launches the builder or verifiers the gate names, relays question rounds and inbox items, talks to the operator, starts the next phase when the gate says so (R5) | Write a phase document or product code, act as a substitute builder, or launch anything the gate has not scheduled. The path map refuses its writes to `sdlc/` and product paths. It holds no state the gate cannot rebuild, so a compaction or a new session loses nothing |
| Phase builder (fresh `moadix:phase-builder`) | Executes one phase, one phase 7 task or one fix round, from a clean context | Launch agents, talk to the operator, write outside its write scope |
| Verifier (fresh, as today) | Reviews and writes evidence | Anything else, as today |

Reviewers stay independent from builders: different agents, no shared conversation. The gate decides completion from its own validators and the verifiers' evidence, never from a builder's claim that it is done.

### 6.3 One writer at a time

Exactly one builder writes at any moment, each with a fresh context. Reviewers and critics are readers and may run in parallel, as today.

- **Phases 0 to 6b:** one builder per phase.
- **Phase 7:**
  - A foundation task comes first: the project skeleton, the shared code and the conventions file (formatting, linting, naming, folder layout, error handling, logging).
  - Then one builder per slice of 3 to 5 related stories, built in dependency order. The slices and their order come from the phase 7 task list, checked by the gate.
- **Fix rounds:** a fresh builder, given the findings and their history. A builder is never resumed. Claude Code resumes a subagent only through SendMessage, which the managed policy denies.

### 6.4 The handoff contract

A standardized, versioned contract (`handoff/v1`), generated and enforced by the gate like a verifier's brief (prompt replacement, one-time receipt). The same generator writes the position brief (6.9).

**By reference plus the relevant slice.** A complete copy of every upstream document does not fit a fresh context at size M or L. So the brief lists every upstream artifact by path and digest, and inlines only the slice that the derived ID index (6.5) links to the task: the task's IDs and their upstream closure. The builder may read anything else it needs.

Every builder receives:
- the phase's role, coverage topics and size defaults;
- every relevant upstream artifact, by path and digest, with the relevant slice inlined;
- the operator's approved decisions and rulings, and every ANSWER so far (the gate's copies);
- assumptions in force, with who made each;
- findings to fix on a fix round, with their history;
- dependencies and constraints, including carries addressed to the phase and standing instructions;
- in phase 7, the safeguards' inputs (6.7): the conventions file, the shared-code map and the summaries of finished slices;
- the expected deliverables and their acceptance criteria;
- its write scope.

**Inputs pinned by digest.** The brief records the digest of its input set, as a verifier's brief records its docset. The gate refuses a builder's commit when any of those inputs changed after the brief was written. The builder's work then needs a new brief.

**No repeated work.** Before it schedules a task, the gate checks that the work is not already done: the task's commit exists, and the checks for its scope pass on inputs with the same digests. A done task is not scheduled again.

A change to the contract format bumps its version. The gate refuses a brief whose version it does not support.

### 6.5 Decisions and the ID index

Nothing essential may exist only in an agent's conversation. Every decision lives in an existing source:
- `DISCOVERY.md` Q-n answers;
- ADRs;
- the ledger (APPROVE, ANSWER, DECIDE, WAIVE and the other operator lines);
- `.sdlc/standing.md`.

There is no new authored decisions file. The decision registry is a view that the gate generates from those sources. It extends the registry `.sdlc/decisions.md` that the gate already renders from the inbox and the ledger (0.9.1). The gap critic treats as a finding a decision that a deliverable relies on and that is in none of the sources.

**Derived ID index.** The gate rebuilds an index of every trace ID from the repository, with the same parser as the trace lint. For each ID it records:
- where it is defined (path:line);
- the blob it is defined in;
- the commit it was approved at;
- every ID, test and task that references it.

Agents never write the index. It feeds the brief's slices (6.4) and suspect links (6.6).

### 6.6 Suspect links on change

When the defining section of an approved ID changes, the gate marks what depends on it:

| Status | Meaning |
|---|---|
| Directly affected | References the changed ID |
| Potentially affected | Reaches the changed ID only through other references (transitively) |
| Unaffected | Has no path to the changed ID |

- Nothing is regenerated automatically.
- The next builder's brief lists every affected item. The builder re-confirms or updates each one, and the critic checks that none is left unresolved.
- An approved deliverable is changed only after a targeted review of the items marked affected.
- The rules for reopening still apply: a mandatory gate's phase needs `REOPEN` with a code, and any other closed phase needs AUTO-REOPEN (3.2).

### 6.7 Consistency safeguards for phase 7 slices

Separate builders must still produce one consistent codebase:
- **Conventions:** the gate enforces the linters and formatters named in the conventions file.
- **Shared code:** every brief carries a map of the shared code. A duplicate-code check run by the gate (for example jscpd) fails on repeated code.
- **After every slice:**
  - the full test suite runs;
  - the architecture rules run (for example dependency-cruiser);
  - a consistency review checks the slice against the conventions and the shared code.
- **Memory between slices:** each brief includes a short summary of every finished slice, with the new shared code and ADRs.
- **End of phase 7:** one review of the whole product.
- **Cost:** a token budget per phase, reported in the measurement (6.11).

### 6.8 Write permissions

Each builder may write only its authorized files, as the gate's path map and its brief give them. Shared files (the traceability matrix, the findings register, the decision inbox) are written only through gate-listed operations: append-only entries, each tagged with the builder's receipt. Any other shared-file change needs an operator-approved operation listed in the brief. The gate refuses a commit outside the builder's scope.

### 6.9 Recovery, position brief and failure rule

All progress is persisted: phase status and ledger in `.sdlc/`, deliverables committed per task, the handoff contracts and the receipts stored by the gate.

**Position brief.** The gate writes a short brief of where the product stands:
- the current phase and its next action;
- open findings and carries;
- open inbox items;
- the answers and decisions recorded since the last mandatory gate;
- the input digests.

It is added to the context at session start and after every compaction, in single-agent mode too. A fresh coordinator rebuilds its position from it and from `STATUS`.

**Failure rule.** When a builder dies or a session ends mid-task:
- the dead builder's uncommitted work is discarded, never reused;
- the task restarts from the last commit with a new brief;
- a dirty tree blocks the next launch until it is clean.

A builder that fails twice on the same task blocks that task, which becomes an inbox item (12.3). The run stops only under section 7.

### 6.10 Not now

These are not part of this design. Each needs its own ruling, backed by evidence from the measurement:
- **Parallel writers.** One writer at a time (6.3).
- **Worktrees.** `.sdlc/` is tracked, so a worktree carries a stale copy of the gate's state. DESIGN.md chose separate repos so that the worktree question disappears.
- **Agent Teams.** Teammates message each other, which starts agent turns. The managed policy denies that (invariant 4: SendMessage denied, `crossSessionInbound: refuse`).
- **External workflow engines.** They would be a second control plane outside the managed hooks, against "an unattended run is one session" (section 8).
- **Model per role** (Amendment 4 proposal 17). Only after the measurement.

### 6.11 Prove it before relying on it

Before orchestration is relied on for a real product:
- **Spike:** on the pinned Claude Code version, test:
  - whether an agent can launch agents (the gate refuses it if it can);
  - per-agent permissions and write paths for a builder (`agent_id`, `agent_type`);
  - the compaction hooks under managed settings;
  - a killed builder, and a closed session;
  - a model set per call through the gate's prompt replacement.

  The report states each limit found.
- **Measure:** on clones of onlineMarket, run both modes on the same commit, for one document phase and for phase 7 slices. The metrics are registered before the run:
  - findings at the first critic run;
  - rounds to clean;
  - missed requirements;
  - rework (fix rounds and reopens);
  - tokens;
  - elapsed time.

  The run includes fault injection: a killed builder, a closed session, a changed approved acceptance criterion, and an input changed while a builder works. Builders become the recommended mode for M and L only if they are better on quality and rework at an acceptable cost.

## 7. When the run stops

Ruling R8 (2026-12-04) replaces the earlier list of stop conditions. The run, whether single-agent or orchestrated, stops only when every remaining path depends on an open item (12.5). For example:
- a mandatory gate is ready (with its package, 1.1);
- the release;
- a risk outside the policy with no strict fix, in a phase that every remaining path must pass;
- the only remaining task is blocked;
- the gate reports an integrity failure, after which it refuses every command.

The following no longer stop the run on their own. Each is an inbox item: the agent takes the strictest option (12.3) and continues with the work that does not depend on it.
- a question round;
- a phase that is not clean and needs one code;
- a crossed budget;
- a validator UNKNOWN;
- a builder that fails twice;
- a refused AUTO action.

Any of them stops the run when it leaves no other path.

When it stops, the agent reports the blocking items, each with its recommendation and the `DECIDE` line that would unblock it. It never retries on its own.

## 8. What does not change

The one-time code, the signed ledger, the rule that a confirmed high finding cannot be waived, the rule that security cannot pass phase 9 by PROCEED-PAST, the critic-run limit with the scoped third run, and the denial of scheduled tasks and cross-session messages: an unattended run is one session working until a stop condition.

## 9. Conflicts found and how they are resolved

| Operator direction | Conflict with the earlier design | Resolution |
|---|---|---|
| Reopen phases automatically | A reopen could undo an operator decision | 3.2: never a mandatory gate, only inside approved requirements, tied to a finding, with a budget |
| Resolve obsolete carries automatically | A dropped carry hides unfinished work | 3.3: settled only with evidence; dropping stays a code |
| Collapse irrelevant phases automatically | Collapse was an operator judgement | 3.4: only from a ruling already in the ledger |
| Phase 9 not mandatory | Unfixed scanner findings and residual risks need acceptance | 2.1: phase 9 auto-closes only when nothing awaits acceptance; otherwise one code |
| Fix findings and re-run checks autonomously | Fixes could pass by weakening checks | Section 4 |
| Continue when a task is blocked | Phases are sequential | 6.3: within the phase only, with the other slices in dependency order; one writer at a time |
| Keep going with no pause (R3) | Many phases could close unseen | 1.1: every auto-close appears in the next approval package; STATUS lists them |
| Reopen the threat model on its own (R7) | Security requirements could be quietly weakened | 3.2.1: add or strengthen only; removing or weakening a SEC-ID is escalated |
| Builders modify only their own files | Some files are shared by every phase | 6.8: shared files only through gate-listed append-only operations |
| A coordinator manages the workflow (R11) | The agent can never mark its own work done or decide phase state | 6.2: the gate schedules builders and computes the next action; the coordinator is thin, stateless and writes nothing |
| Every builder gets a complete handoff (R11) | A complete copy of the upstream documents does not fit a fresh context at M or L | 6.4: by reference plus the relevant slice, inputs pinned by digest; a commit on changed inputs is refused |
| A decision registry (R11) | Decisions already live in Q-n answers, ADRs, the ledger and standing.md; a new authored file would drift from them | 6.5: a view the gate generates from those sources, and a derived ID index |
| Changes flow downstream (R11) | Regenerating an approved deliverable could rewrite what the operator approved | 6.6: suspect links in three statuses, no automatic regeneration, targeted review first; reopen rules unchanged |
| Separate builders per phase 7 slice (R11) | Separate contexts drift apart in style, structure and shared code | 6.7: conventions file, gate-run linters, duplicate-code and architecture checks, the full suite and a consistency review after each slice, a whole-product review at the end |
| Parallel builders (6.6 before R11) | `.sdlc/` is tracked, so a worktree carries stale gate state; concurrent writers need per-agent scopes the spike has not shown | 6.10: one writer at a time; parallel writers, worktrees, Agent Teams and external engines are not part of the design |
| Correction limit per issue (R6) | A per-issue limit alone allows many reopens in total | Each issue gets three cycles; the critic-run limit and the cost budget still cap the phase |
| Never pause for a decision (R8) | Section 7 stopped the run for questions, unclean phases, budgets, UNKNOWNs, failed builders and refused AUTO actions | 12.2, 12.3 and section 7: each is an inbox item; the agent takes the strictest option and continues; the run stops only when every remaining path depends on an open item |
| Policies approved in phase 4 (R8) | Phase 4 is not a mandatory gate and could auto-close | 12.1: a phase 4 that sets or changes a policy needs `APPROVE 4` with a code; a later change is `ADOPT` |
| Risk appetite accepts risks without a code (R8) | Section 0: accepting a risk is an operator decision with a code | The policy is that decision, made in advance with a code; it covers only risks a code could accept today, never payments or customer data, never a fixable or confirmed high finding; each use is a signed `POLICY-ACCEPT`, listed in the next package |
| Fix-all (R8) | `WAIVE` and `APPROVE WITH-WAIVERS` accept unresolved MAJORs | Both are refused for a MAJOR while the policy is on; an unfixable MAJOR is an inbox item and its phase stays open |
| No skipping (R8) | `PROCEED-PAST` passed any failing check | Only a check that is itself broken, with the defect named; never security in phase 9 |
| Answers relax strict choices (R8) | A relaxation can reach a phase that has already closed | 12.4: open phase directly; closed non-mandatory phase by AUTO-REOPEN, counted toward R6; mandatory gate only by `REOPEN` with a code |
| Daily review (R8) | A strict choice can stand for a day and cause rework when relaxed | Strict choices are the safe default by design; `STATUS` shows the age of the oldest item; the critic-run limit and the cost budget still cap the rework |

## 10. Build order

1. Sections 2, 3.3, 3.4, 4, 5 and 12 (auto-close, carry settling, auto-collapse, the weakening check, one code per phase, the policies and the decision inbox), with attack-corpus cases. Prove on a size S product.
2. Section 3.1 and 3.2 (fix-first, AUTO-REOPEN), after the fix lane (Amendment 4 proposal 8).
3. The position brief (6.9), also used in single-agent mode at session start and after compaction. It shares its generator with the handoff contract (6.4).
4. The 6.11 spike on Claude Code's real limits, with its report: agents launching agents, per-agent permissions and paths, compaction hooks, a killed builder, a closed session, a model set per call.
5. Sequential builders (6.2 to 6.5, 6.7, 6.8, 6.9) with the phase 7 safeguards.
6. Suspect links (6.6).
7. The 6.11 measurement on onlineMarket clones, both modes on the same commit, with pre-registered metrics and fault injection.

Parallel writers, worktrees, Agent Teams, external engines and model per role are not in this order (6.10).

Precondition for items 3 to 7 (ruling R11): task-tracker passes phases 10a to 12 on MOADIX 0.9 first. R9's waiver covers part 1 only.

Each part is one increment with its own report, fixture tests, a version bump and a tag.

## 11. Rulings

All decided on 2026-11-28:
- R1: the seven mandatory gates, without phase 9.
- R2: clean means clean.
- R3: no pause_after.
- R4: gate-logged, code-free ANSWER.
- R5: the orchestrator starts the next phase directly.
- R6: three unsuccessful correction cycles per issue; each AUTO-REOPEN for the issue counts as one.
- R7: AUTO-REOPEN of phase 4 allowed, counted toward R6, with no automatic waiver or bypass, escalation of unresolved critical and high risks, and a full audit trail (3.2.1).
- Orchestration: optional per product, single agent by default for small products, with the requirements in section 6.

Decided on 2026-12-04:
- R8: operator policies (fix-all, no skipping, risk appetite), set once per product in phase 0 or 4 and approved at that phase; the decision inbox `sdlc/DECISIONS-PENDING.md`, where the agent records anything outside the policies, takes the strictest option and continues; one daily `DECIDE` with one code; the run stops only when every remaining path depends on an open item (section 12).
- R9: the precondition at the top of this amendment ("build only after one product has passed every phase") is waived for round 0.9 (`docs/ROUND-0.9-PLAN.md`): task-tracker's run is the evidence. Part 1 (section 10, item 1) is built now and proven on task-tracker's remaining phases and on a fresh size S product. `DECIDE <code>` and the phase 4 rule of 12.1 are confirmed.
- R10: code-free gate actions are countersigned by the next operator code, through the journal `.sdlc/auto.jsonl` and the archive `.sdlc/auto-signed/<seq>.jsonl` (2.2). The checker is unchanged.

Decided on 2026-12-05:
- R11: section 6 is replaced by the revised design:
  - the gate schedules builders and computes the next action, and the coordinator is thin and stateless;
  - one writer at a time, each with fresh context: one builder per phase for 0 to 6b, and in phase 7 a foundation task, then one builder per slice of 3 to 5 stories in dependency order;
  - handoff by reference plus the relevant slice, with inputs pinned by digest;
  - decisions as a generated view of the existing sources, and a derived ID index;
  - suspect links in three statuses, with no automatic regeneration;
  - the failure rule: discard and restart, and a dirty tree blocks the next launch;
  - single agent by default for XS and S, builders for M and L plus measured signals;
  - the phase 7 consistency safeguards.

  Not now: parallel writers, worktrees, Agent Teams, external engines; model per role only after the measurement. Build order: section 10, items 3 to 7. Precondition: task-tracker passes phases 10a to 12 on 0.9 first.

## 12. Operator policies and the decision inbox

Decided by the operator on 2026-12-04 (ruling R8). Where this section differs from sections 0 to 9, this section wins; those sections are updated to match.

### 12.1 Policies, set once per product

Three policies are set once per product, in phase 0 or phase 4. They are written to `.sdlc-proposals/policies.yaml` and take effect only through the explicit approval of that phase (`APPROVE 0 <code>` or `APPROVE 4 <code>`). The reply names the policies it adopts. A phase 4 that sets or changes a policy cannot auto-close (section 2), even though phase 4 is not one of the seven mandatory gates. Changing a policy later is an `ADOPT` with a code.

| Policy | What it says | Effect |
|---|---|---|
| Fix-all | MAJORs are fixed, never waived. | `WAIVE` of a MAJOR, or `APPROVE WITH-WAIVERS` that covers one, is refused while the policy is on. A MAJOR the agent cannot fix becomes an inbox item (12.2), and the phase stays open. BLOCKERs are fixed as before. MINORs go to the phase's MINOR file. |
| No skipping | `PROCEED-PAST` only when a check itself is broken. | A broken check is a gate defect: the check fails or cannot run whatever the product does (for example MF-58, MF-66). The agent's request names the defect and shows that the product meets the check's intent. A failure that the product causes is never a reason for `PROCEED-PAST`. Security never passes phase 9 by `PROCEED-PAST`, broken check or not (section 8). |
| Risk appetite | Which residual risks may be accepted without the operator. | See below. |

**Risk appetite.** The policy names the risks the gate may accept on the operator's behalf. One example: a local or internal product may auto-accept a vulnerability that has no fix, when the product shows it is unreachable (path:line evidence) and guards it (a test or a product rule that fails if it becomes reachable). Limits that no policy can lift (the gate refuses such a policy file):
- A product with payments or customer data never auto-accepts. The gate reads this from phase 0: a money flow in scope (B22) or personal data of customers in the data inventory.
- Only a risk the operator could accept with a code today may be auto-accepted, for example an unfixed image finding that `APPROVE 9` accepts (0.8.2). A fixable finding, or a confirmed high finding in the product's own code, is never accepted, by policy or otherwise.
- Each auto-acceptance is a signed ledger line of its own type (`POLICY-ACCEPT`). It records the finding, the evidence digests and the policy digest, and it is listed in the next approval package (1.1) and in `STATUS`.

### 12.2 The decision inbox

Anything outside the policies is written to `sdlc/DECISIONS-PENDING.md`, one entry per item:

| Field | Content |
|---|---|
| ID | `D-n`, never reused |
| Phase and date | When it came up |
| What happened | The finding, check or question, with path:line or evidence references |
| Choice taken | The strictest option (12.3), already applied |
| Options | Every option, the strict one first |
| Recommendation | The agent's recommendation and why |
| Blocks | What depends on the item, or "nothing" |

The file is shared by every phase. It is written only through the gate's append-only operations (6.8), in both single-agent and orchestrated mode. Answered items move to the decision registry, the view the gate renders in `.sdlc/decisions.md` (6.5), with the answer and the ledger sequence. The registry is available in both modes.

The agent never pauses for an inbox item. It takes the strictest option, records the item and continues with the work that does not depend on the item.

### 12.3 The strictest option

| Item | Strictest option |
|---|---|
| A finding the agent cannot fix | Not waived: the phase stays open, and other work continues |
| A check the agent believes is broken | Not passed: no `PROCEED-PAST` until the operator answers |
| A risk outside the policy | Not accepted. If a strict fix exists (remove the feature, change the base image, close the route), it is applied. If none exists, the path that needs the acceptance is blocked |
| A validator UNKNOWN | Counted as FAIL |
| A carry that is not resolved | Stays carried |
| A collapse that no ruling covers | The phase runs in full |
| A governance proposal (`ADOPT`) | Not adopted: the work continues on the current settings |
| A business question | No new commitment: the agent builds only what does not depend on the answer, or uses the narrower reading, recorded as an assumption, never as a decision (section 0) |
| The critic-run limit or the cost budget crossed | No further spend on that path |
| A builder that failed twice on a task | The task is blocked, and other tasks continue |
| A refused AUTO action | Not done |

### 12.4 Answers

The operator reviews the inbox daily and answers every item in one batch with one code: `DECIDE <code>`, followed in the same message by one line per item, `D-n <option>`. Items not named stay open. The gate logs the message and its hash, and the agent works from the gate's copy (as for `ANSWER`, ruling R4). Code-free `ANSWER` stays for questions, but it cannot relax a strict choice.

An answer may relax a choice: it may accept a waiver, allow a `PROCEED-PAST` for a broken check, accept a risk, or choose a wider reading. The agent then applies it:
- in an open phase, directly;
- in a closed non-mandatory phase, by AUTO-REOPEN (3.2), with the item as its cause. The item's cycles count toward R6;
- in a mandatory gate's phase (section 1), only by `REOPEN` with a code and a new `APPROVE`, as before.

A relaxation is limited by the same rules as the operator's own command: `DECIDE` cannot waive a confirmed high finding or pass security past phase 9, and it cannot accept a risk that a code could not accept.

`STATUS` shows the number of open items and the age of the oldest. The approval package (1.1) lists every item answered since the last gate and every item still open.

### 12.5 The only stop

The run stops only when every remaining path depends on an open item. Examples:
- a mandatory gate is ready, so the next phase needs the operator's `APPROVE`;
- the release (phase 11, or 11b);
- a risk outside the policy with no strict fix, in a phase that every remaining path must pass;
- the only remaining task is blocked;
- an integrity failure, after which the gate refuses every command.

When it stops, the agent reports the items that block, each with its recommendation, and the `DECIDE` line that would unblock it. It never retries on its own.

### 12.6 Auto-close with open items

A phase whose deliverables apply the strict option of each of its open items may auto-close (2.1). The items stay in the inbox. Where the strict option leaves something awaiting the operator (an unaccepted risk, a waiver, a `PROCEED-PAST`), the phase is not clean and stays open.
