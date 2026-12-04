# 0.9.1: policies and the decision inbox (Amendment 5 part 1, increment 1b)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 1b; Amendment 5 section 12 and sections 5 and 7 as updated on 2026-12-04 (ruling R8, with `DECIDE <code>` and the phase 4 rule confirmed the same day); rulings R4 (the gate keeps the answer's text) and R6 (three correction cycles per issue). task-tracker shows why: 20 PROCEED-PASTs, each one a stop and a code, many of them on checks the product had not broken.

Nothing changes in a product until the agent proposes an inbox item or a policy file.

## What was decided while building

- **Where the inbox lives.** Amendment 5 names `sdlc/DECISIONS-PENDING.md` and `sdlc/decisions.md`. A file the gate writes into the product's tree is the MF-46 trap: the agent can neither commit nor remove it, and the clean-tree check trips on it. So:
  - the inbox is the hash-chained `.sdlc/inbox.jsonl`;
  - the gate renders it to `.sdlc/DECISIONS-PENDING.md` (open items) and `.sdlc/decisions.md` (the registry);
  - all three live beside the rest of the gate's state, which only the gate writes.
- **How an item gets in.** "Written only through the gate's append-only operations" (12.2), with no orchestrator yet, works like this:
  - the agent proposes `.sdlc-proposals/inbox/<name>.yaml`;
  - the gate takes it in when the agent's turn ends (and after every recorded command), numbers it `D-n` and removes the proposal;
  - a proposal that fails the gate's check stays, and REVIEW says why.
- **What an option does.** Each option carries an effect from a fixed list, so the gate can hold a relaxation to the operator's own rules (12.4): strict (always the first), waive, proceed-past, accept-risk, wider-reading, other.
- **"Payments or customer data" (B22, the data inventory).** Read strictly: a product is sensitive unless phase 0's COVERAGE.md settles B22 (money flows) as N/A **and** the BRD declares `- **Customer personal data:** none`. Phase 0 has no structured data inventory to read; the declared line is the gap critic's to check.
- **The policies' file** is `.sdlc-proposals/config/policies.yaml`, adopted into `.sdlc/config/policies.yaml`. `APPROVE 0` or `APPROVE 4` adopts a proposed one; its line records the file like an ADOPT, so an edit afterwards is an integrity failure. ADOPT refuses it while phase 0 or 4 is current, and changes it after them (12.1). A product past phase 4 with no policies, task-tracker for one, adopts them with ADOPT.
- **The AUTO-REOPEN a DECIDE needs** (12.4) is carried by the DECIDE line itself, under the DECIDE's code. A separate gate line would be one more thing awaiting countersignature.
- **POLICY-ACCEPT evidence.** "The product shows it is unreachable and guards it" is `sdlc/9/RISK-ACCEPTANCE.yaml` at HEAD: for each unfixed finding (cve and package), `unreachable:` and `guard:` as path:line in a committed file. The gate checks that the citations exist; whether they prove the point is the phase 9 critic's to judge.

## The fixes

**1. Policies** (`gate/policy.py`; `gate/opcmd.py` `_policy_adoption`, `_fix_all`, `_no_skipping`; `gate/adopt.py`).
- **fix-all:**
  - WAIVE of a MAJOR is refused, and so is WAIVE of a carry, which counts as a MAJOR;
  - APPROVE WITH-WAIVERS covering one is refused (it judges each proposal as WAIVE does);
  - a DECIDE that waives one is refused.
- **no-skipping:** PROCEED-PAST is refused unless every failing validator of the phase is covered by a DECIDE answer (effect proceed-past) on that check. In phase 9 it is always refused.
- **Risk appetite:** only `unfixed-image` exists, the one risk a code accepts today (`APPROVE 9`, 0.8.2). Any other kind is refused ("a fixable finding, or a confirmed high finding, is never accepted"). Any appetite at all is refused for a sensitive product.
- **What shows:** STATUS shows the adopted policies. The APPROVE reply names them.

**2. The decision inbox** (`gate/inbox.py`).
- **Checks on a proposal:** its fields; the phase; the kind (12.3's list); 2 to 8 options, the strict one first and only first; a recommendation that is one of them; `blocks` (nothing, all or phase `<label>`). An option that proceeds past needs `check`, one that waives needs `finding`, and one that accepts a risk needs `risk: unfixed-image`.
- **The log:** IDs are sequential and never reused. Each line hashes its content and chains to the line before.
- **What every operator line records:** the inbox's length and head hash (`inbox` in its payload). After that line, a removed or changed item is an INTEGRITY FAILURE.
- **The renders:** rewritten whenever the gate takes in or answers items.
- **STATUS:** the number of open items and the age of the oldest.
- **REVIEW <ph>:** the phase's open items, with the strict choice applied and the recommendation, and the proposals the gate refused.

**3. `DECIDE <code>`** (`gate/opcmd.py` `parse`, `_decide_gate`; `gate/state.py` replay).
- **Parsing.** The whole message is `DECIDE <code>` followed by one `D-n <option key>` line per item; anything else is not a command (the code is spent). The ledger action is `DECIDE D-1=narrow D-3=broken`. The payload carries:
  - each answer (item, option, effect, phase, check or finding);
  - the message's sha256;
  - the waivers it records, any unfixed set it accepts, and any reopen.
- **Refusals.** One refusal refuses the whole message: an unknown item or option, an item named twice or already answered, a replayed code (the checker), and every relaxation limit below. Items not named stay open.
- **Relaxation limits** (12.4, the rules of the operator's own command):
  - a waive answer is refused for a BLOCKER, a confirmed high or critical security finding, or a MAJOR under fix-all, and must pass WAIVE's own check. Allowed, it records a waiver (operator, 30 days, reason `DECIDE D-n <key>`) marked as decided;
  - a proceed-past answer is refused in phase 9 and for a security item;
  - an accept-risk answer is allowed only in phase 9 as the current phase, when its fresh result fails only on unfixed image findings. It records that set, which check-trivy then accepts like an APPROVE 9.
- **Routing:**
  - In the open phase, or a phase still to come, the relaxation applies directly.
  - In a closed phase that is not a mandatory gate, the DECIDE reopens the earliest such phase (AUTO-REOPEN, 3.2). It counts one correction cycle per issue (the item's finding, else its check, else its ID). A fourth is refused (R6), and the agent escalates.
  - In a closed mandatory gate, it is refused until the operator's `REOPEN`.

**4. Auto-close with the inbox** (`gate/auto.py` `clean`, 12.6).
- A failing check that a DECIDE ruled broken no longer holds a non-mandatory phase open. The AUTO-CLOSE lists it under `checks_passed_by_decision`.
- A waiver recorded by DECIDE is not "a waiver awaiting the operator". It is listed under `waived_by_decision`.
- An open item of kind finding, broken-check or risk in the phase keeps it open. So does an inbox proposal the gate has not taken in.
- A pending proposal now holds the phase even before the validators have a result (a policy proposal in phase 4 waits for APPROVE 4).

**5. POLICY-ACCEPT** (`gate/auto.py` `policy_accept`, `policy_evidence`; `gate/v1/check_scanners.py` `approved_unfixed`; `gate/validation.py` key). The gate writes `POLICY-ACCEPT 9` to its journal, countersigned by the next code like every gate action, when all of these hold:
- phase 9 is current;
- its fresh result fails only on unfixed image findings no acceptance covers;
- the adopted appetite includes unfixed-image;
- the product is not sensitive;
- the evidence file covers every finding.

The line records the set, the evidence file's sha256 and the policy digest. check-trivy now reads the last acceptance from APPROVE 9, a DECIDE accept-risk or a POLICY-ACCEPT 9, including one still in the journal. The validator key includes the journal, so a POLICY-ACCEPT makes the phase 9 result stale and the validators run again.

**6. The stop rule** (`gate/inbox.py` `stop`, 12.5). STATUS and REVIEW say `Stop: every remaining path depends on the operator` in two cases:
- an open item blocks the current phase (`blocks: phase <current>` or `all`); the message lists those items and the DECIDE line, with the agent's recommendations, that would unblock them;
- the current phase is a mandatory gate whose validators pass.

**7. The agent's guide** (`commands/coverage.md`, generated) explains:
- how to propose an item, and the strictest options of 12.3;
- what fix-all and no-skipping refuse;
- that the agent never stops for a decision except when every remaining path depends on one.

## Tests

**`tests/rel091`, new, 71 checks.** The control compares with 0.9.0 (`fc9c8a9`). Groups:
- **policy (12):** sensitivity read from phase 0; five refusals; an allowed appetite for a product that rules out money and personal data; ADOPT refused in phase 0; APPROVE 0 adopting, with the reply; an edit afterwards caught; ADOPT later; phase 4 held by a policy proposal.
- **fixall (4):** WAIVE of a MAJOR, WITH-WAIVERS and WAIVE of a carry refused; the control without the policy.
- **noskip (4):** PROCEED-PAST refused for an unruled check, ruled broken by DECIDE, then recorded; phase 9 always refused.
- **close (2):** an open broken-check item holds the phase; ruled broken, the phase closes by itself and its entry says why.
- **inbox (12):**
  - items D-1 and D-2 taken in and rendered;
  - a bad proposal left with its reason;
  - the STATUS line;
  - three agent writes denied;
  - the inbox head on the DECIDE line;
  - D-3 after an answered D-1;
  - the registry;
  - a removed item and a changed item caught;
  - the control.
- **decide (14):**
  - five parsing cases;
  - five refusals (unknown item, unknown option, an item named twice, waiving a confirmed high security finding, waiving a MAJOR under fix-all), with no line added;
  - a partial answer recorded, and the unnamed items still open;
  - a replayed code and an item already answered, refused;
  - a waiver recorded by DECIDE.
- **route (6):** direct in the open phase; refused in closed phase 2; three AUTO-REOPENs of phase 3 counted 1, 2 and 3 of 3; the fourth refused.
- **stop (3):** no stop for an item that blocks nothing; a stop with the DECIDE line; answered, no stop.
- **accept (8):** the evidence file missing, cited past a file's end, and accepted; no appetite, no acceptance; check-trivy reads a journal POLICY-ACCEPT; the state lists it; accept-risk refused outside phase 9.
- **docs (5).**

**Regression (in this session), all passing.**
- rel090 65 (its version check now accepts 0.9.0 or later);
- gate2 299, with check-static clean and check-hardcoded-state clean (the phases 0, 4 and 9 are named through `pathmap.BRD`, `THREAT_MODEL` and `SECURITY`, as `RELEASE` and `RETRO` already were);
- verifiers 97, release 9, skills 43, mainguard 281;
- rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped, as before), rel082 58, rel083 35, rel084 44;
- inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151, inc8 72.

**Terminal-only.** `tests/corpus/run.py` and `tests/install/dryrun.py`, as before. Nothing they test changed.

## Limits and what is left

- **POLICY-ACCEPT end to end is not tested in-session.** Producing a phase 9 result that fails only on unfixed findings needs the real trivy. The pieces are tested separately: the evidence check, the journal line check-trivy reads, and the refusals. The first product phase 9 run under a risk appetite is the end-to-end test.
- **Agent-declared fields.** An item's `severity` and `security` are the agent's. A waive answer naming a finding the gate knows is also judged by WAIVE's own check, which reads the real severity. Under-declaring an unknown finding is the gap critic's to catch.
- **The approval package** (1.1: answered items since the last gate, items still open) is the next increment's: Amendment 4 section 6's package is not built. STATUS and REVIEW show the inbox today.
- **Amendment 4 proposal 10 (one ADOPT per product)** stays undecided, as the plan left it.
- **The strictest-option table (12.3)** is the agent's to follow. The gate checks only what it can see: the item's shape, the strict option first, and every relaxation's limits.
