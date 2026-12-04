# 0.9.3: critic convergence on scoped runs (increment 3)

**Source.** `docs/ROUND-0.9-PLAN.md` increment 3; section 11 of `docs/critic-convergence-design.md`, ruled 2026-12-04 ("in scoped runs, a new MAJOR on untouched text is capped at MINOR, except security findings"); task-tracker MF-79. **Why:** phases 0 to 3 of task-tracker closed by PROCEED-PAST or waivers over late findings on unchanged text, and one malformed finding cost a whole critic run (MF-79). Under fix-all (0.9.1), a MAJOR can no longer be waived, so a phase converges only if late MAJORs on frozen text stop counting.

## What was decided while building

- **Which MAJORs keep their severity.** A MAJOR is kept under the same three exceptions as a BLOCKER: security, privacy and tenant isolation. The same lexical check applies: the quote or fix names a word of the class in the catalogue. The ruling says "security findings", and privacy and tenant isolation have been security classes of the frozen rule since 0.7.2 (§10.1 (a)).
- **Exception (b), upstream, for a MAJOR.** It does not keep a MAJOR. A MAJOR claiming it is capped like any other.
- **Exception (b) for a BLOCKER.** It is kept as built, pending your answer below.
- **What "finding-level" covers (MF-79).** Each of these drops only its finding:
  - a schema error inside one finding (`CRITIC.json.findings[i]...`);
  - the gate's run-archive problems that name one finding (`same_as` or `regression_of` misused, and the uncited-claim and basis checks of §10.4);
  - a topic that is not the phase's;
  - a citation that does not resolve;
  - a quote not at its citation.

  Everything else still fails the evidence: the file's schema, phase or stamps, a topic left unchecked, a carry's hard rules.
- **A dropped finding is still archived.** It keeps its GC id in the gate's run archive. So the next run's brief lists it among the earlier findings, and the critic can raise it again with `same_as`.
- **Where dropped findings show.** check-verifiers prints `DROPPED` lines. The worker keeps them in the result (`dropped`). They are shown wherever frozen BLOCKERs are: REVIEW, the APPROVE refusal and the APPROVE reply, under "Dropped critic findings (malformed, not counted; the critic raises them again on its next run)".

## The fixes

**1. MAJORs on frozen text** (`gate/critic.py` `frozen_exception`, and the brief's run-3 paragraph). From run 3, on a section unchanged since run n-2:
- a new MAJOR with `exception: security | privacy | tenant` that passes the lexical check keeps MAJOR;
- any other new MAJOR goes to the MINOR file, tagged `frozen`, with the reason;
- `exception: upstream` keeps a BLOCKER only.

Runs 1 and 2 are unchanged.

**2. MF-79** (`gate/contract.py` `critic_check`; `gate/v1/check_verifiers.py`; `gate/validate.py`; `gate/validation.py` `frozen_text`). Each malformed finding is dropped and named with its id, severity, topic, GC id and reason. A dropped BLOCKER is marked "a BLOCKER, not counted: the critic raises it again, correctly formed, on its next run". The other findings count as before.

## Tests

**`tests/rel093`, new, 24 checks.** The control compares with 0.9.2 (`183809a`). Groups:
- **frozen (8):**
  - run 3: a security MAJOR with its words kept; a MAJOR with no exception frozen; a security MAJOR without its words frozen;
  - BLOCKERs unchanged;
  - check-verifiers blocks on the kept MAJOR and not on the frozen ones;
  - upstream keeps a BLOCKER only;
  - run 2 unaffected;
  - the control.
- **dropped (10):**
  - for a dead citation, a topic of another phase and a finding the schema refuses: the finding dropped and named, and the other two counted (C12's MAJOR still blocks);
  - a dropped BLOCKER said to be one;
  - REVIEW shows it;
  - a file whose top level the schema refuses, and a file for another phase, still fail.
- **docs (5)** and **guard (1).**

**Regression (in this session), all passing.**
- rel092 48, rel090 65, rel091 71;
- gate2 300, with check-static clean and check-hardcoded-state clean;
- verifiers 97, release 9, skills 43, mainguard 281;
- rel071 61, rel072 176, rel073 75, rel074 32, rel075 28, rel076 54, rel077 29, rel078 20, rel079 22, rel080 37, rel081 44 (1 skipped, as before), rel082 58, rel083 35, rel084 44;
- inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 151, inc8 72.

**Earlier suites changed, for MF-79.**
- inc7 planted seven defects in a CRITIC.json and expected each to fail the evidence. The five that are problems of one finding (a quote not at its lines, a citation outside the file, a topic of another phase, a severity outside the list, no fix) now expect that finding dropped and named. The two file-level ones (a verdict field, a topic left unchecked) still fail.
- inc8's planted `same_as` on another topic now drops that finding. The run gets a second, valid MAJOR, so APPROVE 0 is still refused and the suite's later steps run as before.

**Terminal-only.** `tests/rel093/run.py`, `tests/corpus/run.py` and `tests/install/dryrun.py`, as before.

## Your decision: exception (b)

The ruling names only security. Exception (b) lets the critic keep a BLOCKER on frozen text when the text contradicts an approved earlier document, cited as `upstream: path:line`.
- **Keep it (as built):** a contradiction with an approved upstream document still blocks late. A contradiction is a defect of the phase, not a new opinion on settled text.
- **Remove it:** only security, privacy and tenant findings block on frozen text. This is a one-line change in `frozen_exception`; the contradiction would then go to the MINOR file.

The recommendation is to keep it: the gate checks that the upstream document exists and is approved, so the critic cannot use (b) to reopen settled text by opinion.

## Limits and what is left

- **The lexical check is the 0.7.2 one.** A MAJOR that names a security word in its fix keeps MAJOR even if the issue is not really about security. The catalogue's class words are deliberately specific, and the MINOR file and the retro see the rest.
- **A real non-security defect found late on frozen text is a MINOR.** It stays visible in the MINOR file and at the retro (the plan's stated risk).
- **The design's §10.9 said a claim or basis problem fails the evidence.** §11.2 replaces that for one finding: the finding is dropped and named, and the run counts.
