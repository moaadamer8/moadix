# 0.9.14: SV18, the deep security audit (row 10, release 4 of 4)

**Source.** `docs/ROUND-0.9-PLAN.md` row 10, the last of the four releases the operator ruled on 2026-12-05. It covers Amendment 4 section 12:

> Add the Cloudflare `security-audit-skill` (MIT; verify the LICENSE file and pin the commit) as **SV18** in phase 9 and as a Baseline topic. On by default for sizes M and L; off for S and XS unless the operator asks.
>
> Its hunter, coverage-critic and verifier roles are registered with the gate so their briefs are generated and enforced like every other verifier. Output goes to `.sdlc/cache/verify/9/security-audit/` instead of the home directory. Target code runs only inside the existing sandbox rules. Its `findings.json` feeds the sf-triager. `confirmed` critical and high findings block; `needs_validation` findings block until triaged or waived.

**Status before.** Phase 9 had SV1 to SV17: the gate-run scanners, the Claude Security scan, and moadix:sf-triager for the findings that scan could not confirm. There was no deep audit and no SV18.

## What was decided while building

1. **The skill is vendored and pinned like every other.**
   - **Source:** `https://github.com/cloudflare/security-audit-skill`, commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` (2026-09-14).
   - **Licence:** the LICENSE file was read. It is the MIT text, `Copyright (c) 2025-2026 Cloudflare, Inc.`, and is kept as `skills/security-audit/LICENSE`.
   - **Records:** SOURCES.yaml entry, `MOADIX-CHANGES.md`, `MOADIX-UPSTREAM.sha256` (17 files verbatim, SKILL.md modified) and `MOADIX-GREP-ALLOW.tsv`. The allowlist has 44 rows, all describing the audited system's security vocabulary (approvals, merges, deployed controls), plus one for MOADIX's own text.
   - **What changed:** the only change is an "Under MOADIX" section in SKILL.md. The two upstream `*.test.cjs` files are not vendored.
2. **Three roles, run in order at one commit.**
   - **`moadix:sa-hunter`:** reconnaissance and hunting. It writes the coverage ledger and the candidates `SA-n`.
   - **`moadix:sa-coverage-critic`:** the coverage-critic pass over that ledger. It writes gaps.
   - **`moadix:sa-verifier`:** one record per candidate: `confirmed` (with a severity), `needs_validation` (with a blocker, no severity) or `rejected`.

   The gate is the skill's "parent": it writes each brief, from the earlier roles' evidence. It refuses the critic until the hunter's evidence holds, and the verifier until the critic's pass is clean. A gap goes into the hunter's next brief, and the new ledger must name it. A changed hunter evidence makes the critic's and verifier's results stale.
3. **When it runs.** In phase 9 when topic SV18 is on, and in phase B when the new Baseline topic **BL16** is on (BL15 was already taken). Both are on by the size rule at M and L and when no size is declared. At S, and so at XS, which takes S's bars, both are N/A by default with a canned reason. The operator turns the audit on with `turn_on` in `.sdlc/config/coverage-overrides.yaml` (ADOPT), or records it N/A with a reason there (`na`), which turns it off. It never runs in a hotfix.
4. **Output.** Each role's brief, schedule and evidence go to `.sdlc/cache/verify/<phase>/security-audit/<role>/`. The verifier's evidence is `findings.json` there.
5. **No target code runs.** A verifier's Bash is read-only, as for every MOADIX verifier. The skill itself says that without its OS-enforced sandbox controls, a lead that needs execution stays `needs_validation`. That is what happens: the "Under MOADIX" section and each brief say so.
6. **Blocking.**
   - **Confirmed records:** a confirmed critical or high record fails `check-verifiers` and cannot be waived (WAIVE refuses it). Confirmed medium, low and informational records, and rejected ones, are notes.
   - **`needs_validation` records:** each joins the triager's brief: in phase 9 next to Claude Security's unconfirmed findings, and in phase B, where the triager is now scheduled for them. A record blocks until the triager rejects it, or confirms it (then its severity decides, and critical or high cannot be waived). It also unblocks when the operator records `WAIVE sa-verifier.SA-<n>` with a reason.
7. **The gate checks the evidence itself.** The skill's `validate-findings.cjs` and `validate-coverage-ledger.cjs` need Node, which the gate does not run. So `gate/verify.py` checks:
   - the stamp (role, commit, brief hash, receipt);
   - every citation at the commit;
   - that every top-level entry lies in a ledger unit;
   - out-of-scope reasons;
   - SA-n and G-n ids;
   - one record per candidate;
   - severity only when confirmed, and a blocker when `needs_validation`.

   The skill's own `status` and `result` fields are exempt from the verdict-word check, since their values are restricted.

## The fixes

- `skills/security-audit/` (vendored), `skills/SOURCES.yaml`, and `gate/config/phase-manifest.yaml` (phase 9 lists the skill; sizes).
- `agents/sa-hunter.md`, `agents/sa-coverage-critic.md` and `agents/sa-verifier.md`.
- `gate/config/verifiers.yaml`: the three roles (`audit:`, `also: ["B"]`).
- `gate/config/coverage-topics.yaml`: SV18, BL16, and the size-S defaults. `commands/coverage.md` is regenerated.
- `gate/verify.py`:
  - scheduling, the order, the briefs, the staleness on earlier evidence and the evidence checks;
  - the triager in B;
  - `triage_of` and `unconfirmed` by phase.
- `gate/opcmd.py`: WAIVE of `sa-verifier.SA-<n>`.

## Tests

**`tests/rel0914`, new, 53 checks, all passing.**

- **vendor (6):**
  - the source, commit, licence and LICENSE text;
  - the adaptation section;
  - the hashes;
  - the manifest;
  - the three agents.
- **schedule (8):**
  - off at S, on with `turn_on`, on at M;
  - off with the operator's N/A;
  - in B, not in 8;
  - the brief, and the output directory.
- **order (13):**
  - critic and verifier refused out of order;
  - a missing top-level entry, an out-of-scope unit with no reason, a dead citation and a bad id each fail;
  - a gap blocks, reaches the hunter's next brief, and must be covered;
  - the critic is stale after a new hunt;
  - a clean pass.
- **block (13):**
  - a missing record, and a severity on a record that is not confirmed, each fail;
  - confirmed low passes;
  - confirmed high blocks and WAIVE refuses it;
  - `needs_validation` blocks and schedules the triager with SA-1 in its brief;
  - rejected by the triager passes; confirmed critical by the triager blocks;
  - WAIVE records for an untriaged record, which then passes.
- **restrict (6):** the method skill only, writes only to the evidence directory, read-only Bash, no agents.
- **docs (7).**

**Changed.**

- `tests/verifiers` lists the three new agents.
- `tests/inc8`: the roles tied to HEAD now include the three audit roles. Their result depends on the whole tree at one commit, as the triager's does.
- `tests/inc6`: the onboarding fixture is size M, so phase B now schedules the audit. The suite, which is about onboarding, records the operator's N/A for BL16; rel0914 covers the audit.

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree, run in this session before the commit, gave `run-all: 41 suites, 41 passed, 0 failed, 0 not run; 2768 checks; 1676 s`.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (INSTALL step 2).
2. A real audit, in a size-M product at phase 9 (or with `turn_on: [SV18]` adopted). Launch moadix:sa-hunter, moadix:sa-coverage-critic and moadix:sa-verifier in that order, then moadix:sf-triager if any record is `needs_validation`. `REVIEW 9` then shows each role's status. This proves that real agents follow the briefs and write evidence the gate accepts. The fixtures write that evidence themselves.

## Limits and what is left

- **The upstream validators are not run.** There is no Node in the gate's trusted path; the gate's own checks (decision 7) stand in for them.
- **Only the `standard` profile.** No `quick` or `deep` profile, no budget, and no carry-over of prior runs: each run audits the whole repository at HEAD, and a new commit means a new run.
- **No sandboxed execution.** Every execution-dependent lead is `needs_validation` and goes to the triager or the operator.
- **Run order is enforced only at launch.** The roles may still be launched in parallel by a builder who ignores the order. The gate refuses those launches, and the evidence is stale until the order is followed.
- **Row 10 is complete with this release.**
