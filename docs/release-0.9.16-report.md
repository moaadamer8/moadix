# MOADIX 0.9.16: task-tracker's 10a findings, the preflight and DECIDE, the operator's stamp

Built on branch `release-0.9.16` from `release-0.9.15`, test-first (`tests/rel0916`, written before the fixes and run red first: 39 of 52 checks failed on 0.9.15). Task-tracker is waiting in phase 10a, so 0.9.10 to 0.9.16 are installed together as soon as this is ready (`docs/INSTALL.md`, "Updating from 0.9.15 to 0.9.16").

## What was decided while building

1. **Lighthouse's category scores are judged where Lighthouse runs (MF-87).**
   - check-live-verification checked the `quality-thresholds.yaml` categories against a report from `lighthouse_audit`, a tool no MOADIX session has. So the thresholds were in a check that could never see a score.
   - They now live in check-exec-lhci-10a, which runs the pinned lhci on the pages of `lighthouse.urls`.
   - check-live-verification asks for nothing when LV8 is covered (the gate measures it) or N/A (the gap critic judges the reason). It still reads a report under `evidence/live/` if one is there, scores it as before, and notes whether the operator stamped it.
   - The `harness/bin/gate.sh waive ... lighthouse:<cat>` waivers stay with that report path only; check-exec-lhci's failures go through the operator's usual WAIVE or DECIDE.
2. **The operator's stamp lives in the ledger, not beside the file (GF-12).**
   - The agent can write any sidecar, so a sidecar saying "operator" proves nothing. `STAMP <code>` is an operator command, under a code.
   - **What it records:** each file's path, sha256, claims and method, plus the commit.
   - **The rule:** the provenance audit treats a file as the operator's only while its bytes match a STAMP. A sidecar beside it is never read for that.
   - **Where files must be:** committed, unchanged, and under `evidence/`. The stamp is on a commit, and stamping never writes a product file.
   - **The proposal file:** `.sdlc-proposals/stamps.yaml` is checked when written (`contract.py proposals`, and the preflight), never ADOPTed, and removed once STAMP records.
   - **On a refusal:** the code is spent, as on every refusal (GF-7, GF-8). With no proposal, the reply starts "there was nothing to stamp".
3. **Which preflight lines a DECIDE ruling covers (GF-11).** Each part of the preflight is matched to the check it duplicates:
   - the phase's contract lints are check-contract-<phase>;
   - static traceability is check-traceability.

   An answer counts only if it has effect `proceed-past`, names the check, and is in that phase. An answer that keeps the check failing (`strict`), one in another phase, and one on another check change nothing. The proposal lints belong to no check, so no ruling lifts them.
4. **A capture's own files do not make it dirty (MF-90).**
   - `provenance.stamp()` asked `git status` about the whole tree. A capture always writes files, and task-tracker keeps `.sdlc/` untracked, so every capture was "dirty", and the release gate blocks dirty evidence.
   - The check now leaves out `evidence/`, the sidecars, the artifact itself, `.sdlc/`, `.sdlc-proposals/` and `.auth/`. A change to the product's own files still makes it dirty.
   - `gate/stamp.py` is the agent's stamping step.
   - **Sidecars written before the fix (operator, 2026-12-06): the gate's state folder must never make a capture
     dirty.** An old sidecar cannot be rewritten honestly, but it can be judged from the history. When a committed
     sidecar says `source_dirty: true`, the audit compares its `source_sha` with the commit that holds the sidecar.
     If only evidence, sidecars, the gate's state (`.sdlc/`, `.sdlc-proposals/`, `.auth/`) or documents (`sdlc/`,
     `docs/`) changed in between, the product the capture saw was `source_sha`'s. The flag is then explained in a
     note, and the release gate accepts the file. A sidecar whose range also changed product files, and an
     uncommitted one, stay dirty.
   - **What this cannot see:** an uncommitted product change that was thrown away before the capture was committed
     leaves no trace in the history. Such a capture would pass.
5. **The engine double's passing Lighthouse output.** It was a real capture of the bare smoke page, with
   accessibility 56 and best-practices 69. Once check-exec-lhci judged the categories, it failed six older suites
   that use it as the passing run. Following the double's own rule (a minimal pass variant where the real run has
   findings), the pass copy now scores 0.95 and 0.9; nothing else in the file changed. The real scores stay in
   `tests/exec/raw/lhr.json`, and `tests/rel0916` uses that file to check that both enforced thresholds fail.
6. **The mobile 10a report too (MF-89).** `10a-live-verification-mobile.md` has the same verdict headings, so it joins `REFERENCE_HEADS` with the web report.

## The fixes

| Id | What changes |
|---|---|
| MF-89 | trace-lint reads `### US-n` and `### NFR-n` in the 10a reports as references. A verdict for a story the PRD lacks is now a dangling reference, not an orphan definition. |
| GF-11 | The gap critic's launch, request-review and `contract.py preflight` leave out the lines of a check your DECIDE ruled broken. `contract.py preflight` prints a NOTE naming the ruling and how many lines it leaves out. |
| MF-88 | `axe_urls` matches an LV-INVENTORY row's (target, state) against `axe.checked_elsewhere`, notes it, and counts the declaration as used. At 10a, an unused declaration's message names both files. |
| MF-87 | The gate's LHR verdict records the category scores (`scores`, 0 to 100). check-exec-lhci-10a judges them with `lhci_plan.judge`: an enforced category below its threshold fails, naming the page, and an unenforced one is a note. check-live-verification no longer asks for an MCP report. |
| GF-12 | `STAMP <code>`, `gate/stamps.py`, and `.sdlc-proposals/stamps.yaml`. The provenance audit adds `operator_stamps` and `operator_provenance`, and STATUS counts the stamps. |
| MF-90 | `gate/stamp.py` (CLI), the capture-own and gate-state exclusions in `stamp()`, `dirty_explained` for sidecars written before the fix, the audit messages naming stamp.py and STAMP, and the 10a paragraph of the guide (`commands/coverage.md`). |

## Tests

`tests/rel0916`, 63 checks in seven groups:

- **trace:** the web and mobile reports; the PRD control; phase 9 kept; trace-lint end to end; a dangling verdict.
- **ruled:** the controls; a ruling in another phase, on another check, or `strict` does not lift the refusal; the ruling lifts it; the critic launches; the proposal lints still refuse; `contract.py preflight` names the ruling.
- **axe:** the inventory row is covered and noted; the control without the declaration; an unused declaration; before 10a.
- **lh:** the scores are recorded; the thresholds pass and fail at check-exec-lhci, including on the real captured LHR of the bare smoke page; check-live-verification with LV8 covered, with LV8 N/A, and with a report under `evidence/live/` scored and noted unstamped.
- **stamp:** parse, the README table, nothing to stamp, four malformed proposals, never adopted, a clean lint, a changed file refused, the code spent, recorded, the ledger contents, the strict audit passes, silent reuse, a forged `operator` sidecar ignored, a changed file loses its stamp, and STATUS.
- **agent:** the sidecar is written; not dirty for its own file; dirty for a product change; a bad claim and a missing file are refused; an untracked `.sdlc/` is not dirty; an old dirty sidecar whose range changed only evidence and documents passes at release; one whose range changed the product stays dirty; an uncommitted one stays dirty; the guide.
- **docs:** INSTALL, the report, the README, the plan, the version and run-all.

The full fixture run is in "Status" below.

## What task-tracker should know

- **Fixed by this release, with no DECIDE needed:**
  - check-contract-10a's 24 "defined 2 times" lines (D-9's ruling);
  - check-exec-axe-10a's 14 inventory rows (D-7);
  - check-live-verification's Lighthouse FAIL.

  check-lane-10a's docs-only commits (D-4) were fixed in 0.9.15.
- **check-exec-lhci-10a (D-1)** now also judges accessibility (at least 90) and best-practices (at least 80) on each page it measures. With `lighthouse.urls` (0.9.15) listing the public pages, it can pass. Your own signed-in Lighthouse run goes under `evidence/live/` with `STAMP`.
- **Run 5's sidecars stay valid.** They say `source_dirty: true` because `.sdlc/` is untracked. Between their `source_sha` (6c747f1) and the commit holding them (25e39ff), only `evidence/` and the 10a report changed, so the audit accepts them. Checked read-only against task-tracker's tree: all 75 dirty-marked sidecars pass, with no recapture and no waivers.

## Limits and what is left

- **STAMP takes files under `evidence/` only,** at the repo root, committed. A product with a `governed_root` (v1 layout) would need the path rule widened.
- **The category thresholds are the gate's `quality-thresholds.yaml`.** A product cannot adopt its own yet. Performance and SEO are reported, not enforced, as before.
- **GF-10, stack control and CLEAN:** designed for review in `docs/DESIGN-stack-control.md`, not built.

## Status

Built on branch `release-0.9.16` from `release-0.9.15`. Full fixture run on the final tree: 43 suites, 43 passed, 2925 checks (1727 s). Not pushed, not installed.
