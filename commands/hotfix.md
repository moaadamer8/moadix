---
description: How a MOADIX hotfix works (HOTFIX <id> <code>): the incident brief, the failing test, the limits and the one approval. Changes no gate state.
---
A hotfix restores behaviour a released (or onboarded) product already promised, without a full feature cycle. Only the operator starts one, by typing `HOTFIX <hotfix-id> <code>`. It is refused while a feature or another hotfix is active: one scope at a time.

**Phases.** A hotfix runs three phases: `HF` (steps HF1 to HF6, approved once with `APPROVE HF <code>`), `11` (HF7, the release) and `12` (HF8, the follow-up, due within 7 days of the release; STATUS shows it overdue after that). Its documents are in `sdlc/hotfixes/<hotfix-id>/`; templates are in the plugin's `templates/hotfix/`. In phase HF you write the code and tests (phase 7's paths and `tests/`); the product's approved documents stay frozen.

**Phase HF, what the gate checks** (check-hotfix-HF and the validators of scope hotfix):

- HF1, the incident brief `HF-brief.md`: `- **Symptom:**`, `- **Severity:**`, `- **Blast radius:**`, `- **Requirement:**` (the affected AC-n or BR-n, which the product's approved documents define), `- **Reproduction:**` and `- **Failing test:**` (the test files that show the defect).
- HF2, the failing test: the brief's tests FAIL on the commit the hotfix started on (with only those tests added) and PASS at HEAD, in the gate's confined container. Commit the test first if you like; the gate compares the start commit with HEAD.
- HF3, the limits: at most 10 files and 300 changed lines outside the documents; no new dependency (package.json may change only devDependencies and overrides); no migration, SQL, schema or API contract change (that is a feature). An auth, payment or tenancy module only under the operator's `WAIVE HOTFIX-<hotfix-id> reason=<why> <code>`.
- HF4 and HF6, the tests and the regression: the product's whole suite (check-exec-tests-HF).
- HF5, the security delta: gitleaks, semgrep and osv-scanner on the whole tree (stricter than the diff).
- Phase 7's code reviewer (and the TypeScript reviewer when TS or JS changed) review the hotfix's files (check-verifiers-HF).

**Phase 11 (HF7):** `11-release.md` with `- **Version:**`, `- **Deployed:**` (a commit that contains the approved hotfix) and `- **Rollback:**`.

**Phase 12 (HF8):** `12-follow-up.md` with `- **Root cause:**`, `- **Why missed:**` (why the earlier phases did not catch it), `- **Product documents:**` (the documents a later cycle updates, or `none` with a reason) and `- **Regression test:**` (a committed test path). Approving it ends the hotfix.

HF, 11 and 12 are mandatory gates: only the operator approves them. Use `/moadix:request-review` when a phase is ready, as usual.
