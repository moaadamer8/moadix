# 0.9.12: a hotfix pauses the feature, and phase 13 Operate (row 10, release 2 of 4)

**Source.** This release builds two things:

- **The pause.** The operator's ruling of 2026-12-05 on 0.9.11 (`docs/ROUND-0.9-PLAN.md` section 5, ruling 7): HOTFIX while a feature is active is allowed and pauses the feature. The hotfix starts from the last release. After its release the feature resumes and must merge the hotfix's changes before its next phase can close, and the gate checks the merge. The ruling said to build it test-first in the next release.
- **Phase 13, Operate.** This is Amendment 4 section 3, the second of row 10's four releases.

The other ruling of the same day accepted 0.9.11's deviations from Amendment 4 as decided. Additive migrations and non-breaking API changes in a hotfix stay on the backlog.

**Status before.**

- `HOTFIX` was refused while a feature was active (0.9.11's default).
- The replay knew one active scope and no paused one.
- Nothing existed for phase 13.
- The agent cannot check out or merge in a product: `gate/pretool.py` refuses a git command that rewrites tracked files, because it would rewrite `.sdlc/`.

## What was decided while building

1. **The gate switches branches itself.** A hotfix that starts from the last release needs the work tree at that commit, and the agent's checkout is refused (it would rewrite the tracked gate state and break the ledger's Keychain anchor). So the gate does it in the operator's command:
   - `HOTFIX` creates branch `hotfix/<id>` at the last release and checks it out.
   - The hotfix's `APPROVE 11` checks the feature's branch out again and merges `hotfix/<id>` into it.
   - Each switch first saves every `.sdlc/` and `.sdlc-proposals/` path the checkout or the merge would touch (tracked at either commit), and puts it back afterwards. The gate's state is never rewound.
   - The merge commit records the gate's state as it stands.
2. **The last release.** It is the source commit of the last `APPROVE 11` in any scope (the product's, a feature's or a hotfix's). For an onboarded product never released through MOADIX, it is the `APPROVE B` commit. The replay keeps it as `_last_release`.
3. **HOTFIX on an uncommitted tree is refused.** The feature must resume exactly where it stopped. Another hotfix while one is active is still refused.
4. **The hotfix ships only its fix.** check-hotfix (HF3) fails a hotfix whose history holds the paused feature's commits, even when the diff limits hold.
5. **The follow-up runs beside the resumed feature.** At the hotfix's `APPROVE 11` it goes to a `follow-up` status, and the feature becomes the active scope again.
   - The operator approves the follow-up with `APPROVE 12 HF-<id> <code>`, and `REVIEW 12 HF-<id>` shows its result. The scoped form accepts only phase 12 of a hotfix awaiting its follow-up.
   - Its validators run on the hotfix's scope (`state.view`), in a cache slot of their own (`validation-12.HF-<id>.json`), started at the end of the agent's turn like the active phase's.
   - `sdlc/hotfixes/<id>/12-*.md` stays writable while the feature runs.
   - A new FEATURE waits until every follow-up is approved, as it waited for a running hotfix's 12 in 0.9.11.
6. **What "merged" means.** HEAD holds the hotfix's release commit (`git merge-base --is-ancestor`), or the hotfix's change is already in the tree: the diff from the hotfix's start to its release, outside the gate's state and the hotfix's own documents, reverse-applies cleanly (`git apply --check -R`).
   - The second form is for a merge that conflicted. The gate aborts that merge and leaves the feature on its own branch, and the agent ports the change and its test by hand.
   - Until then, no phase of the feature closes: `APPROVE`, `PROCEED-PAST` and `COLLAPSE` are refused with the reason, and the gate's own AUTO-CLOSE and AUTO-COLLAPSE wait.
7. **Phase 13 is a standing record, not a ledger phase.** Amendment 4 says it "opens after phase 11 is approved and stays open", and runs when the operator opens a session or sends STATUS.
   - It opens with the first release (`_last_release`) and nothing approves it.
   - Its files are `sdlc/operate/13-operate.md` and `sdlc/operate/incidents/INC-n.md`, writable in every scope from then on. The gate reads them as committed.
8. **Cadences.** Amendment 4 states a cadence for the restore drill (OP6, "on a stated cadence") and 30 days for OP7. OP8 (cost review) and OP10 (tool pins and the Claude Code version) state none, so the record states theirs as it does OP6's. An item is overdue past its stated cadence.
9. **OP7 is the gate's scan of the released commit.** check-scanners runs with `--phase 13` (evidence under `.sdlc/evidence/13/`) on `git archive <release>` (`MOADIX_SCAN_REF`, set only by the worker).
   - STATUS or a session start begins it when the last scan is missing, is of an older release, or is older than 30 days.
   - A high or critical finding, or a tool that could not run, is an item.
10. **What blocks.** Only an open SEV1 incident, and it blocks only FEATURE (Amendment 4: "they do not block feature work, except an open SEV1 incident, which blocks FEATURE"). A HOTFIX stays allowed, since it is the usual fix for such an incident.
11. **Incident links.** `HF-<id>` names a hotfix and `FC-<id>` a feature cycle, and the ledger must have the one named; `rejected: <reason>` needs a reason. A resolved incident needs every field and a link, and a resolved SEV1 or SEV2 a `## Postmortem`.

## The fixes

**1. The pause and resume in the replay** (`gate/state.py`).

- HOTFIX with a `paused` payload sets the active feature to `paused` and the hotfix active. The paused feature must be the active scope, and not a hotfix.
- The hotfix's `APPROVE 11` sets the hotfix to `follow-up`, makes the feature active again and records what it owes: the hotfix, its start commit and its release commit.
- A line for a hotfix in follow-up applies only as `APPROVE 12`.
- New state fields: `_last_release`, `_follow_ups`, `_paused`, `_owed` and `_feature_commit`.
- `state.view(st, sid)` gives the state as seen from a follow-up's scope.

**2. The switch, the resume and the merge check** (`gate/hotfix.py`): `start`, `switch`, `resume`, `owed`, `owed_reason` and `pause_text` (STATUS).

**3. The command** (`gate/opcmd.py`).

- `HOTFIX` during a feature checks the tree is committed and records `paused` (the feature, its branch, its HEAD and its phase) and `source_commit` (the last release). It switches the tree before recording, and switches back if the record fails.
- `APPROVE 11` of such a hotfix resumes the feature and merges the hotfix.
- `APPROVE`, `PROCEED-PAST` and `COLLAPSE` check the owed merge.
- `APPROVE 12 HF-<id>` and `REVIEW 12 HF-<id>` are the scoped forms; USAGE, HELP and the README table show them.
- STATUS shows the paused feature, the merge owed and each follow-up due.
- FEATURE is refused while a follow-up is open, or while a SEV1 incident is open.

**4. Validation by scope** (`gate/validation.py` `slot`, `read`, `ensure`, `start`; `gate/validate.py`, which takes an optional `HF-<id>` scope).

**5. The path map** (`gate/pathmap.py` `classify`, `gate/pretool.py`).

- A follow-up's `12-*.md` is writable while the feature it paused runs.
- `sdlc/operate/**` is writable once phase 13 is open, and refused before, with the reason.

**6. check-hotfix** (`gate/v1/check_hotfix.py`).

- It runs on the follow-up's scope when `MOADIX_FEATURE` names a hotfix awaiting its follow-up.
- HF3 fails a history that holds the paused feature's work.

**7. The gate's own closes** (`gate/auto.py` `advance`). Nothing closes or collapses while a merge is owed.

**8. Phase 13** (`gate/operate.py`, new).

- `review` returns every item from OP1 to OP10.
- `feature_block` gives the SEV1 refusal.
- `status_text` gives STATUS and the session start, and starts the OP7 scan.
- `run_scan`, `start_scan` and `scan_due` run OP7. The worker is `operate.py scan <root> <release>`.
- Also changed: `gate/v1/check_scanners.py` (`--phase 13`, `MOADIX_SCAN_REF`) and `gate/session.py` (the operate items at session start).

**9. The agent's guide.**

- New: `commands/operate.md` and `templates/operate/` (`13-operate.md`, `INC-n.md`).
- `commands/hotfix.md` describes the pause.
- `commands/coverage.md` (generated) gains the pause and phase 13 paragraphs.

## Tests

**`tests/rel0912`, new, 63 checks.**

- **pause (27).**
  - HOTFIX on a dirty tree is refused.
  - HOTFIX during F1 is recorded with `paused` and the release as its start, on `hotfix/h1` at the release commit. The tree is the release's, and the ledger and integrity are intact.
  - The reply names the feature and the branch. FEATURE and a second HOTFIX are refused. STATUS says F1 is paused.
  - HF3 fails a history holding the feature's commits.
  - The real `APPROVE 11` resumes F1 at its phase, on its branch. The gate's merge brings the fix in and keeps the feature's work. Nothing is owed after it, and the tree is clean.
  - The follow-up document is writable and the hotfix's other documents are not. check-hotfix 12 runs on the hotfix's scope. STATUS shows the follow-up due with `APPROVE 12 HF-h1`. The scoped form is refused for another id. `REVIEW 12 HF-h1` works. `APPROVE 12 HF-h1` ends the hotfix while F1 stays active.
  - A merge that conflicts is aborted. The reply names the file, and the feature owes the hotfix: APPROVE and COLLAPSE are refused, and AUTO-CLOSE is held. A hand port, test included, settles it, and the phase then closes.
- **operate (29).**
  - Closed before the release, open after.
  - No record yet is an item.
  - A complete record has no item except the OP7 scan not yet run, and an uncommitted edit changes nothing.
  - Each of OP1, OP2, OP3, OP6 (overdue, and evidence not committed), OP8 and OP10 is an item.
  - OP9: an unknown FEATURE, a rejection without a reason, and an open item.
  - OP4: an unknown HF link. OP5: a missing postmortem. Both are settled by a rejection with a reason and a postmortem.
  - An open SEV1 refuses FEATURE but not HOTFIX. Once it is linked to HF-h1 and resolved, FEATURE starts.
  - OP7: a finding is an item; a clean scan is not; after 30 days it is OVERDUE; a newer release makes it due.
  - STATUS and the session start show the items. The templates exist.
- **docs (7).**

The scanner run inside OP7 uses a stand-in in the operate group (`run_scan(runner=...)`), as rel0911 does for HF2's confined test run.

**Changed.** `tests/rel0911`'s "HOTFIX while a feature is active is refused" became "... pauses it (0.9.12; was refused in 0.9.11)". `tests/rel073` reads the new APPROVE usage line.

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree, run in this session before the commit, gave `run-all: 39 suites, 39 passed, 0 failed, 0 not run; 2668 checks; 1618 s`. That includes gate2 300 and rel0912 63.

The first full run found two defects, both fixed before that run:

- the scoped APPROVE took WAIVE's own `scope=` group, which refused 11 of gate2's WAIVE checks;
- check-static flagged a hard-coded `/tmp` and a `try/except/pass` (ruff S108, S110).

rel073's check of the README's APPROVE usage line now reads `APPROVE <phase> [HF-<id>] [WITH-WAIVERS] <code>`.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (step 2 of the INSTALL section).
2. A real OP7 scan: OSV and Trivy, confined, on task-tracker's released commit. Its code path is phase 9's check-scanners. This release adds only the export of the released commit and the phase label. The first STATUS after installing, in task-tracker, starts it.
3. A real pause on task-tracker: the first HOTFIX typed during a feature. The fixtures switch and merge real git repositories; the product's own tracked `.sdlc/` and branch names are what the first real run adds.

The Terminal-only suites (the checker, the Keychain, the managed policy, the real engine) test nothing this release changes. They were not run in this session.

## Limits and what is left

- **A merge that conflicts is ported by hand.** The agent cannot run `git merge` in a product (it would rewrite `.sdlc/`). When the gate's merge conflicts, the agent edits the files to hold the hotfix's change and its test. A conflict needs the feature to have changed the same lines, which happens from phase 7 on, where the code is writable. A feature at an earlier phase has no code change of its own, so the gate's merge does not conflict there.
- **One pause at a time.** A hotfix pauses one feature. A second HOTFIX while a hotfix is active is refused. A HOTFIX during another hotfix's follow-up, while the feature runs, pauses the feature again.
- **OP7's image scans are phase 9's.** OSV and Trivy's file-system scan read the released commit's export. The image scans (the declared images, and the images the gate builds from the Dockerfiles) use the working tree's product-tools.yaml and Dockerfiles, as phase 9's do.
- **Phase 13 has no approval and no validator run.** Its items are computed on each STATUS and session start, from the committed record. An overdue item blocks nothing except the SEV1 rule.
- **OP2 asks for three journeys.** A product with fewer than three journeys lists every journey it has, and the item stays until it has three (or the operator lives with the item).
- **Next in row 10:** the Claude Code version check and doctor, then SV18.
