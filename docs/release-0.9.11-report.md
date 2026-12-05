# 0.9.11: the XS size class and the hotfix lane (row 10, release 1 of 4)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, row 10: Amendment 4 sections 1 (the hotfix lane) and 2 (the XS size class). The operator split row 10 on 2026-12-05 into four releases, in this order, each with its own tests, report and Terminal-only list: this one; then the operate phase (13); then the Claude Code version check and doctor; then SV18.

**Status before.** Checked against the code on 2026-12-05: no `HOTFIX` command, no hotfix scope, and no size below S. `profiles.yaml` described S, M and L; the size regex accepted S, M or L only.

## What was decided while building

1. **HOTFIX is refused while a feature is active.** I asked whether a hotfix may start during a feature, and there was no answer before this build. The gate keeps one scope at a time, as it does for features: `HOTFIX` is refused while a feature or another hotfix is active, and `FEATURE` is refused while a hotfix is active. The refusal names the active scope and its phase. If the operator wants a hotfix to interrupt a feature, that is a later change: the feature's state would be suspended and resumed, which the replay does not do today. **Ruled after the build (2026-12-05):** a hotfix during a feature is allowed and pauses it; the hotfix starts from the last release, and after its release the feature resumes and must merge the hotfix before its next phase closes. Built in 0.9.12 (`docs/ROUND-0.9-PLAN.md` section 5, ruling 7).
2. **A hotfix is a scope with three phases, HF, 11 and 12.** It is recorded like a feature: the ledger line carries the scope id `HF-<id>`, and later lines carry it the same way. Phase HF holds steps HF1 to HF6 and needs one `APPROVE HF <code>` (Amendment 4: "APPROVE HF once, after HF6"). 11 is HF7 ("as phase 11") and 12 is HF8. HF, 11 and 12 are mandatory gates, so only the operator approves them; `HF` was added to `AUTO_MANDATORY`. A feature id may not start with `HF-`.
3. **Mandatory gate 0 and a hotfix.** Amendment 5 makes phase 0 a mandatory gate. A hotfix has no phase 0: its incident brief is part of phase HF, and the operator's `APPROVE HF` covers it. The operator's approval of what is being fixed is kept; it just comes once, at HF.
4. **Where the state lives.** Amendment 4 puts a hotfix's state in `.sdlc/hotfixes/<id>/`. The gate keeps it where it keeps a feature's: `.sdlc/features/HF-<id>/phase.yaml`, rebuilt from the ledger, with the same replay. The documents are in `sdlc/hotfixes/<id>/`, as the amendment says.
5. **XS is a feature size only.** The product's own BRD declaring XS reads as unknown, so nothing is collapsed and the agent is told a product is S, M or L. XS's coverage bars are S's (`contract.bar_size`).
6. **The XS claims are checked whenever the agent's turn ends, and in REVIEW.** The range is the feature's start commit to HEAD. Documents (`sdlc/`, `docs/`, README, CLAUDE.md) and the gate's state do not count. A broken claim is a gate action, `RECLASSIFY <phase>`, countersigned by the next operator code like AUTO-CLOSE. It is always on: it can only make the cycle stricter, so it needs no opt-in.
7. **What RECLASSIFY reopens.** The feature becomes S for good. The gate reopens the first phase that XS collapsed and S does not (3, 4, 5, 6 or 11b), when that phase is behind the current one. Phases 1, 6b and 10c, which S also collapses, stay collapsed. If the feature has not reached any such phase yet, the size is just recorded, and the phase runs when it comes.

## The fixes

**1. XS** (`gate/v1/hlib.py`, `gate/contract.py`, `gate/v1/check_size_profile.py`, `gate/feature.py`, `gate/config/profiles.yaml`, `templates/feature/00-brd.md`). The size regex accepts `XS`. `profiles.yaml` has `sizes.XS`, which collapses 1, 3, 4, 5, 6, 6b, 10c and 11b with the reason "XS: no change in this area (verified by diff)" and each phase's checks that will not run. `collapsed_phases` takes the gate's size override, so a reclassified feature collapses what S collapses. `COLLAPSE` in an XS feature does not compare the size with `product.yaml`'s, which is the product's size.

**2. The claims and RECLASSIFY** (`gate/xs.py`, new; `gate/auto.py` `advance`; `gate/state.py`). These are the six claims:

- `files<=5`: at most 5 files changed.
- `no-schema`: no migration, SQL, Prisma, Drizzle or schema file.
- `no-api`: nothing under `api/` or `openapi/`, and no OpenAPI or Swagger file anywhere.
- `no-sensitive-module`: no file the fix lane's auth, payment or tenancy pattern matches.
- `no-new-dependency`: no key added to `dependencies`, `peerDependencies` or `optionalDependencies`.
- `no-new-screen`: no added file under `pages/`, `screens/` or `views/`, and no added `app/**/page.*`.

The replay records `_size_override` and reopens the target through the same reset as AUTO-REOPEN. Its integrity rule rejects a RECLASSIFY in these cases:

- it is not in an active feature;
- it is not at the feature's current phase;
- the feature was already reclassified;
- its target is not a collapsed phase before the current one.

REVIEW says whether the claims hold, are broken or were broken.

**3. The hotfix scope** (`gate/pathmap.py` `HOTFIX`, `hotfix_phases`, `is_hotfix`; `gate/state.py` replay; `gate/contract.py` `doc_dir`; `gate/v1/readonly.py`, `check_scanners.py`).

- Phase HF owns `sdlc/hotfixes/<id>/HF-*.md` and the fix lane's code and test paths. Phase 11 owns `11-*.md` and `release/**`, and phase 12 owns `12-*.md`.
- The product's approved documents are frozen during a hotfix. The write guard says the follow-up lists them.
- Another hotfix's documents, and any hotfix document when none is active, are refused.
- A hotfix has no coverage contract and no gap critic: no COVERAGE.md skeleton is written and no critic is scheduled.

**4. The command** (`gate/opcmd.py`). `HOTFIX <hotfix-id> <code>` has its USAGE and HELP lines, and the README table has a row for it. Its precheck needs an approved baseline, no active feature or hotfix, and an id never used. `APPROVE 11` of a hotfix merges no documents. The phase pattern accepts `HF`.

**5. The checks** (`gate/v1/check_hotfix.py`, new; `gate/config/registry.yaml`; `gate/validate.py` `scope_of`; `gate/verify.py`). A hotfix runs only the validators of scope `hotfix`:

- **HF:** check-hotfix-HF, check-exec-tests-HF, check-gitleaks-HF, check-semgrep-HF, check-osv-HF and check-verifiers-HF.
- **11:** check-hotfix-11.
- **12:** check-hotfix-12.

check-hotfix covers these steps:

- **HF1:** the brief's fields: Symptom, Severity, Blast radius, Requirement, Reproduction and Failing test. No placeholder is allowed, and each AC-n or BR-n must be defined in the product's approved documents.
- **HF2:** the brief's tests fail on the start commit, with only those tests added, and pass at HEAD. This runs in the confined container through `lane._run_tests`, and the result is cached by start commit, HEAD and tests.
- **HF3:** at most 10 files and 300 lines; package.json may change only devDependencies and overrides; no migration, SQL, schema or API contract; an auth, payment or tenancy file only under `WAIVE HOTFIX-<id>`.
- **HF7:** Version, Deployed (a commit that contains the approved HF commit) and Rollback.
- **HF8:** Root cause, Why missed, Product documents (`none` needs a reason) and Regression test (a committed test path).

Phase 7's code reviewer, and the TypeScript reviewer when TS or JS changed, are scheduled in phase HF on the hotfix's changed files.

**6. The follow-up** (`gate/hotfix.py`, new; STATUS). While the hotfix is at phase 12, STATUS shows the days left of the 7. After that it shows `HOTFIX <id> FOLLOW-UP OVERDUE`.

**7. The agent's guide.** `commands/coverage.md` (generated) gains the XS paragraph. `commands/feature.md` gains XS. `commands/hotfix.md` and `templates/hotfix/` (HF-brief.md, 11-release.md, 12-follow-up.md) are new.

## Tests

**`tests/rel0911`, new, 81 checks, all passing (run on its own, 37 s).** Groups:

- **size (6):**
  - XS from a feature's BRD: the collapse list, the reason, and the checks not run.
  - XS in the product's BRD is unknown.
  - The S override.
  - The bars.
  - XL and XXL are not sizes.
- **claims (14):** each claim held and broken on a real diff. Documents and devDependencies do not count. Editing an existing page is not a new screen.
- **reclass (13):**
  - COLLAPSE of XS phases is recorded.
  - A claim that holds writes nothing, and REVIEW 7 says so.
  - A migration is reported in REVIEW. The gate writes RECLASSIFY 3; the replay makes the feature S, phase 3 current and the later phases draft. It never reclassifies twice.
  - COLLAPSE 3 is then refused.
  - The next real operator command countersigns it.
  - A forged RECLASSIFY is an integrity failure.
  - Outside a feature, nothing is checked.
- **hotfix (13):**
  - HOTFIX is refused before a release and while a feature is active. It is recorded with scope HF-h1 and phases HF, 11 and 12.
  - The documents folder.
  - FEATURE, a second HOTFIX and a feature id `HF-x` are refused while it runs.
  - The path map.
  - Exactly the hotfix's validators run, and the feature's and product's are unchanged.
  - The code reviewer is scheduled in HF and nothing in 11.
  - HF is mandatory.
- **checks (25):**
  - HF1: missing, placeholder, undefined requirement.
  - HF2: fail then pass, pass on the start commit, still failing at HEAD, cached. These use a stand-in for the confined test run.
  - HF3: within limits, 11 files, a migration, a new dependency, an auth file without and with the waiver.
  - HF7: missing, a deployed commit without the hotfix, passing.
  - 11 merges nothing.
  - The overdue arithmetic and the STATUS line.
  - HF8: missing, `none` without a reason, passing.
  - Approving 12 ends the hotfix; its id cannot be used again; a feature then starts.
- **docs (10).**

**Changed.** `tests/gate2` counts the hotfix validators in their own bucket (8). `tests/rel0910` checks that the version is 0.9.10 or later, as rel099 does, instead of exactly 0.9.10.

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree (in this session, before the commit): `run-all: 38 suites, 38 passed, 0 failed, 0 not run; 2605 checks; 1584 s`. Among them gate2 300 (check-static and check-hardcoded-state clean; its registry count gains a 0.9.11 bucket for the 8 hotfix validators), rel0910 63 and rel0911 81.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (step 2 of the INSTALL section).
2. The real proof of HF2 and the scanners in phase HF: what they run, in the confined container, is code this release reuses, not changes. check-scanners only gained `--phase HF`, which names where the evidence is recorded. The first real hotfix on task-tracker is their end-to-end test.

The Terminal-only suites (the checker, the Keychain, the managed policy, the real engine) test nothing this release changes. They were not run in this session.

## Limits and what is left

The deviations from Amendment 4 below were accepted as decided on 2026-12-05 (all are stricter). Additive migrations and non-breaking API changes in a hotfix stay on the backlog.


- **HF3 is stricter than Amendment 4 on schema and API.** The amendment allows an additive migration (squawk) and a non-breaking API change (oasdiff). The gate refuses any migration, SQL, schema or API contract change in a hotfix, which then has to be a feature. The direction is to run check-api-tools' oasdiff and squawk on the hotfix's range instead.
- **HF5 runs on the whole tree, not the diff.** That is stricter. A product with an unaccepted critical or high finding already on the tree cannot pass a hotfix until it accepts or fixes it. Findings accepted at the last APPROVE 9 stay accepted.
- **HF6 is the product's whole unit and integration suite** (check-exec-tests), not phase 10b's Playwright regression specs. Running 10b's suite needs the live stack, which a hotfix does not stand up yet.
- **Amendment 4's "security verifiers"** in phase HF: the code reviewers run, and the Claude Security triager (phase 9's) does not.
- **HF8's document updates are listed, not merged back.** The product's documents are frozen during the hotfix; the follow-up names the documents a later cycle updates.
- **The overdue follow-up blocks nothing.** It is shown in STATUS while the hotfix is at phase 12, and the next FEATURE waits until 12 is approved, as it waits for a retro.
- **Next in row 10:** the operate phase (13), then the Claude Code version check and doctor, then SV18.
