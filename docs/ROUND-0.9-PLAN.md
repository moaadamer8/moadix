# Round 0.9 plan

Written 2026-12-04, at MOADIX 0.8.4. Docs only: nothing here is built. Sources: `docs/AMENDMENT-4.md`, `docs/AMENDMENT-5.md` (including section 12, added 2026-12-04), task-tracker's `docs/moadix-findings.md` (MF-1 to MF-82) and task-tracker's ledger (seq 1 to 70).

Each increment is one release with its own report, tests on fixtures only, a `plugin.json` version bump and a tag, as both amendments require. The version numbers are tentative.

**Status labels:**
- **Decided:** ruled by the operator, in an amendment or a design document.
- **Direction:** the operator gave it for this round on 2026-12-04, but no design document records it yet. The text is written and approved before the build.
- **Undecided:** a proposal with open questions (Amendment 4, "Proposals for review"), or a finding with no ruling. Not built until the operator rules.

## 0. Precondition to rule on first

Amendment 5 says "Build only after one product has passed every phase on the current design". Amendment 4 has a similar rule. task-tracker has not passed every phase: it is between phases 7, 8 and 9. Increments 1 and 2 below build Amendment 5 parts.

**Decision needed:** waive that precondition for round 0.9, or hold increment 1 until task-tracker has released. **Recommendation:** waive it, and prove increment 1 on task-tracker's remaining phases and on a fresh size S product. Most of the cost below comes from the missing autonomy and fix lane, so waiting for them would add the same cost again.

## 1. What cost task-tracker the most time

The ledger has 70 lines from 2026-11-16 to 2026-12-04:

| Command | Count | Note |
|---|---|---|
| PROCEED-PAST | 20 | 11 on phase 8, 3 on phase 7, 6 on phases 1 to 6b |
| ADOPT | 15 | Proposals, allowlists and settings, one at a time |
| APPROVE | 11 | 8 of them are `APPROVE 7` after a reopen |
| REOPEN 7 | 11 | 4 during phase 8 (seq 23 to 32), 7 once phase 9 had started (seq 43 to 68) |
| WAIVE | 6 | Phases 0 and 3, critic topics |
| REOPEN 8 | 3 | seq 41, 50, 61 |
| UNCARRY | 3 | |

Ranked by cost:

1. **The phase 9 to 7 to 8 loop.** From seq 43 to 70, every security fix that phase 9 found in code or images took `REOPEN 7`, then `APPROVE 7`, then `PROCEED-PAST 8` back to phase 9. Each pass cost three codes, phase 7's validators and reviewers, and critic runs in two phases. This happened seven times. Examples: base-image pins (seq 52, 55), and a dependency override with a session recheck (seq 68). Phase 8 was re-passed each time over the same standing failures (a Schemathesis ST202 phase 5 contract gap) and the critic findings of each new run. Causes: MF-42, MF-44, MF-73, MF-75. Fix: the fix lane (increment 2), and one code per phase (increment 1).
2. **Critic runs that do not converge.** Phases 0 to 3 all closed by `PROCEED-PAST` or waivers over late findings on unchanged text (MF-12, MF-18, MF-25). Operator run caps (SI-1) needed exceptions and added runs (MF-41, MF-79). Fix: increment 3.
3. **Format and shape failures found late.** Phase 7's task format was checked only by phase 8, which cost two reopens (seq 25, 28; MF-47, MF-48). Codes were spent on proposal shape errors (MF-32, MF-33, MF-80). Test names that cite no story kept check-traceability failing at phase 8 (seq 70). Linters ran only after the critic (MF-41). Fix: increment 5.
4. **Pins and scanners.** A withdrawn apk pin wasted a whole validator run (MF-81), and a cached build hid it (MF-82). Trivy and OSV disagreed on severity, and OSV missed Alpine source packages, which cost two `REOPEN 7` rounds (seq 52, 55; MF-76, MF-77). OpenSSL bundled in Node was invisible to every check (MF-78). Fix: increments 4 and 6.
5. **One operator command per decision.** 15 ADOPTs, 6 WAIVEs, 3 UNCARRYs and a typed command for every collapse. Fix: increment 1 (policies, decision inbox, CARRY-SETTLED, AUTO-COLLAPSE). Amendment 4 proposal 10, one ADOPT per product, is undecided.

## 2. The increments

### Increment 1a (0.9.0): Amendment 5 part 1, autonomy core

**Status:** decided (Amendment 5 sections 2, 3.3, 3.4, 4, 5; rulings R1 to R7). Needs the precondition ruling (section 0).

**What it fixes:** clean non-mandatory phases close themselves (`AUTO-CLOSE`), and any other non-mandatory phase needs at most one code. A carry is settled by evidence (`CARRY-SETTLED`). A phase that does not apply, by a ruling already in the ledger, collapses without a command (`AUTO-COLLAPSE`). A fix that passes by loosening a check is flagged and blocks auto-close (the weakening check).

**Covers:**
- Amendment 5 sections 2, 3.3, 3.4, 4 and 5; Amendment 4 proposals 11 and 12 (decided there).
- **MF-3:** 11b collapse on a WEB ruling.
- **MF-2:** one definition of size S. AUTO-COLLAPSE from the size ruling needs a single source.
- **MF-30:** pytm keyed to the size rule.
- **MF-21:** carries collected from every critic run of the phase, not only the last. CARRY-SETTLED cannot be trusted while carries are lost.

**Tests:**
- Fixture products for every row of 2.1, each failing alone, where the phase must not auto-close.
- An AUTO-CLOSE ledger line that cannot be read as APPROVE.
- REOPEN of an auto-closed phase.
- CARRY-SETTLED without file:line evidence is refused; a security carry never passes phase 9.
- AUTO-COLLAPSE without a ledger ruling is refused; 11b collapses on WEB.
- The weakening check: a deleted test, a skipped assertion, a widened accepted value, a raised threshold or timeout, a narrowed scan or mutation scope, and an added allowlist entry. Each is flagged, and one with an ADR and critic acceptance passes.
- Attack corpus: the agent forges AUTO-CLOSE, AUTO-COLLAPSE or CARRY-SETTLED lines, or edits `autonomy.yaml`.
- Prove it on a size S product.

**Risk:** high. For the first time the gate closes phases with no operator command. A false negative in the weakening check, or a clean condition read wrongly, lets a weak phase through unseen. Mitigations: R2 (clean means clean), every auto-close listed in the next approval package, REOPEN, and the attack corpus. The weakening check is heuristic: a change it does not recognise (for example, a test rewritten so that it asserts less) can pass. The critic review of flagged commits is the backstop.

### Increment 1b (0.9.1): Amendment 5 part 1, policies and the decision inbox

**Status:** decided (Amendment 5 section 12, ruling R8, 2026-12-04).

**What it fixes:**
- The run no longer stops for each decision. The agent takes the strictest option, records it in `sdlc/DECISIONS-PENDING.md` and continues.
- The operator answers once a day with `DECIDE <code>`.
- Fix-all, no-skipping and risk-appetite policies, set in phase 0 or 4.
- `POLICY-ACCEPT` ledger lines.

**Covers:**
- Amendment 5 sections 1.1, 2.1 (inbox row), 5, 7 and 12.
- The `STATUS` lines it needs: open item count and age of the oldest. This is a slice of Amendment 4 section 6 (decided), built here.
- The PROCEED-PASTs of task-tracker phases 1 to 3 and 8 become inbox items under no-skipping, unless a check was broken. MF-58 and MF-66 are examples of broken checks, which no-skipping allows.

**Tests:**
- Policy file: refused for a product with a money flow or customer personal data when it allows auto-accept; refused when it would accept a fixable or confirmed high finding.
- Phase 4 with a policy proposal does not auto-close.
- WAIVE and WITH-WAIVERS of a MAJOR are refused under fix-all. PROCEED-PAST is refused for a product-caused failure under no-skipping.
- `DECIDE`: exact-message parsing, unknown `D-n`, a replayed code, partial answers (unnamed items stay open), and a relaxation that would waive a confirmed high (refused).
- The inbox is append-only, written only through the gate operation, and IDs are never reused.
- Relaxation routing: an open phase directly; a closed non-mandatory phase by AUTO-REOPEN, counted toward R6; a mandatory gate refused without REOPEN.
- The stop rule: a fixture where one path stays open keeps running; a fixture where every path depends on an item stops, with the DECIDE line.

**Risk:** high, and different from 1a. The run can go a long way on strict choices that a later answer reverses, so the work is redone. "Strictest option" for a business question needs judgement that the gate cannot check. The 12.3 table limits this, the assumption is recorded, and a new commitment is never made. How the gate tells "payments or customer data" from phase 0 must be pinned down in the build (B22, data inventory).

**Undecided, recommended here:** Amendment 4 proposal 10 (one ADOPT per product) fits this increment, beside the policies. task-tracker needed 15 ADOPTs. Rule on it before 1b, or leave it for later.

### Increment 2 (0.9.2): The fix lane

**Status:** undecided. Amendment 4 proposal 8 has open questions, and the operator rules on them before the build. Amendment 5 sections 3.1 and 3.2 (fix-first, AUTO-REOPEN) wait for it.

**What it fixes:** a later phase fixes the defect it finds without reopening an approved phase. In task-tracker this is the largest single cost: most of the 11 `REOPEN 7` and 3 `REOPEN 8`, with their `APPROVE 7` and `PROCEED-PAST 8` (section 1, item 1).

**Covers:**
- Amendment 4 proposal 8 (a) and (b).
- **MF-42:** the main finding.
- **MF-44:** phase 8 may change `devDependencies` and the matching lockfile entries only.
- **MF-43:** `stryker.config.json` in phase 8's path map.
- **MF-73:** phase 9 cannot write the tests its findings need.
- **MF-75:** restoring a path to HEAD during a reopen is not a write.

**Recommended answers to the open questions:**
- **Which phases:** 8, 9 and 10a to 10c. Phase 9 is added because the loop in section 1 is phase 9's.
- **What may change:** the fix itself and its test, never only the test. The test names a defect-register entry: TS16 for phases 8 and 10, and an SF-n, SEC-ID or image finding for phase 9. It must fail at the parent commit and pass at HEAD.
- **Changes without a unit test:** a dependency override, a lockfile change or a Dockerfile pin. The failing check takes the test's place: the scanner check fails at the parent and passes at HEAD.
- **Limits:** the hotfix lane's diff limits (Amendment 4 section 1), so the two lanes share one implementation.
- **Ledger and review:** a signed `FIX-LANE` line for each lane commit. Phase 7's exec checks are re-run on the commit, and the code reviewer and the typescript reviewer review the lane's diff before the phase closes.

**Tests:**
- A lane commit is refused in each of these cases:
  - its test passes at the parent;
  - it has no named register entry;
  - it touches an auth, payment or tenancy module without a WAIVE;
  - it goes over the diff limits;
  - it changes `package.json` outside `devDependencies`.
- A lane commit with all of these passes and writes the ledger line.
- The reviewers are scheduled on the lane diff.
- MF-75: restoring a path to HEAD is allowed, and writing new content to the same path is refused.

**Risk:** medium-high. The lane can become a way around phase 7's review. Mitigations: the failing-then-passing proof checked by the gate, the diff limits, the reviewers on every lane diff, and the weakening check from 1a, which also applies to lane commits.

### Increment 3 (0.9.3): Critic convergence on scoped runs

**Status:** direction (2026-12-04). It extends `docs/critic-convergence-design.md`, where §1 to §10 are built. Write it as §11 there and have the text approved before the build.

**What it fixes:** from the third critic run of a phase on, a scoped run raises a BLOCKER only:
- on a line changed since the previous run, by the gate's diff between the two runs' commits;
- or on a security topic: a threat-model, SEC-ID or SV topic, or a finding of class security.

A new MINOR on untouched text goes to the phase's MINOR file, and appears in the approval package and at the retro. The gate enforces the downgrade from the diff; it does not take the critic's word for it.

**Covers:**
- MF-12, MF-18, MF-25: late BLOCKERs on unchanged text.
- MF-79: one malformed finding voids the run. The evidence checks (§10.4) run when `CRITIC.json` is written, so the critic can correct it. Otherwise only the malformed finding is dropped, named, and the rest of the run kept.
- SI-1's run caps, which this makes predictable.

**Open questions to rule with the text:**
- Is a new MAJOR on untouched text also capped at MINOR? With fix-all (12.1), an uncapped MAJOR keeps a phase from converging. **Recommendation:** cap it, except on security.
- Does MF-19 (trivial uncited claims are BLOCKERs) go in here? **Recommendation:** yes, as a MINOR unless a decision depends on the claim (D1.1).

**Tests:**
- Fixture runs 1 to 4 on the same phase:
  - a non-security BLOCKER on an unchanged line at run 3 becomes a MINOR;
  - a security BLOCKER on an unchanged line stays a BLOCKER;
  - a BLOCKER on a changed line stays a BLOCKER;
  - a line moved but not changed counts as unchanged;
  - runs 1 and 2 are unaffected.
- MF-79: a malformed finding is returned to the critic at write time, or dropped alone.

**Risk:** medium. A real defect on untouched text found late is downgraded. Security is exempt, the MINOR stays visible, and the retro reviews downgraded MINORs. The diff must survive renames and moved sections. MF-17 and MF-22 show where line matching went wrong before.

### Increment 4 (0.9.4): Pins

**Status:**
- The update helper is undecided (Amendment 4, next-round backlog, with open questions).
- The stale-pin preflight, the vulnerability database age limit and bundled-library detection are direction (2026-12-04), from MF-81, MF-82 and MF-78.

**What it fixes:**
- **Update helper:** proposes pin updates as an `.sdlc-proposals/` file for ADOPT. It only proposes. **Recommendation** for its open question: it covers OS packages, npm packages and images first; gate tools stay MOADIX releases.
- **Stale-pin preflight:** before any long run (request-review, a validator run that builds), the gate checks every `apk add name=version` and `apt-get install name=version` against the branch's index. It refuses to start while a pin does not resolve, and names the package and the version the index has now (MF-81). The coverage guide tells the agent to build with `--no-cache` before evidence (MF-82).
- **Vulnerability database age limit:** check-trivy and check-osv fail when their database is older than a limit, and the evidence records the database date. The limit is undecided. **Recommendation:** 3 days for phase 9 and release, 7 days otherwise.
- **Bundled-library detection (MF-78):** for each image the gate builds, record the versions of the libraries the main runtime bundles (Node: `process.versions` and `node_shared_*`). Check them against OSV for the upstream package, and report a bundled copy older than the distribution's fixed package as a finding.

**Tests:**
- Preflight against a fixture APKINDEX with the version present, withdrawn or superseded.
- The age limit at the boundary, and a missing database date (UNKNOWN).
- MF-78 with a fixture image whose Node bundles an older OpenSSL than the apk package: a finding is reported.
- Helper output is a valid proposal and never changes a file itself.

**Risk:** medium.
- The preflight needs network access to the package index outside a build. That is a new egress path, through the build proxy's allowlist only.
- Bundled-library detection runs the product's image, so it uses the existing confined runner.
- Matching upstream versions to OSV can give false positives or false negatives. Report each match with its basis.

### Increment 5 (0.9.5): Preflight before the critic: test-name traceability (SI-4) and proposal checks when written

**Status:** direction (2026-12-04).
- SI-4 is task-tracker's adopted standing instruction: before every gap-critic run, run all the gate's linters and fix their FAILs. Making the gate run it is MF-41's suggestion.
- Amendment 4 proposal 9 (every SEC-ID has a test) is undecided and overlaps this increment.

**What it fixes:**
- The gate runs the SI-4 preflight itself when the agent launches the gap critic or requests review. It refuses the launch while any FAIL is open, and prints every FAIL line (MF-41).
- The preflight adds test-name traceability: check-traceability's parser runs from phase 7 on. It covers the task format with stories, design and SEC-IDs (MF-47, MF-48) and test names that cite no story or SEC-ID (task-tracker seq 70).
- Proposals are checked when written: `.sdlc-proposals/waivers.yaml` (each field against the WAIVE patterns, and the reason's alphabet and length), `standing.md`, `policies.yaml` (from 1b) and the `product-*.yaml` files, for example a scalar `cannot_see`. This is done by a hook on the write or by `contract.py waivers|standing|policies` lints. Each error names the field and the rule (MF-32, MF-33, MF-74, MF-80). The coverage guide lists each field's pattern beside the WAIVE line.

**Recommended:** rule on Amendment 4 proposal 9 with this increment. Each SEC-ID's verification method becomes a criterion in the ac-coverage-critic's map, and a SEC-ID whose only tests reach no route the surface enumerator lists is flagged (MF-73).

**Tests:**
- A critic launch with a failing linter is refused, and the refusal lists every FAIL.
- A task list in table form fails in phase 7.
- A test named with no story fails the preflight.
- A waiver proposal with a space in its scope, a 301-character reason or a quote fails when written, naming the field.
- A scalar `cannot_see` fails.

**Risk:** low-medium. A preflight that is too strict blocks the critic on a linter's false positive. The hook false positives of MF-5, MF-8 and MF-16 show this risk. Every refusal names the rule, and the preflight runs only the linters the gate already trusts.

## 3. After the five: open findings and the rest of Amendment 4

In order of cost to task-tracker, then by dependencies.

| # | Increment | Covers | Status |
|---|---|---|---|
| 6 | **Scanner accuracy:** join Trivy and OSV by CVE and package and take the higher severity; query OSV by source package; fail an unmatched distribution package; read the root compose file's `build:` and pass `build.target` everywhere; Unknown severity without a fix treated like an unfixed High | MF-76, MF-77, MF-67, MF-70, MF-68 | MF-67 is in Amendment 4's backlog (undecided: read the root compose file or fail on unbuilt `build:`, and whether `--target` ships with it). The others have no ruling (undecided) |
| 7 | **Tests on the shipped images:** the suite and Stryker run on a database and Node image built from the product, or at least the evidence names the image used and warns on a major-version difference | MF-69, MF-45 | Undecided |
| 8 | **Small gate defects** (one batch) | MF-29 (ASVS on accepted-risk rows), MF-31 (check_lld SEC-ID scope), MF-37 (`compose.yaml`, `knip.json`, `tsconfig.*.json` in phase 7), MF-61 (Schemathesis memory), MF-72 (request-review phase argument) | Undecided. First confirm which of MF-29 to MF-45 are still open: no release report names them |
| 9 | **Supported test runner for phases 7 and 8:** the gate runs the declared test targets in a confined container | MF-38, MF-39, MF-40 | Undecided. Confirm the status first. It cost four operator round trips |
| 10 | **Amendment 4 build part 1:** hotfix lane, XS class, operate phase, Claude Code version check, doctor, deep security audit (SV18) | A4 sections 1, 2, 3, 9, 12 | Decided. Build after increment 2: the hotfix lane shares the fix lane's failing-then-passing test and diff limits |
| 11 | **Amendment 4 build part 2:** design quality pipeline, media and motion, launch extras | A4 sections 4, 7, 11 | Decided |
| 12 | **Amendment 4 build part 3:** starter packs, the rest of cost and status, lessons library, trial mode, container isolation | A4 sections 5, 6, 8, 9 | Decided. The `STATUS` slice needed by 1b is built there |
| 13 | **Suites without manual runs** (`tests/run-all.sh`, optional CI) | A4 proposal 13 | Undecided. Worth ruling early: every increment above adds Terminal-only suites |
| 14 | **Pushes without Terminal** | A4 proposal 14 | Undecided |
| 15 | **Production readiness:** long-lead approvals, pending-external items in 6b, TLS, staging, hosting provider, monthly cost, privacy per market | A4 proposals 1 to 7 | Undecided. Rule before the first hosted product reaches phase 6b |
| 16 | **Model per agent role** | A4 proposal 17 | Undecided. Measure after Amendment 5's 6.7 spike |
| 17 | **Mobile app performance; real-scale load testing** | A4 proposals 15, 16 | Undecided. Needs a product with a mobile client, or with staging (proposal 4) |

The rest of Amendment 5 follows its own build order (section 10): parts 2 to 6 (fix-first and AUTO-REOPEN after increment 2, the 6.7 spike, sequential builders, the measurement, parallel builders). They are decided but not in this round.

## 4. Decisions needed before the round starts

1. **Section 0:** waive the "one product has passed every phase" precondition for round 0.9, or not.
2. **Increment 2:** the fix lane's open questions (Amendment 4 proposal 8). The recommended answers are in increment 2.
3. **Increment 3:** approve the §11 text for critic convergence, including whether MAJORs on untouched text are capped.
4. **Increment 4:** the vulnerability database age limit, and the scope of the update helper.
5. **Optional, recommended:** Amendment 4 proposal 10 with 1b, and proposal 9 with increment 5.
