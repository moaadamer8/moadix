# Round 0.9 plan

Written 2026-12-04, at MOADIX 0.8.4; updated the same day with the operator's rulings (section 4). The build starts with increment 1a. Sources: `docs/AMENDMENT-4.md`, `docs/AMENDMENT-5.md` (including section 12, added 2026-12-04), task-tracker's `docs/moadix-findings.md` (MF-1 to MF-82) and task-tracker's ledger (seq 1 to 70).

Each increment is one release with its own report, tests on fixtures only, a `plugin.json` version bump and a tag, as both amendments require. The version numbers are tentative.

**Status labels:**
- **Decided:** ruled by the operator, in an amendment or a design document.
- **Direction:** the operator gave it for this round on 2026-12-04 and told the build to go ahead. The increment's report records the design as built.
- **Undecided:** a proposal with open questions (Amendment 4, "Proposals for review"), or a finding with no ruling. Not built until the operator rules.

## 0. Precondition to rule on first

Amendment 5 says "Build only after one product has passed every phase on the current design". Amendment 4 has a similar rule. task-tracker has not passed every phase: it is between phases 7, 8 and 9. Increments 1 and 2 below build Amendment 5 parts.

**Ruled 2026-12-04: waived.** Increment 1 is built before a product has passed every phase; task-tracker's run is the evidence. Increment 1 is proven on task-tracker's remaining phases and on a fresh size S product. Recorded in Amendment 5, ruling R9.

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
2. **Critic runs that do not converge.** Phases 0 to 3 all closed by `PROCEED-PAST` or waivers over late findings on unchanged text (MF-12, MF-18, MF-25). 0.7.2 built the frozen-text rule for that (design §10). Later, operator run caps (SI-1) still needed exceptions and added runs (MF-41, MF-79). Fix: increment 3 (the remainder) and increment 5.
3. **Format and shape failures found late.** Phase 7's task format was checked only by phase 8, which cost two reopens (seq 25, 28; MF-47, MF-48). Codes were spent on proposal shape errors (MF-32, MF-33, MF-80). Test names that cite no story kept check-traceability failing at phase 8 (seq 70). Linters ran only after the critic (MF-41). Fix: increment 5.
4. **Pins and scanners.** A withdrawn apk pin wasted a whole validator run (MF-81), and a cached build hid it (MF-82). Trivy and OSV disagreed on severity, and OSV missed Alpine source packages, which cost two `REOPEN 7` rounds (seq 52, 55; MF-76, MF-77). OpenSSL bundled in Node was invisible to every check (MF-78). Fix: increments 4 and 6.
5. **One operator command per decision.** 15 ADOPTs, 6 WAIVEs, 3 UNCARRYs and a typed command for every collapse. Fix: increment 1 (policies, decision inbox, CARRY-SETTLED, AUTO-COLLAPSE). Amendment 4 proposal 10, one ADOPT per product, is undecided.

## 2. The increments

### Increment 1a (0.9.0): Amendment 5 part 1, autonomy core

**Status:** decided (Amendment 5 sections 2, 3.3, 3.4, 4, 5; rulings R1 to R7; precondition waived by R9). **Built in 0.9.0** (`docs/release-0.9.0-report.md`): recording by countersign (ruling R10); size collapses only for phases `collapse_by_size` names; MF-2, MF-3 and MF-21 had been fixed in 0.7.1 and 0.7.2.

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

**Status:** decided (Amendment 5 section 12, ruling R8, 2026-12-04; `DECIDE <code>` and the phase 4 rule confirmed the same day). **Built in 0.9.1** (`docs/release-0.9.1-report.md`): the inbox and its renders live under `.sdlc/` (the MF-46 trap); POLICY-ACCEPT is not tested end to end in-session; Amendment 4 proposal 10 still undecided.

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

**Status:** decided 2026-12-04: the recommended answers below are the operator's ruling, recorded in Amendment 4 proposal 8. Amendment 5 sections 3.1 and 3.2 (fix-first, AUTO-REOPEN) wait for it. **Built in 0.9.2** (`docs/release-0.9.2-report.md`): the FIX-LANE line is a countersigned gate action; oasdiff and squawk limits wait for the hotfix lane (row 10); a pin's proof reads the gate's check history, which starts with 0.9.2.

**What it fixes:** a later phase fixes the defect it finds without reopening an approved phase. In task-tracker this is the largest single cost: most of the 11 `REOPEN 7` and 3 `REOPEN 8`, with their `APPROVE 7` and `PROCEED-PAST 8` (section 1, item 1).

**Covers:**
- Amendment 4 proposal 8 (a) and (b).
- **MF-42:** the main finding.
- **MF-44:** phase 8 may change `devDependencies` and the matching lockfile entries only.
- **MF-43:** `stryker.config.json` in phase 8's path map.
- **MF-73:** phase 9 cannot write the tests its findings need.
- **MF-75:** restoring a path to HEAD during a reopen is not a write.

**Answers to the open questions (ruled 2026-12-04):**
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

**Status:** decided 2026-12-04. In scoped runs, a new BLOCKER or MAJOR on untouched text is capped at MINOR, except security findings. Recorded as §11 of `docs/critic-convergence-design.md`. **Built in 0.9.3** (`docs/release-0.9.3-report.md`): exception (b), upstream, kept for BLOCKERs (confirmed by the operator the same day); a claim or basis problem now drops its finding instead of failing the evidence.

**Already built (0.7.2, §10 of the design, rulings A1 to A5).** From run 3 on, a run is scoped to the earlier findings and the changed text. A new finding on frozen text goes to the MINOR file, tagged `frozen`, and counts on STATUS. Frozen text is a section unchanged since run n-2. The gate decides "frozen" from the diff. Two exceptions keep a BLOCKER on frozen text: (a) security, privacy or tenant isolation; (b) a contradiction with an approved upstream document. Uncited claims are graded by the claim's role (§10.3, MF-19). task-tracker's phases 0 to 2 (MF-12, MF-18, MF-25) ran before 0.7.2.

**What this increment changes:**
- **Security MAJORs keep their severity.** Under §10.1, only a BLOCKER may take an exception; a security MAJOR on frozen text went to the MINOR file. Now a MAJOR with `exception: security | privacy | tenant` that passes the same lexical check keeps MAJOR.
- **The cap is written down for MAJOR.** Any other new MAJOR on frozen text is a MINOR, as §10.1 (i) already does. Under fix-all (Amendment 5 12.1), this is what lets a phase converge.
- **Exception (b), upstream contradiction.** The ruling names only security, so this exception would no longer keep a BLOCKER on frozen text. This increment keeps (b) as built and asks the operator to confirm. Removing it is a one-line change.
- **MF-79.** One malformed finding no longer voids the run. check-verifiers drops the malformed finding and names it in the result (`dropped`), and the rest of the run counts. If the dropped finding was a BLOCKER, the result says so, and a new run is needed only to raise it again. A schema error in the file as a whole still fails the evidence.

**Tests:**
- Fixture run 3 on frozen text:
  - a security MAJOR with an exception stays MAJOR;
  - a MAJOR with no exception goes to the MINOR file;
  - a security MAJOR whose quote fails the lexical check goes to the MINOR file;
  - BLOCKER behaviour is unchanged.
- Runs 1 and 2 are unaffected.
- MF-79: a run with one malformed finding out of three keeps the other two and names the dropped one; a file whose top-level schema fails still fails.

**Risk:** low-medium. A real non-security defect found late on frozen text is a MINOR. It stays visible in the MINOR file, in the approval package and at the retro. Dropping a malformed BLOCKER could hide it: the result names it, and REVIEW shows it.

### Increment 4 (0.9.4): Pins

**Status:** decided 2026-12-04. Age limit: 3 days for phase 9 and release, 7 days otherwise. The update helper only proposes, and it covers OS packages, npm packages, images and gate tools. The stale-pin preflight and bundled-library detection are direction (MF-81, MF-82, MF-78). **Ruled 2026-12-04 (second ruling, while building):** the helper's proposal for a product pin is applied by the agent's own commit, and the gate checks the commit matches the proposal (ADOPT does not write product files); the stale-pin preflight is built in 0.9.4; bundled-library detection (MF-78) stays direction. **Built in 0.9.4** (`docs/release-0.9.4-report.md`): the age limit, the stale-pin preflight and the helper; MF-78 not built.

**What it fixes:**
- **Update helper:** proposes pin updates as an `.sdlc-proposals/` file for ADOPT. It only proposes. It covers OS packages, npm packages, images and gate tools. A proposal for a product pin goes to `.sdlc-proposals/` for ADOPT; a proposal for a gate tool pin (`gate/config/tools.yaml`) is a report for a MOADIX release, because the product cannot ADOPT gate pins.
- **Stale-pin preflight:** before any long run (request-review, a validator run that builds), the gate checks every `apk add name=version` and `apt-get install name=version` against the branch's index. It refuses to start while a pin does not resolve, and names the package and the version the index has now (MF-81). The coverage guide tells the agent to build with `--no-cache` before evidence (MF-82).
- **Vulnerability database age limit:** check-trivy and check-osv fail when their database is older than a limit, and the evidence records the database date. The limit is 3 days for phase 9 and release (phase 11), 7 days for every other phase.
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

**Status:** direction (2026-12-04). **Ruled 2026-12-04 (second ruling):** build it as written, with Amendment 4 proposal 9 decided as recommended below. **Built in 0.9.5** (`docs/release-0.9.5-report.md`).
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

In order of cost to task-tracker, then by dependencies. **Build order ruled 2026-12-05** (section 5): row 13 (0.9.6), row 6 (0.9.7), row 8 (0.9.8), rows 7 and 9 together (0.9.9), then row 18 (added 2026-12-05: Amendment 5 sections 3.1 and 3.2, before the rest of Amendment 4), then row 10.

| # | Increment | Covers | Status |
|---|---|---|---|
| 6 | **Scanner accuracy:** join Trivy and OSV by CVE and package and take the higher severity; query OSV by source package; fail an unmatched distribution package; read the root compose file's `build:` and pass `build.target` everywhere; Unknown severity without a fix treated like an unfixed High | MF-76, MF-77, MF-67, MF-70, MF-68 | **Decided 2026-12-05:** all five as listed. MF-67: the gate reads the root compose file (`docker-compose.yml` or `compose.yaml`) and builds its `build:` entries, and `--target` ships with it. An unfixed acceptance is keyed on (Dockerfile, target). **Built in 0.9.7** (`docs/release-0.9.7-report.md`) |
| 7 | **Tests on the shipped images:** the suite and Stryker run on a database and Node image built from the product, or at least the evidence names the image used and warns on a major-version difference | MF-69, MF-45 | **Built in 0.9.9** (`docs/release-0.9.9-report.md`). **Decided 2026-12-05:** built with row 9 as one increment, in full (see row 9). Planned as 0.9.9 |
| 8 | **Small gate defects** (one batch; see "Small fixes" below) | MF-29 (ASVS on accepted-risk rows), MF-31 (check_lld SEC-ID scope), MF-37 (`compose.yaml`, `knip.json`, `tsconfig.*.json` in phase 7), MF-61 (Schemathesis memory), MF-72 (request-review phase argument), GF-1 (PARK needs prior setup), GF-2 (OS branch from the pinned image) | **Built in 0.9.8** (`docs/release-0.9.8-report.md`; MF-36's write-form half left for the next batch). **Decided 2026-12-05:** build the batch with each finding's suggestion, GF-1 and GF-2 with their direction. Status checked against the code on 2026-12-05: MF-29, MF-31, MF-34, MF-35, MF-37, MF-61 and MF-72 are open, and MF-34 and MF-35 join the batch. MF-30, MF-32, MF-33, MF-43, MF-44 and the `.gitignore` half of MF-36 are fixed (0.9.0, 0.9.5, 0.9.2, and `ALWAYS_ALLOW` in `gate/pathmap.py`). Planned as 0.9.8 |
| 9 | **Supported test runner for phases 7 and 8:** the gate runs the declared test targets in a confined container | MF-38, MF-39, MF-40 | **Built in 0.9.9** (`docs/release-0.9.9-report.md`). **Decided 2026-12-05,** one increment with row 7, in full. The gate runs `product-tests.yaml`'s declared test targets in a confined container. The database service and the runner may be images the gate builds from the product's Dockerfile and stage, and scans (this needs row 6's `--target`). The evidence names every image used, and the phase 7 and 8 briefs say how to run tests. Status checked on 2026-12-05: all three are still open. Planned as 0.9.9 |
| 18 | **Fix first and AUTO-REOPEN** (Amendment 5 part 2, section 10 item 2): before a waiver or `PROCEED-PAST` inbox item, the agent tries a fix, and the item lists each attempt and why it failed (3.1). The agent's code-free AUTO-REOPEN request: never a mandatory gate; tied to a named finding, with the gate's path map confirming the fix touches the target phase's paths; only inside approved requirements; three unsuccessful correction cycles per issue (3.2, R6). Phase 4: add or strengthen a SEC-ID, never remove or weaken one; no automatic waiver or bypass; unresolved critical and high risks escalated; full audit trail (3.2.1, R7) | A5 sections 3.1, 3.2, 3.2.1; rulings R6, R7 | **Built in 0.9.10** (`docs/release-0.9.10-report.md`): fix attempts on inbox items, the agent's AUTO-REOPEN request (`gate/reopen.py`, opt-in by `auto_reopen: on`), R6 counted across DECIDE and agent reopens, phase 4's threat-model comparison. Decided (2026-11-28). Waits for the fix lane, built in 0.9.2. **Status checked against the code on 2026-12-05: partly built.** Built in 0.9.1: the AUTO-REOPEN that a `DECIDE` relaxation needs (12.4), carried on the DECIDE line, with R6's count per issue (`R6_CYCLES` in `gate/opcmd.py`, `_reopen_cycles` in `gate/state.py`); a fourth cycle is refused. Not built: the agent's own AUTO-REOPEN request and its rules, the phase 4 rules of 3.2.1, and the fix-attempts check of 3.1 (`gate/inbox.py` does not require attempts on an item). Ordered after 0.9.9 and before row 10 |
| 10 | **Amendment 4 build part 1:** hotfix lane, XS class, operate phase, Claude Code version check, doctor, deep security audit (SV18) | A4 sections 1, 2, 3, 9, 12 | Decided. Build after increment 2: the hotfix lane shares the fix lane's failing-then-passing test and diff limits. **Split 2026-12-05** (section 5, ruling 6) into four releases, each with its own tests, report and Terminal-only list: 0.9.11 hotfix lane and XS class; then the operate phase (13); then the Claude Code version check and doctor; then SV18. **0.9.11 built** release 1, the hotfix lane and the XS class (`docs/release-0.9.11-report.md`; HOTFIX refused while a feature is active; ruled after: a hotfix pauses the feature, built in 0.9.12 with the operate phase). **0.9.12 built** release 2, the pause and phase 13 Operate (`docs/release-0.9.12-report.md`). **0.9.13 built** release 3, the Claude Code version check and the doctor (`docs/release-0.9.13-report.md`). **0.9.14 built** release 4, SV18, the deep security audit (`docs/release-0.9.14-report.md`) |
| 11 | **Amendment 4 build part 2:** design quality pipeline, media and motion, launch extras | A4 sections 4, 7, 11 | Decided |
| 12 | **Amendment 4 build part 3:** starter packs, the rest of cost and status, lessons library, trial mode, container isolation | A4 sections 5, 6, 8, 9 | Decided. The `STATUS` slice needed by 1b is built there |
| 13 | **Suites without manual runs** (`tests/run-all.sh`, optional CI) | A4 proposal 13 | **Decided 2026-12-05:** `tests/run-all.sh` now, before row 6, with no CI. **Built in 0.9.6** (`docs/release-0.9.6-report.md`) |
| 14 | **Pushes without Terminal** | A4 proposal 14 | Undecided |
| 15 | **Production readiness:** long-lead approvals, pending-external items in 6b, TLS, staging, hosting provider, monthly cost, privacy per market | A4 proposals 1 to 7 | Undecided. Rule before the first hosted product reaches phase 6b |
| 16 | **Model per agent role:** the gate assigns each agent's model from a pinned config (critics, threat model, security review and architecture on Opus; reviewers and builders on Sonnet at XS and S, Opus at M and L; mechanical work on Haiku; a Sonnet builder relaunched on Opus after a BLOCKER or two failures; a critic never weaker than the builder it checks; the model recorded in evidence; override only by ADOPT; Fable off security roles until tested) | A4 proposal 17 | Undecided. Fits with Amendment 5 part 4 (sequential builders), since builders and relaunches exist only there, after the 6.7 spike shows how a launch's model can be enforced. Measure on one product first, against single-model runs |
| 17 | **Mobile app performance; real-scale load testing** | A4 proposals 15, 16 | Undecided. Needs a product with a mobile client, or with staging (proposal 4) |

### Small fixes

Findings about the gate itself (GF-n), raised by the operator during round 0.9, beside task-tracker's MF-n. They go in row 8's batch.

- **GF-1: PARK needs prior setup** (operator, 2026-12-04).
  - **Finding:** `PARK <code>` is refused unless `.sdlc/product.yaml` has a `park:` section (the stop command and the counts, `gate/opcmd.py` `_park_spec`). So the first PARK of a product costs an extra proposal and an `ADOPT <code>`.
  - **Wanted:** parking works with no prior setup.
  - **Direction** (to confirm when built):
    - with no `park:` section, PARK stops the stack the gate already knows: `live.compose` from `product-tools.yaml`, through `docker compose -f <file> stop`;
    - it records one default count, the product's running containers before and after;
    - a declared `park:` section still overrides the defaults;
    - with no declared stack either, PARK records the line and the tag with empty counts and says that nothing was stopped, instead of refusing;
    - the commands keep today's limits: `docker` or `podman` only, resolved from the gate's trusted directories.
  - **Test:** a fixture product with no `park:` section parks with one code; one with `park:` keeps its declared commands.
- **GF-2: the stale-pin preflight skips stages whose tag does not name the OS branch** (operator, 2026-12-05, at 0.9.5).
  - **Finding:** `gate/pins.py` `_os_of_ref` reads the branch only from the tag: `alpine3.20` in it, an `alpine:` image, or a Debian codename. `FROM postgres:18-alpine@sha256:...` says Alpine but not which branch, so `os_pins` leaves the branch empty. The preflight then notes the pin and skips it, and the helper does the same. The only remedy today is a `# moadix-os: alpine v3.22` line in the stage. That marker is a hand-kept claim that can disagree with the image, and the stage is checked only if someone writes it. The same gap hits Debian tags with no codename (`node:22-slim`, `python:3.13-slim`).
  - **Wanted:** the preflight and the helper find the branch from the pinned image itself, with no marker needed.
  - **Direction** (to confirm when built):
    - when the tag does not name the branch and the FROM is pinned by digest, read `/etc/os-release` from that image: `VERSION_ID` gives Alpine's `v<major>.<minor>`, `VERSION_CODENAME` gives Debian's codename. `/etc/alpine-release` is the fallback for Alpine;
    - read the file without running the image. Either `docker create` then `docker cp <id>:/etc/os-release -` (the daemon pulls the image; the build needs it anyway), or fetch the platform manifest and the layers by digest from the registry and take the last layer that has `etc/os-release`. A pinned digest never changes, so cache the result by digest with no expiry;
    - an unpinned FROM with such a tag (`postgres:18-alpine`) can still use the tag's current image, but the note says the answer may change. Pinning by digest is what makes the answer fixed;
    - a `# moadix-os:` line still overrides. If it disagrees with the image's os-release, that is a problem, not a note;
    - egress: the registry route adds the image hosts (`IMAGE_HOSTS`, plus the blob CDN the registry redirects to) to the preflight's allowlist, so the `docker cp` route is preferred;
    - when the file cannot be read (no daemon, a distroless image with no os-release), the preflight keeps today's note and does not stop the run.
  - **Test:** fixture images (a fixture os-release keyed by digest) for `postgres:18-alpine@sha256:...` and `node:22-slim@sha256:...`. Each pin is checked against the right index with no marker. A marker that disagrees with the image is a problem. An image with no os-release keeps the note.
- **GF-3: the Lighthouse check measures only `/`, signed out** (operator, 2026-12-05, at 0.9.10). **Built in 0.9.15** (`docs/release-0.9.15-report.md`): the declared URL list (`lighthouse.urls`) and the redirect failure; the sign-in step is not built (Lighthouse CI's puppeteerScript needs puppeteer, which the pinned lhci tool set does not hold). Accepted as the page list only (section 5, ruling 13).
  - **Finding:** `gate/v1/check_exec.py` gives Lighthouse CI one URL, the app's origin plus `/` (`"collect": {"url": [browser_url(port) + "/"]}`), and no sign-in step. An app whose `/` needs a session redirects to its sign-in page or fails, so the check measures the wrong page or cannot pass, whatever the product's real pages score.
  - **Wanted:** the check measures pages the product's users reach, signed in where they must be.
  - **Direction** (to confirm when built), either or both:
    - a sign-in step before collecting (Lighthouse CI's `puppeteerScript`), using a test account from the product's fixtures, the same account the live verifier's storage state uses, never a real credential;
    - a declared list of URLs to measure in product-tools.yaml (public ones, or ones measured after the sign-in step), adopted by ADOPT; with no list, `/` as today.
  - **Test:** a fixture app whose `/` redirects to `/login` without a session. With the sign-in step or a declared URL list, the collected URLs are the declared pages and they pass. Without either, the evidence says that `/` redirected to sign-in, rather than scoring the sign-in page as the product.
- **GF-4: the threat model has no severity field** (operator, 2026-12-05, at 0.9.10). Open; not yet in a batch.
  - **Finding:** 0.9.10's phase 4 comparison (`gate/reopen.py` `threat_model_changes`, Amendment 5 3.2.1) needs each SEC-ID's severity. Neither the threat-model contract (`gate/v1/check_threat_model.py`) nor `templates/baseline/04-threat-model.md` has a severity field, so the gate reads the first of `**Severity:**`, `**Risk:**`, `**Risk rating:**` or `**Residual risk:**`. That depends on wording.
  - **Wanted:** every SEC-ID states its severity in one field, which the gate reads.
  - **Direction** (to confirm when built): add `- **Severity:** critical | high | medium | low` to the template and to check-threat-model's required fields. Then the 0.9.10 comparison reads only that field. A product whose approved threat model predates the field gets a MINOR until it is added, not a failure.
  - **Test:** check-threat-model fails a SEC-ID with no severity or an unknown one. The comparison reads `Severity` and no longer reads the other names.
- **MF-83: the test database's data is mounted at PostgreSQL 17's path** (task-tracker, added to the plan by the operator 2026-12-05, at 0.9.11). **Built in 0.9.15** (`docs/release-0.9.15-report.md`).
  - **Finding:** `gate/config/confinement.yaml` `services.postgres.data` is fixed at `/var/lib/postgresql/data`, which is the official image's data directory up to PostgreSQL 17. From 18 the image's `PGDATA` and `VOLUME` are under `/var/lib/postgresql` (a versioned subdirectory), so a product whose test database is another version or image gets its data written outside the gate's mount, or refused at start.
  - **Wanted:** the gate mounts the data where the image itself keeps it.
  - **Direction** (to confirm when built): read the image's own `PGDATA` from its config (`docker image inspect`, `Config.Env`), else its declared `Config.Volumes`, and mount there. `data:` in confinement.yaml becomes a fallback only, and the evidence names the path used.
  - **Test:** a fixture image config with `PGDATA=/var/lib/postgresql/18/docker` mounts there; one with only a `VOLUME` uses it; one with neither uses the fallback.
- **MF-84: run-tests keeps neither the database log nor the JUnit file** (task-tracker, added to the plan by the operator 2026-12-05, at 0.9.11). **Built in 0.9.15** (`docs/release-0.9.15-report.md`): the last 5 runs are kept; the phase 8 tests gate's run log also holds the service logs.
  - **Finding:** `/moadix:run-tests` (`gate/testrun.py`, `gate/v1/check_exec.py`) reads each target's `/out/<junit>` for the counts and then drops it with the run's output directory, and the service containers' logs (the test database's) go with the containers. After a failing run there is nothing to read but the summary line.
  - **Wanted:** each run keeps its JUnit files and the service containers' logs where the agent and the operator can read them.
  - **Direction** (to confirm when built): copy each target's JUnit file and `docker logs` of every service container (tail-limited, secrets redacted as the evidence already is) into `.sdlc/cache/testrun/<run>/` before the containers are removed; the run's report names the files. Keep the last few runs only.
  - **Test:** a fixture run that fails leaves its JUnit file and a database log in the run's folder, and the report names them; an older run past the limit is removed.
- **GF-5: the live verifier needs `.auth/storage-state.json` made by the operator** (operator, 2026-12-05, at 0.9.11). **Built in 0.9.15** (`docs/release-0.9.15-report.md`): the 6b line is `- **Live verifier account:** signs up`, read from 6b as approved.
  - **Finding:** the pinned Playwright MCP starts with `--storage-state .auth/storage-state.json` (`.claude-plugin/plugin.json`), and `docs/INSTALL.md` tells the operator to create the file by signing in with codegen. A product whose live verifier signs up its own account needs no saved session, yet phase 10a still waits on the operator's file.
  - **Wanted:** no operator step when the verifier signs up its own account.
  - **Direction** (to confirm when built): when the product's approved 6b states that the verifier signs up its own account, the gate writes an empty storage state (`{"cookies": [], "origins": []}`) at `.auth/storage-state.json` before 10a's verifier launch, if the file is missing, and never overwrites one that exists. `.auth/` stays gitignored. Otherwise the brief keeps telling the operator to create it.
  - **Test:** a fixture whose 6b says the verifier signs up gets the empty file at 10a's launch; an existing file is unchanged; a fixture whose 6b does not say so gets no file and the brief's instruction.
- **GF-6: an inbox option key in upper case is refused only when the gate files the item** (operator, 2026-12-06, at 0.9.14). **Built in 0.9.15** (`docs/release-0.9.15-report.md`).
  - **Finding:** an option key must match `^[a-z0-9][a-z0-9-]{0,39}$` (`gate/inbox.py` `KEY`, checked in `validate`). That check runs only when the gate takes the proposal in (`inbox.ingest`, from `auto.advance`: the Stop hook, the validator worker, after each command). `contract.py proposals` (`adopt.lint`) skips `.sdlc-proposals/inbox/`, so a key like `Proceed-Past` passes the agent's own lint, the item never reaches the inbox, and the reason sits in `.sdlc/cache/inbox-errors.json` until someone looks.
  - **Wanted:** the agent learns of every inbox error when it writes the proposal, before it ends its turn.
  - **Direction** (to confirm when built): `adopt.lint` runs `inbox.validate` (with the product's phases and the adopted fix-all policy) on each `.sdlc-proposals/inbox/*.yaml` and reports each error as `FAIL proposals: inbox/<name>.yaml: <reason>`, so `contract.py proposals` and the preflight catch it. Upper case is still refused, not folded, since the operator types the key in DECIDE. The refusal names the lower-case form to use. REVIEW and STATUS list any proposal left in `inbox-errors.json`.
  - **Test:** a proposal with key `Keep-Failing` fails `contract.py proposals` naming the file, the key and `keep-failing`; a valid one passes; the ingest still refuses the bad one and REVIEW lists it.
- **GF-7: a DECIDE sent with other text spends the code and records nothing** (operator, 2026-12-06, at 0.9.14). **Built in 0.9.15** (`docs/release-0.9.15-report.md`); the code stays spent (operator, 2026-12-06).
  - **Finding:** `gate/opcmd.py` `parse` matches DECIDE only as the whole message (`DECIDE_RX`, anchored at both ends). A message that starts `DECIDE` and has any other line gets the MALFORMED reply. A message with text before the `DECIDE` line is not a command at all: `parse` returns nothing (the multi-line test in `parse` excludes it from MALFORMED), so `handle` burns every six-digit code in it (`_burn_all`) and says nothing. The operator sees no refusal, and the agent sees no note that a command was missed.
  - **Wanted:** the operator is told plainly that the message was not a command, why, and what to send.
  - **Direction** (to confirm when built):
    - any message with a line that is exactly `DECIDE <6 digits>`, or that starts with another verb followed by a six-digit code, gets the MALFORMED reply even when other text surrounds it. The reply names the line that looked like the command and what else was in the message ("send the command alone; the D-n lines are the only other lines it takes"), and the agent relays it verbatim;
    - the code stays spent. A code that has appeared in the conversation is exposed, the gate cannot tell a typo from a replayed code, an unspent code stays valid for up to 90 seconds (the checker accepts the previous, current and next 30-second step), and a new code costs the operator at most a 30-second wait; today's rule (`_burn_all` on every refusal) stays (ruled 2026-12-06);
    - the reply also lists the D-n lines it could read, so the operator can resend them unchanged with a new code.
  - **Test:** `"Here are my answers:\nDECIDE <code>\nD-1 keep-failing"` and `"DECIDE <code>\nD-1 keep-failing\nthanks"` each get the MALFORMED reply naming the DECIDE line and listing D-1; nothing is recorded; the code is spent; the exact command alone still records.
- **MF-86: check-lane treats a docs-only commit as an unproven code fix** (task-tracker, added to the plan by the operator 2026-12-06, at 0.9.15). **Built in 0.9.15** (`docs/release-0.9.15-report.md`).
  - **Finding:** `gate/lane.py` `lane_commits` makes any commit of phases 8 to 10c that changes a path the phase does not own a fix-lane commit. `docs/**`, `.gitignore`, `README.md` and `CLAUDE.md` are writable in every phase (`pathmap.ALWAYS_ALLOW`) and owned by none, so a commit touching only them needed a `Fix-Lane` trailer and a failing test.
  - **Built:** a path that is always allowed and owned by no phase never makes a commit a lane commit, and is not counted among a lane commit's code paths (its limits, its sensitive-path rule, its test rule).
  - **Test:** a docs/.gitignore-only commit in phase 8 is no lane commit; a code commit still is, and its docs file is not among the lane's paths (`tests/rel0915` lane).
- **GF-8: ADOPT with nothing proposed** (operator, from task-tracker, 2026-12-06, at 0.9.15). **Built in 0.9.15** (`docs/release-0.9.15-report.md`); the code stays spent, as GF-7 ruled.
  - **Finding:** an ADOPT sent when `.sdlc-proposals/` held nothing adoptable was refused as "the proposal was refused: there is nothing to adopt", with the code spent; the reply did not say whether the proposal had already been adopted, or that the folder held only files ADOPT never takes.
  - **Built:** the reply starts `ADOPT NOT recorded: there was nothing to adopt.`, names what the folder holds that ADOPT never takes (waivers.yaml, pins.yaml, inbox/, reopen/), and what the last ADOPT adopted (its ledger seq and files), then asks for the proposal first and a new code.
  - **Test:** `tests/rel0915` adopt.
- **DEF-1, generalised: unfilled placeholders in shipped operator texts** (task-tracker, added to the plan by the operator 2026-12-06, at 0.9.15). **Built in 0.9.15** (`docs/release-0.9.15-report.md`).
  - **Finding:** task-tracker's DEF-1, a template placeholder left in a shipped legal text, was found only by the live verifier in 10a.
  - **Built:** `gate/optexts.py` and check-operator-texts. Operator texts are the terms, privacy and other legal files, and every text file under `design/copy/` or `content/`; a placeholder is a bracketed phrase such as `[Company name]` or `[...]`. In 6b each operator text that still holds one must be named in an `sdlc/06b-*.md` document (an item the operator fills); at 10a and 11 none may hold one, and the live verifier's launch is refused while one does.
  - **Test:** `tests/rel0915` optexts.
- **GF-9: the live verifier drives only Chromium** (operator, from task-tracker, 2026-12-06, after 0.9.15). **Backlog; not built.**
  - **Finding:** the pinned Playwright MCP (`.claude-plugin/plugin.json`, `@playwright/mcp` 0.0.83) is started with no `--browser`, so the live verifier drives Chromium only. An acceptance criterion that names Firefox or Safari cannot be exercised in 10a, and the operator has to check it by hand.
  - **Options** (to choose when built):
    - **(a) Firefox for the live verifier:** pin Firefox in the Playwright browser set and let the live verifier drive it too, for example a second pinned MCP server started with `--browser firefox`, with its own storage state and evidence folder. Safari stays manual: Playwright's WebKit is not Safari.
    - **(b) Warn in phase 2:** a preflight on the phase 2 documents flags each criterion that names a browser the live verifier can't drive, so it is planned as a manual 10a item, not found in 10a.
  - **Test:** when built.
- **MF-87: check-live-verification asks for a Lighthouse report from an MCP tool no session has** (task-tracker, 10a, added by the operator 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Built:** the gate's own check-exec-lhci-10a measures Lighthouse and now also judges the category scores of quality-thresholds.yaml. check-live-verification asks for nothing when LV8 is covered or N/A; it still reads and scores a report under evidence/live/, noting whether the operator stamped it (GF-12).
  - **Test:** `tests/rel0916` lh.
- **MF-88: axe.checked_elsewhere is not read for LV-INVENTORY.csv rows** (task-tracker, 10a, 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Built:** an inventory row (target, state) with no URL is covered by a declaration as a screen-states row is, and named in the notes.
  - **Test:** `tests/rel0916` axe.
- **MF-89: trace-lint counts the 10a report's `### US-n` headings as second definitions** (task-tracker, 10a, 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Built:** the 10a reports (web and mobile) join phase 9's report in REFERENCE_HEADS (US, NFR), as 0.8.0 did for SEC (MF-58).
  - **Test:** `tests/rel0916` trace.
- **MF-90: provenance sidecars are required at release, but no 10a capture path writes them** (task-tracker, 10a, 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Built:** `gate/stamp.py`, the agent's stamping step at capture time; a capture's own files and the gate's state folder (evidence/, the sidecars, .sdlc/) no longer make the stamp dirty, and a sidecar written before the fix that says dirty is re-judged from the history (operator, 2026-12-06: the gate's state folder never makes a capture dirty; task-tracker's 75 run-5 sidecars pass); the 10a guide says to stamp each capture as it is made, and the audit's messages name stamp.py and STAMP.
  - **Test:** `tests/rel0916` agent.
- **GF-11: the gap critic's preflight refuses on a check the operator already ruled broken** (operator, from task-tracker, 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Finding:** a DECIDE answer ruling check-contract-10a broken (proceed-past) did not stop the preflight from refusing the critic's launch on trace-lint's lines.
  - **Built:** the preflight leaves out the FAIL lines of a check a DECIDE ruled broken, only for that check (contract lints are check-contract-<phase>, static traceability is check-traceability) and only in that phase; `contract.py preflight` names the ruling.
  - **Test:** `tests/rel0916` ruled.
- **GF-12: a way to stamp evidence the operator made** (operator, 2026-12-06). **Built in 0.9.16** (`docs/release-0.9.16-report.md`).
  - **Finding:** evidence only the operator can make (Lighthouse signed in, a Firefox run) has no provenance the release gate accepts; a sidecar cannot say "the operator made this", since the agent can write any sidecar.
  - **Built:** `STAMP <code>` records, from `.sdlc-proposals/stamps.yaml`, each committed and unchanged file's path, sha256, claims and method in the ledger (`gate/stamps.py`); the provenance audit treats a file whose bytes match as the operator's, for its claims; a changed file loses the stamp.
  - **Test:** `tests/rel0916` stamp.
- **GF-10: operator-free stack control and CLEAN** (operator, 2026-12-06, at 0.9.16). **High priority. Decided 2026-12-06 (design's four questions answered; CLEAN also restores the agent's own recorded uncommitted edits to HEAD, never an operator's); built as 0.9.17, test-first, after 0.9.16 is installed:** `docs/DESIGN-stack-control.md`.
  - **Finding:** in 10a every restart of the live stack waits for the operator, because SI-3 forbids the agent the runbook's commands, which decrypt the live passwords. Files the agent created in a phase that is no longer current can only be removed by the operator (MF-75).
  - **Wanted:**
    - a gate-run `/moadix:stack start|stop|restart|status` that runs the 6b runbook's commands (adopted as `stack:` in product.yaml, checked against the approved runbook) with the secret read from the operator's Keychain into the child's environment only, so the agent restarts the stack without seeing a credential (SI-3 stays true);
    - a gate `/moadix:clean` that removes only untracked files the gate recorded the agent creating, unchanged since, outside the protected classes.
  - **Built in 0.9.17** (`docs/release-0.9.17-report.md`): `gate/stack.py` (`/moadix:stack`, `stack:` in product.yaml checked against the approved 6b runbook, the dotenvx key read from the Keychain into the child's environment only, output holding it withheld, the hook's side doors), `gate/writelog.py` (the write log, with a PostToolUse hook) and `gate/clean.py` (`/moadix:clean`: removes the agent's own untracked files and restores its own uncommitted edits of tracked files to HEAD, never an operator's). STACK and CLEAN are journal lines countersigned by the next operator code.
  - **Test:** `tests/rel0917`.
- **MF-92: the gate records a DECIDE, then replies "NOT recorded" to the same message** (task-tracker, 10a, 2026-12-06). **High priority. Built in 0.9.17** (`docs/release-0.9.17-report.md`).
  - **Finding:** Claude Code ran the prompt hook twice for one prompt; the first check recorded the DECIDE (once, a STAMP), the second refused it as already answered, and the operator resent, spending codes.
  - **Built:** `gate/opcmd.py` judges one message once: a per-product lock, and the last recorded message's sha256, seq and reply; a second check of the same message within 10 minutes repeats the reply and changes nothing. A refused message is not remembered.
  - **Test:** `tests/rel0917` once.
- **MF-93: no verdict for a story verified by automated tests on the operator's decision** (task-tracker, 10a, 2026-12-06). **Built in 0.9.17** (`docs/release-0.9.17-report.md`).
  - **Built:** check-live-verification's story verdict TESTS-ONLY ("verified by automated tests, not observed live"), counted when it names existing tests and a DECIDE answer of phase 10a that is not strict; noted as a live observation owed, and listed so on the release scorecard. Not built: STATUS's line and the gap critic closing a finding on the same D-n.
  - **Test:** `tests/rel0917` testsonly.
- **MF-94: the live verifier's launch is refused on draft texts the product does not ship** (task-tracker, 10a, 2026-12-06; DEF-14 there). **Built in 0.9.17** (`docs/release-0.9.17-report.md`).
  - **Finding:** gate/optexts.py counted every committed file under design/copy/ as shipped; task-tracker's image leaves design/ out and the app reads content/, which git ignores, so the drafts could only be cleared by REOPEN 6.
  - **Built:** a committed operator text counts only when the image's build context holds it (less .dockerignore, by Docker's rules) or a Compose bind mount includes it; with no Dockerfile and no Compose file, or one the gate cannot read, every text counts. A regular expression's character class is not a placeholder.
  - **Test:** `tests/rel0917` optship.
- **MF-95: MF-86's exemption turns a fix in .gitignore and docs into a "test-only" lane commit** (task-tracker, 10a, 2026-12-06). **Built in 0.9.17** (`docs/release-0.9.17-report.md`).
  - **Built:** the exemption applies to the ownership rule only; in a lane commit an exempt file (docs/, .gitignore, README.md, CLAUDE.md) with its test is the fix, and its test must still fail at the parent. A test-only commit still fails.
  - **Test:** `tests/rel0917` lanedoc.
- **GF-13: Claude Code's auto-updates block every operator command** (operator, 2026-12-12, at 0.9.17). **Built in 0.9.18** (`docs/release-0.9.18-report.md`).
  - **Finding:** Claude Code updated itself four times in a week (2.1.337, 2.1.339, 2.1.341, 2.1.346). Each update put the gate on a version it had not verified, so it refused every recorded command until a 75-minute `managed/install.sh` run. Right after 0.9.17 was installed (2.1.341 verified), the doctor showed 2.1.346, unverified.
  - **Built:**
    - The managed policy turns the background update off (env `DISABLE_AUTOUPDATER=1`, as Claude Code's setup docs say).
    - `gate/ccpin.py` installs one version with the documented command.
    - `managed/install.sh` and `managed/doctor.sh` offer to pin back to the newest verified version.
    - `managed/install.sh --update-claude [version]` is the deliberate update: it updates Claude Code, then runs the corpus on it.
    - `tests/run-all.sh` turns the update off for the suites' own sessions.
  - **Test:** `tests/rel0918`.

The rest of Amendment 5 follows its own build order (section 10). Fix-first and AUTO-REOPEN (part 2) are row 18 above. The revised section 6 (ruling R11, 2026-12-05) is not in this round: the position brief, the spike, sequential builders, suspect links and the measurement on onlineMarket clones. Its precondition: task-tracker passes phases 10a to 12 on 0.9 first. Parallel builders are no longer in the build order (Amendment 5, 6.10).

## 4. Rulings of 2026-12-04

1. **Section 0:** Amendment 5's precondition is waived for round 0.9; task-tracker's run is the evidence (Amendment 5, R9).
2. **Increment 2:** the fix lane's open questions are answered as recommended, and recorded as decided in Amendment 4 proposal 8.
3. **Increment 3:** in scoped runs, a new MAJOR on untouched text is capped at MINOR, except security findings (design §11).
4. **Increment 4:** vulnerability database age limit of 3 days for phase 9 and release, 7 days otherwise. The update helper only proposes, and covers OS packages, npm packages, images and gate tools (Amendment 4, next-round backlog).
5. **Increment 1b:** `DECIDE <code>` and the phase 4 rule are accepted.

Still open: Amendment 4 proposals 9 and 10 (recommended with increments 5 and 1b); exception (b) in increment 3.

## 5. Rulings of 2026-12-05

Given at 0.9.5, after the status of rows 6 to 9 was checked against the code.

1. **Row 6, scanner accuracy:** build all five as listed. For MF-67, the gate reads the root compose file and builds its `build:` entries. It does not just fail on a `build:` it does not build. `--target` ships with it.
2. **Row 8, small gate defects:** build the open findings (MF-29, MF-31, MF-34, MF-35, MF-37, MF-61, MF-72) with each finding's suggestion, and GF-1 and GF-2 with their direction.
3. **Rows 7 and 9:** one increment, in full. The gate runs the declared test targets in a confined container, on images it may build from the product, and names every image in the evidence.
4. **Row 13:** `tests/run-all.sh` first, before row 6, with no CI. Each later increment runs it before tagging.
5. **Row 18, at 0.9.10:** AUTO-REOPEN is opt-in through `auto_reopen: on` in autonomy.yaml, and every autonomy proposal the agent writes states it, so autonomy is one ADOPT (the guide says so, and the proposal lint flags a proposal without the key). The phase 4 comparison reads `Severity` (or Risk, Risk rating, Residual risk); the template is to get a Severity field (GF-4).
6. **Row 10:** split into four releases, in this order: 0.9.11 hotfix lane and XS class; the operate phase; the Claude Code version check and doctor; SV18. Each has its own tests, report and Terminal-only list. Small fix GF-3 (Lighthouse measures only `/`, signed out) is added to the plan.
7. **Row 10, after 0.9.11:** `HOTFIX` while a feature is active is **allowed, and pauses the feature** (operator, 2026-12-05, replacing 0.9.11's default of refusing it). The hotfix starts from the last release. After the hotfix's release (its phase 11) the feature resumes, and it must merge the hotfix's changes before its next phase can close; the gate checks the merge. Built test-first in 0.9.12, with the operate phase (`docs/release-0.9.12-report.md`). A second hotfix while one is active is still refused.
8. **Row 10, 0.9.11's deviations from Amendment 4** (report, "Limits and what is left"): accepted as decided; all are stricter. Additive migrations (squawk) and non-breaking API changes (oasdiff) in a hotfix stay on the backlog (Amendment 4, next-round backlog).
9. **Small fixes added:** MF-83, MF-84 and GF-5 (section 3, "Small fixes").
10. **Small fixes added (2026-12-06, at 0.9.14):** GF-6 (inbox proposals are checked when written) and GF-7 (a DECIDE with other text in the message gets a clear refusal) (section 3, "Small fixes").
11. **Small fixes, 2026-12-06:** GF-7 keeps the code spent (agreed). 0.9.15 builds MF-83, MF-84, GF-3 (the URL list), GF-5, GF-6 and GF-7 on its own branch from release-0.9.14 (`docs/release-0.9.15-report.md`). HOTFIX pausing an active feature (ruling 7) was already built in 0.9.12.
12. **Added to 0.9.15 (2026-12-06, from task-tracker):** MF-86 (docs-only commits are not lane commits), GF-8 (an empty ADOPT says there was nothing to adopt; the code stays spent, as GF-7) and DEF-1 generalised (operator texts checked for placeholders in 6b, at the live verifier's launch, at 10a and at 11).
13. **0.9.15's two decisions accepted (2026-12-06):** (a) GF-3 stays the page list only: no sign-in step, and puppeteer is not added to the pinned lhci tool set for now. (b) The operator-text placeholder check reads text files only, not `.ts` or `.tsx` source; a legal text written in a component is not caught. 0.9.10 to 0.9.15 are installed together after task-tracker finishes 10a.
14. **0.9.16 (2026-12-06, task-tracker waiting in 10a):** MF-87 to MF-90, GF-11 (the preflight honours DECIDE rulings, only for that check and phase) and GF-12 (STAMP, the operator's stamp on evidence the operator made), on their own branch from release-0.9.15; 0.9.10 to 0.9.16 installed together as soon as it is ready. GF-10 (stack control and CLEAN) is designed for review, not built.
15. **0.9.17 (2026-12-06):** GF-10 (operator-free stack control and CLEAN, with the operator's four answers), built test-first on its own branch from master after 0.9.16 was installed, pushed and tagged; with task-tracker's MF-92 (one operator message judged once), MF-93 (TESTS-ONLY), MF-94 (operator texts the product ships) and MF-95 (the lane's exempt fixes). Not pushed or installed.
16. **0.9.18 (2026-12-12):** GF-13 (Claude Code's auto-updates block every operator command), built test-first on its own branch from master after 0.9.17 was installed. Not pushed or installed.

Still open: Amendment 4 proposal 10; rows 14 to 17.
