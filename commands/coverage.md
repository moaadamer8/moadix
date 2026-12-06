---
description: How the MOADIX cross-phase contract works in every phase (COVERAGE.md, DISCOVERY.md, ADRs, the gap critic, the size rule) and the coverage topics of each phase. Changes no gate state.
---
<!-- Generated from gate/config/coverage-topics.yaml by gate/contract.py coverage_doc(). Do not edit. -->
Every phase (Baseline and feature cycles too) leaves three things beside its documents, in `sdlc/<label>/` (`sdlc/features/<id>/<label>/` in a feature cycle). The gate checks them. For feedback before you commit, run a linter from the product root: `python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/contract.py" <lint> . <phase>` (`${CLAUDE_PLUGIN_ROOT}` is the moadix plugin directory; <lint> is coverage, discovery, adr, trace, ears or cite). It prints FAIL and MINOR lines; only the gate's own run counts.

1. **Discovery, in rounds.** Ask the operator in rounds, not one question per message:
   - A round holds only questions that do not depend on each other. A question whose options depend on another answer waits for the next round.
   - Each question has 2-4 lettered options (A-D) and your recommendation with one line of why. A question of fact (the operator's tax status, where they deliver) has options but no recommendation: say so.
   - The operator answers the whole round in one line, for example `Q-4 B, Q-5 A, Q-6 C`.
   - Ask as many rounds as the phase needs. Never guess an answer to avoid asking; an assumption the operator did not confirm is a question for the next round.

   Log each answer in `DISCOVERY.md` (the format is the same whatever the round):

   ```
   ## Q-1: <the question>
   - A: <option>
   - B: <option>
   Recommendation: B, <why>
   Chosen: B
   ```

   For a question of fact, the recommendation line is `Recommendation: none (question of fact)`. If the phase raises no question, write `No questions: <why>`. Q-n IDs are never reused.
2. **Coverage.** `COVERAGE.md` lists every topic ID of the phase (below), each as `- <ID>: [title](../NN-doc.md#section)` pointing at the section that covers it, or `- <ID>: N/A: <reason>`. coverage-lint refuses a missing or duplicated ID, an anchor that does not resolve, a hollow section, and an empty, boilerplate or copied reason. The gate keeps a pre-filled skeleton at `.sdlc/coverage/<scope>-<label>-COVERAGE.md`: copy it and fill it in.
3. **Decision records.** Each decision is `adr/ADR-nnn-<slug>.md` (MADR): `# ADR-nnn: <decision>`, then `## Context`, `## Alternatives` (at least two), `## Criteria`, `## Decision`, `## Consequences`, `## Sources` (each with a URL and a date, YYYY-MM-DD). A superseding record says `Supersedes: ADR-nnn`.

**Trace IDs.** Every downstream ID cites an existing upstream ID in its own section or item (trace-lint): B-/BR-/BG- -> R- -> P-/US-(/AC-) -> H-/ADR- -> TH-/SR- -> SEC- -> L- -> U- -> V- -> T- (task) -> TS- -> LV-/RG-/CL- -> RL- -> STR- -> RT-. An ID is defined once (a heading or a bold list item; a row of a table whose first column is `ID` is a register entry), never reused, and never deleted once a phase was approved: mark it withdrawn.

**Phase 2** (ears-lint): each acceptance criterion is EARS (`The <system> shall ...`, `When <trigger>, the <system> shall ...`, `While <state>, ...`, `If <condition>, then the <system> shall ...`, `Where <feature>, ...`), one `shall`, no vague words (fast, user-friendly, appropriate, etc., TBD, should, ...); every story has an `If ..., then ...` AC; every NFR has a number and a unit; the role x action matrix (P3) marks every cell allow or deny and denies something. **Phase 1** (cite-lint): every URL carries a retrieval date on its line, every research claim has a source, and every link resolves.

**The gap critic.** When the phase is committed, launch `moadix:gap-critic` (the gate writes its brief). Its findings are BLOCKER (refuses APPROVE, cannot be waived), MAJOR (refuses APPROVE until fixed or waived by the operator), MINOR (a file for the operator) or CARRY (below the phase's depth: recorded for the later phase its defers rule names; never blocks this phase). The operator's waiver line is exactly `WAIVE <id>[,<id>...] [owner=<name>] [scope=<what it covers>] [expiry=YYYY-MM-DD] reason=<text> <code>`, with `gap-critic.<GC id>` as the id; one WAIVE may name several, comma-separated; owner, scope and expiry default to operator, the finding's document and 30 days. To keep a phase to one code, write the waivers you propose to `.sdlc-proposals/waivers.yaml` (`waivers:` entries with `id` and `reason`, optionally `owner`, `scope`, `expiry`): REVIEW shows them, and `APPROVE <phase> WITH-WAIVERS <code>` approves the phase and records exactly those waivers under that one code (a proposal naming a BLOCKER or an unknown id refuses the whole command). The gate gives every finding a stable id, `GC-<phase>-<n>`: the brief says which ids the run's new findings will get, and the critic's final message lists `C<k> = GC-...`, so a WAIVE can be typed before REVIEW. The next brief lists earlier findings with what happened to each (waived, carried, ruled, fixed?, open), so findings converge. A waiver binds one finding and lapses when the cited text changes. To rule on a finding in the log, write `Rules: GC-<phase>-<n>` in the Q-n or ADR that decides it. Fix the documents, commit, and launch it again. It never passes a phase. Runs 1 and 2 of a phase are full reviews; from run 3 a run reviews only the earlier findings and the sections changed since the previous run, and a new finding on a section unchanged since run n-2 counts only as a security, privacy, tenant-isolation or upstream-contradiction BLOCKER (otherwise it goes to the MINOR file, tagged frozen). An uncited claim is a BLOCKER only when it is a legal, cost, security or feasibility claim a decision depends on; cite the source's sentence for such a claim, because the critic has no network and judges support only from quoted text. Its result is tied to the documents it read: a fix commit to them needs a new run before APPROVE, so plan on at least two runs for a phase with a BLOCKER. A verifier's result stays current while its document set is byte-identical to the commit it reviewed: committing other files does not make it stale.

**Depth and carries.** Each phase below lists what it decides and what it defers (to which phase). A gap that matches no defers rule is judged at the current phase exactly as before; decides wins every overlap; nothing about security, privacy or tenant isolation is carried past phase 9. On APPROVE or PROCEED-PAST the gate records the phase's carries in the ledger as `CARRY-<phase>-<n>`. The target phase's COVERAGE.md lists each one addressed to it (`- CARRY-0-3: [section](../NN-doc.md#anchor)` or `N/A: <reason>`; the gate's skeleton pre-lists them). A carry left open after its target phase closes blocks the release; the operator may close it with `WAIVE CARRY-<phase>-<n> ...` and a reason (never a security, privacy or tenant-isolation one) or pull a carry back with `UNCARRY <GC id or CARRY id> <code>`.

**The size rule.** The size and platform ruling come from B19 (the BRD's `- **Size:**` and `- **Target Platform Ruling:**`). Topics N/A by default at that size may stay `N/A: size-default` (the skeleton fills in the canned reason); `partial` defaults still need a section. The operator can turn a default back on or rule a topic N/A through `ADOPT` of `.sdlc-proposals/config/coverage-overrides.yaml` (`turn_on: [ID]`, `na: [{topic: ID, reason: ...}]`); then write `N/A: operator`.

**Collapsing a phase.** At size S the operator may instead collapse phases 1, 6b, 10c (`COLLAPSE <phase> <code>`), recorded with the reason and the checks that will not run; a collapsed phase needs no COVERAGE.md and no critic run. When such a phase is not collapsed, its topics follow the size rule below. A phase the platform ruling leaves out (11b under WEB) collapses the same way at any size.

**XS (feature cycles only).** A feature may declare `- **Size:** XS` in its BRD additions: phases 1, 3, 4, 5, 6, 6b, 10c, 11b collapse the same way, and its coverage bars are size S's. XS is a claim the gate checks on the feature's real diff whenever your turn ends and in REVIEW: at most 5 files outside the documents; no migration, SQL or schema file; no API contract; no auth, payment or tenancy module; no new dependency; no new page or screen. A broken claim makes the feature S for good: the gate records `RECLASSIFY` (countersigned by the next operator code) and reopens the first phase XS skipped that S runs, so it is done. A small fix to a released product's promised behaviour is a hotfix instead (`/moadix:hotfix`).

**A hotfix pauses the feature (0.9.12).** When the operator types HOTFIX during a feature, the feature is paused where it stands (commit its work first: HOTFIX is refused on an uncommitted tree). The gate moves the work tree to branch `hotfix/<id>` at the last release, keeping its own state; the hotfix holds only its fix, never the feature's commits. The hotfix's APPROVE 11 puts the work tree back on the feature's branch and the gate merges `hotfix/<id>` into it. If that merge conflicts, the gate aborts it and the feature owes the hotfix: no phase of the feature closes (APPROVE, COLLAPSE, PROCEED-PAST, the gate's own AUTO-CLOSE) until HEAD holds the hotfix's release commit or its change, so port the change and its test by hand. Never check out, merge or rebase yourself. The hotfix's follow-up, `sdlc/hotfixes/<id>/12-*.md`, stays writable while the feature runs; the operator approves it with `APPROVE 12 HF-<id> <code>`.

**Phase 13, Operate (0.9.12).** From the product's first release, `sdlc/operate/` is writable in every scope: `13-operate.md` (OP1 SLOs with alert thresholds, OP2 synthetic checks of the top three journeys, OP3 error tracking and a dated deliberate-error test, OP6 the restore drill, OP8 the cost review, OP9 feedback items, OP10 the tool-pin and Claude Code review, each review on a stated cadence) and `incidents/INC-n.md` (OP4; OP5 a postmortem for a resolved SEV1 or SEV2). The gate reads them as committed when the operator sends STATUS or opens a session, and runs OP7 itself (OSV and Trivy on the released commit, at least every 30 days). Items appear in STATUS; only an open SEV1 incident blocks FEATURE. See `/moadix:operate`.

**Docker runs outside the sandbox only as the whole command.** The policy lets a command that starts with `docker` reach the Docker engine only when it is the entire command: no `cd`, `&&`, `;`, pipe, environment prefix or script around it (in any other form the socket is refused: `connect: operation not permitted`). Use docker's own flags instead of `cd`: `docker compose --project-directory app -f app/compose.yaml up -d`, `docker build -f app/Dockerfile app`, `docker run --rm -w /work <image> <command>`, `docker exec -w /app <container> <command>`, and `--env-file <file>` instead of an environment prefix. One docker command per Bash call.

**Live gates: the app's origin.** Every gate that talks to the running app (Schemathesis, ZAP, Lighthouse CI, axe) reaches it at one origin the gate owns, `http://sut.localhost:<port>` (product-tools.yaml `live.port`), and uses it for its URL, its Host header and, where it sends one, its Origin header. In the gate test stack (`live.compose`), set `APP_ORIGIN` (or the product's own allowed-origin setting) to exactly that value, for example `APP_ORIGIN: http://sut.localhost:3000` for port 3000, and allow no other host. `.localhost` is a secure context over plain http, so `Secure` and `__Host-` cookies work there unchanged.

**Phase 9: SEC headings and test-fixture secrets.** In `09-security-report.md`, a `### SEC-nnn` heading verifies the threat model's SEC-ID: trace-lint reads it as a reference, not a second definition. A gitleaks hit is high and cannot be waived. When one is a test fixture (a throwaway password in `tests/` or a `fixtures/` directory, never under `src/`), propose an entry per finding in `.sdlc-proposals/config/product-tools.yaml` for the operator to review and ADOPT: `gitleaks: allow: - {fingerprint: "<commit>:<path>:<rule>:<line>" (history) or "<path>:<rule>:<line>" (tree), path: <path>, reason: "<why it is not a credential>", fixture: true}`. check-gitleaks prints each finding's fingerprint. A whole rule or path is never allowlisted; REVIEW lists every finding the allowlist lets through. A quote of such a fixture's value in another tracked file (a findings log, a README; never under `src/`, never configuration) takes an entry with `same-value-as: "<the tests/ fixture entry's fingerprint>"` in place of `fixture: true`; the gate applies it only when the quoted value is that fixture's. check-security's own secret scan applies the same allowlist. **Schemathesis:** an operation whose contract documents a refusal status ST201 does not count (413 for a body over the limit) is accepted by `schemathesis: refusal-statuses: [413]` in the same file, adopted the same way. **Image vulnerabilities:** check-trivy scans the images declared under `images:` (bases) and every image the gate builds from the product's Dockerfiles: the root `Dockerfile` (the shipped image), each `build:` of `live.compose`, and each Dockerfile under `tests/gate/`. Each is built as the live gates build it (FROM pinned by digest, the same build network), scanned before the run is cleaned up and recorded by its image ID in `trivy-built.json`; a Dockerfile the gate cannot build fails. Declaring a base never exempts what is built on it. check-trivy fails on a High or Critical that has a fixed version (never waivable: update the image). One with no fixed version is residual risk: the gate lists it in `trivy-unfixed.json` (CVE, package, image digest, scan date), REVIEW 9 lists every one, and the operator accepts them only by APPROVE 9, whose ledger line records the set. check-trivy passes an unfixed finding only when the last APPROVE 9 recorded it: for a declared image by CVE, package and the image's pinned digest; for a built image by CVE, package, installed version and Dockerfile path, since a built image's ID changes on every run (the run's label is in its config). A new one, or a new installed version, fails until the next APPROVE 9. Text you write never accepts anything: describe each one under `## Residual risk` in `09-security-report.md` as documentation. Every scan checks again, so one that gets a fix fails from then on.

**Phase 8: exempted acceptance criteria.** An acceptance criterion no test can verify here is exempted in `.sdlc-proposals/config/traceability-exemptions.yaml` (ADOPT): `{kind: untested-story, story: US-001, reason: ...}` for a whole story, or `{kind: untested-ac, ac: US-001/AC-2, reason: ...}` for one criterion. The ac-coverage-critic's check (check-verifiers) then accepts it with no test and prints it as exempt.

**Phases that close themselves (0.9.0, Amendment 5).** When the operator has adopted `.sdlc-proposals/config/autonomy.yaml` (`auto_close: on`, `auto_collapse: on`, optional `collapse_by_size: [...]`, and always `auto_reopen: on` (0.9.10) in the same proposal, so it is one ADOPT; also when you propose it again for a product that adopted autonomy before), the gate closes a phase that is not a mandatory gate (0, 2, 6, 11, 11b, 12, B) by itself once its validators pass on your last commit and nothing awaits the operator. You never ask for it: commit, end your turn, and REVIEW says `Auto-close: ready` or why not. A carry addressed to the phase is settled by a section in COVERAGE.md (never by N/A, which is the operator's UNCARRY). A commit that deletes or skips a test, drops or widens an assertion, loosens a threshold or timeout, narrows a scan or mutation scope, or adds an allowlist entry or inline suppression is flagged (REVIEW and the gap critic's brief list each one). A flag keeps the phase open until an ADR names that commit (7 or more hex digits) and says why the check did not lose anything it needs; never loosen a check to make a fix pass.

**The decision inbox (0.9.1, Amendment 5 section 12).** Never stop for a decision outside the operator's policies. Take the strictest option, apply it, and propose the item in `.sdlc-proposals/inbox/<name>.yaml`: `phase`, `kind` (finding, broken-check, risk, unknown, carry, collapse, proposal, business, budget, builder, auto-refused), `what` (with path:line), `evidence` (a list), `choice` (the strict option you applied), `options` (a list of `{key, effect, text}`, the strict one first with effect `strict`; other effects: waive, proceed-past, accept-risk, wider-reading, other), `recommendation` (an option key), `why`, `blocks` (nothing, all, or phase <label>), and where it applies `check` (the failing validator), `finding` (the id WAIVE would name), `severity`, `security`, `risk` (unfixed-image). The gate takes it in at the end of your turn as `D-n` (read `.sdlc/DECISIONS-PENDING.md`; REVIEW names a proposal it refused). The operator answers with `DECIDE <code>`. A business question gets the narrower reading, recorded as an assumption, never a decision. Strictest options: an unfixable finding stays open; a check you believe is broken is not passed (kind broken-check, naming the defect and showing the product meets the check's intent); a risk outside the policy is not accepted; an UNKNOWN counts as FAIL. Under the fix-all policy a MAJOR is never waived; under no-skipping PROCEED-PAST is refused unless a DECIDE ruled the check broken. Work on what does not depend on the item; stop only when every remaining path depends on one (STATUS then says Stop and gives the DECIDE line). **Fix before escalating (0.9.10, section 3.1):** on any finding, first try to fix it, re-run the checks and re-verify. An item that offers a waiver or a PROCEED-PAST lists every attempt: `attempts: [{fix, rerun, failed}]` (what you changed, the checks you ran again, why it did not clear the finding; optionally `commit`). Under fix-all an item never offers a MAJOR for waiver.

**AUTO-REOPEN (0.9.10, sections 3.2 and 3.2.1, rulings R6 and R7).** When the operator has adopted `auto_reopen: on` in autonomy.yaml, you may reopen an earlier closed phase without a code when a correction belongs there. Write one request, `.sdlc-proposals/reopen/<name>.yaml`: `phase`, `finding` (a verifier or critic finding `<role>.<id>`, SF-n, SEC-nnn, CARRY-..., a validator failing in the current phase, or an open inbox item D-n; for phase 4 also `new-risk:<slug>` with `evidence`), `why`, `paths` (every file the fix will change), `attempts` (the fix cycles already tried) and, only when the fix lane would apply, `why_not_lane`. The gate takes it at the end of your turn. It refuses a mandatory gate (0, 2, 6, 11, 11b, 12, B), a path that is not the target phase's own or is also a mandatory gate's (the PRD's acceptance criteria and the UX decisions are never changed this way), a collapsed phase, an item the operator answered, and a fourth correction cycle for the same issue (R6: each reopen and each listed attempt is one cycle). A refusal becomes an inbox item the gate writes (kind auto-refused, with the history); a malformed request stays and REVIEW says why. Prefer the fix lane when it applies. The reopened phase closes by itself only if its commits since the reopen changed just the declared paths and its own `sdlc/<label>/` files. **Phase 4:** you may reopen it, including for a new risk the implementation revealed; add or strengthen SEC-IDs, never remove or weaken one. When phase 4 closes again the gate compares its threat model with the one it last closed on: a SEC-ID removed, a severity lowered, a mitigation, threat, trust boundary or STRIDE category dropped or rewritten (rather than extended), or a SEC-ID added (or whose severity rose) that is critical or high and not mitigated, or that states no `**Severity:**`, keeps phase 4 open for the operator: propose an inbox item (kind risk). A check ruled broken never passes a phase 4 you reopened.

**The fix lane (0.9.2, Amendment 4 proposal 8).** In phases 8, 9, 10a, 10b and 10c you fix the defect you find in phase 7's code without REOPEN 7: you may write phase 7's code paths and the tests (never phase 7's documents). Record the defect first (DEF-n in the defect register in phases 8 and 10; SF-n, SEC-n or the CVE in the phase 9 report), then commit the fix together with a test that fails without it, one defect per commit, with the trailer `Fix-Lane: <entry>`. A dependency override, lockfile change or Dockerfile pin may instead carry `Fix-Lane-Check: <validator id>`, naming the check that failed before it. A lane commit changes at most 10 files and 300 lines, never adds a runtime dependency (package.json: devDependencies and overrides only), and touches an auth, payment or tenancy module only after the operator's WAIVE FIX-LANE-<commit>. check-lane-<phase> runs your tests on the parent and on the commit; phase 7's code reviewer reviews the lane's files before the phase closes. A larger change is REOPEN 7.

**Pins (0.9.4).** Before a validator run that builds an image, the gate looks up every `apk add name=version` and `apt-get install name=version` of your Dockerfiles in its branch's package index; a pin the index no longer has stops the run (`preflight-pins` in REVIEW names the versions the index has). The branch comes from the stage's FROM tag (alpine:3.20, *-alpine3.20, debian:bookworm-slim); when the tag does not say (postgres:18-alpine, node:22-slim), the gate reads it from the image's own os-release if the FROM is pinned by digest (0.9.8). A `# moadix-os: alpine v3.20` or `# moadix-os: debian bookworm` line in the stage still overrides, and fails the preflight when it disagrees with the image. Build with `--no-cache` before you commit evidence, so a cached layer never hides a pin that is gone (MF-82). To find newer pins, run `python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/pins.py" propose .`: it writes `.sdlc-proposals/pins.yaml` (OS packages, exact npm versions at least 14 days old, image digests) and changes nothing else. Apply it in your own commit (the fix lane after phase 7), as written: the gate checks that each pin it names is at its current or proposed version. Never ADOPT it. The vulnerability database check-trivy reads must be at most 3 days old in phase 9 and at release, 7 days elsewhere.

**The preflight (0.9.5).** When you launch the gap critic or call /moadix:request-review, the gate first runs the phase's linters and refuses while any of them FAILs, printing every FAIL line (task-tracker SI-4). It runs the contract lints above; from phase 7 on, the task format check-traceability applies in phase 8 (each task's **Implements stories:**, **Design:** naming a file that exists, **Satisfies SEC-IDs:**, and a task for every story) and a check that every test case in your committed test files names a story, an SF-n or a SEC-ID in its title or in a describe block around it; and every file in `.sdlc-proposals/`, checked as ADOPT would check it. Run `python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/contract.py" preflight . <phase>` before you launch the critic, and `... contract.py" proposals . <phase>` after you write a proposal. In `.sdlc-proposals/waivers.yaml` each field has one rule:
- `id`: letters, digits and `_.-`, at most 64: a verifier finding <role>.<id>, gap-critic.GC-..., SF-n, SEC-n or CARRY-...
- `reason`: is required: printable ASCII without double quotes or backslashes, at most 300 characters
- `owner`: optional; letters, digits and `_.@-` only ([A-Za-z0-9_.@-]{1,64}), no spaces
- `expiry`: optional; a real date, YYYY-MM-DD
- `scope`: optional; a repo-relative path, letters, digits and `_./:*@-` only

**SEC-IDs in phase 8's map (0.9.5).** Each SEC-ID the threat model gives owner phase 5 or 7 is a criterion of the ac-coverage critic's map, like an acceptance criterion. Name its tests after it (`SEC-001 ...`), and make them carry out its verification method: when the product declares an API contract in product-surface.yaml, a SEC-ID whose tests call none of its routes is a blocking finding (task-tracker MF-73).

**Small fixes (0.9.8).** /moadix:request-review takes the gate's current phase as its only argument; any other argument is refused (MF-72). It starts the gate's validators, not the verifier agents: after a fix commit, launch the gap critic again first (MF-35). In phase 6b, an env file check-env reads (`env.files`) that dotenvx has fully encrypted is not a secret file to check-provisioning, and its keys count as present (MF-34). Phase 7 may write `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `knip.json` and `tsconfig.*.json` (MF-37). An accepted-risk row of SEC-CONTROLS.csv needs a well-formed `asvs_id`, or `none` (MF-29).
**Running the tests (0.9.9).** From phase 7 on (and in onboarding phase B), call /moadix:run-tests: the gate runs the committed tree's tests in its confined container and writes the result to `.sdlc/cache/testrun.json` (status, each target's counts, the failures, the images used, the log). Your session cannot reach a database on 127.0.0.1 and must not start containers: this is the supported way to run integration tests (MF-38, MF-39, MF-40). It runs product-tests.yaml's unit-level targets, else product-tools.yaml `tests.command`; a `ui` target is left to the phase 8 gate. The run is never evidence for APPROVE. The tests gate, Stryker and /moadix:run-tests run on the gate's Node image and its postgres:17 unless product-tools.yaml says otherwise: `tests.runner.build` (context, dockerfile, target) is the image the suite runs in, and a `tests.services` entry with `name: postgres`, `build:` and `user: <uid:gid>` runs the gate's postgres service on the product's own image. The gate builds them from the product's Dockerfiles at HEAD under its build rules, check-trivy scans them, and every run names its images; when the product ships another Node or PostgreSQL major than the gate's image used, the run says WARN (MF-69, MF-45). Write these keys in block style (`build:` on its own line, then `dockerfile: ...`), not `{...}`.
**Small fixes (0.9.15).** A test service's data volume goes where its image keeps the data: the image's `PGDATA` (PostgreSQL 18 keeps it under `/var/lib/postgresql/18/docker`), else its one VOLUME, else `/var/lib/postgresql/data`; the run names the path (MF-83). /moadix:run-tests keeps each target's JUnit file and the test database's log in `.sdlc/cache/testrun/<run>/` (the last 5 runs); `kept` in testrun.json names them, so read them after a failing run (MF-84). Lighthouse (10a) measures `/` unless product-tools.yaml declares the pages, adopted by ADOPT: `lighthouse:` then `urls: ["/", "/pricing"]` (app-relative pages served without a session, at most 10). A page that redirects (to a sign-in page) fails and is not scored (GF-3). When the live verifier signs up its own throwaway account, say so in phase 6b's document with the line `- **Live verifier account:** signs up`; once 6b is approved, the gate writes an empty `.auth/storage-state.json` at the verifier's launch and its brief tells it to sign up, so the operator prepares no session (GF-5). Check an inbox proposal with `contract.py proposals` after you write it: option keys are lower case, since the operator types them in DECIDE (GF-6). A DECIDE, or any command with a code, sent with other text in the same message is refused and its code spent: the operator sends the command alone (GF-7). In phases 8 to 10c a commit that touches only docs/, .gitignore, README.md or CLAUDE.md is not a fix-lane commit and needs no Fix-Lane trailer (MF-86). **Operator texts** are the texts the product ships that the operator completes: terms, privacy and other legal files, and every text file under design/copy/ or content/. A template placeholder in one (`[Company name]`, `[...]`) is listed in phase 6b: name each such file in an sdlc/06b-*.md document as an operator text to fill (check-operator-texts-6b). None may remain at 10a or 11 (check-operator-texts-10a, -11), and the live verifier's launch is refused while one does (DEF-1).

**Claude Code memory is off in a product.** The gate refuses writes to `~/.claude/projects/*/memory/`: a note there would reach later sessions without the operator. A lasting instruction goes in `.sdlc-proposals/standing.md` for the operator to ADOPT.

- **S** (at most about five entities, no payments, one locale, low risk). N/A by default: B17 (the 100x growth path only), B24, H17, H22, H23, T19, L20, L22 (the formal proof of each invariant only), U17, V13, TS10, CL3 (the soak test only), CL6, RL3, RL7, RL8, SV18, BL16, all of phase 11b if no mobile. Turned on: ASVS L1 (T20), ZAP passive baseline (SV7), timed restore drill (RL13). Bars relaxed (quantities only): R2 2 to 3 real products; B13 at least 2 competitors.
- **M** (multi-tenant or payments, RTL, public users). N/A by default: H23 if no mobile, T19 if no ai, L22 (the formal proof of each invariant only), RL3 (the provenance attestation only), RL8. Turned on: ASVS L2 (T20), pytm threat model as code (T3), Stryker mutation score of at least 70% on critical modules (TS10), Schemathesis contract tests (TS8), soak test (CL3), Lighthouse CI assertions (LV8).
- **L** (regulated data, high scale, native apps). N/A by default: none. Turned on: ASVS L2 or L3 (T20), PASTA threat analysis (T3), one or two formal invariants (L22), Stryker mutation score of at least 80% (TS10), fault injection (CL6), canary or blue-green release (RL8), SLSA provenance (RL3), full phase 11b (SR1).

## Topics per phase

### Phase 0 BRD (role: senior business analyst / product strategist)

B1 problem and vision · B2 stakeholders and personas · B3 business model · B4 feature discovery (run a domain checklist; record every feature the operator did not name as accepted or rejected with a reason) · B5 feature necessity (MoSCoW + Kano class, with reason) · B6 entity lifecycles · B7 user journeys · B8 operations/back office · B9 notifications · B10 markets, language, RTL, currency · B11 legal and compliance (named regimes) · B12 data and retention · B13 competitors · B14 success metrics (baseline, target, data source, review date) · B15 constraints · B16 risks and assumptions · B17 growth path 10x/100x · B18 out of scope · B19 platform ruling and size · B20 jobs-to-be-done · B21 riskiest-assumption tests · B22 money flows (payments, refunds, chargebacks, payouts, VAT) · B23 business-rules catalogue (BR-n) · B24 tenancy model · B25 customer support and SLAs · B26 accessibility obligation per market · B27 top three ISO 25010 qualities from the business view

Critic BLOCKER: missing money flow or legal regime; attacks generic personas, invented statistics, everything rated Must.

Decides: D0.1 a business promise to a customer or partner; D0.2 a role's permissions (who may do what, in business terms); D0.3 a money flow (who pays whom and when, refunds, chargebacks, payouts, commission, tax); D0.4 a legal or privacy duty (the named regime and what it requires of the business); D0.5 data ownership and the retention policy; D0.6 release scope (each feature in, later or rejected); D0.7 the existence of a lifecycle state; D0.B the phase's BLOCKER rules: a missing money flow or legal regime, generic personas, invented statistics, everything rated Must.
Defers: X0.1 behaviour detail one story's acceptance criteria can settle (field lists, sorting, exact wording, exact table rows) -> phase 2; X0.2 attack defences and abuse limits beyond the business rule -> phase 4; X0.3 schema and API detail, including the mechanics of retention per record type -> phase 5; X0.4 screen layout and copy -> phase 6.

### Phase 1 Research (role: research analyst / technical due diligence)

R1 open questions · R2 competitor teardown (3–5 real products) · R3 user expectations · R4 legal with dated authoritative sources · R5 technical options compared · R6 third-party providers · R7 cost model at launch/10x/100x · R8 prior art and reuse · R9 decision log (ADRs) · R10 BRD changes · R11 source quality (URL + retrieval date, primary over secondary) · R12 build vs buy, lock-in, exit cost · R13 licence compatibility · R14 provider SLAs, quotas, data residency · R15 feasibility spikes · R16 new risks fed back to B16

Critic BLOCKER: an uncited legal, cost, security or feasibility claim that a decision depends on.

Decides: D1.1 a fact that changes a phase 0 decision (a regime applies or does not, a market or vendor exists, a cost's order of magnitude); D1.2 a feasibility claim; D1.3 a citation for every claim a decision depends on; any other claim is cited or marked as the author's assumption; D1.B the phase's BLOCKER rules: an uncited legal, cost, security or feasibility claim that a decision depends on.
Defers: X1.1 vendor or library choice among options already shown feasible -> phase 3; X1.2 exact pricing tiers, quotas and rate limits -> phase 5; X1.3 operational cost tuning -> phase 11.

### Phase 2 PRD (role: senior PM / requirements engineer)

P1 stories traced to goals · P2 EARS acceptance criteria · P3 role × action matrix incl. who must not · P4 entity rules · P5 every screen state · P6 validation rules · P7 notifications · P8 admin and audit · P9 search/filter/sort/pagination · P10 measurable NFRs · P11 analytics events · P12 migration and seed data · P13 release slicing · P14 open questions · P15 traceability · P16 ≥1 unwanted-behaviour AC per story · P17 limits and quotas · P18 privacy ACs (consent, export, deletion) · P19 audit log · P20 accessibility ACs · P21 i18n/RTL ACs · P22 glossary · P23 story map with walking skeleton

Critic BLOCKER: untestable AC or missing authorization rule.

Decides: D2.1 every story and its acceptance criteria (EARS, testable); D2.2 the role x action matrix, including who must not; D2.3 every NFR, with a number and a unit; D2.4 the per-story mapping from business rule to acceptance criterion; D2.5 per-story release scope (release slicing, walking skeleton); D2.6 business validation rules (topic P6): what counts as valid input or a valid state, in business terms; D2.B the phase's BLOCKER rules: an untestable AC or a missing authorization rule.
Defers: X2.1 component, technology or integration pattern -> phase 3; X2.2 attack defences beyond the authorization rule -> phase 4; X2.3 how a business validation rule decided in P6 is encoded: field types, formats, patterns, endpoints and error codes (never what counts as valid) -> phase 5; X2.4 screens, screen states and copy -> phase 6.

### Phase 3 HLD (role: staff architect)

H1 quality attributes ranked with trade-offs · H2 C4 context and containers as LikeC4 source · H3 architecture style with alternatives · H4 module boundaries · H5 data architecture · H6 performance design and budgets · H7 scalability · H8 concurrency and integrity · H9 integrations and failure behaviour · H10 security architecture · H11 reliability, backups, RTO/RPO · H12 observability · H13 deployment and rollback · H14 cost · H15 technology choices as ADRs · H16 future-proofing · H17 multi-tenancy isolation · H18 privacy and data residency · H19 i18n/RTL architecture · H20 fitness functions as dependency-cruiser rules in `.dependency-cruiser.json` (JSON only) · H21 operability for a solo operator · H22 ATAM risks, sensitivity and trade-off points · H23 readiness for native clients

Critic BLOCKER: no tenant-isolation design, or an unaddressed H1 trade-off.

Decides: D3.1 components and their boundaries; D3.2 data stores and data ownership per component; D3.3 the tenant-isolation design; D3.4 integration and deployment topology; D3.5 every H1 trade-off and the tactic for each top quality; D3.B the phase's BLOCKER rules: no tenant-isolation design, or an unaddressed H1 trade-off.
Defers: X3.1 threat-specific controls -> phase 4; X3.2 tables, columns, endpoints and state machines -> phase 5; X3.3 environments, accounts, instance sizes and the secrets layout -> phase 6b; X3.4 the library choice inside one component -> phase 7.

### Phase 4 Threat Model (role: security architect)

T1 assets · T2 data flows and trust boundaries · T3 STRIDE per element · T4 abuse cases · T5 authorization/IDOR · T6 authentication attacks · T7 injection and input · T8 privacy threats (LINDDUN categories) · T9 supply chain · T10 business-logic races · T11 controls mapped to OWASP ASVS 5.0.0 IDs (V1–V17) · T12 residual risk · T13 cross-tenant threats (queries, caches, files, jobs) · T14 feature abuse · T15 detection and alerting (Top 10:2025 A09) · T16 exceptional conditions and fail-open paths (A10) · T17 secrets and key management · T18 third-party trust (webhook signatures, SSRF, OAuth redirects) · T19 AI/LLM features or N/A · T20 ASVS level with reason

Critic BLOCKER: unmitigated high-impact authz or tenant threat.

Decides: D4.1 the threats at each trust boundary; D4.2 a mitigation for each high-impact threat (control type and where it sits); D4.3 abuse limits as numbers; D4.4 the SEC-n security requirements (SR- is shared resources, ruling 1 on increment 7); D4.B the phase's BLOCKER rules: an unmitigated high-impact authz or tenant threat.
Defers: X4.1 how a control is configured at an interface (header values, token lifetimes) -> phase 5; X4.2 how a control is implemented in code (library, configuration) -> phase 7; X4.3 how a control is verified -> phase 9.

### Phase 5 LLD (role: staff engineer / API designer)

L1 OpenAPI contract · L2 error model (RFC 9457 problem details) · L3 API conventions · L4 schema, indexes, migrations · L5 state machines · L6 key sequences · L7 concurrency details · L8 module design · L9 background jobs · L10 configuration · L11 test strategy · L12 traceability · L13 idempotency and retries · L14 pagination/filter/sort contract · L15 endpoint authorization map (operation → permission → tenant rule) · L16 versioning and deprecation · L17 zero-downtime expand/contract migrations · L18 caching and ETags · L19 rate limits per endpoint · L20 events and webhooks · L21 tenant scoping in data access · L22 critical invariants and how each is proven

Critic BLOCKER: missing authz or tenant scope; unapproved breaking change.

Decides: D5.1 schema and migrations; D5.2 every API, with its authorization and tenant scope; D5.3 the error model; D5.4 state machines; D5.5 validation rules as encoded (types, formats, patterns); D5.B the phase's BLOCKER rules: missing authz or tenant scope; an unapproved breaking change.
Defers: X5.1 screen states and copy -> phase 6; X5.2 code structure inside a module -> phase 7; X5.3 test cases -> phase 8.

### Phase 6 UX (role: design lead)

U1 information architecture · U2 flows · U3 design system · U4 every screen, every state · U5 responsive · U6 accessibility WCAG 2.2 AA · U7 languages and RTL · U8 content and microcopy · U9 motion · U10 brand · U11 usability check · U12 tokens in W3C DTCG format with computed contrast · U13 component × state inventory · U14 forms and error recovery · U15 system states per screen · U16 LCP/INP/CLS budgets · U17 themes · U18 RTL rules (mirroring, non-mirrored icons, numerals, bidi) · U19 email and notification templates · U20 touch targets and gesture alternatives

Critic BLOCKER: WCAG AA failure on a core journey or a missing state on a P1 screen.

Decides: D6.1 every P1 screen and its states; D6.2 flows; D6.3 copy; D6.4 WCAG AA obligations; D6.5 tokens, motion and assets; D6.B the phase's BLOCKER rules: a WCAG AA failure on a core journey, a missing state on a P1 screen.
Defers: X6.1 component implementation -> phase 7; X6.2 visual regression -> phase 10b.

### Phase 6b Provisioning (role: platform engineer)

V1 accounts · V2 secrets and keys · V3 environments · V4 domains and email · V5 quotas and costs · V6 test data · V7 readiness check · V8 least-privilege IAM and MFA · V9 spend caps · V10 account recovery / break-glass · V11 SPF, DKIM, DMARC · V12 environment parity, no production data elsewhere · V13 infrastructure record · V14 secret rotation · V15 sandbox vs live keys

Critic BLOCKER: a production credential reachable by the agent, or MFA missing.

Decides: D6b.1 environments, accounts and MFA; D6b.2 secrets handling; D6b.3 infrastructure as code; D6b.B the phase's BLOCKER rules: a production credential reachable by the agent, or MFA missing.
Defers: X6b.1 release gates and rollback -> phase 11; X6b.2 SLOs and alerting -> phase 11.

### Phase 7 Implementation (role: tech lead)

I1 task breakdown T- → AC · I2 definition of done per task · I3 slice order (walking skeleton, riskiest first) · I4 TypeScript strict, no unexplained any · I5 ESLint with type-aware rules · I6 dependency-cruiser rules pass · I7 knip clean · I8 complexity and file-size limits · I9 error handling and structured logging · I10 secure coding: validation, authz per handler, tenant scope · I11 no hard-coded user-facing strings · I12 squawk-clean migrations · I13 review findings resolved or waived · I14 ADR for every deviation from the LLD · I15 Conventional Commits

Critic BLOCKER: security or tenant defect; a test weakened or skipped to pass.

Decides: D7.1 the code matches the LLD and the tasks; D7.2 code standards and the phase-7 rules; D7.B the phase's BLOCKER rules: a security or tenant defect; a test weakened or skipped to pass.
Defers: X7.1 test coverage completeness -> phase 8; X7.2 security verification -> phase 9.

### Phase 8 Testing (role: SDET / QA lead)

TS1 strategy incl. what is not tested and why · TS2 AC traceability (`@AC-id` tags) · TS3 partitions, boundaries, decision tables, state transitions · TS4 a test per unwanted-behaviour AC · TS5 authz matrix allow and deny incl. cross-tenant · TS6 real-database integration (service containers the gate starts; no Testcontainers) · TS7 HTTP doubles (MSW), no live third-party calls · TS8 contract tests (Schemathesis, ephemeral environment only) · TS9 property tests for L22 invariants (fast-check) · TS10 mutation score (Stryker) · TS11 line/branch coverage · TS12 test-data builders · TS13 zero retries in the gate, quarantine list with expiry · TS14 axe checks · TS15 i18n missing-key and pseudo-locale/RTL checks · TS16 defect register

Critic BLOCKER: untested P1 AC, missing cross-tenant deny test, lowered threshold.

Decides: D8.1 a test per acceptance criterion; D8.2 thresholds set before the results; D8.B the phase's BLOCKER rules: an untested P1 AC, a missing cross-tenant deny test, a lowered threshold.
Defers: X8.1 exploratory and live checks -> phase 10a; X8.2 load and concurrency -> phase 10c.

### Phase 9 Security Verification (role: AppSec engineer)

SV1 scope and ASVS level · SV2 SAST · SV3 SCA · SV4 secrets in full history · SV5 container images · SV6 config/IaC · SV7 DAST passive baseline (ZAP) · SV8 API negative and fuzz tests · SV9 authz/IDOR evidence · SV10 authentication, sessions, tokens · SV11 CycloneDX SBOM (Trivy) · SV12 licence allow-list · SV13 headers, TLS, cookies · SV14 evidence for every SEC-ID · SV15 triage of SF-n findings · SV16 human residual-risk acceptance · SV17 MASVS or N/A · SV18 deep security audit (security-audit skill: hunter, coverage critic, verifier; 0.9.14)

Critic BLOCKER: unresolved Critical/High; unverified authz or tenant control.

Decides: D9.1 everything in the phase's scope; security is never carried past phase 9.
Defers: nothing.

### Phase 10a Live Verification (role: QA lead / exploratory tester)

LV1 element inventory from U13 · LV2 trace or video per P1 AC · LV3 every role incl. forbidden attempts by UI and URL · LV4 every state observed · LV5 every locale incl. RTL · LV6 all breakpoints + one mobile device or emulation · LV7 axe + keyboard pass · LV8 Lighthouse CI assertions · LV9 no console errors or failed requests · LV10 notifications received · LV11 sandbox payments (success, failure, refund) · LV12 browsers by size · LV13 defects with repro and trace

Critic BLOCKER: unexercised P1 AC or element; "verified" by reading code.

Decides: D10a.1 everything in the phase's scope.
Defers: X10a.1 a defect listed in the release notes as a known issue (only if it breaks no P1 acceptance criterion and is not a security, privacy or tenant-isolation defect) -> phase 11.

### Phase 10b Regression (role: SDET)

RG1 scope (all P1 ACs, critical journeys) · RG2 Playwright E2E tagged by AC · RG3 API regression (Schemathesis + oasdiff) · RG4 visual baselines LTR and RTL (Playwright toHaveScreenshot, baselines in repo) · RG5 Maestro mobile flows or N/A · RG6 flakiness check (repeat-each, zero retries) · RG7 runtime budget · RG8 data reset · RG9 ownership · RG10 runs on every PR

Critic BLOCKER: uncovered critical journey; flaky gate test.

Decides: D10b.1 everything in the phase's scope.
Defers: X10b.1 a defect listed in the release notes as a known issue (only if it breaks no P1 acceptance criterion and is not a security, privacy or tenant-isolation defect) -> phase 11.

### Phase 10c Concurrency and Load (role: SRE / performance engineer)

CL1 workload model · CL2 p95/p99 and error-rate thresholds from SLOs · CL3 load, stress, spike (+ soak for M/L) · CL4 race tests with SQL invariant checks · CL5 slow queries, EXPLAIN, locks, deadlocks · CL6 fault injection (M/L) · CL7 backpressure and rate limits · CL8 capacity headroom · CL9 results vs H6 budgets · CL10 stated differences from production

Critic BLOCKER: invariant violation; SLO miss without ADR; thresholds set after seeing results.

Decides: D10c.1 everything in the phase's scope.
Defers: X10c.1 a defect listed in the release notes as a known issue (only if it breaks no P1 acceptance criterion and is not a security, privacy or tenant-isolation defect) -> phase 11.

### Phase 11 Release (role: release manager / SRE)

RL1 CI re-runs every gate tool at pinned versions · RL2 actions pinned by 40-char SHA, least-privilege permissions, zizmor and actionlint clean · RL3 SBOM attached (+ provenance for L) · RL4 production environment with required human reviewer · RL5 migration order and pre-deploy backup · RL6 rehearsed, timed rollback · RL7 kill switches · RL8 canary/blue-green (L) · RL9 smoke tests · RL10 logs, metrics, traces, error tracking · RL11 SLOs and alerts · RL12 uptime check · RL13 timed restore drill vs RTO/RPO · RL14 runbooks · RL15 changelog (release-please) · RL16 docs · RL17 privacy policy, terms, cookie consent, accessibility statement · RL18 human go/no-go record

Critic BLOCKER: no rehearsed rollback or restore; unpinned or injectable workflow.

Decides: D11.1 everything in the phase's scope.
Defers: X11.1 a process lesson -> phase 12.

### Phase 11b Store Release (role: mobile release manager)

SR1 human-owned store accounts · SR2 signing-key custody · SR3 versioning · SR4 privacy labels / data-safety form mapped from the SBOM and SDK list · SR5 review pre-check (demo account, in-app account deletion, purchase rules, UGC moderation) · SR6 localized metadata and screenshots incl. RTL · SR7 age rating · SR8 permission purpose strings · SR9 TestFlight/internal tracks · SR10 phased rollout and halt criteria · SR11 crash-free threshold · SR12 OTA policy or N/A · SR13 export compliance

Critic BLOCKER: privacy-label mismatch.

Decides: D11b.1 everything in the phase's scope.
Defers: X11b.1 a process lesson -> phase 12.

### Phase 12 Retro (role: engineering manager)

RT1 timeline · RT2 metrics (DORA four keys, phase cycle times, critic findings by severity, escaped defects) computed from git and the ledger · RT3 blameless went-well/went-poorly · RT4 contributing factors · RT5 MOADIX process changes · RT6 lessons queue, applied only after operator approval · RT7 actions with owner and date · RT8 cost (time, tokens, money) · RT9 tech-debt register · RT10 CLAUDE.md updates as approved diffs

Critic BLOCKER: a change to MOADIX rules without approval.

Decides: D12.1 everything in the phase's scope.
Defers: nothing.

### Phase B Baseline (role: staff engineer doing technical due diligence on an existing codebase)

BL1 system inventory · BL2 as-is C4 (LikeC4) · BL3 dependency graph and cycles · BL4 dead code · BL5 as-is schema · BL6 API inventory and drift · BL7 as-is BRD/PRD, each item tagged observed / inferred / unknown · BL8 test inventory (+ mutation on hotspots) · BL9 hotspots (churn × complexity from `git log --numstat`) · BL10 security baseline (phase 9 scanners) · BL11 as-is threat model (pytm) · BL12 ops baseline · BL13 known gaps and risks · BL14 characterization tests for top hotspots · BL15 frozen baseline tag. Also: the gate runs the product's existing test suite in the declared non-production environment · BL16 deep security audit of the existing code (SV18's three roles in phase B; 0.9.14)

Critic BLOCKER: inferred behaviour presented as fact.

Decides: DB.1 what exists today, as the code shows it.
Defers: XB.1 anything to-be (a change, not a description of what exists): carried to the next feature cycle's phase 0 -> phase feature.

### Feature cycles (each in the feature's COVERAGE.md of the phase shown)

FC1 feature brief vs frozen BRD (phase 0) · FC2 impacted documents (phase 0) · FC3 new AC IDs, never reused (phase 2) · FC4 superseding ADRs for conflicts (phase 3) · FC5 oasdiff result (breaking change needs ADR + deprecation plan) (phase 5) · FC6 expand/contract migration (phase 5) · FC7 threat-model delta (phase 4) · FC8 regression impact (phase 10b) · FC9 flag and rollout (phase 11) · FC10 merge-back after release (phase 11) · FC11 feature size class. Feature additions get the full product-document validators, not a lighter check (phase 0)

Critic BLOCKER: frozen-document change without a superseding ADR.
