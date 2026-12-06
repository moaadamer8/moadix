# 0.9.15: nine small fixes (MF-83, MF-84, MF-86, GF-3, GF-5, GF-6, GF-7, GF-8, DEF-1)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, "Small fixes", and rulings 11 and 12 of 2026-12-06. The operator asked to build these on their own branch from `release-0.9.14`:

- task-tracker's MF-83 and MF-84;
- the operator's GF-3, GF-5, GF-6 and GF-7.

The same day three more from task-tracker were added (ruling 12):

- MF-86, docs-only commits as lane commits;
- an ADOPT with nothing to adopt, now GF-8;
- DEF-1, generalised into a check of the operator texts.

GF-7 keeps the code spent (the operator agreed on 2026-12-06). The request also named HOTFIX pausing an active feature, which was built in 0.9.12 (ruling 7, `docs/release-0.9.12-report.md`). Nothing new was needed for it.

## What was decided while building

1. **MF-83: where the test database's data goes.** At each service start the gate reads the image's own config. It mounts the data volume at:
   - the image's `PGDATA`;
   - else its one declared `VOLUME`;
   - else `confinement.yaml`'s `data:` (`/var/lib/postgresql/data`, PostgreSQL 17's).

   The variable's name is configurable (`data_env: PGDATA`). The run's notes name the path and which rule chose it. This covers the gate's own postgres image and an image built from the product (`tests.services` with `build:`).
2. **MF-84: what a run keeps.**
   - **Where:** `/moadix:run-tests` copies each target's JUnit file and every service container's output into `.sdlc/cache/testrun/<UTC time>-<commit>-<pid>/`, before the run's containers are removed. Both are redacted as the evidence is, and a service log is bounded as the run log is.
   - **How long:** the last 5 run folders are kept.
   - **Naming:** `testrun.json` gains `kept`, the files written.
   - **The phase 8 gates too:** the tests gate and Stryker now also add the service containers' output to their kept run log (`.sdlc/evidence/<phase>/exec-<gate>-run-*.log`). Before, they did this only when a live stack's wait gave up.
3. **GF-3: the pages Lighthouse measures.**
   - **The list:** `product-tools.yaml` `lighthouse: urls: [...]`, adopted by ADOPT. It holds at most 10 app-relative paths, each once, and ADOPT refuses a malformed list. With none, the page is `/` as before.
   - **One report per page:** each report is matched to its page by `requestedUrl`. A declared page with no report fails.
   - **Redirects:** a report whose final page differs from the requested one (`/` redirected to `/login`) is a failure that says the page was not measured. It is never scored.
   - **No sign-in step.** It is not built: Lighthouse CI's `puppeteerScript` needs `puppeteer`, which the pinned lhci tool set (`gate/config/locks/lhci`) does not hold. Adding it means changing a pinned tool lock, which is the operator's call. **Accepted 2026-12-06:** the page list only; puppeteer is not added for now.
4. **GF-5: the empty storage state.**
   - **The statement:** the line `- **Live verifier account:** signs up` in a `sdlc/06b-*.md` document, read from the commit phase 6b was approved at. A line added after the approval does not count.
   - **What the gate writes:** at the live verifier's launch it writes `{"cookies": [], "origins": []}` to `.auth/storage-state.json` if no file is there. It also writes `.auth/.gitignore` (`*`), so the tree stays clean for the next launch's commit check. It never overwrites a file.
   - **The brief's new "The session" section:** either "sign up a throwaway account through the app's sign-up screen, with made-up details", or "the operator prepared .auth/storage-state.json". `agents/live-verifier.md` and INSTALL say the same.
5. **GF-6: inbox proposals checked when written.**
   - **Where:** `contract.py proposals` and the gate's preflight, which runs before the critic's launch and before request-review. Both now include `inbox.lint`: each `.sdlc-proposals/inbox/*.yaml` is checked exactly as the gate will file it.
   - **The messages:** an upper-case option key is refused with `write 'keep-failing'`. A bad recommendation lists the option keys.
   - **STATUS** now lists the proposals the gate refused, as REVIEW did.

   Because the preflight runs the lint, a bad inbox proposal now refuses the critic's launch until it is fixed.
6. **GF-7: a command inside other text.**
   - **What counts as a command:** a line that starts with an operator verb and holds a six-digit code. Inside a message with other lines, it now gets the MALFORMED reply.
   - **The reply** names the line, with the code masked, and how many other lines there were. For DECIDE it also lists the `D-n` lines it read.
   - **The code stays spent**, as on every refusal.

   Two kinds of text stay plain chat:
   - a message that names a verb without a code;
   - a line where the verb is not at the start (`see: DECIDE ...`).

   Outside a MOADIX product the gate stays silent.

7. **MF-86: docs-only commits.** A path is a lane path only when the phase does not own it **and** it is not an always-allowed path that no phase owns. The always-allowed paths are `pathmap.ALWAYS_ALLOW`: `docs/**`, `.gitignore`, `README.md`, `CLAUDE.md` and `.sdlc-proposals/**`. So a commit touching only those is no lane commit. In a real lane commit they are not counted as the fix's code: not for the limits' code paths, the auth, payment and tenancy rule, or the test rule. The file and line limits (`_numstat`) still count every file, as before.
8. **GF-8: ADOPT with nothing to adopt.** `adopt.plan` raises `NothingToAdopt`. The reply leads with `ADOPT NOT recorded: there was nothing to adopt.`, then names:
   - what the folder holds that ADOPT never takes: `waivers.yaml`, `pins.yaml`, `inbox/` and `reopen/`, each with what takes it instead;
   - what the last ADOPT adopted: its ledger seq, time and files.

   The code stays spent: the operator's GF-7 ruling, that a code in the conversation is exposed, applies here too. An empty ADOPT is refused before its code is checked, so the reply is the same whether or not the code was valid.
9. **DEF-1, generalised: operator texts.** `gate/optexts.py` decides what counts.
   - **Operator texts:** text files (`.md`, `.mdx`, `.txt`, `.html`, `.json`, `.yaml`) committed under `design/copy/` or `content/`, or named for terms, privacy, cookies, imprint, legal, disclaimer, acceptable use, refund, DPA or GDPR anywhere. Files in `sdlc/`, `docs/`, tests and fixtures, `templates/` and `node_modules/` don't count. Source files (`.ts`, `.tsx`) are not read, because brackets are code there. **Accepted 2026-12-06:** text files only; a legal text written in a component is not caught.
   - **Placeholders:** a bracketed phrase that starts with a letter, or `[...]`/`[…]`. These are not placeholders: Markdown links and references, checkboxes, footnotes, JSON arrays and `[sic]`.
   - **check-operator-texts-6b:** each operator text that holds a placeholder at HEAD must be named, by its path, in a `sdlc/06b-*.md` document. Listed, it passes, with its placeholders shown; unlisted, it fails.
   - **check-operator-texts-10a and -11:** every placeholder fails, path:line.
   - **The live verifier's launch:** refused while one remains, naming them.

   XS's collapsed 6b lists the new 6b check among the checks not run.

## The fixes

- `gate/confined.py`: `Run.image_env`, `Run.image_volumes` and `Run.data_dir`. `image_path` now reads `image_env`.
- `gate/v1/check_exec.py`:
  - `start_services` mounts at `data_dir`;
  - `keep_files`, and `run_gate(keep=...)`;
  - service logs in the run log;
  - `lhci_config(port, paths)` and `parse_lhrs`.
- `gate/v1/lhci_plan.py` (new). `gate/adopt.py` validates it, and `adopt.lint` runs `inbox.lint`.
- `gate/testrun.py`: the run folders, `kept` and pruning.
- `gate/verify.py`: `live_signs_up`, `live_storage`, the launch hook and the brief's session section.
- `gate/inbox.py`: `lint`, the lower-case message and STATUS.
- `gate/opcmd.py`: `_embedded`, `parse`, the MALFORMED reply, and the empty ADOPT's reply.
- `gate/adopt.py`: `NothingToAdopt` and `nothing_text`.
- `gate/lane.py`: `_lane_path`, used by `lane_commits`, `files` and `judge`.
- `gate/optexts.py` and `gate/v1/check_operator_texts.py` (new). `gate/config/registry.yaml` adds check-operator-texts-6b, -10a and -11, and `gate/config/profiles.yaml` adds XS's 6b entry. `gate/verify.py` refuses the live launch.
- `gate/config/confinement.yaml` (`data_env`), `gate/contract.py` (the guide paragraph, "Small fixes (0.9.15)"), `commands/coverage.md` (regenerated), `commands/run-tests.md` and `agents/live-verifier.md`.
- `tests/lib/engine_double.py`: `image inspect` reports a postgres image's `PGDATA` and `Config.Volumes`, which a test can replace (`MOADIX_DOUBLE_IMAGE_CONFIG`).

## Tests

**`tests/rel0915`, new: 94 checks, all passing.** It was written before the fixes, in two rounds. On 0.9.14, 33 of the first round's 41 checks failed. The second round's lane, adopt and optexts checks were written before their fixes too.

- **pgdata (7):**
  - PostgreSQL 17's `PGDATA`;
  - an 18 image's `/var/lib/postgresql/18/docker`;
  - a VOLUME only;
  - neither (the fallback);
  - a service image built from the product;
  - each named in the evidence.
- **keep (7):**
  - the JUnit file and the database log are kept and named;
  - the log is redacted;
  - a failing run's JUnit is kept;
  - only 5 runs are kept;
  - the phase 8 run log holds the service log.
- **lhci (13):**
  - the URL list is accepted, defaults to `/` and is refused when malformed (also at ADOPT);
  - the config collects every page;
  - two pages pass, and one over budget is named;
  - `/` redirected to `/login` fails and says so;
  - a missing report fails.
- **storage (8):**
  - the approved 6b is read;
  - the empty file is written, and the brief says to sign up;
  - `.auth/` stays out of git;
  - an existing file is kept;
  - with no statement, no file, and the brief says the operator prepares it;
  - a statement added after approval is ignored.
- **inbox (4):**
  - a good proposal passes;
  - an upper-case key fails, naming the lower-case form;
  - a bad recommendation fails;
  - STATUS lists the gate's refusal.
- **decide (11):**
  - the parse cases;
  - the clear refusal, with nothing recorded and the code spent;
  - DECIDE followed by text;
  - the command alone with a new code records.
- **lane (4):**
  - a docs/.gitignore-only commit is no lane commit;
  - a code commit is one;
  - the lane's paths are code only;
  - its docs file is not counted as code.
- **adopt (4):**
  - the empty ADOPT says first that there was nothing to adopt;
  - its code is spent;
  - a real proposal is adopted (the control);
  - the reply names what the folder holds and what the last ADOPT took.
- **optexts (25):**
  - ten placeholder cases and eight path cases;
  - 6b fails while a text is unlisted and passes once listed;
  - 10a fails path:line, and -11 exits 1 naming release;
  - the live launch is refused, then allowed once the text is filled;
  - the registry entries.
- **docs (10)** and **guard (1)**.

**Changed.** `tests/gate2` counts the three new validators (`len(optx) == 3`).

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree, run in this session before the commit, gave `run-all: 42 suites, 42 passed, 0 failed, 0 not run; 2862 checks; 1864 s`. An earlier run on the first six fixes failed gate2 on two points: a mypy annotation and a written-out phase label in `verify.live_signs_up`. Both were fixed, and the label is now computed from `pathmap.PHASES`.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (INSTALL step 2).
2. **The real engine** (INSTALL step 8): `tests/confined-engine/run.py`, and one `/moadix:run-tests` with `tests.services: [postgres]`. This proves:
   - the real postgres:17 image reports `PGDATA=/var/lib/postgresql/data`;
   - `docker logs` of the service is kept.

   The fixtures use the engine double.
3. **Once a product reaches phase 10a** (INSTALL step 9):
   - the pinned Playwright MCP starts with the gate's empty storage state, and a live verifier signs up through the UI;
   - Lighthouse with `lighthouse.urls` measures each page on the real Chromium.

## Limits and what is left

- **GF-3's sign-in step is not built** (decision 3). A product whose pages all need a session can still declare only public pages; the redirect failure says why.
- **MF-84 covers `/moadix:run-tests` only.** The phase gates keep the service logs in their run log, but not separate JUnit copies: their evidence already records the counts and the failures.
- **GF-7 refuses only a command at the start of a line.** A command in the middle of a sentence stays plain chat. Its code is spent silently, as before.

## Status

Built on branch `release-0.9.15` from `release-0.9.14`. Not pushed, not installed. Both decisions accepted by the operator on 2026-12-06 (plan section 5, ruling 13). 0.9.10 to 0.9.15 are installed together after task-tracker finishes 10a.
