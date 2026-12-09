# MOADIX 0.9.17: operator-free stack control and CLEAN (GF-10), one operator message judged once (MF-92), TESTS-ONLY (MF-93), shipped operator texts (MF-94), the lane's exempt fixes (MF-95)

0.9.17 also carries four findings from task-tracker's 10a (`docs/moadix-findings.md` there), added after GF-10 was built, each test-first (943a155: MF-92 and MF-93, 11 of 142 checks failed before the fix; 4e20a13: MF-94 and MF-95, 10 of 162):

- **MF-92, a recorded command told "NOT recorded".** Claude Code can run the prompt hook twice for one prompt. The first check recorded the DECIDE (once, a STAMP), and the second refused the same message, as already answered or as having nothing left to adopt or stamp. The operator was shown the refusal and resent, spending codes. The finding's typed second sighting rules out the paste wrapper; a paste fix was planned and dropped.
- **MF-93, no verdict for evidence an operator decision accepts.** A story verified by automated tests, on the operator's DECIDE, could only be a false PASS or a BLOCKED that needed a whole check ruled broken.
- **MF-94, the live verifier's launch refused on drafts the product does not ship.** gate/optexts.py (0.9.15) counted every committed file under design/copy/ as shipped. task-tracker keeps its unfilled drafts there, its image leaves design/ out (.dockerignore), and the app reads the operator's filled copies from content/, which git ignores. Moving the drafts needed REOPEN 6 (DEF-14). `[A-Za-z0-9._-]`, a character class in the terms, was also counted as a placeholder.
- **MF-95, a fix in .gitignore and docs/ judged "changes only tests".** MF-86 (0.9.15) took docs/ and .gitignore out of the lane's ownership rule. The test-only rule then counted what was left, the test alone, so DEF-5's fix (cc9ffca), which passed before 0.9.16, failed.

Built on branch `release-0.9.17` from master (0.9.16 installed, pushed and tagged), test-first: `tests/rel0917` was written before the build and committed red (c9efb15: 92 of 105 checks failed on 0.9.16; the 13 that passed are controls). The design is `docs/DESIGN-stack-control.md`, with the operator's four answers of 2026-12-06:

1. STACK takes no operator code.
2. Only the dotenvx private key goes in the Keychain.
3. CLEAN also restores the agent's own uncommitted edits of tracked files to HEAD, never an operator's edit, so the creation log becomes a write log.
4. The hook enforces the docker side doors once `stack:` is adopted.

## What was decided while building

1. **STACK runs in the background, as run-tests does.** The PreToolUse hook has a 15 s timeout, and a start may take 600 s. The hook checks the call, starts `gate/stack.py`'s worker and returns. The agent reads `.sdlc/cache/stack.json` until `status` is not `running`. The hook refuses a call it cannot run (no `stack:`, a dirty tree, 6b not approved, a run going, the rate limit) at once, with the reason.
2. **The write log needs a PostToolUse hook.** The bytes after a Bash command are known only after it runs. So:
   - the PreToolUse hook logs each allowed write with its HEAD and the bytes before;
   - a new PostToolUse hook (`hook.py posttool`, in the managed policy) logs the bytes after;
   - the two lines are paired by Claude Code's `tool_use_id`.

   The PostToolUse hook never answers and never fails; a missing line only makes CLEAN refuse. The managed policy changes, so this update needs the reinstall.
3. **What "the agent's own" means, exactly.** CLEAN follows each path's chain of logged writes:
   - **Removal (untracked).** The chain starts at the agent's latest creation of the file (nothing there before). Every later write must start where the one before ended, and the file's current bytes must be where the last ended.
   - **Restore (tracked).** The chain is the agent's writes since the current HEAD. The first must start from HEAD's own bytes, so an operator edit made first refuses it. Each later write must start where the one before ended, and the current bytes must be where the last ended, so an operator edit made after refuses it.
   - **Declined calls.** A tool call the user declined has a "before" line and no "after" line. It counts as no change, and the current bytes decide.
4. **ADOPT is stricter than the design's list:**
   - each role uses its own subcommands: start `up` or `start`, stop `stop` or `down`, status `ps`;
   - dotenvx options are only `-f`, `--no-native` and `--quiet`, and a keys file (`-fk`) is refused;
   - Compose's global options are only `-p`, `-f` and `--profile`, and every command must name the stack's project with `-p`;
   - a token with shell syntax (`$`, a backtick, `;`, `|`, `&`, `<`, `>`, a glob) is refused, since no shell runs the command anyway;
   - `secrets` holds exactly one entry, named `DOTENV_PRIVATE_KEY` or `DOTENV_PRIVATE_KEY_<ENV>` (answer 2);
   - `ready` must be an http URL on this machine.

   The runbook is read from every `sdlc/06b-*.md` at 6b's approved commit, from inline code and fenced blocks, and compared token by token after `-fk <...>/.env.keys` is removed.
5. **At run time** the stack is run only while `.sdlc/product.yaml` has the bytes ADOPT recorded. A hand edit is refused. Its shape and programs are checked again, but it is not compared with the runbook again: a later change to 6b does not unadopt it.
6. **Which checks apply to which verb.**
   - The clean tree, phase and rate checks apply to start and restart; restart counts as a start.
   - Stop and status run on a dirty tree and are not rate-limited.
   - All four are one at a time.
7. **A missing Keychain item:** nothing runs. `stack.json` names the setup command, and the journal line says `keychain item missing`.
8. **The side doors go a little further than the design:**
   - a container named by its hex ID, or only at run time (`$(...)`), is refused for inspect, exec, cp, export and commit;
   - `docker compose exec`, `config` and `cp` without `-p` are refused, because the default project can be the live one;
   - a command the gate cannot see into that names docker or dotenvx and the stack's project or env file is refused.

   Containers are matched by the services and `container_name`s of the root compose file. A test stack under its own project name is not affected.
9. **The doctor** reads the stack's Keychain item for each product root given after the home (`managed/doctor.sh ~/task-tracker`), asking without `-w`. STATUS shows the same line for its own product.
10. **CLEAN's further limits:**
    - a link is refused;
    - a requested path's parent directories are resolved first, so a link never leads CLEAN out of the product;
    - `.git` is protected besides the path map's classes;
    - a directory is removed only when CLEAN emptied it, the log shows the agent creating it, and git tracks nothing under it.
11. **The record.** `STACK <verb>` and `CLEAN` are gate actions in the journal (`gate/auto.py`), countersigned like FIX-LANE. Replay keeps them as records (`_gate_records`) and changes no phase with them. `decisions.md` lists them under "Gate actions: STACK and CLEAN". It is rendered when they are written and again when the next operator code countersigns them.
12. **MF-92: one operator message is judged once.**
    - Every command that can record (all but STATUS, REVIEW and INIT) is handled under one lock per product (`.sdlc/cache/operator-command.lock`), so two checks of one prompt never run at the same time.
    - When the command records a ledger line, the gate remembers the message's sha256, the seq and its reply (`.sdlc/cache/last-command.json`).
    - A second check of the same message within 10 minutes, while that ledger line names the same verb, gets the same reply and changes nothing: no line, no refusal, no code spent.
    - A refused message is not remembered, so a second check refuses it again. The same answer under a new code is a new message, judged as before ("already answered").
    - This covers every recording command, not only DECIDE: the second check of an ADOPT or a STAMP no longer says there was nothing to adopt or stamp.
    - DECISIONS-PENDING.md was already re-rendered by a recorded DECIDE; the test checks that the answered item leaves it.
    - Why Claude Code checked the prompt twice is not known. The hook is registered once, in the managed policy.
13. **MF-93: TESTS-ONLY, "verified by automated tests, not observed live".**
    - A story's verdict in `sdlc/10a-live-verification.md` may be `TESTS-ONLY`. It needs `- **Tests:**` naming test files that exist, and `- **Decision:** D-n`, a DECIDE answer of phase 10a in the verified ledger with any effect but strict.
    - check-live-verification then counts the story and notes "verified by automated tests (...), not observed live; accepted by D-n (ledger seq n). Its live observation is owed." Otherwise it fails on that story and names what is missing.
    - It applies to stories only. A mandatory checklist row is still observed live or waived.
    - The release scorecard's 10a table shows TESTS-ONLY and lists the live observations owed.
    - The name is the operator's (the finding suggested VERIFIED-BY-TEST).
14. **MF-94: an operator text counts only when the product ships it.**
    - A committed text counts when the image's build context holds it, or a Compose bind mount includes it. The build contexts are a root Dockerfile or Containerfile (the root) and each Compose `build:` context. Each context's .dockerignore is applied by Docker's rules: `**`, `!` exceptions, the last match wins, and a parent directory's match counts. The Compose files are the root's compose.yaml, docker-compose.yml and their override files, as committed; bind mounts are read in short and long form.
    - A text the product does not ship blocks nothing: not check-operator-texts at 6b, 10a or 11, and not the live verifier's launch. The OK lines name each text not counted, and why. No file move and no REOPEN are needed.
    - It fails closed. With no Dockerfile and no Compose file at the root, every committed text counts, as before. A Compose file the gate cannot read also makes every text count, and the check says so. A mount whose source is interpolated (`${...}`) counts as the whole tree.
    - A regular expression's character class (`[A-Za-z0-9._-]`, `[a-z]`: ranges and single characters, at least one range) is not a placeholder.
    - On task-tracker's committed tree, read only: design/copy/terms.md and privacy-notice.md (and the design mockups) are not counted, no placeholder is left, and the launch is not refused. The operator's ruling to move the drafts (DEF-14) is no longer needed for the gate.
15. **MF-95: MF-86's exemption covers the ownership rule only.**
    - docs/, .gitignore, README.md and CLAUDE.md still never make a commit a lane commit, and are still not the reviewers' lane paths.
    - In a lane commit, a changed exempt file other than a test counts as the fix. The commit is then a test-proven fix, and its test must still fail at the parent. A file under .sdlc-proposals/ never counts as the fix.
    - A commit that changes only a test still fails as "changes only tests" (DEF-15's 303f9aa).

## The changes

| Where | What changes |
|---|---|
| `gate/stack.py` (new) | `stack:`'s rules (`validate`, used by ADOPT), the runbook reader, the call (`start`), the worker (the Keychain read, the run, withholding, the journal line), STATUS's line, and `side_door` for the Bash hook |
| `gate/writelog.py` (new) | `.sdlc/cache/writes.jsonl`: `intent` (PreToolUse), `done` (PostToolUse), `events` |
| `gate/clean.py` (new) | `/moadix:clean`: removal, restore, refusals with reasons and the operator's command, the journal line |
| `gate/pretool.py` | the two commands; the side doors in the Bash check; the write log for allowed Write/Edit/Bash writes |
| the hook entry point | `posttool` mode |
| `gate/bashcls.py` | `commands`: each command's verb, arguments and directory |
| `gate/adopt.py` | `stack` is a product key, checked by `stack.validate` against the approved runbook |
| `gate/state.py` | `STACK` and `CLEAN` are gate actions that change no phase (`RECORD_VERBS`, `_gate_records`) |
| `gate/opcmd.py`, `gate/inbox.py` | STATUS's stack line; `decisions.md` after a countersignature |
| `gate/doctor.py`, `managed/doctor.sh` | `check_stack`; product roots as arguments |
| `managed/managed-settings.json` | the PostToolUse hook (Write, Edit, MultiEdit, NotebookEdit, Bash) |
| `gate/config/phase-manifest.yaml` | `stack` and `clean` in every phase |
| `commands/stack.md`, `commands/clean.md` (new) | what the agent reads when it calls them |
| `gate/opcmd.py` | MF-92: `handle` judges one message once (the lock, `last-command.json`); the old body is `_handle` |
| `gate/v1/check_live_verification.py` | MF-93: the TESTS-ONLY story verdict, read against the ledger's DECIDE answers |
| `gate/v1/build_scorecard.py` | MF-93: the live observations owed, under the 10a table |
| `gate/optexts.py` | MF-94: `shipping`, `counted`: the texts the image ships or Compose mounts; character classes |
| `gate/lane.py` | MF-95: an exempt file is the fix of a lane commit with its test (`_exempt`) |
| `gate/contract.py`, `commands/coverage.md` | the 0.9.17 paragraph of the guide (the stack, CLEAN, TESTS-ONLY, MF-92, MF-94, MF-95) |

## Tests

`tests/rel0917`, fourteen groups, with a fake dotenvx (it records its argv, the names of its environment variables and the sha256 of the key, never the key) and a fake `security` (a fixture gate reads it through `MOADIX_TEST_SECURITY`):

- **adopt:**
  - ADOPT refuses a command the runbook lacks, `exec`, `config`, `down -v`, a shell, an untrusted program, a gate test project, another project, two secrets, a non-dotenvx secret, and a ready URL off this machine;
  - it takes the runbook's commands without `-fk`;
  - it refuses while 6b is not approved.
- **run:**
  - status, start, restart (stop, then start) and stop run with no code;
  - the key reaches the child only in its variable, with a minimal environment, never in argv;
  - the commit is named;
  - the read is `find-generic-password -s moadix-stack -a <product> -w`;
  - the key is in no file and not in the hook's reply;
  - an unknown verb is refused.
- **withheld:** output holding the key raw, in base64 or in hex is withheld, with no services taken from it.
- **refuse:**
  - a dirty tree (start and restart; stop still runs);
  - a run going;
  - the 31st start in an hour, while older starts do not count;
  - a missing Keychain item;
  - no `stack:`;
  - 6b not approved;
  - a hand-edited `stack:`.
- **record:**
  - the journal line and its fields;
  - integrity while pending;
  - STATUS;
  - the countersignature;
  - `decisions.md`.
- **doors:**
  - 16 refused commands;
  - 6 still allowed;
  - none refused when `stack:` is not adopted.
- **doctor:**
  - a missing item names the setup command;
  - a present item prints no value;
  - `-w` is never used;
  - no line without `stack:`.
- **wlog:**
  - Write and Bash targets are logged, with the bytes before and after;
  - the directories a Write creates are logged;
  - a refused write is not logged;
  - the PostToolUse hook is silent.
- **clean:**
  - removal across a phase change (the path map refuses the write) and of an emptied directory;
  - refusals: an unlogged file, an operator's edit, a changed file, gate state, `.git`, a path outside, Claude Code configuration, a path through a link out of the product;
  - the operator's commands;
  - a restored edit and a restored deletion;
  - refusals of restores: the operator edited first; the edit came before the current commit;
  - a directory holding an operator's file is kept;
  - the journal line;
  - integrity;
  - no path.
- **once (MF-92):**
  - a recorded DECIDE replies recorded, once;
  - a second check of the same message adds no line and repeats the reply, with no refusal;
  - DECISIONS-PENDING.md drops the answered item, and the state verifies;
  - two checks at the same time record one line, and neither says NOT recorded;
  - a second ADOPT check is the same no-op;
  - controls: the same answer under a new code is judged afresh, and a refused message is refused on both checks.
- **testsonly (MF-93):**
  - TESTS-ONLY with existing tests and an accepting 10a answer passes for the story, with the "not observed live ... owed" note;
  - it fails, naming the gap, with no Decision line, an unanswered D-n, a strict answer, an answer of another phase, no Tests line, or a missing test file;
  - a mandatory row cannot be TESTS-ONLY;
  - control: BLOCKED with no waiver still fails.
- **optship (MF-94):**
  - a character class is not a placeholder; `[Company name]`, `[ADDRESS]`, `[operator contact]` and `[date]` are;
  - task-tracker's layout (drafts in design/copy/, .dockerignore leaving design/ out, content/ mounted and ignored by git) passes check-operator-texts at 10a and 11, needs no 6b listing, and does not refuse the launch; the OK lines name the drafts and why;
  - the drafts count, failing and refusing the launch, when .dockerignore keeps design/, when a `!` exception brings one back, and when Compose bind-mounts them (short form, long form, the whole tree);
  - a build context of ./app does not ship design/copy/ at the root;
  - controls: with no Dockerfile and no Compose file, and with a Compose file the gate cannot read, every text counts.
- **lanedoc (MF-95):**
  - DEF-5's shape (.gitignore, docs/ and a test) is a test-proven fix with no problem;
  - controls: a test-only commit still fails; docs and .gitignore alone are still no lane commit, and not lane paths.
- **docs:** the command files, the manifest, the PostToolUse hook, INSTALL, this report, the README, the plan, the version, run-all and the design's status.

The full fixture run is in "Status" below.

## Limits and what is left

- **What the design already said this does not close.** The app is the agent's code, and it receives the passwords when it runs. Code written to leak them would leak them. STACK does not widen this (the operator's own start did the same); start runs only a committed tree the journal names, and phases 7 and 9 review the code.
- **The write log starts at the install.** It only knows writes the hook saw and allowed. Files written by npm, docker, a test run or an interpreter the hook cannot see into are not in it, and CLEAN refuses them, naming the operator's `rm`. The log is capped at 4 MB, and past that its oldest half is dropped. A dropped record only makes CLEAN refuse.
- **The runbook comparison is exact.** A command must appear token for token, in inline code or a fenced block of `sdlc/06b-*.md`. The comparison ignores only the `-fk .../.env.keys` pair.
- **The trusted directories** are PARK's (`gate/config/trusted-bin.yaml`). `/opt/homebrew/bin`, where dotenvx and node are installed here, is writable by the admin group, as it is for PARK's docker.
- **The Keychain.** The gate reads the item with `/usr/bin/security`, the program that created it, so macOS should not ask. If it does show an access prompt the first time, allow `security` once.
- **MF-92's window is 10 minutes.** A second check that comes later is judged afresh, and refused as already answered, as in 0.9.16. Claude Code's two checks of one prompt come within seconds.
- **MF-94 reads the committed Dockerfile, .dockerignore and Compose files, not the running stack.** It does not read a Dockerfile-specific ignore file (`<Dockerfile>.dockerignore`), Compose `include:` or `extends:`, the `-f` files of `stack:`, or a COPY that takes less than the whole context (the context counts as shipped, which fails closed). It does not check the mounted copies themselves when git ignores them (task-tracker's content/); the app's own start check does (DEF-1, DEF-10, DEF-13).
- **TESTS-ONLY is not yet shown in STATUS,** and the gap critic does not yet close a finding on the same D-n, as MF-93 also suggested. The scorecard lists the owed observations at release.
- **run-all and an idle sleep (the operator's full run on 2026-12-09).** rel099's "a failing test is a fail, named" failed with testrun.json still `running`. The Mac had gone to idle sleep for 901 s at the second the gate's test worker started (pmset log, 22:06:34 local), and the check's 240 s budget, counted on the wall clock, was spent on wake. The same sleep pattern made rel072 take 314 s. Nothing hung, and the code was not at fault. Since bfeb398 (tests first, 3 of 34 rel096 checks red), `tests/run-all.sh` holds `caffeinate -i -w <its pid>` for the run and says so. Closing the lid still sleeps the Mac. rel099's `wait_result` and rel081's `worker_result` budget awake time (`time.monotonic`) with the same 240 s and 120 s, and their checks are unchanged.
- **Not run here (Terminal-only, docs/INSTALL.md step 7):** one real start, status and stop of task-tracker's stack with the key in the Keychain. The suites use fixtures only and never touch a real product, Keychain or engine.

## Status

Built on branch `release-0.9.17` from master. Full fixture run (`tests/run-all.sh --fixtures`) on the final tree: 44 suites, 44 passed, 3087 checks (2283 s); rel0917 162 of 162. Not pushed, not installed.
