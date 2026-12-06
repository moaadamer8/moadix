# Design: operator-free stack control (STACK) and CLEAN

Status: **decided 2026-12-06; built in 0.9.17** (test-first, `tests/rel0917`; report `docs/release-0.9.17-report.md`, which lists where the build is stricter than this design or differs from it) (operator, high priority). The operator's answers are at the end. Plan entry: `docs/ROUND-0.9-PLAN.md` section 3, GF-10.

## Why

In task-tracker's 10a, every restart of the live stack waits for the operator. SI-3 forbids the agent the runbook's start, stop and status commands, because they decrypt the live passwords (`dotenvx run -fk env/.env.keys ...`). So each fix that needs a fresh stack costs an operator round trip. The goal is that the gate runs those commands for the agent, with the secret coming from the operator's Keychain, so the agent can restart the stack and SI-3 ("the agent never reads a live credential") stays true.

Separately, the agent sometimes creates files it then cannot remove. The path map counts a delete as a write, and the file's phase is not the current one (MF-75), so the operator removes them by hand outside the gate's record.

## Part 1: STACK (start, stop, restart, status)

### What the agent calls

`/moadix:stack start|stop|restart|status`, a gate command like `/moadix:run-tests`. The agent invokes it and the gate runs it. It takes no operator code: operator-free is the point. Every run is recorded (see Record below).

### Where the commands come from

- **The 6b runbook stays the source.** The operator's runbook in `sdlc/06b-*.md` keeps its start, stop and status commands as now.
- **A machine-readable copy, adopted by the operator.** `.sdlc/product.yaml` gets a `stack:` section, proposed in `.sdlc-proposals/product.yaml` and adopted with `ADOPT <code>`:

  ```yaml
  stack:
    project: task-tracker                 # the Compose project name the commands use
    start:   [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, up, -d, --build, --wait]
    stop:    [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, stop]
    status:  [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, ps, --status, running, --services]
    secrets:
      - env: DOTENV_PRIVATE_KEY_LOCAL     # what the command reads; dotenvx reads its key from this variable
        keychain: moadix-stack            # Keychain service; the account is the product id
    ready: http://localhost:3000/         # status also asks this URL (optional)
  ```

  Restart is stop, then start; it is not a fourth command.
- **What ADOPT refuses:**
  - A command that does not appear in the runbook of the approved 6b document, read at 6b's approved commit. Arguments are compared after removing the `-fk env/.env.keys` the runbook has today: with the key in the Keychain, the file is no longer needed.
  - A command whose program is not `docker` or `dotenvx` from the gate's trusted directories (`trusted-bin.yaml`, as PARK resolves it).
  - Any shell.
  - A Compose subcommand other than `up`, `stop`, `start`, `restart`, `down` (without `-v` or `--volumes`) or `ps`. So `exec`, `run`, `config`, `cp`, `logs`, `inspect`, `kill` and volume removal can never be configured.
  - A project name the gate's own test stacks use (the `-test` and gate prefixes).

### How the gate runs it

- **Outside the sandbox, in the gate's process,** as PARK's stop command runs today (`gate/opcmd.py` `_run`). The command runs from the product root, with a minimal `PATH` (the trusted directories) and `HOME`.
- **The secret:**
  - The gate reads it from the login Keychain with `/usr/bin/security find-generic-password -s moadix-stack -a <product> -w`, the way it reads the read-only GitHub token (`gate/v1/toolrun.py`).
  - It goes into the child's environment only: never into argv, a file, the ledger, evidence or the reply.
  - The variable exists only in that one child process.
- **What the agent gets back:**
  - the exit code;
  - for status, the running service names, and the ready URL's HTTP status;
  - a bounded tail of the output (40 lines), redacted twice: first by the exact value of each secret (and its base64 and hex forms), then by the existing patterns (`check_exec.redact`).
  - An output in which the exact-value pass found a secret is not returned at all. The reply says "output withheld: it contained a secret".
- **Before start or restart, the gate checks:**
  - **A clean, committed tree.** What runs with the live secrets is a commit the gate can name, the same rule as a verifier's launch.
  - **Phase 6b approved,** and the current phase from 7 on (or an active feature or hotfix past its 6b point).
  - **One stack command at a time:** a lock, and a second call is refused while one runs.
  - **At most 30 starts an hour,** so a loop cannot thrash the operator's machine.
- **Timeouts:** start 600 s, stop 120 s, status 30 s.

### Record

- Each run is a gate journal line (`auto.jsonl`, countersigned by the checker): the command, the commit, the exit code, and for status the services. It never holds the secret or any output.
- STATUS shows the last stack command, and `.sdlc/decisions.md` lists the runs.

### Operator setup, once per product

1. Store the key in the Keychain: `security add-generic-password -s moadix-stack -a task-tracker -w`. It prompts, so the value is never on a command line or in shell history.
2. Move `env/.env.keys` off the disk; the password-manager copy stays the backup. Nothing on disk then decrypts `env/local.env`.
3. ADOPT the `stack:` proposal, and the revised SI-3 in `standing.md`: "the agent never reads a live credential; it starts and stops the live stack only through `/moadix:stack`."
4. Add `/moadix:stack status` to the readiness check in place of the runbook's status command.

`/moadix:doctor` gains a line for each product with `stack:`: the Keychain item is there, without reading its value (`security find-generic-password` without `-w`).

### Closing the side doors (hook)

Once `stack:` is adopted, SI-3 becomes enforcement instead of a promise:

- **docker:** the Bash hook refuses, against the stack's project or its containers, `docker inspect`, `docker exec`, `docker cp`, `docker export`, `docker commit`, `docker compose config` and `docker compose exec`. Today the agent could read the containers' environment with these, and only SI-3 stops it.
- **dotenvx:** the hook refuses `dotenvx run`, `get` and `decrypt` with any file the `stack:` commands name.
- **The Keychain:** the hook already refuses every `security` subcommand and reads of `~/Library/Keychains`, so the agent cannot read the item itself.

### What this does not close

- **The app is the agent's code, and it receives the secrets when it runs.** Code written to leak them (logging them, writing them to a volume the agent reads) would leak them. This is already true when the operator starts the stack by hand, so STACK does not widen it, but it does not close it either.
- **What limits it:**
  - start runs only a committed tree, and the journal names that commit;
  - phases 7 and 9 review the code;
  - the output pass withholds any output that contains a secret.
- So SI-3 stays true for direct access: the agent never runs a command that hands it a credential. It is not a guarantee against code written to leak.

### Tests (fixture, with the engine double)

- ADOPT refuses a command that is not in the approved runbook, an `exec` or `config` subcommand, `down -v`, a shell, an untrusted program, or a gate-test project name.
- A run passes the secret in the child's environment only. It is absent from argv, the journal, evidence and the reply; the fake `security` returns a known value and the test searches every output for it.
- Output holding the secret is withheld.
- Refusals: a dirty tree, 6b not approved, a run already going, the rate limit.
- The hook refuses `docker inspect` and `docker compose exec` against the project, and `dotenvx run` with the stack's files.
- doctor reports a missing Keychain item without printing a value.
- Terminal-only: one real start, status and stop of task-tracker's stack with the key in the Keychain.

## Part 2: CLEAN

### What it removes

`/moadix:clean <path>...` removes only files that meet all four conditions:

1. **The gate recorded the agent creating it.** From this release on, the PreToolUse hook writes a line to `.sdlc/cache/created.jsonl` for each file the agent creates with Write, and for each new file a Bash command names as a write target that the hook can see (`>`, `touch`, `cp`, `mv`, `mkdir`). Each line holds the path, the time, the tool and the session.
2. **It is untracked.** A committed file is removed by a commit, through the phase's lane, never by CLEAN.
3. **It is not in a protected class:** gate state, Claude Code configuration, secrets and key material, the Keychain, the managed home, `_bmad`.
4. **It has not changed since it was created,** checked by its digest at creation (Write) or at the command's end (Bash). A file someone else changed since is not the agent's alone any more.

Directories are removed only when CLEAN emptied them and the log shows the agent created them.

### What it refuses, and says why

- a path not in the creation log (the operator's files, and files written by npm, docker or test runs, which the hook cannot attribute);
- a tracked file;
- a protected path;
- a changed file.

The reply lists each refused path with its reason, and names the operator's command for the ones the operator may remove.

### Record

A journal line for each CLEAN, holding the paths and their digests.

### Out of scope, unless you want it (MF-75)

Restoring an uncommitted edit of a tracked file to HEAD (`git restore`) is the other half of MF-75. It writes only approved bytes. CLEAN could do it for paths the creation log shows the agent wrote since the last commit. I left it out because the request was "files the agent created"; say if you want it in.

### Tests

- CLEAN removes a logged, untracked, unchanged file, including one in a phase that is not current.
- It refuses an unlogged file, a tracked file, a protected path and a changed file, each with its reason.
- The log records Write and Bash creations.
- The journal line lists the paths and digests.

## Questions for you

**Answered by the operator, 2026-12-06:**

1. STACK takes no operator code: **yes**.
2. Only the dotenvx private key goes in the Keychain: **yes**.
3. CLEAN **also restores an uncommitted edit of a tracked file to HEAD**, but only an edit the hook recorded the
   agent making since the last commit, never an operator edit. Anything else is refused. So the creation log becomes
   a write log: every agent write the hook allows is recorded with the HEAD it was made on. A restore needs a record
   for that path since the current HEAD, and the file's bytes must match the agent's last recorded write, so a
   later change by the operator (or anyone) refuses it.
4. The hook enforces the docker restrictions once `stack:` is adopted: **yes**.

The questions as asked:

1. **Who may call STACK.** As designed, the agent calls it with no code. The alternative is an operator `STACK <verb> <code>`, which keeps the operator in the loop and defeats the purpose. I recommend no code.
2. **Which secret goes in the Keychain.** As designed, only the dotenvx private key: one Keychain item per product, and the encrypted `env/local.env` stays the record of the passwords. The alternative, one Keychain item per password with no dotenvx, has more items to rotate. I recommend the key only.
3. **CLEAN and MF-75's restore to HEAD:** in or out (Part 2, "Out of scope")?
4. **The docker side doors:** enforce them in the hook once `stack:` is adopted (recommended), or leave them to SI-3?
