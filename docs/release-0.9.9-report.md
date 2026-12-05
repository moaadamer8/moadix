# 0.9.9: tests on the shipped images, and the gate's test runner (rows 7 and 9)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, rows 7 and 9. The operator ruled on 2026-12-05 (plan section 5, ruling 3) to build them as one increment, in full:
- the gate runs the declared test targets in a confined container;
- the database service and the runner may be images the gate builds from the product's Dockerfile and stage, and scans;
- the evidence names every image used;
- the phase 7 and 8 briefs say how to run tests.

**Findings closed.** task-tracker MF-69 and MF-45 (row 7); MF-38, MF-39 and MF-40 (row 9). All five were checked open in the code on 2026-12-05.

## What was built

### Row 7: the images the tests run on (MF-69, MF-45)

**Before.** The tests gate (TS11, BL8) and Stryker (TS10) ran on the gate's own pinned images. That meant node:24-slim and node:24-bookworm, with the one service container, postgres:17. task-tracker ships PostgreSQL 18 on Alpine with its own extensions (ADR-031), so its integration tests passed against a database it does not ship. Nothing in the evidence said which image was used.

**Now.** product-tools.yaml may declare two things:

```yaml
tests:
  runner:                 # the image the suite, its install step and Stryker run in
    build:
      dockerfile: Dockerfile
      target: test
  services:
    - name: postgres      # the gate's postgres service (alias, port, env, data volume) on the product's image
      build:
        dockerfile: compose/db.Dockerfile
      user: "70:70"       # the image's own database user
```

- **How they are built.** The gate builds them from the product's Dockerfiles at HEAD, with `build_image`. That is the same code path, the same rules and the same build proxy as every gate build: a pinned FROM, pinned OS packages, no secret, and `--target` checked against the Dockerfile's stages (0.9.7). A plain name such as `- postgres` keeps the gate's image, as before.
- **The scan.** check-trivy's `built_targets` adds these images, so the suite never runs on an image the scan has not seen.
- **The evidence.** Every run of the tests gate, Stryker and `/moadix:run-tests` names its images in its notes. A runner or service built from the product is named by its Dockerfile, its target and the image id. The gate's image is named by its pinned ref.
- **The WARN.** When the gate's image runs while the product's Dockerfiles or compose files name another major of Node or PostgreSQL, the run gets a WARN note. It names both majors, the file and line, and the key to declare.
  - The WARN does not fail the gate. The ruling's floor was "at least the evidence names the image and warns".
- **Checks at ADOPT.** `gate/v1/testimages.py` checks the keys, both in the gate and when product-tools.yaml is adopted. Things it refuses:
  - an unknown key;
  - a path outside the repository;
  - a target that is not a stage name;
  - a service the gate does not have;
  - a root or malformed `user`;
  - `image:` (only `build:`).

**Decided while building:**
- **No `image:` reference.** A product cannot name a registry image for the runner or a service, only a `build:` of its own Dockerfile. A pulled image would bypass the gate's build rules and its scan.
- **Gate images for the plumbing.** Loading the source, the output volume and the lock files still uses the gate's images, because a product image may lack `tar` or a shell the loader uses. Only the install step and the suite run on the product's image.
- **The postgres service keeps its settings.** On the product's image it keeps the gate's alias, port, env and data volume, so `DATABASE_URL` is unchanged. Its `path` is dropped, so the image keeps its own PATH.

### Row 9: the gate's test runner (MF-38, MF-39, MF-40)

**Before.** An agent session could not run integration tests:
- the sandbox refuses loopback (MF-39);
- the plugin forbids product code from driving Docker (ruling 3 of increment 7c);
- the gate refuses to mount the repository root.

task-tracker took four operator round trips to invent a procedure (ADR-021).

**Now.** `/moadix:run-tests` (`commands/run-tests.md`):
- **Who starts it.** The PreToolUse hook sees the call and starts `gate/testrun.py` in the background. The call is in the manifest's `always` list, and the hook refuses it before phase 7, naming the phase. Onboarding phase B is allowed, because the product's code exists.
- **What it runs on.** The committed tree (HEAD), in the same confined run as the phase 8 tests gate. It uses the images of row 7, and the gate's service containers of `tests.services`. There is no network but the install step's proxy, and no host path.
- **What runs** (`check_exec.dev_targets`):
  - product-tests.yaml's unit-level targets, with `{artifact}` replaced by the target's JUnit file under `/out`, and the built-in runners' globs kept inside the product;
  - a `ui` target is named and not run: it needs the running app, and the phase 8 gate runs it on its stack;
  - with no product-tests.yaml targets, `tests.command` runs as one target;
  - with neither, the run says there is nothing to run.
- **The result.** `.sdlc/cache/testrun.json` has:
  - the status: `running`, `pass`, `fail` or `unknown`;
  - the commit and phase;
  - each target's exit status and counts;
  - the failures;
  - the images used;
  - the run log's path under `.sdlc/evidence/dev/`.

  One run at a time: a call while a run is alive reads the same result. The run changes no gate state and is never evidence for APPROVE, because the phase's validators run the tests again.
- **The guide** (`commands/coverage.md`, "Running the tests (0.9.9)") tells phases 7 and 8 how to run tests and how to declare the images.

**Decided while building:**
- **Committed tree only.** The run takes HEAD, not the working tree, so its result names a commit. The command says to commit first.
- **A dev evidence folder.** The run log goes to `.sdlc/evidence/dev/`, so the agent can read it. Nothing reads the evidence index by phase, so a `dev` line there changes no gate decision.
- **MF-38 itself is not changed.** A docker command with a leading `NAME=value` still runs in the sandbox. With the gate running the tests, no agent step needs a docker command at all.

## Tests

**`tests/rel099`, new, 49 checks.** Groups:
- **conf (9):** an accepted shape; seven refusals; ADOPT refuses.
- **runner (6):**
  - the runner is built at its target;
  - the suite and the install step run on it;
  - the evidence names it;
  - a target that is not a stage is refused;
  - an unpinned FROM is refused.
- **default (5):**
  - the gate's image is named;
  - no WARN when the majors agree;
  - Node 22 gets a WARN;
  - the WARN does not fail the gate;
  - Stryker gets the same note and WARN.
- **svc (4):**
  - a built postgres runs as its own user;
  - it keeps the alias and `DATABASE_URL`;
  - it is named;
  - the gate's postgres 17 beside a shipped postgres:18 gets a WARN.
- **trivy (1).**
- **dev (6):**
  - unit targets with `{artifact}`;
  - a ui target named and not run;
  - each target's exit status;
  - the `tests.command` fallback;
  - nothing to run;
  - a glob that leaves the product.
- **run (9):**
  - refused at phase 0;
  - phase 7 goes through;
  - onboarding B goes through, passes on HEAD, gives counts, images and log;
  - the run is confined (no network, the gate's labels);
  - no ledger line;
  - the slash-command form;
  - a failing test is a fail, named.
- **docs (7)** and **guard (1).**

**Changed.**
- **The engine double** knows the `devtests` run, and canned outputs are in `tests/exec/double/pass/devtests/`.
- **Three stale expectations,** committed apart on release-0.9.8 (15af463):
  - rel081's 0.8.0 volumes control now takes 0.8.0's `check_exec.py` with its `confined.py`. 0.9.7's `check_exec.py` passes `build_argv` a target.
  - rel082's empty-unfixed line uses 0.9.7's wording.
  - The skills suite calls request-review with the phase (0.9.8, MF-72).

  These are the two failures of the 0.9.7 regression run, and the skills failure on 0.9.8. All three were test text, not gate defects.
- **The same request-review call, in three more suites** (f59c169, on release-0.9.9): inc6, rel084 and the terminal-only tools suite. Their phase 9 calls passed no argument, so MF-72 refused them and no scan was scheduled. These were the 0.9.8 regression's two failures (inc6, rel084).

**Regression.** `tests/run-all.sh --fixtures --keep-going` from a clean clone at f59c169: `run-all: 36 suites, 35 passed, 1 failed, 0 not run; 2460 checks; 1449 s`. gate2's hardcoded-state check refused `gate/testrun.py`'s phase list, which was written as literals. 241ae34 computes it from `gate/pathmap.py`. After that fix, gate2 passed 300/300, rel099 49/49, and check_static was clean. The full run was not repeated on 241ae34; step 2 of the INSTALL section runs every suite.

**Terminal-only.** `/bin/bash tests/run-all.sh`. These paths are not in the engine suite:
- the real engine's build of a runner or service image;
- a run of the suite on it;
- the real `/moadix:run-tests`.

The fixtures use the engine double. To try it once on the real engine, in task-tracker after the update: `/moadix:run-tests` in a session, then read `.sdlc/cache/testrun.json`.

## For task-tracker

task-tracker can declare its database image:
```yaml
services:
  - name: postgres
    build:
      dockerfile: compose/db.Dockerfile
    user: "70:70"
```
It adopts that with ADOPT. Its integration tests then run on the PostgreSQL 18 it ships. Until it does, each run says WARN. A `tests.runner` is optional: task-tracker ships Node 24, as the gate's image.
