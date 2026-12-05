# 0.9.8: small gate defects (row 8)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, row 8, and its "Small fixes" list. The operator ruled on 2026-12-05 (plan section 5, ruling 2) to build the open findings with each finding's suggestion, and GF-1 and GF-2 with their direction.

**Status checked before building (2026-12-05).** MF-29, MF-31, MF-34, MF-35, MF-37, MF-61 and MF-72 were open in the code, and are built here. Already fixed, with nothing to build:
- MF-30, in 0.9.0;
- MF-32, MF-33, in 0.9.5;
- MF-43, MF-44, in 0.9.2;
- the `.gitignore` half of MF-36: `.gitignore` is in `ALWAYS_ALLOW` in `gate/pathmap.py`.

The write-form half of MF-36 (`chmod +x` and `2>/dev/null` read as paths) was not in the ruling's list. It is left for the next batch, below.

## What was built

- **MF-29: the ASVS ID of accepted-risk rows** (`check_sec_csv.py`). An accepted-risk row's `asvs_id` must be an ASVS 5.0.0 requirement ID, or `none` when the residual risk maps to no requirement. A malformed or empty value now fails, naming the rule and `none`. inc7b's fixture had an empty value and now says `none`. task-tracker's three accepted-risk rows carry well-formed IDs, so they are unaffected.
- **MF-31: a SEC-ID's section ends at the next heading of its level** (`check_lld.phase5_sec_ids`). A `## Shared resources` heading after SEC-019 ends that SEC-ID's section, so CON-002's `Owner phase: 5` no longer makes SEC-019 phase 5's. A sub-heading inside the section keeps it.
- **MF-34: the two phase 6b checks agree** (`check_provisioning.py`). An env file that check-env reads (`env.files`, default `.env.production`) is not a secret file when dotenvx has fully encrypted it: it is committed at HEAD, every assignment is `encrypted:`, it has a `DOTENV_PUBLIC_KEY*` line, and it has no private key. That file is the design check-env asks for.
  - Its keys count as present for item 4, because `dotenvx run` provides them. The note names the file.
  - Only key names are read, never a value.
  - A file with a plain value is still a tracked secret file, and its keys do not count.
  - **Decided while building:** item 4 does not run `dotenvx run`. It trusts the encrypted file's key list. Running dotenvx would need the private key in the gate's environment, which is what the encryption avoids.
- **MF-37: phase 7 paths.** Phase 7 now also owns `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `knip.json` and `tsconfig.*.json`. The fix lane, which writes phase 7's paths in phases 8 to 10c, gets them too.
- **MF-72 and MF-35: request-review.**
  - The hook refuses a `/moadix:request-review` call whose argument is missing or is not the gate's current phase. This covers both the Skill and the slash-command forms.
  - The refusal names the phase to pass, and says to launch the gap critic first if the documents changed: request-review starts the gate's validators, not the verifier agents.
  - `commands/request-review.md` says the same.
  - **Decided while building:** the message still takes the phase from `$ARGUMENTS`, because a command file has no other way to read the gate's state. The refusal makes the argument right before the message is shown.
- **MF-61: Schemathesis's memory.** Schemathesis runs at a new tier, `L-fuzz`. It has L's limits with 4096 MiB in place of 2048, and a product may raise it to 2x with `limits: L-fuzz:`.
  - A product that raised `limits: L:` for Schemathesis (task-tracker, seq 35) gets 4096 MiB by default now.
  - Its raise of L still applies to the other L gates.
  - **Decided while building:** the coverage phase's results are not kept when the fuzzing phase is killed (the other suggestion). The larger default removes the case seen.
- **GF-1: PARK needs no setup.** With no `park:` section, PARK uses:
  - **The stack:** the root compose file (`compose.yaml`, `compose.yml`, `docker-compose.yaml` or `docker-compose.yml`), else `live.compose` from product-tools.yaml.
  - **The stop:** `docker compose -f <file> [-p <the file's name:>] stop`.
  - **The counts:** `running_before` and `running_after`, the lines of `docker compose ... ps -q` before and after the stop.
  - **No compose file at all:** the line and the tag are recorded with empty counts, and the reply says nothing was stopped.

  A declared `park:` section still wins. `docker` is still resolved only from the gate's trusted directories. The ledger line records `park_default` with what was used.
  - **Decided while building:** the direction said `live.compose`. In task-tracker that file is the gate's test stack, which nobody runs, while the operator's stack is the root `docker-compose.yml`. So the root compose file comes first, and `live.compose` is the fallback.
  - The `-p` comes from the compose file's own `name:`, as Compose itself reads it. Without one, Compose names the project after the directory.
- **GF-2: the OS branch from the pinned image** (`gate/pins.py`). The preflight and the helper now work out the branch in this order:
  - **The tag:** if the FROM tag names the branch, it is used as before.
  - **The image:** if the tag does not say (`postgres:18-alpine`, `node:22-slim`) and the FROM is pinned by digest, the branch is read from the image's own os-release. The gate tries `/etc/os-release`, then `/usr/lib/os-release`, then `/etc/alpine-release`. It does not run the image: it does `docker create` (no network, the gate's cleanup labels), `docker cp -L` of the file, then `docker rm`. The answer is cached on disk by digest, with no expiry, because a digest never changes.
  - **The marker:** a `# moadix-os:` line still overrides. If it disagrees with the image's os-release, that is a preflight problem naming both.
  - **When nothing works:** an image whose os-release cannot be read (no engine, a distroless image) keeps the old note, which now says why. An unpinned FROM's note says to pin it by digest.
  - **Decided while building:** the `docker cp` route was taken, not the registry route, so the preflight needs no new hosts. An unpinned FROM is not read from its tag's current image, because that answer can change.
- **The agent's guide** (`commands/coverage.md`, regenerated) has a "Small fixes (0.9.8)" paragraph and the os-release rule. The README's PARK row says where the stack comes from.

## Tests

**`tests/rel098`, new, 43 checks.** Groups:
- **csv (4):** a malformed `asvs_id`, an empty one, `none`, and a well-formed one.
- **lld (2):** CON-002 after SEC-019; a sub-heading inside a section.
- **prov (3):** a key encrypted in `env.files` counts as present; an encrypted `.env.production` is not a secret file; a plain one is still both failures.
- **path (2).**
- **rr (6):**
  - no argument, a descriptive argument, another phase, and the slash-command form are refused;
  - the current phase is not refused for its argument;
  - the command's text.
- **fuzz (4):** the tier, its limits, the 2x raise, and a raise above 2x refused.
- **park (6):**
  - the default is recorded with one code;
  - it stops the root compose stack with its `-p`;
  - it counts before and after;
  - the reply names the default;
  - with no stack, nothing is run and it says so;
  - a declared `park:` still wins.
- **pins (9):**
  - postgres:18-alpine and node:22-slim are read from fixture os-release files;
  - an image with no os-release keeps the note, and says why;
  - the two read stages go to their indexes;
  - a disagreeing marker is a problem, and an agreeing one is not;
  - an unpinned FROM's note;
  - `parse_os_release` edge cases.
- **docs (6)** and **guard (1).**

**Changed suites.**
- gate2's first PARK check expected the refusal that GF-1 removes. It now checks that a bare product's PARK is recorded with nothing run. The count stays 300.
- inc7b's accepted-risk fixture row says `none`.

**Regression.** `tests/run-all.sh --fixtures --keep-going` from a clean clone at 15af463 (0.9.8 with the stale-test fixes for rel081, rel082 and skills): `run-all: 35 suites, 33 passed, 2 failed, 0 not run; 2401 checks; 1659 s`. inc6 (7 failed) and rel084 (6 failed) called /moadix:request-review in phase 9 with no argument. MF-72 now refuses that, so no Claude Security scan was scheduled. That was the test's call, not a gate defect. Fixed in f59c169, with the same call in the terminal-only tools suite. After the fix, inc6 passed 70/70 and rel084 44/44.

**Terminal-only.** `/bin/bash tests/run-all.sh`. The real `docker create` and `docker cp` route of GF-2 is not covered by a suite: the fixtures read os-release files, and the engine double does not model `docker cp` of an image's file. To try it once on a real image: `/usr/bin/python3 gate/pins.py check <a product whose Dockerfile has FROM postgres:18-alpine@sha256:...>` should print no "cannot be told" note.

## Left for the next small batch

- MF-36's other half: write forms that read arguments as paths (`chmod +x`, `2>/dev/null`, an escaped `\n` in a sed expression).
- GF-2 on registry hosts: a FROM whose image the engine cannot pull (for example, no network at preflight) keeps the note.
