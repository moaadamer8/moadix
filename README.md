# MOADIX

MOADIX adds SDLC gates to [Claude Code](https://claude.com/claude-code). A product moves through numbered phases (idea, research, PRD, architecture, threat model, UX, build, test, … retrospective). **The agent can never mark its own work done.** Only you, the operator, approve a phase. You do it by typing a command such as `APPROVE 2 482913` with a code from your authenticator app.

- **The gate runs from managed settings.** Its hooks are root-owned and machine-wide, so neither the agent nor user or project settings can turn it off.
- **Approvals need a TOTP code.** The secret sits in the macOS Keychain and only MOADIX's signed checker binary can read it, so the agent can't produce a valid code.
- **Every action goes into a signed ledger** in the product repo's `.sdlc/`. Each line is HMAC-signed with a second Keychain-locked key, and a forged line fails verification on `STATUS`.
- **The gate runs each phase's validators itself.** `APPROVE` is refused unless they passed on the current commit.
- **Each phase allows only its own skills and MCP servers.** Vendored skills have had every "approve / mark done / move on / commit / ship" step removed (see `skills/VENDORING.md`).

The design is in [`docs/DESIGN.md`](docs/DESIGN.md), and progress reports are in `docs/increment-*-report.md`.

> [!WARNING]
> **Work in progress.** MOADIX is being built in increments and point releases (see `docs/`). Formats, commands and the installer can change between versions, and some phases' validators and tools are not wired yet. Don't rely on it for anything you can't afford to redo.

> [!CAUTION]
> **Installing MOADIX locks down Claude Code for the whole machine,** not just MOADIX projects. The policy goes into `/Library/Application Support/ClaudeCode/managed-settings.json` and applies to **every** Claude Code session for every user on the machine:
> - Every Bash command runs in the sandbox, with a fixed network allowlist. Unsandboxed commands are refused.
> - **Only managed hooks run** (`allowManagedHooksOnly`). Hooks from your other plugins stop working.
> - **Only managed permission rules apply** (`allowManagedPermissionRulesOnly`).
> - **No scheduled tasks**: cron, scheduled wake-ups and remote triggers are denied. Cross-session messages, nested `claude`, `sudo` and `--dangerously-skip-permissions` are refused too.
> - No other plugin marketplace can be added. Only this repo is allowed, and only if you installed with `--plugin`.
>
> **If you use Claude Code for other work, install MOADIX in a virtual machine** (for example a macOS VM in UTM or Parallels), not on your everyday machine. `managed/uninstall.sh` removes all of it.

## Requirements

- **macOS.** The installer uses the macOS Keychain, `codesign` and the Xcode command-line tools (`clang`). **Linux** is a design target (see `docs/DESIGN.md`), but the installer doesn't support it yet.
- **Claude Code ≥ 2.1.295** (`claude --version`).
- **An authenticator app** for 6-digit TOTP codes, for example Microsoft Authenticator, Google Authenticator or 1Password.
- No MDM profile or other managed-settings file for Claude Code. The installer checks this and stops if it finds one, because either would take precedence over MOADIX's policy.
- `/usr/bin/python3` (ships with the Xcode command-line tools).
- Optional: `brew install qrencode` to get a scannable QR code during install. Without it you type the key into the app by hand.

## Install

Close every Claude Code session first. Then, in **Terminal** (the installer refuses to run inside Claude Code):

```sh
git clone https://github.com/moaadamer8/moadix.git ~/moadix
cd ~/moadix
managed/install.sh --plugin moaadamer8/moadix
```

It asks for your macOS password once (sudo). It shows the authenticator key **once**, as a QR code or as text, and waits until you have added it to your app. At the end it runs a live canary to confirm the policy is in effect. Leaving out `--plugin` installs the gate without the plugin. The gate works either way. The plugin only adds the `/moadix:request-review` command.

With `--plugin`, the policy allows exactly one marketplace, this repo (`.claude-plugin/marketplace.json`), and force-enables `moadix@moadix` from it.

Then open a new Claude Code session and run `/status`. `Setting sources` must include `Enterprise managed settings (file)`.

**Updating:** `git pull`, then run `managed/install.sh` again. Your key and ledgers are kept. If the checker binary itself changed, the installer tells you to uninstall and reinstall (new key).

**Claude Code versions and the doctor (0.9.13).** MOADIX records operator commands only on a Claude Code version its full corpus has passed on. When you update Claude Code, run `managed/install.sh` again: it runs the corpus (`tests/run-all.sh`, about 30 minutes) on the new version and adds it to the list. `managed/doctor.sh` checks the checker's signature, the Keychain items, the managed settings, the plugin version and the Claude Code version, one line each. STATUS shows its result.

Step-by-step details and the expected output are in [`docs/INSTALL.md`](docs/INSTALL.md).

## Uninstall

In Terminal:

```sh
cd ~/moadix
managed/uninstall.sh
```

This removes the managed policy (only if it is MOADIX's), the root-owned gate copy and checker, MOADIX's Keychain items, and the plugin and marketplace. Product repos keep their `.sdlc/` folders, which hold your records. Delete the MOADIX entry from your authenticator app by hand.

## Operator commands

Open Claude Code in a product's git repo and type these **as the whole message**. `<code>` is the current 6-digit code from your app. Each code works once.

<!-- operator commands: generated from gate/opcmd.py (USAGE, HELP) by command_table(); do not edit -->
| Command | What it does |
|---|---|
| `INIT <product-id> <code> [risk=none|low|medium] [real-data=yes|no]` | Starts a product: creates `.sdlc/` at the repo root and the first ledger line. `risk=` sets the risk appetite (none when left out); `real-data=yes` says the product already holds real users' data. |
| `STATUS` | Shows the gate's state. It starts with `INTEGRITY OK` when the ledger and state verify. |
| `REVIEW <phase> [HF-<id>]` | Read-only. Shows the latest validator result for a phase and its digest. |
| `APPROVE <phase> [HF-<id>] [WITH-WAIVERS] <code>` | Approves a phase. Refused, with the findings, unless the phase's validators passed on the current commit. With WITH-WAIVERS it also records, under the same code, exactly the waivers the agent proposed in `.sdlc-proposals/waivers.yaml` (REVIEW shows them); refused if one names a BLOCKER or an unknown id. `APPROVE 12 HF-<id>` approves the follow-up of a hotfix that paused a feature, while the feature runs. |
| `REOPEN <phase> <reason> <code>` | Reopens a closed phase. `REOPEN <phase>` alone first shows, free, which later phases it would hold. |
| `WAIVE <id>[,<id>...] [owner=<name>] [scope=<what it covers>] [expiry=YYYY-MM-DD] reason=<text> <code>` | Waives findings for at most 180 days; owner defaults to operator, scope to the finding's document and expiry to 30 days. A gap-critic finding is named `gap-critic.<GC id>`, a carry `CARRY-<phase>-<n>`. BLOCKERs, high or critical security findings, and security, privacy or tenant-isolation carries can't be waived. |
| `UNWAIVE <id> <code>` | Withdraws a waiver. |
| `UNCARRY <GC id or CARRY id> <code>` | Pulls a carried finding back into the current phase (a GC id counts as a MAJOR; a CARRY id is readdressed to this phase). |
| `PROCEED-PAST <phase> <reason> <code>` | Moves past a phase whose validators definitely failed on the current commit; the findings it passes are recorded. |
| `COLLAPSE <phase> <code>` | Collapses the current phase when the size profile (S: phases 1, 6b, 10c) or the platform ruling declares it not applicable (see /moadix:coverage) allows it, recording the reason and the checks that will not run. |
| `FEATURE <feature-id> <code>` | Starts a feature cycle on a released (or onboarded) product. |
| `HOTFIX <hotfix-id> <code>` | Starts a hotfix on a released (or onboarded) product: phase HF (incident brief, failing test, fix, tests, security delta, regression; one APPROVE HF), then its release (11) and follow-up (12). During a feature it pauses the feature: the hotfix starts from the last release on branch hotfix/<id>, and its APPROVE 11 resumes the feature and merges the hotfix into it. |
| `ADOPT <code>` | Adopts what the agent proposed in `.sdlc-proposals/` (product settings, coverage overrides, standing instructions). |
| `STAMP <code>` | Stamps evidence the operator made (a Lighthouse run signed in, a Firefox or Safari check): each file `.sdlc-proposals/stamps.yaml` names, committed and unchanged, is recorded with its sha256, claims and method, and the provenance audit accepts it at release while its bytes stay the same. |
| `DECIDE <code>, then one line per item: D-<n> <option>` | Answers the decision inbox (`.sdlc/DECISIONS-PENDING.md`) in one batch: one `D-n <option>` line per item, under one code. Items not named stay open. An answer that relaxes a choice is held to the rules of the operator's own command, and reopens a closed phase that is not a mandatory gate. |
| `PARK <code>` | Stops the product's stack (the declared `park:` commands, else the root compose file or live.compose), records the counts and tags the repo. |
| `RESTORE-LEDGER <fingerprint> <code>` | Continues a ledger restored on a new Mac (managed/ledger_restore.py): the fingerprint is the one the installer printed and you saved. Refused unless it matches the restored ledger's key. |
<!-- end of generated table -->

The agent can call `/moadix:request-review <phase>` (plugin) to say a phase is ready. That never changes gate state.

**Wrong codes:** after 3 in a row, approvals pause for 15 minutes. Each further wrong code doubles the pause, up to 24 hours.

## Tests

`tests/run-all.sh` runs every suite below and prints one summary line. `--fixtures` runs only the suites that also run inside Claude Code; `--help` lists the other options.

From 0.11 (the operator's testing rule of 2026-12-26) each suite runs once per release:

- **During work, `--changed`:** only the suites the changed files need. `tests/suites.map` maps files to suites; a file it does not name runs everything. Changes to the hook, the ledger, the checker, the signer or the operator commands also run the corpus cases the sandbox can run.
- **One full fixture run per release, `--fixtures`, on the final commit.** A passing run started on a clean tree is recorded in `~/.cache/moadix-run-all/record` with its commit.
- **In Terminal, `--terminal`:** only the suites Claude Code's sandbox cannot run (rel083, rel081, the corpus, render, dryrun, tools and the real-engine suite). It refuses to start unless a fixture run passed for the same commit. It runs the real-engine suite only when something that builds or runs containers changed since that suite last passed; `--with-engine` forces it.

Fixture suites run up to four at once (`--jobs N`). The suites that measure time or wait on a budget (gate2, inc6, mainguard, rel084, rel099) and the Terminal-only ones always run alone. With no option it still runs every suite, the engine included: `managed/install.sh` uses that run to check a new Claude Code version.

```sh
/bin/bash tests/run-all.sh                 # every suite: the fixture suites, then the Terminal-only ones (sandbox-exec, keychains, tools, Docker); stops at the first failing suite
/bin/bash tests/run-all.sh --changed       # 0.11: only what the changes since the last full fixture run need
/bin/bash tests/run-all.sh --terminal      # 0.11: only the Terminal-only suites, after a passing fixture run on this commit
/usr/bin/python3 tests/gate2/run.py        # gate suite (fixtures only; runs inside Claude Code)
/usr/bin/python3 tests/verifiers/run.py    # verifiers: brief replacement, restrictions, evidence, probe
/usr/bin/python3 tests/release/run.py      # shipped plugin folders changed => plugin.json version bumped
/usr/bin/python3 tests/skills/run.py       # phase manifest, vendored sources, self-approval grep
/usr/bin/python3 tests/rel071/run.py       # 0.7.1: hook loosenings and their guarded cases, generated docs, COLLAPSE 11b
/usr/bin/python3 tests/rel072/run.py       # 0.7.2: substitution read-deny and reader proofs, critic section 10 (A1-A5)
/usr/bin/python3 tests/rel073/run.py       # 0.7.3: runner uid, kept run logs, read protection, APPROVE WITH-WAIVERS
/usr/bin/python3 tests/rel074/run.py       # 0.7.4: build context on stdin, the stricter engine double, live gates
/usr/bin/python3 tests/rel075/run.py       # 0.7.5: secrets check as a property, commands on the run's PATH (ZAP, postgres)
/usr/bin/python3 tests/rel076/run.py       # 0.7.6: phase-8 blockers: proxies, Stryker (vitest, services), axe (CSP, sign-in), traceability, stale runs
/usr/bin/python3 tests/rel077/run.py       # 0.7.7: node_modules beside read-only packages, first errors in summaries, browser gates under .localhost
/usr/bin/python3 tests/rel078/run.py       # 0.7.8: one app origin (http://sut.localhost:<port>) for every live gate
/usr/bin/python3 tests/rel079/run.py       # 0.7.9: unique per-step names (two registry builds), every built image labelled
/usr/bin/python3 tests/rel080/run.py       # 0.8.0: image PATH kept (postgres as a service), service logs on a failed wait, SEC references, gitleaks fixture allowlist
/usr/bin/python3 tests/rel081/run.py       # 0.8.1: quoted fixture values allowlisted, check-security applies the allowlist, pinned Node for the enumerator, 413 for ST201, stale verifier evidence, anonymous volumes, long critic fixes
/usr/bin/python3 tests/rel082/run.py       # 0.8.2: unfixed image High/Critical accepted only by APPROVE 9 (ledger set), scans of the images the gate builds, exempted ACs, list items with a colon
/usr/bin/python3 tests/rel083/run.py       # 0.8.3: OS packages in gate builds: every apk add / apt-get install pinned (pkg=version), no upgrades, no fallback; Alpine and Debian package servers for builds only
/usr/bin/python3 tests/rel084/run.py       # 0.8.4: claude-security pinned in MOADIX's marketplace (git-subdir, sha 3de591b), installed version from installed_plugins.json, tested versions only, no SARIF no pass
/usr/bin/python3 tests/rel090/run.py       # 0.9.0: Amendment 5 part 1: AUTO-CLOSE countersigned by the next code, CARRY-SETTLED, AUTO-COLLAPSE, the weakening check, pytm by size (MF-30)
/usr/bin/python3 tests/rel091/run.py       # 0.9.1: Amendment 5 part 1: policies (fix-all, no-skipping, risk appetite), the decision inbox, DECIDE, AUTO-REOPEN and R6, POLICY-ACCEPT
/usr/bin/python3 tests/rel092/run.py       # 0.9.2: the fix lane (Amendment 4 proposal 8): lane writes, Fix-Lane trailer and limits, fails-then-passes proof, FIX-LANE, lane reviewers, MF-43, MF-75
/usr/bin/python3 tests/rel093/run.py       # 0.9.3: critic convergence: a frozen-text MAJOR capped at MINOR unless security, privacy or tenant; one malformed finding dropped, not the run (MF-79)
/usr/bin/python3 tests/rel094/run.py       # 0.9.4: pins: the vulnerability database age limit, the stale-pin preflight (MF-81), the pin helper and its proposal check
/usr/bin/python3 tests/rel095/run.py       # 0.9.5: the preflight before the critic and request-review (SI-4, MF-41): contract lints, static traceability from phase 7, proposal lints; SEC-IDs in the coverage map (Amendment 4 proposal 9, MF-73)
/usr/bin/python3 tests/rel096/run.py       # 0.9.6: tests/run-all.sh (Amendment 4 proposal 13): every suite in the plan, one summary line, stop at the first failing suite, preconditions in one line
/usr/bin/python3 tests/rel097/run.py       # 0.9.7: scanner accuracy: Trivy and OSV joined (the higher rating), OSV asked by source package, unmatched packages fail, root compose builds and build.target, unfixed Unknown (MF-76, 77, 67, 70, 68)
/usr/bin/python3 tests/rel098/run.py       # 0.9.8: small gate defects: ASVS on accepted-risk rows, check_lld SEC-ID scope, dotenvx files in 6b, phase 7 paths, request-review's argument, Schemathesis memory, PARK without setup, the OS branch from the pinned image (MF-29, 31, 34, 35, 37, 61, 72; GF-1, GF-2)
/usr/bin/python3 tests/rel099/run.py       # 0.9.9: tests on the shipped images and the gate's test runner: tests.runner and tests.services build:, the images named and WARNed, /moadix:run-tests (MF-69, MF-45, MF-38, MF-39, MF-40)
/usr/bin/python3 tests/rel0910/run.py      # 0.9.10: fix before escalating and AUTO-REOPEN (row 18): fix attempts on inbox items, the agent's reopen request and its rules, R6's budget, phase 4's threat-model comparison (Amendment 5 3.1, 3.2, 3.2.1; R6, R7)
/usr/bin/python3 tests/rel0911/run.py      # 0.9.11: the XS size class and the hotfix lane (row 10, release 1 of 4): XS claims checked on the diff and RECLASSIFY, HOTFIX <id> <code> with phases HF, 11 and 12 and check-hotfix (Amendment 4 sections 1, 2)
/usr/bin/python3 tests/rel0912/run.py      # 0.9.12: a hotfix pauses the active feature (ruling of 2026-12-05; branch hotfix/<id> from the last release, resume and merge, APPROVE 12 HF-<id>) and phase 13, Operate (row 10, release 2 of 4; Amendment 4 section 3)
/usr/bin/python3 tests/rel0913/run.py      # 0.9.13: the Claude Code version check (verified-versions list, the installer's corpus run, refusals on other versions) and the doctor (managed/doctor.sh, in STATUS) (row 10, release 3 of 4; Amendment 4 section 9)
/usr/bin/python3 tests/rel0914/run.py      # 0.9.14: SV18, the deep security audit (Cloudflare security-audit skill as three verifier roles; confirmed critical/high block; needs_validation triaged or waived) (row 10, release 4 of 4; Amendment 4 section 12)
/usr/bin/python3 tests/rel0915/run.py      # 0.9.15: small fixes MF-83 (test database data at the image's PGDATA), MF-84 (run-tests keeps JUnit and database logs), GF-3 (Lighthouse pages), GF-5 (empty storage state when the verifier signs up), GF-6 (inbox proposals checked when written), GF-7 (a command with other text refused out loud)
/usr/bin/python3 tests/rel0916/run.py      # 0.9.16: task-tracker's 10a findings MF-87 (Lighthouse by the gate), MF-88 (axe and the inventory), MF-89 (10a verdict headings), MF-90 (stamping captures), GF-11 (the preflight honours DECIDE rulings), GF-12 (STAMP, the operator's stamp on evidence)
/usr/bin/python3 tests/rel0917/run.py      # 0.9.17: GF-10, operator-free stack control (/moadix:stack, the dotenvx key from the Keychain, the side doors closed) and CLEAN (/moadix:clean: the agent's own files removed and own uncommitted edits restored, from the gate's write log)
/usr/bin/python3 tests/rel0918/run.py      # 0.9.18: GF-13, Claude Code's background update off in the managed policy; pin back to the newest verified version (managed/install.sh --pin-claude, managed/doctor.sh --pin); deliberate updates (managed/install.sh --update-claude runs the corpus on the new version)
/usr/bin/python3 tests/rel0100/run.py      # 0.10: operator load: at most one code a day outside the mandatory gates (codes per phase in STATUS, severity routing and auto-carry, critic run caps and scoped runs, waivers, risk appetite, batching and the Stop hook, REOPEN hold and restore, pins by digest, prompt-lint)
/usr/bin/python3 tests/rel0101/run.py      # 0.10.1: the pin proposal proposes only higher versions (no k6 downgrade); the rules a ledger line replays under
/usr/bin/python3 tests/upgrade/run.py      # every release: ledgers written by v0.9.18 and by the previous release replay to the same state on this gate (REOPEN, carries, waivers, DECIDE, AUTO-REOPEN), and a real drift still fails
/usr/bin/python3 tests/install/no_product_strings.py   # before a push: no overlay value or home path in new commits
/usr/bin/python3 tests/install/render.py   # policy rendering: marketplace allowlist
/usr/bin/python3 tests/install/dryrun.py   # install/uninstall dry run (Terminal; test keychain)
/usr/bin/python3 tests/corpus/run.py       # attack corpus (Terminal; scratch keychains only)
```

## Licence

MOADIX's own code is released under the [MIT licence](LICENSE). The skills under `skills/` and the template under `templates/` are third-party components under their own licences (MIT or Apache-2.0), which ship next to them. See [`THIRD-PARTY.md`](THIRD-PARTY.md) for each component's source, commit, licence and attribution.

MOADIX isn't affiliated with or endorsed by Anthropic. "Claude" and "Claude Code" are trademarks of Anthropic PBC.
