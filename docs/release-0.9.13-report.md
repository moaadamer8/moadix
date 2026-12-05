# 0.9.13: the Claude Code version check and the doctor (row 10, release 3 of 4)

**Source.** `docs/ROUND-0.9-PLAN.md` row 10, the third of the four releases the operator ruled on 2026-12-05. It covers two rows of Amendment 4 section 9 ("Hardening"):

- **Tied to Claude Code internals.** "The gate holds a list of Claude Code versions on which the full corpus has passed. On any other version, operator commands are not recorded and the reply says why; re-running the installer runs the corpus and adds the version."
- **Hard to adopt.** "`managed/doctor.sh` checks checker signature, Keychain items, managed settings, plugin version and Claude Code version, and prints one line per check; its result is shown in `STATUS`. Linux install tested in CI."

**Status before.**

- The installer checked only a minimum Claude Code version (2.1.295).
- The gate did not know which Claude Code ran it.
- No doctor existed.
- The install-record named neither the plugin version nor the checker's CDHash.

## What was decided while building

1. **Where the list lives.** `<MOADIX_HOME>/verified-versions.json`, root-owned, beside the gate. An update replaces `gate/` but keeps the list. Only the installer writes it: each entry has a version, a date and the corpus's last line.
2. **The installer runs the corpus before changing anything.** Step 1b runs `tests/run-all.sh` with every suite, not `--fixtures`. It runs when the running Claude Code version is not in the list, before the checker is built or anything is installed. A failure stops the install with nothing changed. A pass requires exit 0 and a last line with `0 failed, 0 not run`. Step 3 adds the version.
   - The first install of 0.9.13 has no list yet, so it runs the corpus once even if step 2 of the INSTALL section just ran it. Later updates on a verified version do not.
3. **Which Claude Code runs the hook.** The gate walks the hook's ancestor processes (`ps`, at most 12 levels) and recognises three layouts:
   - a native install, `.../claude/versions/<version>`, whose file name is the version;
   - a `claude` binary, which it asks for `--version`;
   - an npm install, node running `@anthropic-ai/claude-code/cli.js`, whose `package.json` gives the version.

   When none is found, the version is unknown, and an unknown version is not verified. The doctor, run in Terminal outside Claude Code, asks `claude` on PATH instead.
4. **What is refused.** Every recorded command: INIT, APPROVE, WAIVE, FEATURE, HOTFIX, DECIDE, PARK and the rest. Each is refused with the reason, and its code is spent like any other refused command.
   - STATUS and REVIEW answer, and STATUS names the version and whether it is verified.
   - A home with no list (the test homes under `tests/`) does not check, so the fixture suites are unchanged.
5. **The installer proves the gate sees the version.** In step 6 a real `claude -p "STATUS"` runs in the canary product. The gate writes what it saw to `.sdlc/cache/claude-code.json`. The installer fails unless that names this Claude Code version as verified. So a detection that does not work on this Mac fails the install, rather than leaving every operator command refused.
6. **The doctor.** `gate/doctor.py` runs five checks and prints one line each, then a summary:
   - **checker signature:** `codesign --verify --strict`, and the CDHash the installer recorded;
   - **Keychain items:** `moadix-checker state`;
   - **managed settings:** the policy exists, is root-owned and writable by no one else, sets `MOADIX_PIN` (equal to the session's when it has one), and runs this home's hooks;
   - **plugin version:** Claude Code's installed `moadix@moadix` against the install-record's version;
   - **Claude Code version:** the version is in the verified list.

   `managed/doctor.sh` runs the installed gate's doctor. STATUS shows its result in an installed MOADIX, meaning a home with an install-record; test homes have none.
7. **Linux.** Amendment 4 asks for a Linux install tested in CI. There is no CI in this round (ruling 4 of 2026-12-05, row 13: run-all.sh with no CI), and the installer is macOS-only (Keychain, codesign, `/Library`). This is left for the Linux port; see Limits.

## The fixes

1. **The version check.**
   - `gate/ccversion.py` is new: the list, finding the running version, the refusal text and the STATUS line.
   - `gate/opcmd.py` refuses every recorded command on an unverified or unknown version. STATUS shows the version, shows the doctor, and writes `.sdlc/cache/claude-code.json`.
2. **The installer** (`managed/install.sh`).
   - It runs the corpus (step 1b) and writes the list (step 3).
   - The install-record gains `version=` and `checker_cdhash=`.
   - The step 6 canary reads back the version the gate saw.
   - A dry run writes no list unless `MOADIX_TEST_CORPUS` names a stand-in corpus.
   - `managed/verified_versions.py` (new) is the installer's `has` and `add` helper.
3. **The doctor:** `gate/doctor.py` and `managed/doctor.sh`, both new.

## Tests

**`tests/rel0913`, new, 47 checks, all passing.**

- **detect (6):** native, binary, npm, none, the depth limit, a binary that does not answer.
- **list (6):** no list, an unreadable list, the helper's add and has, adding again, a malformed version, a verified version.
- **gate (11):**
  - INIT is refused on an unverified version, then recorded on a verified one.
  - PARK, APPROVE and FEATURE are refused, and nothing is written to the ledger.
  - STATUS answers, says the version is not verified, and leaves `claude-code.json`. REVIEW answers.
  - An unknown version is refused.
  - STATUS on a verified version says so.
  - With no list, nothing is checked.
- **doctor (10):**
  - A sound install gives five OK lines and the summary.
  - Each failure is named on its own: CDHash, Keychain, policy owner, pin, Claude Code version, plugin version, hooks.
  - STATUS shows no doctor in a test home, and shows its result in a home with an install-record.
- **install (8):** the order of steps 1b, 3 and 6 in the installer, the install-record fields, the dry-run rule, `doctor.sh`, the helper, and the dry-run suite's new checks.
- **docs (6).**

**Changed.** `tests/install/dryrun.py` (Terminal-only) has six new checks:

- the install-record names the version and the checker's CDHash;
- a failing stand-in corpus stops the update and writes no list;
- a passing one writes it;
- a command from outside Claude Code is then refused ("could not tell");
- STATUS answers;
- the doctor prints its lines.

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree, run in this session before the commit, gave `run-all: 40 suites, 40 passed, 0 failed, 0 not run; 2715 checks; 1642 s`.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (step 2 of the INSTALL section), which includes the dry-run install suite with its six new checks.
2. The real install. Step 1b runs the corpus on this Mac's Claude Code version (the first time, since there is no list yet). Step 6's `claude -p "STATUS"` must show that the gate sees the version through the real process tree. That walk (`ps`) cannot run inside the agent's sandbox, so only the installer and the operator's own sessions prove it.
3. `managed/doctor.sh` after the refresh (INSTALL step 7): five OK lines.

## Limits and what is left

- **Linux is not covered.** Amendment 4 asks for a Linux install tested in CI. The installer and the checker are macOS-only (Keychain, codesign, `/Library/Application Support`), and round 0.9 has no CI. This waits for a Linux port.
- **The list is by Claude Code version only.** A new MOADIX release on an already verified Claude Code version does not rerun the corpus through the installer. Step 2 of each release's INSTALL section is that run.
- **Detection depends on the process tree.** Only the three layouts above are recognised. Any other layout (a wrapper script named something else, an unusual install path) is unknown. Step 6 of the installer then fails the install instead of leaving MOADIX refusing every command, and the reply names what the walk found.
- **The doctor's plugin check** compares Claude Code's `installed_plugins.json` record with the install-record. It does not check that the session has reloaded the plugin (`/reload-plugins`).
- **Next in row 10:** SV18 (Amendment 4 section 12).
