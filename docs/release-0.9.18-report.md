# MOADIX 0.9.18: Claude Code's auto-updates no longer block operator commands (GF-13)

**Finding (operator, 2026-12-12, at 0.9.17).** Claude Code updated itself four times in a week: 2.1.337, 2.1.339, 2.1.341, 2.1.346. Since 0.9.13 the gate records operator commands only on a Claude Code version its full corpus has passed on. So each update blocked every operator command until a 75-minute `managed/install.sh` run. Right after 0.9.17 was installed (2.1.341 verified), the doctor showed 2.1.346, unverified.

Built on branch `release-0.9.18` from master, test-first. `tests/rel0918` was written before the fix and committed red (c4c433e): 34 of 38 checks failed on 0.9.17. The 4 that passed are controls:

- the policy does not set `DISABLE_UPDATES`;
- the installer's quit changes nothing;
- a policy that turns auto-update off passes the policy check;
- an unknown version keeps its "could not tell" wording.

The `pin` group counts as one check until `gate/ccpin.py` exists; it has 15 now.

## What Claude Code's documentation says

All of it is from https://code.claude.com/docs/en/setup unless another page is named.

- **Turning auto-update off** ("Disable auto-updates"): "Set `DISABLE_AUTOUPDATER` to `"1"` in the `env` key of your `settings.json` file."
  - The same section adds: "`DISABLE_AUTOUPDATER` only stops the background check; `claude update` and `claude install` still work. To block all update paths, including manual updates, set `DISABLE_UPDATES` instead."
  - https://code.claude.com/docs/en/plugins/org ("Turn updates off for the whole fleet") shows the variable in the **managed** `env` block: "The same variable also stops Claude Code's own updates."
  - Managed settings outrank every other level (https://code.claude.com/docs/en/settings, "Settings precedence"), so a user's settings cannot turn the update back on.
- **The check** ("Disable auto-updates"): `claude doctor` shows `Auto-updates` as `disabled (set by env: DISABLE_AUTOUPDATER)`.
- **Installing one version** ("Install a specific version"): "The native installer accepts either a specific version number or a release channel (`latest` or `stable`)":
  - `curl -fsSL https://claude.ai/install.sh | bash -s 2.1.89`;
  - "`claude --version` ... prints the exact version you passed";
  - npm: `npm install -g @anthropic-ai/claude-code@<version>` ("Do NOT use `sudo npm install -g`");
  - Homebrew's casks "track" a release channel (`claude-code` stable, `claude-code@latest` latest), so a cask cannot be pinned to one version.
- **What MOADIX does not use:**
  - `requiredMinimumVersion`/`requiredMaximumVersion` (managed only) make Claude Code refuse to start outside a range, which is worse than the gate's refusal.
  - `minimumVersion` only constrains updates.
  - `autoUpdatesChannel` picks a channel but still updates.

## What was decided while building

1. **`DISABLE_AUTOUPDATER`, not `DISABLE_UPDATES`.** The deliberate update and the pin both need `claude install` and the native installer to keep working. `DISABLE_UPDATES` would block them for the installer too, because a managed `env` value applies to every Claude Code process.
2. **The pin uses the documented installer, not a symlink.**
   - A native install keeps old versions in `~/.local/share/claude/versions/`, and pointing `~/.local/bin/claude` at one would be faster. That layout is not documented, though.
   - `gate/ccpin.py` runs `curl -fsSL https://claude.ai/install.sh | bash -s <version>`, or npm's command for an npm install, and then asks the new `claude --version`.
   - A pin that lands on any other version fails and names what it landed on.
   - How Claude Code was installed is read from where `claude` really is: `.../claude/versions/<v>` is native, `node_modules/@anthropic-ai/claude-code` is npm, Caskroom/Cellar is Homebrew. Homebrew and unknown installs are refused with the reason and the docs' address.
3. **The newest verified version is the highest by number** (2.1.341 over 2.1.99), not the one added last.
4. **The installer offers the pin first.** On an unverified version that nobody chose (there is no `--update-claude`), with a verified version to go back to, step 1 asks:
   - `p`, the default: pin back;
   - `v`: verify this version with the corpus, as before;
   - `q`: quit, changing nothing.

   `--pin-claude` answers `p`. With no verified version yet (a first install), the corpus runs as before.
5. **`--update-claude [version]`** installs `latest`, or the version given, in a new step 1a, before anything else. The corpus then runs on it in step 1b. A failing corpus offers the pin back (`[Y/n]`; yes with `--pin-claude`) and still fails the install. Saying no names `managed/install.sh --pin-claude` as the way back.
6. **The doctor makes one change, and only when asked.** It still changes nothing by default.
   - On an unverified version with a verified one to go back to, it asks to pin on a terminal (`[y/N]`); `--pin` pins without asking.
   - With no terminal it prints the command.
   - The managed-settings check now fails when the policy does not set `DISABLE_AUTOUPDATER=1`. That makes the check on this Mac fail until the reinstall (INSTALL step 4).
7. **`tests/run-all.sh` exports `DISABLE_AUTOUPDATER=1`.** The corpus starts real `claude -p` sessions. Before 0.9.18's policy those could update Claude Code during the very run meant to verify the version. `install.sh` sets the same variable for the corpus it runs.
8. **Dry-run switches.** `MOADIX_TEST_CLAUDE_INSTALLER` (a stand-in installer) and `MOADIX_TEST_STOP_AFTER_STEP1` act only with `--dry-run`. With no stand-in, a dry run never changes Claude Code.

## The fixes

- `managed/managed-settings.json`: env `DISABLE_AUTOUPDATER: "1"`.
- `gate/ccpin.py` (new): `newest`, `plan`, `install`, and the install-method detection.
- `gate/ccversion.py`:
  - `newest()`;
  - the refusal names the newest verified version, `managed/doctor.sh` (and `--pin`), and `managed/install.sh --update-claude <version>`;
  - STATUS names the newest verified version.
- `gate/doctor.py` and `managed/doctor.sh`: the auto-update check in managed settings, `offer_pin`, `--pin`.
- `managed/install.sh`:
  - `--update-claude [version]` (step 1a) and `--pin-claude`;
  - the pin-verify-quit choice;
  - the pin offered when the corpus fails;
  - the corpus time is now given as about 75 minutes (it was 30).
- `tests/run-all.sh`: `DISABLE_AUTOUPDATER=1`, and the new suite.
- `tests/rel0913`: its two doctor policy fixtures set `DISABLE_AUTOUPDATER`. They test other rules, and without it they would fail on the new one.

## Tests

**`tests/rel0918`, new, 60 checks, all passing:**

- **policy (3):** the template sets it, does not set `DISABLE_UPDATES`, and the rendered policy keeps it.
- **newest (4):** the highest by number, none, and the `ccpin.py newest` command line.
- **pin (15):**
  - install-method detection;
  - the documented commands;
  - Homebrew, unknown installs and a bad target refused;
  - an install checked against the new `--version`, using a fake native layout whose installer re-points the link;
  - the command-line interface.
- **gate (5):** the refusal, an unknown version, PARK, and STATUS.
- **doctor (10):**
  - the policy check;
  - pin on yes, nothing on no, `--pin`, and no terminal;
  - nothing offered on a verified version or with no version to go back to;
  - a failed pin;
  - `doctor.sh`.
- **install (15):** `install.sh --dry-run`, stopped after step 1, with a fake `claude` and a fake installer:
  - `--pin-claude`;
  - `p`, Enter, `q` and `v`;
  - a verified version;
  - `--update-claude` and `--update-claude 2.1.348`;
  - a failing corpus answered yes and no;
  - a first install;
  - the dry-run-only switches.
- **runall (2), docs (6).**

**Regression.** `tests/run-all.sh --fixtures --keep-going` on the final tree, before the commit: `run-all: 45 suites, 45 passed, 0 failed, 0 not run; 3150 checks; 1860 s`.

**Terminal-only.**

1. `/bin/bash tests/run-all.sh` (INSTALL step 2). It includes `tests/install/render.py` and `tests/install/dryrun.py`, which are not run in the agent's session. The dry-run suite follows its existing paths: there is no verified version to go back to on its first install, and the list it writes names the Terminal's own version.
2. The real pin (INSTALL step 0, by hand this once) and the real reinstall (step 4).
3. `managed/doctor.sh` and `claude doctor` (step 6).

The real native installer is never run by the suites; it downloads from claude.ai.

## Limits

- **Homebrew installs cannot be pinned.** The docs give no per-version cask. The reply names the native install.
- **A Claude Code session started before 0.9.18's policy is installed can still update.** INSTALL step 0 covers the window, with `export DISABLE_AUTOUPDATER=1` in the Terminal used for steps 1 to 4.
- **Unconfirmed in the docs read:** whether a managed `env` value overrides a shell export of the same variable (the env-vars table was not readable). Nobody exports `DISABLE_AUTOUPDATER=0`, and INSTALL step 6's `claude doctor` line shows what is in effect.
- **The verified list is still per Claude Code version.** A deliberate update still costs one corpus run (about 75 minutes). Now it happens only when the operator chooses it.
