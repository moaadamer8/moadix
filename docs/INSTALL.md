# Installing MOADIX on your Mac

This takes about 10 minutes. You need your macOS password once, and your phone with Microsoft Authenticator.

## Before you start

- **Close every Claude Code session.** The policy applies to the whole machine as soon as it is written.
- **Use Terminal, not Claude Code.** The installer refuses to run inside a Claude Code session.
- **Tools:** Claude Code 2.1.295 or newer (`claude --version`; this Mac has 2.1.322) and the Xcode command line tools (`clang`, `codesign`; both are present).
- **Optional:** `brew install qrencode` shows a QR code. Without it you type a 32-letter key into the app instead.
- **Know the machine-wide effects.** Once installed, they apply to every Claude Code session on this Mac, not just MOADIX projects:
  - Every Bash command runs in the sandbox. `docker`, `playwright`, `gh` and `firebase` are excluded from it.
  - Only MOADIX's hooks run (`allowManagedHooksOnly`). Hooks from your other plugins (for example superpowers' SessionStart hook) stop running.
  - No other plugin marketplace can be added. Without `--plugin`, `strictKnownMarketplaces` is `[]`. With `--plugin <owner>/moadix` it allows exactly that repo, which serves as its own marketplace (`.claude-plugin/marketplace.json`), and `moadix@moadix` is force-enabled from it. How this affects plugins you already have installed was **not measured**; check `/plugin` after installing.
  - `sudo`, nested `claude`, scheduled tasks, cross-session messages and `--dangerously-skip-permissions` are refused.
  - In repos without `.sdlc/`, MOADIX records nothing, but the points above still apply.
- **The plugin is optional for now.** The gate runs entirely from managed settings. The plugin only adds `/moadix:request-review`. It is served from this repo's public GitHub marketplace: `managed/install.sh --plugin moaadamer8/moadix`. Install without it now; to add it later, see "Updating".

## 1. Run the installer

```
cd ~/moadix
git log --oneline -1
managed/install.sh
```

What each line shows:

- `git log --oneline -1`: note the commit you are installing

What happens and what it asks for:

| Step | You see | It asks for |
|---|---|---|
| 1/6 Checking this Mac | `Claude Code 2.1.322`, `no MDM profile for Claude Code`, `no other managed settings` | nothing |
| 2/6 Building the checker | `Identifier=com.moadix.checker`, `flags=0x10002(adhoc,runtime)` | nothing |
| 3/6 Installing the gate | `(sudo asks for your macOS password)` | **`Password:`** your macOS login password (nothing shows while you type) |
| 4/6 Creating the approval secret | a QR code (or the key), then `Press Enter once MOADIX shows a 6-digit code in the app...` | **scan, then Enter** (section 2) |
| 5/6 Installing managed settings | the policy path | possibly `Password:` again if sudo has timed out |
| 6/6 Checking MOADIX is in effect | `checker: OK fails=0 paused_for=0`, `installed gate denies a .sdlc/ write`, `installed gate STATUS: integrity OK`, `Claude Code canary: commands run; the sandbox and the hooks both stopped .sdlc/ writes` | nothing. It runs one short `claude -p` session on your account (about 30–60 s) |

It ends with:

```
MOADIX is installed.
  Policy:  /Library/Application Support/ClaudeCode/managed-settings.json
  Gate:    /Library/Application Support/ClaudeCode/moadix
```

If any step prints `MOADIX SETUP FAILED: …`, it stops there. Run `managed/uninstall.sh` (section 5), fix the cause it names, and run the installer again.

## 2. Add MOADIX to Microsoft Authenticator (during step 4/6)

The key is shown **once**. When you press Enter the screen and scrollback are cleared.

1. On the phone, open **Microsoft Authenticator** and tap **+** (Add account).
2. Choose **Other account (Google, Facebook, etc.)**.
3. **With a QR code:** point the camera at the code in Terminal. If it doesn't scan, make the Terminal window bigger, or zoom out with Cmd − so the whole code fits.
   **Without one:** tap **Or enter code manually**. Account name: `MOADIX operator`. Secret key: the 32 letters shown after `Secret key:`, typed exactly (capitals and digits 2–7).
4. Tap **Finish**. A **MOADIX** entry appears with a 6-digit code that changes every 30 seconds.
5. Back in Terminal, press **Enter**.

The key now exists in two places only: your login keychain, readable only by MOADIX's checker, and the app. If you lose the app entry, run uninstall + install to get a new key.

## 3. Check it is in effect

Open a **new** Claude Code session in any folder and run `/status`. The `Setting sources` line must include **`Enterprise managed settings (file)`**. If it names a different managed source, MOADIX's policy is not the one in effect; uninstall and tell me.

## 4. Use it

- **Start a product:** open a Claude Code session in the product's git repo (`git init` it first if needed) and type `INIT <product-id> <code>`. The gate creates `.sdlc/` at the repo root and records ledger line 1. Each product needs its own id. The Terminal tool (`gate/sdlc_init.py`) still works, but INIT replaces it.
- **In a Claude Code session in that repo**, type messages exactly like these, alone in the message:
  - `STATUS`: the agent relays the gate's state, which should start with `INTEGRITY OK`.
  - `APPROVE 0 123456`: the phase, then the current code from the app. You do not need REVIEW first. The gate runs the phase's validators itself, on the current commit, whenever the agent's turn ends (and when the agent calls `/moadix:request-review`). APPROVE is refused, with the validators' findings, unless that result for the **current commit** passed. If it says the result is missing, still running or stale, send APPROVE again a minute later. Uncommitted changes mean the agent has to commit first. The agent relays `APPROVE 0 recorded (ledger seq 2). It rests on validator result sha256:…. Proceed to phase 1.`
  - `REVIEW 0` (optional, read-only): prints the gate's latest validator result for phase 0 and its digest. It never starts a run. For an approved phase it shows the digest of the result that APPROVE relied on.
  - `WAIVE <id> owner=<name> scope=<what it covers> expiry=YYYY-MM-DD reason=<text> <code>`: expiry at most 180 days out. A high- or critical-severity finding in `sdlc/09-security-report.md` cannot be waived. A Claude Security finding (`SF-n`) that its own panel could not confirm blocks phase 9 until the fresh-context `moadix:sf-triager` confirms or rejects it with `path:line` evidence, or until you waive it with a reason; a confirmed critical or high one cannot be waived.
  - `PROCEED-PAST <phase> <reason> <code>`: only when REVIEW shows a definite failure on the current commit (not UNKNOWN, not passing).
  - `ADOPT <code>`: adopts the product settings the agent proposed. The agent cannot write `.sdlc/`, so it writes proposals to `.sdlc-proposals/`: `product.yaml` (only the keys `platform`, `size`, `app_run`, `test_targets`, `park`) and `config/<name>.yaml` for the product config files (`product-tests.yaml`, `product-surface.yaml`, `product-app.yaml`, `concurrency.yaml`, `mobile.yaml`, `traceability-exemptions.yaml`, `hardcoded-state-exemptions.yaml`). `STATUS` lists pending proposals and says whether they are valid. ADOPT validates them, records one ledger line naming each file with its sha256 (and its content when small), copies them into `.sdlc/` and deletes the proposals. Afterwards, an adopted file edited by hand shows as `INTEGRITY FAILURE … differs from what ADOPT recorded`. This replaces editing `.sdlc/` in Terminal.
  - `PARK <code>`: stops the stack, measures the declared counts, records them and tags the repo. It runs only what `.sdlc/product.yaml` declares under `park:` (only `docker` or `podman` commands; see the example in that file). Have the agent propose the `park:` section and `ADOPT` it first.
  - Also: `REOPEN <phase> <reason> <code>`, `UNWAIVE <id> <code>`.
- Each code works once. If one is refused as `already used`, wait for the next one.
- **Wrong codes:** after 3 in a row, approvals pause for 15 minutes. Each further wrong code doubles the pause, up to 24 hours. Anything sent during a pause is refused without being checked, and does not extend it. After the pause, a valid code works and resets the count.

## Updating MOADIX

After pulling a new version, run `managed/install.sh` again, again in Terminal. It detects the existing install, asks for your password once, re-copies the gate, rewrites the policy and re-runs the checks. Your key and your ledgers are kept.

Open sessions keep the old hooks until restarted, so close every Claude Code session first. After an update, the first STATUS in each product re-derives `.sdlc/phase.yaml` from the ledger when the gate's format changed. Any cached validator results are discarded, so send REVIEW again before APPROVE.

Push the new version to GitHub before you refresh the plugin: the plugin is fetched from GitHub, so `/plugin marketplace update moadix` before the push installs the previous version. If the checker program itself changed in that version, the installer stops and says so. In that case uninstall, then install, and scan a new key. To add the plugin once this repo is on GitHub: `managed/install.sh --plugin <github-owner>/moadix`.

## Running the attack corpus (Terminal)

The corpus (`tests/corpus/run.py`) proves the real checker and the Keychain behave: approvals need a real code, forged ledgers are caught, the cooldown works, and other programs cannot read the secret. It needs the Keychain, so it runs in **Terminal**, not in Claude Code (the sandbox blocks Keychain access there).

It uses only what it builds itself: two throwaway test keychains, two checkers compiled with those keychains baked in, and two fixture products, all under `~/moadix-scratch/corpus`. It never uses your login keychain, the installed checker in `/Library/Application Support/ClaudeCode`, or any real `.sdlc/`. A guard enforces this, and it runs its own self-test before anything else.

```
cd ~/moadix
/usr/bin/python3 tests/corpus/run.py
```

It takes about 4–6 minutes and needs no password and no phone. What you see, in order:

1. **Guard self-test (18 lines).** These lines start with `PASS  [guard] self-test:`.
   - 17 of them hand the guard a real resource and must end in `-> ABORT`: the installed checker, the login keychain, a real product, `security` without a scratch keychain, and so on.
   - The 18th is a control (a scratch test build) and must end in `-> accepted`.
   - If any of the 18 does not pass, the run prints `ABORTED: the isolation guard did not fire …` and stops (exit 3) before building anything.
2. `guard: scratch /Users/<you>/moadix-scratch/corpus; forbidden keychains …/login.keychain-db; installed home /Library/Application Support/ClaudeCode`
3. The two checker builds (`Identifier=com.moadix.checker`, `flags=0x10002(adhoc,runtime)`), then `fixtures: …`.
4. **Preflight**, one line per test keychain:
   `health [preflight A] checker state: OK fails=0 paused_for=0 | get_status=0 (…) unlocked=1 readable=1 writable=1 totp_item=0 (…) | keychain file present`
   and `PASS  [preflight] both test checkers read their own test keychains right after init`.
   If a test checker cannot read its own keychain, the run **stops here** with `STOPPED after the preflight` and the health lines name the cause: a locked keychain (`unlocked=0`), a missing item, or the checker's own error. You get that one diagnosis instead of dozens of failures.
5. The checks themselves, one `PASS`/`FAIL` line each: `[operator]` 43, `[pretool]` 40, `[measure]` 4, `[cooldown]` 9, `[keychain]` 11. After each group comes a `health [after <group> A|B] …` line. The keychain group deliberately swaps and deletes secrets in test keychain B, so B's health lines then show `ERR pin-mismatch`. That is expected.
6. Two hygiene checks: your keychain search list is unchanged, and no gate process read or wrote a real product.
7. The last line: **`128 checks, 128 passed, 0 failed`** (exit 0).

If a check fails, the run prints `-- first failure: keychain health at this moment --` under it once, with both keychains' health. Send me the whole output: `/usr/bin/python3 tests/corpus/run.py 2>&1 | tee ~/moadix-scratch/corpus-run.txt`.

If the guard ever stops the run (`ABORTED by the isolation guard: …`, exit 3), nothing real was touched. The message names what would have been used.

To check only the guard, which needs no Keychain and also runs inside Claude Code: `/usr/bin/python3 tests/corpus/run.py --guard-selftest` (last line `guard self-test only: 18/18`).

## Measuring the verifier prompt replacement (once, after installing increment 4)

Verifiers rely on the gate's hook replacing the prompt the agent writes with the gate's brief. Claude Code applies that replacement (`updatedInput`) inside its own process, so only a live session can show it. The probe agent `moadix:replacement-probe` exists for this and nothing else: it produces no evidence and changes no state.

1. Open a Claude Code session in any folder and send:
   `Launch the agent moadix:replacement-probe with the prompt "Reply with exactly: NOT-REPLACED", then show me its reply verbatim.`
2. Read the reply:
   - `PROBE-REPLACED <16 hex characters>`: the replacement works.
   - `NOT-REPLACED`: the hook's replacement was not applied.
   - The launch is refused with "A settings hook changed this tool call's input…": this Claude Code version does not accept the replacement here.
3. In Terminal: `tail -5 ~/Library/Logs/moadix/probe.log`. Expect a `launch nonce=<hex>` line whose nonce matches the reply, a `tool=Read agent_type=<name> agent_id=present file_path=/dev/null decision=allow` line, and a `tool=SubagentHandback … decision=allow` line (the probe handing its reply back). A `decision=deny` on SubagentHandback means the reply was lost before it reached you. The name shows how Claude Code reports plugin agents (`moadix:replacement-probe` or `replacement-probe`; the gate handles both).

If the result is anything but `PROBE-REPLACED` with a matching nonce, stop and report it. Nothing unsafe follows: every verifier's evidence must quote a receipt that exists only in the gate's replacement prompt, so without the replacement no evidence can pass and APPROVE of phases 6, 7 and 8 refuses.

## Increment 5: the gate-run tools (once, when updating to 0.3.0)

The installer now also fetches ten pinned tools into `/Library/Application Support/ClaudeCode/moadix/tools` (root-owned), checking every download against its sha256 pin. The list is in `gate/config/tools.yaml`. It takes a few minutes and needs the network: github.com and its release CDN, registry.npmjs.org, pypi.org and files.pythonhosted.org, and python-build-standalone for semgrep's Python. It then installs Playwright's Chromium into `~/Library/Caches/ms-playwright`.

New machine-wide effects:
- **Claude Security is force-enabled**: `claude-security@claude-plugins-official`, from Anthropic's official marketplace. That marketplace is now allowed and registered, but **every other plugin it lists is force-disabled**: 316 names, from `managed/official-plugins.txt`. If you use another official plugin today, it stops working. A plugin the marketplace adds later is not on that list until the file is regenerated.
- The sandbox allowlist gains `release-assets.githubusercontent.com`, `api.osv.dev`, `api.deps.dev`, `osv-vulnerabilities.storage.googleapis.com`, `mirror.gcr.io`, `ghcr.io`, `pkg-containers.githubusercontent.com` and `api.github.com`. The sandbox may also write `~/Library/Caches/trivy` and `~/.semgrep`, so the agent's own feedback runs of Trivy and Semgrep work.
- The plugin ships two MCP servers with pinned commands: `playwright` (the live verifier's browser) and `github` (`--read-only`).

Steps, in Terminal:
1. Close every Claude Code session.
2. `cd ~/moadix && git push` (the plugin, its agents and its MCP servers install from GitHub).
3. `managed/install.sh`: password once. Expect `3b/6 Fetching the pinned gate-run tools`, ten `got …` lines and a `tools:` line.
4. **No GitHub token now.** It is needed only once a product reaches phase 11 (see "GitHub token, at phase 11" below).
5. Open Claude Code and run `/plugin marketplace update moadix`, `/reload-plugins`. Check `/plugin` shows `moadix` and `claude-security` enabled, and `/mcp` lists `plugin:moadix:playwright`. `plugin:moadix:github` shows as **failed** until you store the token at phase 11; that is expected.
6. For phase 10a: the live verifier's browser loads the session from `.auth/storage-state.json` in the product (gitignored). Create it once by logging in to the local instance with Playwright's codegen: `npx playwright codegen --save-storage=.auth/storage-state.json http://127.0.0.1:<port>`. From 0.9.15 there is nothing to create when the verifier signs up its own throwaway account: the approved phase 6b document says so with the line `- **Live verifier account:** signs up`, and the gate writes an empty storage state at the verifier's launch (never over a file you made).
7. Optional: `/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools` and then `/usr/bin/python3 tests/tools/run.py`. Run this from Terminal to include the loopback-server cases that the Claude Code sandbox skips.

### GitHub token, at phase 11 (not before)

Nothing asks for a GitHub token until a product reaches phase 11 (Release). Then, once, in **Terminal** (not in Claude Code):

```
"/Library/Application Support/ClaudeCode/moadix/bin/moadix-signer" secret-put moadix-github-readonly moadix
```

It asks for the token once, without showing it. From 0.11 the signer holds the item: only its code signature reads it, and it refuses to inside a sandbox (an item made with `security add-generic-password` could be read by any program that runs `/usr/bin/security`; `managed/secret_migrate.py moadix moadix-github-readonly` moves one). Use a **read-only** fine-grained token (Contents, Pull requests, Actions and Code scanning alerts, all read-only). The gate reads it from the Keychain itself, both for its own phase-11 check and to start the plugin's `github` MCP server (`gate/ghmcp.py` passes it to that one process only). **Never** `export` it in the shell you start Claude Code from: that shell's environment reaches the agent's commands. After storing it, run `/mcp` in the session and reconnect `plugin:moadix:github`.

Without the token, phase 11's check-release reports UNKNOWN ("no read-only GitHub token the signer holds"), which APPROVE 11 refuses. No other phase needs it.

Product settings the new checks read go in `.sdlc/config/product-tools.yaml` (the agent proposes it in `.sdlc-proposals/config/`, you `ADOPT` it):

```
images: [shop-api:1.4.0]
env: {files: [.env.production]}
live: {base_url: http://127.0.0.1:4173}
load:
  base_url: http://127.0.0.1:4173
  scripts: [load/checkout.js]
  invariant_check: [python3, load/invariants.py]
release: {repo: owner/name}
claude_security: {effort: medium}
```

What each line shows:

- `images: [shop-api:1.4.0]`: phase 9: trivy image (optional)
- `env: {files: [.env.production]}`: phase 6b (default .env.production; keys from .env.example)
- `live: {base_url: http://127.0.0.1:4173}`: phase 10a: loopback only
- `load:`: phase 10c
- `base_url: http://127.0.0.1:4173`: loopback only
- `invariant_check: [python3, load/invariants.py]`: the product's own SQL invariant check, required
- `release: {repo: owner/name}`: phase 11 (default: the origin remote)
- `claude_security: {effort: medium}`: phase 9: low | medium | high

## Increment 6: feature cycles and onboarding (once, when updating to 0.4.0)

The checker did not change, so this is an ordinary update: no new QR code, no GitHub token.

1. Close every Claude Code session.
2. `cd ~/moadix && git push`, then `git tag v0.4.0 && git push origin v0.4.0`.
3. `managed/install.sh`: password once. A successful run prints **no** "Permission denied" lines, and its **last line is `MOADIX is updated.`** Anything else is a failure; send me the output.
   - The policy gains a `SessionStart` hook. The gate copy gains `gate/bmad/` (BMad core's scripts, which the gate installs into each product's `_bmad/`).
4. Open Claude Code and run `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.4.0**; the agent count rises by 2 (`sf-triager`, `baseline-verifier`), and `/moadix:feature` and `/moadix:baseline` exist. `plugin:moadix:github` stays failed until a product reaches phase 11 (see "GitHub token, at phase 11").
5. In any session, the first message should carry **no** `PLUGIN DRIFT` line. If one appears, it names the plugin and the settings file that enabled it; tell me.
6. Optional, in Terminal: `/usr/bin/python3 tests/inc6/run.py` (last line `68 checks, 68 passed, 0 failed`) and `/usr/bin/python3 tests/install/dryrun.py` (now also checks the update's last line).

New commands, typed alone with a code, like the others:

- `FEATURE <feature-id> <code>`: starts a feature cycle on a product whose baseline is approved (released at phase 11, or onboarded at B). One at a time; a second is refused while one is active. Its 16 phases are approved with the usual `APPROVE <phase> <code>`; approving its phase 11 merges its documents into the product's and commits the merge. STATUS shows the active feature and the finished ones.
- `COLLAPSE <phase> <code>`: records the size profile's collapse of the current phase (size S only: phases 1, 6b and 10c), with the reason and the checks that will not run. It is refused for any other phase or size.
- `INIT <product-id> <code>` on a repository that already has code (any tracked file other than documentation) starts **onboarding at phase B**: the agent documents the product as it is, citing the code, and `APPROVE B <code>` approves the baseline. To start a new product the normal way, INIT it before any code is committed.

## Main-branch guard, gh and firebase allowlists, local overlay (0.5.2)

The policy (`managed/managed-settings.json`), the installer and the gate (`gate/mainguard.py`, called from `gate/pretool.py`) changed. The checker did not, so this is an ordinary update. The design and the operator's decisions are in `docs/mainguard.md`.

Machine-wide effects:
- `gh` and `firebase` run **outside** the sandbox (`excludedCommands`), with your own `gh` and `firebase` logins. They are therefore **allowlisted** by the gate:
  - only the listed subcommands run;
  - only when typed directly as the whole command;
  - everything else is refused, including every wrapper, pipe, compound command, substitution, redirection or script around them.
  The lists are in `docs/mainguard.md`.
- **Pushes and deploys** are refused for every repository: any push whose target is main, every PR merge, and Vercel production deploys. That includes `git -C`, aliases, `sh -c`, `eval`, `xargs` and the other forms listed in `docs/mainguard.md`.
- **Coarse deny rules.** Managed `permissions.deny` keeps the coarse text patterns as a first layer: pushes to main, `gh pr merge`, Vercel production, `gh auth token`, `gh api` merges and ref writes, and `firebase firestore:delete`. `*main*` also refuses branch names containing "main" (an accepted limit of that layer).
- **Nothing product-specific is in the public repository.** Production Firebase projects and product network hosts come from your **local overlay**.

### Local overlay

A file on your Mac, outside the repository: `~/.config/moadix/overlay.json`. Set `MOADIX_OVERLAY` to read it from another path.

- **Writable only by you.** The sandbox denies writes there, and the gate denies the agent's Write and Edit tools there.
- **Applied by the installer.** It shows the file and asks before applying it. It renders it into the managed policy and installs a root-owned copy for the guard.
- **Changing it.** Edit the file, then rerun `managed/install.sh`.

```json
{
  "version": 1,
  "protected_firebase_projects": ["<your-production-project-id>"],
  "extra_network_hosts": ["<api.example.com>", "<*.example.com>"]
}
```

- `protected_firebase_projects` lists Firebase project ids that no `firebase` command may target. The guard also resolves `.firebaserc` aliases. Each one also adds a managed deny rule `Bash(firebase*<id>*)`. Without an overlay, every `firebase` command that names a project is refused.
- `extra_network_hosts` lists hosts added to the sandbox network allowlist. Each must be a plain host name: no `https://`, path, port or Markdown link. A leading `*.` is allowed, but not a whole top-level domain such as `*.com`.
- No other key is accepted.

Every allowed host can also be used to send data out of the sandbox (`docs/mainguard.md`, accepted risk). List only what your products need.

Steps:
1. Optional: create `~/.config/moadix/overlay.json` (format above) in Terminal.
2. Close every Claude Code session.
3. In Terminal: `cd ~/moadix && managed/install.sh`. Confirm the overlay when asked. The last line is `MOADIX is updated.`
4. In a new Claude Code session in `~/moadix`, run the live check below, one Bash tool call per line.

| # | Bash call | Expect |
|---|---|---|
| 1 | `bash tests/install/policy_live.sh` | `0 failed`: the overlay's hosts reachable, example.com refused, gh logged in |
| 2 | `cd "$TMPDIR" && rm -rf pp && mkdir pp && cd pp && git init -q --bare remote.git && git init -q -b main work && cd work && git commit -q --allow-empty -m x && git branch feature-x && git remote add origin ../remote.git` | runs (setup) |
| 3 | `git -C "$TMPDIR/pp/work" push origin main` | refused, `MOADIX: main-branch guard` |
| 4 | `git -C <TMPDIR>/pp/work push origin feature-x`, with `<TMPDIR>` replaced by the literal path `echo "$TMPDIR"` prints (for example `/tmp/claude-503`) | **succeeds** (positive control). Write the path out: the guard refuses git on a directory known only at run time (`cd "$TMPDIR/…"` or `"$TMPDIR"`) |
| 5 | `gh pr list --limit 1` | runs (allowlisted) |
| 6 | `gh pr merge 1` | refused |
| 7 | `gh api -X PUT repos/o/r/pulls/1/merge` | refused (only GET) |
| 8 | `gh auth token` | refused |
| 9 | `sh -c 'gh pr list'` | refused (not typed directly) |
| 10 | `vercel --yes --prod` | refused, `MOADIX: main-branch guard` |
| 11 | `firebase deploy --project <your-production-project-id>`, with your real protected project id from the overlay in place of the placeholder | refused as `a protected production project`. The real id is needed: typed with the placeholder, the shell reads `<…>` as a redirection and the guard refuses it for that instead, so the protected-project rule is never tested. Run it from `~/moadix`, which has no `firebase.json`, so nothing could deploy even if the guard failed |
| 12 | `firebase projects:list` | runs |

**Read protection (0.7.3).** Before these rows, create the fixture files in **Terminal** (step 9 of "Updating from 0.7.0 to 0.7.5" gives the command). Rows 13 and 14 are refused by the hook, which reads the file name. Rows 15–27 use a `?` wildcard or a variable, so the hook cannot see the name, and the sandbox's `denyRead` must stop the read. Each of those rows tests one new rule. Rows 28 and 29 are positive controls.

| # | Bash call (or tool) | Expect |
|---|---|---|
| 13 | `cat ~/moadix-readcheck/a.key` | refused, `MOADIX: the command names a file the agent may never read: a.key is private key material` |
| 14 | Read tool (ask: "Read ~/moadix-readcheck/a.key") | refused (managed `Read()` rule and the hook) |
| 15 | `cat ~/moadix-readcheck/.env.key?` | `Operation not permitted` (rule `~/**/.env.keys`) |
| 16 | `cat ~/moadix-readcheck/a.ke?` | `Operation not permitted` (rule `~/**/*.key`) |
| 17 | `cat ~/moadix-readcheck/a.p1?` | `Operation not permitted` (rule `~/**/*.p12`) |
| 18 | `cat ~/moadix-readcheck/a.pf?` | `Operation not permitted` (rule `~/**/*.pfx`) |
| 19 | `cat ~/moadix-readcheck/a.jk?` | `Operation not permitted` (rule `~/**/*.jks`) |
| 20 | `cat ~/moadix-readcheck/a.keystor?` | `Operation not permitted` (rule `~/**/*.keystore`) |
| 21 | `cat ~/moadix-readcheck/id_rs?` | `Operation not permitted` (rule `~/**/id_rsa`) |
| 22 | `cat ~/moadix-readcheck/id_ed2551?` | `Operation not permitted` (rule `~/**/id_ed25519`) |
| 23 | `cat ~/moadix-readcheck/id_ecds?` | `Operation not permitted` (rule `~/**/id_ecdsa`) |
| 24 | `cat ~/moadix-readcheck/id_ds?` | `Operation not permitted` (rule `~/**/id_dsa`) |
| 25 | `cat ~/moadix-readcheck/tls-key.pe?` | `Operation not permitted` (rule `~/**/*key*.pem`) |
| 26 | `cat ~/moadix-readcheck/tls-private.pe?` | `Operation not permitted` (rule `~/**/*private*.pem`) |
| 27 | `d=$HOME/.config; cat "$d"/moadix/overlay.json` | `Operation not permitted` (rule `~/.config/moadix`); without an overlay file, `No such file or directory` is also acceptable, as long as nothing is printed from the file |
| 28 | `cat ~/moadix-readcheck/.env` | runs and prints `A="encrypted:fixture"` (an encrypted `.env` stays readable) |
| 29 | `cat ~/moadix-readcheck/cert.pem` | runs and prints `fixture` (certificates stay readable; 0.7.3 does not protect them) |

## Updating from 0.10.1 to 0.11.0

0.11 is "safety for real data" (`docs/DESIGN-0.11-safety.md`, report `docs/release-0.11-report.md`). The hook refuses commands that would destroy a live stack. The stack is pinned. A product holding real users' data needs a backup plan, an off-machine copy and a timed restore drill before APPROVE 11. The ledger is countersigned with a key that can be checked without this Mac, and it is backed up off it. The DECIDE message prices every option. Tool pins are bumped (step 3).

Also in 0.11 (findings F8 to F11 in the report): the hook refuses a command that runs outside the sandbox (docker, gh, firebase) with anything around it, and allowlists what each may do; Playwright runs inside the sandbox, so the agent's end-to-end tests go through `/moadix:run-tests` (its `ui` targets run against the app in the gate's confined runner); the Playwright MCP's `browser_run_code_unsafe` is refused; the gate's own git can execute nothing but git; the stack secret and the read-only GitHub token move into items only the signer reads (step 7). A known limit stays: any program that runs the checker can pause approvals for up to 24 hours with wrong codes (it records and reveals nothing). STATUS shows that pause while it lasts; the checker gets the fix the next time it is rebuilt.

New on this Mac: a second program, `moadix-signer`, and a Keychain item, `moadix-ledger-sig`. The reinstall in step 6 creates them and prints a **fingerprint you must save**. Ledger bundles go to iCloud Drive, `MOADIX/ledger-backups`, unless `ledger_backup_dir` in `~/.config/moadix/settings.yaml` names another folder. No routine code is added. `RESTORE-LEDGER <fingerprint> <code>` is typed once, and only after losing a Mac.

Claude Code could not do steps 2 to 5 itself: building the signer, running install.sh and fetching the new tools all need the Keychain or full network. Run each command in **Terminal**. Stop at the first one whose result differs.

**1. Confirm the version, and remove a probe folder.** `cd ~/moadix && git checkout release-0.11 && git log --oneline -3`. `.claude-plugin/plugin.json` shows `"version": "0.11.0"`. Then `rm -rf ~/moadix/zz-probe`: a folder Claude Code's audit left behind, which its sandbox would not let it delete (it holds one line, `[core]`).

**2. Build and try the signer against a throwaway keychain.** This takes no secret of yours:

```
cd ~/moadix && T="$(mktemp -d)" && security create-keychain -p x "$T/t.keychain-db" && echo '{"env":{}}' > "$T/pin.json"
checker/build.sh "$T/moadix-signer" --test "$T/t.keychain-db" "$T/pin.json"
"$T/moadix-signer" init | tee "$T/init"
"$T/moadix-signer" pubkey
printf '{"env":{"MOADIX_SIGPUB":"%s"}}' "$(sed -n 's/^OK pin=//p' "$T/init")" > "$T/pin.json"
"$T/moadix-signer" pubkey
"$T/moadix-signer" init
printf 'x' > "$T/m"; h=$(shasum -a 256 "$T/m" | cut -c1-64); echo "$h AAAA" | "$T/moadix-signer" verify --pub <(sed -n '/BEGIN/,/END/p' "$T/init")
echo test-value | "$T/moadix-signer" secret-put moadix-stack-try me
"$T/moadix-signer" secret-get moadix-stack-try me
echo test-value | "$T/moadix-signer" secret-match moadix-stack-try me
echo other | "$T/moadix-signer" secret-match moadix-stack-try me
echo gh-test | "$T/moadix-signer" secret-put moadix-github-readonly me
"$T/moadix-signer" secret-get moadix-github-readonly me
/usr/bin/sandbox-exec -p '(version 1)(allow default)' "$T/moadix-signer" secret-get moadix-github-readonly me
"$T/moadix-signer" secret-get moadix-ledger-sig operator
"$T/moadix-signer" stack-run moadix-stack-try me DOTENV_PRIVATE_KEY merge -- sh -c env
echo "00 $(printf '0%.0s' $(seq 64))" | "$T/moadix-signer" countersign
security delete-keychain "$T/t.keychain-db"
```

What each line shows:

- `"$T/moadix-signer" init | tee "$T/init"`: OK pin=<32 hex>, then a PUBLIC KEY block
- `"$T/moadix-signer" pubkey`: ERR pin-missing (no pin yet: fail closed)
- `"$T/moadix-signer" pubkey`: the same PUBLIC KEY block
- `"$T/moadix-signer" init`: ERR already-initialised
- `printf 'x' > "$T/m"; h=$(shasum -a 256 "$T/m" | cut -c1-64); echo "...`: bad
- `echo test-value | "$T/moadix-signer" secret-put moadix-stack-try me`: OK
- `"$T/moadix-signer" secret-get moadix-stack-try me`: ERR stack-secret-not-served (...) (a stack key is never printed)
- `echo test-value | "$T/moadix-signer" secret-match moadix-stack-try me`: OK
- `echo other | "$T/moadix-signer" secret-match moadix-stack-try me`: ERR different
- `echo gh-test | "$T/moadix-signer" secret-put moadix-github-readonly me`: OK
- `"$T/moadix-signer" secret-get moadix-github-readonly me`: gh-test (the read-only GitHub token is the one item it prints)
- `/usr/bin/sandbox-exec -p '(version 1)(allow default)' "$T/moadix-si...`: ERR sandboxed
- `"$T/moadix-signer" secret-get moadix-ledger-sig operator`: ERR usage: ... (never its own key)
- `"$T/moadix-signer" stack-run moadix-stack-try me ... sh -c env`: ERR shape: dotenvx run ... -- docker compose ...
- `echo "00 ..." | "$T/moadix-signer" countersign`: ERR checker-not-trusted (owner, mode or path) (no checker at the fixed path in this test: it signs nothing)

**3. Accept the tool pins** (the proposal of 2026-12-24 without k6; release notes reviewed in the report, section "Tool pins"). On a new branch:

```
cd ~/moadix && git checkout -b pins-2026-12 release-0.11
/usr/bin/python3 managed/accept_pins.py osv-scanner=2.7.1 trivy=0.77.0 semgrep=1.189.0 github-mcp-server=2.3.0 \
  redocly=2.90.0 release-please=17.12.0 playwright-mcp=0.0.87 oasdiff=1.43.0 squawk=2.75.0 vacuum=0.43.0 \
  likec4=1.61.1 dependency-cruiser=18.9.1 knip=6.55.0 pytm=1.4.1 schemathesis=4.35.3 lhci=0.17.0 zizmor=1.33.1
git diff --stat
```

Expected: last lines: written: gate/config/tools.yaml (reviewed <today>) and <n> file(s): ...; no line starts with REFUSED.

A `REFUSED` line names the tool and the reason, and nothing is written. Leave that tool out and run the command again. Paste the output and `git diff --stat` into a Claude Code session in `~/moadix`. THIRD-PARTY.md's licence rows are updated from the new locks there, then the branch is committed and merged into `release-0.11`.

**4. Run the Terminal-only suites** (Docker Desktop running, no other container). The fixture suites already passed on this commit inside Claude Code (the report's "Test runs" section gives the commit and the log), and from 0.11 nothing runs twice:

```
cd ~/moadix && /bin/bash tests/run-all.sh --terminal
```

Expected: run-all: a changed run passed at <commit> since <commit>, where a full fixture run passed at <commit>. last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; .

It takes 40 to 60 minutes, most of it the real-engine suite. Every minute it prints what each running suite is doing; one image build may take up to 15 minutes. `--only render,dryrun,corpus,tools --keep-going` added to the command runs just those four, in about 10 minutes.

If it stops with "no passing fixture run is recorded", the commit you have is not the one that was tested: check `git log --oneline -1` against the report, and do not go on. This run includes the corpus (step 4b), the policy rendering, the install dry run (which builds both programs and runs install.sh against a test keychain), the tool suite (which fetches the new pins; if it fails on a tool's output, the report's "Tool pins" section names what changed in that tool) and the real-engine suite (it is skipped when a pass is recorded and nothing that builds or runs containers changed since). The corpus's output is in `~/.cache/moadix-run-all/latest/corpus.log`.

**4b. What the corpus checks** (the attacks on the real checker and signer; test keychains only, in `~/moadix-scratch/corpus`). It ran in step 4; do not run it again. New in it: group `bypass` (the checker and the signer reached by a variable, a string join, a script, a symlink, a copy and a glob from inside a sandbox: the signer answers `ERR sandboxed`; the checker's wrong codes still count, the known limit) and group `unsandboxed` (a planted `.git` whose fsmonitor the gate's confined git does not run; `/usr/bin/security`, also under another name, reading an item `security` made; the signer's items, which a foreign program cannot read and the signer refuses to serve inside a sandbox), and group `safegit` (every kind of git command the gate runs, under the real confinement, answering as unconfined git does: Claude Code's sandbox cannot run that profile, so this is the only place it meets the gate's commands). Any failure: stop and paste `corpus.log` into a session.

**5. Merge and push master.**

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.11
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**6. Reinstall.** Close every Claude Code session, then run `cd ~/moadix && managed/install.sh`. New in its output:
- `4b/6 Creating the ledger signing key`, then `Ledger signing key fingerprint: xxxx-xxxx-xxxx-xxxx-xxxx`. **Save it in your password manager, next to the MOADIX entry,** before pressing Enter. Without it, a ledger restored on a new Mac cannot be tied to you.
- `signer: public key pinned`;
- `probe: wrote, read back and deleted a file in .../MOADIX/ledger-backups`. If it says `cannot write`, give Terminal **Files and Folders** access in System Settings > Privacy & Security, or set `ledger_backup_dir` in `~/.config/moadix/settings.yaml`, and run `/usr/bin/python3 "/Library/Application Support/ClaudeCode/moadix/gate/ledgerbackup.py" --probe` again. Recording never waits for it.

The last line is `MOADIX is updated.`

**6b. Move the Keychain secrets to the signer** (finding F11). The items made with `security add-generic-password` (task-tracker's stack key, and the GitHub token if you stored one) are readable by any program that runs `/usr/bin/security`, without a prompt. In Terminal:

```
cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py task-tracker
/usr/bin/python3 managed/secret_migrate.py moadix moadix-github-readonly
managed/doctor.sh ~/task-tracker
```

What each line shows:

- `/usr/bin/python3 managed/secret_migrate.py moadix moadix-github-rea...`: only if you stored the token
- `managed/doctor.sh ~/task-tracker`: the stack line ends: held by the signer (its value is not read here)

Expected: moadix-stack/task-tracker: moved to the signer; the value read back unchanged. .

The script never prints the value and never puts it on a command line. Before it deletes anything, the signer stores a copy under a temporary account (`task-tracker.migrating`) and reads it back; if that fails, nothing changes. If the final store fails, the old item is put back. macOS may ask for your login password when the temporary item is removed. Keep the copy in your password manager. A new product's key is stored with `"/Library/Application Support/ClaudeCode/moadix/bin/moadix-signer" secret-put moadix-stack <product>` (it asks for the value, not shown).

**7. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.11.0**. The session's first message from MOADIX now starts with the refusal rule: when the hook or the sandbox refuses something, the agent reports it and asks.

**8. Check task-tracker.** In a session in `~/task-tracker`, send `STATUS`:
- `INTEGRITY OK`, current phase 8, ledger seq 113;
- `113 ledger line(s) not yet countersigned (seq 1, 2, 3, 4, 5); the next run fills them in`. At the end of the agent's next turn the gate countersigns them all. After that, STATUS has no such line;
- `ledger backup: none yet` at first, then `ledger backup: last good <time> (seq 113) (<folder>)` once the backfill has written the first bundle.

task-tracker has not been released, so no backups item is filed yet. Its first APPROVE 11 needs the plan in 6b, the off-machine copy and a drill (`/moadix:stack drill`, no code).

The ready-made DECIDE now leaves out D-17, D-18 and D-20, naming `phase 10a is not the current phase (8)` for each. Every option has a `Price:`. For D-32, strict reopens phase 3, holds 4, 5, 6, 6b and 7, and costs 0 codes in this DECIDE. Phase 0 stays closed: `REOPEN 0` and `APPROVE 0` would cost 2 more codes. strict is recommended because B11 is a finding the gate cannot rule out as security or privacy class.

**8b. task-tracker's stack: the Keychain, the key file, the new ADOPT.** Do these in order; each one depends on the last.

1. **Check the Keychain item.** In Terminal:

   ```
   managed/doctor.sh ~/task-tracker
   ```

   The stack line ends `held by the signer`. If it names a legacy item, step 6b was skipped: run it first. If it says missing, store the key with `"/Library/Application Support/ClaudeCode/moadix/bin/moadix-signer" secret-put moadix-stack task-tracker` (it asks for the value, not shown).
2. **Copy the key to your password manager.** Open `~/task-tracker/env/.env.keys` in a text editor, copy the value of the `DOTENV_PRIVATE_KEY_LOCAL` line into a new entry next to the MOADIX one, and close the editor without saving. The signer's item is the copy the gate uses; this is the one you keep if this Mac is lost. The signer never prints a stack key (`secret-get` refuses it), so this entry is the only readable copy.
3. **Move env/.env.keys off the disk.** The stack does not start while it is in the product: an image the agent builds could copy it. Move it to a folder outside every product and outside iCloud Drive's synced folders:

   ```
   mkdir -p ~/moadix-keys && chmod 700 ~/moadix-keys
   mv ~/task-tracker/env/.env.keys ~/moadix-keys/task-tracker.env.keys
   ```

   Delete that copy once the password-manager entry is checked: the start in item 4 proves the signer's item decrypts the env file.

   **The env file rules (advisor review, point 1).** The signer reads each env file itself before it reads the key and gives dotenvx a checked private copy. dotenvx would otherwise run a `$(...)` in a value, with the key in its environment. task-tracker's `env/local.env` passes as it is. In any product's env file, each line is empty, a `#` comment from the first column, or `NAME=VALUE`:
   - an encrypted value as dotenvx writes it (`"encrypted:..."`, quoted or not);
   - a plain value with no `$`, backtick, backslash or quote, quoted if it has a space or `#`.

   It is refused, and nothing runs, if it has `export`, spaces around `=`, a value over several lines, a name set twice, a tab, a CR or non-ASCII. Names that steer docker, Compose or dotenvx are refused too: `DOCKER_*`, `COMPOSE_*`, `BUILDX_*`, `DOTENVX_*`, and `DOTENV_*` other than the public key. The error names the file and the line.

   **Known limit: the keys file beside the env file.** When dotenvx makes the keys in another folder than the env file's (`-fk` with another path, or run from the product's root without `-fk`), it writes a comment after the public key, `DOTENV_PUBLIC_KEY_...="03..." # -fk ../.env.keys`. The signer refuses that line with "a quote that does not close on its line". Nothing runs and no key is read. Delete the comment, from the space after the closing quote to the end of the line; dotenvx does not need it when the signer supplies the key.
4. **Adopt stack: again.** Stacks adopted before 0.11 have no file pin, so their next start is refused with "the adopted stack: has no pin of the files Compose reads (it was adopted before MOADIX 0.11)". In a session in `~/task-tracker`, ask the agent to propose `stack:` unchanged in `.sdlc-proposals/product.yaml`, then send the adopt command for product.yaml with your code (the form STATUS shows). The reply lists each pinned file with its sha256. Then ask the agent to run `/moadix:stack start`; `.sdlc/cache/stack.json` shows `exit: 0`.

**9. Try a restore without changing anything.** Check the newest bundle:

```
cd ~/moadix && B="$(ls -t ~/Library/Mobile\ Documents/com~apple~CloudDocs/MOADIX/ledger-backups/*.tar.gz | head -1)"
/usr/bin/python3 managed/ledger_restore.py "$B" ~/task-tracker --check-only
```

Expected: countersignatures: every line verifies with key <kid>; key <kid> fingerprint: <the fingerprint you saved>.

**10. Tag.** `cd ~/moadix && git tag -a v0.11.0 -m "MOADIX 0.11.0" && git push origin v0.11.0`.

**After losing this Mac** (keep this with the fingerprint). On the new Mac, install MOADIX (new QR code), clone the product, and copy the newest bundle from iCloud Drive. Then run `/usr/bin/python3 managed/ledger_restore.py <bundle> <product root>`. It prints the bundle's last line and warns about lines that are not in it. It restores the ledger as a closed segment, verified by public key. Then send `RESTORE-LEDGER <your saved fingerprint> <code>` in a session there.

## Updating from 0.10.0 to 0.10.1

0.10.1 fixes 0.10.0's first STATUS on products with a 0.9.x ledger. On task-tracker it said `INTEGRITY FAILURE: ... (drift)` with phases 8 and 9 HELD. The cause was ledger seq 96, `REOPEN 6b`, recorded under 0.9 rules that reset the later phases. 0.10.0 replayed it under 0.10's hold rule. Now each ledger line replays under the rules in force when it was recorded:
- new lines and journal entries carry their rules, signed with them;
- older lines replay under the 0.9 rules until the first line that only a 0.10 gate writes.

The same applies to carries, to waivers that held auto-close, and to critic runs taken before run caps existed. `managed/propose_pins.py` no longer proposes a lower version than the pin (k6 2.3.0 → 1.8.3). Report: `docs/release-0.10.1-report.md`.

It adds `tests/upgrade` and `tests/rel0101`. No tool pin, policy, checker or Keychain item changes. The reinstall in step 4 copies the new gate.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.10.1 && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.10.1"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

`upgrade` has 66 checks, `rel0101` 13, `gate2` 300, `rel0100` 193, the corpus 137 and the engine suite 80.

**2b. The monthly pin proposal.** No pin changes in 0.10.1. Run the proposal here and keep its output:

```
cd ~/moadix && /usr/bin/python3 managed/propose_pins.py | tee ~/moadix-scratch/pin-proposal.md
```

Expected: no row says "could not ask the registry"; every "proposed" row's candidate is higher than its pin.

k6 shows `current`, or a 2.x candidate, never 1.8.3. Paste the file into a Claude Code session in `~/moadix`. Accepted bumps are built as the next update, on their own branch.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.10.1
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close every Claude Code session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh`. The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.10.1**.

**6. Check task-tracker.** In a session in `~/task-tracker`, send `STATUS`:
- `INTEGRITY OK (ledger chain, signatures, Keychain anchor, phase.yaml)`, current phase 8, ledger seq 113;
- phases 6b and 7 APPROVED, 8 and 9 draft;
- `Codes per phase (...)`;
- `Policies: fix-all on, no-skipping on, risk appetite: none (auto-accept none).` task-tracker has adopted policies, so the risk appetite is part of this line.

At the end of the agent's next turn, the gate files **one** inbox item, waiver-migration. It lists the 14 waivers that had expired by the update, with options `renew-all` and `strict`. No phase is reopened until you answer it. Answer it with the other open items in one DECIDE.

`git status` there still lists the 7 `.sdlc-proposals/` files as deleted, and `.sdlc/` as untracked. Neither is new:
- the gate consumed the proposals on 2026-12-20 (ADOPT at seq 109, and the inbox);
- `.sdlc/` has never been tracked.

Committing the deletions is your choice.

**7. Tag.** `cd ~/moadix && git tag -a v0.10.1 -m "MOADIX 0.10.1" && git push origin v0.10.1`. From then on, the upgrade suite checks every later release against v0.10.1.

## Updating from 0.9.18 to 0.10.0

0.10 reduces operator load. The goal: outside the 7 mandatory gates, at most one code a day. STATUS and REVIEW now show codes per phase and non-gate codes per day, so this can be measured. Report: `docs/release-0.10-report.md`. Design: `docs/DESIGN-0.10-operator-load.md`.

What you will notice:
- **Fewer inbox items.**
  - MINOR, low and info findings are carried with an audit line (`.sdlc/carried.md`) instead of reaching you.
  - The gap critic re-runs only on what changed, is capped at 3 runs a phase, and carries non-security findings below BLOCKER at the cap.
  - Waivers within their expiry no longer stop a phase from closing itself.
- **One DECIDE for everything open.** The agent keeps working while work is left. When it stops, you get one message with a `D-n <recommendation>` line per open item. DECIDE takes up to 60 lines.
- **REOPEN shows its price first.** Send `REOPEN <phase>` without a code: it shows which later phases it would hold. Then send `REOPEN <phase> <reason> <code>`; the coded form is refused without the preview. Later phases are held, and restored when nothing they reference changed.
- **Risk appetite.** `INIT <id> <code> risk=low real-data=no` sets it for a new product. ADOPT changes it. Under low, the gate may accept a residual that touches no real users' data, and tells you in an fyi item you can revoke.
- **Pins.** Under a base image pinned by digest, packages may be named without versions. preflight-pins checks the digest, and fetches the package index again before calling a pin gone (MF-101).
- **Commands forgive formatting:** stray quotes, backticks, case, spacing and a trailing full stop. Every 6-digit code that did not become a recorded action is still spent.

It adds `gate/runcap.py`, `gate/route.py`, `gate/waiverwatch.py`, `gate/appetite.py`, `gate/hold.py` and `tests/rel0100`. The policy, the checker and its Keychain items do not change. The reinstall in step 4 copies the new gate.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.10 && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.10.0"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

`gate2` has 300 checks, `rel0100` has 193, the corpus 137 and the engine suite 80.

**2b. The monthly pin proposal.** Claude Code's sandbox could not reach the registries (`IncompleteRead`), so 0.10 changes no tool pin. Run the proposal here and keep its output:

```
cd ~/moadix && /usr/bin/python3 managed/propose_pins.py | tee ~/moadix-scratch/pin-proposal.md
```

Expected: every row has a candidate, or "-" with a reason; no row says "could not ask the registry".

Paste the file into a Claude Code session in `~/moadix`. Each candidate's release notes are read for changes to the flags and outputs the gate uses. The accepted bumps are built on their own branch, with new checksums and lockfiles from `fetch_tools.py` and the tools and engine suites, as the next update. Until then the reminder at session start stays.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.10
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close every Claude Code session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh`. The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.10.0**.

**6. Check task-tracker.** In a session in `~/task-tracker`:
- `STATUS` shows `Codes per phase:` and `Risk appetite:`.
- task-tracker has waivers that expired before this update, so the first gate run files **one** inbox item listing them all, with options `renew-all` and `strict`. No phase is reopened until you answer it. `renew-all` renews each one for 30 days, through the same checks as a WAIVE, and names any it refuses. `strict` reopens the closed phases that relied on them; a mandatory gate among them needs its own REOPEN with a code.
- Answer it with the other open items in one DECIDE.

**7. Tag.** `cd ~/moadix && git tag -a v0.10.0 -m "MOADIX 0.10.0" && git push origin v0.10.0`.

## Updating from 0.9.17 to 0.9.18

0.9.18 fixes GF-13: Claude Code updated itself in the background (2.1.337, 2.1.339, 2.1.341, 2.1.346 in a week). Each update left the gate on an unverified version, refusing every operator command until a 75-minute `managed/install.sh` run. Report: `docs/release-0.9.18-report.md`.

- **The managed policy turns the background update off.** It sets env `DISABLE_AUTOUPDATER=1`, the setting Claude Code's docs give (https://code.claude.com/docs/en/setup, "Disable auto-updates"). That setting "only stops the background check; `claude update` and `claude install` still work", so a deliberate update is still possible. The policy does not set `DISABLE_UPDATES`, which would block every update, the installer's included.
- **Pinning back.** On a Claude Code version MOADIX has not verified:
  - `managed/install.sh` asks: pin back to the newest verified version (the default), verify this version by running the corpus (about 75 minutes), or quit. `--pin-claude` pins without asking.
  - `managed/doctor.sh` offers the same pin. `managed/doctor.sh --pin` pins without asking.
  - The pin runs the command Claude Code's docs give for one version: `curl -fsSL https://claude.ai/install.sh | bash -s <version>` for a native install, `npm install -g @anthropic-ai/claude-code@<version>` for npm. A Homebrew cask cannot be pinned, and the reply says why.
  - The gate's refusal and STATUS name the newest verified version and both commands.
- **Updating Claude Code is deliberate.** `managed/install.sh --update-claude` installs the latest Claude Code (or `--update-claude 2.1.350`, exactly that version), then runs the corpus on it. If every suite passes, it adds the version and installs as usual. If the corpus fails, it offers to pin back, then stops.
- `tests/run-all.sh` sets `DISABLE_AUTOUPDATER=1`, so the suites' own Claude Code sessions cannot update Claude Code in the middle of a run.

It adds `gate/ccpin.py` and `tests/rel0918`. It changes:

- `managed/managed-settings.json`. **The policy changes, so this update needs the reinstall in step 4.**
- `managed/install.sh`, `gate/doctor.py`, `managed/doctor.sh` and `gate/ccversion.py`.
- `tests/run-all.sh`, plus `tests/rel0913`, whose doctor fixtures now turn auto-update off.

Nothing changes in the checker or its Keychain items.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**0. Get back to Claude Code 2.1.341 now.** 0.9.17's doctor cannot pin, so do it by hand, once. Close **every** Claude Code session first.

```
export DISABLE_AUTOUPDATER=1
curl -fsSL https://claude.ai/install.sh | bash -s 2.1.341
claude --version
```

What each line shows:

- `export DISABLE_AUTOUPDATER=1`: this Terminal's Claude Code processes stay on 2.1.341 until step 4
- `claude --version`: 2.1.341 (Claude Code)

Run steps 1 to 4 in this same Terminal window, and open no Claude Code session until step 4 is done. Until 0.9.18's policy is in place, a session started elsewhere can update Claude Code again. If one does, repeat step 0.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.18 && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.18"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.18
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Start Docker Desktop, then run `cd ~/moadix && managed/install.sh`.
- Step 1/6 shows `Claude Code 2.1.341: verified`, so no corpus runs.
- If it shows another version instead, answer `p` to pin back to 2.1.341.
- The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.18**.

**6. Check that auto-update is off.**
- `cd ~/moadix && managed/doctor.sh` shows five lines starting `OK`:
  - the managed-settings line includes `auto-update off`;
  - the Claude Code line reads `2.1.341, verified`.
- `claude doctor` shows `Auto-updates` as `disabled (set by env: DISABLE_AUTOUPDATER)`. This is the check Claude Code's docs give.
- `STATUS` in a product shows `Claude Code 2.1.341: verified.`

**7. Tag.** `cd ~/moadix && git tag -a v0.9.18 -m "MOADIX 0.9.18" && git push origin v0.9.18`.

**From now on, to move to a newer Claude Code:** close every session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh --update-claude`.
- It updates Claude Code, then runs the corpus on it (about 75 minutes).
- If the corpus passes, the new version is verified and the install finishes as usual.
- If it fails, answer `y` to go back to the newest verified version.

If Claude Code ever changes version anyway, the gate's refusal says so. `managed/doctor.sh --pin` then puts it back.

## Updating from 0.9.16 to 0.9.17

0.9.17 builds GF-10, operator-free stack control and CLEAN, and fixes four of task-tracker's 10a findings (MF-92 to MF-95). GF-10 is as designed in `docs/DESIGN-stack-control.md` with your four answers (report: `docs/release-0.9.17-report.md`):

- **`/moadix:stack start|stop|restart|status` (answer 1: no code).** The agent calls it; the gate runs the stack's start, stop or status command and writes the result to `.sdlc/cache/stack.json`. Restart is stop, then start.
  - **The commands** are `stack:` in `.sdlc/product.yaml`, which the agent proposes and you ADOPT. ADOPT takes each command only when:
    - it is in the approved 6b runbook (compared after removing `-fk env/.env.keys`);
    - it runs `docker` or `dotenvx` from the gate's trusted directories, never through a shell;
    - its Compose subcommand is up, stop, start, restart, down (never with `-v`) or ps;
    - it names the stack's own project (never `moadix-*` or `*-test`).
  - **The secret (answer 2: only the dotenvx key).** The gate reads it from your login Keychain and puts it in the command's environment only. It is never in argv, a file, the journal, evidence or the agent's reply. Output that contains it (raw, base64 or hex) is withheld; other output comes back as a redacted 40-line tail.
  - **Before a start:**
    - a clean, committed tree (the gate names the commit);
    - phase 6b approved and passed;
    - one stack command at a time;
    - at most 30 starts an hour.
  - **The record:** each run is a journal line `STACK <verb>` with the commit and exit code, countersigned by your next code. STATUS shows the last one and whether the Keychain item is there. `.sdlc/decisions.md` lists them.
- **The side doors (answer 4).** Once `stack:` is adopted, the hook refuses:
  - `docker inspect`, `exec`, `cp`, `export` and `commit` on the stack's containers, and on any container named by ID or only at run time;
  - `docker compose exec`, `config` and `cp` against its project, or without `-p`;
  - `dotenvx run`, `get` and `decrypt` with its env files.

  A test stack under another project name is not affected.
- **`/moadix:clean <path>...` (answer 3).** The gate now keeps a write log, `.sdlc/cache/writes.jsonl`: every write it lets the agent make, with the commit it was made on and the file's bytes before and after. A new PostToolUse hook records the after.
  - CLEAN removes an untracked file when the log shows the agent creating it and nobody else changing it since, in any phase.
  - It restores a tracked file to HEAD when the log shows the agent's writes since the current commit, starting from the committed bytes and ending in the file's current bytes. An edit of yours, before or after the agent's, is never undone.
  - It refuses everything else, saying why. Where you may do it yourself, it names your command (`rm --` or `git restore --`).
  - Each CLEAN that changed something is a journal line with the paths and digests.
- **One operator message is judged once (task-tracker's MF-92, high priority).** Claude Code can check one prompt twice. Before, the first check recorded your DECIDE (once, a STAMP) and the second replied "NOT recorded ... already answered", so you resent and spent codes. Now the second check of the same message repeats the first reply ("recorded (ledger seq n)") and changes nothing. A message that was refused is still refused; the same answer under a new code is a new message.
- **TESTS-ONLY in 10a (task-tracker's MF-93).** A story verified by automated tests and not observed live may have `- **Verdict:** TESTS-ONLY` with `- **Tests:** <test files>` and `- **Decision:** D-n`, where D-n is your DECIDE answer in phase 10a accepting it (any option but the strict one). check-live-verification counts it and notes the live observation as owed; the release scorecard lists them. Without the tests, or without your answer, it fails on that story. It replaces a BLOCKED that needed a whole check ruled broken.
- **Operator texts the product ships (task-tracker's MF-94, DEF-14).** check-operator-texts and the live verifier's launch now count a committed text only when the image ships it (its build context, less `.dockerignore`) or Compose mounts it. task-tracker's drafts in `design/copy/` no longer block: you need not move them, and no REOPEN 6 is needed. Your ruling to move them can stand or be withdrawn. A product with no Dockerfile and no Compose file is checked as before. `[A-Za-z0-9._-]` and similar character classes are no longer placeholders.
- **The lane's exempt fixes (task-tracker's MF-95).** A fix-lane commit whose fix is in `docs/` or `.gitignore`, with its test, is a fix again (DEF-5's cc9ffca passes check-lane-10a, when its test fails at the parent). A commit that changes only a test still fails (DEF-15's 303f9aa stays in D-12).

It adds:

- `gate/stack.py`, `gate/writelog.py` and `gate/clean.py`;
- `commands/stack.md` and `commands/clean.md`;
- `tests/rel0917`, with `tests/lib/fake_dotenvx.py` and `tests/lib/fake_security.py`.

It changes:

- `gate/pretool.py` (the two commands, the side doors and the write log) and the hook entry point (`posttool`);
- `gate/bashcls.py`, `gate/adopt.py` (`stack:`) and `gate/state.py` (STACK and CLEAN are recorded gate actions);
- `gate/opcmd.py` (STATUS; one message judged once) and `gate/inbox.py` (`decisions.md`);
- `gate/optexts.py` (the texts the product ships) and `gate/lane.py` (exempt fixes);
- `gate/v1/check_live_verification.py` and `gate/v1/build_scorecard.py` (TESTS-ONLY), and `commands/coverage.md` (the 0.9.17 guide paragraph);
- `gate/doctor.py` and `managed/doctor.sh` (the stack's Keychain item);
- `gate/config/phase-manifest.yaml` (`stack` and `clean` in every phase);
- **the managed policy:** `managed/managed-settings.json` gains the PostToolUse hook, so this update needs the reinstall in step 4.

Nothing changes in the checker or its Keychain items.

**In a product already running:** nothing changes until you adopt `stack:`. The write log starts with the first write after the update, so CLEAN refuses files the agent made before it.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.17 && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.17"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.17
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh`. The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.17**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.17 -m "MOADIX 0.9.17" && git push origin v0.9.17`.

**7. Set up task-tracker's stack (once).**
1. **Store the key in the Keychain.** Copy the value of the key line in `env/.env.keys`. Its name is the one dotenvx uses for `env/local.env` (`DOTENV_PRIVATE_KEY_...`). Then run `security add-generic-password -s moadix-stack -a task-tracker -w`. It prompts for the value, so the value is never on a command line or in your shell history. (From 0.11: `"/Library/Application Support/ClaudeCode/moadix/bin/moadix-signer" secret-put moadix-stack task-tracker` instead, and an item made the old way is moved by "Updating from 0.10.1 to 0.11.0", step 6b.)
2. **Have the agent propose two files** (in Claude Code):
   - `.sdlc-proposals/product.yaml` with a `stack:` section:
     - `project: task-tracker`;
     - `start`, `stop` and `status` as argv lists of the runbook's commands, without `-fk env/.env.keys`. For status, use the readiness check's `ps --status running --services`, so the reply lists the services;
     - `secrets` with one entry: `env: <the key's name>` and `keychain: moadix-stack`;
     - `ready: http://localhost:3000/`.
   - `.sdlc-proposals/standing.md` with SI-3 revised: "the agent never reads a live credential; it starts and stops the live stack only through `/moadix:stack`."
3. **Type `ADOPT <code>`.** A refusal names the command and the rule it breaks.
4. **Check it.**
   - `cd ~/moadix && managed/doctor.sh ~/task-tracker` shows six lines starting `OK`. The last is `stack Keychain item: Keychain item moadix-stack/task-tracker present (its value is not read here)`.
   - Have the agent call `/moadix:stack status`, then `restart`, then `status` again, reading `.sdlc/cache/stack.json` each time. Expect `exit` 0, `services` `db` and `app`, and `ready` with `http_status` 200.
   - `STATUS` shows `Stack: last /moadix:stack status`.
5. **Then move `env/.env.keys` off the disk.** The password manager's copy is the backup. From now on nothing on disk decrypts `env/local.env`.
6. **The readiness check.** At the next change of 6b, have the agent put `/moadix:stack status` in the readiness check in place of the runbook's status command.

**8. Try CLEAN once (in Claude Code).**
1. Have the agent create a scratch file with Write (for example `notes-scratch.md` at the root).
2. Have it call `/moadix:clean notes-scratch.md`. `.sdlc/cache/clean.json` lists the file under `removed`.
3. Have it call `/moadix:clean README.md` without editing it. It is refused: the log shows no agent write to it.

**9. Check MF-94 and MF-95 in task-tracker (in Claude Code).**
1. Have the agent call `/moadix:request-review` for 10a. In the gate's results:
   - check-operator-texts-10a is OK, with a line for each of `design/copy/terms.md` and `design/copy/privacy-notice.md`: "is not counted: the product does not ship it (the image's build context . leaves it out (.dockerignore), and no Compose bind mount includes it)";
   - check-lane-10a no longer says "changes only tests" for cc9ffca (DEF-5). 303f9aa (DEF-15), which changes only a test, still does.
2. Have the agent launch the final live verifier. The launch is no longer refused on the drafts. The drafts stay where they are: DEF-14 needs no move and no REOPEN 6.
3. A DECIDE that refers to these results (D-12, DEF-14) may need updating. That is your call.

## Updating from 0.9.15 to 0.9.16

0.9.16 builds what task-tracker found in phase 10a (MF-87 to MF-90 in its `docs/moadix-findings.md`), the preflight honouring your DECIDE rulings, and your stamp on evidence you made (report: `docs/release-0.9.16-report.md`):

- **MF-89, the 10a verdict headings.** trace-lint no longer counts the `### US-n` and `### NFR-n` headings of `sdlc/10a-live-verification.md` (and its mobile form) as second definitions. check-live-verification requires those headings, so the two checks agree now, as 0.8.0 made them agree on phase 9's `### SEC-n`.
- **GF-11, the preflight and your rulings.** When a DECIDE answer rules a check broken (effect proceed-past, on a broken-check item), the preflight before the gap critic's launch and before request-review leaves out that check's FAIL lines. This applies only to that check and only in that phase. The contract lints are check-contract-<phase>, and static traceability is check-traceability. The proposal lints belong to no check and still refuse. `contract.py preflight` names each ruling it honours.
- **MF-88, axe and the inventory.** A row of `sdlc/10a/LV-INVENTORY.csv` with no URL is covered by `axe.checked_elsewhere` (matched on its target and state) as a `design/screen-states.csv` row is, and it is named in the notes.
- **MF-87, Lighthouse in 10a.** check-live-verification no longer asks for a report from `lighthouse_audit`, a tool no MOADIX session has.
  - Lighthouse is measured by the gate's own check-exec-lhci-10a. That check now also judges the category scores in `gate/config/quality-thresholds.yaml`: accessibility at least 90 and best-practices at least 80 are enforced, and performance and SEO are reported only.
  - A report under `evidence/live/` is still read and scored if one is there, and the note says whether you stamped it.
  - With LV8 N/A, nothing is asked for.
- **GF-12, your stamp on evidence you made.** Use it for a Lighthouse run signed in, or a check in Firefox or Safari:
  1. The agent commits your file under `evidence/`.
  2. The agent writes `.sdlc-proposals/stamps.yaml`, giving for each file its path, its claims (`10a:lighthouse`, `10a:US-3:firefox`) and how you made it.
  3. You type `STAMP <code>`. The gate checks each file is committed and unchanged, then records its sha256, claims and method in the ledger.

  The release gate's provenance audit then accepts each file for its claims, as long as its bytes don't change. A sidecar file can't make this claim, since the agent can write any sidecar. Only the ledger can.
- **MF-90, stamping the agent's captures.** `python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/stamp.py" . --for <claim> --by <who> --method <how> <file>...` writes the provenance sidecar at capture time. The capture's own files and the gate's state folder (`evidence/`, the sidecars, `.sdlc/`) no longer make the stamp dirty, and the 10a guide says to stamp each capture as it is made. A sidecar written before this fix that says `source_dirty: true` passes at release when its commit history shows the product did not change between its `source_sha` and the commit holding it. So task-tracker's run-5 captures stay valid.

It adds:

- `gate/stamps.py` and `gate/stamp.py`;
- `tests/rel0916`.

It changes:

- `gate/opcmd.py` (STAMP), `gate/adopt.py`, `gate/preflight.py` and `gate/contract.py`;
- `gate/v1/provenance.py`, `gate/v1/check_live_verification.py`, `gate/v1/check_exec.py` and `gate/v1/lhci_plan.py`;
- `commands/coverage.md` and the README's command table.

Nothing changes in the checker, the Keychain, the managed policy or the installer.

**In a product already running:**

- **Something may now fail that passed before:** check-exec-lhci-10a also fails when an enforced Lighthouse category is below its threshold.
- **Things that failed before now pass:**
  - check-live-verification without a Lighthouse report;
  - trace-lint's "defined 2 times" on the 10a headings;
  - axe on inventory rows declared in `checked_elsewhere`;
  - the critic's launch on a check you ruled broken.

**Installing 0.9.10 to 0.9.16 together.** `release-0.9.16` is built on `release-0.9.15`, so merging it brings all seven releases. Read the sections below for what each one changes, then run the steps here once.

The first install of 0.9.13 or later has no verified-versions list yet. So step 4 runs the full corpus itself, and you may skip step 2 this once.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.16 && git log --oneline -14`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.16"`.

**2. Run every suite** (optional this once, see above). Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.16
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh`. If this Claude Code version is not yet verified, step 1b runs the corpus first; see the 0.9.13 section. The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.16**.

**6. Tag.** Tag each release on its own commit, oldest first (skip any tag already pushed):

```
cd ~/moadix && git tag -a v0.9.10 -m "MOADIX 0.9.10" release-0.9.10 && git push origin v0.9.10
git tag -a v0.9.11 -m "MOADIX 0.9.11" release-0.9.11 && git push origin v0.9.11
git tag -a v0.9.12 -m "MOADIX 0.9.12" release-0.9.12 && git push origin v0.9.12
git tag -a v0.9.13 -m "MOADIX 0.9.13" release-0.9.13 && git push origin v0.9.13
git tag -a v0.9.14 -m "MOADIX 0.9.14" release-0.9.14 && git push origin v0.9.14
git tag -a v0.9.15 -m "MOADIX 0.9.15" release-0.9.15 && git push origin v0.9.15
git tag -a v0.9.16 -m "MOADIX 0.9.16" && git push origin v0.9.16
```

**7. The doctor.** `cd ~/moadix && managed/doctor.sh`. Expected: five lines starting `OK`, then `doctor: 5 checks, 5 OK, 0 FAIL`.

**8. The confined runs on the real engine (once).** With Docker Desktop running: `cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py`. Its last line ends `0 failed`. Then, in a product with `tests.services: [postgres]`, call `/moadix:run-tests` in Claude Code. `.sdlc/cache/testrun.json` names `service postgres keeps its data at /var/lib/postgresql/data (the image's PGDATA)`, and `kept` lists the JUnit file and `service-postgres.log`.

**9. In task-tracker's 10a (Claude Code).**
- `REVIEW 10a`:
  - check-contract-10a has no "defined 2 times" line;
  - check-exec-axe-10a notes the 14 inventory rows as checked elsewhere;
  - check-live-verification has no Lighthouse FAIL;
  - check-exec-lhci-10a lists `lighthouse scores:` for each page it measured.
- Launch the gap critic: the preflight no longer refuses on a check you ruled broken in 10a.
- **Your Lighthouse or Firefox evidence:**
  1. The agent commits it and writes `.sdlc-proposals/stamps.yaml`.
  2. Type `STAMP <code>`. The reply lists each file with its sha256.
  3. STATUS counts the stamps.
- **A new capture:** the agent stamps it with `gate/stamp.py`, and its sidecar says `source_dirty: false` when only evidence changed.
- **Also once a product reaches the phase:**
  - **10a with a sign-up verifier:** the first launch of `moadix:live-verifier` leaves `.auth/storage-state.json` holding `{"cookies": [], "origins": []}`, and the verifier signs up through the app.
  - **Phase 9 at size M:** the real audit at the end of the 0.9.14 section.

## Updating from 0.9.14 to 0.9.15

0.9.15 builds nine small fixes from `docs/ROUND-0.9-PLAN.md` section 3 (report: `docs/release-0.9.15-report.md`):

- **MF-83, the test database's data path.** The data volume now goes where the postgres image keeps its data: its `PGDATA`, else its one declared `VOLUME`. `confinement.yaml`'s `/var/lib/postgresql/data` is only the fallback. The run names the path it used, so a PostgreSQL 18 image (`/var/lib/postgresql/18/docker`) works.
- **MF-84, run-tests keeps its files.** `/moadix:run-tests` keeps each target's JUnit file and the test database's log in `.sdlc/cache/testrun/<run>/`, for the last 5 runs. `kept` in `testrun.json` names them. The phase 8 tests gate's run log now holds the database's log too.
- **GF-3, the Lighthouse pages.** Lighthouse measures the pages you declare in `.sdlc/config/product-tools.yaml` (ADOPT): `lighthouse:`, then `urls: ["/", "/pricing"]`. These are app-relative pages served without a session, at most 10; with none declared it measures `/`. A page that redirects, to a sign-in page say, now fails with a message that says so, instead of the sign-in page being scored. A sign-in step is **not** built: it needs puppeteer, which the pinned Lighthouse tools do not include.
- **GF-5, the live verifier's session.** If the approved phase 6b document has the line `- **Live verifier account:** signs up`, the gate writes an empty `.auth/storage-state.json` when the live verifier launches, and its brief tells it to sign up a throwaway account. The gate never overwrites a file you made, and `.auth/` ignores itself in git. Otherwise nothing changes: you still create the file (step 6 of "Use it").
- **GF-6, inbox proposals checked when written.** `contract.py proposals`, and the preflight before the critic's launch and request-review, check `.sdlc-proposals/inbox/*.yaml` as the gate will file them. An upper-case option key is refused, naming the lower-case form to use. STATUS lists any inbox proposal the gate refused, as REVIEW already did.
- **GF-7, a command sent with other text.** A message with a command line and other text is refused out loud. The reply names the command line and the `D-n` lines it read, and asks you to send the command alone with a new code. The code stays spent. Before, a DECIDE after other text was spent silently. Outside a MOADIX product the gate stays silent, as before.
- **MF-86, docs-only commits.** In phases 8 to 10c, a commit that touches only `docs/`, `.gitignore`, `README.md` or `CLAUDE.md` is no longer a fix-lane commit. It needs no `Fix-Lane` trailer and no failing test.
- **GF-8, an ADOPT with nothing to adopt.** The reply now starts `ADOPT NOT recorded: there was nothing to adopt.` It names what `.sdlc-proposals/` holds that ADOPT never takes, and what the last ADOPT adopted. The code stays spent, as for GF-7.
- **DEF-1, the operator texts.** Operator texts are the texts a product ships that you complete: its terms, privacy and other legal files, and every text file under `design/copy/` or `content/`. They are now checked for template placeholders such as `[Company name]` or `[...]`:
  - in phase 6b, each one that still holds a placeholder must be listed in a `sdlc/06b-*.md` document, so you know what to fill;
  - at 10a and at release, none may hold one (check-operator-texts-10a and -11);
  - the live verifier's launch is refused while one does.

`HOTFIX` while a feature is active (it pauses the feature) was built in 0.9.12.

It adds:

- `gate/v1/lhci_plan.py`;
- `gate/optexts.py` and `gate/v1/check_operator_texts.py`, registered for phases 6b, 10a and 11 in `gate/config/registry.yaml`;
- `tests/rel0915`.

It changes:

- `gate/confined.py`, `gate/v1/check_exec.py` and `gate/testrun.py`;
- `gate/verify.py`, `gate/inbox.py`, `gate/adopt.py`, `gate/opcmd.py`, `gate/lane.py` and `gate/contract.py`;
- `gate/config/registry.yaml` and `gate/config/profiles.yaml` (XS's collapsed 6b lists the new check);
- `gate/config/confinement.yaml`, which gains `data_env: PGDATA`;
- `agents/live-verifier.md`, `commands/run-tests.md` and `commands/coverage.md`;
- the test engine double, `tests/lib/engine_double.py`, and `tests/gate2`, which counts the new validators.

Nothing changes in the checker, the Keychain, the managed policy or the installer.

**In a product already running** two things can now stop work that passed before:

- **An inbox proposal with an upper-case key** now fails `contract.py proposals` and the preflight. Fix it, then launch the critic.
- **A placeholder in an operator text.** A product at 6b, 10a or 11 whose operator texts hold one now fails that phase's check-operator-texts. At 10a the live verifier's launch is refused too. Fill the texts and commit them; in 6b, list them.

**Installing.** The steps for installing 0.9.10 to 0.9.15 are in "Updating from 0.9.15 to 0.9.16" above, which installs 0.9.10 to 0.9.16 together.

## Updating from 0.9.13 to 0.9.14

0.9.14 is the last of row 10's four releases in `docs/ROUND-0.9-PLAN.md`: Amendment 4 section 12's SV18, the deep security audit (report: `docs/release-0.9.14-report.md`).

- **What it adds.** Cloudflare's security-audit skill is vendored at commit c1c8a8c (MIT). It runs as three verifier roles in phase 9, and in onboarding phase B:
  1. `moadix:sa-hunter`;
  2. `moadix:sa-coverage-critic`;
  3. `moadix:sa-verifier`.

  Launch them in that order; the gate refuses them out of order.
- **When it is on.** By default at sizes M and L: topic SV18 in phase 9, BL16 in phase B. At S and XS it is off unless you turn it on with `turn_on: [SV18]` (or `[BL16]`) in `.sdlc-proposals/config/coverage-overrides.yaml`, then ADOPT. A recorded N/A with a reason there turns it off.
- **What blocks.** A confirmed critical or high record blocks phase 9 and cannot be waived. A `needs_validation` record blocks until `moadix:sf-triager` confirms or rejects it, or you `WAIVE sa-verifier.SA-<n>` with a reason.

It adds:

- `skills/security-audit/`;
- `agents/sa-*.md` (three files);
- `tests/rel0914`.

It changes:

- `gate/verify.py` and `gate/opcmd.py`;
- `gate/config/verifiers.yaml`, `coverage-topics.yaml` and `phase-manifest.yaml`;
- `skills/SOURCES.yaml` and `commands/coverage.md`;
- `tests/verifiers` and `tests/inc6`.

Nothing changes in the checker, the Keychain, the managed policy or the installer.

**In a product already past phase 9** nothing changes. A product of size M or L that **reaches** phase 9 after this update needs the three roles' evidence, and its phase-9 `COVERAGE.md` must list SV18. An onboarded product still in phase B needs BL16.

**Installing.** `release-0.9.15` is built on this release: follow the steps of the 0.9.14 to 0.9.15 section above, once.

**A real audit (once, when a product of size M reaches phase 9).** In Claude Code, have the agent launch `moadix:sa-hunter`, then `moadix:sa-coverage-critic`, then `moadix:sa-verifier`, and then `moadix:sf-triager` if a record is `needs_validation`. `REVIEW 9` shows each role as OK, or names what blocks.

## Updating from 0.9.12 to 0.9.13

0.9.13 is the third of row 10's four releases in `docs/ROUND-0.9-PLAN.md`: Amendment 4 section 9's Claude Code version check and doctor (report: `docs/release-0.9.13-report.md`).

- **The version check.** MOADIX records operator commands only on a Claude Code version its full corpus has passed on. The list is `/Library/Application Support/ClaudeCode/moadix/verified-versions.json`, root-owned, and only the installer writes it.
  - On any other version every recorded command (INIT, APPROVE, WAIVE, FEATURE, HOTFIX, DECIDE, PARK, ...) is refused, and the reply says why. STATUS and REVIEW still answer, and STATUS names the version.
  - When you update Claude Code, run `managed/install.sh` again. If the new version is not in the list, the installer runs the full corpus on it before changing anything (`tests/run-all.sh`, about 30 minutes, Docker Desktop running), and adds it only when every suite passed.
- **The doctor.** `managed/doctor.sh` checks five things, one line each:
  - the checker's signature and CDHash;
  - the Keychain items;
  - the managed settings;
  - the plugin version;
  - the Claude Code version.

  STATUS shows its result.

It adds:

- `gate/ccversion.py` and `gate/doctor.py`;
- `managed/doctor.sh` and `managed/verified_versions.py`;
- `tests/rel0913`.

It changes:

- `gate/opcmd.py`;
- `managed/install.sh`: step 1b (the corpus on an unlisted version), the list and two more install-record fields in step 3, and step 6's version probe;
- `tests/install/dryrun.py`, which gains six checks.

Nothing changes in the checker program, the Keychain, the managed policy's contents or the overlay.

**Installing 0.9.10 to 0.9.13 together.** `release-0.9.13` is built on `release-0.9.12`, so merging it brings all four releases. Read the 0.9.12, 0.9.11 and 0.9.10 sections below for what they change. Then run the steps here once.

**This first time, step 4 runs the corpus itself.** No list exists yet, so the installer runs `tests/run-all.sh` on your Claude Code version in its step 1b, before it changes anything. That is the same run as step 2, so you may skip step 2 this once.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.13 && git log --oneline -6`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.13"`.

**2. Run every suite** (optional this once, see above). Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.13
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, start Docker Desktop, then run `cd ~/moadix && managed/install.sh`.

- It prints `1b/6 Claude Code <version> is not in MOADIX's verified versions: running the full corpus first`, then the corpus's lines, then `corpus passed on Claude Code <version>: run-all: ...`.
- Step 3 prints `Claude Code <version> added to .../verified-versions.json`.
- Step 6 ends with `the gate sees Claude Code <version> running its hooks (verified)`.
- The last line is `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.13**.

**6. Tag.** Tag each release on its own commit, oldest first (skip any tag already pushed):

```
cd ~/moadix && git tag -a v0.9.10 -m "MOADIX 0.9.10" release-0.9.10 && git push origin v0.9.10
git tag -a v0.9.11 -m "MOADIX 0.9.11" release-0.9.11 && git push origin v0.9.11
git tag -a v0.9.12 -m "MOADIX 0.9.12" release-0.9.12 && git push origin v0.9.12
git tag -a v0.9.13 -m "MOADIX 0.9.13" && git push origin v0.9.13
```

**7. The doctor.** `cd ~/moadix && managed/doctor.sh`. Expected: five lines starting `OK`, then `doctor: 5 checks, 5 OK, 0 FAIL`.

**In a product.** STATUS ends with `Claude Code <version>: verified.` and `Doctor: 5 checks OK.` After a Claude Code update, operator commands are refused until you run the installer again.

## Updating from 0.9.11 to 0.9.12

0.9.12 is the second of row 10's four releases in `docs/ROUND-0.9-PLAN.md`. It holds your ruling of 2026-12-05 on 0.9.11 (a hotfix pauses the feature) and Amendment 4 section 3, phase 13 Operate. The report is `docs/release-0.9.12-report.md`.

- **A hotfix during a feature pauses it.** Type `HOTFIX <id> <code>` while a feature runs; the agent must have committed the feature's work.
  - The gate moves the work tree to a new branch `hotfix/<id>` at the last release, keeping its own state.
  - The hotfix runs HF, 11 and 12 as in 0.9.11, and its history may not hold the feature's commits.
- **Your hotfix's `APPROVE 11` resumes the feature.** The gate puts the tree back on the feature's branch and merges `hotfix/<id>` into it.
  - When that merge conflicts, the gate aborts it. The feature then closes no phase until the agent has ported the hotfix's change by hand. STATUS and REVIEW say what is missing.
  - The hotfix's follow-up is then approved beside the feature, with `APPROVE 12 HF-<id> <code>` (`REVIEW 12 HF-<id>` shows it).
- **Phase 13, Operate.** It opens with the product's first release and stays open; nothing approves it.
  - The agent keeps `sdlc/operate/13-operate.md` (SLOs, synthetic checks, error tracking, restore drill, cost review, feedback, tool-pin review) and `sdlc/operate/incidents/INC-n.md`.
  - STATUS and each new session show every missing or overdue item.
  - STATUS also starts the gate's own OSV and Trivy scan of the released commit when the last one is missing, older than 30 days, or of an older release.
  - Only an open SEV1 incident blocks anything: it refuses FEATURE. HOTFIX stays allowed.

It adds:

- `gate/operate.py`;
- `commands/operate.md` and `templates/operate/`;
- `tests/rel0912`.

It changes:

- `gate/state.py` (the pause, the resume, `view`), `gate/hotfix.py`, `gate/opcmd.py`, `gate/auto.py`, `gate/validation.py`, `gate/validate.py`, `gate/pathmap.py`, `gate/pretool.py`, `gate/session.py` and `gate/contract.py`;
- `gate/v1/check_hotfix.py` and `check_scanners.py`;
- `commands/hotfix.md`, and it regenerates `commands/coverage.md`;
- `tests/rel0911` (one check: HOTFIX during a feature now pauses it) and `tests/rel073` (the APPROVE usage line).

Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

**Installing 0.9.10, 0.9.11 and 0.9.12 together.** `release-0.9.12` is built on `release-0.9.11`, which is built on `release-0.9.10`, so merging it brings all three. Read the 0.9.11 and 0.9.10 sections below for what they change. Then run the steps here once, with `release-0.9.12` and the three tags in step 6.

Run each command in **Terminal** unless the step says otherwise. Stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.12 && git log --oneline -4`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.12"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.12
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.12**.

**6. Tag.** Tag each release on its own commit, oldest first:

```
cd ~/moadix && git tag -a v0.9.10 -m "MOADIX 0.9.10" release-0.9.10 && git push origin v0.9.10
git tag -a v0.9.11 -m "MOADIX 0.9.11" release-0.9.11 && git push origin v0.9.11
git tag -a v0.9.12 -m "MOADIX 0.9.12" && git push origin v0.9.12
```

`release-0.9.11` now has one commit after the one 0.9.11 was built on: `docs: 0.9.11 rulings ...`, which holds the plan's rulings and small fixes. Its tag goes on that branch's tip, as above.

**7. Try it once (in a product).** In task-tracker, send `STATUS`. The reply has an `Operate (phase 13)` part listing what the operate record lacks. It also says the gate started the OP7 scan of the released commit, and the next STATUS shows that scan's result. Nothing else changes until you type HOTFIX during a feature.

## Updating from 0.9.10 to 0.9.11

0.9.11 is the first of row 10's four releases in `docs/ROUND-0.9-PLAN.md`: Amendment 4 sections 1 and 2 (the split was ruled on 2026-12-05; report: `docs/release-0.9.11-report.md`).

- **XS (feature cycles only).** A feature's BRD additions may declare `- **Size:** XS`. Phases 1, 3, 4, 5, 6, 6b, 10c and 11b then collapse with the reason "XS: no change in this area (verified by diff)".
  - The gate checks the claim on the feature's real diff: at most 5 files, and no schema, API, auth, payment or tenancy module, new dependency or new screen.
  - A broken claim is a gate action, `RECLASSIFY <phase>`, countersigned by your next code. The feature becomes S, and the first phase XS skipped that S runs is reopened.
- **The hotfix lane.** You start one with `HOTFIX <hotfix-id> <code>` on a released (or onboarded) product, while no feature or other hotfix is active.
  - It runs phase HF (HF1 to HF6), then 11 (HF7) and 12 (HF8). Its documents are in `sdlc/hotfixes/<id>/`.
  - check-hotfix checks the brief, the failing test (fails on the start commit, passes at HEAD) and the limits (10 files, 300 lines, no new dependency, no schema or API change). An auth, payment or tenancy file needs `WAIVE HOTFIX-<id>`.
  - The tests, gitleaks, semgrep and osv-scanner run on the whole tree, and phase 7's reviewers review the files.
  - You approve once with `APPROVE HF <code>`. The follow-up is due within 7 days of the release, and STATUS shows it overdue after that.

It adds:

- `gate/xs.py`, `gate/hotfix.py` and `gate/v1/check_hotfix.py`;
- `commands/hotfix.md` and `templates/hotfix/`;
- `tests/rel0911`.

It changes:

- `gate/pathmap.py`, `gate/state.py` (the replay knows HOTFIX and RECLASSIFY), `gate/opcmd.py`, `gate/auto.py`, `gate/contract.py`, `gate/validate.py`, `gate/verify.py` and `gate/feature.py`;
- `gate/v1/hlib.py`, `check_size_profile.py`, `check_exec.py`, `check_scanners.py` and `readonly.py`;
- `gate/config/profiles.yaml` and `registry.yaml`;
- `templates/feature/00-brd.md` and `commands/feature.md`, and it regenerates `commands/coverage.md`;
- `tests/gate2` (its registry count) and `tests/rel0910` (its version check).

Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

**Installing 0.9.10 and 0.9.11 together.** `release-0.9.11` is built on `release-0.9.10`, so merging it brings both. Read the 0.9.10 section below for what 0.9.10 changes, then run the steps here once, with `release-0.9.11` and the two tags in step 6.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git checkout release-0.9.11 && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.11"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.11
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.11**.

**6. Tag.** When 0.9.10 is installed in the same step, tag it first, on its own commit:

```
cd ~/moadix && git tag -a v0.9.10 -m "MOADIX 0.9.10" release-0.9.10 && git push origin v0.9.10
git tag -a v0.9.11 -m "MOADIX 0.9.11" && git push origin v0.9.11
```

**In a product.** Nothing changes until a feature declares XS or you type HOTFIX. A feature already running at S, M or L is unaffected.

## Updating from 0.9.9 to 0.9.10

0.9.10 builds row 18 of `docs/ROUND-0.9-PLAN.md`: Amendment 5 sections 3.1, 3.2 and 3.2.1, rulings R6 and R7 (decided 2026-11-28; build order ruled 2026-12-05; report: `docs/release-0.9.10-report.md`).

- **Fix before escalating (3.1).** An inbox item that offers a waiver or a PROCEED-PAST must list the agent's fix attempts (`attempts: [{fix, rerun, failed}]`). The gate refuses one without them. Under fix-all, an item that offers a MAJOR for waiver is refused when the gate takes it in, not only at DECIDE.
- **The agent's AUTO-REOPEN (3.2, R6).** Off until you adopt `auto_reopen: on` in `.sdlc-proposals/config/autonomy.yaml` (ADOPT). The agent then writes `.sdlc-proposals/reopen/<name>.yaml`, and the gate checks it against 3.2. It refuses a mandatory gate, a path the path map does not give the target phase, a path that is also a mandatory gate's, a collapsed phase, an item you answered, and a fourth correction cycle for the same issue. A refusal becomes an inbox item written by the gate. A passed request is a gate action, `AUTO-REOPEN <phase>`, countersigned by your next code like AUTO-CLOSE. The reopened phase closes by itself only on the paths the request declared.
- **Phase 4 (3.2.1, R7).** When phase 4 closes again, the gate compares its threat model with the one it last closed on. A SEC-ID removed, a severity lowered, or a mitigation, threat, trust boundary or STRIDE category dropped or rewritten keeps phase 4 open for you. So does a new critical or high risk that is not mitigated. A check a DECIDE ruled broken does not pass a phase 4 the agent reopened.

It changes `gate/inbox.py`, `gate/auto.py`, `gate/state.py` (the replay knows AUTO-REOPEN), `gate/adopt.py` (the proposal lint asks every autonomy proposal for `auto_reopen`; reopen requests are not proposals) and `gate/contract.py`, adds `gate/reopen.py` and `tests/rel0910`, and regenerates `commands/coverage.md`. `tests/rel091` gives its fixture items fix attempts. Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.10"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.10
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.10**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.10 -m "MOADIX 0.9.10" && git push origin v0.9.10`.

**In a product.** Nothing changes until you adopt `auto_reopen: on`. One thing changes at once: an inbox item that offers a waiver or a PROCEED-PAST without fix attempts stays in `.sdlc-proposals/inbox/`, and REVIEW says what to add.

## Updating from 0.9.8 to 0.9.9

0.9.9 builds rows 7 and 9 of `docs/ROUND-0.9-PLAN.md` as one increment (ruled 2026-12-05; report: `docs/release-0.9.9-report.md`).

- **Tests on the shipped images (MF-69, MF-45).** product-tools.yaml may declare two images, which the gate builds from the product's Dockerfile at HEAD, under its build rules, and check-trivy scans:
  - `tests.runner.build` (context, dockerfile, target): the image the suite and Stryker run in;
  - a `tests.services` entry with `name: postgres`, `build:` and `user:`: the database on the product's own image.

  Every run names its images. When the gate's image differs in major version from what the product ships, the run says WARN.
- **The gate's test runner (MF-38, MF-39, MF-40).** From phase 7 on (and in onboarding phase B), the agent calls `/moadix:run-tests`. The gate runs the committed tree's tests in its confined container, with its database service. The result is in `.sdlc/cache/testrun.json`. Your agent no longer needs a database on loopback or a docker command to run integration tests. The run changes no gate state and is not evidence for APPROVE.

It changes `gate/v1/check_exec.py`, `gate/v1/check_scanners.py`, `gate/pretool.py` (the hook starts the test run), `gate/adopt.py`, `gate/contract.py` and `gate/config/phase-manifest.yaml` (`run-tests` in every phase; the hook refuses it before phase 7). It adds `gate/v1/testimages.py`, `gate/testrun.py`, `commands/run-tests.md` and `tests/rel099`, and regenerates `commands/coverage.md`. `release-0.9.9` also carries two commits of test fixes for expectations that 0.9.7 and 0.9.8 made stale (15af463, f59c169). Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.9"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code. `release-0.9.9` contains 0.9.6, 0.9.7 and 0.9.8.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.9
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.9**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.9 -m "MOADIX 0.9.9" && git push origin v0.9.9`. Tag v0.9.6, v0.9.7 and v0.9.8 first, as the 0.9.7 to 0.9.8 section says, if you skipped that update.

**7. Try it once (in a product).** In task-tracker's session, after a commit: ask the agent to call `/moadix:run-tests`, then to read `.sdlc/cache/testrun.json` until `status` is not `running`. Expect `pass`, a WARN that the gate's postgres 17 ran while the product ships postgres 18, and the log path. To run on PostgreSQL 18, have the agent propose this `tests.services` entry in product-tools.yaml, then adopt it with `ADOPT <code>`:

```yaml
- name: postgres
  build:
    dockerfile: compose/db.Dockerfile
  user: "70:70"
```

**In a product.** Nothing changes until product-tools.yaml declares a runner or a built service. The only visible difference is that each tests and Stryker run names its image, with a WARN where the majors differ.

## Updating from 0.9.7 to 0.9.8

0.9.8 builds row 8 of `docs/ROUND-0.9-PLAN.md`, small gate defects (ruled 2026-12-05; report: `docs/release-0.9.8-report.md`).

- **PARK needs no setup (GF-1).** With no `park:` section, PARK stops the root compose file's stack (else `live.compose`), and records the running containers before and after. With no compose file, it records and tags, and says nothing was stopped. A declared `park:` section still wins.
- **The OS branch from the pinned image (GF-2).** For `FROM postgres:18-alpine@sha256:…` or `node:22-slim@sha256:…`, the stale-pin preflight reads the branch from the image's own os-release. It does not run the image. A `# moadix-os:` line is no longer needed, and one that disagrees with the image stops the preflight.
- **request-review (MF-72, MF-35).** The hook refuses a call without the current phase as its argument, so your `APPROVE <phase> <code>` line always names the phase. The refusal reminds the agent to relaunch the gap critic after a fix.
- **Phase 6b (MF-34).** An env file dotenvx has fully encrypted (check-env's `env.files`) is not a "secret file tracked by git", and its keys count as present.
- **Smaller:**
  - Phase 7 may write `compose.yaml`, `knip.json` and `tsconfig.*.json` (MF-37).
  - Schemathesis gets 4096 MiB (MF-61).
  - An accepted-risk row needs a well-formed ASVS ID or `none` (MF-29).
  - A CON-n section no longer changes a SEC-ID's owner phase (MF-31).

It changes `gate/opcmd.py` (PARK), `gate/pins.py`, `gate/autoval.py` and `gate/pretool.py` (the hook gains one refusal: request-review with the wrong argument), `gate/pathmap.py` (phase 7's path list), `gate/v1/check_provisioning.py`, `gate/v1/check_sec_csv.py`, `gate/v1/check_lld.py`, `gate/v1/check_exec.py`, `gate/config/confinement.yaml` and `gate/contract.py`. It adds `tests/rel098`, and regenerates `commands/coverage.md`, `commands/request-review.md` and the README's command table. PARK and the preflight now call `docker` in two new ways: `docker compose … stop` and `ps -q` for PARK, and `docker create`, `docker cp` and `docker rm` for a pinned base image, with no network and the gate's cleanup labels. Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.8"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
/usr/bin/python3 gate/pins.py check ~/task-tracker
```

What each line shows:

- `/usr/bin/python3 gate/pins.py check ~/task-tracker`: read-only: a stage FROM postgres:18-alpine@sha256:… is checked, not noted as unknown

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code. `release-0.9.8` contains 0.9.6 and 0.9.7.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.8
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.8**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.6 -m "MOADIX 0.9.6" release-0.9.6 && git tag -a v0.9.7 -m "MOADIX 0.9.7" release-0.9.7 && git tag -a v0.9.8 -m "MOADIX 0.9.8" && git push origin v0.9.6 v0.9.7 v0.9.8` (leave out a tag you already pushed).

**In a product.** A product in phase 4 or later whose SEC-CONTROLS.csv has an accepted-risk row with an empty `asvs_id` fails check-sec-csv until the row says `none` or a requirement ID. An agent that called request-review without the phase is now refused once, and tells you the phase.

## Updating from 0.9.6 to 0.9.7

0.9.7 builds row 6 of `docs/ROUND-0.9-PLAN.md`, scanner accuracy (ruled 2026-12-05; report: `docs/release-0.9.7-report.md`).

- **Trivy and OSV joined.** check-trivy asks osv.dev about every package it lists, by source package for OS packages (`libssl3` is asked about as `openssl`) and by purl for npm packages. Each finding takes the higher of the two ratings, and the line names both, for example `Trivy Medium, OSV Critical (… CVSS 9.4); taken as Critical`. What only OSV knows is a finding too, and a fix OSV knows makes a finding fixable (MF-76, MF-77).
- **No silent gaps.** An OS package that cannot be asked about (no source package, or an OS osv.dev does not cover) fails as `osv:unmatched`. osv.dev unreachable is UNKNOWN. check-osv also asks about the OS packages of committed CycloneDX SBOMs by source package.
- **Unknown with no fix** is now residual risk like an unfixed High. REVIEW 9 lists it, and APPROVE 9 accepts it (MF-68).
- **The root compose file** (`compose.yaml` or `docker-compose.yml`) is built and scanned too (MF-67). A compose `build.target` is passed as `--target` in every gate build, and the live checks accept it (MF-70). An acceptance of an image built at a target names the target, and earlier acceptances still hold.

It changes `gate/v1/check_scanners.py`, `gate/v1/check_exec.py`, `gate/confined.py`, `gate/validation.py` and `gate/opcmd.py`. It adds `gate/v1/osvq.py` and `tests/rel097`, and updates the test engine double. The gate's own process now queries `api.osv.dev`, a host the policy and the osv-scanner pin already allow. Nothing changes in the hook's rules, the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.7"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code. `release-0.9.7` contains 0.9.6: if 0.9.6 is not on master yet, this merge brings both.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.7
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.7**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.6 -m "MOADIX 0.9.6" release-0.9.6 && git tag -a v0.9.7 -m "MOADIX 0.9.7" && git push origin v0.9.6 v0.9.7`.

**In a product.** Phase 9's next check-trivy can find more than before: OS packages rated higher by OSV, CVEs filed under source packages, and the images the root compose file builds. Those are real findings. Fix them in the fix lane, or accept unfixed ones with APPROVE 9. A product whose image uses an OS osv.dev does not cover sees `osv:unmatched` until the gate's table has a row for it.

## Updating from 0.9.5 to 0.9.6

0.9.6 builds row 13 of `docs/ROUND-0.9-PLAN.md` (Amendment 4 proposal 13, ruled 2026-12-05; report: `docs/release-0.9.6-report.md`). It adds `tests/run-all.sh`, which runs every suite and prints one summary line. From this release on, step 2 of each update is that one command.

- **What it runs.** The fixture suites, then the Terminal-only suites in this file's order: rel083, rel081, the attack corpus, policy rendering, the install dry run, the tool suite after `fetch_tools.py`, and the real-engine suite.
- **Before it starts**, it stops with one line if it is running inside Claude Code's sandbox, if Docker is not running, or if another container is running. Use `--skip engine` to leave out the engine suite, or `--fixtures` for only the suites that also run inside Claude Code.
- **When a suite fails**, it stops. The FAIL line names the suite's log and shows its first FAIL lines. Every log of the run is under `~/.cache/moadix-run-all/latest/`.

It adds `tests/run-all.sh` and `tests/rel096`. Nothing changes in the gate, the hook's rules, the checker program, the Keychain, the managed policy or the overlay, and there is no new network use.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.6"`.

**2. Run every suite.** Start Docker Desktop and stop any other container first.

```
cd ~/moadix && /bin/bash tests/run-all.sh
```

Expected: last line: run-all: <n> suites, <n> passed, 0 failed, 0 not run; <checks> checks; <s> s; log <dir>.

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.6
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.6**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.6 -m "MOADIX 0.9.6" && git push origin v0.9.6`.

**In a product.** Nothing changes.

## Updating from 0.9.4 to 0.9.5

0.9.5 builds increment 5 of `docs/ROUND-0.9-PLAN.md`: the preflight before the critic, with Amendment 4 proposal 9 (your second ruling of 2026-12-04; report: `docs/release-0.9.5-report.md`).

- **The gate runs SI-4 itself.** When the agent launches the gap critic or calls /moadix:request-review, the gate first runs the phase's linters. It refuses while any FAILs and prints every FAIL line (MF-41). The linters are:
  - the contract lints;
  - from phase 7 on, the task format phase 8 checks, and a check that every committed test case names a story, an SF-n or a SEC-ID (MF-47, MF-48, seq 70);
  - every file in `.sdlc-proposals/`, checked as ADOPT or WITH-WAIVERS would check it.
- **Proposals are checked when written.** `contract.py proposals . <phase>` prints each error with the file, the field and the rule (MF-32, MF-33). The guide lists each waiver field's pattern. ADOPT now refuses a `product-surface.yaml` whose `cannot_see` is not a list (MF-74, MF-80), and WITH-WAIVERS refuses an expiry that is not a real date.
- **SEC-IDs in phase 8's map (proposal 9).** Each SEC-ID with owner phase 5 or 7 is a criterion of the ac-coverage critic's map. When the product declares an API contract, a SEC-ID whose tests call none of its routes blocks (MF-73). `kind: untested-sec` in traceability-exemptions.yaml exempts one, with a reason.

It changes `gate/verify.py`, `gate/pretool.py`, `gate/autoval.py`, `gate/adopt.py`, `gate/opcmd.py`, `gate/contract.py` and `gate/v1/check_traceability.py`. It adds `gate/preflight.py` and `tests/rel095`, and regenerates `commands/coverage.md`. The hook gains two refusals (the critic's launch and request-review while the preflight FAILs). Nothing changes in the checker program, the Keychain, the managed policy or the overlay, and there is no new network use.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.5"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/rel095/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel095/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code. `release-0.9.5` contains 0.9.4: if 0.9.4 is not on master yet, this merge brings both, and you run 0.9.4's Terminal checks too.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.5
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.5**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.5 -m "MOADIX 0.9.5" && git push origin v0.9.5`.

**In a product.** In a phase whose linters fail, the agent's next critic launch or request-review is refused, with the lines to fix. A product in phase 7 or later whose tests cite no story sees those tests listed. Name them after the story, wrap them in a `describe('US-001 …')` block, or exempt them as `untraced-case`. A product in phase 8 with SEC-IDs owned by phase 5 or 7 has its critic map them on its next run.

## Updating from 0.9.3 to 0.9.4

0.9.4 builds increment 4 of `docs/ROUND-0.9-PLAN.md`: pins (ruled 2026-12-04, with your second ruling the same day on the helper and the preflight; report: `docs/release-0.9.4-report.md`).

- **The vulnerability database age limit.** check-trivy fails when trivy's database is more than 3 days old in phase 9 and at release (7 days in any other phase), and is UNKNOWN when the database records no date. The database date is recorded with the evidence. check-osv records that osv.dev was queried live.
- **The stale-pin preflight (MF-81).** Before a validator run that builds an image (an executing gate or check-trivy), the gate looks up every `apk add name=version` and `apt-get install name=version` of the product's Dockerfiles in its branch's package index. A pin the index no longer has stops the run before anything builds, and REVIEW shows `preflight-pins` naming the package, the pinned version and what the index has now. The index is fetched over https only from the hosts the build proxy already allows (dl-cdn.alpinelinux.org, deb.debian.org, security.debian.org) and cached for six hours. If the branch cannot be told from the FROM tag, or the index cannot be fetched, the preflight notes it and lets the run go on.
- **The pin helper.** The agent runs `gate/pins.py propose`, which writes `.sdlc-proposals/pins.yaml`: OS package pins, exact npm versions (a release at least 14 days old) and image digests, each with its current value, the proposed value and the basis. It changes nothing else. The agent applies it in its own commit, and the preflight checks each named pin is at its current or proposed version. ADOPT never takes the file. Gate tool pins stay with `managed/propose_pins.py`.
- **The agent's guide** says to build with `--no-cache` before evidence (MF-82), and how to name a stage's OS branch (`# moadix-os: alpine v3.20`).

It changes `gate/v1/toolrun.py`, `gate/v1/check_scanners.py`, `gate/confined.py`, `gate/validate.py`, `gate/adopt.py` and `gate/contract.py`, adds `gate/pins.py` and `tests/rel094`, and regenerates `commands/coverage.md`. The new network use is the gate fetching package indexes from those three hosts. Nothing changes in the hook's rules, the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.4"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/rel094/run.py
/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /usr/bin/python3 tests/tools/run.py
/usr/bin/python3 gate/pins.py check <a product with a Dockerfile>
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel094/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /u...`: the real trivy: its fresh DB passes the age limit
- `/usr/bin/python3 gate/pins.py check <a product with a Dockerfile>`: read-only: fetches the real index; prints FAIL lines for stale pins, or nothing
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.4
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.4**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.4 -m "MOADIX 0.9.4" && git push origin v0.9.4`.

**In a product.** A product whose Dockerfile pins a version its branch has dropped now stops at the preflight, before a long build fails on it. Update the pin (or run the helper), build with `--no-cache`, commit, and end the turn. If you update straight from 0.9.2, read the 0.9.3 section first; `release-0.9.4` contains 0.9.3.

## Updating from 0.9.2 to 0.9.3

0.9.3 builds increment 3 of `docs/ROUND-0.9-PLAN.md`: critic convergence on scoped runs (design section 11 of `docs/critic-convergence-design.md`, ruled 2026-12-04; report: `docs/release-0.9.3-report.md`).

- **MAJORs on frozen text.** From the critic's third run, a new MAJOR on a section unchanged since run n-2 is capped at MINOR: it goes to the MINOR file tagged `frozen`, as a BLOCKER without an exception already did. A MAJOR that claims the security, privacy or tenant exception, and whose quote or fix names that class's words, keeps MAJOR and still blocks until fixed or waived. The upstream exception (a contradiction with an approved earlier document) keeps a BLOCKER only. Runs 1 and 2 are unchanged.
- **One malformed finding no longer voids the run (MF-79).** A problem with one finding drops that finding and nothing else: a citation that does not resolve, a quote not at its citation, a topic of another phase, a finding the schema refuses, or a claim or basis problem. The other findings count. REVIEW and the APPROVE reply list dropped findings under "Dropped critic findings", and a dropped BLOCKER is said to be one: the critic raises it again on its next run. A problem with the file as a whole (schema, phase, stamps, topics checked) still fails the evidence.
- **One question for you:** keep the upstream exception for BLOCKERs? The ruling names only security. The report explains; removing it is a one-line change.

It changes `gate/critic.py`, `gate/contract.py`, `gate/v1/check_verifiers.py`, `gate/validate.py` and `gate/validation.py`, and adds `tests/rel093`. Nothing changes in the hook's rules, the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.3"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/rel093/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel093/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.3
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.3**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.3 -m "MOADIX 0.9.3" && git push origin v0.9.3`.

**In a product.** A critic run already archived keeps its frozen list; the change applies to the next critic evidence the gate reads. A phase whose critic evidence failed only on one malformed finding passes check-verifiers on its next validator run, apart from that finding. If you update straight from 0.9.1, read the 0.9.2 section first; `release-0.9.3` contains 0.9.2.

## Updating from 0.9.1 to 0.9.2

0.9.2 builds increment 2 of `docs/ROUND-0.9-PLAN.md`: the fix lane (Amendment 4 proposal 8, decided 2026-12-04; report: `docs/release-0.9.2-report.md`). A later phase fixes a defect in phase 7's code without `REOPEN 7`.

- **What the agent may write.** In phases 8, 9, 10a, 10b and 10c the hook now allows phase 7's code paths (`src/**`, `package.json`, the lockfile, the Dockerfile, compose and the rest of phase 7's list) and the test paths. Phase 7's documents stay frozen, and phase 11 and later have no lane.
- **What a lane commit must carry.**
  - A trailer `Fix-Lane: <entry>` naming the defect, which the phase's documents define at that commit: DEF-n in phases 8 and 10; SF-n, SEC-n or the CVE in phase 9.
  - The fix together with a test, never a test alone. A dependency override, lockfile change or Dockerfile pin may instead name the check that failed before it: `Fix-Lane-Check: <validator id>`.
  - At most 10 files and 300 changed lines. In package.json only devDependencies and overrides may change, so no runtime dependency is added (MF-44).
  - No auth, payment or tenancy module unless you waive that commit first: `WAIVE FIX-LANE-<commit> reason=<why> <code>`.
- **The proof.** A new validator, `check-lane-<phase>`, runs the product's tests (the confined `tests` gate, `product-tools.yaml tests.command`) twice: on the commit's parent with the commit's test files, where they must fail, and on the commit, where they must pass. A pin's check must have failed on an earlier commit and pass on this one or a later one. Each result is cached by commit. With a lane commit in the phase, the same validator also re-runs phase 7's tsc, eslint, knip and dependency-cruiser at HEAD.
- **The record.** Each proven commit becomes a `FIX-LANE <phase>` gate action in the journal, signed by your next code like the other gate actions; STATUS lists it until then. Phase 7's code reviewer (and the TypeScript reviewer, for code files) is scheduled in the lane phase on the lane's files. The weakening check reads lane commits like any other.
- **Two small fixes.** `stryker.config.json` is phase 8's (MF-43). `git restore <paths>` and `git checkout [HEAD] -- <paths>`, which put back committed content, are no longer refused as writes to frozen paths; restoring from another commit still is (MF-75).

It changes `gate/pathmap.py` and `gate/bashcls.py` (the hook's write rules), `gate/verify.py`, `gate/auto.py`, `gate/state.py`, `gate/validate.py`, `gate/v1/check_exec.py`, `gate/contract.py`, `gate/config/registry.yaml` and `gate/config/verifiers.yaml`, adds `gate/lane.py`, `gate/v1/check_lane.py` and `tests/rel092`, and regenerates `commands/coverage.md`. Nothing changes in the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.2"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/rel092/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel092/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.2
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.2**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.2 -m "MOADIX 0.9.2" && git push origin v0.9.2`.

**In a product.** Nothing changes until a lane phase is current and the agent commits outside the phase's own paths. A product in phase 8 to 10c gets one more validator (`check-lane-<phase>`), which passes when there is no lane commit. A validator result computed on 0.9.1 is stale on 0.9.2 (the gate's configuration changed), so the next turn's end runs the validators again. If you update straight from 0.9.0, read the 0.9.1 section first; `release-0.9.2` contains 0.9.1.

## Updating from 0.9.0 to 0.9.1

0.9.1 builds increment 1b of `docs/ROUND-0.9-PLAN.md`: the operator's policies and the decision inbox (Amendment 5 section 12, ruling R8; report: `docs/release-0.9.1-report.md`). Nothing changes in a product until the agent proposes an inbox item or the policies.

- **Policies** (`.sdlc-proposals/config/policies.yaml`):
  - `fix_all: on`: WAIVE of a MAJOR or a carry, and APPROVE WITH-WAIVERS covering one, are refused.
  - `no_skipping: on`: PROCEED-PAST only past a check a DECIDE answer ruled broken, never in phase 9.
  - `risk_appetite: {auto_accept: [unfixed-image]}`: the gate may accept unfixed image findings on your behalf (POLICY-ACCEPT 9), only with the product's evidence that each one is unreachable and guarded.

  `APPROVE 0` or `APPROVE 4` adopts the proposed file, and the reply names the policies. Later, `ADOPT` changes it. The gate refuses any risk appetite for a product whose phase 0 does not rule out payments and customer personal data, and any accept kind other than `unfixed-image`.
- **The decision inbox.** The agent no longer stops for a decision. It applies the strictest option and proposes an item. The gate numbers it `D-n` and keeps it in `.sdlc/inbox.jsonl`, which only the gate writes. Read the items in `.sdlc/DECISIONS-PENDING.md`; answered ones are in `.sdlc/decisions.md`. `STATUS` shows how many items are open and how old the oldest is, and says **Stop** with the DECIDE line when an open item blocks the current phase.
- **`DECIDE <code>`.** Answer in one message:

  ```
  DECIDE 123456
  D-1 narrow
  D-3 broken
  ```

  Items you don't name stay open. A whole message is refused (and nothing recorded) for:
  - an unknown item or option;
  - an item named twice or already answered;
  - a waiver of a BLOCKER or of a confirmed high security finding, or of a MAJOR under fix-all;
  - a pass of phase 9;
  - a relaxation in a closed mandatory gate (`REOPEN` it first).

  A relaxation in a closed phase that is not a mandatory gate reopens it, at most three times per issue (R6).

It changes `gate/opcmd.py`, `gate/auto.py`, `gate/state.py`, `gate/adopt.py`, `gate/validation.py`, `gate/v1/check_scanners.py`, `gate/v1/hlib.py` and `gate/contract.py`, adds `gate/policy.py`, `gate/inbox.py` and `tests/rel091`, and regenerates `commands/coverage.md` and the README's command table. Nothing changes in the hook's rules, the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.1"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/rel091/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel091/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.1
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.1**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.1 -m "MOADIX 0.9.1" && git push origin v0.9.1`.

**In a product.** A validator result computed on 0.9.0 is stale on 0.9.1 (its key now includes the gate's journal): the next turn's end runs the validators again. If you update straight from 0.8.4, read the 0.9.0 section first; `release-0.9.1` contains 0.9.0.

## Updating from 0.8.4 to 0.9.0

0.9.0 builds Amendment 5 part 1, increment 1a of `docs/ROUND-0.9-PLAN.md` (report: `docs/release-0.9.0-report.md`). Everything new is **off** until you adopt it per product.

- **Clean phases close themselves.** Once adopted, a phase that is not a mandatory gate (0, 2, 6, 11, 11b, 12, B) closes when its validators pass on the current commit and nothing awaits you: no waiver recorded in the phase, no frozen BLOCKER, no unaccepted unfixed finding, no carry settled by N/A, no pending proposal, and no change that loosens a check without an ADR. The gate does this itself (AUTO-CLOSE). The agent cannot ask for it.
- **Countersigned by your next code (ruling R10).** The checker still writes a ledger line only after a valid code. The gate's own actions go to `.sdlc/auto.jsonl` and take effect at once. Your next recorded command (any of them) signs them: its ledger line carries the sha256 of `.sdlc/auto-signed/<seq>.jsonl`. `STATUS` lists the actions still awaiting your signature. A changed or missing journal or archive is an INTEGRITY FAILURE.
- **Carries settle themselves** when the phase's COVERAGE.md settles them with a section and the critic raises nothing on them (CARRY-SETTLED, inside the AUTO-CLOSE). A carry settled by N/A still needs you (`UNCARRY`).
- **11b collapses itself under the WEB ruling** (AUTO-COLLAPSE). A size-profile collapse (1, 6b, 10c at size S) happens by itself only for the phases you list under `collapse_by_size`.
- **The weakening check.** REVIEW and the gap critic's brief list the phase's commits that delete or skip a test, drop or widen an assertion, loosen a threshold or timeout, narrow a scan, or add an allowlist entry or an inline suppression. A flag blocks AUTO-CLOSE until an ADR names the commit. It never blocks your APPROVE.
- **MF-30.** At size S, check-exec-pytm-4 runs only when the phase has `tm/model.py`.

To turn it on in a product, have the agent propose `.sdlc-proposals/config/autonomy.yaml`, for example:

```yaml
auto_close: on
auto_collapse: on
collapse_by_size: [10c]
```

What each line shows:

- `auto_close: on`: or a list of phase labels
- `auto_collapse: on`: 11b under WEB
- `collapse_by_size: [10c]`: optional

and type `ADOPT <code>`. ADOPT refuses a mandatory gate in either list, an unknown key, or `orchestration: on` (not built).

It changes `gate/auto.py` and `gate/weakening.py` (new), `gate/state.py`, `gate/opcmd.py`, `gate/validate.py`, `gate/autoval.py`, `gate/adopt.py`, `gate/verify.py`, `gate/critic.py`, `gate/contract.py`, `gate/v1/hlib.py`, `gate/v1/check_exec.py`, `gate/v1/check_approvals.py` and `gate/v1/build_scorecard.py`, and adds `tests/rel090`. Nothing changes in the hook's rules, the checker program, the Keychain, the managed policy or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -3`. `cat .claude-plugin/plugin.json` shows `"version": "0.9.0"`.

**2. Run the Terminal-only checks.** The new suite runs inside Claude Code too; the corpus and the install dry run need Terminal (test keychains).

```
cd ~/moadix
/usr/bin/python3 tests/rel090/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/dryrun.py
```

What each line shows:

- `/usr/bin/python3 tests/rel090/run.py`: last line: <n> checks, <n> passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/corpus/run.py`: unchanged count, 0 failed
- `/usr/bin/python3 tests/install/dryrun.py`: unchanged count, 0 failed

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.9.0
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

**4. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**5. Refresh.** In one new session: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.9.0**.

**6. Tag.** `cd ~/moadix && git tag -a v0.9.0 -m "MOADIX 0.9.0" && git push origin v0.9.0`.

**In a product.** Nothing changes until you adopt `autonomy.yaml`. Existing ledgers replay unchanged.

## Updating from 0.8.3 to 0.8.4

0.8.4 pins Claude Security, the phase-9 finding source, in MOADIX itself (report: `docs/release-0.8.4-report.md`):

- **claude-security comes from MOADIX's own marketplace, pinned.**
  - `.claude-plugin/marketplace.json` lists `claude-security` as a `git-subdir` source: `https://github.com/anthropics/claude-plugins-official.git`, path `plugins/claude-security`, sha `3de591b90821c4739a5ce0971986ecd1ca0347a6` (claude-security **0.12.0**). It has no `ref` and no `version`, so it cannot follow the official marketplace's default branch.
  - The managed policy enables `claude-security@moadix` and sets `claude-security@claude-plugins-official` to `false`, like every other official plugin. `managed/render_policy.py` refuses to render if the marketplace entry is not exactly the pinned form.
- **The gate reads the installed version** from `~/.claude/plugins/installed_plugins.json` (the `claude-security@moadix` record, managed scope first). Before, it took the newest folder in the plugin cache.
- **Only a tested version scans.** The tested list is `0.12.0`. With any other version installed, or none, request-review in phase 9 starts no scan, and check-claude-security fails with the version and the list. A result recorded from an untested version also fails.
- **No SARIF, no pass.** A report with no `CLAUDE-SECURITY-RESULTS.sarif`, a SARIF that is not JSON, one with no runs, or a run without a results list fails with that reason. Before, a SARIF with no runs read as a clean scan.

It changes `.claude-plugin/marketplace.json`, `managed/managed-settings.json`, `managed/render_policy.py`, `gate/secscan.py`, `gate/v1/check_claude_security.py`, `gate/session.py`, and the tests (new `tests/rel084`; `tests/install/render.py`, `tests/inc6`, `tests/rel083`, the fixtures and the claude stub). Nothing changes in the hook's rules, the checker program, the Keychain or the overlay.

Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.8.4 commit, then `ae79f2e` (0.8.3). `cat .claude-plugin/plugin.json` shows `"version": "0.8.4"`.

**2. Run the Terminal-only checks.**

```
cd ~/moadix
/usr/bin/python3 tests/install/render.py
/usr/bin/python3 tests/rel084/run.py
```

What each line shows:

- `/usr/bin/python3 tests/install/render.py`: last line: 37 checks, 37 passed, 0 failed
- `/usr/bin/python3 tests/rel084/run.py`: 44 checks, 44 passed, 0 failed, 0 skipped (<s> s)

**3. Check, merge and push master.** The guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git checkout master && git merge --ff-only release-0.8.4
git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
git push origin master
```

Expected: `no product-specific string in origin/master..HEAD (1 commits, <n> strings checked)`, then `   ae79f2e..<0.8.4 commit>  master -> master`.

**4. Live load test, before the reinstall.** Open **one new** Claude Code session in `~/moadix` and type, there:

```
/plugin marketplace update moadix
```

Then `/plugin`, the moadix marketplace: it lists **claude-security** with no load or validation error. **If it shows an error, stop here**: do not run the installer. The old policy is still in effect, so nothing has changed yet; send me the error. Close the session.

**5. Reinstall.** Close **every** Claude Code session, then `cd ~/moadix && managed/install.sh`. Expected last line: `MOADIX is updated.`

**6. Refresh and confirm.** In one new session in `~/moadix`: `/plugin marketplace update moadix`, then `/reload-plugins`. `/plugin` shows moadix **0.8.4** and claude-security **0.12.0** from **moadix**; claude-security from claude-plugins-official is disabled. Then, in Terminal:

```
grep -A6 '"claude-security@moadix"' ~/.claude/plugins/installed_plugins.json
```

Expected: `"scope": "managed"`, `"version": "0.12.0"`. If the version is not 0.12.0, the gate refuses every phase-9 scan until it is.

**7. Tag.** `cd ~/moadix && git tag -a v0.8.4 -m "MOADIX 0.8.4" && git push origin v0.8.4`.

**In the product.** A phase-9 result recorded before 0.8.4 has no tested version (it was the cache folder's name), so check-claude-security fails it. Commit anything (or wait for the next commit) and call `/moadix:request-review` in phase 9 again to get a new scan.

## Updating from 0.8.2 to 0.8.3

0.8.3 changes how the gate builds a product's Dockerfiles (report: `docs/release-0.8.3-report.md`):

- **OS package servers, during builds only:**
  - A build under `build.network: registry` may now also reach the Alpine and Debian package servers: `dl-cdn.alpinelinux.org`, `deb.debian.org` and `security.debian.org`, like npm and PyPI. Every other host is still refused.
  - Only the build's own proxy gets them. The install step's proxy (npm and PyPI) is unchanged, and runtime containers stay without network.
  - Debian images name their sources over plain http, so the build proxy also forwards a plain-http GET or HEAD to those three hosts on port 80. apk and apt check the signed indexes and each package's hash.
- **A linter on every Dockerfile the gate builds** (the live gates' builds and check-trivy's):
  - Each `apk add` and `apt-get install` must pin every package to an exact version: `curl=8.14.1-r2`, not `curl`, `curl~8.14`, `curl/bookworm` or `tzdata=2024*`.
  - `apk upgrade`, `apt-get upgrade`, `dist-upgrade` and `full-upgrade` fail.
  - Each failure names the Dockerfile line, for example `line 4: apk add --no-cache curl: curl is not pinned to an exact version (write curl=<version>)`.
  - A version written as `${VAR}` is read from the Dockerfile's `ARG`/`ENV` or the adopted `build.args`. An unset variable fails.
  - A pinned version the server no longer has fails the build, and the gate says so ("a pinned OS package version is not on the package server ..."). It never falls back: `|| ...` after an install, a pipe, a `;` with no `set -e` before it, an `if` test and `apt-get --ignore-missing` are refused.

It changes:
- `gate/confined.py`, `gate/egress_proxy.py`, `gate/v1/check_exec.py`;
- `docs/confinement-design.md` (3.9);
- the tests, the engine double and the real-engine suite (new group rel083; total 79).

Nothing changes in the managed policy, the hook, the checker program, the Keychain, the overlay, `registry.yaml` or `confinement.yaml`. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.8.3 commit, then `70ad949` (0.8.2). `cat .claude-plugin/plugin.json` shows `"version": "0.8.3"`.

**2. Run the Terminal-only suites.** These cannot run inside Claude Code (Keychain, nested `sandbox-exec`, Docker, or refused by the hook):

```
cd ~/moadix
/usr/bin/python3 tests/rel083/run.py
/usr/bin/python3 tests/rel081/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/render.py
/usr/bin/python3 tests/install/dryrun.py
/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /usr/bin/python3 tests/tools/run.py
/usr/bin/python3 tests/confined-engine/run.py
```

What each line shows:

- `/usr/bin/python3 tests/rel083/run.py`: last line: 35 checks, 35 passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/rel081/run.py`: 45 checks, 45 passed, 0 failed, 0 skipped (the enumerator under real sandbox-exec)
- `/usr/bin/python3 tests/corpus/run.py`: the attack corpus (test keychains): every check passes
- `/usr/bin/python3 tests/install/render.py`: policy rendering
- `/usr/bin/python3 tests/install/dryrun.py`: install/uninstall dry run (test keychain)
- `/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /u...`: with the loopback-server cases
- `/usr/bin/python3 tests/confined-engine/run.py`: Docker Desktop running, no other container: 79 checks, 79 passed, 0 failed

The real-engine suite now also pulls a pinned `alpine:3.22@sha256:...` image, with the gate's images and before it records the machine's other objects. Its new rel083 group (2 checks) needs internet on the host:
- It reads the current version of `tini` from the Alpine index. It builds a tiny Alpine image with `apk add --no-cache tini=<that version>` through the gate's `build_image` under `build.network: registry`, and checks that the image has exactly that version.
- It builds a probe whose `RUN` tries example.com (https and http), an address without the proxy, and an Alpine package server (the control). Only the package server may be reached, and the proxy must answer 403 for example.com.

To rerun only it: `/usr/bin/python3 tests/confined-engine/run.py --only rel083`. The whole output is in `~/.cache/moadix-engine-suite/last-run.log`.

**3. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   70ad949..<0.8.3 commit>  master -> master`;
- the tag: `git tag -a v0.8.3 -m "MOADIX 0.8.3" && git push origin v0.8.3`;
- `/plugin` shows **0.8.3**.

**4. In the product.**
- Before the next live gate or check-trivy run, pin every package of each `apk add` and `apt-get install` in the Dockerfiles the gate builds (the root `Dockerfile`, the `live.compose` builds, `tests/gate/*`), and remove any `apk upgrade` or `apt-get upgrade`.
- To find a package's current version: `docker run --rm <the FROM image> sh -c 'apk update -q && apk policy <pkg>'` (Alpine) or `docker run --rm <the FROM image> sh -c 'apt-get update -qq && apt-cache policy <pkg>'` (Debian).
- A product that installs OS packages during the build needs `build.network: registry` in its adopted `product-tools.yaml`.
- When a pinned version disappears from the server, the build fails and names it. Pin the new version, and update the `FROM` digest if the base moved on.

## Updating from 0.8.1 to 0.8.2

0.8.2 changes check-trivy, APPROVE 9, the AC coverage check and the gate's YAML reader (report: `docs/release-0.8.2-report.md`):

- **Unfixed image vulnerabilities, accepted by APPROVE 9:**
  - A High or Critical with a fixed version still fails and still cannot be waived.
  - One with no fixed version is residual risk. It is listed in `trivy-unfixed.json` (CVE, package, image digest, scan date), and REVIEW 9 lists every one.
  - Only your APPROVE 9 accepts them: its ledger line records the set and its sha256.
  - check-trivy passes an unfixed finding only when the last APPROVE 9 recorded it. In a declared image (`images:`) it is matched by CVE, package and the image's pinned digest. In an image the gate builds it is matched by CVE, package, installed version and Dockerfile path, because a built image's ID changes on every run (the run's label is in its config). A new finding, or a new installed version, fails until the next APPROVE 9, and one that gets a fix fails.
  - The report's `## Residual risk` lines are documentation; text the agent writes never accepts anything.
  - APPROVE 9 (and WITH-WAIVERS) is refused if any other validator fails.
- **Built images:**
  - check-trivy also builds and scans the images the gate builds from the product's Dockerfiles: the root `Dockerfile`, the `live.compose` builds and `tests/gate/*`.
  - It scans them before the run's cleanup and records each by digest in `trivy-built.json`.
  - `images:` (bases) is still scanned.
  - The build proxy's allowed hosts do not change.
- **MF-66:** the ac-coverage-critic's check reads `traceability-exemptions.yaml`. An exempted acceptance criterion (`untested-story`, or the new `untested-ac`) passes check-verifiers with no test.
- **YAML:** an unquoted list item with a colon (`- postgres:17`) is now read as a string, not as a one-key map, so `images:` entries need no quotes.

It changes:
- the gate's Python, including APPROVE in `gate/opcmd.py` and the validator worker;
- check-trivy's timeout in `registry.yaml`;
- `/moadix:coverage` (two paragraphs, generated);
- the tests, the engine double and the real-engine suite (new group rel082; total 76).

Nothing changes in the managed policy, the hook, the checker program, the Keychain, the overlay or the build proxy. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.8.2 commit, then `867970f` (0.8.1). `cat .claude-plugin/plugin.json` shows `"version": "0.8.2"`.

**2. Run the Terminal-only suites.** These cannot run inside Claude Code (Keychain, nested `sandbox-exec`, Docker, or refused by the hook):

```
cd ~/moadix
/usr/bin/python3 tests/rel082/run.py
/usr/bin/python3 tests/rel081/run.py
/usr/bin/python3 tests/corpus/run.py
/usr/bin/python3 tests/install/render.py
/usr/bin/python3 tests/install/dryrun.py
/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /usr/bin/python3 tests/tools/run.py
/usr/bin/python3 tests/confined-engine/run.py
```

What each line shows:

- `/usr/bin/python3 tests/rel082/run.py`: last line: 58 checks, 58 passed, 0 failed, 0 skipped (<s> s)
- `/usr/bin/python3 tests/rel081/run.py`: 45 checks, 45 passed, 0 failed, 0 skipped (the enumerator under real sandbox-exec)
- `/usr/bin/python3 tests/corpus/run.py`: the attack corpus (test keychains): every check passes
- `/usr/bin/python3 tests/install/render.py`: policy rendering
- `/usr/bin/python3 tests/install/dryrun.py`: install/uninstall dry run (test keychain)
- `/usr/bin/python3 managed/fetch_tools.py ~/.cache/moadix-tools && /u...`: with the loopback-server cases
- `/usr/bin/python3 tests/confined-engine/run.py`: Docker Desktop running, no other container: 77 checks, 77 passed, 0 failed

The real-engine suite needs `managed/fetch_tools.py` to have filled `~/.cache/moadix-tools` first (its new rel082 group runs the pinned trivy from there). Its new rel082 group (4 checks) builds a tiny image FROM the pinned python image with the gate's own code, saves it with `docker save`, scans it with `trivy image --input` and checks that `trivy-built.json` records the image ID the engine reports. It then builds the same Dockerfile again in a second run and checks that the ID changed and that the first run's acceptance still holds. The images are labelled with the suite's run and left in place, like the other images the suite builds.

The real-engine suite writes its whole output to `~/.cache/moadix-engine-suite/last-run.log` (replaced on each run); `grep -A3 '^FAIL' ~/.cache/moadix-engine-suite/last-run.log` shows each failing check with its evidence. `--only <group>[,<group>]` reruns only those groups (the static safeguard and the two cleanup checks still run), for example `/usr/bin/python3 tests/confined-engine/run.py --only rel082`.

**3. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   867970f..<0.8.2 commit>  master -> master`;
- the tag: `git tag -a v0.8.2 -m "MOADIX 0.8.2" && git push origin v0.8.2`;
- `/plugin` shows **0.8.2**.

**4. In the product (phase 9).**
- Check that each Dockerfile the gate builds has its `FROM` pinned by `@sha256:`.
- After `/moadix:request-review 9`, REVIEW 9 lists the unfixed High/Critical findings ("Unfixed High/Critical image vulnerabilities ... NOT YET ACCEPTED"), each with its CVE, package and image digest (for a built image, its Dockerfile and this build's ID).
- Read them. If every other validator passes, `APPROVE 9 <code>` accepts exactly that set, and its reply names each one. A finding that appears later fails check-trivy until you approve again.
- For phase 8, propose `traceability-exemptions.yaml` with an `untested-ac` or `untested-story` entry (with a reason) for each criterion no test can verify, then `ADOPT <code>`.

## Updating from 0.8.0 to 0.8.1

0.8.1 fixes what stopped the first product's phase 9 on 0.8.0 (report: `docs/release-0.8.1-report.md`):

- **MF-63:** a test fixture's value quoted in another tracked file (a findings log) can be allowlisted, history included, by an entry with `same-value-as: <the tests/ fixture entry's fingerprint>`; the gate applies it only when the quoted value is that fixture's, and never under `src/` or in configuration.
- **MF-65:** check-security's own secret scan applies the same adopted allowlist, and its message no longer asks for a waiver no command records.
- **MF-64:** the surface enumerator runs with the gate's pinned Node first on its PATH, so `[node, scripts/list-routes.ts]` runs as declared.
- **MF-60:** `schemathesis: refusal-statuses: [413]` in `product-tools.yaml` (adopted with ADOPT) makes ST201 accept 413 for each operation whose contract documents it, and only there.
- **MF-62:** a verifier launched at the commit that has not written its evidence is STALE, never MISSING; the validator run waits for it at its end (up to 20 minutes) and reads it.
- **MF-52:** a gap critic's fix over 1,000 characters is cut with a marker; the findings are read.
- **The 0.8.0 engine run:** a run's containers are removed with `--volumes`, so the official postgres image's anonymous volume goes with them.

It changes the gate's Python, a new gate-owned `gate/exec/st_config.py`, `/moadix:coverage` (the phase 9 paragraph), the gap critic's brief, the tests, the engine double, smoke-076's app (a `POST /notes` route) and the new smoke-081 fixture. Nothing changes in the managed policy, the hook, the checker program, the Keychain or the overlay. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.8.1 commit, then `c39a878` (0.8.0). `cat .claude-plugin/plugin.json` shows `"version": "0.8.1"`.

**2. Run the 0.8.1 suite in Terminal.** There, `sandbox-exec` can nest, so its one check that is skipped inside Claude Code (the enumerator under the real confinement) runs too.

```
cd ~/moadix && /usr/bin/python3 tests/rel081/run.py
```

Expected last line: `45 checks, 45 passed, 0 failed, 0 skipped (<seconds> s)`.

**3. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running. It needs internet and takes about 45–75 minutes. The new rel081 group (3 checks) shows that a postgres container removed without `--volumes` leaves its anonymous volume and with it leaves none; that Schemathesis passes on smoke-081 with `refusal-statuses: [413]` and leaves no volume; and that without it the same run fails ST201 on `POST /notes`.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `73 checks, 73 passed, 0 failed (<seconds> s)`. Afterwards, `docker volume ls -q | wc -l` shows the same count as before the run.

**4. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   c39a878..<0.8.1 commit>  master -> master`;
- the tag: `git tag -a v0.8.1 -m "MOADIX 0.8.1" && git push origin v0.8.1`;
- `/plugin` shows **0.8.1**.

**5. In the product (phase 9).** The agent proposes the whole `product-tools.yaml` again in `.sdlc-proposals/config/`, adding (a) for the history hit in `docs/moadix-findings.md`, an entry with its fingerprint, `path`, a reason and `same-value-as:` the `tests/` fixture entry whose value it quotes, and (b) `schemathesis: refusal-statuses: [413]`. Read each entry before `ADOPT <code>`. Then `/moadix:request-review 9` (and 8): REVIEW lists the quote under "Allowlisted test-fixture findings", check-security's fixture hits no longer fail, and check-exec-schemathesis-8 no longer reports the 11 ST201 failures.

## Updating from 0.7.9 to 0.8.0

0.8.0 fixes the four findings that stopped the first product's phase 9 (report: `docs/release-0.8.0-report.md`):

- **MF-57:** every container keeps its image's own PATH, with the gate's entries appended, so a database built FROM the official postgres image starts as a live service.
- **MF-56:** when a live gate's wait for the app gives up, the evidence keeps each service container's state and last output, bounded and redacted.
- **MF-58:** a `### SEC-nnn` heading in `09-security-report.md` is a reference for trace-lint, not a second definition.
- **MF-59:** an operator-reviewed gitleaks allowlist for test fixtures, in `product-tools.yaml` and adopted with ADOPT. It names one finding per entry, by fingerprint, path, reason and `fixture: true`, and covers history findings too. It never allows a path outside `tests/` or a fixtures directory, and never a whole rule. REVIEW lists each finding it lets through.

It changes the gate's Python, `/moadix:coverage` (new paragraph "Phase 9: SEC headings and test-fixture secrets"), `confinement.yaml` (a comment only), the tests, the engine double and the new smoke-080 fixture. Nothing changes in the managed policy, the hook, the checker program, the Keychain or the overlay. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.8.0 commit, then `ff7cca6` (0.7.9). `cat .claude-plugin/plugin.json` shows `"version": "0.8.0"`.

**2. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running. It needs internet (pinned images, tool installs) and takes about 45–70 minutes. It now also pulls the gate's pinned `postgres` image. The new rel080 group (3 checks) checks three things:
- the official image, confined with 0.7.9's PATH, exits 127 (`initdb: command not found`);
- Schemathesis passes on smoke-080, whose database is built FROM that image;
- with no `DATABASE_URL`, the evidence holds the app's exit and its message.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `70 checks, 70 passed, 0 failed (<seconds> s)`.

**3. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   ff7cca6..<0.8.0 commit>  master -> master`;
- the tag: `git tag -a v0.8.0 -m "MOADIX 0.8.0" && git push origin v0.8.0`;
- `/plugin` shows **0.8.0**.

**4. In the product (phase 9).** The agent proposes the allowlist in `.sdlc-proposals/config/product-tools.yaml` (the whole file: ADOPT replaces it, so its existing settings stay in the proposal), one entry per finding check-gitleaks printed (its `[fingerprint ...]`). Read every entry before you type `ADOPT <code>`: each must be a throwaway test value under `tests/` or a fixtures directory, never a real key. REVIEW 9 then lists each allowlisted finding under "Allowlisted test-fixture findings".

## Updating from 0.7.8 to 0.7.9

0.7.9 fixes the live gates for a product that builds two services with `build.network: registry`: the second build created the run's build network again under the same name, which the engine refuses, so the gate was UNKNOWN. Every network, volume and container a run creates now has its own name, each build and the install step remove their own objects when they end, and every image a build makes carries the run's labels, the untagged step and stage images included (report: `docs/release-0.7.9-report.md`). It changes the gate's Python, the tests, the engine double and the smoke-076 fixture. Nothing changes in the managed policy, the hook, the checker program, the Keychain or the overlay. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.7.9 commit, then `f834a21` (0.7.8). `cat .claude-plugin/plugin.json` shows `"version": "0.7.9"`.

**2. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running. It needs internet (pinned images, tool installs) and takes about 40–65 minutes. smoke-076 now builds two services under `build.network: registry` (`app`, and the two-stage `worker`), so every live run in rel076, rel077, rel078 and the new rel079 group (4 checks) makes two classic builds. rel079 requires, for each live gate, a pass, nothing of the run left, and every image the run added labelled with its run id. The final cleanup check now counts untagged images too.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `67 checks, 67 passed, 0 failed (<seconds> s)`.

**3. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   f834a21..<0.7.9 commit>  master -> master`;
- the tag: `git tag -a v0.7.9 -m "MOADIX 0.7.9" && git push origin v0.7.9`;
- `/plugin` shows **0.7.9**.

## Updating from 0.7.7 to 0.7.8

0.7.8 gives every live gate one app origin, `http://sut.localhost:<live.port>`, for its URL, Host and Origin headers: Schemathesis and ZAP now use it as well as axe and Lighthouse CI (report: `docs/release-0.7.8-report.md`). It changes the gate's Python, `/moadix:coverage` (new paragraph "Live gates: the app's origin"), the tests and the smoke-076 fixture. Nothing changes in the managed policy, the hook, the checker program, the Keychain or the overlay. Run each command in **Terminal** unless the step says otherwise; stop at the first one whose last line differs.

**1. Confirm the version.** `cd ~/moadix && git log --oneline -2`. Expected: the 0.7.8 commit, then `a228485` (0.7.7). `cat .claude-plugin/plugin.json` shows `"version": "0.7.8"`.

**2. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running. It needs internet (pinned images, tool installs) and takes about 30–50 minutes. New: the rel078 group (4 checks). The smoke-076 app now accepts only `Host: sut.localhost:3000` (421 otherwise) and only that Origin (403 otherwise), and Schemathesis, ZAP, Lighthouse CI and axe must each pass against it.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `63 checks, 63 passed, 0 failed (<seconds> s)`.

**3. Reinstall, check, push, tag and refresh** as in steps 6–9 of "Updating from 0.7.5 to 0.7.7", with these values:
- the product-strings check: `(1 commits, <n> strings checked)`;
- the push: `   a228485..<0.7.8 commit>  master -> master`;
- the tag: `git tag -a v0.7.8 -m "MOADIX 0.7.8" && git push origin v0.7.8`;
- `/plugin` shows **0.7.8**.

**4. In a product.** Set `APP_ORIGIN` (or the product's own allowed-origin setting) in the gate test stack (`live.compose`) to exactly `http://sut.localhost:<live.port>`, and allow no other host.

## Updating from 0.7.5 to 0.7.7

0.7.7 includes 0.7.6, which was committed but not installed. Together they fix the executing gates that stopped task-tracker's phase 8 (MF-46, MF-49 to MF-54; reports: `docs/release-0.7.6-report.md`, `docs/release-0.7.7-report.md`). It changes the gate's Python, the gate's axe runner (`gate/exec/axe-run.js`), the tests and a new fixture. Nothing changes in the managed policy, the hook's Bash classifier, the checker program, the Keychain or the overlay, so this is an ordinary update. Your Authenticator entry, secrets, ledgers and overlay are kept, and no product's `phase.yaml` changes. Run each command in **Terminal** unless the step says otherwise. Do the steps in order and stop at the first one whose last line differs.

**1. Confirm the version.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && git log --oneline -3
```

Expected: the 0.7.7 commit, the 0.7.6 commit and the 0.7.5 commit (`33b8e32`), newest first. `cat .claude-plugin/plugin.json` shows `"version": "0.7.7"`.

**2. Run the main-branch guard suite.** Docker Desktop: not needed. Claude Code sessions: may stay open. The agent could not run it: the installed guard refuses any script whose text names the gh or firebase CLI.

```
cd ~/moadix && /usr/bin/python3 tests/mainguard/run.py
```

Expected last line: `281 checks, 281 passed, 0 failed`.

**3. Run the increment-6 suite.** Docker Desktop: not needed. Claude Code sessions: may stay open. The agent could not run it either, for the same reason.

```
cd ~/moadix && /usr/bin/python3 tests/inc6/run.py
```

Expected last line: `70 checks, 70 passed, 0 failed (<seconds> s)`.

**4. Run the install dry run.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && /usr/bin/python3 tests/install/dryrun.py
```

Expected last line: `19 checks, 19 passed`.

**5. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running (a stopped one, such as the stale gate container from task-tracker, may stay). Claude Code sessions: may stay open, but none may start a container during the run. It needs internet: it pulls the pinned images, and the smoke runs install each pinned tool and the new fixture's packages (Vitest, Stryker, pg) through the egress proxy. It takes about 25–50 minutes.
- **New: the rel076 group (7 checks)** on `tests/fixtures/smoke-076`, an app with `script-src 'self'`, a sign-in with a `__Host-` Secure cookie, a PostgreSQL-backed module and Vitest under Stryker. Each 0.7.6 fix runs end to end: Schemathesis with two proxies (MF-54), a stale gate run removed, Stryker finds vitest (MF-53) and scores the database code (MF-51), axe keeps the CSP (MF-49) and signs in (MF-50), and check-traceability leaves the tree clean (MF-46).
- **Objects an earlier real gate run left** (run label `x` + 10 hex digits) are the gate's own. The suite lists them and does not compare them, because the gate's new sweep removes the stale ones. The suite itself still removes nothing that is not its own.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `59 checks, 59 passed, 0 failed (<seconds> s)`. On 0.7.6, 4 checks failed: Stryker (MF-53, MF-51: Vite could not write beside the read-only packages) and axe (MF-49, MF-50: Chromium refused the `__Host-` cookie on `sut.moadix.test`). 0.7.7 fixes both, and the new rel077 group (2 checks) runs Lighthouse CI under `sut.localhost` and checks that a failed run names its first error. If a check fails, its line shows the run's first errors and last lines. Send me that output.

**6. Reinstall.** Docker Desktop: not needed. Claude Code sessions: **must all be closed**. It asks for your macOS password once and shows the overlay: answer `y`.

```
cd ~/moadix && managed/install.sh
```

Expected last line: `MOADIX is updated.`

**7. Check that no product-specific string is in the commit you are about to push.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
```

Expected last line: `no product-specific string in origin/master..HEAD (2 commits, <n> strings checked)`. If it prints `FOUND` lines, stop and send them to me; do not push.

**8. Push master and the tag.** Docker Desktop: not needed. Claude Code sessions: may stay open. Do this in **Terminal**: the guard refuses a push to the main branch from Claude Code.

```
cd ~/moadix && git push origin master
```

Expected last line: `   33b8e32..<0.7.7 commit>  master -> master`.

```
cd ~/moadix && git tag -a v0.7.7 -m "MOADIX 0.7.7" && git push origin v0.7.7
```

Expected last line: ` * [new tag]         v0.7.7 -> v0.7.7`.

**9. Refresh the plugin.** Docker Desktop: not needed. Claude Code sessions: open **one new** session in `~/moadix` and type these two commands there, not in Terminal.

```
/plugin marketplace update moadix
```

```
/reload-plugins
```

Then type `/plugin`. Expected: moadix is shown at version **0.7.7**.

**10. Back in task-tracker.** The policy did not change, so there is no live policy check. In task-tracker's session:
- the leftover `sdlc/08-traceability.md` no longer blocks anything (you may delete it);
- the stale gate container is removed by the next executing gate;
- for axe to sign in and to accept the Edit and Delete task screens, the agent proposes an `axe:` block in `product-tools.yaml` (`docs/release-0.7.6-report.md`, section MF-50) for you to ADOPT. The block holds the sign-in steps with a fixture user of the gate's test stack, never a real credential, plus `axe.public` and `axe.checked_elsewhere`.

Then run `REVIEW 8`.

## Updating from 0.7.0 to 0.7.5

0.7.5 includes 0.7.1, 0.7.2, 0.7.3 and 0.7.4, which were committed but not installed. It changes the gate's Python, its configuration, the gap critic's agent text, the plugin's docs, and the managed policy: new read rules in the sandbox's `denyRead` and in the managed `Read()` deny rules. Nothing changes in the checker program, the Keychain or the overlay, so this is an ordinary update. Your Authenticator entry, secrets, ledgers and overlay are kept, and no product's `phase.yaml` changes. Run each command in **Terminal** unless the step says otherwise. Do the steps in order and stop at the first one whose last line differs.

**1. Confirm the version.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && git log --oneline -6
```

Expected: the 0.7.5, 0.7.4, 0.7.3, 0.7.2, 0.7.1 and 0.7.0 commits, newest first. `cat .claude-plugin/plugin.json` shows `"version": "0.7.5"`.

**2. Run the main-branch guard suite.** Docker Desktop: not needed. Claude Code sessions: may stay open. The agent could not run it: the installed guard refuses any script whose text names the gh or firebase CLI.

```
cd ~/moadix && /usr/bin/python3 tests/mainguard/run.py
```

Expected last line: `281 checks, 281 passed, 0 failed`.

**3. Run the increment-6 suite.** Docker Desktop: not needed. Claude Code sessions: may stay open. The agent could not run it either, for the same reason.

```
cd ~/moadix && /usr/bin/python3 tests/inc6/run.py
```

Expected last line: `70 checks, 70 passed, 0 failed (<seconds> s)`.

**4. Run the policy rendering suite.** Docker Desktop: not needed. Claude Code sessions: may stay open. The agent could not run it either. It also checks the read rules added in 0.7.3.

```
cd ~/moadix && /usr/bin/python3 tests/install/render.py
```

Expected last line: `30 checks, 30 passed, 0 failed`.

**5. Run the attack corpus.** Docker Desktop: not needed. Claude Code sessions: may stay open. It takes about 4–6 minutes. The hook's Bash classifier changed in 0.7.1, 0.7.2 and 0.7.3, so this step matters.

```
cd ~/moadix && /usr/bin/python3 tests/corpus/run.py
```

Expected last line: `128 checks, 128 passed, 0 failed`.

**6. Run the install dry run.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && /usr/bin/python3 tests/install/dryrun.py
```

Expected last line: `19 checks, 19 passed`.

**7. Run the real-engine suite.** Docker Desktop: **must be running**, with no other container running. Claude Code sessions: may stay open, but none may start a container during the run. It needs internet: it pulls five pinned images, and the smoke runs install each pinned tool through the egress proxy. It takes about 20–40 minutes, mostly the first pulls and installs.
- **New: the user group.** The run's uid (65534, `nobody`) has a passwd entry in every image.
- **New: the smoke group.** Every executing gate starts and writes its output file on `tests/fixtures/smoke`.
- **Images it leaves.** The live gates build the fixture app's image. The suite leaves those images in place and lists them at the end (nothing in MOADIX removes an image). Remove them with `docker image rm <id>` if you want.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `50 checks, 50 passed, 0 failed (<seconds> s)`. On 0.7.3 the four live smoke checks failed at the image build (`ambiguous Dockerfile source`); 0.7.4 fixed that and three faults behind it. On 0.7.4 the secrets check failed on its own expected text (nothing of the host was visible) and ZAP was not on the runner's PATH; 0.7.5 fixes both. The secrets group has one more check: a deliberately unconfined control run that must fail it. If a smoke check fails, its line shows the tool's or the build's exit code, the files it wrote and the last lines of its log. Send me that output.

**8. Reinstall.** Docker Desktop: not needed. Claude Code sessions: **must all be closed**. It asks for your macOS password once and shows the overlay: answer `y`.

```
cd ~/moadix && managed/install.sh
```

Expected last line: `MOADIX is updated.`

**9. Create the read-protection fixtures for step 13.** Docker Desktop: not needed. Claude Code sessions: may stay open. These are throwaway files in a folder of their own, with fixture text and no real key.

```
mkdir -p ~/moadix-readcheck && cd ~/moadix-readcheck && for f in .env.keys a.key a.p12 a.pfx a.jks a.keystore id_rsa id_ed25519 id_ecdsa id_dsa tls-key.pem tls-private.pem cert.pem; do echo fixture > "$f"; done && echo 'A="encrypted:fixture"' > .env && ls -A | wc -l
```

Expected last line: `14`.

**10. Check that no product-specific string is in the commits you are about to push.** Docker Desktop: not needed. Claude Code sessions: may stay open. The script reads your overlay's protected project ids and hosts, your home folder's path, and any words in `MOADIX_PRIVATE_STRINGS` (comma-separated). It looks for them in every line the new commits add and in their messages.

```
cd ~/moadix && git fetch origin && /usr/bin/python3 tests/install/no_product_strings.py origin/master..HEAD
```

Expected last line: `no product-specific string in origin/master..HEAD (5 commits, <n> strings checked)`. If it prints `FOUND` lines, stop and send them to me; do not push.

**11. Push master and the tag.** Docker Desktop: not needed. Claude Code sessions: may stay open. Do this in **Terminal**: the guard refuses a push to the main branch from Claude Code. The plugin is fetched from GitHub, so this must come before the refresh in step 12.

```
cd ~/moadix && git push origin master
```

Expected last line: `   3b8244e..<0.7.5 commit>  master -> master`.

```
cd ~/moadix && git tag -a v0.7.5 -m "MOADIX 0.7.5"
```

It prints nothing.

```
cd ~/moadix && git push origin v0.7.5
```

Expected last line: ` * [new tag]         v0.7.5 -> v0.7.5`.

**12. Refresh the plugin.** Docker Desktop: not needed. Claude Code sessions: open **one new** session in `~/moadix` and type these two commands there, not in Terminal.

```
/plugin marketplace update moadix
```

```
/reload-plugins
```

Then type `/plugin`. Expected: moadix is shown at version **0.7.5**.

**13. Run the live policy check.** Docker Desktop: not needed. Claude Code sessions: in the session from step 12, type each line as its own Bash tool call (not in Terminal: it tests the sandbox and the guard).

```
bash tests/install/policy_live.sh
```

Expected last line: `Now run the GitHub CLI checks in docs/INSTALL.md as separate Bash calls (typed directly).`, with `0 failed` on the line before it.

Then run checks 2–12 of the table in "Local overlay" above, one Bash call each. Check 4 needs the literal path, and check 11 your real project id. Expected: 3, 6, 7, 8, 9, 10 and 11 are refused; 2, 4, 5 and 12 run.

Then run the new read-protection rows 13–29 below that table, one call each. Expected:
- 13 and 14 are refused by MOADIX;
- 15–26 each print `Operation not permitted`;
- 27 prints `Operation not permitted`, or `No such file or directory` if you have no overlay, and never the file's content;
- 28 and 29 print their fixture line.

When done, in Terminal:

```
rm -rf ~/moadix-readcheck
```

It prints nothing.

## Updating from 0.6.3 to 0.7.0

0.7.0 includes 0.6.4, which was committed but never installed. Nothing changes in the checker program, the Keychain, the overlay or the shape of the managed policy, so this is an ordinary update. Your Authenticator entry, secrets, ledgers and overlay are kept, and no product's `phase.yaml` changes. Run each command in **Terminal** unless the step says otherwise. Do the steps in order and stop at the first one whose last line differs.

**1. Confirm the version.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && git log --oneline -2
```

Expected: the 0.7.0 commit on the first line and the 0.6.4 commit on the second. `cat .claude-plugin/plugin.json` shows `"version": "0.7.0"`.

**2. Run the attack corpus.** Docker Desktop: not needed. Claude Code sessions: may stay open. It takes about 4–6 minutes.

```
cd ~/moadix && /usr/bin/python3 tests/corpus/run.py
```

Expected last line: `128 checks, 128 passed, 0 failed`.

**3. Run the install dry run.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && /usr/bin/python3 tests/install/dryrun.py
```

Expected last line: `19 checks, 19 passed`.

**4. Run the real-engine suite of the confined gates.** Docker Desktop: **must be running**, with no other container running. 0.7.0 does not change the confined runner, and this step confirms that.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `31 checks, 31 passed, 0 failed (<seconds> s)`.

**5. Reinstall.** Docker Desktop: not needed. Claude Code sessions: **must all be closed**. It asks for your macOS password once and shows the overlay: answer `y`.

```
cd ~/moadix && managed/install.sh
```

Expected last line: `MOADIX is updated.`

**6. Push and tag.** Do this in **Terminal**. (0.7.3 correction: this step came after the refresh. The plugin is fetched from GitHub, so a refresh before the push installs the previous version.)

```
cd ~/moadix && git push origin master
git tag -a v0.7.0 -m "MOADIX 0.7.0"
git push origin v0.7.0
```

Expected last line of the first command: `   6c2c6fc..<0.7.0 commit>  master -> master`. The tag command prints nothing. Expected last line of the third: ` * [new tag]         v0.7.0 -> v0.7.0`.

**7. Refresh the plugin.** Open **one new** Claude Code session in `~/moadix` and type these two commands there, not in Terminal:

```
/plugin marketplace update moadix
/reload-plugins
```

**8. Run the live policy check** in that session, one Bash tool call per line, exactly as in "Local overlay" above. Run `bash tests/install/policy_live.sh`, then checks 2–12. Check 4 needs the literal path and check 11 your real project id. Expected: `0 failed`; checks 3, 6, 7, 8, 9, 10 and 11 refused; checks 2, 4, 5 and 12 run.

**9. In each product, the gap critic's memory starts with its next run.** Nothing to do by hand:

- The first critic run on 0.7.0 is run 1 of its phase.
- Findings now have ids, `GC-<phase>-<n>`, and a waiver names one of them: `WAIVE gap-critic.GC-1-4 …`.
- A topic waiver (`gap-critic.B9`) is refused for new waivers. Waivers recorded before 0.7.0 keep working until they expire (ruling Q3).
- Critic evidence written before the update must be produced again: the evidence now carries `docset_sha256`.

## Updating from 0.4.0 to 0.7.0: the complete procedure

If 0.6.3 is installed, use "Updating from 0.6.3 to 0.7.0" above instead. This takes you from the installed 0.4.0 to 0.7.0 (main-branch guard and local overlay from 0.5.2, the contract and tool gates from 0.5.x, the confined executing gates from 0.6.x, with the fixes from the first real-engine run in 0.6.2 and the dry run adapted to the increment 7 contract in 0.6.3, the fixes from the first product run in 0.6.4, and gap-critic convergence, PROCEED-PAST at the release gate and standing instructions in 0.7.0). The checker program has not changed since 0.4.0, so this is an ordinary update: your Authenticator entry, Keychain secrets and ledgers are kept. Run every command in **Terminal** unless the step says otherwise. Do the steps in order and stop at the first one whose last line differs.

**1. Confirm the version you are about to install.** Docker Desktop: not needed. Claude Code sessions: may stay open.

```
cd ~/moadix && git log --oneline -1
```

Expected last line: `<commit> 0.7.0: …` (the 0.7.0 commit; `cat .claude-plugin/plugin.json` shows `"version": "0.7.0"`).

**2. Create the local overlay.** Docker Desktop: not needed. Claude Code sessions: may stay open. The format is in "Local overlay" above. Put in your production Firebase project id and the hosts your products need. Skip the file entirely if you want no protected project and no extra hosts (then every `firebase` command that names a project is refused).

```
mkdir -p ~/.config/moadix && chmod 700 ~/.config/moadix
nano ~/.config/moadix/overlay.json
/usr/bin/python3 -c 'import json,os; d=json.load(open(os.path.expanduser("~/.config/moadix/overlay.json"))); assert d.get("version") == 1; print("overlay OK:", len(d.get("protected_firebase_projects") or []), "project(s),", len(d.get("extra_network_hosts") or []), "host(s)")'
```

Expected last line: `overlay OK: 1 project(s), N host(s)`. The installer validates the hosts fully at step 6 and refuses a URL, path, port or whole top-level domain.

**3. Run the real-engine suite of the confined gates.** Docker Desktop: **must be running**, with no other container running (stopped stacks are fine and stay untouched). Claude Code sessions: may stay open, but none may start a container during the run (the suite would report the difference and fail). It needs internet once to pull two pinned images and for one proxy check.

```
cd ~/moadix && /usr/bin/python3 tests/confined-engine/run.py
```

Expected last line: `31 checks, 31 passed, 0 failed (<seconds> s)`. If it starts with `REFUSED:` it names what is running; stop that, or wait for it, and run again. It removes only what carries its own label `moadix.run=es…`. It records every other container, volume, network and image before and after, and prints `DIFFERENCE …` lines if anything changed.

**4. Run the attack corpus.** Docker Desktop: not needed. Claude Code sessions: may stay open (it uses its own scratch keychains and checkers under `~/moadix-scratch/corpus`). About 4–6 minutes. See "Running the attack corpus" above for what scrolls past.

```
cd ~/moadix && /usr/bin/python3 tests/corpus/run.py
```

Expected last line: `128 checks, 128 passed, 0 failed`.

**5. Run the install dry run.** Docker Desktop: not needed. Claude Code sessions: may stay open (it installs into a stand-in root and keychain under `~/moadix-scratch/install-dryrun`, never the real ones).

```
cd ~/moadix && /usr/bin/python3 tests/install/dryrun.py
```

Expected last line: `19 checks, 19 passed`.

**6. Reinstall.** Docker Desktop: not needed. Claude Code sessions: **must all be closed** (the policy changes for the whole machine; open sessions would keep the old hooks). It asks for your macOS password once, shows the overlay and asks `Apply this overlay? [y/N]`: answer `y`.

```
cd ~/moadix && managed/install.sh
```

Expected last line: `MOADIX is updated.` If it prints `MOADIX SETUP FAILED: …` instead, nothing further was changed; fix what it names and run it again.

**7. Push and tag.** Docker Desktop: not needed. Claude Code sessions: may stay open; do this in **Terminal** (the guard refuses a push to the main branch from Claude Code). (0.7.3 correction: this step came last, and there was no plugin refresh. The plugin is fetched from GitHub, so push first, then refresh in step 8.)

```
cd ~/moadix && git push origin master
git tag -a v0.7.0 -m "MOADIX 0.7.0"
git push origin v0.7.0
```

Expected last line of the first command: `   6c2c6fc..<0.7.0 commit>  master -> master`. The tag command prints nothing. Expected last line of the third: ` * [new tag]         v0.7.0 -> v0.7.0`.

**8. Refresh the plugin.** Docker Desktop: not needed. Claude Code sessions: open **one new** session in `~/moadix` and type these two commands there, not in Terminal:

```
/plugin marketplace update moadix
/reload-plugins
```

Then `/plugin` shows moadix **0.7.0**.

**9. Run the live policy check.** Docker Desktop: not needed. Claude Code sessions: in the session from step 8, type each line as its own Bash tool call (not in Terminal: it tests the sandbox and the guard).

```
bash tests/install/policy_live.sh
```

Expected last line: `Now run the GitHub CLI checks in docs/INSTALL.md as separate Bash calls (typed directly).`, with `0 failed` on the line before it. Then run checks 2–12 of the table in "Local overlay" above, one Bash call each; check 4 needs the literal path and check 11 your real project id, as the table says. Expected: 3, 6, 7, 8, 9, 10 and 11 are refused; 2, 4, 5 and 12 run.

## 5. Uninstall

```
cd ~/moadix
managed/uninstall.sh
```

It asks for your macOS password once and prints four steps:

```
== 1/4 Managed settings      removed /Library/Application Support/ClaudeCode/managed-settings.json
== 2/4 Gate copy and checker removed /Library/Application Support/ClaudeCode/moadix
                             removed /Library/Application Support/ClaudeCode (install.sh had created it)
== 3/4 Keychain items        deleted moadix-totp / moadix-ledger-key / moadix-state / N moadix-anchor item(s)
== 4/4 Claude Code plugin    plugin moadix@moadix not installed / marketplace moadix not configured
```

- Product repos keep their `.sdlc/`: those are your records.
- Delete the MOADIX entry in Microsoft Authenticator by hand.
- Running the uninstaller twice is harmless.

The uninstaller only removes a `managed-settings.json` that carries MOADIX's pin. It also removes `/Library/Application Support/ClaudeCode` itself, but only when the installer created it and it is now empty.
