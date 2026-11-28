# 0.8.4: claude-security pinned in MOADIX's marketplace, its installed version, and the scan gate

**Source.** Claude Security is phase 9's finding source, but until now the managed policy enabled it from Anthropic's official marketplace, which follows its default branch. The plugin could change under the gate without a MOADIX release. This had already happened: the machine had 0.13.1 installed while MOADIX's SARIF ingestion was written against 0.12.0. The gate also recorded the plugin's version as the last folder name in the plugin cache. That is the newest version ever downloaded, not necessarily the one Claude Code runs. And a SARIF log with no runs was read as a clean scan. An earlier attempt pinned the whole official marketplace with a `ref` (b4dec59, reverted in ae79f2e). 0.8.4 pins the one plugin instead, in MOADIX's own marketplace.

## The fixes

**1. claude-security from MOADIX's marketplace, pinned** (`.claude-plugin/marketplace.json`, `managed/managed-settings.json`, `managed/render_policy.py`, `gate/session.py`).
- The marketplace lists a second plugin, `claude-security`, with a `git-subdir` source: `url` `https://github.com/anthropics/claude-plugins-official.git`, `path` `plugins/claude-security`, `sha` `3de591b90821c4739a5ce0971986ecd1ca0347a6` (2026-11-24; its `plugin.json` says 0.12.0). It has no `ref` and no `version`, so nothing can move it.
- The managed template's `enabledPlugins` is `moadix@moadix: true`, `claude-security@moadix: true`, `claude-security@claude-plugins-official: false`. The official marketplace stays registered and allowed. Every plugin it lists, claude-security included, is force-disabled.
- `render_policy.py` refuses to render unless:
  - the template has exactly those three entries;
  - the marketplace is `moadix`, listing exactly `moadix` and `claude-security`;
  - claude-security's source is exactly the pinned form. A `ref` (instead of the sha or beside it), another or short sha, a relative path, a `github` source or a `version` field are all refused.
- The pin is a constant in `render_policy.py` (`CLAUDE_SECURITY_SHA`) and in `gate/secscan.py` (`PINNED_SHA`). The suite checks that the two agree with the marketplace.
- The SessionStart drift check allows `claude-security@moadix` in place of the official key.
- The agent name `claude-security:claude-security` is unchanged: it comes from the plugin's name, not its marketplace.

**2. The installed version, from installed_plugins.json** (`gate/secscan.py`: `installed_plugins_file`, `plugin_install`, `plugin_version`).
- The gate reads `~/.claude/plugins/installed_plugins.json` and takes the `claude-security@moadix` record: the managed-scope one when there is one, otherwise the only one.
- No record, two candidates, the official key only, or a malformed file all give `unknown`. The gate does not guess.
- The result records `plugin_version` and `plugin_sha` (the record's `gitCommitSha`), and check-claude-security prints both. A fixture gate copy reads `<fixture base>/plugins/installed_plugins.json`.

**3. Tested versions only** (`gate/secscan.py`: `TESTED_VERSIONS = ("0.12.0",)`, `version_problem`; `gate/v1/check_claude_security.py`).
- The worker reads the version **before** starting `claude`. With an untested version, or none, it starts no session (no tokens spent) and writes an error result. The error names the installed version and the tested list, or says claude-security is not installed as `claude-security@moadix`.
- The worker reads the version again after the scan. If it changed, the result is an error.
- check-claude-security refuses any finished result whose `plugin_version` is not on the list. This includes results written before 0.8.4, which carry a cache folder name.
- Adding a version means testing it and adding it to `TESTED_VERSIONS` in a MOADIX release.

**4. No SARIF, no pass** (`gate/secscan.py`: `sarif_problem`, `worker`, `ingest`; `gate/v1/check_claude_security.py`).
- A report with no `CLAUDE-SECURITY-RESULTS.sarif`, or no report at all, fails with a reason that starts `no SARIF:`.
- A SARIF that is not JSON, is not an object, has no runs, has a run without a `results` list, or has a result that is not an object fails with `no usable SARIF: ... <the problem>`. Before, `doc.get("runs") or []` read a run-less log as zero findings, and so as a pass.
- check-claude-security also fails a result with no SARIF path or digest recorded.

## Load test (step 4 of the request)

Claude Code's own install could not be run here: the gate denies `claude` and `claude plugin` commands inside a session (invariant 4). What was checked instead, against the installed Claude Code 2.1.332 (`~/.local/share/claude/versions/2.1.332`):
- **The schema accepts the entry.** The binary's plugin-source schema has `{source: "git-subdir", url, path (min 1), ref?, sha?}`, with `url` taking an https URL; the sha pattern beside it is 40 or 64 hex characters. The entry uses only `source`, `url`, `path` and a 40-hex `sha`.
- **Version resolution.** The binary resolves a plugin's version from its manifest first ("Using manifest version"), then from "git-subdir SHA+path". So the installed record should read 0.12.0.
- **Strict marketplaces.** Nothing found in the binary treats a `git-subdir` plugin source differently from `github`, `url` or `archive` under `strictKnownMarketplaces`, which restricts marketplace sources. This is a reading of minified code, not a proof.
- **The fetch.** The steps Claude Code runs for a git-subdir source, done by hand: `git clone --filter=tree:0 --no-checkout`, `sparse-checkout set plugins/claude-security`, `checkout --detach 3de591b`. They succeed and give `plugins/claude-security/.claude-plugin/plugin.json` with `"version": "0.12.0"` and `agents/claude-security.md`. The GitHub API at that sha shows the same `plugin.json`. The official marketplace at that sha lists the plugin as `./plugins/claude-security`.

**Not verified here:** that Claude Code itself installs and loads `claude-security@moadix`. The marketplace is fetched from GitHub, so this can only be checked after the push. `docs/INSTALL.md` step 4 does it in a new session **before** the reinstall, and stops there on any error.

## Tests

- **`tests/rel084`, new, 44 checks.** The controls read 0.8.3's files (`git show ae79f2e:...`).
  - **market (16):**
    - The marketplace entry is the pinned form. Control: 0.8.3 listed only moadix.
    - The template's three entries, and a rendered policy enabling exactly the two plugins with the official copy off.
    - The pin is the same in the three places.
    - `claude_security_entry` (in process) refuses six bad sources and a `version` field.
    - A template enabling the official copy, or leaving its `false` out, is refused.
    - SessionStart's allowed list.
  - **version (8):**
    - 0.12.0 is read from installed_plugins.json while the cache also holds a 0.13.1 folder. Control: 0.8.3 took the last folder.
    - Managed scope beats user scope.
    - The official key only, two managed records, malformed JSON and no file all give `unknown`.
    - The tested list and `version_problem`'s wording.
  - **gate (6):**
    - Through the hook and the worker (claude stub): 0.13.1 installed starts no claude session, records why, and the check fails naming 0.13.1 and 0.12.0.
    - None installed: no session, and the check says not installed.
    - 0.12.0: one scan; version and sha recorded; passes.
    - A finished result edited to 0.13.1 fails. One with no SARIF recorded fails.
  - **sarif (10):** no SARIF, not JSON, no runs, a run with no results list (each fails, and the reason names it), and no report at all. Control: 0.8.3 iterated `doc.get("runs") or []`.
  - **docs (4)** and the fixture guard.
- **`tests/install/render.py`, updated (37 checks expected).**
  - Exactly `claude-security@moadix` and `moadix@moadix` are enabled. Every official plugin is disabled, claude-security included.
  - The marketplace lists moadix and the pinned claude-security.
  - Four marketplace negative controls (a ref instead of the sha, another sha, a ref beside the sha, a relative path), each in a copy of `managed/` beside a modified marketplace.
  - A template re-enabling the official claude-security is refused.
- **Fixtures.**
  - `tests/lib/fixtures.py` writes an installed_plugins.json with claude-security@moadix 0.12.0 by default, and `Env.installed_plugins()` rewrites it.
  - `tests/lib/claude_stub.py` takes `"sarif": "omit" | "garbage" | "no-runs" | "no-results"`.
- **inc6:** the session test's policy uses the new keys. **rel083:** its version check accepts 0.8.3 or later.

**Results here:**
- **Passed:** rel084 44, rel083 35, rel082 58, rel081 44 (1 skipped: real sandbox-exec), rel080 37, rel079 22, rel078 20, rel077 29, rel076 54, rel075 28, rel074 32, rel073 75, rel072 176, rel071 61, verifiers 97, release 9, skills 43, gate2 299, inc6 70, inc7 141, inc7b 58, inc7c 78, inc7d 150, inc8 72, tools 107 (2 skipped: loopback binding), mainguard 281.
- **Changed expectations:** the inc6 session policy fixture uses the new plugin keys. rel083's version check accepts 0.8.3 or later.

**Not run here:**
- `tests/install/render.py`: the main-branch guard refuses to run it from Claude Code, because the file names firebase deny rules. It is step 2 of the INSTALL section.
- The live install (above), the corpus, the dry run, the real-engine suite (no Docker in the sandbox) and sandbox-exec nesting.

## Not changed

The hook's rules, the checker program, the Keychain, the overlay, the network allowlist and `managed/official-plugins.txt` are unchanged. claude-security's official copy (0.13.1, installed earlier) stays in the plugin cache, disabled by the policy.
