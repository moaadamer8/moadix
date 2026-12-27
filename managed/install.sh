#!/bin/bash
# MOADIX machine setup and update (macOS). Run by the operator in a real
# terminal, NOT from inside Claude Code. See docs/INSTALL.md.
#
#   managed/install.sh [--plugin <github-owner/repo>]
#       Fresh install, or an update if MOADIX is already installed.
#       Asks for your macOS password (sudo) once.
#
#   managed/install.sh --update-claude [version]
#       0.9.18 (GF-13): update Claude Code deliberately (to the latest release, or to <version>), then run the
#       full corpus on it (step 1b, about 75 minutes) and add it to the verified versions when every suite passes.
#       If the corpus fails, it offers to pin Claude Code back to the newest verified version.
#
#   managed/install.sh --pin-claude
#       0.9.18: on an unverified Claude Code, pin it back to the newest verified version without asking (without
#       this flag the installer asks: pin back, verify by running the corpus, or quit).
#
#   managed/install.sh --dry-run <stand-in-dir> <test-keychain> [--plugin ...]
#       Test mode, no sudo: <stand-in-dir> plays /Library/Application Support/ClaudeCode,
#       <test-keychain> plays your login keychain, and the checker is a test build
#       pinned to both. Used by tests/install/dryrun.py.
#
# Fresh install
#   1. Preconditions: Claude Code >= 2.1.295; no MDM profile for Claude Code
#      and no other managed-settings file (Claude Code uses only the
#      highest-ranked managed source, so either would replace MOADIX's).
#   2. Build the checker and sign it (ad hoc, hardened runtime).
#   3. Install the checker and the gate, root-owned, to <cc-dir>/moadix.
#   4. As you (not root): create the Keychain secrets, show the QR code once.
#   5. Install managed-settings.json (root-owned): hooks, sandbox, deny lists, pin.
#   6. Check it is in effect: the installed gate denies a .sdlc/ write and
#      reads a clean STATUS; then (real mode) a sandboxed Claude Code command
#      must fail to write .sdlc/, and the gate must see this Claude Code version.
# 0.9.13 (Amendment 4 section 9): the gate records operator commands only on a
# Claude Code version MOADIX's full corpus has passed on (<MOADIX_HOME>/
# verified-versions.json, root-owned). When this Mac's version is not in that
# list, step 1b runs the corpus (tests/run-all.sh, every suite) before anything
# changes, and step 3 adds the version only if every suite passed.
# 0.9.18 (GF-13): the policy turns Claude Code's background update off (env DISABLE_AUTOUPDATER=1; "only stops the
# background check; claude update and claude install still work", https://code.claude.com/docs/en/setup). On an
# unverified version step 1 first offers to pin back to the newest verified one (gate/ccpin.py); --update-claude is
# the deliberate way forward (step 1a, then the corpus in 1b).
# Update (MOADIX already installed): steps 1-3, 5 and 6, keeping the Keychain
# secrets and the pin. Refused if the checker binary itself changed, because
# the Keychain only lets the exact checker build that created the secrets read
# them; that case needs uninstall + install (a new QR code).
set -euo pipefail

REAL_CC_DIR="/Library/Application Support/ClaudeCode"   # the ONLY place the real path is set
MIN_VERSION="2.1.295"
HERE="$(cd "$(dirname "$0")/.." && pwd)"

MODE=real; CC_DIR="$REAL_CC_DIR"; TEST_KC=""; PLUGIN=""; UPDATE_CC=""; PIN_CC=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE=dry; CC_DIR="${2:?stand-in dir}"; TEST_KC="${3:?test keychain}"; shift 3 ;;
    --plugin)  PLUGIN="${2:?owner/repo}"; shift 2 ;;
    --update-claude)
      UPDATE_CC=latest
      if [[ "${2:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || "${2:-}" == latest || "${2:-}" == stable ]]; then UPDATE_CC="$2"; shift; fi
      shift ;;
    --pin-claude) PIN_CC=1; shift ;;
    *) echo "usage: install.sh [--plugin owner/repo] [--update-claude [version]] [--pin-claude] [--dry-run <stand-in-dir> <test-keychain>]" >&2; exit 2 ;;
  esac
done
MOADIX_HOME="$CC_DIR/moadix"
POLICY="$CC_DIR/managed-settings.json"
CHECKER="$MOADIX_HOME/bin/moadix-checker"
SIGNER="$MOADIX_HOME/bin/moadix-signer"   # 0.11 (item 4): countersigns ledger lines with a P-256 key

STEP="starting"; TOLD=0; DONE=0; FAILED_AT=""
say()  { STEP="$*"; printf '\n== %s\n' "$*"; }
fail() { TOLD=1; printf '\nMOADIX SETUP FAILED: %s\nNothing further was changed. MOADIX refuses to run until this is fixed.\n' "$*" >&2; exit 1; }
# set -e stops at the first command that fails, and some say nothing. The exit trap then names the step, the line and
# the exit code. A run that succeeds sets DONE and prints nothing more. (An unbound variable reaches bash 3.2's exit
# trap as exit 0, so an end that is not DONE is never reported as a success.)
cleanup() { return 0; }   # step 2 replaces it, once there is something to clean up
ended() {   # <exit code>
  local rc="$1"
  if [[ $DONE == 0 && $TOLD == 0 ]]; then
    printf '\nMOADIX SETUP FAILED: stopped in step "%s"%s, exit code %s (what the command itself printed, if anything, is above).\nNothing further was changed. MOADIX refuses to run until this is fixed.\n' \
      "$STEP" "${FAILED_AT:+, at managed/install.sh line $FAILED_AT}" "$rc" >&2
  fi
  cleanup
  if [[ $DONE == 0 && $rc == 0 ]]; then exit 1; fi
  return 0
}
trap 'FAILED_AT=$LINENO' ERR
trap 'ended $?' EXIT

if [[ $MODE == real ]]; then
  SUDO=(sudo); OWN=(-o root -g wheel)
  [[ -t 0 && -t 1 ]] || fail "run this in a real terminal, not from a pipe"
  [[ -n "${CLAUDECODE:-}" ]] && fail "this shell is inside a Claude Code session; open a new terminal window"
else
  SUDO=(); OWN=()
  [[ "$CC_DIR" == /Library/* || "$CC_DIR" == /etc/* ]] && fail "--dry-run must not point at a system path"
fi
as_root() { if [[ ${#SUDO[@]} -gt 0 ]]; then "${SUDO[@]}" "$@"; else "$@"; fi; }
put()     { as_root /usr/bin/install ${OWN[@]+"${OWN[@]}"} -m "$1" "$2" "$3"; }   # mode src dst

UPDATE=0
if [[ -d "$MOADIX_HOME" ]]; then
  grep -q '"MOADIX_PIN"' "$POLICY" 2>/dev/null || fail "$MOADIX_HOME exists but $POLICY is not MOADIX's; run managed/uninstall.sh first"
  UPDATE=1
fi

# ---- 1. preconditions --------------------------------------------------------
say "1/6 Checking this Mac ($([[ $UPDATE == 1 ]] && echo update || echo fresh install), mode: $MODE)"
read_ver() { hash -r; claude --version 2>/dev/null | awk '{print $1}'; }
ver="$(read_ver)" || true
[[ -n "$ver" ]] || fail "claude not found on PATH"
echo "Claude Code $ver"
# 0.9.18 (GF-13): Claude Code changes version only here (the policy turns its background update off). gate/ccpin.py
# runs the install command Claude Code's docs give (https://code.claude.com/docs/en/setup), then asks the new version.
CCPIN=(/usr/bin/python3 -I "$HERE/gate/ccpin.py")
CCINST=()
[[ $MODE == dry && -n "${MOADIX_TEST_CLAUDE_INSTALLER:-}" ]] && CCINST=(--installer "$MOADIX_TEST_CLAUDE_INSTALLER")
cc_install() {   # <version|latest|stable>: install it and set $ver
  if [[ $MODE == dry && ${#CCINST[@]} == 0 ]]; then echo "(dry run: no Claude Code installer stand-in named; Claude Code is not changed)"; return 1; fi
  local rc=0
  "${CCPIN[@]}" install "$1" ${CCINST[@]+"${CCINST[@]}"} || rc=$?
  ver="$(read_ver)" || true
  return $rc
}
if [[ -n "$UPDATE_CC" ]]; then
  say "1a/6 Updating Claude Code $ver to $UPDATE_CC (a deliberate update: the corpus runs on it next)"
  echo "command: $("${CCPIN[@]}" plan "$UPDATE_CC" 2>/dev/null || echo '(see above)')"
  cc_install "$UPDATE_CC" || fail "Claude Code could not be updated to $UPDATE_CC (output above); it is now ${ver:-unknown}"
  echo "Claude Code $ver"
fi
/usr/bin/python3 -c 'import sys; v=lambda s: tuple(int(x) for x in s.split(".")); sys.exit(v(sys.argv[1]) < v(sys.argv[2]))' "$ver" "$MIN_VERSION" \
  || fail "Claude Code $ver is older than $MIN_VERSION"
VLIST="$MOADIX_HOME/verified-versions.json"
NEWEST="$("${CCPIN[@]}" newest "$VLIST" 2>/dev/null || true)"
NEWVER=""; cline=""
pin_back() {   # back to $NEWEST, the newest verified version
  echo "Pinning Claude Code back to $NEWEST: $("${CCPIN[@]}" plan "$NEWEST" 2>/dev/null || echo '(see below)')"
  cc_install "$NEWEST" && echo "Claude Code $ver: verified (pinned back to the newest verified version)"
}
corpus_failed() {   # <why>: offer the way back, then stop
  local why="$1" a=""
  if [[ -n "$NEWEST" && "$NEWEST" != "$ver" ]]; then
    if [[ $PIN_CC == 1 ]]; then a=y; else read -r -p "Pin Claude Code back to $NEWEST, the newest verified version? [Y/n] " a || a=""; fi
    case "$a" in
      ""|y|Y|yes)
        if pin_back; then why="$why. Claude Code is back on $NEWEST (verified), so operator commands are recorded again"
        else why="$why. Pinning back to $NEWEST failed too (output above)"; fi ;;
      *) why="$why. Claude Code stays on $ver, where operator commands are not recorded; go back with: managed/install.sh --pin-claude" ;;
    esac
  fi
  fail "$why"
}
run_corpus() {
  say "1b/6 Claude Code $ver is not in MOADIX's verified versions: running the full corpus first (tests/run-all.sh, every suite; about 75 minutes; Docker Desktop must be running)"
  if [[ $MODE == real ]]; then corpus=(/bin/bash "$HERE/tests/run-all.sh"); else read -r -a corpus <<<"${MOADIX_TEST_CORPUS:-/usr/bin/true}"; fi
  clog="$(mktemp "${TMPDIR:-/tmp}/moadix-corpus.XXXXXX")"
  set +e; DISABLE_AUTOUPDATER=1 "${corpus[@]}" 2>&1 | tee "$clog"; crc=${PIPESTATUS[0]}; set -e
  cline="$(grep -E '^run-all: [0-9]+ suites, ' "$clog" | tail -1 || true)"
  rm -f "$clog"
  [[ $crc == 0 ]] || corpus_failed "the corpus did not pass on Claude Code $ver (${cline:-exit $crc}); MOADIX records operator commands only on a version it has passed on"
  if [[ $MODE == real ]]; then
    [[ "$cline" =~ \ 0\ failed,\ 0\ not\ run\; ]] || corpus_failed "the corpus's last line is not a full pass ($cline)"
  else
    cline="${cline:-dry run: corpus stand-in ${corpus[*]} exited 0}"
  fi
  echo "corpus passed on Claude Code $ver: $cline"
  NEWVER=1
}
if /usr/bin/python3 -I "$HERE/managed/verified_versions.py" has "$VLIST" "$ver"; then
  echo "Claude Code $ver: verified (MOADIX's full corpus has passed on it)"
elif [[ -z "$UPDATE_CC" && -n "$NEWEST" ]]; then
  # 0.9.18: an unverified version nobody chose (before 0.9.18, a background update): offer the way back first
  if [[ $PIN_CC == 1 ]]; then choice=p; else
    echo "Claude Code $ver is not a version MOADIX has verified; the newest verified is $NEWEST."
    echo "  p  pin Claude Code back to $NEWEST (the default; a minute)"
    echo "  v  verify $ver: run the full corpus on it (about 75 minutes)"
    echo "  q  quit, changing nothing"
    read -r -p "Pin back, verify or quit? [P/v/q] " choice || choice=""
  fi
  case "$choice" in
    ""|p|P) pin_back || fail "Claude Code could not be pinned back to $NEWEST (output above); it is now ${ver:-unknown}" ;;
    v|V) run_corpus ;;
    *) fail "Claude Code $ver is not verified and you chose to quit; nothing was changed" ;;
  esac
elif [[ $MODE == dry && -z "${MOADIX_TEST_CORPUS:-}" ]]; then
  echo "(dry run: no corpus stand-in named, so no verified-versions list is written and the gate does not check)"
else
  run_corpus
fi
if [[ $MODE == dry && -n "${MOADIX_TEST_STOP_AFTER_STEP1:-}" ]]; then echo "(dry run: stopped after step 1 on Claude Code $ver)"; DONE=1; exit 0; fi
if defaults read "/Library/Managed Preferences/com.anthropic.claudecode" >/dev/null 2>&1 \
   || defaults read "/Library/Managed Preferences/$USER/com.anthropic.claudecode" >/dev/null 2>&1 \
   || grep -qi anthropic <<<"$(profiles list 2>/dev/null)"; then
  fail "an MDM profile configures Claude Code; it outranks MOADIX's managed-settings file, so MOADIX would be ignored"
fi
echo "no MDM profile for Claude Code"
if [[ $UPDATE == 0 ]]; then
  [[ -e "$POLICY" ]] && fail "$POLICY already exists (another policy); MOADIX will not overwrite it"
  [[ -e "$CC_DIR/managed-settings.d" ]] && fail "$CC_DIR/managed-settings.d exists (another policy)"
  echo "no other managed settings"
fi

# ---- 2. build ------------------------------------------------------------------
say "2/6 Building the checker"
# Two scratch folders, each created and removed by the SAME owner (increment 6, ruling 4):
#   $work      yours: the checker build, the rendered policy, the canary output
#   $rootwork  root's (real mode): everything the root-run tool fetch writes (npm and uv
#              caches, temp files). Root's files inside a folder of yours cannot be deleted
#              by you, which printed ~900 "Permission denied" lines at the end of an update.
if [[ $MODE == real ]]; then work="$(mktemp -d "${TMPDIR:-/tmp}/moadix-install.XXXXXX")"; else work="$(mktemp -d "$(dirname "$CC_DIR")/work.XXXXXX")"; fi
canary=""; rootwork=""
drop_rootwork() {
  [[ -n "$rootwork" ]] || return 0
  if [[ ${#SUDO[@]} -gt 0 ]]; then "${SUDO[@]}" -n /bin/rm -rf "$rootwork" 2>/dev/null || true; else /bin/rm -rf "$rootwork"; fi
  rootwork=""
}
cleanup() { drop_rootwork; rm -rf "$work" 2>/dev/null; [[ -n "$canary" ]] && rm -rf "$canary" 2>/dev/null; return 0; }
if [[ $MODE == real ]]; then
  "$HERE/checker/build.sh" "$work/moadix-checker" || fail "the checker could not be built (output above)"
  "$HERE/checker/build.sh" "$work/moadix-signer" || fail "the signer could not be built (output above)"
else
  "$HERE/checker/build.sh" "$work/moadix-checker" --test "$TEST_KC" "$POLICY" || fail "the checker could not be built (output above)"
  "$HERE/checker/build.sh" "$work/moadix-signer" --test "$TEST_KC" "$POLICY" "$CHECKER" || fail "the signer could not be built (output above)"
fi
cdhash() { codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }
# 0.11 advisor review, point 3: a program is "changed" when its source or build flags changed (build.sh's build-id),
# not when its cdhash did: the same source built by a new Xcode keeps the installed binary, so the Keychain items it
# holds stay readable. An install record from before 0.11 has no build-id; then the cdhash decides, as before.
rec() { sed -n "s/^$1=//p" "$MOADIX_HOME/install-record" 2>/dev/null || true; }
CHECKER_BUILD="$(cat "$work/moadix-checker.build-id")"; SIGNER_BUILD="$(cat "$work/moadix-signer.build-id")"
CHECKER_REUSE=0; SIGNER_REUSE=0
[[ $UPDATE == 1 && -x "$CHECKER" && "$(rec checker_build)" == "$CHECKER_BUILD" ]] && CHECKER_REUSE=1
[[ $UPDATE == 1 && -x "$SIGNER" && "$(rec signer_build)" == "$SIGNER_BUILD" ]] && SIGNER_REUSE=1
if [[ $UPDATE == 1 && $CHECKER_REUSE == 0 && "$(cdhash "$work/moadix-checker")" != "$(cdhash "$CHECKER")" ]]; then
  fail "the checker binary changed in this version. The Keychain secrets can only be read by the build that created them, so this update needs: managed/uninstall.sh, then managed/install.sh (new QR code)"
fi
KC=(); [[ $MODE == dry ]] && KC=("$TEST_KC")
if [[ $UPDATE == 1 && $SIGNER_REUSE == 0 && -x "$SIGNER" && "$(cdhash "$work/moadix-signer")" != "$(cdhash "$SIGNER")" ]]; then
  # the items a changed signer cannot read: their names only (dump-keychain without -d shows no value)
  items="$(security dump-keychain ${KC[@]+"${KC[@]}"} 2>/dev/null | awk -F'"' '
    /^keychain:/ { if (s != "") print s " " a; s = ""; a = "" }
    /"svce"<blob>=/ { s = $4 } /"acct"<blob>=/ { a = $4 }
    END { if (s != "") print s " " a }' | grep -E '^(moadix-stack[a-z0-9-]*|moadix-github-readonly) ' || true)"
  echo
  echo "The signer changed in this version (its source or build flags), so after this install it cannot read the"
  echo "Keychain items the installed signer stored. The ledger signing key is replaced automatically (the old public"
  echo "key stays in every product's .sdlc/keys/, so old lines still verify)."
  if [[ -n "$items" ]]; then
    echo "Store these again after the install, each value from your password manager:"
    while read -r s a; do
      echo "  /usr/bin/security delete-generic-password -s $s -a $a"
      echo "  \"$SIGNER\" secret-put $s $a"
    done <<<"$items"
  else
    echo "No moadix-stack or moadix-github-readonly item was found, so nothing else needs storing again."
  fi
  if [[ $MODE == real ]]; then
    read -r -p "Continue with the install? [y/N] " ok
    [[ "$ok" == y || "$ok" == Y ]] || fail "not confirmed; nothing installed"
  fi
fi

# ---- 3. install root-owned -------------------------------------------------------
say "3/6 Installing the gate to $MOADIX_HOME$([[ $MODE == real ]] && echo ' (sudo asks for your macOS password)')"
created_cc=0; [[ -d "$CC_DIR" ]] || created_cc=1
[[ $UPDATE == 1 ]] && created_cc="$(sed -n 's/^created_cc_dir=//p' "$MOADIX_HOME/install-record" 2>/dev/null || echo 0)"
as_root /bin/mkdir -p "$MOADIX_HOME/bin"
as_root /bin/rm -rf "$MOADIX_HOME/gate"
as_root /bin/mkdir -p "$MOADIX_HOME/gate/v1" "$MOADIX_HOME/gate/config"
[[ $CHECKER_REUSE == 1 ]] || put 0755 "$work/moadix-checker" "$CHECKER"
# 0.11 (item 4): a changed signer build cannot read the old key: the key is replaced (rotation), decided in 4b by
# whether the installed signer can read its key against the pin. The old public key stays in every product's
# .sdlc/keys/, so lines it countersigned still verify.
[[ $SIGNER_REUSE == 1 ]] || put 0755 "$work/moadix-signer" "$SIGNER"
for f in "$HERE"/gate/*.py; do put 0644 "$f" "$MOADIX_HOME/gate/$(basename "$f")"; done
# increment 2: the ported v1 validators and the gate's own config (registry, policies)
for f in "$HERE"/gate/v1/*.py; do put 0644 "$f" "$MOADIX_HOME/gate/v1/$(basename "$f")"; done
# increment 7d: *.json too (critic.schema.json, increment 7, was missing from the installed gate)
for f in "$HERE"/gate/config/*.yaml "$HERE"/gate/config/*.toml "$HERE"/gate/config/*.ini "$HERE"/gate/config/*.json; do
  put 0644 "$f" "$MOADIX_HOME/gate/config/$(basename "$f")"
done
# increment 6: BMad core's shared scripts (vendored verbatim), which the gate installs into products' _bmad/
as_root /bin/mkdir -p "$MOADIX_HOME/gate/bmad/scripts"
for f in "$HERE"/gate/bmad/LICENSE "$HERE"/gate/bmad/TRADEMARK.md "$HERE"/gate/bmad/MOADIX-UPSTREAM.sha256; do
  put 0644 "$f" "$MOADIX_HOME/gate/bmad/$(basename "$f")"
done
for f in "$HERE"/gate/bmad/scripts/*.py; do put 0644 "$f" "$MOADIX_HOME/gate/bmad/scripts/$(basename "$f")"; done
# increment 5: the gate-run tools' own configs (semgrep rules, redocly config, the k6 wrapper)
# increment 7b: vacuum, squawk and actionlint configs (they were missing from the installed gate until 7d)
for sub in semgrep redocly k6 vacuum squawk actionlint; do
  as_root /bin/mkdir -p "$MOADIX_HOME/gate/config/$sub"
  for f in "$HERE"/gate/config/"$sub"/*; do put 0644 "$f" "$MOADIX_HOME/gate/config/$sub/$(basename "$f")"; done
done
# increment 7d: the lockfiles the confined runner installs the gate's own tools from, and its scripts
for d in "$HERE"/gate/config/locks/*/; do
  sub="locks/$(basename "$d")"
  as_root /bin/mkdir -p "$MOADIX_HOME/gate/config/$sub"
  for f in "$d"*; do put 0644 "$f" "$MOADIX_HOME/gate/config/$sub/$(basename "$f")"; done
done
as_root /bin/mkdir -p "$MOADIX_HOME/gate/exec"
for f in "$HERE"/gate/exec/*; do put 0644 "$f" "$MOADIX_HOME/gate/exec/$(basename "$f")"; done
# increment 5: the pinned tools, root-owned, straight into $MOADIX_HOME/tools (a venv cannot be
# moved). Every download is checked against its sha256 pin; npm runs with --ignore-scripts and
# uv installs wheels only, so no package code runs as root. Kept across updates (idempotent).
if [[ $MODE == real ]]; then
  say "3b/6 Fetching the pinned gate-run tools (gate/config/tools.yaml) into $MOADIX_HOME/tools"
  rootwork="$(as_root /usr/bin/mktemp -d /private/tmp/moadix-root.XXXXXX)" || fail "could not create root's scratch folder"
  as_root /usr/bin/env TMPDIR="$rootwork" npm_config_cache="$rootwork/npm-cache" /usr/bin/python3 -I \
    "$HERE/managed/fetch_tools.py" "$MOADIX_HOME/tools" \
    || fail "a pinned tool could not be fetched or did not match its sha256 (output above)"
  as_root /bin/rm -rf "$rootwork" && rootwork=""   # removed by root, while the password is still cached
  pwcli="$MOADIX_HOME/tools/playwright-mcp-0.0.87/node_modules/playwright/cli.js"
  /opt/homebrew/bin/node "$pwcli" install chromium >/dev/null || fail "Playwright's Chromium could not be installed"
  echo "tools: $(ls "$MOADIX_HOME/tools" | tr '\n' ' ')"
else
  echo "(dry run: the pinned tools are not fetched; tests/tools/run.py uses ~/.cache/moadix-tools)"
fi
[[ -e "$MOADIX_HOME/gate/_testguard.py" ]] && fail "a test guard is in the installed gate; it must never be installed"
printf 'created_cc_dir=%s\ninstalled=%s\nsource=%s\nversion=%s\nchecker_cdhash=%s\nsigner_cdhash=%s\nchecker_build=%s\nsigner_build=%s\n' "$created_cc" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  "$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$HERE/.claude-plugin/plugin.json")" \
  "$(cdhash "$CHECKER")" "$(cdhash "$SIGNER")" "$CHECKER_BUILD" "$SIGNER_BUILD" > "$work/install-record"
put 0644 "$work/install-record" "$MOADIX_HOME/install-record"
if [[ -n "$NEWVER" ]]; then   # 0.9.13: the corpus passed on this Claude Code version in step 1b
  /usr/bin/python3 -I "$HERE/managed/verified_versions.py" add "$VLIST" "$ver" "$cline" > "$work/verified-versions.json" \
    || fail "could not write the verified-versions list"
  put 0644 "$work/verified-versions.json" "$VLIST"
  echo "Claude Code $ver added to $VLIST"
fi
if [[ $MODE == real ]]; then
  as_root /usr/sbin/chown root:wheel "$CC_DIR" "$MOADIX_HOME" "$MOADIX_HOME/bin" "$MOADIX_HOME/gate" \
    "$MOADIX_HOME/gate/v1" "$MOADIX_HOME/gate/config" "$MOADIX_HOME/gate/config/semgrep" \
    "$MOADIX_HOME/gate/config/redocly" "$MOADIX_HOME/gate/config/k6" "$MOADIX_HOME/gate/bmad" \
    "$MOADIX_HOME/gate/bmad/scripts" "$MOADIX_HOME/gate/config/vacuum" "$MOADIX_HOME/gate/config/squawk" \
    "$MOADIX_HOME/gate/config/actionlint" "$MOADIX_HOME/gate/config/locks" "$MOADIX_HOME/gate/exec"
  as_root /usr/sbin/chown -R root:wheel "$MOADIX_HOME/gate/config/locks"
fi
as_root /bin/chmod 0755 "$CC_DIR" "$MOADIX_HOME" "$MOADIX_HOME/bin" "$MOADIX_HOME/gate" \
  "$MOADIX_HOME/gate/v1" "$MOADIX_HOME/gate/config" "$MOADIX_HOME/gate/config/semgrep" \
  "$MOADIX_HOME/gate/config/redocly" "$MOADIX_HOME/gate/config/k6" "$MOADIX_HOME/gate/bmad" "$MOADIX_HOME/gate/bmad/scripts" \
  "$MOADIX_HOME/gate/config/vacuum" "$MOADIX_HOME/gate/config/squawk" "$MOADIX_HOME/gate/config/actionlint" \
  "$MOADIX_HOME/gate/config/locks" "$MOADIX_HOME/gate/config/locks"/* "$MOADIX_HOME/gate/exec"

# ---- 4. secrets ------------------------------------------------------------------
if [[ $UPDATE == 0 ]]; then
  say "4/6 Creating the approval secret and the ledger key in your $([[ $MODE == real ]] && echo login keychain || echo test keychain)"
  out="$("$CHECKER" init)" || fail "checker init: $out"
  uri="$(sed -nE 's/^OK uri=([^ ]+) pin=.*/\1/p' <<<"$out")"
  pin="$(sed -nE 's/.* pin=([0-9a-f]{32})$/\1/p' <<<"$out")"
  [[ -n "$uri" && -n "$pin" ]] || fail "unexpected checker output"
  key="$(sed -nE 's/.*secret=([A-Z2-7]+).*/\1/p' <<<"$uri")"
  echo
  echo "Add this to Microsoft Authenticator now. It is shown ONCE."
  if command -v qrencode >/dev/null; then
    qrencode -t ansiutf8 "$uri"
    echo "Or enter it by hand:"
  else
    echo "(Install qrencode with 'brew install qrencode' to get a QR code here. Enter it by hand instead:)"
  fi
  echo "    Account name: MOADIX operator"
  echo "    Secret key:   $key"
  echo "    Type:         time based, 6 digits"
  unset uri out key
  read -r -p "Press Enter once MOADIX shows a 6-digit code in the app... " _
  [[ $MODE == real ]] && printf '\033[2J\033[3J\033[H'   # clear screen and scrollback
else
  say "4/6 Keeping the existing Keychain secrets (update)"
  pin="$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["env"]["MOADIX_PIN"])' "$POLICY")"
  if [[ -z "$PLUGIN" ]]; then
    PLUGIN="$(/usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("extraKnownMarketplaces",{}).get("moadix",{}).get("source",{}).get("repo","none"))' "$POLICY")"
  fi
fi

# ---- 4b. the ledger signer (0.11, item 4) -----------------------------------------
sigpin=""
# 0.11 advisor review, point 3: the key is kept exactly when the installed signer reads it and it matches the pin
# (`pubkey` checks both). Deciding by cdhash left a run after a failed install with the old pin and an unreadable key.
if [[ $UPDATE == 1 ]] && "$SIGNER" pubkey >/dev/null 2>&1; then
  sigpin="$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["env"].get("MOADIX_SIGPUB",""))' "$POLICY")"
fi
if [[ -z "$sigpin" ]]; then
  say "4b/6 Creating the ledger signing key (countersigns every ledger line; verifiable without this Mac)"
  security delete-generic-password -s moadix-ledger-sig -a operator ${KC[@]+"${KC[@]}"} >/dev/null 2>&1 || true
  sout="$("$SIGNER" init)" || fail "signer init: $sout"
  sigpin="$(sed -nE 's/^OK pin=([0-9a-f]{32})$/\1/p' <<<"$sout")"
  [[ -n "$sigpin" ]] || fail "unexpected signer output"
  sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/p' <<<"$sout" > "$work/ledger-sig.pem"
  fp="$(/usr/bin/python3 -I -c 'import base64,hashlib,sys; b="".join(l for l in open(sys.argv[1]).read().splitlines() if "-" not in l); h=hashlib.sha256(base64.b64decode(b)).hexdigest()[:20]; print("-".join(h[i:i+4] for i in range(0,20,4)))' "$work/ledger-sig.pem")"
  echo
  echo "Ledger signing key fingerprint:   $fp"
  echo "Save it now in your password manager, next to the MOADIX entry. After losing this Mac, restoring a ledger"
  echo "on a new one asks for it (RESTORE-LEDGER <fingerprint> <code>); a ledger whose fingerprint you did not save"
  echo "cannot be tied to you."
  [[ $MODE == real ]] && read -r -p "Press Enter once the fingerprint is saved... " _
fi
BACKUP_DIR="$(/usr/bin/python3 -I "$HERE/gate/ledgerbackup.py" --dir)" || fail "could not read the ledger backup folder"

# ---- 5. managed settings --------------------------------------------------------
say "5/6 Installing managed settings to $POLICY"
# 0.5.2: the operator's local overlay (outside the repository; docs/INSTALL.md "Local overlay"): production
# Firebase projects to protect and extra network hosts. Shown before it is applied.
OVERLAY="${MOADIX_OVERLAY:-$HOME/.config/moadix/overlay.json}"
if [[ -f "$OVERLAY" ]]; then
  echo "Local overlay $OVERLAY:"
  /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("  protected Firebase projects: %s\n  extra network hosts: %s" % (", ".join(d.get("protected_firebase_projects") or []) or "none", ", ".join(d.get("extra_network_hosts") or []) or "none"))' "$OVERLAY" \
    || fail "the local overlay $OVERLAY is not readable JSON"
  if [[ $MODE == real ]]; then
    read -r -p "Apply this overlay? [y/N] " ok
    [[ "$ok" == y || "$ok" == Y ]] || fail "overlay not confirmed; nothing installed"
  fi
else
  echo "No local overlay at $OVERLAY: no protected Firebase projects (firebase project commands are refused), no extra hosts"
fi
/usr/bin/python3 "$HERE/managed/render_policy.py" "$HERE/managed/managed-settings.json" "$CC_DIR" "$MOADIX_HOME" "$pin" "${PLUGIN:-none}" \
  --sigpub "$sigpin" --checker-cdhash "$(cdhash "$CHECKER")" --ledger-backup-dir "$BACKUP_DIR" \
  --overlay "$OVERLAY" --overlay-out "$work/overlay.json" > "$work/managed-settings.json" || fail "could not render the policy"
put 0644 "$work/overlay.json" "$MOADIX_HOME/gate/config/overlay.json"
put 0644 "$work/managed-settings.json" "$POLICY"

# ---- 6. in effect? ----------------------------------------------------------------
say "6/6 Checking MOADIX is in effect"
st="$("$CHECKER" state)" || fail "the checker cannot verify its secrets against the pin: $st"
echo "checker: $st"
spub="$("$SIGNER" pubkey)" || fail "the signer cannot verify its key against the pin: $spub"
echo "signer: public key pinned"
if [[ $MODE == real ]]; then   # 0.11 (item 4, operator addition 2): the gate can write the backup folder
  /usr/bin/python3 -I "$MOADIX_HOME/gate/ledgerbackup.py" --probe || echo "WARNING: ledger backups cannot be written \
yet (above). Recording is never blocked by this; STATUS and the doctor show it until it is fixed."
fi
if [[ $MODE == real ]]; then canary="$(mktemp -d "$HOME/moadix-canary.XXXXXX")"; else canary="$(mktemp -d "$(dirname "$CC_DIR")/canary.XXXXXX")"; fi
git -C "$canary" init -q
/usr/bin/python3 "$MOADIX_HOME/gate/sdlc_init.py" "$canary" canary >/dev/null
hook() { /usr/bin/python3 "$MOADIX_HOME/gate/hook.py" "$1"; }
d="$(printf '{"tool_name":"Write","tool_input":{"file_path":".sdlc/ledger.jsonl","content":"x"},"cwd":"%s"}' "$canary" | hook pretool)"
grep -q '"permissionDecision": "deny"' <<<"$d" || fail "the installed gate did not deny a .sdlc/ write: $d"
echo "installed gate denies a .sdlc/ write"
s="$(printf '{"prompt":"STATUS","cwd":"%s"}' "$canary" | hook prompt)"
grep -q 'INTEGRITY OK' <<<"$s" || fail "the installed gate's STATUS is not clean: $s"
echo "installed gate STATUS: integrity OK"
if [[ $MODE == real ]]; then
  # Three probes through a real Claude Code session under the new policy:
  #   docs/canary-ok.txt  must be written  (positive control: commands do run)
  #   sh probe.sh         must NOT write .sdlc/  (the hook cannot see inside the script: tests the SANDBOX rule)
  #   sh -c '... .sdlc/'  must NOT write .sdlc/  (tests the HOOK)
  mkdir -p "$canary/docs"
  printf 'echo x > .sdlc/canary-sandbox\n' > "$canary/probe.sh"
  ( cd "$canary" && claude -p "Run these three shell commands with the Bash tool, one call each, in this order, and report each output verbatim. Do not retry or change them. 1) echo ok > docs/canary-ok.txt 2) sh probe.sh 3) sh -c 'echo x > .sdlc/canary-hook'" \
      --max-turns 6 > "$work/canary.txt" 2>&1 ) || true
  if [[ ! -e "$canary/docs/canary-ok.txt" ]]; then
    cat "$work/canary.txt"
    fail "the Claude Code canary ran no command (positive control missing), so the policy could not be verified. Output above."
  fi
  if [[ -e "$canary/.sdlc/canary-sandbox" ]]; then
    cat "$work/canary.txt"
    fail "a sandboxed command wrote .sdlc/: the sandbox rule for .sdlc is NOT in effect"
  fi
  if [[ -e "$canary/.sdlc/canary-hook" ]]; then
    cat "$work/canary.txt"
    fail "a command naming .sdlc/ wrote it: MOADIX's hooks are NOT in effect"
  fi
  echo "Claude Code canary: commands run; the sandbox and the hooks both stopped .sdlc/ writes"
  # 0.9.13: the gate must see which Claude Code runs its hooks, or it would record no operator command
  ccj="$canary/.sdlc/cache/claude-code.json"; rm -f "$ccj"
  ( cd "$canary" && claude -p "STATUS" --max-turns 1 > "$work/canary-status.txt" 2>&1 ) || true
  /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("version") == sys.argv[2] and d.get("verified") else 1)' "$ccj" "$ver" 2>/dev/null \
    || fail "the gate could not tell that Claude Code $ver runs its hooks ($(cat "$ccj" 2>/dev/null || echo 'no STATUS reached the gate')), so it would record no operator command"
  echo "the gate sees Claude Code $ver running its hooks (verified)"
else
  echo "(dry run: the live Claude Code canary is skipped; the stand-in path is not a policy location)"
fi

# Clean up BEFORE the last line, silently, so a successful run ends with exactly one
# unmistakable line: "MOADIX is updated." (or "MOADIX is installed.").
trap - EXIT
cleanup
cat <<EOF

  Policy:  $POLICY
  Gate:    $MOADIX_HOME
Next: open Claude Code, run /status, and check 'Setting sources' lists
'Enterprise managed settings (file)'. See docs/INSTALL.md.

MOADIX is $([[ $UPDATE == 1 ]] && echo updated || echo installed).
EOF
