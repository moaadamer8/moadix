#!/bin/bash
# 0.9.6 (round 0.9 row 13, Amendment 4 proposal 13, ruled 2026-12-05): every suite in one command.
#
#   tests/run-all.sh                 every suite: the fixture suites, then the Terminal-only ones in the order
#                                    docs/INSTALL.md gives (rel083, rel081, the attack corpus, policy rendering,
#                                    the install dry run, the tool suite after fetch_tools.py, the real-engine suite)
#   tests/run-all.sh --fixtures      only the fixture suites (these also run inside Claude Code)
#   tests/run-all.sh --terminal      only the Terminal-only suites
#   options: --keep-going (run every suite even after one fails), --skip a,b (leave suites out, e.g. --skip engine),
#            --only a,b (just these), --list (print the plan and stop)
#
# Before the first suite runs it checks what the chosen suites need and stops with one line naming what is
# missing: the Terminal-only suites cannot run inside Claude Code's sandbox (nested sandbox-exec, the Keychain),
# and the real-engine suite needs Docker running with no other container. By default it stops at the first
# failing suite. Every suite's output goes to its own log and to one run log, under
# ~/.cache/moadix-run-all/<UTC time>-<pid>/ (`latest` points at the newest); the suites' own logs (the engine suite's
# ~/.cache/moadix-engine-suite/last-run.log) are kept where they are. The last line is the one summary:
#   run-all: <n> suites, <n> passed, <n> failed, <n> not run; <checks> checks; <s> s; log <dir>
# Exit 0 when every suite run passed, 1 when one failed, 2 when a precondition or an argument stopped it.
# No CI: this script is the way to run the suites (the ruling; Amendment 4 proposal 13's CI part is not built).
set -u

ROOT="${MOADIX_RUN_ALL_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
PY="${MOADIX_RUN_ALL_PYTHON:-/usr/bin/python3}"
# 0.9.18 (GF-13): the suites' own Claude Code sessions (the corpus's claude -p probes) must not update Claude Code
# mid-run: the version under test is the one the run verifies (https://code.claude.com/docs/en/setup)
export DISABLE_AUTOUPDATER=1

# name|kind|command (run from ROOT). kind: fixture; terminal or docker (Terminal-only, and what it needs); both (in
# --fixtures it runs as a fixture suite, its sandbox-exec cases SKIPPED; otherwise as a Terminal-only one).
SUITES="release|fixture|tests/release/run.py
skills|fixture|tests/skills/run.py
mainguard|fixture|tests/mainguard/run.py
gate2|fixture|tests/gate2/run.py
verifiers|fixture|tests/verifiers/run.py
guard-selftest|fixture|tests/corpus/run.py --guard-selftest
inc6|fixture|tests/inc6/run.py
inc7|fixture|tests/inc7/run.py
inc7b|fixture|tests/inc7b/run.py
inc7c|fixture|tests/inc7c/run.py
inc7d|fixture|tests/inc7d/run.py
inc8|fixture|tests/inc8/run.py
rel071|fixture|tests/rel071/run.py
rel072|fixture|tests/rel072/run.py
rel073|fixture|tests/rel073/run.py
rel074|fixture|tests/rel074/run.py
rel075|fixture|tests/rel075/run.py
rel076|fixture|tests/rel076/run.py
rel077|fixture|tests/rel077/run.py
rel078|fixture|tests/rel078/run.py
rel079|fixture|tests/rel079/run.py
rel080|fixture|tests/rel080/run.py
rel082|fixture|tests/rel082/run.py
rel084|fixture|tests/rel084/run.py
rel090|fixture|tests/rel090/run.py
rel091|fixture|tests/rel091/run.py
rel092|fixture|tests/rel092/run.py
rel093|fixture|tests/rel093/run.py
rel094|fixture|tests/rel094/run.py
rel095|fixture|tests/rel095/run.py
rel096|fixture|tests/rel096/run.py
rel097|fixture|tests/rel097/run.py
rel098|fixture|tests/rel098/run.py
rel099|fixture|tests/rel099/run.py
rel0910|fixture|tests/rel0910/run.py
rel0911|fixture|tests/rel0911/run.py
rel0912|fixture|tests/rel0912/run.py
rel0913|fixture|tests/rel0913/run.py
rel0914|fixture|tests/rel0914/run.py
rel0915|fixture|tests/rel0915/run.py
rel0916|fixture|tests/rel0916/run.py
rel0917|fixture|tests/rel0917/run.py
rel0918|fixture|tests/rel0918/run.py
rel0100|fixture|tests/rel0100/run.py
rel0101|fixture|tests/rel0101/run.py
rel0110|fixture|tests/rel0110/run.py
upgrade|fixture|tests/upgrade/run.py
rel083|both|tests/rel083/run.py
rel081|both|tests/rel081/run.py
corpus|terminal|tests/corpus/run.py
render|terminal|tests/install/render.py
dryrun|terminal|tests/install/dryrun.py
tools|terminal|managed/fetch_tools.py HOME/.cache/moadix-tools && tests/tools/run.py
engine|docker|tests/confined-engine/run.py"
if [ -n "${MOADIX_RUN_ALL_SUITES:-}" ]; then SUITES="$MOADIX_RUN_ALL_SUITES"; fi  # the self-test's fake plan

MODE=all KEEP=0 SKIP="" ONLY="" LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --fixtures) MODE=fixtures ;;
    --terminal) MODE=terminal ;;
    --all) MODE=all ;;
    --keep-going) KEEP=1 ;;
    --skip) shift; SKIP="${1:-}" ;;
    --only) shift; ONLY="${1:-}" ;;
    --list) LIST=1 ;;
    -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "run-all: unknown argument $1 (see --help)"; exit 2 ;;
  esac
  shift
done

in_list() {  # in_list name "a,b,c"
  case ",$2," in *",$1,"*) return 0 ;; *) return 1 ;; esac
}

PLAN=""
known=","
while IFS='|' read -r name kind cmd; do
  [ -z "$name" ] && continue
  known="$known$name,"
  case "$MODE" in
    fixtures) [ "$kind" = fixture ] || [ "$kind" = both ] || continue ;;
    terminal) [ "$kind" != fixture ] || continue ;;
  esac
  if [ -n "$ONLY" ] && ! in_list "$name" "$ONLY"; then continue; fi
  if [ -n "$SKIP" ] && in_list "$name" "$SKIP"; then continue; fi
  PLAN="$PLAN$name|$kind|$cmd
"
done <<EOF
$SUITES
EOF
for n in $(echo "$ONLY,$SKIP" | tr ',' ' '); do
  if ! in_list "$n" "$known"; then echo "run-all: no suite is called $n (see --list)"; exit 2; fi
done
if [ -z "$PLAN" ]; then echo "run-all: no suite selected"; exit 2; fi

if [ "$LIST" = 1 ]; then
  printf '%s' "$PLAN" | while IFS='|' read -r name kind cmd; do printf '%-16s %-9s %s\n' "$name" "$kind" "$cmd"; done
  exit 0
fi

# ---------------------------------------------------------------- preconditions, before any suite runs
needs() { printf '%s' "$PLAN" | cut -d'|' -f2 | grep -qx "$1"; }
if [ ! -x "$PY" ]; then echo "run-all: stopped before any suite: $PY is not there"; exit 2; fi
if [ "$MODE" != fixtures ] && { needs terminal || needs both || needs docker; }; then
  probe="${MOADIX_RUN_ALL_SANDBOX_PROBE:-/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true}"
  if ! eval "$probe" >/dev/null 2>&1; then
    echo "run-all: stopped before any suite: the Terminal-only suites cannot run here (a nested sandbox-exec is refused, so this is Claude Code's sandbox); run this in Terminal, or use --fixtures"
    exit 2
  fi
fi
if needs docker; then
  dk="${MOADIX_RUN_ALL_DOCKER:-docker}"
  if ! "$dk" info >/dev/null 2>&1; then
    echo "run-all: stopped before any suite: the real-engine suite needs Docker Desktop running (docker info failed); start it, or use --skip engine"
    exit 2
  fi
  others=$("$dk" ps -q 2>/dev/null | wc -l | tr -d ' ')
  if [ "$others" != 0 ]; then
    echo "run-all: stopped before any suite: the real-engine suite needs no other container, and $others are running (docker ps); stop them, or use --skip engine"
    exit 2
  fi
fi

# ---------------------------------------------------------------- the run
STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$$
BASE="${MOADIX_RUN_ALL_LOGS:-$HOME/.cache/moadix-run-all}"
LOG="$BASE/$STAMP"
mkdir -p "$LOG" || { echo "run-all: stopped before any suite: cannot write $LOG"; exit 2; }
ln -sfn "$STAMP" "$BASE/latest" 2>/dev/null || true
RUNLOG="$LOG/run.log"
: >"$RUNLOG"
say() { printf '%s\n' "$*" | tee -a "$RUNLOG"; }

T0=$(date +%s)
total=$(printf '%s' "$PLAN" | grep -c .)
ran=0 ok=0 bad=0 checks=0 failed_names=""
say "run-all: $total suites ($MODE), MOADIX $(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$ROOT/.claude-plugin/plugin.json" 2>/dev/null | head -1) at $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null), log $LOG"
# 0.9.17: an idle sleep mid-run suspends the suites while the wall clock runs on, so a suite's waits run out on wake
# (rel099 on 2026-12-09: 901 s asleep). caffeinate -i holds an idle-sleep assertion until this script's pid exits
CAF="${MOADIX_RUN_ALL_CAFFEINATE:-/usr/bin/caffeinate}"
if [ -x "$CAF" ]; then
  "$CAF" -i -w $$ </dev/null >/dev/null 2>&1 &
  say "run-all: keeping the Mac awake while the suites run (caffeinate -i); closing the lid still sleeps it"
else
  say "run-all: $CAF is not there, so the Mac may sleep during the run and a suite's waits can run out"
fi
while IFS='|' read -r name kind cmd; do
  [ -z "$name" ] && continue
  if [ "$bad" -gt 0 ] && [ "$KEEP" = 0 ]; then break; fi
  ran=$((ran + 1))
  # run each part of the command with the pinned python (fetch_tools && tools/run.py is two parts)
  line=$(printf '%s' "$cmd" | sed "s#HOME/#$HOME/#g; s#\\([A-Za-z0-9_./-]*\\.py\\)#\"$PY\" \\1#g")
  s0=$(date +%s)
  (cd "$ROOT" && eval "$line") </dev/null >"$LOG/$name.log" 2>&1
  rc=$?
  cat "$LOG/$name.log" >>"$RUNLOG"
  last=$(grep -E '[0-9]+ checks, [0-9]+ passed' "$LOG/$name.log" | tail -1 | sed 's/^ *//')
  n=$(printf '%s' "$last" | sed -n 's/^\([0-9][0-9]*\) checks.*/\1/p')
  [ -n "$n" ] && checks=$((checks + n))
  secs=$(( $(date +%s) - s0 ))
  if [ "$rc" = 0 ]; then
    ok=$((ok + 1)); printf '  PASS  %-16s %s (%d s)\n' "$name" "${last:-exit 0}" "$secs" | tee -a "$RUNLOG"
  else
    bad=$((bad + 1)); failed_names="$failed_names $name"
    printf '  FAIL  %-16s %s (exit %d, %d s); output: %s\n' "$name" "${last:-no summary line}" "$rc" "$secs" \
      "$LOG/$name.log" | tee -a "$RUNLOG"
    grep -E '^ *FAIL' "$LOG/$name.log" | head -5 | sed 's/^/          /' | tee -a "$RUNLOG"
    if [ "$name" = engine ]; then say "          the engine suite's whole output: $HOME/.cache/moadix-engine-suite/last-run.log"; fi
  fi
done <<EOF
$PLAN
EOF

notrun=$((total - ran))
summary="run-all: $total suites, $ok passed, $bad failed, $notrun not run; $checks checks; $(( $(date +%s) - T0 )) s; log $LOG"
if [ "$bad" -gt 0 ]; then summary="$summary; failed:$failed_names"; fi
say "$summary"
[ "$bad" = 0 ] || exit 1
exit 0
