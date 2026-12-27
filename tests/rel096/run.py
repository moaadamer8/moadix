#!/usr/bin/python3
"""0.9.6 suite: every suite in one command (round 0.9 row 13, Amendment 4 proposal 13, ruled 2026-12-05).

    /usr/bin/python3 tests/rel096/run.py

  plan     tests/run-all.sh lists every suite of the repository (no tests/<dir>/run.py left out), the
           fixture suites first and the Terminal-only ones in docs/INSTALL.md's order; --fixtures, --terminal,
           --only, --skip and an unknown name
  run      on a fake repository of stub suites: one summary line with the suites and the checks added up, a log
           per suite and one run log, `latest`; it stops at the first failing suite and names its log and FAIL
           lines; --keep-going runs the rest; a two-part command (fetch_tools.py && run.py) runs both parts
  pre      a precondition stops the run before any suite, with one line and exit 2: the Claude Code sandbox for
           the Terminal-only suites, Docker not running, another container running; --fixtures needs neither
  changed  0.11: --changed picks suites from tests/suites.map (first line wins; tests/<dir>/ and docs built in; an
           unmapped file runs everything; the core files add the sandbox's corpus cases; the sandbox leaves the
           Terminal-only suites for --terminal)
  record   0.11: a passing run on a clean tree is recorded with its commit; --terminal refuses without one for HEAD
           (a full run, or a changed run whose base had one)
  jobs     0.11: fixture suites run up to --jobs at once; SERIAL and Terminal-only suites run alone
  engine   0.11: --terminal and --changed skip the real-engine suite when only container-free files changed since its
           recorded pass; uncommitted changes, --with-engine and a run of every suite run it
  docs     the report, INSTALL, README, the version

Fixtures only: stub suites and a stub docker under $TMPDIR. It never runs a real suite.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "tests", "run-all.sh")
RESULTS = []
T0 = time.time()
BASE = tempfile.mkdtemp(prefix="moadix-r96-", dir=os.environ.get("TMPDIR"))


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def fake_root(suites):
    """A repository of stub suites: {name: (checks, failed)}; a failing stub prints a FAIL line and exits 1."""
    root = tempfile.mkdtemp(dir=BASE)
    os.makedirs(os.path.join(root, ".claude-plugin"))
    with open(os.path.join(root, ".claude-plugin", "plugin.json"), "w") as f:
        json.dump({"version": "9.9.9"}, f)
    for name, (n, bad) in suites.items():
        d = os.path.join(root, "tests", name)
        os.makedirs(d)
        with open(os.path.join(d, "run.py"), "w") as f:
            f.write("import sys\n%sprint('\\n%d checks, %d passed, %d failed')\nsys.exit(%d)\n" % (
                "print('FAIL  [g] the %s stub fails on purpose')\n" % name if bad else "", n, n - bad, bad,
                1 if bad else 0))
    return root


def run(args, root=None, plan=None, env_extra=None):
    env = dict(os.environ, MOADIX_RUN_ALL_LOGS=os.path.join(BASE, "logs"))
    if root:
        env["MOADIX_RUN_ALL_ROOT"] = root
    if plan is not None:
        env["MOADIX_RUN_ALL_SUITES"] = plan
    env.update(env_extra or {})
    p = subprocess.run(["/bin/bash", SCRIPT] + args, capture_output=True, text=True, env=env, timeout=120)
    return p.returncode, p.stdout + p.stderr


def last(out):
    return out.strip().splitlines()[-1] if out.strip() else ""


# ------------------------------------------------------------------ plan
def test_plan():
    G = "plan"
    rc, out = run(["--list"])
    names = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
    cmds = out
    missing = [d for d in sorted(os.listdir(os.path.join(REPO, "tests")))
               if os.path.exists(os.path.join(REPO, "tests", d, "run.py")) and "tests/%s/run.py" % d not in cmds]
    record(G, "every tests/<dir>/run.py of the repository is in the plan", rc == 0 and not missing, missing)
    record(G, "the install suites (render, dryrun) and the guard self-test are in the plan",
           "tests/install/render.py" in cmds and "tests/install/dryrun.py" in cmds and "--guard-selftest" in cmds)
    term = [n for n in names if n in ("rel083", "rel081", "corpus", "render", "dryrun", "tools", "engine")]
    record(G, "the Terminal-only suites come last, in docs/INSTALL.md's order",
           term == ["rel083", "rel081", "corpus", "render", "dryrun", "tools", "engine"] and
           names[-len(term):] == term, names[-8:])
    record(G, "the tool suite fetches the tools first", "managed/fetch_tools.py HOME/.cache/moadix-tools && "
           "tests/tools/run.py" in cmds)
    rc, out = run(["--fixtures", "--list"])
    fx = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
    record(G, "--fixtures: no keychain or engine suite, but rel081 and rel083 (their sandbox-exec cases skip)",
           "corpus" not in fx and "engine" not in fx and "dryrun" not in fx and "rel081" in fx and "rel083" in fx and
           "guard-selftest" in fx, fx[-6:])
    rc, out = run(["--terminal", "--list"])
    tm = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
    record(G, "--terminal: only the Terminal-only suites", tm == term, tm)
    rc, out = run(["--only", "gate2,rel095", "--list"])
    record(G, "--only picks suites", [ln.split()[0] for ln in out.splitlines()] == ["gate2", "rel095"], out)
    rc, out = run(["--skip", "engine", "--terminal", "--list"])
    record(G, "--skip leaves one out", "engine" not in out and "corpus" in out, out)
    rc, out = run(["--skip", "engin", "--list"])
    record(G, "an unknown suite name stops with exit 2", rc == 2 and "no suite is called engin" in out, out)
    rc, out = run(["--bogus"])
    record(G, "an unknown argument stops with exit 2", rc == 2 and "unknown argument" in out, out)


# ------------------------------------------------------------------ run
def plan_of(*rows):
    return "\n".join(rows)


def test_run():
    G = "run"
    root = fake_root({"a": (3, 0), "b": (5, 0), "c": (2, 0)})
    plan = plan_of("a|fixture|tests/a/run.py", "b|fixture|tests/b/run.py", "c|fixture|tests/c/run.py")
    rc, out = run([], root, plan)
    s = last(out)
    record(G, "all pass: exit 0 and one summary line with suites and checks added up",
           rc == 0 and s.startswith("run-all: 3 suites, 3 passed, 0 failed, 0 not run; 10 checks;"), out)
    logdir = s.rsplit("log ", 1)[-1].strip()
    record(G, "a log per suite and one run log holding every suite's output",
           all(os.path.exists(os.path.join(logdir, x + ".log")) for x in "abc") and
           all(open(os.path.join(logdir, x + ".log")).read() in open(os.path.join(logdir, "run.log")).read()
               for x in "abc"), logdir)
    record(G, "`latest` points at this run", os.path.realpath(os.path.join(BASE, "logs", "latest")) ==
           os.path.realpath(logdir))
    record(G, "the first line names the version and the log", "MOADIX 9.9.9" in out.splitlines()[0])

    root = fake_root({"a": (3, 0), "b": (5, 1), "c": (2, 0)})
    rc, out = run(["--jobs", "1"], root, plan)
    s = last(out)
    record(G, "stops at the first failing suite: exit 1, the rest not run, the failure named",
           rc == 1 and "3 suites, 1 passed, 1 failed, 1 not run" in s and s.endswith("failed: b") and
           "PASS  c" not in out, out)
    record(G, "the failing suite's line names its log and shows its FAIL lines",
           "FAIL  b" in out and "b.log" in out and "the b stub fails on purpose" in out, out)
    rc, out = run(["--keep-going"], root, plan)
    record(G, "--keep-going runs every suite", rc == 1 and "3 suites, 2 passed, 1 failed, 0 not run" in last(out),
           out)

    root = fake_root({"f": (1, 0), "t": (4, 0)})
    plan2 = plan_of("two|fixture|tests/f/run.py && tests/t/run.py")
    rc, out = run([], root, plan2)
    record(G, "a two-part command (fetch_tools.py && run.py) runs both parts with the pinned python",
           rc == 0 and "4 checks" in out, out)
    root = fake_root({"f": (1, 1), "t": (4, 0)})
    rc, out = run([], root, plan2)
    record(G, "when the first part fails, the suite fails", rc == 1 and "FAIL  two" in out, out)

    # 0.9.17 (the operator's run-all on 2026-12-09): the Mac went to idle sleep for 901 s while rel099 waited on the
    # gate's test run, and the wait's budget ran out on wake. run-all keeps the Mac awake while it runs
    rec = os.path.join(tempfile.mkdtemp(dir=BASE), "caffeinate.args")
    stub = os.path.join(os.path.dirname(rec), "caffeinate")
    with open(stub, "w") as f:
        f.write("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s\n" % rec)
    os.chmod(stub, 0o755)
    root = fake_root({"a": (3, 0)})
    rc, out = run([], root, plan_of("a|fixture|tests/a/run.py"), {"MOADIX_RUN_ALL_CAFFEINATE": stub})
    t = time.monotonic() + 10  # the stub runs in the background, and this run takes no time
    while not os.path.exists(rec) and time.monotonic() < t:
        time.sleep(0.1)
    time.sleep(0.2)
    args = open(rec).read().split() if os.path.exists(rec) else []
    pid = last(out).rsplit("log ", 1)[-1].strip().rsplit("-", 1)[-1]
    record(G, "the run holds an idle-sleep assertion (caffeinate -i) for as long as run-all runs (-w its pid)",
           rc == 0 and "-i" in args and "-w" in args and args[args.index("-w") + 1:][:1] == [pid], (args, pid, out))
    record(G, "it says so, and that closing the lid still sleeps the Mac",
           "caffeinate -i" in out and "lid" in out, out)
    rc, out = run([], root, plan_of("a|fixture|tests/a/run.py"),
                  {"MOADIX_RUN_ALL_CAFFEINATE": os.path.join(BASE, "no-such-caffeinate")})
    record(G, "without caffeinate the run still runs, and says the Mac may sleep",
           rc == 0 and "1 passed" in last(out) and "may sleep" in out, out)


def test_progress():
    """0.11 (the Terminal run of 6ebbeed): the engine suite built an image for minutes, run-all printed nothing, and
    the operator stopped it. run-all names each suite as it starts, and says every minute what each one is doing."""
    G = "progress"
    root = fake_root({"q": (1, 0), "z": (1, 0)})
    with open(os.path.join(root, "tests", "q", "run.py"), "w") as f:
        f.write("import time\nprint('START 12:00:00  [g] build the app image')\ntime.sleep(4.5)\n"
                "print('\\n1 checks, 1 passed, 0 failed')\n")  # no flush: run-all runs the suites unbuffered
    plan = plan_of("q|fixture|tests/q/run.py", "z|fixture|tests/z/run.py")
    t = time.time()
    rc, out = run(["--jobs", "1"], root, plan, {"MOADIX_RUN_ALL_BEAT": "1"})
    took = time.time() - t
    lines = out.splitlines()
    at = [i for i, ln in enumerate(lines) if ln.startswith("  START ")]
    record(G, "each suite is named as it starts, before its result", [lines[i].split()[1] for i in at] == ["q", "z"] and
           at[0] < next((i for i, ln in enumerate(lines) if ln.startswith("  PASS  q")), -1) < at[1], out)
    beats = [ln for ln in lines if "still working" in ln]
    record(G, "while a suite is quiet run-all says it is still working, for how long, and on what", len(beats) >= 2 and
           all(ln.split()[1] == "q" and "[g] build the app image" in ln for ln in beats), out)
    log = last(out).rsplit("log ", 1)[-1].strip()
    record(G, "those lines go to the screen only, not to the run log",
           beats and "still working" not in open(os.path.join(log, "run.log")).read(), log)
    record(G, "the summary is still the last line, and nothing holds the run open after it",
           rc == 0 and last(out).startswith("run-all: 2 suites, 2 passed") and took < 15, (took, out))
    env = dict(os.environ, MOADIX_RUN_ALL_LOGS=os.path.join(BASE, "logs"), MOADIX_RUN_ALL_ROOT=root,
               MOADIX_RUN_ALL_SUITES=plan, MOADIX_RUN_ALL_BEAT="1")
    p = subprocess.Popen(["/bin/bash", SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.5)
    p.terminate()
    try:
        text = p.communicate(timeout=20)[0]
        ended = True
    except subprocess.TimeoutExpired:
        p.kill()
        text, ended = "", False
    record(G, "a run that is stopped leaves nothing behind that keeps printing", ended and
           text.count("still working") <= 6, text[-600:])


# ------------------------------------------------------------------ preconditions
def stub_docker(info_rc, containers):
    p = os.path.join(tempfile.mkdtemp(dir=BASE), "docker")
    with open(p, "w") as f:
        f.write("#!/bin/sh\ncase \"$1\" in info) exit %d ;; ps) %s ;; esac\n" % (
            info_rc, "; ".join("echo c%d" % i for i in range(containers)) or "true"))
    os.chmod(p, 0o755)
    return p


def test_pre():
    G = "pre"
    root = fake_root({"a": (1, 0), "k": (1, 0), "e": (1, 0)})
    plan = plan_of("a|fixture|tests/a/run.py", "k|terminal|tests/k/run.py", "e|docker|tests/e/run.py")
    before = set(os.listdir(os.path.join(BASE, "logs"))) if os.path.isdir(os.path.join(BASE, "logs")) else set()
    rc, out = run([], root, plan, {"MOADIX_RUN_ALL_SANDBOX_PROBE": "false"})
    after = set(os.listdir(os.path.join(BASE, "logs"))) if os.path.isdir(os.path.join(BASE, "logs")) else set()
    record(G, "inside Claude Code's sandbox the Terminal-only suites stop the run before any suite, in one line",
           rc == 2 and len(out.strip().splitlines()) == 1 and "Claude Code's sandbox" in out and "--fixtures" in out
           and before == after, out)
    ok = {"MOADIX_RUN_ALL_SANDBOX_PROBE": "true"}
    rc, out = run([], root, plan, dict(ok, MOADIX_RUN_ALL_DOCKER=stub_docker(1, 0)))
    record(G, "Docker not running stops the run before any suite (and says --skip engine)",
           rc == 2 and "docker info failed" in out and "--skip engine" in out, out)
    rc, out = run([], root, plan, dict(ok, MOADIX_RUN_ALL_DOCKER=stub_docker(0, 2)))
    record(G, "another container running stops the run before any suite",
           rc == 2 and "2 are running" in out, out)
    rc, out = run([], root, plan, dict(ok, MOADIX_RUN_ALL_DOCKER=stub_docker(0, 0)))
    record(G, "with the sandbox off and Docker idle, every suite runs", rc == 0 and "3 passed" in last(out), out)
    rc, out = run(["--fixtures"], root, plan, {"MOADIX_RUN_ALL_SANDBOX_PROBE": "false",
                                               "MOADIX_RUN_ALL_DOCKER": stub_docker(1, 0)})
    record(G, "--fixtures needs neither, and runs only the fixture suites",
           rc == 0 and "1 suites, 1 passed" in last(out), out)
    rc, out = run(["--skip", "e"], root, plan, dict(ok, MOADIX_RUN_ALL_DOCKER=stub_docker(1, 0)))
    record(G, "--skip engine-like suites removes the Docker precondition", rc == 0, out)
    # 0.9.9 (the operator's run on 0.9.9): this case ran the repository's real corpus suite, which takes longer than
    # run()'s 120 s on the operator's Mac (TimeoutExpired). The probe is the real one (no PROBE override); the suite
    # it would start is a stub, so outside the sandbox the run ends in seconds and passes
    croot = git_root({"corpus": (1, 0)})
    clogs = tempfile.mkdtemp(dir=BASE)
    with open(os.path.join(clogs, "record"), "w") as f:  # 0.11: --terminal needs a passing fixture run
        f.write("%s full - 20261226T000000Z %s\n" % (subprocess.run(GIT + ["-C", croot, "rev-parse", "HEAD"],
                capture_output=True, text=True).stdout.strip(), clogs))
    rc, out = run(["--terminal", "--only", "corpus"], croot, plan_of("corpus|terminal|tests/corpus/run.py"),
                  {"MOADIX_RUN_ALL_LOGS": clogs})
    in_sandbox = subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                                capture_output=True).returncode != 0
    if in_sandbox:
        record(G, "the real probe: in this sandbox, --terminal stops at once", rc == 2 and
               "Claude Code's sandbox" in out, out)
    else:
        record(G, "the real probe: outside the sandbox, --terminal runs the (stub) Terminal-only suite",
               rc == 0 and "1 suites, 1 passed" in last(out), out)


# ------------------------------------------------------------------ 0.11: --changed, the record, --terminal, jobs, engine
GIT = ["/usr/bin/git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgSign=false"]


def git_root(suites, files=None):
    """fake_root as a git repository with one commit; files: {path: text} added to it."""
    root = fake_root(suites)
    for path, text in (files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(root, path)) or root, exist_ok=True)
        with open(os.path.join(root, path), "w") as f:
            f.write(text)
    commit(root, "base")
    return root


def commit(root, msg, files=None):
    for path, text in (files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
        with open(os.path.join(root, path), "w") as f:
            f.write(text)
    if not os.path.isdir(os.path.join(root, ".git")):
        subprocess.run(GIT + ["init", "-q", "-b", "master", root], check=True)
    subprocess.run(GIT + ["-C", root, "add", "-A"], check=True)
    subprocess.run(GIT + ["-C", root, "commit", "-q", "--allow-empty", "-m", msg], check=True)
    return subprocess.run(GIT + ["-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def record_lines(logs):
    p = os.path.join(logs, "record")
    return [ln.split() for ln in open(p)] if os.path.exists(p) else []


def listed(out):
    return [ln.split()[0] for ln in out.splitlines() if ln.strip() and not ln.startswith("run-all:")]


MAP = ("src/b/*  b\n"
       "src/both/*  b c\n"
       "docs/*  @fixtures\n"
       "gate/pretool.py  a\n")


def test_changed():
    G = "changed"
    logs = tempfile.mkdtemp(dir=BASE)
    env = {"MOADIX_RUN_ALL_LOGS": logs, "MOADIX_RUN_ALL_SANDBOX_PROBE": "true"}
    plan = plan_of("a|fixture|tests/a/run.py", "b|fixture|tests/b/run.py", "c|fixture|tests/c/run.py",
                   "guard-selftest|fixture|tests/g/run.py", "k|terminal|tests/k/run.py")
    root = git_root({"a": (1, 0), "b": (2, 0), "c": (3, 0), "g": (1, 0), "k": (1, 0)},
                    {"tests/suites.map": MAP, "src/b/x.py": "1\n", "docs/d.md": "d\n", "other.txt": "o\n"})
    h0 = subprocess.run(GIT + ["-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    rc, out = run(["--fixtures"], root, plan, env)
    rec = record_lines(logs)
    record(G, "a full fixture run that passes on a clean tree is recorded with its commit",
           rc == 0 and rec and rec[-1][:3] == [h0, "full", "-"] and "recorded: full run passed" in out, (out, rec))
    rc, out = run(["--changed"], root, plan, env)
    record(G, "nothing changed since that run: --changed runs nothing and says so",
           rc == 0 and "nothing changed since %s" % h0[:12] in out, out)

    with open(os.path.join(root, "src", "b", "x.py"), "w") as f:
        f.write("2\n")
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "an uncommitted change to a mapped file selects its suites only", listed(out) == ["b"], out)
    record(G, "it names the base it compared with", "since %s" % h0[:12] in out, out)
    commit(root, "b", {"src/both/y.py": "y\n"})
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "committed changes count too; a line can name several suites", listed(out) == ["b", "c"], out)
    commit(root, "t", {"tests/a/helper.py": "h\n"})
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "a file under tests/<dir>/ selects the suite whose command is tests/<dir>/run.py",
           listed(out) == ["a", "b", "c"], out)
    commit(root, "core", {"gate/pretool.py": "x\n"})
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "a hook, ledger, checker, signer or operator-command file adds the sandbox's corpus cases",
           "guard-selftest" in listed(out), out)
    commit(root, "docs", {"docs/d.md": "e\n"})
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "@fixtures selects every fixture suite", listed(out) == ["a", "b", "c", "guard-selftest"], out)
    commit(root, "other", {"other.txt": "p\n"})
    rc, out = run(["--changed", "--list"], root, plan, env)
    record(G, "a file the map does not name runs everything, and says which file",
           listed(out) == ["a", "b", "c", "guard-selftest", "k"] and "other.txt is not in tests/suites.map" in out,
           out)
    rc, out = run(["--changed", "--list", "--base", h0], root, plan, env)
    record(G, "--base compares with another commit", "since %s" % h0[:12] in out, out)
    rc, out = run(["--changed", "--list", "--base", "nope"], root, plan, env)
    record(G, "a --base that is not a commit stops with exit 2", rc == 2 and "not a commit" in out, out)
    rc, out = run(["--changed", "--list"], root, plan, dict(env, MOADIX_RUN_ALL_SANDBOX_PROBE="false"))
    record(G, "inside Claude Code's sandbox the Terminal-only suites are left out and named for --terminal",
           "k" not in listed(out) and "left for tests/run-all.sh --terminal" in out and ": k" in out, out)

    # docs: the gate never reads them, so a doc needs the suites whose source names it
    r3 = git_root({"a": (1, 0), "b": (1, 0)}, {"tests/suites.map": MAP.replace("docs/*  @fixtures\n", ""),
                                               "docs/A.md": "a\n", "docs/N.md": "n\n", "docs/L.md": "l\n",
                                               "tests/lib/helper.py": "# reads L.md\n"})
    with open(os.path.join(r3, "tests", "b", "run.py"), "a") as f:
        f.write("# checks docs/A.md\n")
    p3 = plan_of("a|fixture|tests/a/run.py", "b|fixture|tests/b/run.py")
    l3 = dict(env, MOADIX_RUN_ALL_LOGS=tempfile.mkdtemp(dir=BASE))
    h3 = commit(r3, "b names A.md")
    for doc, want, what in (("docs/A.md", ["b"], "a doc selects the suites whose source names it"),
                            ("docs/N.md", None, "a doc no suite names selects nothing"),
                            ("docs/L.md", ["a", "b"], "a doc a shared test library names runs everything")):
        with open(os.path.join(r3, doc), "a") as f:
            f.write("more\n")
        rc, out = run(["--changed", "--list", "--base", h3], r3, p3, l3)
        record(G, what, ("nothing changed" in out and rc == 0) if want is None else listed(out) == want, out)
        subprocess.run(GIT + ["-C", r3, "checkout", "-q", "--", doc], check=True)

    # a fresh repository with no record compares with master's merge base; here HEAD is master, so nothing changed
    r2 = git_root({"a": (1, 0)}, {"tests/suites.map": MAP})
    rc, out = run(["--changed", "--list"], r2, plan_of("a|fixture|tests/a/run.py"),
                  dict(env, MOADIX_RUN_ALL_LOGS=tempfile.mkdtemp(dir=BASE)))
    record(G, "with no recorded full run, the base is the merge base with master", rc == 0 and "nothing changed" in out,
           out)

    # the real map: every line names suites of the real plan, and nothing in it maps gate code
    rc, out = run(["--list"])
    names = set(listed(out))
    bad = []
    for ln in open(os.path.join(REPO, "tests", "suites.map")):
        ln = ln.split("#", 1)[0].split()
        bad += [s for s in ln[1:] if s not in names and s not in ("@all", "@fixtures")]
    record(G, "tests/suites.map names only suites of the real plan", not bad, bad)
    # 0.11 review: 12c55a8 committed a map whose header had been inserted between every character (14482 lines, no
    # usable line), and the check above passed it. The real map must have its rows, and every other line is a comment.
    raw = open(os.path.join(REPO, "tests", "suites.map")).read().splitlines()
    rows = [ln for ln in raw if ln.strip() and not ln.lstrip().startswith("#")]
    junk = [ln for ln in rows if len(ln.split("#", 1)[0].split()) < 2]
    record(G, "tests/suites.map is a map: at least its rel096 and tests/lib rows, no stray line, under 100 lines",
           len(raw) < 100 and not junk and any(ln.split()[:2] == ["tests/suites.map", "rel096"] for ln in rows) and
           any(ln.split()[:2] == ["tests/lib/*", "@all"] for ln in rows), (len(raw), junk[:3]))


def test_record():
    G = "record"
    logs = tempfile.mkdtemp(dir=BASE)
    env = {"MOADIX_RUN_ALL_LOGS": logs, "MOADIX_RUN_ALL_SANDBOX_PROBE": "true"}
    plan = plan_of("a|fixture|tests/a/run.py", "k|terminal|tests/k/run.py")
    root = git_root({"a": (1, 0), "k": (1, 0)}, {"tests/suites.map": "src/*  a\n"})
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "--terminal with no passing fixture run for this commit stops before any suite, exit 2",
           rc == 2 and "no passing fixture run is recorded" in out and "PASS" not in out, out)
    with open(os.path.join(root, "dirty"), "w") as f:
        f.write("x")
    rc, out = run(["--fixtures"], root, plan, env)
    record(G, "a fixture run on a tree with changes is not recorded",
           rc == 0 and not record_lines(logs) and "not recorded" in out and "had changes" in out, out)
    os.remove(os.path.join(root, "dirty"))
    bad = git_root({"a": (1, 1)})
    rc, out = run(["--fixtures"], bad, plan_of("a|fixture|tests/a/run.py"), env)
    record(G, "a failing fixture run is not recorded", rc == 1 and not record_lines(logs), out)
    rc, out = run(["--fixtures", "--only", "a"], root, plan, env)
    record(G, "a run of chosen suites (--only, --skip) is not recorded as full", not record_lines(logs), out)
    rc, out = run(["--fixtures"], root, plan, env)
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "after a passing fixture run on this commit, --terminal runs only the Terminal-only suites",
           rc == 0 and "a full fixture run passed at" in out and "PASS  k" in out and "PASS  a" not in out, out)
    h1 = commit(root, "next", {"src/x.py": "1\n"})
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "a new commit needs its own fixture run", rc == 2 and h1[:12] in out, out)
    rc, out = run(["--changed"], root, plan, env)
    record(G, "a --changed run that passes on a clean tree is recorded with its base",
           rc == 0 and record_lines(logs)[-1][:2] == [h1, "changed"] and "PASS  a" in out, (out, record_lines(logs)))
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "--terminal accepts a changed run whose base had a full run (the chain is named)",
           rc == 0 and "a changed run passed at %s since" % h1[:12] in out and "PASS  k" in out, out)
    rc, out = run(["--terminal", "--list"], root, plan, dict(env, MOADIX_RUN_ALL_LOGS=tempfile.mkdtemp(dir=BASE)))
    record(G, "--list never needs a record", rc == 0 and listed(out) == ["k"], out)


def stamp_root(suites, sleep):
    """stub suites that write their start and end times to $BASE/times/<name> and sleep in between."""
    root = fake_root({n: (1, 0) for n in suites})
    times = os.path.join(BASE, "times-%d" % len(os.listdir(BASE)))
    os.makedirs(times)
    for n in suites:
        with open(os.path.join(root, "tests", n, "run.py"), "w") as f:
            f.write("import time\nt=time.time()\ntime.sleep(%s)\nopen(%r,'w').write('%%f %%f' %% (t, time.time()))\n"
                    "print('1 checks, 1 passed, 0 failed')\n" % (sleep, os.path.join(times, n)))
    return root, times


def spans(times):
    return {n: tuple(float(x) for x in open(os.path.join(times, n)).read().split()) for n in os.listdir(times)}


def test_jobs():
    G = "jobs"
    names = ["p1", "p2", "p3", "p4", "s1", "p5"]
    root, times = stamp_root(names, 1.0)
    plan = plan_of(*["%s|fixture|tests/%s/run.py" % (n, n) for n in names])
    t = time.time()
    rc, out = run(["--jobs", "4"], root, plan, {"MOADIX_RUN_ALL_SERIAL": "s1"})
    took = time.time() - t
    sp = spans(times)
    s1 = sp.get("s1", (0, 0))
    overlap = [n for n, (a, b) in sp.items() if n != "s1" and a < s1[1] and b > s1[0]]
    record(G, "--jobs 4: four suites run at once; the summary adds every suite up",
           rc == 0 and "6 suites, 6 passed, 0 failed, 0 not run; 6 checks" in last(out) and took < 5.5,
           (took, out))
    record(G, "a SERIAL suite runs alone (no other suite runs while it does)", not overlap and len(sp) == 6,
           (overlap, sp))
    record(G, "the first line says how many run at once", "up to 4 at once" in out.splitlines()[0], out)
    root, times = stamp_root(["q1", "q2"], 0.5)
    plan2 = plan_of("q1|fixture|tests/q1/run.py", "q2|fixture|tests/q2/run.py")
    rc, out = run(["--jobs", "1"], root, plan2)
    sp = spans(times)
    record(G, "--jobs 1 runs one suite at a time", rc == 0 and sp["q1"][1] <= sp["q2"][0], sp)
    root, times = stamp_root(["t1", "t2"], 0.5)
    rc, out = run([], root, plan_of("t1|terminal|tests/t1/run.py", "t2|terminal|tests/t2/run.py"),
                  {"MOADIX_RUN_ALL_SANDBOX_PROBE": "true"})
    sp = spans(times)
    record(G, "Terminal-only suites always run one at a time", rc == 0 and sp["t1"][1] <= sp["t2"][0], sp)
    root = fake_root({"a": (3, 0), "b": (5, 1), "c": (2, 0), "d": (1, 0)})
    rc, out = run(["--jobs", "2"], root, plan_of(*["%s|fixture|tests/%s/run.py" % (n, n) for n in "abcd"]))
    record(G, "after a failure no new suite starts; one already started finishes",
           rc == 1 and "1 failed" in last(out) and "PASS  d" not in out, out)
    rc, out = run(["--jobs", "0"], root, plan)
    record(G, "--jobs needs a number from 1", rc == 2 and "--jobs" in out, out)
    real = open(SCRIPT).read()
    record(G, "the suites that measure time or wait on a budget are SERIAL in the real script",
           'SERIAL="${MOADIX_RUN_ALL_SERIAL-gate2,inc6,mainguard,rel084,rel099}"' in real)


def test_engine():
    G = "engine"
    logs = tempfile.mkdtemp(dir=BASE)
    dk = stub_docker(0, 0)
    env = {"MOADIX_RUN_ALL_LOGS": logs, "MOADIX_RUN_ALL_SANDBOX_PROBE": "true", "MOADIX_RUN_ALL_DOCKER": dk}
    plan = plan_of("a|fixture|tests/a/run.py", "k|terminal|tests/k/run.py", "engine|docker|tests/e/run.py")
    root = git_root({"a": (1, 0), "k": (1, 0), "e": (4, 0)}, {"tests/suites.map": "docs/*  a\ngate/*  a\n"})
    run(["--fixtures"], root, plan, env)
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "no engine pass recorded: --terminal runs the engine suite, and records its pass",
           rc == 0 and "PASS  engine" in out and record_lines(logs)[-1][1] == "engine", (out, record_lines(logs)))
    commit(root, "docs", {"docs/x.md": "x\n"})
    run(["--changed"], root, plan, env)
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "only files that cannot build or run containers changed: the engine suite is skipped, with the reason",
           rc == 0 and "PASS  engine" not in out and "real-engine suite is not run" in out and "--with-engine" in out,
           out)
    rc, out = run(["--terminal", "--with-engine"], root, plan, env)
    record(G, "--with-engine runs it anyway", rc == 0 and "PASS  engine" in out, out)
    commit(root, "gate", {"gate/confined.py": "x\n"})
    run(["--changed"], root, plan, env)
    rc, out = run(["--terminal"], root, plan, env)
    record(G, "a gate file changed: the engine suite runs (any file not known to be container-free counts)",
           rc == 0 and "PASS  engine" in out, out)
    rc, out = run([], root, plan, env)
    record(G, "a run of every suite (install.sh's check of a new Claude Code version) always runs it",
           "PASS  engine" in out, out)
    with open(os.path.join(root, "docs", "y.md"), "w") as f:
        f.write("y\n")
    rc, out = run(["--terminal", "--list"], root, plan, env)
    record(G, "uncommitted changes: the engine suite is not skipped (not sure means run it)", "engine" in listed(out),
           out)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.5 to 0.9.6 update section, which runs tests/run-all.sh",
           "## Updating from 0.9.5 to 0.9.6" in inst and "tests/run-all.sh" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.6-report.md")))
    readme = open(os.path.join(REPO, "README.md")).read()
    record(G, "the README lists the script and the suite", "run-all.sh" in readme and "rel096" in readme)
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.6 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 6), v)
    record(G, "the script is executable", os.access(SCRIPT, os.X_OK))
    record(G, "0.11: the README gives --changed and --terminal and the one-run-per-release rule",
           "--changed" in readme and "--terminal" in readme and "One full fixture run per release" in readme)
    record(G, "0.11: INSTALL's update runs --terminal, not every suite again",
           "/bin/bash tests/run-all.sh --terminal" in inst.split("## Updating from 0.10.1 to 0.11.0", 1)[-1])
    rep = open(os.path.join(REPO, "docs", "release-0.11-report.md")).read()
    record(G, "0.11: the report records the full fixture run's commit and result", "## Test runs" in rep)


def main():
    try:
        test_plan()
        test_run()
        test_progress()
        test_pre()
        test_changed()
        test_record()
        test_jobs()
        test_engine()
        test_docs()
    finally:
        shutil.rmtree(BASE, ignore_errors=True) if not os.environ.get("KEEP") else print("kept", BASE)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
