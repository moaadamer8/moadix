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
    rc, out = run([], root, plan)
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
    croot = fake_root({"corpus": (1, 0)})
    rc, out = run(["--terminal", "--only", "corpus"], croot, plan_of("corpus|terminal|tests/corpus/run.py"))
    in_sandbox = subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                                capture_output=True).returncode != 0
    if in_sandbox:
        record(G, "the real probe: in this sandbox, --terminal stops at once", rc == 2 and
               "Claude Code's sandbox" in out, out)
    else:
        record(G, "the real probe: outside the sandbox, --terminal runs the (stub) Terminal-only suite",
               rc == 0 and "1 suites, 1 passed" in last(out), out)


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


def main():
    try:
        test_plan()
        test_run()
        test_pre()
        test_docs()
    finally:
        shutil.rmtree(BASE, ignore_errors=True) if not os.environ.get("KEEP") else print("kept", BASE)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
