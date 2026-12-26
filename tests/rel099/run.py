#!/usr/bin/python3
"""0.9.9 suite: tests on the shipped images, and the gate's test runner (round 0.9 rows 7 and 9, ruled 2026-12-05 as
one increment in full; task-tracker MF-69, MF-45, MF-38, MF-39, MF-40). Written before the fix; on 0.9.8 its fix
checks fail.

    /usr/bin/python3 tests/rel099/run.py

  conf     tests.runner and tests.services build:/user: are checked (here and at ADOPT)
  runner   the tests gate builds tests.runner's image from the product at HEAD (with its target) and runs the suite
           and the install step on it; the evidence names the image; a target that is not a stage is refused
  default  with no runner the suite runs on the gate's image, named; a product that ships another Node major gets a WARN
  svc      a service with build: runs on the image built from the product (with its user), keeping the gate
           service's alias and URL; the gate's postgres beside a shipped postgres:18 gets a WARN
  trivy    check-trivy builds and scans the runner and service images it will run
  dev      /moadix:run-tests's plan: product-tests.yaml's unit targets ({artifact} under /out), a ui target named
           and not run, tests.command as the fallback, nothing to run refused, a glob that leaves the product refused
  run      /moadix:run-tests before phase 7 is refused; from phase 7 the hook starts the gate's run on HEAD, and
           .sdlc/cache/testrun.json gives the status, the targets' counts, the images and the log; it changes no state
  docs     the command, the guide, the report, INSTALL, README, the version

Fixtures only: throwaway repos under $TMPDIR, the engine double, the stub checker.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r99").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
import check_exec as X  # noqa: E402
import testimages  # noqa: E402
from gate import confined, pathmap, state  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "b4bb1a8"  # 0.9.8
SMOKE = os.path.join(REPO, "tests", "fixtures", "smoke")
DBL = os.path.join(E.base, "engine-double")
SD = "." + "sdlc"
PASS = os.path.join(REPO, "tests", "exec", "double", "pass")
NODE, PG = confined.image("node"), confined.image("postgres")
BASE_PT = open(os.path.join(SMOKE, "product-tools.yaml")).read()
KNOWN = set(confined.config().get("services") or {})


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def product(name, pt=BASE_PT, files=None):
    p = os.path.join(E.base, name)
    shutil.copytree(SMOKE, p, ignore=shutil.ignore_patterns(".claude", "product-tools.yaml"))
    for rel, text in (files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(p, rel)) or p, exist_ok=True)
        with open(os.path.join(p, rel), "w") as f:
            f.write(text)
    subprocess.run(["/usr/bin/git", "init", "-q", p])
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.commit(p, "smoke fixture")
    E.init(p, name + "fx")
    E.write(p, SD + "/config/product-tools.yaml", pt)
    return p


def run_gate(p, gate, label):
    shutil.rmtree(DBL, ignore_errors=True)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_exec.py"), "--gate", gate, "--phase", label],
                    cwd=p, env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes", MOADIX_DOUBLE_OUTPUTS=PASS),
                    timeout=300)
    return r.returncode, r.stdout + r.stderr


def calls():
    f = os.path.join(DBL, "calls.log")
    return [json.loads(x) for x in open(f).read().splitlines() if x.strip()] if os.path.exists(f) else []


def runs_named(suffix):
    return [c for c in calls() if c[:1] == ["run"] and "--name" in c and c[c.index("--name") + 1].endswith(suffix)]


def image_of(c):
    """The image of a `docker run` argv: the first word after the options that is a pinned ref or a built tag."""
    return next((w for w in c if w.startswith(("docker.io/", "moadix/", "mcr.", "ghcr."))), None)


RUNNER_DF = "FROM %s AS base\nCOPY src /app\n\nFROM base AS test\nWORKDIR /app\n" % NODE
DB_DF = "FROM %s\n" % PG


# ------------------------------------------------------------------ conf
def test_conf():
    G = "conf"
    ok = {"tests": {"command": ["x"], "runner": {"build": {"context": ".", "dockerfile": "Dockerfile.test",
                                                               "target": "test"}},
                    "services": ["postgres", {"name": "postgres", "build": {"dockerfile": "db.Dockerfile"},
                                              "user": "70:70"}]}}
    record(G, "a runner build and a service build with its user are accepted", testimages.validate(ok, KNOWN) == [],
           testimages.validate(ok, KNOWN))
    bad = [({"runner": {"image": "node:22"}}, "tests.runner takes one key"),
           ({"runner": {"build": {"dockerfile": "../x/Dockerfile"}}}, "outside the repository"),
           ({"runner": {"build": {"target": "a b"}}}, "is not a stage name"),
           ({"runner": {"build": {"args": {"X": "1"}}}}, "build.args is refused"),
           ({"services": [{"name": "redis"}]}, "not one of the gate's service containers"),
           ({"services": [{"name": "postgres", "user": "0:0"}]}, "is not uid:gid (not root)"),
           ({"services": [{"name": "postgres", "image": "postgres:18"}]}, "image is refused")]
    for t, want in bad:
        got = testimages.validate({"tests": t}, KNOWN)
        record(G, "refused: %s" % want, any(want in x for x in got), got)
    from gate import adopt
    try:
        adopt._validate_tools({"tests": {"runner": {"image": "node:22"}}})
        why = ""
    except adopt.ProposalError as e:
        why = str(e)
    record(G, "ADOPT refuses a product-tools.yaml with a malformed runner", "tests.runner takes one key" in why, why)


# ------------------------------------------------------------------ runner
def test_runner():
    G = "runner"
    pt = BASE_PT.replace("tests:\n", "tests:\n  runner:\n    build:\n      dockerfile: Dockerfile.test\n      target: test\n", 1)
    p = product("rn", pt, {"Dockerfile.test": RUNNER_DF})
    E.commit(p, "runner")
    rc, out = run_gate(p, "tests", "8")
    builds = [c for c in calls() if c[:1] == ["build"]]
    tr = runs_named("-tests")
    inst = runs_named("-install-product")
    record(G, "MF-69: the tests gate built tests.runner's Dockerfile at its target, and passes", rc == 0 and any(
        "--target" in c and c[c.index("--target") + 1] == "test" and "Dockerfile.test" in " ".join(c) for c in builds),
           (out[-600:], builds))
    tag = next((c[c.index("-t") + 1] for c in builds if "-t" in c), None) or next(
        (c[c.index("--tag") + 1] for c in builds if "--tag" in c), None)
    record(G, "the suite ran on the built image, not the gate's node image",
           tr and image_of(tr[0]) == tag and NODE not in tr[0], (tag, tr[:1]))
    record(G, "the install step (npm ci) ran on it too", inst and image_of(inst[0]) == tag, inst[:1])
    record(G, "the evidence names the image: the Dockerfile, the target and the image id",
           "tests: ran on the image built from Dockerfile.test target test (" in out, out[-800:])
    q = product("rn2", pt.replace("target: test", "target: tests"), {"Dockerfile.test": RUNNER_DF})
    E.commit(q, "runner")
    rc, out = run_gate(q, "tests", "8")
    record(G, "a target that is not a stage is refused, naming the stages", rc != 0 and
           "build target tests is not a stage of Dockerfile.test (its stages: base, test)" in out, out[-600:])
    s = product("rn3", BASE_PT.replace("tests:\n", "tests:\n  runner:\n    build:\n      dockerfile: Dockerfile.test\n", 1),
                {"Dockerfile.test": "FROM node:24-slim\n"})
    E.commit(s, "runner")
    rc, out = run_gate(s, "tests", "8")
    record(G, "the runner's Dockerfile meets the gate's build rules (an unpinned FROM is refused)",
           rc != 0 and "the test runner's Dockerfile" in out, out[-600:])


# ------------------------------------------------------------------ default
def test_default():
    G = "default"
    p = product("df")
    rc, out = run_gate(p, "tests", "8")
    record(G, "with no runner the suite runs on the gate's node image, and the evidence names it",
           rc == 0 and "tests: ran on the gate's image %s" % NODE in out and image_of(runs_named("-tests")[0]) == NODE,
           out[-600:])
    record(G, "the smoke product ships Node 24, as the gate's image: no WARN", "WARN the suite ran on" not in out)
    q = product("df2", files={"Dockerfile": "FROM docker.io/library/node:22-slim@sha256:%s\nCOPY src /app\n" % ("e" * 64)})
    rc, out = run_gate(q, "tests", "8")
    record(G, "MF-45: a product that ships Node 22 gets a WARN naming both majors and where, and how to declare its image",
           "WARN the suite ran on the gate's node 24 image, but the product ships node 22 (Dockerfile:1); declare "
           "tests.runner" in out, out[-800:])
    record(G, "a WARN is a note: the gate still passes", rc == 0, out[-300:])
    st = runs_named("-stryker")
    rc, out = run_gate(q, "stryker", "8")
    record(G, "Stryker runs on the same image and gets the same WARN", "stryker: ran on the gate's image" in out and
           "WARN the suite ran on the gate's node 24 image" in out, (st, out[-600:]))


# ------------------------------------------------------------------ svc
def test_svc():
    G = "svc"
    pt = BASE_PT.replace("tests:\n", "tests:\n  services:\n    - name: postgres\n      build:\n        dockerfile: db.Dockerfile\n"
                                     "      user: \"70:70\"\n", 1)
    p = product("sv", pt, {"db.Dockerfile": DB_DF, "compose.db.yaml": "services:\n  db:\n    image: postgres:17\n"})
    E.commit(p, "svc")
    rc, out = run_gate(p, "tests", "8")
    sv = next((c for c in calls() if c[:1] == ["run"] and "-d" in c and "--name" in c and
               "-svc-postgres" in c[c.index("--name") + 1]), [])
    tr = runs_named("-tests")
    record(G, "MF-69: the service built from the product's Dockerfile runs, as the image's own user", rc == 0 and
           (image_of(sv) or "").startswith("moadix/") and "70:70" in sv, (out[-500:], sv))
    record(G, "it keeps the gate service's alias and the suite's DATABASE_URL", "postgres.moadix.test" in " ".join(sv)
           and "DATABASE_URL=postgres://moadix@postgres.moadix.test:5432/test" in " ".join(tr[0] if tr else []), sv)
    record(G, "the evidence names the service's image", "service postgres ran on the image built from db.Dockerfile (" in out,
           out[-600:])
    q = product("sv2", BASE_PT.replace("tests:\n", "tests:\n  services: [postgres]\n", 1),
                {"compose.db.yaml": "services:\n  db:\n    image: postgres:18-alpine\n"})
    E.commit(q, "svc")
    rc, out = run_gate(q, "tests", "8")
    record(G, "MF-45: the gate's postgres 17 beside a shipped postgres:18 gets a WARN", rc == 0 and
           "service postgres ran on the gate's image %s" % PG in out and
           "WARN the suite ran on the gate's postgres 17 image, but the product ships postgres 18 (compose.db.yaml:3)" in out,
           out[-800:])


# ------------------------------------------------------------------ trivy
def test_trivy():
    G = "trivy"
    import check_scanners
    pt = {"tests": {"runner": {"build": {"dockerfile": "Dockerfile.test", "target": "test"}},
                    "services": [{"name": "postgres", "build": {"dockerfile": "db.Dockerfile"}}]}}
    p = product("tv", files={"Dockerfile.test": RUNNER_DF, "db.Dockerfile": DB_DF})
    E.commit(p, "images")
    got = check_scanners.built_targets(p, pt)
    record(G, "check-trivy builds and scans the runner image at its target and the service image",
           any(t[2] == "Dockerfile.test" and t[3] == "test" and t[0].startswith("test runner image") for t in got) and
           any(t[2] == "db.Dockerfile" and t[0].startswith("test service postgres") for t in got), got)


# ------------------------------------------------------------------ dev
PTESTS = ("targets:\n  - id: unit\n    level: unit\n    runner: custom\n"
          "    command: [npx, vitest, run, --reporter=junit, \"--outputFile={artifact}\"]\n"
          "  - id: api\n    level: unit\n    runner: node-test\n    test_globs: [\"tests/api/*.test.js\"]\n"
          "  - id: ui\n    level: ui\n    runner: custom\n    command: [npx, playwright, test]\n")


def test_dev():
    G = "dev"
    p = product("dv")
    E.write(p, SD + "/config/product-tests.yaml", PTESTS)
    got, notes = X.dev_targets(p, X._pt(p))
    record(G, "product-tests.yaml's unit targets, {artifact} as the target's JUnit file under /out",
           [(t[0], t[3]) for t in got] == [("unit", "junit.xml"), ("api", "junit-api.xml")] and
           "--outputFile=/out/junit.xml" in got[0][1] and "/out/junit-api.xml" in " ".join(got[1][1]) and
           "tests/api/*.test.js" in got[1][1], got)
    record(G, "a ui target is named for the live run (0.11, F9)", any(n.startswith("target ui (level ui) runs in the "
                                                                          "live run") for n in notes), notes)
    script = X.tool_script("dev-tests", p, X._pt(p))
    record(G, "the script runs each target in the work copy, keeping each exit status", "echo $? > /out/rc-unit" in script
           and "echo $? > /out/rc-api" in script and "playwright" not in script, script[-500:])
    q = product("dv2")
    got, _n = X.dev_targets(q, X._pt(q))
    record(G, "with no product-tests.yaml, tests.command is the one target", [t[0] for t in got] == ["tests"], got)
    r = product("dv3", "live: {}\n")
    try:
        X.dev_targets(r, X._pt(r))
        why = ""
    except confined.Refused as e:
        why = str(e)
    record(G, "nothing to run is refused, naming both files", "product-tests.yaml declares no unit-level target" in why, why)
    E.write(r, SD + "/config/product-tests.yaml", "targets:\n  - id: u\n    runner: node-test\n    test_globs: [../x]\n")
    try:
        X.dev_targets(r, X._pt(r))
        why = ""
    except confined.Refused as e:
        why = str(e)
    record(G, "a test glob that leaves the product is refused", "leaves the product" in why, why)


# ------------------------------------------------------------------ run
def head(p):
    return subprocess.run(["/usr/bin/git", "-C", p, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        pl = {"phase": label, "source_commit": head(p), "validation": {"verdict": "pass", "results": [],
                                                                      "digest": "sha256:fixture"}}
        r = E.checker("record", "--product", pid, "--action", "APPROVE %s" % label, "--code", E.fresh(),
                      "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
        assert r.returncode == 0, r.stdout + r.stderr
        state.append_line(p, r.stdout.strip())
    state.write_phase(p, state.replay(pid, [json.loads(ln["body"]) for ln in E.ledger(p)]))


def wait_result(p, budget=240):
    # 0.9.17: the budget is awake time (time.monotonic stops while the Mac sleeps; on 2026-12-09 a 901 s idle sleep
    # spent a wall-clock budget before the worker could run)
    f = os.path.join(p, SD, "cache", "testrun.json")
    t = time.monotonic() + budget
    doc = {}
    while time.monotonic() < t:
        try:
            doc = json.load(open(f))
        except (OSError, ValueError):
            doc = {}
        if doc.get("status") not in (None, "running"):
            return doc
        time.sleep(0.5)
    return doc


def test_run():
    G = "run"
    g = E.repo("rg", docs=("00-brd.md", "01-research.md", "02-prd.md"))
    with open(os.path.join(g, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(g, "rgfx")
    d, why = E.pretool(g, "Skill", {"skill": "moadix:run-tests"})
    record(G, "MF-40: /moadix:run-tests before phase 7 is refused, naming the phase", d == "deny" and
           "from phase 7 on" in why and "the current phase is 0" in why, (d, why))
    approve_until(g, "rgfx", "7")
    d, why = E.pretool(g, "Skill", {"skill": "moadix:run-tests"})
    doc = wait_result(g)
    record(G, "in phase 7 it goes through; with nothing declared to run the result says so",
           d != "deny" and doc.get("phase") == "7" and doc.get("status") == "fail" and
           any("nothing to run" in x for x in doc.get("failures") or []), (d, why, doc))
    p = product("ru")  # code exists: onboarding phase B
    n0 = len(E.ledger(p))
    shutil.rmtree(DBL, ignore_errors=True)
    d, why = E.pretool(p, "Skill", {"skill": "moadix:run-tests"})
    record(G, "in onboarding phase B (the product's own code) the call goes through", d != "deny", (d, why))
    doc = wait_result(p)
    record(G, "MF-38, MF-39: the gate ran the suite confined on HEAD, and .sdlc/cache/testrun.json says pass",
           doc.get("status") == "pass" and doc.get("commit") == head(p) and doc.get("phase") == "B", doc)
    record(G, "it gives each target's counts", doc.get("targets") == [{"id": "tests", "exit": 0, "junit": True,
                                                                       "tests": 2, "failed": 0, "skipped": 0}], doc)
    record(G, "it names the image the suite ran on, and the run's log under .sdlc/evidence/dev/",
           any("ran on the gate's image %s" % NODE in x for x in doc.get("images") or []) and
           str(doc.get("log") or "").startswith(".sdlc/evidence/dev/") and os.path.isfile(os.path.join(p, doc["log"])),
           doc)
    dev = runs_named("-devtests")
    record(G, "it ran in the confined runner (the engine's run, no network, the gate's labels)", dev and
           "--network" in dev[0] and dev[0][dev[0].index("--network") + 1] == "none" and
           any(w.startswith("moadix.owner=gate") for w in dev[0]), dev[:1])
    record(G, "it changes no gate state (no ledger line)", len(E.ledger(p)) == n0)
    d, _why = E.pretool(p, "SlashCommand", {"command": "/moadix:run-tests"})
    record(G, "the slash-command form starts it too", d != "deny" and wait_result(p).get("status") == "pass")
    os.makedirs(os.path.join(p, ".double-tests"), exist_ok=True)
    with open(os.path.join(p, ".double-tests", "junit.xml"), "w") as f:
        f.write('<testsuites><testcase name="adds"><failure message="no"/></testcase><testcase name="b"/></testsuites>')
    E.commit(p, "a failing test")
    d, _why = E.pretool(p, "Skill", {"skill": "moadix:run-tests"})
    doc = wait_result(p)
    record(G, "a failing test is a fail, named", doc.get("status") == "fail" and
           any("failed: adds" in x for x in doc.get("failures") or []), doc)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    cmd = open(os.path.join(REPO, "commands", "run-tests.md")).read()
    record(G, "the command says what runs, where, and where to read the result", ".sdlc/cache/testrun.json" in cmd and
           "product-tests.yaml" in cmd and "tests.runner" in cmd and "127.0.0.1" in cmd)
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    record(G, "the guide (phases 7 and 8) says how to run tests", "/moadix:run-tests" in cov and "tests.runner" in cov)
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.8 to 0.9.9 update section", "## Updating from 0.9.8 to 0.9.9" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.9-report.md")))
    record(G, "the README lists the suite", "rel099" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.9 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 9), v)
    record(G, "run-all.sh lists the suite", "rel099|fixture|tests/rel099/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())


def main():
    try:
        for t in (test_conf, test_runner, test_default, test_svc, test_trivy, test_dev, test_run, test_docs):
            try:
                t()
            except Exception as e:  # noqa: BLE001 (a crash is a failure, and the rest still runs)
                import traceback
                record(t.__name__[5:], "crashed: %r" % (e,), False, traceback.format_exc()[-1200:])
    finally:
        bad = list(E.violations())
        record("guard", "no test read, wrote or started a real product, keychain or ~/.claude", not bad, bad[:3])
        E.remove() if not os.environ.get("KEEP") else print("kept", E.base)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
