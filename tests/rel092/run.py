#!/usr/bin/python3
"""0.9.2 suite: the fix lane (increment 2 of docs/ROUND-0.9-PLAN.md; Amendment 4 proposal 8, decided 2026-12-04;
task-tracker MF-42, MF-43, MF-44, MF-73, MF-75). Written before the fix; on 0.9.1 its fix checks fail.

    /usr/bin/python3 tests/rel092/run.py

  write     in phases 8, 9, 10a to 10c the agent may write phase 7's code paths and the earlier phases' tests (the
            fix lane), never phase 7's documents; phase 11 may not; stryker.config.json is phase 8's (MF-43);
            restoring a committed path is not a write (MF-75), restoring it from another commit is
  judge     a lane commit is refused with no Fix-Lane trailer, an entry of the wrong form, an entry the phase's
            documents do not define, only a test, no test, more than 10 files or 300 lines, a package.json change
            outside devDependencies and overrides (MF-44), or an auth, payment or tenancy module without a WAIVE;
            a dependency pin may name its check instead of a test
  proof     check-lane-<phase> runs the tests on the parent with the commit's tests, then on the commit (the confined
            tests gate, through the engine double): fails-then-passes is OK; a test that already passes at the parent
            fails the check; a pin's check must have failed before the commit and pass after it
  record    a proven commit becomes a FIX-LANE gate action (journal, countersigned by the next code)
  review    phase 7's code reviewer is scheduled on the lane's files in a lane phase, and only then
  weak      a lane commit that removes an assertion is flagged by the weakening check like any other

Fixtures only: throwaway repos under $TMPDIR, the stub checker, the engine double (no Docker).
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

E = fixtures.Env("r92").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, lane, pathmap, state, verify, weakening  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "6f6c3dd"  # 0.9.1 plus the GF-1 note
PASS = os.path.join(REPO, "tests", "exec", "double", "pass")
DBL = os.path.join(E.base, "engine-double")
FAILING_JUNIT = open(os.path.join(PASS, "tests", "junit.xml")).read().replace(
    '<testcase name="refuses empty" time="0.000168" classname="test" file="/work/test/notes.test.js"/>',
    '<testcase name="refuses empty" time="0.000168" classname="test" file="/work/test/notes.test.js">'
    '<failure message="expected a refusal"/></testcase>').replace("<!-- pass 2 -->", "<!-- pass 1 -->").replace(
    "<!-- fail 0 -->", "<!-- fail 1 -->")
PASSING_JUNIT = open(os.path.join(PASS, "tests", "junit.xml")).read()


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def stub_line(p, pid, action, pl):
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    entries = [json.loads(ln["body"]) for ln in E.ledger(p)]
    state.write_phase(p, state.replay(pid, entries))


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


FILES = {
    "package.json": json.dumps({"name": "lanefx", "version": "1.0.0", "scripts": {"test": "node --test"},
                                "dependencies": {"left-pad": "1.3.0"}, "devDependencies": {"vitest": "1.0.0"}},
                               indent=1) + "\n",
    "package-lock.json": json.dumps({"name": "lanefx", "lockfileVersion": 3, "packages": {}}) + "\n",
    "src/notes.js": "exports.store = (s) => s;\n",
    "tsconfig.json": "{\"compilerOptions\": {\"strict\": true, \"noEmit\": true}}\n",
    ".dependency-cruiser.json": "{\"forbidden\": []}\n",
    "src/.double-tests/junit.xml": FAILING_JUNIT,
    "src/.double-tests/run.rc": "1\n",
    "tests/notes.test.js": "it('stores', () => { expect(store('a')).toBe('a'); });\n",
    "Dockerfile": "FROM node@sha256:%s\nRUN apk add --no-cache curl=8.14.1-r1\n" % ("a" * 64),
}
PT = "tests:\n  command: [npm, test]\n"


def put(p, rel, text):
    full = os.path.join(p, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(text)


def product(name, phase="8", files=None):
    p = E.repo(name, docs=("00-brd.md",))
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")  # the gate's state is never committed (the tests reset the branch)
    out = E.init(p, name + "fx")  # before the code: a product with code starts in onboarding mode
    assert os.path.exists(os.path.join(p, ".sdlc", "product.yaml")), out
    for rel, text in dict(FILES, **(files or {})).items():
        put(p, rel, text)
    put(p, "sdlc/08-testing.md", "# Testing\n\n## Defect register\n\n### DEF-1 — store accepts an empty note\n")
    put(p, "sdlc/09-security-report.md", "# Security\n\n| ID | Severity |\n|---|---|\n| SF-2 | medium |\n")
    E.commit(p, "product files")
    put(p, ".sdlc/config/product-tools.yaml", PT)
    approve_until(p, name + "fx", phase)
    return p


def lane_commit(p, msg, files, delete=()):
    for rel, text in files.items():
        put(p, rel, text)
    for rel in delete:
        os.unlink(os.path.join(p, rel))
    E.commit(p, msg)
    return head(p)


FIX = {"src/notes.js": "exports.store = (s) => { if (!s) throw new Error('empty'); return s; };\n",
       "tests/notes.test.js": "it('stores', () => { expect(store('a')).toBe('a'); });\n"
                              "it('refuses empty', () => { expect(() => store('')).toThrow(); });\n",
       "src/.double-tests/junit.xml": PASSING_JUNIT, "src/.double-tests/run.rc": "0\n"}


def check_lane(p, label="8"):
    shutil.rmtree(DBL, ignore_errors=True)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_lane.py"), "--phase", label], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes", MOADIX_DOUBLE_OUTPUTS=PASS), timeout=600)
    return r.returncode, r.stdout + r.stderr


def judged(p, c, label="8"):
    st, _pr = state.current_state(p)
    return lane.judge(p, st, label, c, lane._changed(p, c))


# ------------------------------------------------------------------ write
def test_write():
    G = "write"
    p = product("wr", "8")
    for rel, want, why in (("src/notes.js", "allow", "phase 7's code in phase 8"),
                           ("package.json", "allow", "package.json in phase 8 (checked at commit: MF-44)"),
                           ("stryker.config.json", "allow", "stryker.config.json is phase 8's (MF-43)"),
                           ("sdlc/07-tasks.md", "deny", "phase 7's documents stay frozen")):
        d, why_ = E.pretool(p, "Write", {"file_path": os.path.join(p, rel), "content": "x"})
        record(G, "%s: %s" % (why, rel), (d in ("allow", "none")) == (want == "allow"), (d, why_[:300]))
    record(G, "the hook's reason names the fix lane", pathmap.classify(os.path.join(p, "src", "notes.js"), p, 9).klass
           == "fix-lane")
    q = product("wr9", "9")
    d, why = E.pretool(q, "Write", {"file_path": os.path.join(q, "tests", "sf2.test.js"), "content": "x"})
    record(G, "phase 9 may write the tests its findings need (MF-73)", d in ("allow", "none"), (d, why[:300]))
    for cmd, want in (("git restore src/notes.js", "allow"), ("git checkout HEAD -- src/notes.js", "allow"),
                      ("git checkout -- sdlc/07-tasks.md", "allow"),
                      ("git restore --source=HEAD~1 sdlc/07-tasks.md", "deny"),
                      ("git checkout HEAD~1 -- sdlc/07-tasks.md", "deny")):
        d, why = E.pretool(q, "Bash", {"command": cmd})
        record(G, "MF-75: %s -> %s" % (cmd, want), (d in ("allow", "none")) == (want == "allow"), (d, why[:300]))
    r = product("wr11", "11")
    d, why = E.pretool(r, "Write", {"file_path": os.path.join(r, "src", "notes.js"), "content": "x"})
    record(G, "phase 11 has no fix lane: phase 7's code stays frozen", d == "deny", (d, why[:200]))
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/pathmap.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.9.1): no fix lane in the path map", "LANE_GLOBS" not in old)


# ------------------------------------------------------------------ judge
def test_judge():
    G = "judge"
    p = product("jd", "8")
    cases = [
        ("fix", FIX, (), "no `Fix-Lane: <entry>` trailer"),
        ("fix\n\nFix-Lane: SF-2", FIX, (), "not a defect register entry"),
        ("fix\n\nFix-Lane: DEF-9", FIX, (), "not defined in the phase's documents"),
        ("tests\n\nFix-Lane: DEF-1", {"tests/notes.test.js": FIX["tests/notes.test.js"]}, (), "only tests"),
        ("code\n\nFix-Lane: DEF-1", {"src/notes.js": FIX["src/notes.js"]}, (), "carries no test"),
        ("big\n\nFix-Lane: DEF-1", dict(FIX, **{"src/big.js": "x\n" * 320}), (), "at most 10 files and 300 lines"),
        ("dep\n\nFix-Lane: DEF-1", dict(FIX, **{"package.json": FILES["package.json"].replace(
            '"left-pad": "1.3.0"', '"left-pad": "1.3.0",\n  "lodash": "4.17.21"')}), (), "package.json changes "
                                                                                       "dependencies"),
        ("auth\n\nFix-Lane: DEF-1", dict(FIX, **{"src/auth/login.js": "x\n"}), (), "WAIVE FIX-LANE-"),
    ]
    for msg, files, dele, want in cases:
        base = head(p)
        c = lane_commit(p, msg, files, dele)
        j = judged(p, c)
        record(G, "refused: %s" % want, any(want in x for x in j["problems"]), j["problems"])
        git(p, "reset", "-q", "--hard", base)
    base = head(p)
    c = lane_commit(p, "auth\n\nFix-Lane: DEF-1", dict(FIX, **{"src/auth/login.js": "x\n"}))
    ctx = E.prompt(p, "WAIVE FIX-LANE-%s reason=the login fix is reviewed %s" % (c[:12].upper(), E.fresh()))
    j = judged(p, c)
    record(G, "an auth module the operator waived for that commit is accepted", not j["problems"] and
           j.get("waiver") == "FIX-LANE-%s" % c[:12].upper(), (j, ctx[-300:]))
    git(p, "reset", "-q", "--hard", base)
    c = lane_commit(p, "dev\n\nFix-Lane: DEF-1", dict(FIX, **{"package.json": FILES["package.json"].replace(
        '"vitest": "1.0.0"', '"vitest": "1.0.1"')}))
    j = judged(p, c)
    record(G, "a devDependencies change with its fix and test is accepted (MF-44)", not j["problems"] and
           j["kind"] == "test" and j["entry"] == "DEF-1" and j["entry_doc"] == "sdlc/08-testing.md", j)
    git(p, "reset", "-q", "--hard", "HEAD~1")
    c = lane_commit(p, "pin\n\nFix-Lane: DEF-1\nFix-Lane-Check: check-osv-9",
                    {"Dockerfile": FILES["Dockerfile"].replace("8.14.1-r1", "8.14.1-r2")})
    j = judged(p, c)
    record(G, "a Dockerfile pin may name its failing check instead of a test", not j["problems"] and
           j["kind"] == "check" and j["check"] == "check-osv-9", j)
    q = product("jd9", "9")
    c = lane_commit(q, "fix\n\nFix-Lane: SF-2", FIX)
    j = judged(q, c, "9")
    record(G, "phase 9: the entry is a finding of the security report (SF-2)", not j["problems"] and
           j["entry_doc"] == "sdlc/09-security-report.md", j)


# ------------------------------------------------------------------ proof, record, review
def test_proof():
    G = "proof"
    p = product("pf", "8")
    st, _pr = state.current_state(p)
    record("review", "no lane commit: phase 7's code reviewer is not scheduled in phase 8",
           "code-reviewer" not in verify.scheduled(p, st))
    c = lane_commit(p, "refuse empty notes\n\nFix-Lane: DEF-1", FIX)
    rc, out = check_lane(p)
    record(G, "the test fails on the parent and passes at the commit: check-lane-8 passes", rc == 0 and
           "OK fix lane %s (DEF-1)" % c[:12] in out, out[-800:])
    record(G, "... and the proof is cached by commit", json.load(open(lane.cache_path(p, c)))["ok"] is True)
    record(G, "phase 7's exec checks re-run at HEAD on the lane (tsc, eslint, knip, dependency-cruiser)",
           all("OK phase 7's check-exec-%s on the lane" % g in out for g in
               ("tsc", "eslint", "knip", "dependency-cruiser")), out[-1500:])
    q0 = product("pf0", "8")
    rc0, out0 = check_lane(q0)
    record(G, "no lane commit: check-lane-8 passes and runs nothing", rc0 == 0 and "check-exec" not in out0 and
           "no fix-lane commit" in out0, out0[-300:])
    G = "record"
    written = auto.advance(p)
    st, problems = state.current_state(p)
    record(G, "a proven lane commit becomes a FIX-LANE 8 gate action in the journal",
           any(j["action"] == "FIX-LANE 8" and j["payload"]["commit"] == c for j in written) and
           (st.get("_fix_lane") or [{}])[0].get("entry") == "DEF-1" and not problems, (written, problems))
    record(G, "... recorded once", not auto.advance(p))
    s = E.prompt(p, "STATUS")
    record(G, "STATUS lists it awaiting countersignature", "FIX-LANE 8" in s, s[-300:])
    G = "review"
    st, _pr = state.current_state(p)
    sch = verify.scheduled(p, st)
    record(G, "with a lane commit, phase 7's code reviewer is scheduled in phase 8 on the lane's files",
           "code-reviewer" in sch and sch["code-reviewer"][3] == ["src/.double-tests/junit.xml",
                                                                  "src/.double-tests/run.rc", "src/notes.js"] and
           sch["code-reviewer"][0]["phase"] == "8", {k: v[3] for k, v in sch.items()})
    record(G, "... and the TypeScript reviewer on the lane's code files", "typescript-reviewer" in sch and
           sch["typescript-reviewer"][3] == ["src/notes.js"], {k: v[3] for k, v in sch.items()})
    G = "proof"
    q = product("pf2", "8", files={"src/.double-tests/junit.xml": PASSING_JUNIT, "src/.double-tests/run.rc": "0\n"})
    c = lane_commit(q, "a fix\n\nFix-Lane: DEF-1", {k: v for k, v in FIX.items() if not k.startswith("src/.double")})
    rc, out = check_lane(q)
    record(G, "a test that already passes on the parent does not prove the fix: check-lane-8 fails",
           rc == 1 and "PASS on its parent" in out, out[-600:])
    r = product("pf3", "8")
    c = lane_commit(r, "pin\n\nFix-Lane: DEF-1\nFix-Lane-Check: check-osv-9",
                    {"Dockerfile": FILES["Dockerfile"].replace("8.14.1-r1", "8.14.1-r2")})
    rc, out = check_lane(r)
    record(G, "a pin whose check never failed before it does not prove the fix", rc == 1 and
           "no recorded FAIL" in out, out[-500:])
    record(G, "... and that is not cached (the check's earlier FAIL may be recorded later)",
           not os.path.exists(lane.cache_path(r, c)))
    lane.record_history(r, git(r, "rev-parse", "HEAD~1"), [{"validator": "check-osv-9", "result": "fail"}])
    rc, out = check_lane(r)
    record(G, "a pin whose check failed before it waits for the check's result after it (UNKNOWN, not a pass)",
           rc == 2 and "waiting for check-osv-9" in out, out[-500:])
    lane.record_history(r, c, [{"validator": "check-osv-9", "result": "pass"}])
    rc, out = check_lane(r)
    record(G, "... and passes once the check passes on the commit", rc == 0 and "check-osv-9 failed at" in out,
           out[-500:])
    reg = open(os.path.join(REPO, "gate", "config", "registry.yaml")).read()
    record(G, "check-lane runs in every lane phase", all("id: check-lane-%s\n" % lab in reg for lab in pathmap.LANE)
           and list(pathmap.LANE) == ["8", "9", "10a", "10b", "10c"], pathmap.LANE)


# ------------------------------------------------------------------ weak
def test_weak():
    G = "weak"
    p = product("wk", "8")
    base = head(p)
    c = lane_commit(p, "fix\n\nFix-Lane: DEF-1", dict(FIX, **{"tests/notes.test.js": "it('stores', () => {});\n"}))
    fl = weakening.flags(p, base, head(p))
    record(G, "a lane commit that drops an assertion is flagged by the weakening check",
           any(f["kind"] == "assertion-removed" and f["commit"] == c for f in fl), fl)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.1 to 0.9.2 update section with this suite",
           "## Updating from 0.9.1 to 0.9.2" in inst and "tests/rel092/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.2-report.md")))
    record(G, "the README lists the suite", "rel092" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.2 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 2), v)
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    record(G, "the agent's guide explains the fix lane", "Fix-Lane:" in cov)


def main():
    try:
        test_write()
        test_judge()
        test_proof()
        test_weak()
        test_docs()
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
