#!/usr/bin/python3
"""0.9.3 suite: critic convergence on scoped runs (increment 3 of docs/ROUND-0.9-PLAN.md; design section 11 of
docs/critic-convergence-design.md, ruled 2026-12-04; task-tracker MF-79). Written before the fix; on 0.9.2 its fix
checks fail.

    /usr/bin/python3 tests/rel093/run.py

  frozen   run 3 on frozen text: a security MAJOR whose quote or fix names the class's words keeps MAJOR and
           blocks; a MAJOR with no exception, or whose words are missing, goes to the MINOR file; BLOCKERs are
           unchanged (security kept, none frozen); the upstream exception keeps a BLOCKER only; runs 1 and 2 are
           unaffected
  dropped  MF-79: one malformed finding of three (a dead citation, a topic of another phase, a finding the
           schema refuses) is dropped and named, with its id, severity and reason; the other two count; a dropped
           BLOCKER is said to be one; REVIEW shows the dropped findings; a file whose top level fails still fails
  docs     the report, INSTALL, README, the version, the critic's brief

Fixtures only: throwaway repos under $TMPDIR, the stub checker.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r93").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import critic, state, verify  # noqa: E402
import contract_fixture  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "183809a"  # the control: 0.9.2
FIX_BRD = open(os.path.join(REPO, "tests", "fixtures", "product", "sdlc", "00-brd.md")).read()
NOTES = ("\n## Notes A\n\nThe fixture keeps a weekly summary of open items for its owner.\n"
         "\n## Notes B\n\nThe fixture sends no messages to anyone outside the team.\n")
BRD = "sdlc/00-brd.md"


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def product(name):
    p = E.repo(name, docs=())
    E.write(p, BRD, FIX_BRD + NOTES)
    E.commit(p, "brd")
    E.init(p, name + "fx")
    E.commit(p, "init")
    st, size, ruling = contract_fixture.scope_of(p, E)
    contract_fixture.write(p, contract_fixture.files("0", st, size, ruling))
    contract_fixture.commit(p, "contract files 0")
    return p


def cur(p):
    return state.current_state(p)[0]


def run_of(p):
    _ev, run, _sch = verify.current_critic(p, cur(p), "0")
    return run or {}


def fnd(p, startswith, tid, sev, cid, **extra):
    lines = open(os.path.join(p, BRD)).read().splitlines()
    n = next(i for i, ln in enumerate(lines, 1) if ln.startswith(startswith))
    f = {"id": cid, "topic": tid, "severity": sev, "quote": lines[n - 1][:60], "citation": "%s:%d" % (BRD, n),
         "fix": "say more about it"}
    f.update(extra)
    return f


def check_verifiers(p):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_verifiers.py"), "--phase", "0"], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes"), timeout=300)
    return r.returncode, r.stdout + r.stderr


def to_run3(p):
    """Runs 1 and 2 (full), with Notes B changed between them and again before run 3: Notes A is frozen."""
    contract_fixture.critic(E, p, "0", findings=[fnd(p, "The fixture sends", "B9", "MAJOR", "R1")])
    E.write(p, BRD, open(os.path.join(p, BRD)).read().replace("outside the team.", "outside the team, ever."))
    E.commit(p, "fix run 1")
    contract_fixture.critic(E, p, "0", findings=[])
    E.write(p, BRD, open(os.path.join(p, BRD)).read().replace("ever.", "not even by e-mail."))
    E.commit(p, "change Notes B again")


SEC_FIX = "name the password policy for the owner's summary"


# ------------------------------------------------------------------ frozen
def test_frozen():
    G = "frozen"
    p = product("fz")
    to_run3(p)
    findings = [
        dict(fnd(p, "The fixture keeps", "B10", "MAJOR", "C1", exception="security"), fix=SEC_FIX),  # kept MAJOR
        fnd(p, "The fixture keeps", "B11", "MAJOR", "C2"),                                          # no exception
        fnd(p, "The fixture keeps", "B12", "MAJOR", "C3", exception="security"),                    # words missing
        fnd(p, "The fixture keeps", "B13", "BLOCKER", "C4"),                                        # unchanged
        dict(fnd(p, "The fixture keeps", "B14", "BLOCKER", "C5", exception="security"), fix=SEC_FIX),  # unchanged
    ]
    contract_fixture.critic(E, p, "0", findings=findings)
    run = run_of(p)
    m, fz = run.get("map", {}), run.get("frozen") or {}
    record(G, "run 3: a security MAJOR on frozen text whose fix names the class's words keeps MAJOR (not frozen)",
           m.get("C1") and m["C1"] not in fz, fz)
    record(G, "run 3: a MAJOR on frozen text with no exception goes to the MINOR file (frozen)", m.get("C2") in fz,
           fz)
    record(G, "run 3: a security MAJOR whose quote and fix lack the class's words is frozen",
           m.get("C3") in fz and "words" in fz.get(m.get("C3"), ""), fz)
    record(G, "BLOCKERs unchanged: no exception is frozen, the security one is kept",
           m.get("C4") in fz and m.get("C5") not in fz, fz)
    rc, out = check_verifiers(p)
    # 0.10 (item 2, the operator's ruling): an out-of-scope finding keeps its severity. The non-security MAJOR is
    # carried by the gate as a MAJOR; a finding that claims a security exception is never carried by the gate, even
    # with the class's words missing; a BLOCKER still blocks.
    record(G, "the kept security MAJOR blocks (unwaived); the out-of-scope non-security MAJOR is auto-carried",
           rc == 1 and "open finding: MAJOR C1" in out and "AUTO-CARRY MAJOR C2" in out and
           "open finding: MAJOR C2" not in out, out[-1200:])
    record(G, "0.10: a MAJOR claiming the security exception is never carried by the gate, and BLOCKERs block",
           "open finding: MAJOR C3" in out and "open finding: BLOCKER C4" in out and "open finding: BLOCKER C5" in out,
           out[-1200:])
    st = cur(p)
    up = critic.frozen_exception(p, st, {"severity": "MAJOR", "exception": "upstream", "upstream": BRD + ":1"},
                                 None, {})
    record(G, "the upstream exception keeps a BLOCKER only: a MAJOR under it is frozen", up and "BLOCKER" in up, up)
    q = product("fz12")
    contract_fixture.critic(E, q, "0", findings=[fnd(q, "The fixture keeps", "B10", "MAJOR", "D1")])
    E.write(q, BRD, open(os.path.join(q, BRD)).read().replace("outside the team.", "outside the team, ever."))
    E.commit(q, "change Notes B")
    contract_fixture.critic(E, q, "0", findings=[fnd(q, "The fixture keeps", "B11", "MAJOR", "D2")])
    run = run_of(q)
    # 0.10 (item 2): every run after the first is scoped to the diff since the previous run
    record(G, "0.10: run 2 is scoped: a new MAJOR on text unchanged since run 1 is out of scope",
           run.get("n") == 2 and run.get("map", {}).get("D2") in (run.get("frozen") or {}), run)
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/critic.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.9.2): only a BLOCKER could take an exception on frozen text",
           "only a BLOCKER under an exception may be raised on frozen text" in old)


# ------------------------------------------------------------------ dropped (MF-79)
def test_dropped():
    G = "dropped"
    for k, (what, bad, want) in enumerate((
            ("a dead citation", lambda p: dict(fnd(p, "The fixture keeps", "B12", "MAJOR", "C13"),
                                               citation=BRD + ":900"), "line 900"),
            ("a topic of another phase", lambda p: fnd(p, "The fixture keeps", "T3", "MAJOR", "C13"),
             "is not a topic"),
            ("a finding the schema refuses", lambda p: dict(fnd(p, "The fixture keeps", "B12", "MAJOR", "C13"),
                                                            verdict="fail"), "schema does not allow"))):
        p = product("dr%d" % k)
        good1 = fnd(p, "The fixture keeps", "B10", "MINOR", "C11")
        good2 = fnd(p, "The fixture sends", "B11", "MAJOR", "C12")
        contract_fixture.critic(E, p, "0", findings=[good1, bad(p), good2])
        rc, out = check_verifiers(p)
        dropped = [ln for ln in out.splitlines() if ln.startswith("DROPPED ")]
        record(G, "%s: the finding is dropped and named with its id, severity and reason" % what,
               len(dropped) == 1 and "C13" in dropped[0] and "MAJOR" in dropped[0] and want in dropped[0],
               out[-1200:])
        rest = "\n".join(ln for ln in out.splitlines() if not ln.startswith("DROPPED "))
        record(G, "%s: the other two count (C12's MAJOR blocks; the evidence is not refused)" % what,
               rc == 1 and "MAJOR C12" in rest and "C13" not in rest, out[-1200:])
    p = product("drb")
    contract_fixture.critic(E, p, "0", findings=[
        fnd(p, "The fixture keeps", "B10", "MINOR", "C11"),
        dict(fnd(p, "The fixture keeps", "B12", "BLOCKER", "C14"), citation=BRD + ":900")])
    rc, out = check_verifiers(p)
    record(G, "a dropped BLOCKER is said to be one (the critic raises it again on its next run)",
           rc == 0 and any(ln.startswith("DROPPED ") and "C14" in ln and "BLOCKER" in ln and "next run" in ln
                           for ln in out.splitlines()), out[-1200:])
    E.stop(p)
    rv = E.review_until_fresh(p, "0", contract=False)
    record(G, "REVIEW shows the dropped finding", "Dropped critic findings" in rv and "C14" in rv, rv[-1500:])
    q = product("drt")
    good = [fnd(q, "The fixture keeps", "B10", "MINOR", "C11")]
    contract_fixture.critic(E, q, "0", findings=good, extra={"verdict": "pass"})
    rc, out = check_verifiers(q)
    record(G, "a file whose top level the schema refuses still fails the evidence", rc == 1 and
           "verdict" in out and not any(ln.startswith("DROPPED ") for ln in out.splitlines()), out[-800:])
    contract_fixture.critic(E, q, "0", findings=good, extra={"phase": "1"})
    rc, out = check_verifiers(q)
    record(G, "a file for another phase still fails the evidence", rc == 1 and "expected '0'" in out, out[-800:])


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.2 to 0.9.3 update section with this suite",
           "## Updating from 0.9.2 to 0.9.3" in inst and "tests/rel093/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.3-report.md")))
    record(G, "the README lists the suite", "rel093" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.3 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 3), v)
    src = open(os.path.join(REPO, "gate", "critic.py")).read()
    record(G, "the critic's brief says a security MAJOR may take the exception",
           "a BLOCKER or MAJOR with \\\"exception\\\": \\\"security\\\"" in src or
           "BLOCKER or a MAJOR with" in src or "BLOCKER (it still blocks) or a MAJOR with" in src)


def main():
    try:
        test_frozen()
        test_dropped()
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
