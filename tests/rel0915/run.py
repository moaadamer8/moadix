#!/usr/bin/python3
"""0.9.15 suite: the small fixes task-tracker and the operator found (round 0.9, section 3 "Small fixes": MF-83, MF-84,
GF-3, GF-5, GF-6, GF-7). Written before the fix; on 0.9.14 its fix checks fail.

    /usr/bin/python3 tests/rel0915/run.py

  pgdata   MF-83: a test service's data volume is mounted where the image keeps its data: the image's PGDATA, else
           its one declared VOLUME, else confinement.yaml's `data:`; the evidence names the path and why
  keep     MF-84: /moadix:run-tests keeps each target's JUnit file and every service container's log (bounded,
           redacted) in .sdlc/cache/testrun/<run>/, names them in testrun.json, and keeps the last runs only; the
           phase 8 tests gate's run log holds the service's log too
  lhci     GF-3: product-tools.yaml lighthouse.urls (app-relative, checked here and at ADOPT) are the pages measured,
           each against the budgets; a page that redirects elsewhere (to a sign-in page) is a failure that says so,
           not a score for the sign-in page
  storage  GF-5: at the live verifier's launch, when the approved 6b says the verifier signs up its own account, the
           gate writes an empty .auth/storage-state.json (never over an existing one, ignored by git) and the brief
           says to sign up; otherwise no file, and the brief tells the operator to create it
  inbox    GF-6: `contract.py proposals` checks inbox proposals as the gate will file them (an upper-case option key
           names the lower-case form); STATUS lists a proposal the gate refused
  decide   GF-7: a DECIDE line inside other text gets a clear refusal naming the line and the D-n lines read; the code
           is spent; the command alone still records
  lane     MF-86: a commit touching only always-allowed paths no phase owns (docs/, .gitignore) is not a fix-lane
           commit; a code commit still is, and its docs file is not counted as code
  adopt    GF-8: ADOPT with nothing to adopt says so first, names what the folder holds and what the last ADOPT took;
           the code stays spent (as GF-7 ruled)
  optexts  DEF-1, generalised: operator texts (terms, privacy, design/copy/, content/) are listed in 6b while they
           hold a placeholder, fail check-operator-texts at 10a and 11, and refuse the live verifier's launch
  docs     the report, INSTALL, README, the plan, the version, run-all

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

E = fixtures.Env("r915").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
import check_exec as X  # noqa: E402
from gate import confined, inbox, opcmd, pathmap, state  # noqa: E402

RESULTS = []
T0 = time.time()
SMOKE = os.path.join(REPO, "tests", "fixtures", "smoke")
DBL = os.path.join(E.base, "engine-double")
SD = "." + "sdlc"
PASS = os.path.join(REPO, "tests", "exec", "double", "pass")
PG = confined.image("postgres")
BASE_PT = open(os.path.join(SMOKE, "product-tools.yaml")).read()
SVC_PT = BASE_PT.replace("tests:\n", "tests:\n  services: [postgres]\n", 1)


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def product(name, pt=BASE_PT, files=None):
    p = os.path.join(E.base, name)
    shutil.copytree(SMOKE, p, ignore=shutil.ignore_patterns(".claude", "product-tools.yaml"))
    for rel, text in (files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(p, rel)) or p, exist_ok=True)
        with open(os.path.join(p, rel), "w") as f:
            f.write(text)
    subprocess.run([fixtures.GIT, "init", "-q", p])
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.commit(p, "smoke fixture")
    E.init(p, name + "fx")
    E.write(p, SD + "/config/product-tools.yaml", pt)
    return p


def run_gate(p, gate, label, **env):
    shutil.rmtree(DBL, ignore_errors=True)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_exec.py"), "--gate", gate, "--phase", label],
                    cwd=p, env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes", MOADIX_DOUBLE_OUTPUTS=PASS, **env),
                    timeout=300)
    return r.returncode, r.stdout + r.stderr


def calls():
    f = os.path.join(DBL, "calls.log")
    return [json.loads(x) for x in open(f).read().splitlines() if x.strip()] if os.path.exists(f) else []


def svc_run():
    return next((c for c in calls() if c[:1] == ["run"] and "-d" in c and "--name" in c and
                 "-svc-postgres" in c[c.index("--name") + 1]), [])


def mount_dsts(c):
    return [dict(x.split("=", 1) for x in m.split(",") if "=" in x).get("dst")
            for i, m in enumerate(c) if i and c[i - 1] == "--mount"]


def stub_line(p, pid, action, pl):
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    state.write_phase(p, state.replay(pid, [json.loads(ln["body"]) for ln in E.ledger(p)]))


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


# ------------------------------------------------------------------ pgdata (MF-83)
def pg_config(env=None, volumes=None):
    return json.dumps({"postgres": {"Env": env or [], "Volumes": volumes}})


def test_pgdata():
    G = "pgdata"
    p = product("pg", SVC_PT)
    rc, out = run_gate(p, "tests", "8")
    sv = svc_run()
    record(G, "the gate's postgres 17 image: its PGDATA, /var/lib/postgresql/data, is where the volume is mounted",
           rc == 0 and "/var/lib/postgresql/data" in mount_dsts(sv), (out[-400:], mount_dsts(sv)))
    record(G, "the evidence names the path and that it is the image's PGDATA",
           "service postgres keeps its data at /var/lib/postgresql/data (the image's PGDATA)" in out, out[-800:])
    rc, out = run_gate(p, "tests", "8", MOADIX_DOUBLE_IMAGE_CONFIG=pg_config(
        ["PGDATA=/var/lib/postgresql/18/docker"], {"/var/lib/postgresql": {}}))
    sv = svc_run()
    record(G, "MF-83: an image whose PGDATA is /var/lib/postgresql/18/docker (PostgreSQL 18) gets the volume there",
           rc == 0 and "/var/lib/postgresql/18/docker" in mount_dsts(sv) and
           "/var/lib/postgresql/data" not in mount_dsts(sv), (out[-400:], mount_dsts(sv)))
    record(G, "... and the evidence says so", "service postgres keeps its data at /var/lib/postgresql/18/docker "
           "(the image's PGDATA)" in out, out[-800:])
    rc, out = run_gate(p, "tests", "8", MOADIX_DOUBLE_IMAGE_CONFIG=pg_config([], {"/var/lib/postgresql": {}}))
    sv = svc_run()
    record(G, "an image with no PGDATA and one VOLUME gets the volume at that VOLUME",
           rc == 0 and "/var/lib/postgresql" in mount_dsts(sv) and
           "service postgres keeps its data at /var/lib/postgresql (the image's VOLUME)" in out,
           (out[-600:], mount_dsts(sv)))
    rc, out = run_gate(p, "tests", "8", MOADIX_DOUBLE_IMAGE_CONFIG=pg_config([], None))
    sv = svc_run()
    record(G, "an image with neither uses confinement.yaml's data: path, and says it is the fallback",
           rc == 0 and "/var/lib/postgresql/data" in mount_dsts(sv) and
           "service postgres keeps its data at /var/lib/postgresql/data (confinement.yaml's fallback: the image "
           "declares no PGDATA and no single VOLUME)" in out, (out[-600:], mount_dsts(sv)))
    pt = BASE_PT.replace("tests:\n", "tests:\n  services:\n    - name: postgres\n      build:\n        dockerfile: "
                         "db.Dockerfile\n      user: \"999:999\"\n", 1)
    q = product("pgb", pt, {"db.Dockerfile": "FROM %s\n" % PG})
    E.commit(q, "svc")
    rc, out = run_gate(q, "tests", "8", MOADIX_DOUBLE_IMAGE_CONFIG=pg_config(["PGDATA=/var/lib/postgresql/18/docker"]))
    sv = svc_run()
    record(G, "a service image built from the product is read the same way",
           rc == 0 and (sv and "moadix/" in " ".join(sv)) and "/var/lib/postgresql/18/docker" in mount_dsts(sv),
           (out[-500:], mount_dsts(sv)))


# ------------------------------------------------------------------ keep (MF-84)
def run_tests(p, **env):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "testrun.py"), p], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_DOUBLE_OUTPUTS=PASS, **env), timeout=300)
    try:
        doc = json.load(open(os.path.join(p, SD, "cache", "testrun.json")))
    except (OSError, ValueError):
        doc = {}
    return doc, r.stdout + r.stderr


SVC_OUT = json.dumps({"postgres": {"stdout": "PostgreSQL init process complete\ndatabase system is ready to accept "
                                              "connections\n",
                                   "stderr": "LOG:  connection authorized: user=moadix password=hunter2hunter2\n"}})


def test_keep():
    G = "keep"
    p = product("kp", SVC_PT)
    shutil.rmtree(DBL, ignore_errors=True)
    doc, out = run_tests(p, MOADIX_DOUBLE_SVC=SVC_OUT)
    kept = doc.get("kept") or []
    run_dir = os.path.dirname(kept[0]) if kept else ""
    record(G, "MF-84: run-tests keeps the run's JUnit file and the database's log under .sdlc/cache/testrun/<run>/",
           doc.get("status") == "pass" and run_dir.startswith(".sdlc/cache/testrun/") and
           sorted(os.path.basename(x) for x in kept) == ["junit.xml", "service-postgres.log"] and
           all(os.path.isfile(os.path.join(p, x)) for x in kept), (doc, out[-400:]))
    if len(kept) == 2:
        log = open(os.path.join(p, run_dir, "service-postgres.log")).read()
        junit = open(os.path.join(p, run_dir, "junit.xml")).read()
        record(G, "the database log holds the service's output (stdout and stderr)",
               "database system is ready to accept connections" in log and "connection authorized" in log, log[-400:])
        record(G, "it is redacted as the evidence is", "hunter2hunter2" not in log and "[redacted]" in log, log[-300:])
        record(G, "the JUnit file is the run's own", "<testsuite" in junit or "<testcase" in junit, junit[:300])
    else:
        for n in ("the database log holds the service's output", "it is redacted", "the JUnit file is the run's own"):
            record(G, n, False, kept)
    os.makedirs(os.path.join(p, ".double-tests"), exist_ok=True)
    with open(os.path.join(p, ".double-tests", "junit.xml"), "w") as f:
        f.write('<testsuites><testcase name="adds"><failure message="expected 3, got 4"/></testcase></testsuites>')
    E.commit(p, "a failing test")
    base = os.path.join(p, SD, "cache", "testrun")
    for i in range(6):
        os.makedirs(os.path.join(base, "20200101T00000%dZ-0000000-1" % i))
    shutil.rmtree(DBL, ignore_errors=True)
    doc, out = run_tests(p, MOADIX_DOUBLE_SVC=SVC_OUT)
    kept = doc.get("kept") or []
    junit = next((x for x in kept if x.endswith("junit.xml")), None)
    record(G, "a failing run keeps its JUnit file with the failure, and testrun.json names where",
           doc.get("status") == "fail" and junit and "expected 3, got 4" in open(os.path.join(p, junit)).read(),
           (doc, out[-300:]))
    left = sorted(os.listdir(base))
    record(G, "only the last 5 runs are kept (the oldest removed, the newest kept)",
           len(left) == 5 and kept and os.path.basename(os.path.dirname(kept[0])) in left and
           "20200101T000000Z-0000000-1" not in left, left)
    rc, out = run_gate(p, "tests", "8", MOADIX_DOUBLE_SVC=SVC_OUT)
    logs = [os.path.join(dp, f) for dp, _d, fs in os.walk(os.path.join(p, SD, "evidence")) for f in fs
            if f.startswith("exec-tests-run-") and f.endswith(".log")]
    text = open(sorted(logs, key=os.path.getmtime)[-1]).read() if logs else ""
    record(G, "the phase 8 tests gate's kept run log holds the service's log too",
           "--- service postgres" in text and "database system is ready" in text and "hunter2hunter2" not in text,
           (logs, text[-500:]))


# ------------------------------------------------------------------ lhci (GF-3)
LHR = {"lighthouseVersion": "12.6.1", "audits": {"largest-contentful-paint": {"numericValue": 900},
                                                 "cumulative-layout-shift": {"numericValue": 0.01},
                                                 "total-blocking-time": {"numericValue": 10}}}


def lhr_dir(name, pages, fmt="lhr-%d.json"):
    d = os.path.join(E.base, "lhr-" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for i, (req, final, lcp) in enumerate(pages):
        doc = json.loads(json.dumps(LHR))
        doc.update(requestedUrl="http://sut.localhost:3000" + req, finalDisplayedUrl="http://sut.localhost:3000" + final)
        doc["audits"]["largest-contentful-paint"]["numericValue"] = lcp
        with open(os.path.join(d, fmt % (1000 + i)), "w") as f:
            json.dump(doc, f)
    return d


def test_lhci():
    G = "lhci"
    import lhci_plan
    ok = {"lighthouse": {"urls": ["/", "/pricing", "/about?x=1"]}}
    record(G, "lighthouse.urls of app-relative paths is accepted", lhci_plan.from_tools(ok) ==
           (["/", "/pricing", "/about?x=1"], []), lhci_plan.from_tools(ok))
    record(G, "with no lighthouse section the page is / as before", lhci_plan.from_tools({}) == (["/"], []))
    for bad, want in (({"lighthouse": {"urls": ["https://example.com/"]}}, "is not an app-relative path"),
                      ({"lighthouse": {"urls": "/x"}}, "must be a list"),
                      ({"lighthouse": {"urls": ["/%d" % i for i in range(11)]}}, "at most 10"),
                      ({"lighthouse": {"urls": ["/", "/"]}}, "twice"),
                      ({"lighthouse": {"pages": ["/"]}}, "may only hold urls")):
        got = lhci_plan.from_tools(bad)[1]
        record(G, "refused: %s" % want, any(want in x for x in got), got)
    from gate import adopt
    try:
        adopt._validate_tools({"lighthouse": {"urls": ["//evil.example/"]}})
        why = ""
    except adopt.ProposalError as e:
        why = str(e)
    record(G, "ADOPT refuses a product-tools.yaml with a bad lighthouse.urls", "lighthouse.urls" in why, why)
    cfg = X.lhci_config(3000, ["/", "/pricing"])
    record(G, "the Lighthouse config collects every declared page", cfg["ci"]["collect"]["url"] == [
        X.browser_url(3000) + "/", X.browser_url(3000) + "/pricing"], cfg)
    pt = {"lighthouse": {"urls": ["/", "/pricing"]}}
    p = product("lh")
    f, n, _d = X.verdict("lhci", lhr_dir("ok", [("/", "/", 900), ("/pricing", "/pricing", 1200)]), pt, p, {})
    record(G, "two declared pages within budget pass, and the notes name each page",
           not f and any("/pricing" in x for x in n) and any(x.startswith("lighthouse") and " / " in x + " " or
                                                               "page /:" in x for x in n), (f, n))
    f, n, _d = X.verdict("lhci", lhr_dir("lhci017", [("/", "/", 900), ("/pricing", "/pricing", 1200)],
                                         "lhr-176700000%d-482913.json"), pt, p, {})
    record(G, "0.11 pins: lhci 0.17 names its reports lhr-<ms>-<n>.json, and the gate reads them (no 'wrote no LHR report')",
           not f and any("/pricing" in x for x in n), (f, n))
    f, n, _d = X.verdict("lhci", lhr_dir("slow", [("/", "/", 900), ("/pricing", "/pricing", 4000)]), pt, p, {})
    record(G, "a page over budget fails, naming the page", any("/pricing" in x and "lcp_ms" in x for x in f), f)
    f, n, _d = X.verdict("lhci", lhr_dir("redir", [("/", "/login", 300)]), {}, p, {})
    record(G, "GF-3: / redirected to /login is a failure that says the page was not measured (not a score for "
           "the sign-in page)", any("/ redirected to /login" in x and "lighthouse.urls" in x for x in f), (f, n))
    f, n, _d = X.verdict("lhci", lhr_dir("miss", [("/", "/", 900)]), pt, p, {})
    record(G, "a declared page with no report fails", any("/pricing" in x and "no report" in x for x in f), f)


# ------------------------------------------------------------------ storage (GF-5)
SIX_B_SIGNUP = "# Provisioning\n\n## Test accounts\n\n- **Live verifier account:** signs up\n\nThe verifier signs up a " \
               "throwaway account through the UI.\n"
SIX_B_OPERATOR = "# Provisioning\n\n## Test accounts\n\nThe operator prepares a session for the live verifier.\n"


def launch_live(p):
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "g2", "cwd": p,
                                      "tool_name": "Agent",
                                      "tool_input": {"subagent_type": "moadix:live-verifier", "prompt": "go",
                                                     "description": "live"}})
    hs = out.get("hookSpecificOutput") or {}
    return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", ""), \
        str((hs.get("updatedInput") or {}).get("prompt") or "")


def live_product(name, six_b):
    p = E.repo(name, docs=("00-brd.md",))
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.write(p, "sdlc/06b-provisioning.md", six_b)
    E.commit(p, "6b")
    E.init(p, name + "fx")  # documents only: a greenfield product
    E.write(p, "index.html", "<button>Save</button>\n")
    E.commit(p, "the app")
    approve_until(p, name + "fx", "10a")
    return p


def test_storage():
    G = "storage"
    from gate import verify
    p = live_product("ss", SIX_B_SIGNUP)
    st, _pr = state.current_state(p)
    record(G, "the approved 6b's `Live verifier account: signs up` is read", verify.live_signs_up(p, st) is True,
           verify.live_signs_up(p, st))
    d, why, prompt = launch_live(p)
    f = os.path.join(p, ".auth", "storage-state.json")
    record(G, "GF-5: the live verifier's launch writes an empty storage state", d != "deny" and os.path.isfile(f) and
           json.load(open(f)) == {"cookies": [], "origins": []}, (d, why))
    record(G, "the brief tells the verifier to sign up its own throwaway account",
           "signs up its own account" in prompt and "sign up" in prompt, prompt[-1200:])
    record(G, ".auth/ is ignored by git, so the tree stays clean", git(p, "status", "--porcelain") == "",
           git(p, "status", "--porcelain"))
    with open(f, "w") as fh:
        fh.write('{"cookies": [{"name": "s"}], "origins": []}')
    d, why, _pr = launch_live(p)
    record(G, "an existing storage state is never overwritten (and the next launch is not refused as dirty)",
           d != "deny" and json.load(open(f))["cookies"] == [{"name": "s"}], (d, why))
    q = live_product("so", SIX_B_OPERATOR)
    d, why, prompt = launch_live(q)
    record(G, "a 6b that does not say so gets no file", d != "deny" and
           not os.path.exists(os.path.join(q, ".auth", "storage-state.json")), (d, why))
    record(G, "... and the brief says the operator prepares .auth/storage-state.json",
           ".auth/storage-state.json" in prompt and "operator" in prompt, prompt[-1200:])
    r = live_product("sr", SIX_B_OPERATOR)
    E.write(r, "sdlc/06b-provisioning.md", SIX_B_SIGNUP)
    E.commit(r, "6b changed after its approval")
    st, _pr = state.current_state(r)
    record(G, "only the approved 6b counts: a statement added after APPROVE 6b is not read",
           verify.live_signs_up(r, st) is False, verify.live_signs_up(r, st))


# ------------------------------------------------------------------ inbox (GF-6)
def to_yaml(doc):
    out = []
    for k, v in doc.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out.append("%s:" % k)
            for d in v:
                out.append("  - " + "\n    ".join("%s: %s" % (kk, json.dumps(vv)) for kk, vv in d.items()))
        else:
            out.append("%s: %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def item(p, name, key="narrow", rec=None):
    doc = {"phase": "1", "kind": "business", "what": "the BRD does not say whether archived tasks count (sdlc/00-brd.md:3)",
           "evidence": ["sdlc/00-brd.md:3"], "choice": "archived tasks are not counted (the narrower reading)",
           "options": [{"key": key, "effect": "strict", "text": "do not count them"},
                       {"key": "wide", "effect": "wider-reading", "text": "count them"}],
           "recommendation": rec or key, "why": "nothing in the BRD asks for it", "blocks": "nothing"}
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, to_yaml(doc))


def lint(p, label="1"):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "contract.py"), "proposals", p, label], cwd=p,
                    env=E.env())
    return r.returncode, r.stdout + r.stderr


def test_inbox():
    G = "inbox"
    p = E.repo("ib", docs=("00-brd.md", "01-research.md"))
    E.init(p, "ibfx")
    approve_until(p, "ibfx", "1")
    item(p, "good")
    rc, out = lint(p)
    record(G, "a well-formed inbox proposal passes contract.py proposals", rc == 0 and "OK proposals" in out, out)
    item(p, "upper", key="Keep-Failing")
    rc, out = lint(p)
    record(G, "GF-6: an upper-case option key fails contract.py proposals when written, naming the file, the key and "
           "the lower-case form", rc == 1 and ".sdlc-proposals/inbox/upper.yaml" in out and "'Keep-Failing'" in out and
           "keep-failing" in out.replace("'Keep-Failing'", ""), out)
    item(p, "badrec", rec="Wide")
    rc, out = lint(p)
    record(G, "a recommendation that is not one of the keys fails too", "inbox/badrec.yaml" in out and "'Wide'" in out,
           out)
    os.remove(os.path.join(p, ".sdlc-proposals", "inbox", "badrec.yaml"))
    E.stop(p)
    for _ in range(40):
        if inbox.proposal_errors(p) and not os.path.exists(os.path.join(p, ".sdlc-proposals", "inbox", "good.yaml")):
            break
        time.sleep(0.25)
    ctx = E.prompt(p, "STATUS")
    record(G, "the gate still refuses it when filing, and STATUS lists the refused proposal and why",
           "upper.yaml" in ctx and "Keep-Failing" in ctx and "refused" in ctx, ctx[-800:])


# ------------------------------------------------------------------ decide (GF-7)
def test_decide():
    G = "decide"
    for msg in ("Here are my answers:\nDECIDE 123456\nD-1 narrow", "DECIDE 123456\nD-1 narrow\nthanks",
                "APPROVE 7 123456\nplease"):
        name, g = opcmd.parse(msg)
        record(G, "parse %r -> MALFORMED with the command line" % msg, name == "MALFORMED" and g.get("line"), (name, g))
    name, g = opcmd.parse("Here are my answers:\nDECIDE 123456\nD-1 narrow\n  D-2 wide")
    record(G, "the D-n lines it could read are kept for the reply", g and g.get("answers") == [["D-1", "narrow"],
                                                                                              ["D-2", "wide"]], g)
    record(G, "a message that only mentions a command without a code stays plain chat",
           opcmd.parse("what does DECIDE do?\nthanks")[0] is None)
    record(G, "the exact command still parses", opcmd.parse("DECIDE 123456\nD-1 narrow")[0] == "DECIDE")
    p = E.repo("dc", docs=("00-brd.md", "01-research.md"))
    E.init(p, "dcfx")
    approve_until(p, "dcfx", "1")
    item(p, "a")
    E.stop(p)
    for _ in range(40):
        if not inbox.proposals(p):
            break
        time.sleep(0.25)
    n0 = len(E.ledger(p))
    code = E.fresh()
    ctx = E.prompt(p, "Here are my answers:\nDECIDE %s\nD-1 wide" % code)
    record(G, "GF-7: DECIDE after other text gets a clear refusal, not silence", "not recorded" in ctx.lower() and
           "DECIDE" in ctx and "other text" in ctx and "D-1 wide" in ctx and code not in ctx, ctx)
    record(G, "nothing was recorded", len(E.ledger(p)) == n0)
    ctx = E.prompt(p, "DECIDE %s\nD-1 wide" % code)
    record(G, "the code was spent (resending it alone is refused as replayed)", "NOT recorded" in ctx and
           len(E.ledger(p)) == n0, ctx[-300:])
    ctx = E.prompt(p, "DECIDE %s\nD-1 wide\nthanks" % E.fresh())
    record(G, "DECIDE followed by other text gets the same clear refusal", "other text" in ctx and "D-1 wide" in ctx
           and len(E.ledger(p)) == n0, ctx)
    ctx = E.prompt(p, "DECIDE %s\nD-1 wide" % E.fresh())
    record(G, "the command alone with a new code records", " recorded (ledger seq" in ctx and
           len(E.ledger(p)) == n0 + 1, ctx[-300:])


# ------------------------------------------------------------------ lane (MF-86)
def test_lane():
    G = "lane"
    from gate import lane
    p = E.repo("ln", docs=("00-brd.md",))
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(p, "lnfx")
    approve_until(p, "lnfx", "8")
    E.write(p, "docs/notes.md", "# notes\n")
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs and gitignore only")
    st, _pr = state.current_state(p)
    record(G, "MF-86: a commit touching only docs/ and .gitignore is not a fix-lane commit",
           lane.lane_commits(p, st, "8") == [], lane.lane_commits(p, st, "8"))
    E.write(p, "src/app.ts", "export const a = 1;\n")
    E.write(p, "docs/fix.md", "# why\n")
    E.commit(p, "a code change")
    st, _pr = state.current_state(p)
    got = lane.lane_commits(p, st, "8")
    record(G, "a commit that changes phase 7's code still is one", len(got) == 1 and "src/app.ts" in got[0][1], got)
    record(G, "... and the lane's paths are the code only (docs/ is not one of them)",
           lane.files(p, st, "8") == ["src/app.ts"], lane.files(p, st, "8"))
    j = lane.judge(p, st, "8", got[0][0], got[0][1]) if got else {"problems": []}
    record(G, "the docs file in it is not counted as code the fix changes",
           any("no `Fix-Lane" in x for x in j["problems"]) and any("carries no test" in x for x in j["problems"]), j)


# ------------------------------------------------------------------ adopt (empty ADOPT)
def test_adopt():
    G = "adopt"
    p = E.repo("ad", docs=("00-brd.md",))
    E.init(p, "adfx")
    n0 = len(E.ledger(p))
    code = E.fresh()
    ctx = E.prompt(p, "ADOPT %s" % code)
    record(G, "ADOPT with nothing proposed says first that there was nothing to adopt",
           ctx.startswith(opcmd.PREFIX + "ADOPT NOT recorded: there was nothing to adopt.") and
           "empty or missing" in ctx and "new code" in ctx and len(E.ledger(p)) == n0, ctx)
    E.write(p, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\nauto_reopen: on\n")
    ctx = E.prompt(p, "ADOPT %s" % code)
    record(G, "the code is spent (the same code with a real proposal is refused)", "NOT recorded" in ctx and
           "nothing to adopt" not in ctx and len(E.ledger(p)) == n0, ctx[-300:])
    ctx = E.prompt(p, "ADOPT %s" % E.fresh())
    record(G, "control: a real proposal is adopted", " recorded (ledger seq" in ctx, ctx[-300:])
    E.write(p, ".sdlc-proposals/waivers.yaml", "waivers: []\n")
    ctx = E.prompt(p, "ADOPT %s" % E.fresh())
    record(G, "it names what the folder holds that ADOPT never takes, and what the last ADOPT took",
           "there was nothing to adopt" in ctx and "waivers.yaml (proposed waivers" in ctx and
           "The last ADOPT was ledger seq" in ctx and ".sdlc/config/autonomy.yaml" in ctx, ctx)


# ------------------------------------------------------------------ optexts (DEF-1)
def test_optexts():
    G = "optexts"
    from gate import optexts
    for text, want in (("Operated by [Company name].", ["[Company name]"]), ("See [...] below", ["[...]"]),
                       ("Effective [insert date]", ["[insert date]"]), ("Read the [terms](/terms).", []),
                       ("- [ ] todo\n- [x] done", []), ("A note[^1]", []), ('["a", "b"]', []),
                       ("[ref]: https://example.invalid", []), ("see [text][ref]", []), ("he wrote [sic] it", [])):
        got = [ph for _n, ph in optexts.placeholders(text)]
        record(G, "placeholders in %r: %s" % (text, want or "none"), got == want, got)
    for rel, want in (("design/copy/terms.md", True), ("content/home.json", True), ("legal/privacy.md", True),
                      ("public/privacy-policy.html", True), ("docs/privacy.md", False), ("src/terms.ts", False),
                      ("tests/fixtures/terms.md", False), ("sdlc/06b-provisioning.md", False)):
        record(G, "%s is %san operator text" % (rel, "" if want else "not "), optexts.is_text(rel) == want)
    p = live_product("ot", SIX_B_OPERATOR)
    E.write(p, "design/copy/terms.md", "# Terms\n\nThe service is run by [Company name], [Address].\n")
    E.commit(p, "terms from the template")
    st, _pr = state.current_state(p)
    rows = optexts.check(p, st, "6b")
    record(G, "6b: a text with placeholders not listed in a 6b document fails, naming it",
           any(v == "FAIL" and "design/copy/terms.md" in t and "not listed in phase 6b" in t for v, t in rows), rows)
    E.write(p, "sdlc/06b-provisioning.md", SIX_B_OPERATOR + "\n## Operator texts\n\n- design/copy/terms.md: company "
            "name and address\n")
    E.commit(p, "6b lists the operator text")
    rows = optexts.check(p, st, "6b")
    record(G, "6b: listed as an operator text to fill, it passes", rows and all(v == "OK" for v, _t in rows), rows)
    rows = optexts.check(p, st, "10a")
    record(G, "10a: each placeholder fails, path:line", [t for v, t in rows if v == "FAIL"] and all(
        "design/copy/terms.md:3" in t for v, t in rows if v == "FAIL") and len(rows) == 2, rows)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "check_operator_texts.py"), "--phase", "11"],
                    cwd=p, env=E.env(MOADIX_PRODUCT_ROOT=p))
    record(G, "11: check-operator-texts-11 exits 1 and says the operator fills it before release",
           r.returncode == 1 and "before release" in r.stdout, r.stdout + r.stderr)
    d, why, _pr = launch_live(p)
    record(G, "the live verifier's launch is refused while a placeholder is left, naming it",
           d == "deny" and "design/copy/terms.md:3 [Company name]" in why, (d, why))
    E.write(p, "design/copy/terms.md", "# Terms\n\nThe service is run by Example Ltd, 1 High Street.\n")
    E.commit(p, "the operator filled the terms")
    rows = optexts.check(p, st, "10a")
    d, why, _pr = launch_live(p)
    record(G, "filled, the check passes and the live verifier launches", rows and rows[0][0] == "OK" and d != "deny",
           (rows, d, why))
    from gate.v1 import hlib
    reg = hlib.load_yaml(os.path.join(E.home, "gate", "config", "registry.yaml"))["components"]
    record(G, "check-operator-texts is registered for 6b, 10a and 11",
           sorted(str(c["phase"]) for c in reg if c["module"] == "check_operator_texts") == ["10a", "11", "6b"],
           [c["id"] for c in reg if c["module"] == "check_operator_texts"])


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.14 to 0.9.15 update section", "## Updating from 0.9.14 to 0.9.15" in inst)
    record(G, "INSTALL's phase 10a step says when the gate makes the storage state",
           "Live verifier account:** signs up" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.15-report.md")))
    record(G, "the README lists the suite", "rel0915" in open(os.path.join(REPO, "README.md")).read())
    plan = open(os.path.join(REPO, "docs", "ROUND-0.9-PLAN.md")).read()
    record(G, "the plan marks the small fixes built in 0.9.15", all(
        "**Built in 0.9.15**" in plan.split("- **%s" % fid, 1)[1].split("\n- **", 1)[0]
        for fid in ("GF-3", "GF-5", "GF-6", "GF-7", "GF-8", "MF-83", "MF-84", "MF-86", "DEF-1")))
    record(G, "the guide states the operator texts' rule", "check-operator-texts" in open(
        os.path.join(REPO, "commands", "coverage.md")).read())
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    record(G, "the guide states the 6b field and lighthouse.urls", "Live verifier account:** signs up" in cov and
           "lighthouse" in cov and "urls" in cov)
    agent = open(os.path.join(REPO, "agents", "live-verifier.md")).read()
    record(G, "the live verifier's instructions cover signing up", "sign up" in agent)
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.15 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 15), v)
    record(G, "run-all.sh lists the suite", "rel0915|fixture|tests/rel0915/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())


def main():
    try:
        for t in (test_pgdata, test_keep, test_lhci, test_storage, test_inbox, test_decide, test_lane, test_adopt,
                  test_optexts, test_docs):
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
