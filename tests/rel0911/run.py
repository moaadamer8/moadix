#!/usr/bin/python3
"""0.9.11 suite: round 0.9 row 10, release 1 of 4: the XS size class and the hotfix lane (Amendment 4 sections 1
and 2).

    /usr/bin/python3 tests/rel0911/run.py

  size     XS is read from a feature's BRD additions (never the product's); its collapse list, reason and checks
           not run; its coverage bars are S's; COLLAPSE of an XS phase is recorded in a feature.
  claims   the six claims on a real diff: files<=5, no-schema, no-api, no-sensitive-module, no-new-dependency,
           no-new-screen; documents and devDependencies do not count.
  reclass  a broken claim: the gate's RECLASSIFY in the journal, the feature S from then on, the first collapsed
           phase S runs reopened, countersigned by the next code; REVIEW says so; COLLAPSE of 3 is then refused;
           a forged RECLASSIFY is an integrity failure; a claim that holds writes nothing.
  hotfix   HOTFIX <id> <code>: refused before a release and for a used id (a feature it pauses: 0.9.12); recorded
           with its own scope (HF, 11, 12); FEATURE and a second HOTFIX refused while it runs, a feature id HF-x
           refused; the path map; the validators and reviewers it runs; HF is a mandatory gate.
  checks   check-hotfix: HF1 the brief, HF2 the fails-then-passes proof, HF3 the limits (and the waiver), HF7 the
           release record, HF8 the follow-up; the follow-up overdue after 7 days in STATUS; approving 12 ends it.
  docs     the report, INSTALL, README, the guide, /moadix:hotfix, the templates, the plan row, the version.

Fixtures only: throwaway repos under $TMPDIR, the stub checker.
"""
import base64
import importlib
import io
import json
import os
import subprocess
import sys
import time
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r911").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, contract, hotfix, lane, pathmap, state, validate, verify, xs  # noqa: E402
import hlib  # noqa: E402

RESULTS = []
T0 = time.time()
PRD = "# PRD\n\n### US-001 Notes\n\n- **AC-1:** When the visitor submits a note, the system shall store it.\n"


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def st_of(p):
    return state.current_state(p)


def stub_line(p, pid, action, pl):
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    st, _pr = state.current_state(p)
    state.write_phase(p, st)


def approve(p, pid, labels, feature=None):
    for label in labels:
        pl = {"phase": label, "source_commit": head(p), "validation": {"verdict": "pass", "results": [],
                                                                       "digest": "sha256:fixture"}}
        if feature:
            pl["feature"] = feature
        stub_line(p, pid, "APPROVE %s" % label, pl)


def released(name):
    p = E.repo(name, docs=("00-brd.md",))
    E.write(p, "sdlc/02-prd.md", PRD)
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "documents")
    E.init(p, name + "fx")  # greenfield: documents only at INIT
    E.write(p, "package.json", json.dumps({"name": name, "dependencies": {"a": "1.0.0"},
                                           "devDependencies": {"t": "1.0.0"}}, indent=1) + "\n")
    E.write(p, "src/notes.ts", "export const notes = [];\n")
    E.commit(p, "product")
    approve(p, name + "fx", pathmap.LABELS)
    return p


def short(s, n=300):
    return " ".join(str(s).split())[:n]


def recorded(ctx):
    return "recorded" in ctx and "NOT recorded" not in ctx


# ------------------------------------------------------------------ size
def test_size():
    G = "size"
    p = released("xsz")
    E.write(p, "sdlc/features/F1/00-brd.md", "# F1\n\n- **Size:** XS\n")
    stt, val = hlib.collapsed_phases(p, os.path.join(p, "sdlc/features/F1/00-brd.md"))
    want = ["1", "3", "4", "5", "6", "6b", "10c", "11b"]
    record(G, "a feature's BRD additions declaring XS collapse 1, 3, 4, 5, 6, 6b, 10c and 11b, each with the XS "
              "reason and its checks not run", stt == "ok" and sorted(val) == sorted(want) and
           all(v["size"] == "XS" and "verified by diff" in v["reason"] for v in val.values()) and
           val["4"]["checks_not_run"], (stt, val))
    E.write(p, "sdlc/00-brd.md", "# BRD\n\n- **Size:** XS\n")
    stt2, why = hlib.collapsed_phases(p)
    record(G, "XS in the product's own BRD is unknown (a product is S, M or L)",
           stt2 == "unknown" and "feature-cycle size only" in why, why)
    stt3, val3 = hlib.collapsed_phases(p, os.path.join(p, "sdlc/features/F1/00-brd.md"), "S")
    record(G, "a reclassified feature (size override S) collapses S's phases, not XS's",
           stt3 == "ok" and "3" not in val3 and all(v["size"] == "S" for v in val3.values()), val3)
    record(G, "XS's coverage bars are size S's", contract.bar_size("XS") == "S" and contract.bar_size("M") == "M")
    for bad in ("- **Size:** XL", "- **Size:** XXL"):
        E.write(p, "sdlc/features/F1/00-brd.md", "# F1\n\n%s\n" % bad)
        s4, _v = hlib.collapsed_phases(p, os.path.join(p, "sdlc/features/F1/00-brd.md"))
        record(G, "`%s` is not a size" % bad, s4 == "unknown")


# ------------------------------------------------------------------ claims
def claims_repo():
    p = E.repo("xclaims", docs=("00-brd.md",))
    E.write(p, "package.json", json.dumps({"name": "x", "dependencies": {"a": "1"}, "devDependencies": {"t": "1"}}))
    E.write(p, "src/a.ts", "a\n")
    E.commit(p, "base")
    return p


def test_claims():
    G = "claims"
    p = claims_repo()
    base = head(p)

    def case(name, files, want, remove=()):
        git(p, "reset", "-q", "--hard", base)
        for rel, text in files.items():
            E.write(p, rel, text)
        for rel in remove:
            os.unlink(os.path.join(p, rel))
        E.commit(p, name)
        got = xs.broken_claims(p, base, head(p))
        ok = (not got) if want is None else (len(got) == 1 and got[0].startswith(want))
        record(G, name, ok, got)

    case("three code files and any number of documents: every claim holds",
         dict({"src/a.ts": "b\n", "src/b.ts": "b\n", "tests/a.test.ts": "t\n"},
              **{"sdlc/features/F1/0%d-x.md" % i: "d\n" for i in range(8)}), None)
    case("six files outside the documents break files<=5", {"src/f%d.ts" % i: "x\n" for i in range(6)}, "files<=5")
    case("a migration breaks no-schema", {"migrations/001_add.sql": "create table x();\n"}, "no-schema")
    case("schema.prisma breaks no-schema", {"prisma/schema.prisma": "model X {}\n"}, "no-schema")
    case("an OpenAPI file breaks no-api", {"openapi.yaml": "openapi: 3.1.0\n"}, "no-api")
    case("api/ breaks no-api", {"api/notes.yaml": "x: 1\n"}, "no-api")
    case("an auth module breaks no-sensitive-module", {"src/auth/session.ts": "x\n"}, "no-sensitive-module")
    case("a payment module breaks no-sensitive-module", {"src/billing.ts": "x\n"}, "no-sensitive-module")
    case("a new dependency breaks no-new-dependency",
         {"package.json": json.dumps({"name": "x", "dependencies": {"a": "1", "b": "2"}, "devDependencies": {"t": "1"}})},
         "no-new-dependency")
    case("a new peerDependency breaks no-new-dependency",
         {"package.json": json.dumps({"name": "x", "dependencies": {"a": "1"}, "peerDependencies": {"r": "1"},
                                      "devDependencies": {"t": "1"}})}, "no-new-dependency")
    case("a new devDependency and a version bump keep no-new-dependency",
         {"package.json": json.dumps({"name": "x", "dependencies": {"a": "2"}, "devDependencies": {"t": "1", "u": "1"}})},
         None)
    case("a new page breaks no-new-screen", {"app/notes/page.tsx": "x\n"}, "no-new-screen")
    case("a new screen file breaks no-new-screen", {"src/screens/Notes.tsx": "x\n"}, "no-new-screen")
    git(p, "reset", "-q", "--hard", base)
    E.write(p, "src/pages/Old.tsx", "x\n")
    E.commit(p, "existing page")
    b2 = head(p)
    E.write(p, "src/pages/Old.tsx", "y\n")
    E.commit(p, "edit page")
    record(G, "editing an existing page is not a new screen", xs.broken_claims(p, b2, head(p)) == [],
           xs.broken_claims(p, b2, head(p)))


# ------------------------------------------------------------------ reclass
def xs_feature(name):
    p = released(name)
    pid = name + "fx"
    ctx = E.prompt(p, "FEATURE F1 %s" % E.fresh())
    assert recorded(ctx), ctx
    E.write(p, "sdlc/features/F1/00-brd.md", "# F1\n\n- **Size:** XS\n")
    E.commit(p, "F1 BRD")
    approve(p, pid, ["0"], "F1")
    return p, pid


def collapse(p, label):
    return E.prompt(p, "COLLAPSE %s %s" % (label, E.fresh()))


def test_reclass():
    G = "reclass"
    p, pid = xs_feature("xrc")
    ctx = collapse(p, "1")
    n = len(E.ledger(p))
    _b, pl = E.payload(p, n)
    record(G, "COLLAPSE 1 in an XS feature is recorded with size XS and the XS reason",
           recorded(ctx) and pl.get("size") == "XS" and "verified by diff" in str(pl.get("reason")), short(ctx))
    approve(p, pid, ["2"], "F1")
    outs = [collapse(p, lab) for lab in ("3", "4", "5", "6", "6b")]
    st, _pr = st_of(p)
    record(G, "COLLAPSE 3, 4, 5, 6 and 6b are recorded; the feature is at phase 7",
           all(recorded(c) for c in outs) and st["current_phase"] == "7", [short(c, 120) for c in outs])
    E.write(p, "src/notes.ts", "export const notes = [1];\n")
    E.commit(p, "small change")
    st, _pr = st_of(p)
    rt = xs.review_text(p, st)
    j0 = len(auto.read(p))
    advance_out = auto.advance(p)
    record(G, "a claim that holds: REVIEW says the XS claims hold, and the gate writes nothing",
           "XS claims hold" in rt and len(auto.read(p)) == j0, (rt, advance_out))
    rv = E.prompt(p, "REVIEW 7")
    record(G, "REVIEW 7 carries the XS sentence", "XS claims hold" in rv, short(rv, 600))
    E.write(p, "migrations/001_notes.sql", "alter table notes add column x int;\n")
    E.commit(p, "a migration")
    st, _pr = st_of(p)
    rt = xs.review_text(p, st)
    record(G, "a broken claim: REVIEW names it and says the gate reclassifies the feature",
           "XS claims broken" in rt and "no-schema" in rt, rt)
    auto.advance(p)
    js = auto.read(p)
    last = js[-1] if js else {}
    st, probs = st_of(p)
    record(G, "the gate writes RECLASSIFY 3 to its journal (claims, XS to S, from phase 7)",
           last.get("action") == "RECLASSIFY 3" and (last.get("payload") or {}).get("size_to") == "S" and
           (last.get("payload") or {}).get("from_phase") == "7" and
           any("no-schema" in c for c in (last.get("payload") or {}).get("claims") or []), last)
    ph = {x["label"]: x["status"] for x in st["phases"]}
    record(G, "replayed: the feature is S, phase 3 is current again and the later phases are draft",
           not probs and st["_size_override"].get("F1") == "S" and st["current_phase"] == "3" and
           ph["4"] == "draft" and ph["7"] == "draft" and ph["2"] in ("APPROVED",), (probs, st["_size_override"], ph))
    auto.advance(p)
    record(G, "a reclassified feature is never reclassified again", [j["action"] for j in auto.read(p)].count(
        "RECLASSIFY 3") == 1 and not xs.declared_xs(p, st_of(p)[0]))
    rt = xs.review_text(p, st_of(p)[0])
    record(G, "REVIEW then says the feature was reclassified from XS to S", "reclassified from XS to S" in rt, rt)
    ctx = collapse(p, "3")
    record(G, "COLLAPSE 3 is refused once the feature is S", "NOT recorded" in ctx and "does not collapse phase 3" in
           ctx, short(ctx))
    pend = st_of(p)[0].get("_auto_pending") or []
    c = E.prompt(p, "WAIVE X-1 reason=countersign check %s" % E.fresh())  # the next operator code countersigns it
    st, probs = st_of(p)
    record(G, "the next operator code countersigns RECLASSIFY", not probs and not any(
        "RECLASSIFY" in str(a.get("action")) for a in st.get("_auto_pending") or []) and
           any("RECLASSIFY" in str(a.get("action")) for a in pend) and recorded(c),
           (probs, pend, st.get("_auto_pending"), short(c)))
    # forged: a RECLASSIFY whose from_phase is not the current phase
    q, _qid = xs_feature("xrf")
    collapse(q, "1")
    auto._append(q, "RECLASSIFY 1", {"feature": "F1", "size_from": "XS", "size_to": "S", "claims": ["forged"],
                                     "from_phase": "9", "phase": "1", "source_commit": head(q)})
    _st, probs = st_of(q)
    record(G, "a forged RECLASSIFY (not at the feature's current phase) is an integrity failure",
           any("RECLASSIFY" in x for x in probs), probs)
    # a product cycle and a hotfix are never XS
    r = released("xrp")
    record(G, "outside a feature nothing is checked", xs.status(r, st_of(r)[0]) == (None, None))


# ------------------------------------------------------------------ hotfix
def test_hotfix():
    G = "hotfix"
    p0 = E.repo("hf0", docs=("00-brd.md",))
    E.init(p0, "hf0fx")
    ctx = E.prompt(p0, "HOTFIX h1 %s" % E.fresh())
    record(G, "HOTFIX before a release is refused", "NOT recorded" in ctx and "no approved baseline" in ctx, short(ctx))
    p, pid = xs_feature("hfa")
    ctx = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    # 0.9.12 (ruling of 2026-12-05): a hotfix during a feature pauses it (tests/rel0912 covers the pause)
    record(G, "HOTFIX while a feature is active pauses it (0.9.12; was refused in 0.9.11)",
           "recorded" in ctx and "NOT recorded" not in ctx and "Feature F1 is paused" in ctx, short(ctx))
    p = released("hfb")
    pid = "hfbfx"
    ctx = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    _b, pl = E.payload(p, len(E.ledger(p)))
    st, probs = st_of(p)
    record(G, "HOTFIX h1 is recorded: scope HF-h1, phases HF, 11 and 12, current HF",
           recorded(ctx) and pl.get("feature") == "HF-h1" and pl.get("hotfix") == "h1" and not probs and
           st["feature"] == "HF-h1" and [x["label"] for x in st["phases"]] == ["HF", "11", "12"] and
           st["current_phase"] == "HF" and "APPROVE HF" in ctx, (short(ctx), st.get("phases")))
    record(G, "its documents are in sdlc/hotfixes/h1", contract.doc_dir(st) == "sdlc/hotfixes/h1")
    for cmd, want in (("FEATURE F9", "hotfix h1 is active"), ("HOTFIX h2", "hotfix h1 is active"),
                      ("FEATURE HF-x", "may not start with HF-")):
        c = E.prompt(p, "%s %s" % (cmd, E.fresh()))
        record(G, "%s while the hotfix runs is refused" % cmd, "NOT recorded" in c and want in c, short(c))
    cases = [("sdlc/hotfixes/h1/HF-brief.md", "none", ""), ("src/notes.ts", "none", ""),
             ("tests/notes.test.ts", "none", ""), ("sdlc/02-prd.md", "deny", "frozen during hotfix"),
             ("sdlc/hotfixes/h2/HF-brief.md", "deny", "not the active hotfix"),
             ("sdlc/hotfixes/h1/11-release.md", "deny", "has not started")]
    got = []
    for rel, want, why in cases:
        d, reason = E.pretool(p, "Write", {"file_path": os.path.join(p, rel), "content": "x"})
        got.append((rel, d, d == want and why in reason, reason[:90]))
    record(G, "path map: the brief, the code and tests writable in HF; product documents frozen; another hotfix's "
              "and a later phase's documents denied", all(g[2] for g in got), got)
    ids = sorted(c["id"] for c in validate.validators_for("HF", "hotfix"))
    record(G, "phase HF runs check-hotfix, the tests, gitleaks, semgrep, osv and the reviewers' evidence (only these)",
           ids == sorted(["check-hotfix-HF", "check-exec-tests-HF", "check-gitleaks-HF", "check-semgrep-HF",
                          "check-osv-HF", "check-verifiers-HF"]) and validate.scope_of(st) == "hotfix", ids)
    record(G, "its 11 and 12 run only check-hotfix", [c["id"] for c in validate.validators_for("11", "hotfix")] ==
           ["check-hotfix-11"] and [c["id"] for c in validate.validators_for("12", "hotfix")] == ["check-hotfix-12"])
    record(G, "a feature's and the product's validators are unchanged (no hotfix validator in them)",
           not any(c.get("scope") == "hotfix" for c in validate.validators_for("9", "feature") +
                   validate.validators_for("9", "product")))
    E.write(p, "src/notes.ts", "export const notes = [2];\n")
    E.commit(p, "fix")
    sch = verify.scheduled(p, st_of(p)[0], "HF")
    record(G, "phase 7's code reviewer reviews the hotfix's files in phase HF; no gap critic",
           "code-reviewer" in sch and sch["code-reviewer"][0]["phase"] == "HF" and "src/notes.ts" in
           sch["code-reviewer"][3] and "gap-critic" not in sch and verify.scheduled(p, st_of(p)[0], "11") == {},
           {k: (v[0].get("phase"), v[3]) for k, v in sch.items()})
    record(G, "HF is a mandatory gate (never auto-closed)", "HF" in state.AUTO_MANDATORY)
    return p, pid


def restore(p, base):
    """Put every path outside the gate's state back as it was at base and commit (the ledger is committed too in
    these fixtures, so never git reset)."""
    for rel in git(p, "diff", "--name-only", base, "HEAD", "--", ".", ":!.sdlc").splitlines():
        if git(p, "cat-file", "-t", "%s:%s" % (base, rel)):
            git(p, "checkout", base, "--", rel)
        else:
            git(p, "rm", "-q", "--", rel)
    E.commit(p, "restore")


def run_check(p, label):
    os.environ["MOADIX_PRODUCT_ROOT"] = p
    m = importlib.import_module("check_hotfix")
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = m.main(["--phase", label])
    return rc, buf.getvalue()


BRIEF = ("# Hotfix h1\n\n- **Symptom:** notes vanish\n- **Severity:** SEV2\n- **Blast radius:** all users\n"
         "- **Requirement:** AC-1\n- **Reproduction:** add a note, reload\n- **Failing test:**\n"
         "  - tests/notes.test.ts\n")


def test_checks(p, pid):
    G = "checks"
    rc, out = run_check(p, "HF")
    record(G, "HF1: no brief fails", rc == 1 and "no incident brief" in out, out)
    E.write(p, "sdlc/hotfixes/h1/HF-brief.md", BRIEF.replace("AC-1", "AC-9").replace("notes vanish", "{{what}}"))
    E.write(p, "tests/notes.test.ts", "test\n")
    E.commit(p, "brief")
    rc, out = run_check(p, "HF")
    record(G, "HF1: a placeholder and a requirement the product does not define fail",
           rc == 1 and "has no Symptom" in out and "AC-9" in out and "not defined" in out, out)
    E.write(p, "sdlc/hotfixes/h1/HF-brief.md", BRIEF)
    E.commit(p, "brief fixed")
    m = importlib.import_module("check_hotfix")
    st = st_of(p)[0]
    calls = []

    def fake(results):
        def run(root, st0, label, treeish):
            calls.append(treeish)
            return results[len(calls) - 1], "fake %d" % len(calls)
        return run

    real = lane._run_tests
    try:
        for name, res, want_ok, want in (("fail then pass", [True, False], True, "fail on the start commit"),
                                         ("pass on the start commit", [False], False, "do not show the defect"),
                                         ("still failing at HEAD", [True, True], False, "still FAIL at HEAD")):
            calls[:] = []
            lane._run_tests = fake(res)
            for f in os.listdir(os.path.join(p, ".sdlc", "cache", "hotfix-proof")) if os.path.isdir(
                    os.path.join(p, ".sdlc", "cache", "hotfix-proof")) else []:
                os.unlink(os.path.join(p, ".sdlc", "cache", "hotfix-proof", f))
            errs, notes, unk = [], [], []
            m.check_proof(p, st, ["tests/notes.test.ts"], errs, notes, unk)
            ok = (bool(notes) and not errs) if want_ok else bool(errs)
            record(G, "HF2: %s" % name, ok and want in " ".join(errs + notes) and calls[0] != head(p), (errs, notes, calls))
        calls[:] = []
        lane._run_tests = fake([False])
        errs, notes, unk = [], [], []
        m.check_proof(p, st, ["tests/notes.test.ts"], errs, notes, unk)
        record(G, "HF2: the proof is cached for the same start commit, HEAD and tests", calls == [] and errs, calls)
    finally:
        lane._run_tests = real
    errs, notes = [], []
    m.check_limits(p, st, errs, notes)
    record(G, "HF3: a small fix is within the limits", not errs and any("files" in n for n in notes), (errs, notes))
    base = head(p)
    for name, files, want in (
            ("eleven files", {"src/f%d.ts" % i: "x\n" for i in range(11)}, "at most 10 files"),
            ("a migration", {"migrations/1.sql": "x\n"}, "schema or API"),
            ("a new dependency", {"package.json": json.dumps({"name": "x", "dependencies": {"a": "1.0.0", "z": "1"},
                                                              "devDependencies": {"t": "1.0.0"}})}, "no new dependency"),
            ("an auth module without the waiver", {"src/auth/login.ts": "x\n"}, "WAIVE HOTFIX-h1")):
        restore(p, base)
        for rel, text in files.items():
            E.write(p, rel, text)
        E.commit(p, name)
        errs, notes = [], []
        m.check_limits(p, st_of(p)[0], errs, notes)
        record(G, "HF3: %s fails" % name, any(want in e for e in errs), errs)
    stub_line(p, pid, "WAIVE HOTFIX-h1", {"id": "HOTFIX-h1", "reason": "the login fix is the incident",
                                         "feature": "HF-h1", "source_commit": head(p)})
    errs, notes = [], []
    m.check_limits(p, st_of(p)[0], errs, notes)
    record(G, "HF3: the auth module passes under the operator's WAIVE HOTFIX-h1",
           not errs and any("HOTFIX-h1" in n for n in notes), (errs, notes))
    restore(p, base)
    approve(p, pid, ["HF"], "HF-h1")
    hf_commit = head(p)
    st = st_of(p)[0]
    record(G, "APPROVE HF moves the hotfix to its release", st["current_phase"] == "11", st["current_phase"])
    rc, out = run_check(p, "11")
    record(G, "HF7: no release record fails", rc == 1 and "no release record" in out, out)
    stray = git(p, "commit-tree", hf_commit + "~1^{tree}", "-p", hf_commit + "~1", "-m", "unrelated")
    E.write(p, "sdlc/hotfixes/h1/11-release.md", "- **Version:** 1.0.1\n- **Deployed:** %s\n- **Rollback:** redeploy "
                                                  "1.0.0\n" % stray[:12])
    E.commit(p, "release")
    rc, out = run_check(p, "11")
    record(G, "HF7: a deployed commit without the approved hotfix fails", rc == 1 and "does not contain" in out, out)
    E.write(p, "sdlc/hotfixes/h1/11-release.md", "- **Version:** 1.0.1\n- **Deployed:** %s\n- **Rollback:** redeploy "
                                                  "1.0.0\n" % head(p)[:12])
    E.commit(p, "release fixed")
    rc, out = run_check(p, "11")
    record(G, "HF7: the release record passes", rc == 0 and "contains the approved hotfix" in out, out)
    n0 = len(E.ledger(p))
    approve(p, pid, ["11"], "HF-h1")
    _b, pl = E.payload(p, n0 + 1)
    st = st_of(p)[0]
    record(G, "the hotfix's 11 merges no documents; the follow-up is current",
           "merge" not in pl and st["current_phase"] == "12" and st["feature"] == "HF-h1", st["current_phase"])
    rel = next(x for x in st["phases"] if x["label"] == "11")
    t = hotfix._epoch(rel["at"])
    s2, s8 = hotfix.status_text(st, t + 2 * 86400), hotfix.status_text(st, t + 8 * 86400)
    record(G, "the follow-up is due within 7 days of the release; STATUS shows it overdue after that",
           "5 left" in s2 and "OVERDUE" in s8 and "released 8 days ago" in s8, (s2, s8))
    sctx = E.prompt(p, "STATUS")
    record(G, "STATUS shows the follow-up's due date", "follow-up (HF8, phase 12) due within 7 days" in sctx,
           short(sctx, 900))
    rc, out = run_check(p, "12")
    record(G, "HF8: no follow-up fails", rc == 1 and "no follow-up" in out, out)
    E.write(p, "sdlc/hotfixes/h1/12-follow-up.md", "- **Root cause:** a reset\n- **Why missed:** no reload test\n"
                                                    "- **Product documents:** none\n- **Regression test:**\n"
                                                    "  - tests/notes.test.ts\n")
    E.commit(p, "follow-up")
    rc, out = run_check(p, "12")
    record(G, "HF8: `none` without a reason fails", rc == 1 and "without a reason" in out, out)
    E.write(p, "sdlc/hotfixes/h1/12-follow-up.md", "- **Root cause:** a reset\n- **Why missed:** no reload test\n"
                                                    "- **Product documents:** none: AC-1 already says it\n"
                                                    "- **Regression test:**\n  - tests/notes.test.ts\n")
    E.commit(p, "follow-up fixed")
    rc, out = run_check(p, "12")
    record(G, "HF8: the follow-up passes", rc == 0, out)
    approve(p, pid, ["12"], "HF-h1")
    st, probs = st_of(p)
    f = next((x for x in st.get("features") or [] if x["id"] == "HF-h1"), {})
    record(G, "approving 12 ends the hotfix; it is listed as a hotfix", not probs and st["feature"] is None and
           f.get("kind") == "hotfix" and f.get("status") == "done", (probs, st["feature"], f))
    c = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    record(G, "a used hotfix id is refused", "NOT recorded" in c and "already used" in c, short(c))
    c = E.prompt(p, "FEATURE F2 %s" % E.fresh())
    record(G, "a feature starts once the hotfix ended", recorded(c), short(c))


# ------------------------------------------------------------------ docs
def read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


def test_docs():
    G = "docs"
    rep = read("docs/release-0.9.11-report.md") if os.path.exists(os.path.join(REPO, "docs/release-0.9.11-report.md")) \
        else ""
    record(G, "the report records the decisions, the tests and the Terminal-only list",
           "XS" in rep and "HOTFIX" in rep and "Terminal" in rep and "refused while a feature" in rep)
    inst = read("docs/INSTALL.md")
    record(G, "INSTALL has the 0.9.10 to 0.9.11 section", "Updating from 0.9.10 to 0.9.11" in inst)
    readme = read("README.md")
    record(G, "README lists the suite and the HOTFIX command", "rel0911" in readme and "`HOTFIX <hotfix-id> <code>`" in
           readme)
    cov = read("commands/coverage.md")
    record(G, "the guide describes XS and points at /moadix:hotfix", "**XS (feature cycles only).**" in cov and
           "/moadix:hotfix" in cov)
    hf = read("commands/hotfix.md")
    record(G, "/moadix:hotfix describes the phases, the checks and the follow-up",
           all(k in hf for k in ("HF1", "HF2", "HF3", "HF7", "HF8", "APPROVE HF", "7 days")))
    record(G, "the hotfix templates exist", all(os.path.exists(os.path.join(REPO, "templates/hotfix", n)) for n in
                                                ("HF-brief.md", "11-release.md", "12-follow-up.md")))
    record(G, "the feature template offers XS", "XS | S | M | L" in read("templates/feature/00-brd.md"))
    plan = read("docs/ROUND-0.9-PLAN.md")
    record(G, "the plan's row 10 says 0.9.11 built release 1", "0.9.11" in plan)
    ver = json.loads(read(".claude-plugin/plugin.json"))["version"]
    record(G, "the version is 0.9.11 or later", tuple(int(x) for x in ver.split(".")) >= (0, 9, 11), ver)
    record(G, "run-all.sh lists the suite", "rel0911|fixture|tests/rel0911/run.py" in read("tests/run-all.sh"))


def main():
    test_size()
    test_claims()
    test_reclass()
    p, pid = test_hotfix()
    test_checks(p, pid)
    test_docs()
    groups = {}
    for g, _n, ok in RESULTS:
        groups.setdefault(g, [0, 0])
        groups[g][0 if ok else 1] += 1
    fails = sum(v[1] for v in groups.values())
    print("groups: %s" % ", ".join("%s %d/%d" % (g, v[0], v[0] + v[1]) for g, v in groups.items()))
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - fails, fails,
                                                                    time.time() - T0))
    E.remove()
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
