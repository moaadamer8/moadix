#!/usr/bin/python3
"""0.9.16 suite: what task-tracker found in phase 10a (MF-87 to MF-90), the gap critic's preflight honouring the
operator's DECIDE rulings, and the operator's stamp on evidence the operator produced. Written before the fix; on
0.9.15 its fix checks fail.

    /usr/bin/python3 tests/rel0916/run.py

  trace    MF-89: the `### US-n` and `### NFR-n` verdict headings check-live-verification requires in the 10a reports
           are references, not second definitions (as 0.8.0 made phase 9's `### SEC-n` headings)
  ruled    the gap critic's launch preflight (and request-review's) leaves out the FAIL lines of a check the operator's
           DECIDE ruled broken (proceed-past), only for that check and only in that phase
  axe      MF-88: axe.checked_elsewhere covers an LV-INVENTORY.csv row (target, state) with no URL as it covers a
           design/screen-states.csv row, and names it; a declaration that matches neither is still a problem
  lh       MF-87: check-live-verification no longer asks for a Lighthouse report from an MCP tool no session has: the
           gate's own check-exec-lhci-10a measures Lighthouse (now also the category scores against
           quality-thresholds.yaml); a report under evidence/live/ is still read and scored, and an operator's report
           is accepted with the operator's stamp
  stamp    STAMP <code>: the operator stamps evidence the operator produced (.sdlc-proposals/stamps.yaml names each
           committed file, its claims and how it was made); the ledger holds each file's sha256, and the provenance
           audit accepts it at release; a changed file loses the stamp
  agent    MF-90: gate/stamp.py stamps the agent's own captures at capture time, and a capture's own files (evidence/,
           sidecars, .sdlc/) do not make the stamp dirty; the 10a guide says so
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

E = fixtures.Env("r916").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
import check_exec as X  # noqa: E402
from gate import contract, opcmd, pathmap, state  # noqa: E402

RESULTS = []
T0 = time.time()
SMOKE = os.path.join(REPO, "tests", "fixtures", "smoke")
SD = "." + "sdlc"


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
    state.write_phase(p, state.replay(pid, [json.loads(ln["body"]) for ln in E.ledger(p)]))


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


def product(name, phase=None, docs=("00-brd.md",), files=None):
    p = E.repo(name, docs=docs)
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(p, name + "fx")
    for rel, text in (files or {}).items():
        E.write(p, rel, text)
    if files:
        E.commit(p, "fixture")
    if phase:
        approve_until(p, name + "fx", phase)
    return p


# ------------------------------------------------------------------ trace (MF-89)
PRD = ("# PRD\n\n## Stories\n\n### US-1 Sign in\n\nFrom BR-1.\n\n- **AC-1:** When the user signs in, the app shall "
       "show the list.\n\n### NFR-1 Speed\n\nFrom BR-1.\n")
REPORT = ("# Live verification\n\n- **Target URL:** http://localhost:3000\n\n### US-1\n\n- **Verdict:** PASS\n"
          "- **Evidence:** evidence/live/us1.png\n\n### NFR-1\n\n- **Verdict:** PASS\n- **Evidence:** evidence/live/n1.json\n")


def test_trace():
    G = "trace"
    for rel in ("sdlc/10a-live-verification.md", "sdlc/10a-live-verification-mobile.md"):
        got = [i for i, _n, _c in contract._definitions(rel, REPORT)]
        record(G, "%s: its ### US-1 and ### NFR-1 verdict headings define nothing" % rel.split("/")[-1], got == [], got)
    got = [i for i, _n, _c in contract._definitions("sdlc/02-prd.md", PRD)]
    record(G, "control: the PRD's ### US-1 still defines US-1", "US-1" in got and "NFR-1" in got, got)
    record(G, "phase 9's ### SEC-n headings stay references (MF-58)",
           contract._definitions("sdlc/09-security-report.md", "### SEC-1\n\nok\n") == [])
    p = product("tr", files={"sdlc/02-prd.md": PRD, "sdlc/10a-live-verification.md": REPORT})
    st = state.current_state(p)[0]
    fails, _m, _i = contract.trace_lint(p, st, "10a")
    record(G, "trace-lint over the PRD and the 10a report: no 'defined 2 times'",
           not [f for f in fails if "defined 2 times" in f], fails)
    E.write(p, "sdlc/10a-live-verification.md", REPORT + "\n### US-9\n\n- **Verdict:** PASS\n")
    E.commit(p, "a verdict for a story the PRD lacks")
    fails, _m, _i = contract.trace_lint(p, st, "10a")
    record(G, "a verdict heading for an undefined story is a dangling reference", any(
        "US-9" in f and "dangling" in f for f in fails), fails)


# ------------------------------------------------------------------ ruled (DECIDE honoured by the preflight)
def launch_critic(p):
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "r916", "cwd": p,
                                      "tool_name": "Agent", "tool_input": {"subagent_type": "moadix:gap-critic",
                                                                          "prompt": "find gaps", "description": "x"}})
    hs = out.get("hookSpecificOutput") or {}
    return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", "")


def decide(p, pid, did, phase, check, effect="proceed-past"):
    stub_line(p, pid, "DECIDE %s=%s" % (did, effect), {"answers": [
        {"id": did, "key": effect, "effect": effect, "phase": phase, "kind": "broken-check", "check": check}],
        "source_commit": head(p)})


def test_ruled():
    G = "ruled"
    from gate import preflight
    E.preflight = True
    try:
        p = product("ru", "1", docs=("00-brd.md", "01-research.md", "02-prd.md"))
        st = state.current_state(p)[0]
        lines = preflight.run(p, st, "1")
        record(G, "control: phase 1's contract lints FAIL in the preflight", any(
            x.startswith("FAIL") and "-lint:" in x for x in lines), lines)
        d, why = launch_critic(p)
        record(G, "control: the critic's launch is refused on them", d == "deny" and "preflight" in why, (d, why[:300]))
        decide(p, "rufx", "D-1", "0", "check-contract-1")
        decide(p, "rufx", "D-2", "1", "check-exec-axe-1")
        decide(p, "rufx", "D-3", "1", "check-contract-1", effect="strict")
        d, why = launch_critic(p)
        record(G, "a ruling in another phase, on another check, or keeping the check failing does not lift it",
               d == "deny" and "preflight" in why, (d, why[:300]))
        decide(p, "rufx", "D-4", "1", "check-contract-1")
        st = state.current_state(p)[0]
        lines = preflight.run(p, st, "1")
        record(G, "DECIDE proceed-past on check-contract-1 in phase 1: its lint lines leave the preflight",
               not [x for x in lines if "-lint:" in x], lines)
        d, why = launch_critic(p)
        record(G, "and the gap critic launches", d != "deny", (d, why[:400]))
        E.write(p, ".sdlc-proposals/inbox/x.yaml", "phase: \"1\"\nkind: finding\n")
        lines = preflight.run(p, state.current_state(p)[0], "1")
        record(G, "the proposal lints, no check of their own, still refuse", any(
            x.startswith("FAIL proposals:") for x in lines), lines)
        os.remove(os.path.join(p, ".sdlc-proposals", "inbox", "x.yaml"))
        r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "contract.py"), "preflight", p, "1"], cwd=p,
                        env=E.env())
        record(G, "contract.py preflight says which lines a DECIDE ruling leaves out", "D-4" in r.stdout and
               "check-contract-1" in r.stdout, r.stdout[-600:] + r.stderr[-300:])
    finally:
        E.preflight = False


# ------------------------------------------------------------------ axe (MF-88)
ELSEWHERE = {"axe": {"checked_elsewhere": [
    {"screen": "Edit task", "state": "default", "how": "its address holds a random id; the live verifier checks it"},
    {"screen": "Error page", "state": "too-large", "how": "no plain GET produces it; checked by the 413 test"}]}}


def test_axe():
    G = "axe"
    p = product("ax", files={
        "design/screen-states.csv": "screen,state,status,reference,url\nNotes,default,designed,design/a.md,/notes\n"
                                    "Error page,too-large,designed,design/a.md,\n",
        "sdlc/10a/LV-INVENTORY.csv": "lv_id,target,state,result,artifact,url\nLV-1,Notes,default,pass,t.zip,/notes\n"
                                     "LV-2,Edit task,default,pass,t.zip,\nLV-3,Error page,too-large,pass,t.zip,\n"})
    st = state.current_state(p)[0]
    notes = []
    paths, probs = X.axe_urls(p, st, dict(ELSEWHERE, live={"paths": ["/"]}), "10a", notes)
    record(G, "MF-88: an LV-INVENTORY row with no URL that axe.checked_elsewhere declares is not a problem",
           not probs and paths == ["/", "/notes"], (paths, probs))
    record(G, "and it is named in the notes, as a screen row is", any(
        "LV-INVENTORY.csv line 3" in x and "Edit task" in x and "checked elsewhere" in x for x in notes), notes)
    paths, probs = X.axe_urls(p, st, {"live": {"paths": ["/"]}}, "10a")
    record(G, "control: without the declaration the inventory row is a problem", any(
        "LV-INVENTORY.csv line 3" in x and "no URL" in x for x in probs), probs)
    pt = {"live": {"paths": ["/"]}, "axe": {"checked_elsewhere": ELSEWHERE["axe"]["checked_elsewhere"] + [
        {"screen": "Ghost", "state": "default", "how": "matches no row anywhere at all"}]}}
    _p, probs = X.axe_urls(p, st, pt, "10a")
    record(G, "a declaration that matches no row without a URL is still a problem, naming both files", any(
        "Ghost" in x and "LV-INVENTORY.csv" in x for x in probs), probs)
    _p, probs = X.axe_urls(p, st, pt, "8")
    record(G, "before 10a the inventory is not read, and the message names screen-states.csv only", any(
        "Ghost" in x and "screen-states.csv" in x and "LV-INVENTORY" not in x for x in probs), probs)


# ------------------------------------------------------------------ lh (MF-87)
LHR = {"lighthouseVersion": "12.6.1", "requestedUrl": "http://sut.localhost:3000/",
       "finalDisplayedUrl": "http://sut.localhost:3000/",
       "audits": {"largest-contentful-paint": {"numericValue": 900}, "cumulative-layout-shift": {"numericValue": 0.01},
                  "total-blocking-time": {"numericValue": 10}},
       "categories": {"performance": {"score": 0.5}, "accessibility": {"score": 0.95},
                      "best-practices": {"score": 0.9}, "seo": {"score": 0.6}}}


def lhr_dir(name, cats):
    d = os.path.join(E.base, "lhr-" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    doc = json.loads(json.dumps(LHR))
    for k, v in cats.items():
        doc["categories"][k]["score"] = v
    with open(os.path.join(d, "lhr-1000.json"), "w") as f:
        json.dump(doc, f)
    return d


def live_check(p):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "check_live_verification.py")], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p))
    return r.returncode, r.stdout + r.stderr


def test_lh():
    G = "lh"
    _f, _n, data = X.parse_lhr(json.dumps(LHR))
    record(G, "the gate's LHR verdict records the category scores (0-100)", data.get("scores") == {
        "performance": 50, "accessibility": 95, "best-practices": 90, "seo": 60}, data)
    p = product("lhc")
    f, n, _d = X.verdict("lhci", lhr_dir("ok", {}), {}, p, {})
    record(G, "check-exec-lhci: scores at or above quality-thresholds.yaml pass; an unenforced category below is a "
              "note", not f and any("performance" in x and "not enforced" in x for x in n), (f, n))
    d = os.path.join(E.base, "lhr-real")
    os.makedirs(d, exist_ok=True)
    shutil.copy(os.path.join(REPO, "tests", "exec", "raw", "lhr.json"), os.path.join(d, "lhr-1000.json"))
    f, n, _d = X.verdict("lhci", d, {}, p, {})
    record(G, "the real captured LHR of the bare smoke page (accessibility 56, best-practices 69) fails both "
              "enforced thresholds", any("accessibility 56" in x for x in f) and any("best-practices 69" in x
                                                                                for x in f), (f, n))
    f, n, _d = X.verdict("lhci", lhr_dir("a11y", {"accessibility": 0.85}), {}, p, {})
    record(G, "check-exec-lhci: accessibility 85 fails against its threshold of 90", any(
        "accessibility" in x and "85" in x and "90" in x for x in f), f)
    prd = PRD
    rep = REPORT.replace("evidence/live/us1.png", "evidence/live/us1.json")
    rows = "\n| Check | Verdict | Evidence |\n|---|---|---|\n" + "".join(
        "| %s | PASS | evidence/live/m.json |\n" % m for m in ("negative inputs", "double submit", "back button",
                                                             "refresh mid flow", "unauthorized access",
                                                             "mobile viewport"))
    q = product("lhv", files={"sdlc/02-prd.md": prd, "sdlc/10a-live-verification.md": rep + rows,
                              "evidence/live/us1.json": "{\"ok\": 1}\n", "evidence/live/n1.json": "{\"ok\": 2}\n",
                              "evidence/live/m.json": "{\"ok\": 3}\n"})
    rc, out = live_check(q)
    record(G, "MF-87: with LV8 covered and no report under evidence/live/, there is no Lighthouse FAIL; the note "
              "names the gate's check-exec-lhci-10a", "Lighthouse" not in "".join(
                  ln for ln in out.splitlines() if "FAIL" in ln) and "check-exec-lhci-10a" in out and
           "lighthouse_audit" not in out, out)
    E.write(q, "sdlc/10a/COVERAGE.md", "# Coverage\n\n- LV8: N/A: the product has no page a browser loads\n")
    E.commit(q, "LV8 N/A")
    rc, out = live_check(q)
    record(G, "with LV8 N/A no Lighthouse report is asked for either, and the note says why", "Lighthouse" not in "".join(
        ln for ln in out.splitlines() if "FAIL" in ln) and "LV8" in out, out)
    E.write(q, "evidence/live/operator/lighthouse.json", json.dumps(dict(LHR, categories={
        "accessibility": {"score": 0.8}, "best-practices": {"score": 0.9}})))
    E.commit(q, "the operator's Lighthouse report")
    rc, out = live_check(q)
    record(G, "a report under evidence/live/ is still read and scored against the thresholds", rc == 1 and any(
        "accessibility" in ln and "80" in ln for ln in out.splitlines() if "FAIL" in ln), out)
    record(G, "and the note says it is not stamped by the operator", "not stamped by the operator" in out, out)


# ------------------------------------------------------------------ stamp (the operator's stamp)
STAMPS = """stamps:
  - path: evidence/live/operator/lighthouse.json
    for: [10a:lighthouse]
    method: Lighthouse 12.6 in Chrome DevTools, signed in, run by the operator on 2026-12-06
  - path: evidence/live/operator/firefox-us1.png
    for: [10a:US-1:firefox]
    method: Firefox 133 by hand, the operator's screenshot of US-1
"""
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def prov_audit(p, cites, strict=True):
    import provenance
    return provenance.audit(p, "", cites, strict_unknown=strict)


def test_stamp():
    G = "stamp"
    record(G, "STAMP <code> parses", opcmd.parse("STAMP 123456")[0] == "STAMP")
    record(G, "the README's command table lists STAMP", "`STAMP <code>`" in open(os.path.join(REPO, "README.md")).read())
    p = product("st")
    E.write(p, "evidence/live/operator/lighthouse.json", json.dumps(LHR))
    with open(os.path.join(p, "evidence", "live", "operator", "firefox-us1.png"), "wb") as f:
        f.write(PNG)
    E.commit(p, "the operator's evidence")
    n0 = len(E.ledger(p))
    ctx = E.prompt(p, "STAMP %s" % E.fresh())
    record(G, "STAMP with no stamps.yaml says there was nothing to stamp; nothing recorded",
           "NOT recorded" in ctx and "nothing to stamp" in ctx and len(E.ledger(p)) == n0, ctx)
    from gate import adopt
    for bad, want in (("stamps:\n  - path: evidence/x.json\n    for: [US-1]\n    method: by hand in a browser\n",
                       "claim"),
                      ("stamps:\n  - path: evidence/live/operator/lighthouse.json\n    for: [10a:lighthouse]\n",
                       "method"),
                      ("stamps:\n  - path: ../outside.json\n    for: [10a:lighthouse]\n    method: by hand in a browser\n",
                       "evidence/"),
                      ("stamps: {}\n", "list")):
        E.write(p, ".sdlc-proposals/stamps.yaml", bad)
        probs = adopt.lint(p, state.current_state(p)[0])
        record(G, "a stamps.yaml with a bad %s is refused when written" % want, any(
            "stamps.yaml" in x and want in x for x in probs), probs)
    E.write(p, ".sdlc-proposals/stamps.yaml", STAMPS)
    record(G, "stamps.yaml is never ADOPTed", "stamps.yaml" not in adopt.pending(p), adopt.pending(p))
    record(G, "a well-formed stamps.yaml lints clean", not adopt.lint(p, state.current_state(p)[0]))
    E.write(p, "evidence/live/operator/lighthouse.json", json.dumps(dict(LHR, lighthouseVersion="x")))
    code = E.fresh()
    ctx = E.prompt(p, "STAMP %s" % code)
    record(G, "a file that differs from its committed bytes is refused (the stamp is on a commit)",
           "NOT recorded" in ctx and "lighthouse.json" in ctx and "commit" in ctx and len(E.ledger(p)) == n0, ctx)
    git(p, "checkout", "--", "evidence/live/operator/lighthouse.json")
    ctx = E.prompt(p, "STAMP %s" % code)
    record(G, "the code is spent on a refusal", "NOT recorded" in ctx and len(E.ledger(p)) == n0, ctx[-300:])
    ctx = E.prompt(p, "STAMP %s" % E.fresh())
    record(G, "STAMP records, names each file and its sha256, and removes the proposal",
           " recorded (ledger seq" in ctx and "evidence/live/operator/firefox-us1.png" in ctx and
           not os.path.exists(os.path.join(p, ".sdlc-proposals", "stamps.yaml")) and len(E.ledger(p)) == n0 + 1, ctx)
    body = json.loads(E.ledger(p)[-1]["body"])
    pl = state.decode_payload(body)
    import hashlib
    want = hashlib.sha256(PNG).hexdigest()
    record(G, "the ledger line holds each path, its sha256, its claims and the method", body["action"] == "STAMP" and
           any(s["path"].endswith("firefox-us1.png") and s["sha256"] == want and s["for"] == ["10a:US-1:firefox"]
               for s in pl.get("stamps") or []), pl)
    errs, _w, notes = prov_audit(p, [("10a:lighthouse", "evidence/live/operator/lighthouse.json"),
                                     ("10a:US-1:firefox", "evidence/live/operator/firefox-us1.png")])
    record(G, "at release (strict) the operator-stamped files pass the provenance audit", not errs, (errs, notes))
    errs, _w, _n = prov_audit(p, [("9:SEC-1", "evidence/live/operator/firefox-us1.png")])
    record(G, "cited for a claim of another phase, it is silent reuse", any("does not include" in x for x in errs), errs)
    os.makedirs(os.path.join(p, "evidence", "live", "agent"), exist_ok=True)
    E.write(p, "evidence/live/agent/x.json", "{}\n")
    E.write(p, "evidence/live/agent/x.json.provenance.yaml", "produced_by: operator\nproduced_for: [\"10a:US-1\"]\n"
                                                             "method: a forged operator claim\nsource_sha: %s\n"
                                                             "source_dirty: false\n" % head(p))
    E.commit(p, "a hand-written sidecar")
    errs, _w, notes = prov_audit(p, [("10a:US-1", "evidence/live/agent/x.json")])
    record(G, "a sidecar that says `operator` is not an operator stamp (only the ledger is)", not any(
        "operator stamp" in x and "x.json" in x for x in notes), notes)
    E.write(p, "evidence/live/operator/firefox-us1.png", "changed")
    E.commit(p, "the screenshot changed after the stamp")
    errs, _w, _n = prov_audit(p, [("10a:US-1:firefox", "evidence/live/operator/firefox-us1.png")])
    record(G, "a file changed after its stamp loses it: at release its provenance is unknown again", any(
        "firefox-us1.png" in x for x in errs), errs)
    ctx = E.prompt(p, "STATUS")
    record(G, "STATUS counts the operator's stamps", "stamp" in ctx.lower(), ctx[-400:])


# ------------------------------------------------------------------ agent (MF-90)
def stamp_cli(p, *args):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "stamp.py"), p] + list(args), cwd=p, env=E.env())
    return r.returncode, r.stdout + r.stderr


def test_agent():
    G = "agent"
    p = product("ag", files={"src/app.js": "x\n"})
    E.write(p, "evidence/live/agent/us1.json", "{\"a\": 1}\n")
    rc, out = stamp_cli(p, "--for", "10a:US-1", "--by", "the agent's pass (Playwright MCP)", "--method",
                        "Playwright MCP browser_snapshot", "evidence/live/agent/us1.json")
    side = os.path.join(p, "evidence", "live", "agent", "us1.json.provenance.yaml")
    record(G, "gate/stamp.py writes the sidecar beside the capture", rc == 0 and os.path.exists(side), out)
    import provenance
    prov = provenance.read(os.path.join(p, "evidence", "live", "agent", "us1.json"))
    record(G, "a capture's own new file does not make the stamp dirty", prov and prov.get("source_dirty") is False and
           prov.get("source_sha") == head(p) and prov.get("produced_for") == ["10a:US-1"], prov)
    E.write(p, "src/app.js", "y\n")
    rc, out = stamp_cli(p, "--for", "10a:US-1", "--by", "agent", "--method", "snapshot", "evidence/live/agent/us1.json")
    prov = provenance.read(os.path.join(p, "evidence", "live", "agent", "us1.json"))
    record(G, "an uncommitted change to the product does", rc == 0 and prov.get("source_dirty") is True, (out, prov))
    git(p, "checkout", "--", "src/app.js")
    rc, out = stamp_cli(p, "--for", "US-1", "--by", "agent", "--method", "snapshot", "evidence/live/agent/us1.json")
    record(G, "a malformed claim is refused", rc != 0 and "claim" in out, out)
    rc, out = stamp_cli(p, "--for", "10a:US-1", "--by", "agent", "--method", "snapshot", "evidence/live/none.json")
    record(G, "a missing file is refused", rc != 0 and "none.json" in out, out)
    # the gate's own state folder never makes a capture dirty, even when the product leaves it untracked
    exc = os.path.join(p, ".git", "info", "exclude")
    with open(exc) as f:
        kept = f.read()
    with open(exc, "w") as f:
        f.write(kept.replace(".sdlc/\n", ""))
    record(G, "control: .sdlc/ shows as untracked in this product", "?? .sdlc/" in git(p, "status", "--porcelain"),
           git(p, "status", "--porcelain"))
    rc, out = stamp_cli(p, "--for", "10a:US-1", "--by", "agent", "--method", "snapshot", "evidence/live/agent/us1.json")
    prov = provenance.read(os.path.join(p, "evidence", "live", "agent", "us1.json"))
    record(G, "an untracked .sdlc/ (the gate's own state) does not make the stamp dirty",
           rc == 0 and prov.get("source_dirty") is False, (out, prov))
    with open(exc, "w") as f:
        f.write(kept)
    # sidecars written before 0.9.16 say source_dirty: true; the audit re-judges them from the history
    src = head(p)
    old = ("produced_by: agent\nproduced_for: [\"10a:US-2\"]\nmethod: run 5 snapshot\nsource_sha: %s\n"
           "source_dirty: true\ncaptured_at: \"2026-12-06T14:01:51Z\"\n" % src)
    E.write(p, "evidence/live/agent/us2.json", "{\"b\": 2}\n")
    E.write(p, "evidence/live/agent/us2.json.provenance.yaml", old)
    E.write(p, "sdlc/10a-live-verification.md", "# Live verification\n\nRun 5.\n")
    E.commit(p, "run 5: captures, sidecars and the report")
    cite = [("10a:US-2", "evidence/live/agent/us2.json")]
    errs, _w, notes = provenance.audit(p, "", cite, strict_unknown=True)
    record(G, "a committed pre-0.9.16 sidecar marked dirty, whose capture commit changed only evidence/ and "
              "documents since its source_sha, passes at release (no redo, no waiver)",
           not errs and any("us2.json" in x and "product" in x for x in notes), (errs, notes))
    E.write(p, "evidence/live/agent/us3.json", "{\"c\": 3}\n")
    E.write(p, "evidence/live/agent/us3.json.provenance.yaml", old.replace("US-2", "US-3"))
    E.write(p, "src/app.js", "changed with the capture\n")
    E.commit(p, "a capture committed with a product change")
    errs, _w, _n = provenance.audit(p, "", [("10a:US-3", "evidence/live/agent/us3.json")], strict_unknown=True)
    record(G, "one whose capture commit also changed the product stays dirty at release", any(
        "us3.json" in x and "DIRTY" in x for x in errs), errs)
    E.write(p, "evidence/live/agent/us4.json", "{\"d\": 4}\n")
    E.write(p, "evidence/live/agent/us4.json.provenance.yaml", old.replace("US-2", "US-4").replace(src, head(p)))
    errs, _w, _n = provenance.audit(p, "", [("10a:US-4", "evidence/live/agent/us4.json")], strict_unknown=True)
    record(G, "an uncommitted sidecar marked dirty stays dirty (no commit to judge it by)", any(
        "us4.json" in x and "DIRTY" in x for x in errs), errs)
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    record(G, "the 10a guide says to stamp each capture with stamp.py, and names STAMP for the operator's",
           "gate/stamp.py" in cov and "STAMP <code>" in cov, "")


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.15 to 0.9.16 update section", "## Updating from 0.9.15 to 0.9.16" in inst)
    record(G, "it covers 0.9.10 to 0.9.16", "Installing 0.9.10 to 0.9.16 together" in inst.split("## Updating from 0.9.15 to 0.9.16", 1)[1].split(
        "\n## ", 1)[0])
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.16-report.md")))
    record(G, "the README lists the suite", "rel0916" in open(os.path.join(REPO, "README.md")).read())
    plan = open(os.path.join(REPO, "docs", "ROUND-0.9-PLAN.md")).read()
    record(G, "the plan marks MF-87 to MF-90 built in 0.9.16", all(
        "**Built in 0.9.16**" in plan.split("- **%s:" % fid, 1)[-1].split("\n- **", 1)[0]
        for fid in ("MF-87", "MF-88", "MF-89", "MF-90", "GF-11", "GF-12")))
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.16 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 16), v)
    record(G, "run-all.sh lists the suite", "rel0916|fixture|tests/rel0916/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())


def main():
    try:
        for t in (test_trace, test_ruled, test_axe, test_lh, test_stamp, test_agent, test_docs):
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
