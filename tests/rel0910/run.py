#!/usr/bin/python3
"""0.9.10 suite: round 0.9 row 18, Amendment 5 sections 3.1, 3.2 and 3.2.1 (rulings R6 and R7).

    /usr/bin/python3 tests/rel0910/run.py

  attempts  3.1: an inbox item offering a waiver or PROCEED-PAST lists its fix attempts (fix, rerun, failed; a
            named commit must exist); under fix-all a MAJOR is never offered for waiver; the pending file shows
            the attempts; an item offering neither needs none.
  request   3.2: the agent's .sdlc-proposals/reopen/<name>.yaml. Not adopted, malformed, an unknown finding,
            a later phase, or the fix lane applying: the request stays and REVIEW says why. A mandatory gate,
            a path that is not the target's, a collapsed phase or an item the operator answered: refused and
            escalated (a gate-written inbox item). Passed: AUTO-REOPEN in the journal, the target current and
            the later phases draft, the target's paths writable; countersigned by the next code; the registry
            entry; a forged AUTO-REOPEN of a mandatory gate is an integrity failure.
  scope     the reopened phase auto-closes only on its declared paths (and its own sdlc/<label>/ files).
  r6        each reopen and each listed attempt is one cycle; a request past three is refused and escalated with
            the history.
  tm        3.2.1: phase 4 reopened for a new risk; the threat model compared with the one it last closed on:
            removed, downgraded, rewritten and dropped are weakenings; a new critical/high risk (or one whose
            severity rose) not mitigated, or a new one with no severity, is unresolved; extended or added-and-mitigated is not; either
            finding keeps phase 4 from closing by itself, and a check a DECIDE ruled broken does not pass it.
  docs      the report, INSTALL, README, the guide, the plan row, the version.

Fixtures only: throwaway repos under $TMPDIR, the stub checker.
"""
import base64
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

E = fixtures.Env("r910").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, inbox, pathmap, reopen, state, validation  # noqa: E402

RESULTS = []
T0 = time.time()
ATT = [{"fix": "tightened the check's input", "rerun": "check-x-7", "failed": "the finding stayed"}]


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


def approve(p, pid, labels):
    for label in labels:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


def upto(target, first="0"):
    return pathmap.LABELS[pathmap.LABELS.index(first):pathmap.LABELS.index(target)]


def product(name, reopen_on=True, extra=""):
    p = E.repo(name, docs=("00-brd.md", "01-research.md"))
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs")
    E.init(p, name + "fx")
    E.write(p, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\n" + (
        "auto_reopen: on\n" if reopen_on else "") + extra)
    ctx = E.prompt(p, "ADOPT %s" % E.fresh())
    assert "recorded" in ctx, ctx
    return p


def yaml_of(doc):
    out = []
    for k, v in doc.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out.append("%s:" % k)
            for d in v:
                out.append("  - " + "\n    ".join("%s: %s" % (kk, json.dumps(vv)) for kk, vv in d.items()))
        else:
            out.append("%s: %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def item(p, name, **kw):
    doc = {"phase": "7", "kind": "business", "what": "a question (sdlc/00-brd.md:3)", "evidence": ["sdlc/00-brd.md:3"],
           "choice": "the narrower reading", "options": [{"key": "narrow", "effect": "strict", "text": "narrow"},
                                                         {"key": "wide", "effect": "wider-reading", "text": "wide"}],
           "recommendation": "narrow", "why": "w", "blocks": "nothing"}
    doc.update(kw)
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, yaml_of(doc))


def request(p, name="r", **kw):
    doc = {"phase": "3", "finding": "D-1", "why": "the HLD names the wrong cache (src/x.ts:1)",
           "paths": ["sdlc/03-hld.md"]}
    doc.update(kw)
    E.write(p, ".sdlc-proposals/reopen/%s.yaml" % name, yaml_of(doc))


def advance(p):
    return auto.advance(p)


def req_left(p):
    return [os.path.basename(x) for x in reopen.requests(p)]


def journal_actions(p):
    return [j.get("action") for j in auto.read(p)]


def decide(p, *lines):
    return E.prompt(p, "DECIDE %s\n%s" % (E.fresh(), "\n".join(lines)))


def last_gate_item(p):
    items = [i for i in inbox.read(p) if i.get("source") == "gate"]
    return items[-1] if items else None


# ------------------------------------------------------------------ attempts (3.1)
def test_attempts():
    G = "attempts"
    p = product("at")
    approve(p, "atfx", upto("7"))
    pp = [{"key": "keep", "effect": "strict", "text": "keep failing"},
          {"key": "pass", "effect": "proceed-past", "text": "the check is broken"}]
    # 0.10 (item 1): severity is required on broken-check and finding items
    item(p, "a", kind="broken-check", check="check-x-7", options=pp, recommendation="keep", severity="major")
    item(p, "b", kind="broken-check", check="check-x-7", options=pp, recommendation="keep", attempts=ATT,
         severity="major")
    item(p, "c", kind="broken-check", check="check-x-7", options=pp, recommendation="keep", severity="major",
         attempts=[dict(ATT[0], commit="deadbeefdeadbeef")])
    item(p, "d")
    E.stop(p)
    advance(p)
    errs = inbox.proposal_errors(p)
    record(G, "an item offering PROCEED-PAST with no fix attempts is refused, and says what to list",
           "a.yaml" in str(errs) and "fix attempts" in str(errs) and "attempts: [{fix, rerun, failed}]" in str(errs),
           errs)
    record(G, "an attempt naming a commit that does not exist is refused",
           "c.yaml" in str(errs) and "not a commit of this repository" in str(errs), errs)
    ids = {i.get("proposal", "").split("/")[-1]: i for i in inbox.read(p)}
    record(G, "an item with its attempts is taken in, with them", "b.yaml" in ids and
           ids["b.yaml"]["attempts"] == ATT, list(ids))
    record(G, "an item offering neither a waiver nor a PROCEED-PAST needs no attempts", "d.yaml" in ids, list(ids))
    md = open(os.path.join(p, ".sdlc", "DECISIONS-PENDING.md")).read()
    record(G, "the pending file shows each attempt", "**Fix attempts:** 1. tightened the check's input; re-ran "
                                                     "check-x-7; failed: the finding stayed" in md, md[-600:])
    q = product("at2")
    approve(q, "at2fx", upto("7"))
    E.write(q, ".sdlc-proposals/config/policies.yaml", "fix_all: on\n")
    assert "recorded" in E.prompt(q, "ADOPT %s" % E.fresh())
    wv = [{"key": "fix", "effect": "strict", "text": "keep open"}, {"key": "waive", "effect": "waive", "text": "w"}]
    item(q, "m", kind="finding", finding="gap-critic.GC-7-1", severity="MAJOR", options=wv, recommendation="fix",
         attempts=ATT)
    item(q, "n", kind="finding", finding="gap-critic.GC-7-2", severity="MAJOR", recommendation="fix",
         options=[{"key": "fix", "effect": "strict", "text": "keep open"},
                  {"key": "ask", "effect": "other", "text": "the operator rules on the requirement"}])
    item(q, "o", kind="finding", finding="gap-critic.GC-7-3", severity="MINOR", options=wv, recommendation="fix",
         attempts=ATT)
    advance(q)
    errs = inbox.proposal_errors(q)
    took = [i.get("proposal", "").split("/")[-1] for i in inbox.read(q)]
    record(G, "under fix-all, a MAJOR offered for waiver is refused (3.1, 12.1)",
           "m.yaml" in str(errs) and "never offered for waiver" in str(errs), errs)
    from gate import auto as gauto
    carried = [it.get("ref") for j in gauto.read(q) if str(j.get("action")).startswith("AUTO-CARRY")
               for it in (j.get("payload") or {}).get("items") or []]
    # 0.10 (item 1): a MINOR is never filed; the gate carries it, whatever options it offered
    record(G, "under fix-all, a MAJOR with no waiver option is taken in, and a MINOR offered for waiver is carried",
           "n.yaml" in took and "o.yaml" not in str(errs) and any("o.yaml" in str(r) for r in carried),
           (took, errs, carried))


# ------------------------------------------------------------------ request (3.2)
def test_request():
    G = "request"
    # not adopted: the request stays and REVIEW says why
    n = product("rqn", reopen_on=False)
    approve(n, "rqnfx", upto("7"))
    item(n, "q")
    advance(n)
    request(n)
    advance(n)
    rv = E.prompt(n, "REVIEW 7")
    record(G, "without auto_reopen: on the request stays, and REVIEW says it is not adopted",
           req_left(n) == ["r.yaml"] and "AUTO-REOPEN is not adopted" in rv and "auto_reopen: on" in rv, rv[-500:])
    # autonomy.yaml: auto_reopen must be on or off
    E.write(n, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\nauto_reopen: maybe\n")
    ctx = E.prompt(n, "ADOPT %s" % E.fresh())
    record(G, "ADOPT refuses auto_reopen that is neither on nor off", "NOT recorded" in ctx and "auto_reopen" in ctx,
           ctx[-300:])
    os.unlink(os.path.join(n, ".sdlc-proposals", "config", "autonomy.yaml"))
    # operator, 2026-12-05: every autonomy proposal states auto_reopen, so autonomy is one ADOPT
    from gate import adopt
    E.write(n, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\n")
    lint = adopt.lint(n)
    E.write(n, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\nauto_reopen: on\n")
    lint2 = adopt.lint(n)
    record(G, "the proposal lint flags an autonomy proposal that does not state auto_reopen, and not one that does",
           any("auto_reopen: on" in x and "one ADOPT" in x for x in lint) and not lint2, (lint, lint2))
    os.unlink(os.path.join(n, ".sdlc-proposals", "config", "autonomy.yaml"))

    p = product("rq")
    approve(p, "rqfx", upto("7"))
    for i in range(6):
        item(p, "q%d" % i, what="question %d (sdlc/00-brd.md:%d)" % (i, i + 1))
    advance(p)
    record(G, "fixture: six open items D-1 to D-6", [i["id"] for i in inbox.read(p)] ==
           ["D-%d" % i for i in range(1, 7)], [i["id"] for i in inbox.read(p)])
    for kw, want, name in (({"paths": ["sdlc/*.md"]}, "no glob", "a glob path"),
                           ({"finding": "GC-NOPE-9"}, "names no finding the gate knows", "an unknown finding"),
                           ({"finding": "D-99"}, "not an item of the decision inbox", "an unknown inbox item"),
                           ({"phase": "8"}, "not earlier than the current phase", "a later phase"),
                           ({"colour": "red"}, "unknown field", "an unknown field")):
        request(p, **kw)
        advance(p)
        errs = reopen.request_errors(p)
        record(G, "the request stays, with its reason: %s" % name, req_left(p) == ["r.yaml"] and want in str(errs) and
               st_of(p)[0]["current_phase"] == "7", errs)
    rv = E.prompt(p, "REVIEW 7")
    record(G, "REVIEW names the request the gate did not take", "AUTO-REOPEN request(s) the gate did not take" in rv,
           rv[-400:])
    os.unlink(os.path.join(p, ".sdlc-proposals", "reopen", "r.yaml"))
    # refused and escalated
    for kw, want, name in (({"phase": "2", "paths": ["sdlc/02-prd.md"]}, "mandatory gate", "a mandatory gate (2)"),
                           ({"paths": ["src/cache.ts"]}, "the path map does not confirm the fix",
                            "a path that is not the target phase's (src/ is phase 7's)"),
                           ({"paths": [".sdlc/ledger.jsonl"]}, "is MOADIX gate state", "a gate-state path")):
        n0 = len(inbox.read(p))
        request(p, **kw)
        advance(p)
        gi = last_gate_item(p)
        record(G, "refused and escalated: %s" % name, not req_left(p) and len(inbox.read(p)) == n0 + 1 and gi and
               gi["kind"] == "auto-refused" and want in gi["what"] and gi["options"][0]["effect"] == "strict" and
               st_of(p)[0]["current_phase"] == "7", (req_left(p), gi and gi["what"]))
    md = open(os.path.join(p, ".sdlc", "DECISIONS-PENDING.md")).read()
    record(G, "the escalation is in the pending file, written by the gate", "**Written by:** the gate" in md and
           "AUTO-REOPEN of phase 2 for D-1 refused" in md, md[-500:])
    # an item the operator answered is a ruling
    ctx = decide(p, "D-2 narrow")
    assert " recorded (ledger seq" in ctx, ctx
    request(p, finding="D-2")
    advance(p)
    gi = last_gate_item(p)
    record(G, "refused and escalated: an item the operator answered (a ruling)",
           not req_left(p) and gi and "operator ruling" in gi["what"], gi and gi["what"])
    # passed
    d0, w = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc", "03-hld.md"), "content": "x\n"})
    request(p, finding="D-1", attempts=ATT)
    j = advance(p)
    st, pr = st_of(p)
    stat = {x["label"]: x["status"] for x in st["phases"]}
    record(G, "a request inside the rules: AUTO-REOPEN 3 in the journal, cycle 2 of 3 (one attempt listed)",
           "AUTO-REOPEN 3" in journal_actions(p) and not req_left(p) and
           (auto.read(p)[-1]["payload"].get("cycle"), auto.read(p)[-1]["payload"].get("budget")) == (2, 3),
           (journal_actions(p), j, reopen.request_errors(p)))
    # 0.10 (item 6): an AUTO-REOPEN holds the later closed phases (4 to 6b) until phase 3 closes again; 7 was open
    record(G, "phase 3 is current again, phases 4 to 6b are HELD and 7 is draft; the integrity check is clean",
           st["current_phase"] == "3" and stat["3"] == "REOPENED" and
           all(stat[x] == "HELD" for x in upto("7", "4")) and stat["7"] == "draft" and not pr,
           (st["current_phase"], stat, pr))
    d1, _w = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc", "03-hld.md"), "content": "x\n"})
    d2, _w = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc", "02-prd.md"), "content": "x\n"})
    record(G, "phase 3's paths are writable after the reopen (denied before), phase 2's are not",
           d0 == "deny" and d1 != "deny" and d2 == "deny", (d0, d1, d2, w[:120]))
    reg = open(os.path.join(p, ".sdlc", "decisions.md")).read()
    record(G, "the registry has the AUTO-REOPEN entry (awaiting countersignature)",
           "## Gate actions: AUTO-REOPEN" in reg and "**D-1, phase 3** (awaiting countersignature)" in reg, reg[-500:])
    n_led = len(E.ledger(p))
    ctx = decide(p, "D-3 narrow")
    body, pl = E.payload(p, len(E.ledger(p)))
    st, pr = st_of(p)
    record(G, "the next operator code countersigns it: the ledger line carries it and the state is unchanged",
           len(E.ledger(p)) == n_led + 1 and "AUTO-REOPEN 3" in (pl.get("countersigned") or {}).get("actions", []) and
           st["current_phase"] == "3" and not pr and not auto.read(p), (pl.get("countersigned"), pr))
    record(G, "the R6 count and the history are in the state", st["_reopen_cycles"].get("D-1") == 2 and
           st["_reopen_history"]["D-1"][0]["seq"] == n_led + 1, (st["_reopen_cycles"], st["_reopen_history"]))
    # a forged journal line reopening a mandatory gate is an integrity failure
    q = product("rqf")
    approve(q, "rqffx", upto("7"))
    with auto._locked(q):
        auto._append(q, "AUTO-REOPEN 2", {"phase": "2", "from_phase": "7", "finding": "x", "paths": []})
    pr = st_of(q)[1]
    record(G, "a forged AUTO-REOPEN of a mandatory gate in the journal is an integrity failure",
           any("auto action refused by replay" in x and "AUTO-REOPEN 2" in x for x in pr), pr)
    # collapsed phase: refused as a ruling
    c = product("rqc")
    approve(c, "rqcfx", upto("10a"))
    stub_line(c, "rqcfx", "COLLAPSE 10a", {"phase": "10a", "source_commit": head(c), "reason": "size S",
                                           "checks_not_run": []})
    approve(c, "rqcfx", ["10b"])
    E.write(c, "load/x.js", "x\n")
    E.commit(c, "x")
    item(c, "q", phase="10c")
    advance(c)
    request(c, phase="10a", paths=["sdlc/10a-live.md"])
    advance(c)
    gi = last_gate_item(c)
    record(G, "refused and escalated: a collapsed phase (its collapse is a ruling)",
           gi and "collapsed by a recorded ruling" in gi["what"], (gi and gi["what"], reopen.request_errors(c)))
    # the fix lane is preferred when it applies
    f = product("rql")
    approve(f, "rqlfx", upto("8"))
    item(f, "q", phase="8")
    advance(f)
    request(f, phase="7", paths=["src/cache.ts"])
    advance(f)
    errs = reopen.request_errors(f)
    record(G, "phase 7's code from phase 8: the fix lane applies, so the request stays",
           req_left(f) == ["r.yaml"] and "the fix lane applies" in str(errs), errs)
    request(f, phase="7", paths=["src/cache.ts"], why_not_lane="the fix adds a runtime dependency (lane limit)")
    advance(f)
    record(G, "... with why_not_lane, the reopen is taken", "AUTO-REOPEN 7" in journal_actions(f) and
           st_of(f)[0]["current_phase"] == "7" and auto.read(f)[-1]["payload"].get("why_not_lane"),
           (journal_actions(f), reopen.request_errors(f)))
    # the Stop hook takes the request too (not only an in-process advance)
    h = product("rqh")
    approve(h, "rqhfx", upto("7"))
    item(h, "q")
    advance(h)
    request(h)
    E.stop(h)
    for _ in range(80):
        if "AUTO-REOPEN 3" in journal_actions(h):
            break
        time.sleep(0.25)
    record(G, "the Stop hook (the agent's turn ends) takes the request", "AUTO-REOPEN 3" in journal_actions(h),
           (journal_actions(h), reopen.request_errors(h)))
    return p


# ------------------------------------------------------------------ scope: the declared paths
def test_scope(p):
    G = "scope"
    st, _pr = st_of(p)
    E.write(p, "sdlc/03-hld.md", "# HLD\n\nthe right cache\n")
    E.write(p, "sdlc/3/COVERAGE.md", "# Coverage\n")
    E.commit(p, "fix the HLD")
    st, _pr = st_of(p)
    record(G, "the declared path and the phase's own contract files are not counted",
           reopen.undeclared(p, st, "3") == [], reopen.undeclared(p, st, "3"))
    E.write(p, "sdlc/03-other.md", "# more\n")
    E.commit(p, "an undeclared HLD file")
    st, _pr = st_of(p)
    und = reopen.undeclared(p, st, "3")
    record(G, "a phase 3 file the request did not declare is counted", und == ["sdlc/03-other.md"], und)
    orig = validation.read
    validation.read = lambda root, label, st_: ("fresh", {"verdict": "pass", "results": [], "key": {
        "commit": head(p)}, "_digest": "sha256:x"}, "")
    try:
        reasons, extras = auto.clean(p, st, "3")
    finally:
        validation.read = orig
    record(G, "... and it keeps the phase from closing by itself", any(
        "declared sdlc/03-hld.md" in r and "sdlc/03-other.md" in r for r in reasons) and
        extras.get("auto_reopen", {}).get("finding") == "D-1", reasons)
    record(G, "the other phases have no open AUTO-REOPEN", reopen.undeclared(p, st, "4") is None)


# ------------------------------------------------------------------ r6
def test_r6():
    G = "r6"
    p = product("r6")
    approve(p, "r6fx", upto("7"))
    for i in range(4):
        item(p, "q%d" % i, what="question %d (sdlc/00-brd.md:%d)" % (i, i + 1))
    advance(p)
    request(p, finding="D-1", attempts=ATT * 2)
    advance(p)
    record(G, "two attempts listed and this reopen: cycle 3 of 3 is allowed", "AUTO-REOPEN 3" in journal_actions(p) and
           auto.read(p)[-1]["payload"]["cycle"] == 3, (journal_actions(p), reopen.request_errors(p)))
    ctx = decide(p, "D-2 narrow")  # countersign
    assert " recorded (ledger seq" in ctx, ctx
    approve(p, "r6fx", upto("7", "3"))
    request(p, finding="D-1")
    advance(p)
    gi = last_gate_item(p)
    record(G, "a fourth cycle is refused (R6) and escalated", not req_left(p) and gi and "used up" in gi["what"] and
           st_of(p)[0]["current_phase"] == "7", (gi and gi["what"], reopen.request_errors(p)))
    record(G, "... with the history of the earlier cycles in the item",
           gi and any("AUTO-REOPEN of phase 3" in a["fix"] and "cycle 3 of 3" in a["rerun"] for a in gi["attempts"]),
           gi and gi.get("attempts"))
    st, _pr = st_of(p)
    record(G, "the DECIDE route counts toward the same budget", st["_reopen_cycles"].get("D-1") == 3,
           st["_reopen_cycles"])


# ------------------------------------------------------------------ tm (3.2.1, R7)
TM = """# Threat model

## Trust Boundaries

| ID | Boundary | Description |
|----|----------|-------------|
| TB-1 | browser to API | untrusted input |
| TB-2 | API to database | queries |

### SEC-001 - Session theft

- **Trust boundary:** TB-1, TB-2
- **STRIDE:** Spoofing, Elevation of Privilege
- **Threat:** a stolen cookie replays a session
- **Severity:** high
- **Mitigation requirement:** HttpOnly, Secure, SameSite=strict cookies
- **Owner phase:** 7
- **Verification method:** a test reads the Set-Cookie header

### SEC-002 - Enumeration

- **Trust boundary:** TB-1
- **STRIDE:** Information Disclosure
- **Threat:** the login form tells users apart
- **Severity:** medium
- **Mitigation requirement:** one message for every failure
- **Owner phase:** 7
- **Verification method:** a test compares the replies

## Shared resources

_none_ - stateless handling
"""


def sec(n, sev="high", status=None, mit="rate limit per account"):
    return ("\n### SEC-%03d - New\n\n- **Trust boundary:** TB-1\n- **STRIDE:** Denial of Service\n"
            "- **Threat:** floods\n%s%s- **Mitigation requirement:** %s\n- **Owner phase:** 7\n"
            "- **Verification method:** a load test\n" % (
                n, "- **Severity:** %s\n" % sev if sev else "", "- **Current status:** %s\n" % status if status else "",
                mit))


def tm_case(p, st, base, text):
    E.write(p, "sdlc/04-threat-model.md", text)
    E.commit(p, "tm")
    return reopen.threat_model_changes(p, st, base, head(p))


def test_tm():
    G = "tm"
    p = product("tm")
    E.write(p, "sdlc/04-threat-model.md", TM)
    E.write(p, "src/upload.ts", "export const a = 1;\nexport const upload = () => 0;\n")
    E.commit(p, "threat model and code")
    approve(p, "tmfx", upto("7"))
    base = head(p)
    item(p, "q")
    advance(p)
    request(p, phase="4", finding="new-risk:upload-flood", paths=["sdlc/04-threat-model.md"],
            evidence=["src/upload.ts:9"], why="the upload route takes unbounded bodies")
    advance(p)
    record(G, "a new risk needs evidence at HEAD (a line past the file's end is refused, the request stays)",
           req_left(p) == ["r.yaml"] and "evidence" in str(reopen.request_errors(p)), reopen.request_errors(p))
    request(p, phase="4", finding="new-risk:upload-flood", paths=["sdlc/04-threat-model.md"],
            evidence=["src/upload.ts:2"], why="the upload route takes unbounded bodies")
    advance(p)
    st, pr = st_of(p)
    record(G, "phase 4 reopened for a new risk the implementation revealed (R7)", "AUTO-REOPEN 4" in journal_actions(p)
           and st["current_phase"] == "4" and not pr, (journal_actions(p), reopen.request_errors(p), pr))
    record(G, "the commit phase 4 was closed on is kept for the comparison", st["_prior_commits"].get("4") == base,
           st["_prior_commits"])
    cases = (
        (TM.replace(TM[TM.index("### SEC-002"):TM.index("## Shared")], ""), "weakened", "SEC-002 was removed",
         "a SEC-ID removed"),
        (TM.replace("- **Severity:** high", "- **Severity:** low"), "weakened", "severity went from high to low",
         "a severity lowered"),
        (TM.replace("HttpOnly, Secure, SameSite=strict cookies", "HttpOnly cookies"), "weakened",
         "mitigation was rewritten", "a mitigation narrowed"),
        (TM.replace("- **Trust boundary:** TB-1, TB-2", "- **Trust boundary:** TB-1"), "weakened",
         "no longer covers TB-2", "a trust boundary dropped"),
        (TM.replace("Spoofing, Elevation of Privilege", "Spoofing"), "weakened", "dropped STRIDE elevation",
         "a STRIDE category dropped"),
        (TM.replace("## Shared", sec(3) + "\n## Shared"), "unresolved", "SEC-003 is a high risk and is not mitigated",
         "a new high risk not mitigated"),
        (TM.replace("## Shared", sec(3, sev=None) + "\n## Shared"), "unresolved", "states no severity",
         "a new SEC-ID with no severity"),
        (TM.replace("- **Severity:** medium", "- **Severity:** critical"), "unresolved",
         "SEC-002 is a critical risk and is not mitigated", "a severity raised to critical, not mitigated"),
    )
    for text, key, want, name in cases:
        ch = tm_case(p, st, base, text)
        record(G, "%s: %s" % (key, name), any(want in x for x in ch[key]), ch)
    ch = tm_case(p, st, base, TM.replace("SameSite=strict cookies", "SameSite=strict cookies, rotated on login")
                 .replace("## Shared", sec(3, status="mitigated (src/upload.ts:2)") + sec(4, sev="low") +
                          "\n## Shared"))
    record(G, "control: a mitigation extended, a new high risk mitigated and a new low one are no weakening",
           not ch["weakened"] and not ch["unresolved"] and ch["strengthened"] == ["SEC-001"] and
           ch["added"] == ["SEC-003", "SEC-004"], ch)
    # clean(): a weakening keeps phase 4 open; a check ruled broken does not pass a phase 4 the agent reopened
    tm_case(p, st, base, TM.replace("- **Severity:** high", "- **Severity:** low"))
    st, _pr = st_of(p)
    orig = validation.read
    validation.read = lambda root, label, st_: ("fresh", {"verdict": "fail", "results": [
        {"validator": "check-threat-model", "result": "fail"}], "key": {"commit": head(p)}, "_digest": "x"}, "")
    st2 = dict(st, _decisions={"D-9": {"id": "D-9", "effect": "proceed-past", "phase": "4",
                                       "check": "check-threat-model"}})
    try:
        reasons, extras = auto.clean(p, st2, "4")
    finally:
        validation.read = orig
    record(G, "a weakened threat model keeps phase 4 from closing by itself (escalated)",
           any("threat model was weakened" in r and "severity went from high to low" in r for r in reasons), reasons)
    record(G, "a check a DECIDE ruled broken does not pass a phase 4 the agent reopened",
           any("did not all pass" in r or "did not pass" in r for r in reasons) and
           "checks_passed_by_decision" not in extras, (reasons, extras.get("checks_passed_by_decision")))
    tm_case(p, st, base, TM.replace("## Shared", sec(3, status="mitigated (src/upload.ts:2)") + "\n## Shared"))
    st, _pr = st_of(p)
    validation.read = lambda root, label, st_: ("fresh", {"verdict": "pass", "results": [], "key": {
        "commit": head(p)}, "_digest": "x"}, "")
    try:
        reasons, extras = auto.clean(p, st, "4")
    finally:
        validation.read = orig
    record(G, "control: SEC-IDs added and strengthened only, the threat model is no reason to keep phase 4 open",
           not any("threat model" in r or "unresolved" in r for r in reasons) and
           extras.get("threat_model_changes", {}).get("added") == ["SEC-003"], (reasons, extras.get(
               "threat_model_changes")))


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    rd = lambda rel: open(os.path.join(REPO, rel), encoding="utf-8").read()  # noqa: E731
    pj = json.loads(rd(".claude-plugin/plugin.json"))
    record(G, "plugin.json is 0.9.10 or later", tuple(int(x) for x in pj["version"].split(".")) >= (0, 9, 10),
           pj["version"])
    rep = rd("docs/release-0.9.10-report.md") if os.path.exists(os.path.join(REPO, "docs/release-0.9.10-report.md")) \
        else ""
    record(G, "the report names row 18, 3.1, 3.2, 3.2.1, R6 and R7", all(
        x in rep for x in ("row 18", "3.1", "3.2.1", "R6", "R7", "rel0910")), rep[:200])
    record(G, "INSTALL has the 0.9.9 to 0.9.10 section", "## Updating from 0.9.9 to 0.9.10" in rd("docs/INSTALL.md"))
    record(G, "README lists the suite", "tests/rel0910/run.py" in rd("README.md"))
    cov = rd("commands/coverage.md")
    record(G, "the agent's guide explains attempts and AUTO-REOPEN", "attempts: [{fix, rerun, failed}]" in cov and
           ".sdlc-proposals/reopen/<name>.yaml" in cov and "auto_reopen: on" in cov)
    record(G, "run-all lists the suite", "rel0910|fixture|tests/rel0910/run.py" in rd("tests/run-all.sh"))
    plan = rd("docs/ROUND-0.9-PLAN.md")
    record(G, "the plan's row 18 says built in 0.9.10", "**Built in 0.9.10**" in plan)


def main():
    try:
        test_attempts()
        p = test_request()
        test_scope(p)
        test_r6()
        test_tm()
        test_docs()
    finally:
        E.remove()
    failed = [r for r in RESULTS if not r[2]]
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - len(failed),
                                                                    len(failed), time.time() - T0))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
