#!/usr/bin/python3
"""0.9.1 suite: Amendment 5 part 1, policies and the decision inbox (increment 1b of docs/ROUND-0.9-PLAN.md).
Written before the fix; on 0.9.0 its fix checks fail.

    /usr/bin/python3 tests/rel091/run.py

  policy    .sdlc-proposals/config/policies.yaml: refused when it would let a product with payments or customer data
            auto-accept, or accept anything but an unfixed image finding; APPROVE 0 adopts it (the line records it
            like an ADOPT, and an edit afterwards is an integrity failure); ADOPT refuses it in phase 0 or 4 and
            takes it later; phase 4 with a policy proposal does not close by itself.
  fixall    under fix-all, WAIVE of a MAJOR, of a carry, and APPROVE WITH-WAIVERS covering one are refused;
            without the policy they are recorded.
  noskip    under no-skipping, PROCEED-PAST is refused for a failing check no DECIDE ruled broken, and for phase 9
            always; after DECIDE rules the check broken it is recorded.
  inbox     the gate takes in .sdlc-proposals/inbox/*.yaml (D-1, D-2, ...; the proposal removed; the pending file
            rendered); a bad proposal stays and REVIEW says why; the agent cannot write the inbox; a removed item
            is an integrity failure; IDs are never reused.
  decide    DECIDE <code> with one `D-n <option>` line per item: exact parsing; unknown item, unknown option,
            an item named twice or already answered, and a replayed code are refused; unnamed items stay open;
            waiving a confirmed high, or a MAJOR under fix-all, is refused; waiving a MINOR records the waiver.
  route     a relaxation in the open phase applies directly; in a closed phase that is not a mandatory gate the
            DECIDE reopens it (AUTO-REOPEN), and a fourth cycle for the same issue is refused (R6); in a closed
            mandatory gate it is refused until REOPEN.
  close     a phase whose only failing check a DECIDE ruled broken closes by itself; an open finding/check/risk item
            of the phase keeps it open.
  stop      STATUS says Stop, with the DECIDE line that would unblock it, when an open item blocks the current
            phase; an item that blocks nothing does not stop the run.
  accept    POLICY-ACCEPT: the evidence file is checked (each finding unreachable and guarded, path:line at
            HEAD); check-trivy reads an acceptance from the journal; DECIDE accept-risk only in phase 9.
  docs      INSTALL, the report, the README line and command table, the version.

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

E = fixtures.Env("r91").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, inbox, pathmap, policy, state, verify  # noqa: E402

import contract_fixture  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "fc9c8a9"  # 0.9.0
POL = "fix_all: on\nno_skipping: on\n"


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


def product(name, autonomy=False):
    p = E.repo(name, docs=("00-brd.md", "01-research.md"))
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs")
    E.init(p, name + "fx")
    if autonomy:
        E.write(p, ".sdlc-proposals/config/autonomy.yaml", "auto_close: on\n")
        assert "recorded" in E.prompt(p, "ADOPT %s" % E.fresh())
    return p


def adopt_policies(p, text=POL):
    E.write(p, ".sdlc-proposals/config/policies.yaml", text)
    return E.prompt(p, "ADOPT %s" % E.fresh())


def st_of(p):
    return state.current_state(p)


def phase_status(p, label):
    st, _pr = st_of(p)
    return next((x["status"] for x in st["phases"] if x["label"] == label), None)


def wait_for(pred, tries=80):
    for _ in range(tries):
        v = pred()
        if v:
            return v
        time.sleep(0.25)
    return pred()


def item(p, name, **kw):
    doc = {"phase": "1", "kind": "business", "what": "the BRD does not say whether archived tasks count (sdlc/00-brd.md:3)",
           "evidence": ["sdlc/00-brd.md:3"], "choice": "archived tasks are not counted (the narrower reading)",
           "options": [{"key": "narrow", "effect": "strict", "text": "do not count them"},
                       {"key": "wide", "effect": "wider-reading", "text": "count them"}],
           "recommendation": "narrow", "why": "nothing in the BRD asks for it", "blocks": "nothing"}
    doc.update(kw)
    if doc["kind"] in ("finding", "broken-check") and "severity" not in doc:
        doc["severity"] = "major"  # 0.10 (item 1): severity is required on these kinds
    if "attempts" not in kw and any(o.get("effect") in ("waive", "proceed-past") for o in doc["options"]):
        # 0.9.10 (Amendment 5 section 3.1): an item offering a waiver or PROCEED-PAST lists its fix attempts
        doc["attempts"] = [{"fix": "tried a fix", "rerun": "the phase's checks", "failed": "the finding stayed"}]
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, to_yaml(doc))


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


def ingest(p):
    E.stop(p)
    return wait_for(lambda: not inbox.proposals(p) or inbox.proposal_errors(p), 40)


def decide(p, *lines, code=None):
    return E.prompt(p, "DECIDE %s\n%s" % (code or E.fresh(), "\n".join(lines)))


def broken_research(p):
    E.write(p, "sdlc/01-research.md", "# Research\n\n### RD-001 — Storage\n\n- **Status:** DECIDED\n")
    E.commit(p, "research the check fails on")


# ------------------------------------------------------------------ policy
def test_policy():
    G = "policy"
    p = product("pol")
    sens, why = policy.sensitive(p)
    record(G, "a product whose phase 0 does not rule out payments and customer data is sensitive", sens and
           "B22" in why and "Customer personal data" in why, (sens, why))
    for text, want in (("risk_appetite:\n  auto_accept: [unfixed-image]\n", "payments or customer data"),
                       ("risk_appetite:\n  auto_accept: [fixable]\n", "never accepted"),
                       ("risk_appetite:\n  auto_accept: [confirmed-high]\n", "never accepted"),
                       ("fix_all: on\nwaive_majors: on\n", "unknown key"), ("fix_all: maybe\n", "on or off")):
        try:
            policy.validate(fixtures_yaml(text), p)
            got = "accepted"
        except policy.PolicyError as e:
            got = str(e)
        record(G, "policies.yaml refused: %s (%s)" % (text.strip().replace("\n", "; "), want), want in got, got)
    q = product("pol2")
    E.write(q, "sdlc/00-brd.md", open(os.path.join(q, "sdlc", "00-brd.md")).read() +
            "\n- **Customer personal data:** none\n")
    E.write(q, "sdlc/0/COVERAGE.md", "# Coverage\n\n- B22: N/A: the product takes no payment of any kind\n")
    E.commit(q, "no money, no personal data")
    try:
        ok = policy.validate(fixtures_yaml("risk_appetite:\n  auto_accept: [unfixed-image]\n"), q)["auto_accept"]
    except policy.PolicyError as e:
        ok = str(e)
    record(G, "a product with B22 N/A and no customer personal data may auto-accept unfixed image findings",
           ok == ["unfixed-image"], ok)
    # APPROVE 0 adopts the proposed policies
    r = product("pa0")
    st, size, ruling = contract_fixture.scope_of(r, E)
    contract_fixture.write(r, contract_fixture.files("0", st, size, ruling))
    contract_fixture.commit(r, "contract files 0")
    contract_fixture.critic(E, r, "0")
    E.review_until_fresh(r, "0", contract=False)
    ctx = adopt_policies(r)
    record(G, "ADOPT refuses policies.yaml in phase 0: APPROVE 0 adopts it", "NOT recorded" in ctx and
           "APPROVE 0" in ctx, ctx[-300:])
    E.write(r, ".sdlc-proposals/config/policies.yaml", POL)
    E.review_until_fresh(r, "0", contract=False)
    ctx = E.prompt(r, "APPROVE 0 %s" % E.fresh())
    _b, pl = E.payload(r, len(E.ledger(r)))
    record(G, "APPROVE 0 adopts the proposed policies and the reply names them",
           "recorded" in ctx and "fix-all on, no-skipping on" in ctx and pl.get("policies", {}).get("fix_all") is True
           and os.path.exists(policy.path(r)) and policy.current(r)["fix_all"], ctx[-400:])
    with open(policy.path(r), "a") as f:
        f.write("# edited\n")
    record(G, "an edit to the adopted policies.yaml is an integrity failure",
           any("policies.yaml differs" in x for x in st_of(r)[1]), st_of(r)[1])
    with open(policy.path(r)) as f:
        txt = f.read()
    with open(policy.path(r), "w") as f:
        f.write(txt.replace("# edited\n", ""))
    # ADOPT changes it later; phase 4 with a proposal does not close by itself
    s = product("pa4", autonomy=True)
    approve_until(s, "pa4fx", "3")
    ctx = adopt_policies(s, "fix_all: on\n")
    record(G, "after phase 0 or 4, ADOPT changes the policies", "recorded" in ctx and policy.current(s)["fix_all"],
           ctx[-300:])
    t = product("pa4b", autonomy=True)
    approve_until(t, "pa4bfx", "4")
    E.write(t, ".sdlc-proposals/config/policies.yaml", POL)
    reasons, _x = auto.clean(t, st_of(t)[0], "4")
    record(G, "phase 4 with a policy proposal does not close by itself (it awaits APPROVE 4)",
           any("policies.yaml" in x for x in reasons), reasons)


def fixtures_yaml(text):
    from gate.v1 import hlib
    return hlib.parse_yaml(text)


# ------------------------------------------------------------------ fix-all
def critic_major(p, label, topic_prefix):
    st, size, ruling = contract_fixture.scope_of(p, E)
    contract_fixture.write(p, contract_fixture.files(label, st, size, ruling))
    contract_fixture.commit(p, "contract files %s" % label)
    rel = "sdlc/%s/COVERAGE.md" % label
    lines = open(os.path.join(p, rel)).read().splitlines()
    n = next(i for i, ln in enumerate(lines, 1) if ln.startswith("- %s" % topic_prefix))
    tid = lines[n - 1][2:].split(":", 1)[0]
    contract_fixture.critic(E, p, label, findings=[{"id": "C1", "topic": tid, "severity": "MAJOR",
                                                    "quote": lines[n - 1][2:50], "citation": "%s:%d" % (rel, n),
                                                    "fix": "cover %s" % tid}])
    E.review_until_fresh(p, label, contract=False)
    _ev, run, _sch = verify.current_critic(p, st_of(p)[0], label)
    return (run or {}).get("map", {}).get("C1")


def test_fixall():
    G = "fixall"
    for on in (True, False):
        p = product("fa%d" % on)
        approve_until(p, "fa%dfx" % on, "1")
        if on:
            adopt_policies(p, "fix_all: on\n")
        gid = critic_major(p, "1", "R")
        ctx = E.prompt(p, "WAIVE gap-critic.%s reason=accepted for now %s" % (gid, E.fresh()))
        if on:
            record(G, "fix-all: WAIVE of a MAJOR is refused", "NOT recorded" in ctx and "fix-all" in ctx, ctx[-300:])
            E.write(p, ".sdlc-proposals/waivers.yaml", "waivers:\n  - id: gap-critic.%s\n    reason: later\n" % gid)
            ctx = E.prompt(p, "APPROVE 1 WITH-WAIVERS %s" % E.fresh())
            record(G, "fix-all: APPROVE WITH-WAIVERS covering a MAJOR is refused",
                   "NOT recorded" in ctx and "fix-all" in ctx, ctx[-300:])
            os.unlink(os.path.join(p, ".sdlc-proposals", "waivers.yaml"))
            ctx = E.prompt(p, "WAIVE CARRY-0-1 reason=later %s" % E.fresh())
            record(G, "fix-all: WAIVE of a carry (it counts as a MAJOR) is refused", "NOT recorded" in ctx and
                   "fix-all" in ctx, ctx[-300:])
        else:
            record(G, "control: without the policy, WAIVE of a MAJOR is recorded", " recorded (ledger seq" in ctx,
                   ctx[-300:])


# ------------------------------------------------------------------ no-skipping and close
def test_noskip_and_close():
    G = "noskip"
    p = product("ns")
    approve_until(p, "nsfx", "1")
    adopt_policies(p, "no_skipping: on\n")
    broken_research(p)
    rv = E.review_until_fresh(p, "1")
    ctx = E.prompt(p, "PROCEED-PAST 1 the check is broken %s" % E.fresh())
    record(G, "no-skipping: PROCEED-PAST past a check no DECIDE ruled broken is refused",
           "NOT recorded" in ctx and "no-skipping" in ctx and "check-handoff-1" in ctx, (ctx[-400:], rv[-300:]))
    item(p, "hand", kind="broken-check", check="check-handoff-1",
         what="check-handoff-1 fails on a research note that is complete (sdlc/01-research.md:3)",
         choice="not passed: no PROCEED-PAST until the operator answers", blocks="phase 1",
         options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                  {"key": "broken", "effect": "proceed-past", "text": "the check is broken; pass it"}],
         recommendation="broken", why="the check fails whatever the note says")
    ingest(p)
    ctx = decide(p, "D-1 broken")
    record(G, "DECIDE rules the check broken", " recorded (ledger seq" in ctx and "D-1 broken (proceed-past)" in ctx,
           ctx[-300:])
    E.review_until_fresh(p, "1", contract=False)
    ctx = E.prompt(p, "PROCEED-PAST 1 the check is broken %s" % E.fresh())
    record(G, "... then PROCEED-PAST is recorded", " recorded (ledger seq" in ctx, ctx[-300:])
    q = product("ns9")
    approve_until(q, "ns9fx", "9")
    adopt_policies(q, "no_skipping: on\n")
    from gate import opcmd
    record(G, "no-skipping: phase 9 never passes by PROCEED-PAST", "security never passes phase 9" in (
        opcmd._no_skipping(q, st_of(q)[0], "9", ["check-trivy-9"]) or ""))
    # close: the same in a product with autonomy, without the operator's PROCEED-PAST
    G = "close"
    r = product("cl", autonomy=True)
    approve_until(r, "clfx", "1")
    broken_research(r)
    E.review_until_fresh(r, "1")
    item(r, "hand", kind="broken-check", check="check-handoff-1", what="check-handoff-1 is broken (x:1)",
         choice="not passed", blocks="phase 1",
         options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                  {"key": "broken", "effect": "proceed-past", "text": "pass it"}], recommendation="broken", why="w")
    ingest(r)
    rv = E.prompt(r, "REVIEW 1")
    record(G, "an open broken-check item of the phase keeps it open, and REVIEW lists the item",
           phase_status(r, "1") == "draft" and "Open inbox items of phase 1: D-1 broken-check" in rv, rv[-600:])
    decide(r, "D-1 broken")
    E.stop(r)
    ok = wait_for(lambda: phase_status(r, "1") == "AUTO-CLOSED")
    pl = (auto.read(r)[-1] if auto.read(r) else {}).get("payload") or {}
    record(G, "once DECIDE rules its only failing check broken, the phase closes by itself and says why",
           ok and pl.get("checks_passed_by_decision") == [{"validator": "check-handoff-1", "decision": "D-1"}],
           (phase_status(r, "1"), pl.get("checks_passed_by_decision"), E.prompt(r, "REVIEW 1")[-500:]))


# ------------------------------------------------------------------ inbox
def test_inbox():
    G = "inbox"
    p = product("ib")
    approve_until(p, "ibfx", "1")
    item(p, "a")
    item(p, "b", what="a second question (sdlc/00-brd.md:4)")
    E.write(p, ".sdlc-proposals/inbox/bad.yaml", "phase: \"1\"\nkind: wish\n")
    ingest(p)
    items = inbox.read(p)
    md = os.path.join(p, ".sdlc", "DECISIONS-PENDING.md")
    record(G, "the gate takes in the proposals as D-1 and D-2, removes them and renders the pending file",
           [i["id"] for i in items] == ["D-1", "D-2"] and not os.path.exists(os.path.join(
               p, ".sdlc-proposals", "inbox", "a.yaml")) and os.path.exists(md) and "## D-2" in open(md).read(),
           ([i.get("id") for i in items], os.listdir(os.path.join(p, ".sdlc-proposals", "inbox"))))
    rv = E.prompt(p, "REVIEW 1")
    record(G, "a bad proposal stays where it is, and REVIEW says why",
           os.path.exists(os.path.join(p, ".sdlc-proposals", "inbox", "bad.yaml")) and "bad.yaml" in rv and
           "kind 'wish'" in rv, rv[-500:])
    os.unlink(os.path.join(p, ".sdlc-proposals", "inbox", "bad.yaml"))
    s = E.prompt(p, "STATUS")
    record(G, "STATUS shows the open items and the age of the oldest", "Decision inbox: 2 open item(s); the oldest, "
                                                                       "D-1 (phase 1), is 0 day(s) old" in s, s[-400:])
    for tool, inp in (("Write", {"file_path": os.path.join(p, ".sdlc", "inbox.jsonl"), "content": "{}\n"}),
                      ("Edit", {"file_path": md, "old_string": "D-1", "new_string": "D-9"}),
                      ("Bash", {"command": "echo x >> .sdlc/decisions.md"})):
        d, why = E.pretool(p, tool, inp)
        record(G, "the agent cannot write the inbox or its renders (%s)" % tool, d == "deny", (d, why[:200]))
    ctx = decide(p, "D-1 wide")
    record(G, "DECIDE recorded, with the inbox's length and head in the line",
           " recorded (ledger seq" in ctx and E.payload(p, len(E.ledger(p)))[1].get("inbox", {}).get("count") == 2,
           ctx[-300:])
    item(p, "c", what="a third question (sdlc/00-brd.md:5)")
    ingest(p)
    record(G, "IDs are never reused: the next item is D-3", [i["id"] for i in inbox.read(p)] == ["D-1", "D-2", "D-3"],
           [i["id"] for i in inbox.read(p)])
    reg = open(os.path.join(p, ".sdlc", "decisions.md")).read()
    record(G, "the registry lists the answered item with its answer and ledger seq",
           "## D-1" in reg and "**Answer:** `wide` (wider-reading), DECIDE at ledger seq" in reg, reg[-400:])
    lines = open(inbox.log_path(p)).read().splitlines(True)
    with open(inbox.log_path(p), "w") as f:
        f.writelines(lines[:1])
    record(G, "an item removed after an operator line recorded it is an integrity failure",
           any("items were removed" in x for x in st_of(p)[1]), st_of(p)[1])
    with open(inbox.log_path(p), "w") as f:
        f.writelines(lines)
    lines2 = [lines[0], lines[1].replace("second question", "changed question"), lines[2]]
    with open(inbox.log_path(p), "w") as f:
        f.writelines(lines2)
    record(G, "a changed item is an integrity failure (its hash)", any("hash does not match" in x
                                                                        for x in st_of(p)[1]), st_of(p)[1])
    with open(inbox.log_path(p), "w") as f:
        f.writelines(lines)
    record(G, "control: restored, integrity is OK", not st_of(p)[1], st_of(p)[1])


# ------------------------------------------------------------------ decide
def test_decide():
    G = "decide"
    from gate import opcmd
    for msg, want in (("DECIDE 123456", "MALFORMED"), ("DECIDE 123456\nD-1 narrow\nplease", "MALFORMED"),
                      ("DECIDE 123456\nD-1 Narrow", "DECIDE"), ("see: DECIDE 123456\nD-1 narrow", None),
                      ("DECIDE 123456\nD-1 narrow\n  D-12 wide ", "DECIDE")):
        record(G, "parse %r -> %s" % (msg, want), opcmd.parse(msg)[0] == want, opcmd.parse(msg))
    p = product("dc")
    approve_until(p, "dcfx", "1")
    item(p, "a")
    item(p, "b")
    item(p, "c", kind="finding", finding="SF-3", severity="high", security=True, what="SF-3 (src/x.ts:1)",
         options=[{"key": "fix", "effect": "strict", "text": "keep open"},
                  {"key": "waive", "effect": "waive", "text": "waive it"}], recommendation="fix", why="w")
    item(p, "d", kind="finding", finding="gap-critic.GC-1-1", severity="MAJOR", what="a MAJOR (sdlc/1/x.md:1)",
         options=[{"key": "fix", "effect": "strict", "text": "keep open"},
                  {"key": "waive", "effect": "waive", "text": "waive it"}], recommendation="fix", why="w")
    ingest(p)
    adopt_policies(p, "fix_all: on\n")  # 0.9.10: after the items, since fix-all now refuses a MAJOR offered for waiver
    n0 = len(E.ledger(p))
    for lines, want, name in ((["D-9 narrow"], "D-9 is not an item", "an unknown item"),
                              (["D-1 maybe"], "has no option 'maybe'", "an unknown option"),
                              (["D-1 narrow", "D-1 wide"], "named twice", "an item named twice"),
                              (["D-3 waive"], "no command can waive", "waiving a confirmed high security finding"),
                              (["D-4 waive"], "fix-all", "waiving a MAJOR under fix-all")):
        ctx = decide(p, *lines)
        record(G, "DECIDE refused: %s" % name, "NOT recorded" in ctx and want in ctx and len(E.ledger(p)) == n0,
               ctx[-300:])
    code = E.fresh()
    ctx = decide(p, "D-1 wide", code=code)
    record(G, "a partial answer is recorded; the action names the answers", " recorded (ledger seq" in ctx and
           E.ledger(p) and "DECIDE D-1=wide" in json.loads(E.ledger(p)[-1]["body"])["action"], ctx[-300:])
    st, _pr = st_of(p)
    record(G, "unnamed items stay open", [i["id"] for i in inbox.open_items(p, st)] == ["D-2", "D-3", "D-4"],
           [i["id"] for i in inbox.open_items(p, st)])
    ctx = decide(p, "D-2 wide", code=code)
    record(G, "a replayed code is refused", "NOT recorded" in ctx and len(E.ledger(p)) == n0 + 1, ctx[-300:])
    ctx = decide(p, "D-1 narrow")
    record(G, "an item already answered is refused", "NOT recorded" in ctx and "already answered" in ctx, ctx[-300:])
    # a MINOR can be waived by DECIDE, and the waiver is in the state
    q = product("dcm")
    approve_until(q, "dcmfx", "1")
    gid = critic_major(q, "1", "R")
    item(q, "m", kind="finding", finding="gap-critic.%s" % gid, severity="MAJOR", what="a MAJOR (x:1)",
         options=[{"key": "fix", "effect": "strict", "text": "keep open"},
                  {"key": "waive", "effect": "waive", "text": "waive it"}], recommendation="waive", why="w")
    ingest(q)
    ctx = decide(q, "D-1 waive")
    st, _pr = st_of(q)
    record(G, "without fix-all, a DECIDE waive of a MAJOR records the waiver, marked as decided",
           " recorded (ledger seq" in ctx and any(w["id"] == "gap-critic.%s" % gid for w in st["waivers"]) and
           (st["_waiver_payload"].get("gap-critic.%s" % gid) or {}).get("decided") == "D-1", ctx[-300:])


# ------------------------------------------------------------------ route
def test_route():
    G = "route"
    p = product("rt")
    approve_until(p, "rtfx", "5")
    for i in range(4):
        # 0.10 (item 1): a MINOR is carried by the gate, never filed; the relaxation rules are shown on a MAJOR
        item(p, "a%d" % i, phase="3", kind="finding", finding="gap-critic.GC-3-1", severity="MAJOR",
             what="a MAJOR in the HLD (sdlc/03-hld.md:%d)" % (i + 1),
             options=[{"key": "keep", "effect": "strict", "text": "keep"},
                      {"key": "wider", "effect": "wider-reading", "text": "read it wider"}], recommendation="keep",
             why="w")
    item(p, "b", phase="2", what="a PRD question (sdlc/02-prd.md:1)")
    item(p, "c", phase="5", what="an LLD question (sdlc/05-lld.md:1)")
    ingest(p)
    ctx = decide(p, "D-6 wide")
    record(G, "a relaxation in the open phase applies directly (no reopen)",
           " recorded (ledger seq" in ctx and st_of(p)[0]["current_phase"] == "5" and
           not E.payload(p, len(E.ledger(p)))[1].get("reopen"), ctx[-300:])
    ctx = decide(p, "D-5 wide")
    record(G, "a relaxation in a closed mandatory gate (phase 2) is refused until REOPEN",
           "NOT recorded" in ctx and "REOPEN 2" in ctx, ctx[-300:])
    for i in range(3):
        ctx = decide(p, "D-%d wider" % (i + 1))
        st, _pr = st_of(p)
        ok = " recorded (ledger seq" in ctx and st["current_phase"] == "3" and "AUTO-REOPEN" in ctx and \
            "gap-critic.GC-3-1 %d of 3" % (i + 1) in ctx
        record(G, "a relaxation in closed phase 3 reopens it (AUTO-REOPEN), cycle %d of 3" % (i + 1), ok,
               (ctx[-300:], st["current_phase"]))
        approve_until_from(p, "rtfx", "3", "5")
    ctx = decide(p, "D-4 wider")
    record(G, "a fourth cycle for the same issue is refused (R6): the agent escalates",
           "NOT recorded" in ctx and "R6" in ctx, ctx[-300:])


def approve_until_from(p, pid, first, target):
    labels = pathmap.LABELS
    for label in labels[labels.index(first):labels.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


# ------------------------------------------------------------------ stop
def test_stop():
    G = "stop"
    p = product("sp")
    approve_until(p, "spfx", "1")
    item(p, "a")
    ingest(p)
    s = E.prompt(p, "STATUS")
    record(G, "an item that blocks nothing does not stop the run", "Stop:" not in s, s[-300:])
    item(p, "b", blocks="phase 1", recommendation="wide", why="the operator asked for it once")
    ingest(p)
    s = E.prompt(p, "STATUS")
    record(G, "an item that blocks the current phase stops the run, with the DECIDE line that unblocks it",
           "Stop: every remaining path depends on the operator" in s and "DECIDE <code> / D-2 wide" in s, s[-500:])
    decide(p, "D-2 wide")
    s = E.prompt(p, "STATUS")
    record(G, "answered, the run goes on", "Stop:" not in s, s[-300:])


# ------------------------------------------------------------------ accept
def test_accept():
    G = "accept"
    p = product("ac")
    unf = [{"cve": "CVE-2026-1", "package": "libz", "digest": "sha256:" + "a" * 64, "installed": "1"}]
    ev, why = auto.policy_evidence(p, unf)
    record(G, "POLICY-ACCEPT needs the evidence file", ev is None and "not committed" in why, why)
    E.write(p, "src/a.ts", "export const a = 1;\n")
    E.write(p, "tests/a.test.ts", "it('a', () => { expect(1).toBe(1); });\n")
    E.write(p, "sdlc/9/RISK-ACCEPTANCE.yaml", "accept:\n  - cve: CVE-2026-1\n    package: libz\n    unreachable: "
                                             "src/a.ts:1\n    guard: tests/a.test.ts:9\n")
    E.commit(p, "evidence")
    ev, why = auto.policy_evidence(p, unf)
    record(G, "a guard cited past the end of its file is refused", ev is None and "guard" in (why or ""), why)
    E.write(p, "sdlc/9/RISK-ACCEPTANCE.yaml", "accept:\n  - cve: CVE-2026-1\n    package: libz\n    unreachable: "
                                             "src/a.ts:1\n    guard: tests/a.test.ts:1\n")
    E.commit(p, "evidence")
    ev, why = auto.policy_evidence(p, unf)
    record(G, "each finding unreachable and guarded, path:line at HEAD: accepted evidence", ev and not why, why)
    record(G, "without the risk appetite the gate accepts nothing", auto.policy_accept(p) is None)
    # check-trivy reads an acceptance the gate wrote to its journal
    import check_scanners
    q = product("ac9")
    approve_until(q, "ac9fx", "9")
    with auto._locked(q):
        auto._append(q, "POLICY-ACCEPT 9", {"phase": "9", "source_commit": head(q), "unfixed_accepted": {
            "sha256": "x", "findings": unf}})
    from gate import validation
    keys, seq = check_scanners.approved_unfixed(q)
    record(G, "check-trivy reads the POLICY-ACCEPT 9 in the journal as an acceptance",
           validation.unfixed_key(unf[0]) in keys and seq == "pending", (keys, seq))
    record(G, "... and the state shows it", (st_of(q)[0].get("_policy_accepts") or [{}])[0].get("unfixed") == 1,
           st_of(q)[0].get("_policy_accepts"))
    r = product("ac5")
    approve_until(r, "ac5fx", "5")
    item(r, "k", phase="5", kind="risk", risk="unfixed-image", what="an unfixed CVE (Dockerfile:1)",
         options=[{"key": "keep", "effect": "strict", "text": "do not accept"},
                  {"key": "accept", "effect": "accept-risk", "text": "accept"}], recommendation="keep", why="w")
    ingest(r)
    ctx = decide(r, "D-1 accept")
    record(G, "DECIDE accept-risk outside phase 9 is refused", "NOT recorded" in ctx and "phase 9" in ctx, ctx[-300:])


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.0 to 0.9.1 update section with this suite",
           "## Updating from 0.9.0 to 0.9.1" in inst and "tests/rel091/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.1-report.md")))
    readme = open(os.path.join(REPO, "README.md")).read()
    record(G, "the README lists the suite and DECIDE in the command table", "rel091" in readme and
           "| `DECIDE <code>, then one line per item: D-<n> <option>` |" in readme)
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.1 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 1), v)
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/opcmd.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.9.0): DECIDE was not a command", "DECIDE_RX" not in old)


def main():
    try:
        test_policy()
        test_fixall()
        test_noskip_and_close()
        test_inbox()
        test_decide()
        test_route()
        test_stop()
        test_accept()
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
