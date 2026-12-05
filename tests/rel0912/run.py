#!/usr/bin/python3
"""0.9.12 suite: round 0.9 row 10, release 2 of 4: a hotfix pauses the active feature (ruling of 2026-12-05,
docs/ROUND-0.9-PLAN.md section 5 item 7) and the operate phase (Amendment 4 section 3).

    /usr/bin/python3 tests/rel0912/run.py

  pause    HOTFIX during a feature: refused on a dirty tree; recorded with the paused feature, started from the last
           release on branch hotfix/<id> with the gate state kept; FEATURE and a second HOTFIX refused; the hotfix's
           range may not hold the paused feature's work; APPROVE 11 of the hotfix resumes the feature on its branch
           and merges the hotfix; the follow-up is approved as APPROVE 12 HF-<id> while the feature runs; a merge
           that conflicts leaves the feature owing it, and no phase of the feature closes (APPROVE, COLLAPSE, the
           gate's AUTO-CLOSE) until HEAD holds the hotfix's commit or its change.
  operate  phase 13: opens after the release, OP1 to OP10's documents and checks, overdue items in STATUS, an
           open SEV1 blocks FEATURE.
  docs     the report, INSTALL, README, the guide, the plan row, the version, run-all.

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

E = fixtures.Env("r912").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, hotfix, pathmap, state, validation  # noqa: E402

RESULTS = []
T0 = time.time()
PRD = "# PRD\n\n### US-001 Notes\n\n- **AC-1:** When the visitor submits a note, the system shall store it.\n"
BRIEF = ("# Hotfix h1\n\n- **Symptom:** notes vanish\n- **Severity:** SEV2\n- **Blast radius:** all users\n"
         "- **Requirement:** AC-1\n- **Reproduction:** add a note, reload\n- **Failing test:**\n"
         "  - tests/notes.test.ts\n")
FOLLOW = ("- **Root cause:** a reset\n- **Why missed:** no reload test\n- **Product documents:** none: AC-1 already "
          "says it\n- **Regression test:**\n  - tests/notes.test.ts\n")


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def branch(p):
    return git(p, "rev-parse", "--abbrev-ref", "HEAD")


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


def fresh(p, label, scope=None):
    """A passing validator result for the current commit, as the gate's worker writes it (fixtures only)."""
    st = st_of(p)[0]
    if scope:
        st = state.view(st, scope)
    k = validation.key(p, st, label)
    os.makedirs(validation.cache_dir(p), exist_ok=True)
    with open(validation.cache_file(p, validation.slot(label, st)), "w") as f:
        json.dump({"key": k, "phase": label, "verdict": "pass", "results": [], "finished_at": "now"}, f)


def released(name):
    p = E.repo(name, docs=("00-brd.md",))
    E.write(p, "sdlc/02-prd.md", PRD)
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "documents")
    E.init(p, name + "fx")  # greenfield: documents only at INIT
    E.write(p, "package.json", json.dumps({"name": name, "dependencies": {"a": "1.0.0"}}, indent=1) + "\n")
    E.write(p, "src/notes.ts", "export const notes = [];\n// a\n// b\n// c\nexport const limit = 10;\n")
    E.commit(p, "product")
    approve(p, name + "fx", pathmap.LABELS)
    return p


def short(s, n=300):
    return " ".join(str(s).split())[:n]


def recorded(ctx):
    return "recorded" in ctx and "NOT recorded" not in ctx


def run_check(p, label, scope=None):
    os.environ["MOADIX_PRODUCT_ROOT"] = p
    os.environ["MOADIX_FEATURE"] = scope or ""
    m = importlib.import_module("check_hotfix")
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = m.main(["--phase", label])
    os.environ.pop("MOADIX_FEATURE", None)
    return rc, buf.getvalue()


def feature_running(name):
    p = released(name)
    pid = name + "fx"
    rel = head(p)
    ctx = E.prompt(p, "FEATURE F1 %s" % E.fresh())
    assert recorded(ctx), ctx
    E.write(p, "sdlc/features/F1/00-brd.md", "# F1\n\n- **Size:** M\n")
    E.write(p, "src/notes.ts", "export const notes = [];\n// a\n// b\n// c\nexport const limit = 20;\n")  # the feature's own work
    E.commit(p, "F1 work")
    approve(p, pid, ["0"], "F1")
    E.commit(p, "F1 state")
    return p, pid, rel


def hotfix_through_release(p, pid, fix_text):
    """The hotfix's work on its branch, HF approved (stub), 11 approved through the real command."""
    E.write(p, "sdlc/hotfixes/h1/HF-brief.md", BRIEF)
    E.write(p, "tests/notes.test.ts", "test\n")
    E.write(p, "src/notes.ts", fix_text)
    E.commit(p, "hotfix h1")
    approve(p, pid, ["HF"], "HF-h1")
    E.write(p, "sdlc/hotfixes/h1/11-release.md", "- **Version:** 1.0.1\n- **Deployed:** %s\n- **Rollback:** redeploy "
                                                  "1.0.0\n" % head(p)[:12])
    E.commit(p, "release record")
    fresh(p, "11")
    return E.prompt(p, "APPROVE 11 %s" % E.fresh())


# ------------------------------------------------------------------ pause
def test_pause():
    G = "pause"
    p, pid, rel = feature_running("pa")
    fbranch, fhead = branch(p), head(p)
    E.write(p, "src/scratch.ts", "x\n")
    ctx = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    record(G, "HOTFIX during a feature on a dirty tree is refused (commit the feature's work first)",
           "NOT recorded" in ctx and "uncommitted" in ctx, short(ctx))
    os.unlink(os.path.join(p, "src/scratch.ts"))
    n0 = len(E.ledger(p))
    ctx = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    _b, pl = E.payload(p, n0 + 1)
    st, probs = st_of(p)
    f1 = next((x for x in st.get("features") or [] if x["id"] == "F1"), {})
    record(G, "HOTFIX during feature F1 is recorded and pauses it (allowed since 0.9.12)",
           recorded(ctx) and not probs and st["feature"] == "HF-h1" and f1.get("status") == "paused" and
           (pl.get("paused") or {}).get("feature") == "F1" and (pl.get("paused") or {}).get("head") == fhead and
           (pl.get("paused") or {}).get("branch") == fbranch, (short(ctx), probs, f1, pl.get("paused")))
    record(G, "the hotfix starts from the last release: its start commit is the release's, on branch hotfix/h1",
           pl.get("source_commit") == rel and st["scope_base"] == rel and head(p) == rel and branch(p) == "hotfix/h1",
           (pl.get("source_commit"), rel, head(p), branch(p)))
    with open(os.path.join(p, "src/notes.ts")) as f:
        tree_text = f.read()
    record(G, "the work tree is the release's (the paused feature's change is not in it)", "limit = 10" in tree_text,
           tree_text)
    record(G, "the gate state is kept across the switch (ledger intact, integrity clean, nothing dirty outside "
              ".sdlc)", not probs and len(E.ledger(p)) == n0 + 1 and not git(p, "status", "--porcelain", "--", ".",
                                                                              ":!.sdlc", ":!.sdlc-proposals"),
           (probs, git(p, "status", "--porcelain")))
    record(G, "the reply names the paused feature and the branch", "F1" in ctx and "paused" in ctx and
           "hotfix/h1" in ctx, short(ctx, 800))
    for cmd, want in (("FEATURE F9", "hotfix h1 is active"), ("HOTFIX h2", "hotfix h1 is active")):
        c = E.prompt(p, "%s %s" % (cmd, E.fresh()))
        record(G, "%s while the hotfix runs is refused" % cmd, "NOT recorded" in c and want in c, short(c))
    sctx = E.prompt(p, "STATUS")
    record(G, "STATUS says feature F1 is paused by hotfix h1", "F1 is paused" in sctx, short(sctx, 1200))
    # the hotfix's range may not hold the paused feature's work
    E.write(p, "sdlc/hotfixes/h1/HF-brief.md", BRIEF)
    E.commit(p, "brief")
    base = head(p)
    # the feature's commits in the hotfix's history (-s ours: no content, the ancestry is what counts)
    git(p, "-c", "user.email=f@x.invalid", "-c", "user.name=f", "merge", "-q", "-s", "ours", "--no-edit", fhead)
    m = importlib.import_module("check_hotfix")
    errs, notes = [], []
    m.check_limits(p, st_of(p)[0], errs, notes)
    record(G, "HF3: a hotfix range that holds the paused feature's commits fails",
           any("paused feature F1" in e for e in errs), errs)
    git(p, "reset", "-q", "--hard", base)  # the fixture's own undo (no ledger line was written since base)
    ctx = hotfix_through_release(p, pid, "export const notes = [0];\n// a\n// b\n// c\nexport const limit = 10;\n")
    st, probs = st_of(p)
    hf = next((x for x in st.get("features") or [] if x["id"] == "HF-h1"), {})
    record(G, "APPROVE 11 of the hotfix resumes feature F1 at its phase, on its branch; the hotfix awaits its "
              "follow-up", recorded(ctx) and not probs and st["feature"] == "F1" and st["current_phase"] == "1" and
           branch(p) == fbranch and hf.get("status") == "follow-up" and "HF-h1" in st.get("_follow_ups", []),
           (short(ctx, 900), probs, st["feature"], st["current_phase"], branch(p), hf))
    hcommit = git(p, "rev-parse", "hotfix/h1")
    record(G, "the gate merged hotfix/h1 into the feature's branch (HEAD contains the release commit; the feature's "
              "work is kept)", git(p, "merge-base", "--is-ancestor", hcommit, "HEAD") == "" and
           subprocess.run([fixtures.GIT, "-C", p, "merge-base", "--is-ancestor", hcommit, "HEAD"]).returncode == 0 and
           "limit = 20" in open(os.path.join(p, "src/notes.ts")).read() and "notes = [0]" in
           open(os.path.join(p, "src/notes.ts")).read() and "merged" in ctx, (short(ctx, 900),))
    record(G, "after the merge nothing is owed and the state is clean", not hotfix.owed(p, st) and not probs and
           not git(p, "status", "--porcelain", "--", ".", ":!.sdlc", ":!.sdlc-proposals"), hotfix.owed(p, st))
    # the follow-up, while the feature runs
    d, reason = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc/hotfixes/h1/12-follow-up.md"),
                                       "content": "x"})
    d2, reason2 = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc/hotfixes/h1/HF-brief.md"),
                                         "content": "x"})
    record(G, "the follow-up document is writable while the feature runs; the hotfix's other documents are not",
           d == "none" and d2 == "deny", (d, reason, d2, reason2))
    E.write(p, "sdlc/hotfixes/h1/12-follow-up.md", FOLLOW)
    E.commit(p, "follow-up")
    rc, out = run_check(p, "12", "HF-h1")
    record(G, "check-hotfix 12 runs on the hotfix's scope while the feature is active", rc == 0, out)
    sctx = E.prompt(p, "STATUS")
    record(G, "STATUS shows the hotfix's follow-up due while the feature runs",
           "h1: follow-up (HF8, phase 12) due within 7 days" in sctx and "APPROVE 12 HF-h1" in sctx, short(sctx, 1500))
    c = E.prompt(p, "APPROVE 12 HF-h9 %s" % E.fresh())
    record(G, "APPROVE 12 HF-<id> of a hotfix not awaiting its follow-up is refused", "NOT recorded" in c and
           "not awaiting its follow-up" in c, short(c))
    c = E.prompt(p, "REVIEW 12 HF-h1")
    record(G, "REVIEW 12 HF-h1 reviews the hotfix's follow-up", "REVIEW 12" in c and "HF-h1" in c, short(c, 600))
    fresh(p, "12", "HF-h1")
    n0 = len(E.ledger(p))
    c = E.prompt(p, "APPROVE 12 HF-h1 %s" % E.fresh())
    _b, pl = E.payload(p, n0 + 1)
    st, probs = st_of(p)
    hf = next((x for x in st.get("features") or [] if x["id"] == "HF-h1"), {})
    record(G, "APPROVE 12 HF-h1 ends the hotfix; feature F1 stays active at its phase",
           recorded(c) and pl.get("feature") == "HF-h1" and hf.get("status") == "done" and st["feature"] == "F1" and
           st["current_phase"] == "1" and not probs, (short(c, 600), hf, st["feature"], probs))
    return p, pid


def test_conflict():
    G = "pause"
    p, pid, rel = feature_running("pb")
    fbranch = branch(p)
    ctx = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    assert recorded(ctx), ctx
    # the hotfix changes the line the feature changed: the gate's merge conflicts
    ctx = hotfix_through_release(p, pid, "export const notes = [];\n// a\n// b\n// c\nexport const limit = 11;\n")
    st, probs = st_of(p)
    record(G, "a hotfix merge that conflicts is aborted: the feature resumes on its own branch, unmerged, and the "
              "reply names the files", recorded(ctx) and st["feature"] == "F1" and branch(p) == fbranch and
           "conflict" in ctx and "src/notes.ts" in ctx and not probs and
           not git(p, "status", "--porcelain", "--", ".", ":!.sdlc", ":!.sdlc-proposals"),
           (short(ctx, 900), probs, git(p, "status", "--porcelain")))
    ow = hotfix.owed(p, st)
    record(G, "the feature owes the hotfix's merge", [o["hotfix"] for o in ow] == ["HF-h1"], ow)
    E.write(p, "sdlc/features/F1/01-research.md", "# research\n")
    E.commit(p, "phase 1")
    fresh(p, "1")
    c = E.prompt(p, "APPROVE 1 %s" % E.fresh())
    record(G, "APPROVE of the feature's next phase is refused until the hotfix is merged",
           "NOT recorded" in c and "hotfix h1" in c and "merge" in c, short(c, 600))
    c = E.prompt(p, "COLLAPSE 1 %s" % E.fresh())
    record(G, "COLLAPSE is refused the same way", "NOT recorded" in c and "hotfix h1" in c, short(c, 600))
    reasons = [hotfix.owed_reason(p, st_of(p)[0])]
    record(G, "the gate's own AUTO-CLOSE is held by the same reason", reasons[0] and "hotfix h1" in reasons[0],
           reasons)
    rc = subprocess.run(["/usr/bin/grep", "-c", "owed_reason", os.path.join(E.home, "gate", "auto.py")],
                        capture_output=True, text=True).stdout.strip()
    record(G, "auto.advance checks it before a close or a collapse", rc not in ("", "0"), rc)
    # the agent ports the hotfix's change by hand (its lines in the feature's file, and its test)
    E.write(p, "src/notes.ts", "export const notes = [];\n// a\n// b\n// c\nexport const limit = 11;\n")
    E.write(p, "tests/notes.test.ts", "test\n")
    E.commit(p, "port hotfix h1")
    st = st_of(p)[0]
    record(G, "a hand port of the hotfix's change settles it (its patch is in HEAD)", not hotfix.owed(p, st),
           hotfix.owed(p, st))
    fresh(p, "1")
    c = E.prompt(p, "APPROVE 1 %s" % E.fresh())
    record(G, "then the feature's phase closes", recorded(c), short(c, 600))


# ------------------------------------------------------------------ operate
OPERATE = """# Operate (phase 13)

## OP1 SLOs
- **SLO-1:** sign-in succeeds | **Target:** 99.5% over 30 days | **Alert:** below 99% over 1 hour

## OP2 Synthetic checks
- **Journey:** sign in | **Check:** GET /login every 5 minutes
- **Journey:** add a note | **Check:** POST /notes every 15 minutes
- **Journey:** list notes | **Check:** GET /notes every 15 minutes

## OP3 Error tracking
- **Error tracking:** Sentry (project notes-web)
- **Deliberate error test:** {today} - docs/ops/deliberate-error.md

## OP6 Restore drill
- **Restore drill cadence:** 30 days
- **Last restore drill:** {today} - docs/ops/restore-drill.md

## OP8 Cost review
- **Cost review cadence:** 30 days
- **Last cost review:** {today} - within R7's launch figure

## OP9 Feedback
{feedback}
## OP10 Tool pins and Claude Code
- **Tool-pin review cadence:** 30 days
- **Last tool-pin review:** {today} - pins current; Claude Code 2.1.0
"""


def op_doc(today, feedback="- **FB-1:** export notes | **Closed:** rejected: out of scope for v1\n"):
    return OPERATE.format(today=today, feedback=feedback)


def day(t):
    return time.strftime("%Y-%m-%d", time.gmtime(t))


def op_items(p, now=None):
    from gate import operate
    return operate.review(p, st_of(p)[0], now)


def has(items, op, text=""):
    return any(i["op"] == op and text in i["text"] for i in items)


def test_operate():
    G = "operate"
    from gate import operate
    p0 = E.repo("op0", docs=("00-brd.md",))
    E.init(p0, "op0fx")
    d, reason = E.pretool(p0, "Write", {"file_path": os.path.join(p0, "sdlc/operate/13-operate.md"), "content": "x"})
    record(G, "before the first release phase 13 is closed: its record is not writable",
           d == "deny" and "after the release" in reason and not operate.is_open(st_of(p0)[0]), (d, reason))
    p = released("opa")
    pid = "opafx"
    d, reason = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc/operate/13-operate.md"), "content": "x"})
    record(G, "after the release phase 13 is open and its record writable", d == "none" and
           operate.is_open(st_of(p)[0]), (d, reason))
    items = op_items(p)
    record(G, "with no record, STATUS's operate items say so", has(items, "OP1", "no operate record"), items)
    now = time.time()
    E.write(p, "sdlc/operate/13-operate.md", op_doc(day(now)))
    E.write(p, "docs/ops/deliberate-error.md", "error 123 seen in Sentry\n")
    E.write(p, "docs/ops/restore-drill.md", "restored to a scratch database; 120 rows\n")
    E.commit(p, "operate record")
    items = op_items(p, now)
    record(G, "a complete record has no item but the OP7 scan, which has not run yet",
           [i["op"] for i in items] == ["OP7"] and "has not run" in items[0]["text"], items)
    E.write(p, "sdlc/operate/13-operate.md", op_doc(day(now)) + "\nuncommitted\n")
    record(G, "the record is read as committed (an uncommitted edit changes nothing)",
           [i["op"] for i in op_items(p, now)] == ["OP7"], op_items(p, now))
    bad = (op_doc(day(now))
           .replace(" | **Alert:** below 99% over 1 hour", "")
           .replace("- **Journey:** list notes | **Check:** GET /notes every 15 minutes\n", "")
           .replace("- **Deliberate error test:** %s - docs/ops/deliberate-error.md" % day(now),
                    "- **Deliberate error test:** {{date}}")
           .replace("- **Last restore drill:** %s - docs/ops/restore-drill.md" % day(now),
                    "- **Last restore drill:** %s - docs/ops/missing.md" % day(now - 40 * 86400))
           .replace("- **Last cost review:** %s" % day(now), "- **Last cost review:** %s" % day(now - 31 * 86400))
           .replace("- **Last tool-pin review:** %s" % day(now), "- **Last tool-pin review:** %s" % day(now - 45 * 86400)))
    E.write(p, "sdlc/operate/13-operate.md", bad)
    E.commit(p, "a poor record")
    items = op_items(p, now)
    for op, text, what in (("OP1", "alert threshold", "an SLO without an alert threshold"),
                           ("OP2", "top three journeys", "fewer than three synthetic journeys"),
                           ("OP3", "deliberate error", "no dated deliberate-error test"),
                           ("OP6", "OVERDUE", "a restore drill older than its cadence"),
                           ("OP6", "docs/ops/missing.md", "drill evidence that is not committed"),
                           ("OP8", "OVERDUE", "a cost review past its cadence"),
                           ("OP10", "OVERDUE", "a tool-pin review past its cadence")):
        record(G, "%s: %s is an item" % (op, what), has(items, op, text), items)
    fb = ("- **FB-1:** export notes | **Closed:** FEATURE F7\n- **FB-2:** dark mode | **Closed:** rejected:\n"
          "- **FB-3:** search | **Closed:** open\n")
    E.write(p, "sdlc/operate/13-operate.md", op_doc(day(now), fb))
    E.commit(p, "feedback")
    items = op_items(p, now)
    record(G, "OP9: an item closed as a FEATURE the ledger does not have, and a rejection without a reason, are "
              "items; an open one is listed", has(items, "OP9", "FB-1") and has(items, "OP9", "FB-2") and
           has(items, "OP9", "FB-3 is open"), items)
    E.write(p, "sdlc/operate/13-operate.md", op_doc(day(now)))
    inc = ("# INC-1\n\n- **Time:** 2026-12-01T10:00Z\n- **Severity:** SEV2\n- **Impact:** notes lost for 5 users\n"
           "- **Cause:** a reset\n- **Fix:** guard the reset\n- **Link:** HF-h9\n- **Status:** resolved\n")
    E.write(p, "sdlc/operate/incidents/INC-1.md", inc)
    E.commit(p, "incident")
    items = op_items(p, now)
    record(G, "OP4: an incident linked to a hotfix the ledger does not have is an item", has(items, "OP4", "HF-h9"),
           items)
    record(G, "OP5: a resolved SEV2 without a postmortem is an item", has(items, "OP5", "INC-1"), items)
    E.write(p, "sdlc/operate/incidents/INC-1.md", inc.replace("HF-h9", "rejected: a user's own deletion") +
            "\n## Postmortem\n\nThe reset ran on every save; a test now covers it.\n")
    E.commit(p, "incident linked")
    items = op_items(p, now)
    record(G, "OP4 and OP5: a rejection with a reason and a postmortem settle the incident",
           not has(items, "OP4") and not has(items, "OP5"), items)
    E.write(p, "sdlc/operate/incidents/INC-2.md", inc.replace("INC-1", "INC-2").replace("SEV2", "SEV1")
            .replace("resolved", "open").replace("- **Link:** HF-h9\n", ""))
    E.commit(p, "SEV1 open")
    items = op_items(p, now)
    record(G, "an open SEV1 is an item that blocks FEATURE", any(i["op"] == "OP4" and i.get("blocks") == "FEATURE"
                                                                 for i in items), items)
    c = E.prompt(p, "FEATURE F7 %s" % E.fresh())
    record(G, "FEATURE is refused while a SEV1 incident is open", "NOT recorded" in c and "INC-2" in c and "SEV1" in c,
           short(c, 500))
    c = E.prompt(p, "HOTFIX h1 %s" % E.fresh())
    record(G, "HOTFIX is not blocked by it (the incident's fix)", recorded(c), short(c, 400))
    E.write(p, "sdlc/hotfixes/h1/HF-brief.md", BRIEF)
    E.commit(p, "brief")
    approve(p, pid, ["HF", "11", "12"], "HF-h1")
    E.write(p, "sdlc/operate/incidents/INC-2.md", inc.replace("INC-1", "INC-2").replace("SEV2", "SEV1")
            .replace("HF-h9", "HF-h1") + "\n## Postmortem\n\nA reset on save; fixed by hotfix h1.\n")
    E.commit(p, "SEV1 resolved")
    items = op_items(p, now)
    record(G, "an incident linked to the ledger's hotfix HF-h1 and resolved settles OP4",
           not has(items, "OP4") and not has(items, "OP5"), items)
    c = E.prompt(p, "FEATURE F7 %s" % E.fresh())
    record(G, "FEATURE starts once no SEV1 is open", recorded(c), short(c, 400))
    # OP7: the gate's scan of the released lockfile
    st = st_of(p)[0]
    rel = st["_last_release"]

    def fake(root, ref, tool):
        return (0, "PASS %s on %s" % (tool, ref[:12])) if tool == "osv-scanner" else (1, "FAIL CVE-2026-1 high")

    res = operate.run_scan(p, rel, runner=fake)
    record(G, "OP7 runs OSV and Trivy on the released commit and keeps the result", res["release"] == rel and
           sorted(res["results"]) == ["osv-scanner", "trivy"] and os.path.exists(operate.scan_file(p)), res)
    items = op_items(p, now)
    record(G, "OP7: a finding on the released lockfile is an item", has(items, "OP7", "trivy") and
           not has(items, "OP7", "OVERDUE"), items)
    operate.run_scan(p, rel, runner=lambda root, ref, tool: (0, "PASS"))
    items = op_items(p, now)
    record(G, "OP7: a clean scan younger than 30 days is no item", not has(items, "OP7"), items)
    items = op_items(p, now + 31 * 86400)
    record(G, "OP7: older than 30 days it is OVERDUE", has(items, "OP7", "OVERDUE"), items)
    due = operate.scan_due(p, dict(st, _last_release="0" * 40), now)
    record(G, "OP7: a newer release makes the scan due", due and "release" in due, due)
    sctx = E.prompt(p, "STATUS")
    record(G, "STATUS has the operate items (phase 13)", "Operate (phase 13)" in sctx, short(sctx, 2000))
    rc, out, _err = E.hook("session", {"hook_event_name": "SessionStart", "session_id": "r912", "cwd": p})
    out = json.dumps(out)
    record(G, "a new session is told the operate items", "Operate (phase 13)" in out, out[:600])
    record(G, "the templates exist", all(os.path.exists(os.path.join(REPO, "templates/operate", n))
                                         for n in ("13-operate.md", "INC-n.md")))


# ------------------------------------------------------------------ docs
def read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


def test_docs():
    G = "docs"
    rep = read("docs/release-0.9.12-report.md") if os.path.exists(os.path.join(REPO, "docs/release-0.9.12-report.md")) \
        else ""
    record(G, "the report covers the pause, the operate phase, the tests and the Terminal-only list",
           "paus" in rep and "Operate" in rep and "Terminal" in rep and "rel0912" in rep)
    inst = read("docs/INSTALL.md")
    record(G, "INSTALL has the 0.9.12 section", "## Updating from 0.9.11 to 0.9.12" in inst)
    readme = read("README.md")
    record(G, "README lists the suite and the scoped APPROVE", "rel0912" in readme and "HF-<id>" in readme)
    hf = read("commands/hotfix.md")
    record(G, "/moadix:hotfix describes the pause, the merge and APPROVE 12 HF-<id>",
           "paus" in hf and "merge" in hf and "APPROVE 12 HF-" in hf)
    plan = read("docs/ROUND-0.9-PLAN.md")
    record(G, "the plan's row 10 says 0.9.12 built release 2", "0.9.12 built" in plan)
    ver = json.loads(read(".claude-plugin/plugin.json"))["version"]
    record(G, "the version is 0.9.12 or later", tuple(int(x) for x in ver.split(".")) >= (0, 9, 12), ver)
    record(G, "run-all.sh lists the suite", "rel0912|fixture|tests/rel0912/run.py" in read("tests/run-all.sh"))


def main():
    groups_wanted = set(sys.argv[1:])
    if not groups_wanted or "pause" in groups_wanted:
        test_pause()
        test_conflict()
    if not groups_wanted or "operate" in groups_wanted:
        test_operate()
    if not groups_wanted or "docs" in groups_wanted:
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
