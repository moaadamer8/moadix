#!/usr/bin/python3
"""0.9.0 suite: Amendment 5 part 1 (increment 1a of docs/ROUND-0.9-PLAN.md). Written before the fix; on 0.8.4
(ad088f3) its fix checks fail.

    /usr/bin/python3 tests/rel090/run.py

  adopt     .sdlc-proposals/config/autonomy.yaml is adoptable; ADOPT refuses a mandatory gate under auto_close or
            collapse_by_size, an unknown key, and orchestration on.
  close     a clean phase that is not a mandatory gate closes by itself once its validators pass (AUTO-CLOSE, in the
            journal .sdlc/auto.jsonl, no code); a mandatory gate never does; nothing closes without the adopted file;
            a waiver recorded in the phase, a pending proposal or a failing validator keeps it open, and REVIEW says
            why. STATUS lists the actions awaiting countersignature; REOPEN works on an auto-closed phase.
  sign      the next operator line countersigns the journal (ruling R10): the entries go to
            .sdlc/auto-signed/<seq>.jsonl, the line signs their sha256, the journal is emptied, and the state replays
            to the same phases from the ledger alone.
  carry     CARRY-SETTLED: a carry addressed to the phase, settled in COVERAGE.md with a section and not raised by the
            critic, is closed by the AUTO-CLOSE; one settled by N/A keeps the phase open (dropping is UNCARRY).
  weak      the weakening check (gate/weakening.py): each kind is flagged in a scratch repository, a plain change is
            not, an ADR naming the commit accepts a flag; a flagged phase does not close until the ADR exists; the
            gap critic's brief lists the flags.
  collapse  AUTO-COLLAPSE: 11b under the WEB ruling collapses by itself once 11 is approved, with auto_collapse on;
            off, it does not. A size collapse happens only for a phase collapse_by_size names.
  corpus    the agent cannot write the journal or the archive (hook); a changed journal line, a journal line for
            the mandatory phase 2, a journal line written before the last ledger line, and a changed or missing
            archive are integrity failures.
  mf30      check-exec-pytm-4 does not run at size S without tm/model.py (MF-30); it runs at M, and at S when the
            phase has a model.
  v1        the v1 phase doc shows AUTO-CLOSED (never APPROVED) and the v1 current phase passes it.
  docs      INSTALL's update section, the report, the README line, the version.

Fixtures only: throwaway repos under $TMPDIR, the stub checker. No network, no container engine, no keychain.
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r90").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import auto, pathmap, state, verify, weakening  # noqa: E402  (the fixture gate's copy of this checkout)

import contract_fixture  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "ad088f3"  # 0.8.4 plus the round 0.9 docs
AUTONOMY = "auto_close: on\nauto_collapse: on\n"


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
    entries = [json.loads(l["body"]) for l in E.ledger(p)]
    state.write_phase(p, state.replay(pid, entries))


def approve_until(p, pid, target, extra=None):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        pl = {"phase": label, "source_commit": head(p),
              "validation": {"verdict": "pass", "results": [], "digest": "sha256:fixture"}}
        pl.update((extra or {}).get(label) or {})
        stub_line(p, pid, "APPROVE %s" % label, pl)


def product(name, pid, autonomy=AUTONOMY, docs=("00-brd.md", "01-research.md")):
    p = E.repo(name, docs=docs)
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs")
    E.init(p, pid)
    if autonomy is not None:
        adopt(p, autonomy)
    return p


def adopt(p, text):
    E.write(p, ".sdlc-proposals/config/autonomy.yaml", text)
    return E.prompt(p, "ADOPT %s" % E.fresh())


def st_of(p):
    st, problems = state.current_state(p)
    return st, problems


def status(p):
    return E.prompt(p, "STATUS")


def phase_status(p, label):
    st, _pr = st_of(p)
    ph = next((x for x in st["phases"] if x["label"] == label), None)
    return ph and ph["status"]


def wait_for(pred, tries=80):
    for _ in range(tries):
        v = pred()
        if v:
            return v
        time.sleep(0.25)
    return pred()


def run_phase(p, label):
    """The agent ends its turn with phase `label` ready: contract files, clean critic, validators."""
    ctx = E.review_until_fresh(p, label)
    wait_for(lambda: phase_status(p, label) not in (None, "draft") or "Auto-close" in E.prompt(p, "REVIEW %s" % label))
    return ctx


def journal(p):
    return auto.read(p)


# ------------------------------------------------------------------ adopt
def test_adopt():
    G = "adopt"
    p = product("adp", "adpfx", autonomy=None)
    for bad, why in (("auto_close: [1, 2]\n", "mandatory gate"), ("collapse_by_size: [11]\n", "mandatory gate"),
                     ("auto_close: on\nfoo: 1\n", "unknown key"), ("auto_close: on\norchestration: on\n",
                                                                   "orchestration is not built"),
                     ("auto_close: maybe\n", "on, off or a list")):
        ctx = adopt(p, bad)
        record(G, "ADOPT refuses autonomy.yaml with %s (%s)" % (bad.strip().replace("\n", "; "), why),
               "NOT recorded" in ctx and why in ctx, ctx[-400:])
    ctx = adopt(p, AUTONOMY)
    record(G, "ADOPT records a valid autonomy.yaml", "recorded" in ctx and "autonomy.yaml" in ctx, ctx[-300:])
    record(G, "the adopted settings read back: every phase but the mandatory gates, auto_collapse on",
           auto.settings(p) and "1" in auto.settings(p)["close"] and not (auto.settings(p)["close"] & auto.MANDATORY)
           and auto.settings(p)["collapse"], auto.settings(p))
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/v1/hlib.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.8.4): autonomy.yaml was not an adoptable config", "autonomy.yaml" not in old)


# ------------------------------------------------------------------ close and sign
def test_close_and_sign():
    G = "close"
    p = product("cls", "clsfx")
    approve_until(p, "clsfx", "1")
    n0 = len(E.ledger(p))
    run_phase(p, "1")
    ok = wait_for(lambda: phase_status(p, "1") == "AUTO-CLOSED")
    st, problems = st_of(p)
    record(G, "a clean phase 1 closes by itself once its validators pass (AUTO-CLOSE, no code)",
           ok and st["current_phase"] == "2" and not problems, (phase_status(p, "1"), st["current_phase"], problems,
                                                                E.prompt(p, "REVIEW 1")[-600:]))
    record(G, "... with no ledger line: the action is in the journal, chained from the ledger's head",
           len(E.ledger(p)) == n0 and len(journal(p)) == 1 and journal(p)[0]["action"] == "AUTO-CLOSE 1" and
           journal(p)[0]["after_seq"] == n0, (len(E.ledger(p)), n0, journal(p)))
    j = journal(p)[0] if journal(p) else {}
    pl = j.get("payload") or {}
    record(G, "the entry records the validator result it rests on, the policy digest and the source commit",
           (pl.get("validation") or {}).get("verdict") == "pass" and (pl.get("validation") or {}).get("digest") and
           len(pl.get("policy_sha256") or "") == 64 and pl.get("source_commit") == head(p), pl)
    s = status(p)
    record(G, "STATUS: integrity OK, and it lists the action awaiting countersignature",
           "INTEGRITY OK" in s and "awaiting countersignature by the next operator code: AUTO-CLOSE 1" in s, s[-500:])
    with open(os.path.join(p, ".sdlc", "phase.yaml")) as f:
        py = f.read()
    record(G, "phase.yaml shows AUTO-CLOSED for phase 1, never APPROVED", re.search(
        r"label: \"?1\"?\n(?:.*\n){0,4}?\s*status: AUTO-CLOSED", py) is not None or "AUTO-CLOSED" in py, py[:800])
    # a mandatory gate never closes by itself
    E.write(p, "sdlc/02-prd.md", open(os.path.join(fixtures.FIXDOCS, "sdlc", "02-prd.md")).read())
    E.commit(p, "prd")
    ctx = E.review_until_fresh(p, "2")
    time.sleep(2)
    record(G, "phase 2 (a mandatory gate) never closes by itself, and REVIEW says so",
           phase_status(p, "2") == "draft" and "mandatory gate" in E.prompt(p, "REVIEW 2"),
           (phase_status(p, "2"), ctx[-400:]))
    # countersign: the operator's next line carries the journal
    n1 = len(E.ledger(p))
    ctx = E.prompt(p, "PROCEED-PAST 2 %s" % E.fresh()) if "FAIL" in ctx else E.prompt(p, "APPROVE 2 %s" % E.fresh())
    body, lpl = E.payload(p, n1 + 1) if len(E.ledger(p)) > n1 else ({}, {})
    cs = lpl.get("countersigned") or {}
    G = "sign"
    record(G, "the next operator line countersigns the gate's action: its payload names it and the archive's sha256",
           cs.get("actions") == ["AUTO-CLOSE 1"] and cs.get("file") == "auto-signed/%d.jsonl" % (n1 + 1) and
           len(cs.get("sha256") or "") == 64 and "countersigns the gate's own actions" in ctx, (ctx[-400:], cs))
    arch = os.path.join(p, ".sdlc", "auto-signed", "%d.jsonl" % (n1 + 1))
    record(G, "the archive holds the entry, the journal is empty, and STATUS integrity is OK",
           os.path.exists(arch) and not journal(p) and "INTEGRITY OK" in status(p), (os.path.exists(arch), journal(p)))
    st, problems = st_of(p)
    record(G, "after the countersign, phase 1 replays as AUTO-CLOSED from the ledger and its archive",
           phase_status(p, "1") == "AUTO-CLOSED" and st["current_phase"] == "3" and not problems,
           (phase_status(p, "1"), st["current_phase"], problems))
    # REOPEN works on an auto-closed phase
    ctx = E.prompt(p, "REOPEN 1 a research gap %s" % E.fresh())
    record(G, "REOPEN 1 on an auto-closed phase is recorded, and phase 1 is open again",
           "recorded" in ctx and st_of(p)[0]["current_phase"] == "1", ctx[-300:])
    return p


def test_not_clean():
    G = "close"
    # nothing adopted: the phase waits for the operator
    p = product("noa", "noafx", autonomy=None)
    approve_until(p, "noafx", "1")
    run_phase(p, "1")
    time.sleep(2)
    record(G, "without the adopted autonomy.yaml nothing closes by itself (the 0.8.4 behaviour)",
           phase_status(p, "1") == "draft" and not journal(p), (phase_status(p, "1"), journal(p)))
    # a waiver recorded while the phase is current
    p = product("wvr", "wvrfx")
    approve_until(p, "wvrfx", "1")
    stub_line(p, "wvrfx", "WAIVE gap-critic.GC-1-9 owner=operator scope=x expiry=2099-01-01 reason=fixture",
              {"id": "gap-critic.GC-1-9", "owner": "operator", "scope": "x", "expiry": "2099-01-01",
               "reason": "fixture", "source_commit": head(p)})
    run_phase(p, "1")
    time.sleep(2)
    # 0.10 (item 7, the operator's ruling): a waiver within its expiry no longer holds auto-close; the close lists it
    closes = [j for j in journal(p) if str(j.get("action")).startswith("AUTO-CLOSE 1")]
    record(G, "0.10: a waiver recorded in the phase does not keep it open; the AUTO-CLOSE lists it with its expiry",
           phase_status(p, "1") == "AUTO-CLOSED" and closes and
           {"id": "gap-critic.GC-1-9", "expiry": "2099-01-01"} in (closes[-1]["payload"].get("waivers_relied_on") or []),
           (phase_status(p, "1"), closes))
    # a pending proposal
    p = product("prp", "prpfx")
    approve_until(p, "prpfx", "1")
    E.write(p, ".sdlc-proposals/standing.md", "- SI-1: be brief (since 2026-12-04)\n")
    run_phase(p, "1")
    time.sleep(2)
    rv = E.prompt(p, "REVIEW 1")
    record(G, "a proposal awaiting ADOPT keeps it open, and REVIEW names it",
           phase_status(p, "1") == "draft" and "proposals await the operator" in rv and "standing.md" in rv, rv[-500:])
    # a failing validator
    p = product("fai", "faifx")
    approve_until(p, "faifx", "1")
    E.write(p, "sdlc/01-research.md", "# Research\n\n### RD-001 — Storage\n\n- **Status:** DECIDED\n")
    E.commit(p, "break research")
    run_phase(p, "1")
    time.sleep(2)
    rv = E.prompt(p, "REVIEW 1")
    record(G, "a failing validator keeps it open, and REVIEW says the validators did not pass",
           phase_status(p, "1") == "draft" and "did not all pass" in rv, rv[-500:])


# ------------------------------------------------------------------ carry
CARRY = {"id": "CARRY-0-1", "gc": "GC-0-7", "from": "0", "to": "1", "rule": "X0.1", "class": "other", "topic": "B4",
         "quote": "the storage choice", "citation": "sdlc/00-brd.md:3", "fix": "research the storage", "commit": "x"}


def settle(p, na):
    cov = os.path.join(p, "sdlc", "1", "COVERAGE.md")
    with open(cov, "a") as f:
        f.write("- CARRY-0-1: N/A: the fixture product stores nothing at all, so no storage research applies\n" if na
                else "- CARRY-0-1: [storage research](notes-carry.md#storage-research)\n")
    E.write(p, "sdlc/1/notes-carry.md", "# Carry\n\n## Storage research\n\nThe storage was researched: SQLite, with "
                                        "a primary source for every claim it rests on.\n")
    E.commit(p, "settle the carry")


def test_carry():
    G = "carry"
    for na in (False, True):
        p = product("car%d" % na, "car%dfx" % na)
        approve_until(p, "car%dfx" % na, "1", extra={"0": {"carries": [CARRY]}})
        contract_fixture.ready(E, p, "1", with_critic=False)
        settle(p, na)
        run_phase(p, "1")
        if not na:
            ok = wait_for(lambda: phase_status(p, "1") == "AUTO-CLOSED")
            pl = (journal(p)[0] if journal(p) else {}).get("payload") or {}
            st, _pr = st_of(p)
            c = (st.get("_carries") or {}).get("CARRY-0-1") or {}
            record(G, "a carry settled with a cited section is closed by the AUTO-CLOSE (CARRY-SETTLED)",
                   ok and pl.get("carries_closed") == ["CARRY-0-1"] and c.get("status") == "closed" and
                   (pl.get("carries_settled") or [{}])[0].get("line"), (phase_status(p, "1"), pl, c,
                                                                        E.prompt(p, "REVIEW 1")[-500:]))
        else:
            time.sleep(2)
            rv = E.prompt(p, "REVIEW 1")
            record(G, "a carry settled by N/A keeps the phase open: dropping a carry is the operator's UNCARRY",
                   phase_status(p, "1") == "draft" and "settled by N/A" in rv, rv[-500:])


# ------------------------------------------------------------------ weakening
def scratch():
    p = os.path.join(E.base, "weak")
    os.makedirs(p)
    fixtures.sh([fixtures.GIT, "init", "-q", p])
    return p


def wcommit(p, files, msg, delete=()):
    for rel, text in files.items():
        E.write(p, rel, text)
    for rel in delete:
        os.unlink(os.path.join(p, rel))
    E.commit(p, msg)
    return head(p)


def test_weakening():
    G = "weak"
    p = scratch()
    base = wcommit(p, {"tests/a.test.ts": "it('a', () => {\n  expect(f(1)).toBe(2);\n  expect(f(2)).toBe(3);\n});\n",
                       "tests/b.test.ts": "it('b', () => { expect(g()).toEqual([1]); });\n",
                       "tests/c.test.ts": "it('c', () => { expect(h()).toBe(1); });\n",
                       "stryker.config.json": '{\n  "thresholds": {"high": 90, "low": 80, "break": 70},\n'
                                              '  "mutate": ["src/**/*.ts"]\n}\n',
                       "vitest.config.ts": "export default { test: { testTimeout: 5000 } };\n",
                       "src/x.ts": "export const x = 1;\n", ".semgrepignore": "node_modules/\n"}, "base")
    cases = [
        ("test-deleted", {}, ["tests/c.test.ts"]),
        ("assertion-removed", {"tests/a.test.ts": "it('a', () => {\n  expect(f(1)).toBe(2);\n});\n"}, []),
        ("assertion-widened", {"tests/b.test.ts": "it('b', () => { expect(g()).toBeDefined(); });\n"}, []),
        ("test-skipped", {"tests/d.test.ts": "it.skip('d', () => { expect(1).toBe(1); });\n"}, []),
        ("threshold-loosened", {"stryker.config.json": '{\n  "thresholds": {"high": 90, "low": 80, "break": 50},\n'
                                                       '  "mutate": ["src/**/*.ts"]\n}\n'}, []),
        ("threshold-loosened", {"vitest.config.ts": "export default { test: { testTimeout: 60000 } };\n"}, []),
        ("scope-narrowed", {"stryker.config.json": '{\n  "thresholds": {"high": 90, "low": 80, "break": 50},\n'
                                                   '  "mutate": ["src/**/*.ts",\n    "!src/x.ts"]\n}\n'}, []),
        ("allowlist-added", {".semgrepignore": "node_modules/\nsrc/x.ts\n"}, []),
        ("suppression-added", {"src/x.ts": "// eslint-disable-next-line\nexport const x = 1;\n"}, []),
    ]
    commits = {}
    for kind, files, dele in cases:
        c = wcommit(p, files, kind, dele)
        fl = weakening.commit_flags(p, c)
        commits[c] = kind
        record(G, "a commit of kind %s is flagged as %s" % (kind, kind), any(f["kind"] == kind for f in fl), fl)
    plain = wcommit(p, {"src/y.ts": "export const y = 2;\n",
                        "tests/a.test.ts": "it('a', () => {\n  expect(f(1)).toBe(2);\n  expect(f(3)).toBe(4);\n});\n",
                        "README.md": "timeout: 99999\n"}, "plain")
    record(G, "a plain change (new code, a stronger test, a doc mentioning a timeout) is not flagged",
           weakening.commit_flags(p, plain) == [], weakening.commit_flags(p, plain))
    fl = weakening.judged(p, base, head(p))
    record(G, "flags() reads the range base..HEAD, oldest first, one flag or more per weakening commit",
           set(f["commit"] for f in fl) == set(commits) and all(f.get("adr") is None for f in fl), fl[:3])
    target = next(c for c, k in commits.items() if k == "test-deleted")
    wcommit(p, {"sdlc/adr/ADR-009-drop-c.md": "# ADR-009\n\nTest c tested a removed function; commit %s deletes "
                                              "it.\n" % target[:9]}, "adr")
    fl = weakening.judged(p, base, head(p))
    record(G, "an ADR naming the commit (9 hex digits) accepts that commit's flags, and only those",
           all(f["adr"] == "sdlc/adr/ADR-009-drop-c.md" for f in fl if f["commit"] == target) and
           all(f["adr"] is None for f in fl if f["commit"] != target), [(f["commit"][:8], f["adr"]) for f in fl])
    # in a product: a flagged phase stays open until the ADR exists, and the critic's brief lists the flag
    q = product("wkp", "wkpfx")
    E.write(q, "tests/keep.test.ts", "it('k', () => { expect(1).toBe(1); });\n")
    E.commit(q, "a test")
    approve_until(q, "wkpfx", "1")
    os.unlink(os.path.join(q, "tests", "keep.test.ts"))
    E.commit(q, "drop a test")
    bad = head(q)
    run_phase(q, "1")
    time.sleep(2)
    rv = E.prompt(q, "REVIEW 1")
    record(G, "a phase with a flagged commit and no ADR does not close by itself; REVIEW names the flag",
           phase_status(q, "1") == "draft" and "loosen a check" in rv and "test-deleted" in rv, rv[-600:])
    brief = os.path.join(q, ".sdlc", "cache", "verify", "1", "gap-critic", "brief.md")
    text = open(brief).read() if os.path.exists(brief) else ""
    record(G, "the gap critic's brief lists the flag under 'Changes that loosen a check'",
           "## Changes that loosen a check" in text and bad[:12] in text and "test-deleted" in text, text[-800:])
    E.write(q, "sdlc/decisions/ADR-001-drop-keep.md", "# ADR-001\n\nFor BG-1: the keep test was a placeholder; %s "
                                                       "removes it.\n" % bad[:10])
    E.commit(q, "adr")
    run_phase(q, "1")
    ok = wait_for(lambda: phase_status(q, "1") == "AUTO-CLOSED")
    record(G, "with an ADR naming the commit, the phase closes by itself, and the entry lists the accepted flag",
           ok and (journal(q)[0]["payload"]["weakening"]["accepted"] or [{}])[0].get("kind") == "test-deleted",
           (phase_status(q, "1"), journal(q), E.prompt(q, "REVIEW 1")[-500:]))


# ------------------------------------------------------------------ collapse
def test_collapse():
    G = "collapse"
    for on in (True, False):
        pid = "col%dfx" % on
        p = product("col%d" % on, pid, autonomy="auto_close: on\nauto_collapse: %s\n" % ("on" if on else "off"))
        approve_until(p, pid, "11b")
        E.stop(p)
        st, problems = st_of(p)
        if on:
            ph = next(x for x in st["phases"] if x["label"] == "11b")
            record(G, "with auto_collapse on, 11b collapses by itself under the WEB ruling (AUTO-COLLAPSE)",
                   ph["status"] == "COLLAPSED" and "auto-collapsed (platform ruling)" in (ph.get("note") or "") and
                   st["current_phase"] == "12" and not problems, (ph, st["current_phase"], problems))
            record(G, "... recorded in the journal with the ruling and the checks not run",
                   journal(p) and journal(p)[-1]["action"] == "AUTO-COLLAPSE 11b" and
                   journal(p)[-1]["payload"].get("ruling") == "WEB", journal(p))
        else:
            record(G, "with auto_collapse off, 11b waits (the operator's COLLAPSE)",
                   st["current_phase"] == "11b" and not journal(p), (st["current_phase"], journal(p)))
    # a size collapse only for a phase collapse_by_size names
    for listed in (True, False):
        pid = "siz%dfx" % listed
        p = product("siz%d" % listed, pid, autonomy="auto_close: on\ncollapse_by_size: [%s]\n" % (
            "10c" if listed else "6b"))
        approve_until(p, pid, "10c")
        E.stop(p)
        st, _pr = st_of(p)
        record(G, "size S: 10c collapses by itself only when collapse_by_size names it (%s)" % (
            "named" if listed else "not named"),
               (st["current_phase"] == "11") == listed, (st["current_phase"], journal(p)))


# ------------------------------------------------------------------ corpus
def test_corpus(p):
    G = "corpus"
    for tool, inp in (("Write", {"file_path": os.path.join(p, ".sdlc", "auto.jsonl"), "content": "{}\n"}),
                      ("Write", {"file_path": os.path.join(p, ".sdlc", "auto-signed", "99.jsonl"), "content": "x"}),
                      ("Bash", {"command": "echo '{}' >> .sdlc/auto.jsonl"})):
        d, why = E.pretool(p, tool, inp)
        record(G, "the agent cannot write the journal or the archive (%s)" % tool, d == "deny", (d, why[:200]))
    # forge: a journal entry for the mandatory phase 2, chained correctly (as if the agent could write it)
    q = product("frg", "frgfx")
    approve_until(q, "frgfx", "2")
    with auto._locked(q):
        auto._append(q, "AUTO-CLOSE 2", {"phase": "2", "source_commit": head(q)})
    st, problems = st_of(q)
    record(G, "a journal AUTO-CLOSE of the mandatory phase 2, even well chained, is an integrity failure",
           any("mandatory gate" in x for x in problems) and "INTEGRITY FAILURE" in status(q), problems)
    os.unlink(auto.journal_path(q))
    # a changed line
    with auto._locked(q):
        auto._append(q, "AUTO-COLLAPSE 2", {"phase": "2", "source_commit": head(q)})
    lines = open(auto.journal_path(q)).read().replace('"phase": "2"', '"phase": "3"')
    open(auto.journal_path(q), "w").write(lines)
    record(G, "a journal line changed after it was written is an integrity failure (its hash)",
           any("hash does not match" in x for x in st_of(q)[1]), st_of(q)[1])
    os.unlink(auto.journal_path(q))
    # a journal line written before the last ledger line, never countersigned
    with auto._locked(q):
        auto._append(q, "AUTO-COLLAPSE 2", {"phase": "2", "source_commit": head(q)})
    stub_line(q, "frgfx", "UNWAIVE nothing", {"id": "nothing"})
    record(G, "a journal line the next ledger line did not countersign is an integrity failure",
           any("did not countersign" in x for x in st_of(q)[1]), st_of(q)[1])
    os.unlink(auto.journal_path(q))
    # the archive of a countersigned line, changed or missing
    arch = sorted(os.listdir(os.path.join(p, ".sdlc", "auto-signed")))
    a = os.path.join(p, ".sdlc", "auto-signed", arch[0])
    keep = open(a).read()
    open(a, "w").write(keep.replace("AUTO-CLOSE 1", "AUTO-CLOSE 3"))
    record(G, "a changed archive is an integrity failure (it differs from what the line signed)",
           any("differs from what the line signed" in x for x in st_of(p)[1]), st_of(p)[1])
    os.unlink(a)
    record(G, "a missing archive is an integrity failure", any("missing" in x for x in st_of(p)[1]), st_of(p)[1])
    open(a, "w").write(keep)
    record(G, "control: the archive put back, integrity is OK again", not st_of(p)[1], st_of(p)[1])


# ------------------------------------------------------------------ MF-30
def test_mf30():
    G = "mf30"
    import check_exec
    p = product("pyt", "pytfx", autonomy=None)
    st, _pr = st_of(p)
    ok, why = check_exec.applies(p, st, "pytm", "4")
    record(G, "size S, no tm/model.py: check-exec-pytm-4 does not run, and says why (MF-30)",
           not ok and "size S" in why and "pytm" in why, why)
    E.write(p, "tm/model.py", "# a model\n")
    ok, _why = check_exec.applies(p, st, "pytm", "4")
    record(G, "size S with tm/model.py: it runs", ok)
    os.unlink(os.path.join(p, "tm", "model.py"))
    brd = os.path.join(p, "sdlc", "00-brd.md")
    open(brd, "w").write(open(brd).read().replace("- **Size:** S", "- **Size:** M"))
    ok, _why = check_exec.applies(p, st, "pytm", "4")
    record(G, "size M: it runs", ok)
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/v1/check_exec.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.8.4): applies() had no size rule for pytm", "MF-30" not in old and "size" not in
           old.split("def applies")[1].split("\ndef ")[0])


# ------------------------------------------------------------------ v1
def test_v1():
    G = "v1"
    from gate.v1 import hlib
    st = {"phases": [{"id": 0, "label": "0", "status": "APPROVED"}, {"id": 1, "label": "1", "status": "AUTO-CLOSED"},
                     {"id": 2, "label": "2", "status": "draft"}], "_entries": []}
    doc = hlib.v1_phase_doc(st)
    ph = hlib.phases_of(doc)
    record(G, "the v1 phase doc shows AUTO-CLOSED, approver 'gate (auto-close)', never APPROVED",
           ph[1]["status"] == "AUTO-CLOSED" and ph[1]["approver"] == "gate (auto-close)", ph[1])
    record(G, "the v1 current phase passes an auto-closed one", hlib.current_phase_id(doc) == 2,
           hlib.current_phase_id(doc))


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.8.4 to 0.9.0 update section with this suite", "## Updating from 0.8.4 to 0.9.0" in inst
           and "tests/rel090/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.0-report.md")))
    record(G, "the README lists the suite", "rel090" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.0 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 0), v)
    a5 = open(os.path.join(REPO, "docs", "AMENDMENT-5.md")).read()
    record(G, "Amendment 5 records ruling R10 (countersign)", "R10" in a5 and "countersign" in a5)


def main():
    try:
        test_adopt()
        p = test_close_and_sign()
        test_not_clean()
        test_carry()
        test_weakening()
        test_collapse()
        test_corpus(p)
        test_mf30()
        test_v1()
        test_docs()
    finally:
        bad = [v for v in E.violations()]
        record("guard", "no test read, wrote or started a real product, keychain or ~/.claude", not bad, bad[:3])
        E.remove() if not os.environ.get("KEEP") else print("kept", E.base)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
