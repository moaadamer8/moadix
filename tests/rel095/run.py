#!/usr/bin/python3
"""0.9.5 suite: the preflight before the critic (increment 5 of docs/ROUND-0.9-PLAN.md, ruled 2026-12-04 with
Amendment 4 proposal 9; task-tracker SI-4, MF-41, MF-47, MF-48, MF-32, MF-33, MF-74, MF-80, MF-73, seq 70).
Written before the fix; on 0.9.4 its fix checks fail.

    /usr/bin/python3 tests/rel095/run.py

  si4      the gate runs the phase's linters itself when the agent launches the gap critic or calls
           /moadix:request-review, refuses both while a FAIL is open and prints every FAIL line; once the phase
           is clean both go through
  trace    from phase 7 on, the preflight adds static traceability: a task with no Design, a design that does not
           exist, no Satisfies SEC-IDs line, a story no task implements, a test whose name cites no story, SF-n
           or SEC-ID, and a test naming a story the PRD does not have; a describe block naming the story covers its
           tests
  props    proposals are checked when written: waivers.yaml (each field against WAIVE's pattern, naming the field
           and the rule), product-surface.yaml (a scalar cannot_see), policies.yaml; `contract.py proposals` prints
           them and the preflight refuses on them
  sec      Amendment 4 proposal 9: each SEC-ID the threat model gives phase 5 or 7 is a criterion in the
           ac-coverage critic's map; unmapped it fails; mapped only to tests that reach no route the product's
           surface lists it is flagged (MF-73); a SEC-ID owned by phase 9 is not asked for
  docs     the report, INSTALL, README, the version, the guide

Fixtures only: throwaway repos under $TMPDIR, the stub checker.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r95").build()
E.preflight = True  # this suite tests the preflight; the suites before it run with it off
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import pathmap, state, verify  # noqa: E402
import contract_fixture  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "57609c7"


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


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


def product(name, phase, files=None):
    p = E.repo(name, docs=("00-brd.md", "01-research.md", "02-prd.md"))
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(p, name + "fx")
    for rel, text in (files or {}).items():
        E.write(p, rel, text)
    E.commit(p, "fixture")
    approve_until(p, name + "fx", phase)
    return p


def launch_critic(p):
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "r95", "cwd": p,
                                      "tool_name": "Agent", "tool_input": {"subagent_type": "moadix:gap-critic",
                                                                          "prompt": "find gaps", "description": "x"}})
    hs = out.get("hookSpecificOutput") or {}
    return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", "")


def request_review(p, label):
    return E.pretool(p, "Skill", {"skill": "moadix:request-review", "args": label})


def preflight_lines(p):
    st = state.current_state(p)[0]
    from gate import preflight
    return preflight.run(p, st, st["current_phase"])


# ------------------------------------------------------------------ si4
def test_si4():
    G = "si4"
    p = product("s4", "1")
    d, why = launch_critic(p)
    record(G, "with the phase's linters failing, the gap critic's launch is refused and every FAIL line printed",
           d == "deny" and "FAIL coverage-lint" in why and "preflight" in why.lower(), (d, why[:900]))
    d, why = request_review(p, "1")
    record(G, "... and so is /moadix:request-review", d == "deny" and "FAIL coverage-lint" in why, (d, why[:600]))
    contract_fixture.ready(E, p, "1", with_critic=False)
    d, why = launch_critic(p)
    record(G, "once the phase is clean, the gap critic is launched", d == "allow", (d, why[:600]))
    d, why = request_review(p, "1")
    record(G, "... and request-review goes through", d in ("allow", "none"), (d, why[:600]))
    r = fixtures.sh([fixtures.PY, "-I", "-c", "import sys; sys.path.insert(0, %r); from gate import preflight; "
                     "print(preflight.FIXTURE)" % REPO], env=dict(os.environ, MOADIX_FIXTURE_NO_PREFLIGHT="1"))
    record(G, "the fixture-only switch is inert in a gate without _testguard.py (this repo's, as installed)",
           r.stdout.strip() == "False", r.stdout + r.stderr)


# ------------------------------------------------------------------ trace
TASKS_BAD = ("# Tasks\n\n### T-1 — save a note\n- **Implements stories:** US-001\n\n"
             "### T-2 — list notes\n- **Implements stories:** US-001\n- **Design:** sdlc/05-lld/modules/gone.md\n"
             "- **Satisfies SEC-IDs:** none\n")
TASKS_GOOD = ("# Tasks\n\n### T-1 — save a note\n- **Implements stories:** %s\n"
              "- **Design:** sdlc/05-lld/modules/notes.md\n- **Satisfies SEC-IDs:** none\n")
TEST_BAD = ("describe('notes', () => {\n  it('stores a note', () => {});\n  it('US-099 lists notes', () => {});\n"
            "});\n")
TEST_GOOD = ("describe('US-001 notes', () => {\n  it('stores a note', () => {});\n});\n"
             "test('SF-3 refuses an empty body', () => {});\n")


def stories(p):
    return sorted(set(re.findall(r"^#{2,4}\s+(US-\d{3})", open(os.path.join(p, "sdlc", "02-prd.md")).read(), re.M)))


def test_trace():
    G = "trace"
    p = product("tr", "7", {"sdlc/05-lld/modules/notes.md": "# notes\n"})
    contract_fixture.ready(E, p, "7", with_critic=False)
    with open(os.path.join(p, "sdlc", "02-prd.md"), "a") as f:
        f.write("\n### US-002 — List notes\n\n- **BRD goal:** BG-1\n- **Priority:** should\n"
                "- **AC-1:** When the visitor opens the page, the system shall list the saved notes.\n")
    E.write(p, "sdlc/07-tasks.md", TASKS_BAD)
    E.write(p, "tests/notes.test.js", TEST_BAD)
    E.commit(p, "tasks and tests")
    lines = preflight_lines(p)
    text = "\n".join(lines)
    for what, want in (("a task with no Design", "task T-1 names no '**Design:**'"),
                       ("a design that does not exist", "task T-2 names design"),
                       ("a task with no Satisfies SEC-IDs line", "task T-1 has no '**Satisfies SEC-IDs:**'"),
                       ("a test whose name cites no story, SF-n or SEC-ID",
                        "tests/notes.test.js:2 'stores a note' cites no story"),
                       ("a test naming a story the PRD does not have", "US-099")):
        record(G, "phase 7: %s is a preflight FAIL (MF-47, MF-48, seq 70)" % what, want in text, text[:1500])
    E.write(p, "sdlc/07-tasks.md", "# Tasks\n\n| Task | Stories | Design |\n|---|---|---|\n| T-1 | US-001 | "
                                   "sdlc/05-lld/modules/notes.md |\n")
    E.commit(p, "tasks as a table")
    tl = "\n".join(preflight_lines(p))
    record(G, "a task list in table form fails in phase 7, naming the form phase 8 reads (MF-47)",
           "has no task" in tl and "### T-n" in tl, tl[:600])
    all_st = stories(p)
    record(G, "a story no task implements is a preflight FAIL (US-002)", "PRD story US-002 is implemented by no task"
           in text and "PRD story US-001 is implemented" not in text, text[:900])
    E.write(p, "sdlc/07-tasks.md", TASKS_GOOD % ", ".join(all_st))
    E.write(p, "tests/notes.test.js", TEST_GOOD)
    E.commit(p, "fix tasks and tests")
    lines = preflight_lines(p)
    record(G, "fixed: a describe block naming the story covers its tests, and SF-n traces a test", not [
        ln for ln in lines if "trace" in ln.lower() or "task" in ln or "cites no" in ln], lines)
    q = product("tr6", "6")
    contract_fixture.ready(E, q, "6", with_critic=False)
    E.write(q, "tests/x.test.js", TEST_BAD)
    E.commit(q, "a test before phase 7")
    record(G, "before phase 7 the static traceability does not run", not [
        ln for ln in preflight_lines(q) if "cites no" in ln], preflight_lines(q))


# ------------------------------------------------------------------ props
def contract_cli(p, lint, label):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "contract.py"), lint, p, label], cwd=p,
                    env=E.env())
    return r.returncode, r.stdout + r.stderr


def test_props():
    G = "props"
    p = product("pr", "1")
    contract_fixture.ready(E, p, "1", with_critic=False)
    E.write(p, ".sdlc-proposals/waivers.yaml", "waivers:\n  - id: gap-critic.GC-1-1\n    reason: \"it's \\\"fine\\\"\"\n"
                                               "    expiry: 2026-13-45\n    owner: the operator\n")
    rc, out = contract_cli(p, "proposals", "1")
    record(G, "waivers.yaml: the reason's alphabet is named (MF-32)", rc == 1 and "reason" in out and
           "printable ASCII" in out, out[-800:])
    record(G, "waivers.yaml: expiry and owner are each named with their rule (MF-33)",
           "expiry" in out and "YYYY-MM-DD" in out and "owner" in out and "A-Za-z0-9_.@-" in out, out[-800:])
    E.write(p, ".sdlc-proposals/waivers.yaml", "waivers:\n  - id: gap-critic.GC-1-1\n    reason: %s\n"
                                               "    scope: sdlc/01 research.md\n" % ("x" * 301))
    rc, out = contract_cli(p, "proposals", "1")
    record(G, "waivers.yaml: a 301-character reason and a scope with a space each fail, naming the field",
           rc == 1 and "at most 300" in out and "scope 'sdlc/01 research.md'" in out, out[-800:])
    E.write(p, ".sdlc-proposals/config/product-surface.yaml", "contract: sdlc/05-api.yaml\ncannot_see: server-side redirects\n")
    rc, out = contract_cli(p, "proposals", "1")
    record(G, "product-surface.yaml: a scalar cannot_see is named (MF-74, MF-80)",
           "cannot_see" in out and "list" in out, out[-800:])
    E.write(p, ".sdlc-proposals/config/policies.yaml", "fix_all: maybe\n")
    rc, out = contract_cli(p, "proposals", "1")
    record(G, "policies.yaml: checked as APPROVE 0 or 4 would", "policies.yaml" in out and "fix_all" in out,
           out[-800:])
    d, why = launch_critic(p)
    record(G, "the preflight refuses the critic's launch on a proposal error", d == "deny" and
           "waivers.yaml" in why, (d, why[:600]))
    for rel in (".sdlc-proposals/waivers.yaml", ".sdlc-proposals/config/product-surface.yaml",
                ".sdlc-proposals/config/policies.yaml"):
        os.unlink(os.path.join(p, rel))
    E.write(p, ".sdlc-proposals/waivers.yaml", "waivers:\n  - id: gap-critic.GC-1-1\n    reason: accepted for now\n")
    rc, out = contract_cli(p, "proposals", "1")
    record(G, "a well-formed proposal passes", rc == 0, out[-400:])


# ------------------------------------------------------------------ sec (Amendment 4 proposal 9)
TM = ("# Threat model\n\n## Trust Boundaries\n| TB-1 | browser | the user's browser |\n\n"
      "### SEC-001 - notes need a session\n- **Trust boundary:** TB-1\n- **STRIDE:** Spoofing\n"
      "- **Threat:** a caller without a session reads notes\n- **Mitigation requirement:** require a session\n"
      "- **Owner phase:** 7\n- **Verification method:** a test calls GET /api/notes without a session\n\n"
      "### SEC-002 - image patches\n- **Trust boundary:** TB-1\n- **STRIDE:** Tampering\n"
      "- **Threat:** an old base image\n- **Mitigation requirement:** pin and scan\n"
      "- **Owner phase:** 9\n- **Verification method:** trivy in phase 9\n")


def test_sec():
    G = "sec"
    p = product("se", "8", {"sdlc/04-threat-model.md": TM, "src/notes.js": "app.get('/api/notes', h)\n",
                            "tests/notes.test.js": "it('US-001 stores', () => {});\n"
                                                   "it('SEC-001 refuses', () => { get('/api/notes'); });\n"
                                                   "it('SEC-001 helper', () => { helper(); });\n"})
    st = state.current_state(p)[0]
    want = verify.sec_criteria(p, st)
    record(G, "a SEC-ID owned by phase 5 or 7 is a criterion of the ac-coverage map; one owned by phase 9 is not",
           [s for s, _m in want] == ["SEC-001"], want)
    from gate import verify as V
    prompt = "\n".join(V.sec_brief_lines(p, st))
    record(G, "the critic's brief lists the SEC-ID with its verification method",
           "SEC-001" in prompt and "GET /api/notes without a session" in prompt, prompt[:600])
    probs = sum(V.sec_coverage(p, head(p), {}, [("GET", r) for r in ["/api/notes"]]), [])
    record(G, "unmapped, the SEC-ID fails the evidence", any("SEC-001 is not mapped" in x for x in probs), probs)
    probs = sum(V.sec_coverage(p, head(p), {"SEC-001": ["tests/notes.test.js:3"]}, [("GET", r) for r in ["/api/notes"]]), [])
    record(G, "mapped only to a test that reaches no listed route, it is flagged (MF-73)",
           any("SEC-001" in x and "reach no route" in x for x in probs), probs)
    probs = sum(V.sec_coverage(p, head(p), {"SEC-001": ["tests/notes.test.js:2"]}, [("GET", r) for r in ["/api/notes"]]), [])
    record(G, "mapped to a test that calls a listed route, it passes", not probs, probs)
    probs = sum(V.sec_coverage(p, head(p), {"SEC-001": ["tests/notes.test.js:3"]}, [("GET", r) for r in []]), [])
    record(G, "with no surface listed yet, the route check is not applied (nothing to compare)", not probs, probs)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.4 to 0.9.5 update section with this suite",
           "## Updating from 0.9.4 to 0.9.5" in inst and "tests/rel095/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.5-report.md")))
    record(G, "the README lists the suite", "rel095" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.5 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 5), v)
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    record(G, "the guide explains the preflight and the proposals lint", "contract.py\" proposals" in cov and
           "preflight" in cov.lower())


def main():
    try:
        test_si4()
        test_trace()
        test_props()
        test_sec()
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
