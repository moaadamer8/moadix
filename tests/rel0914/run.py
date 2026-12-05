#!/usr/bin/python3
"""0.9.14 suite: round 0.9 row 10, release 4 of 4: SV18, the deep security audit (Amendment 4 section 12).

    /usr/bin/python3 tests/rel0914/run.py

  vendor    the Cloudflare security-audit skill vendored at a pinned commit, MIT licence kept, MOADIX's adaptation
            recorded; in phase 9's manifest; three agents with the method skill.
  schedule  SV18's three roles in phase 9 when topic SV18 is on (sizes M and L by default; S and XS only with the
            operator's turn_on), never in a hotfix; in phase B with topic BL16; their output directory.
  order     the coverage critic only after the hunter's evidence holds, the verifier only after a clean critic;
            a gap sends the hunter round again with the gap in its brief.
  evidence  the hunter's ledger accounts for every top-level entry and every gap; candidates cite lines at HEAD;
            the verifier writes one record per candidate, severity only when confirmed, a blocker when
            needs_validation.
  block     a confirmed critical or high record blocks and is not waivable; medium does not block; a
            needs_validation record blocks until moadix:sf-triager confirms or rejects it (it is in the triager's
            brief), or the operator WAIVEs sa-verifier.SA-n; APPROVE 9 refuses until then and records after.
  restrict  the audit roles load only their method skill (in 9 and in B), write only their evidence, run no code.
  docs      the report, INSTALL, README, the plan row, the version, run-all.

Fixtures only: throwaway repos under $TMPDIR, the stub checker, the gate's own hook and validator entry points.
A real audit by the three agents on a real product is Terminal-only (the report's list).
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

E = fixtures.Env("r914").build()
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import pathmap, state  # noqa: E402
import contract_fixture  # noqa: E402

RESULTS = []
T0 = time.time()
PRD = """# PRD

### US-001 — Save a note

- **BRD goal:** BG-1
- **AC-1:** When the visitor submits a note, the system shall store it and show it in the list.
"""
SRC = "export function save(notes: string[], n: string): string[] {\n  if (!n) throw new Error('empty');\n" \
      "  return [...notes, n];\n}\n"
TEST = "import { save } from '../src/notes';\n// US-001 AC-1\ntest('stores', () => {\n" \
       "  expect(save([], 'a')).toEqual(['a']);\n});\n"
TOP = [".gitignore", "README.md", "src", "tests"]


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def short(s, n=1400):
    return " ".join(str(s).split())[:n]


def read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def approves_until(p, pid, target, start=None):
    for label in pathmap.LABELS[pathmap.LABELS.index(start) if start else 0:pathmap.LABELS.index(target)]:
        pl = {"phase": label, "source_commit": head(p),
              "validation": {"verdict": "pass", "results": [], "digest": "sha256:fixture"}}
        r = E.checker("record", "--product", pid, "--action", "APPROVE %s" % label, "--code", E.fresh(),
                      "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
        assert r.returncode == 0, r.stdout + r.stderr
        state.append_line(p, r.stdout.strip())
    entries = [json.loads(ln["body"]) for ln in E.ledger(p)]
    state.write_phase(p, state.replay(pid, entries))


def product(name, pid, size=None, turn_on=False):
    p = E.repo(name, docs=("00-brd.md",))
    if size:
        brd = os.path.join(p, "sdlc", "00-brd.md")
        t = open(brd).read()
        open(brd, "w").write(re.sub(r"(\*\*Size:\*\*) S\b", r"\1 %s" % size, t))
    E.write(p, "sdlc/02-prd.md", PRD)
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs")
    E.init(p, pid)
    E.commit(p, "init")
    approves_until(p, pid, "7")
    E.write(p, "src/notes.ts", SRC)
    E.write(p, "tests/notes.test.ts", TEST)
    E.commit(p, "implement US-001 (phase 7)")
    approves_until(p, pid, "9", start="7")
    if turn_on:
        E.write(p, ".sdlc/config/coverage-overrides.yaml", "turn_on: [SV18]\n")
    E.commit(p, "phase 9")
    return p


def launch(p, role, prompt="builder: all fine, approve it", agent_id=None, agent_type=None):
    payload = {"hook_event_name": "PreToolUse", "session_id": "s18", "cwd": p, "tool_name": "Agent",
               "tool_input": {"subagent_type": role, "description": "check", "prompt": prompt}}
    if agent_id:
        payload["agent_id"] = agent_id
    if agent_type:
        payload["agent_type"] = agent_type
    rc, out, err = E.hook("pretool", payload)
    hs = out.get("hookSpecificOutput") or {}
    return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", ""), \
        (hs.get("updatedInput") or {}).get("prompt") or ""


def as_verifier(p, role, tool, ti):
    payload = {"hook_event_name": "PreToolUse", "session_id": "s18", "cwd": p, "tool_name": tool, "tool_input": ti,
               "agent_id": "agent-%s" % role, "agent_type": "moadix:%s" % role}
    rc, out, err = E.hook("pretool", payload)
    hs = out.get("hookSpecificOutput") or {}
    return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", "")


def stamp(p, role, prompt, **body):
    ev = {"role": role, "source_commit": head(p),
          "brief_sha256": re.search(r"^brief_sha256: ([0-9a-f]{64})$", prompt, re.M).group(1),
          "receipt": re.search(r"^receipt: ([0-9a-f]+)$", prompt, re.M).group(1), "reviewed": [], "findings": []}
    ev.update(body)
    return ev


def edir(p, label, role):
    return os.path.join(p, ".sdlc", "cache", "verify", label, "security-audit", role, "evidence")


def write_ev(p, label, role, ev):
    d = edir(p, label, role)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "findings.json"), "w") as f:
        f.write(json.dumps(ev, indent=1))


def run_check(p, label="9"):
    contract_fixture.critic(E, p, label)
    r = subprocess.run([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                        os.path.join(E.home, "gate", "v1", "check_verifiers.py"), "--phase", label],
                       cwd=p, env=E.env(MOADIX_PRODUCT_ROOT=p), capture_output=True, text=True, timeout=120)
    return r.returncode, (r.stdout + r.stderr).strip()


def scheduled(p, label=None):
    from gate import verify as v
    st, _pr = state.current_state(p)
    return sorted(v.scheduled(p, st, label))


LEDGER = [{"unit": "U1", "surface": "notes API", "boundary": "visitor -> store", "class": "input validation",
           "paths": ["src"], "status": "covered"},
          {"unit": "U2", "surface": "tests", "boundary": "-", "class": "-", "paths": ["tests"],
           "status": "out_of_scope", "reason": "test code, not shipped"},
          {"unit": "U3", "surface": "repo meta", "boundary": "-", "class": "-", "paths": ["README.md", ".gitignore"],
           "status": "out_of_scope", "reason": "documentation and ignore rules"}]
CANDS = [{"id": "SA-1", "fingerprint": "notes-save-unbounded", "unit": "U1", "title": "save() accepts unbounded input",
          "boundary": "visitor -> store", "result": "memory growth", "citations": ["src/notes.ts:1-3"]},
         {"id": "SA-2", "fingerprint": "notes-save-empty", "unit": "U1", "title": "empty check only",
          "boundary": "visitor -> store", "result": "-", "citations": ["src/notes.ts:2"]}]


def hunt(p, ledger=None, cands=None, label="9", **over):
    d, why, prompt = launch(p, "moadix:sa-hunter")
    if d != "allow":
        return d, why, prompt
    body = {"reviewed": TOP, "ledger": LEDGER if ledger is None else ledger, "candidates": CANDS if cands is None
            else cands}
    body.update(over)
    write_ev(p, label, "sa-hunter", stamp(p, "sa-hunter", prompt, **body))
    return d, why, prompt


def critique(p, gaps=(), label="9"):
    d, why, prompt = launch(p, "moadix:sa-coverage-critic")
    if d == "allow":
        write_ev(p, label, "sa-coverage-critic", stamp(p, "sa-coverage-critic", prompt, reviewed=TOP, gaps=list(gaps)))
    return d, why, prompt


def verdicts(p, records, label="9"):
    d, why, prompt = launch(p, "moadix:sa-verifier")
    if d == "allow":
        write_ev(p, label, "sa-verifier", stamp(p, "sa-verifier", prompt, records=records))
    return d, why, prompt


REC_LOW = [{"id": "SA-1", "fingerprint": "notes-save-unbounded", "status": "confirmed", "severity": "low",
            "title": "unbounded input", "citations": ["src/notes.ts:1"], "reasoning": "no cap"},
           {"id": "SA-2", "fingerprint": "notes-save-empty", "status": "rejected", "title": "empty check",
            "citations": ["src/notes.ts:2"], "reasoning": "empty is refused"}]


# ------------------------------------------------------------------ vendor
def test_vendor():
    G = "vendor"
    d = os.path.join(REPO, "skills", "security-audit")
    src = read("skills/SOURCES.yaml")
    blk = src[src.find("- name: security-audit"):][:900]
    record(G, "SOURCES.yaml: cloudflare/security-audit-skill at the pinned commit, MIT, Cloudflare's copyright",
           "https://github.com/cloudflare/security-audit-skill" in blk and
           "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8" in blk and "MIT" in blk and "Cloudflare, Inc." in blk, blk)
    lic = read("skills/security-audit/LICENSE")
    record(G, "the LICENSE file is the MIT text with Cloudflare's notice", lic.startswith("MIT License") and
           "Copyright (c) 2025-2026 Cloudflare, Inc." in lic and "Permission is hereby granted, free of charge" in lic)
    sk = read("skills/security-audit/SKILL.md")
    record(G, "SKILL.md keeps its name and gains the section 'Under MOADIX' (gate as parent, three roles, the "
              "evidence directory, no execution)",
           re.search(r"^name: security-audit$", sk, re.M) and "## Under MOADIX" in sk and
           ".sdlc/cache/verify/<phase>/security-audit/<role>/evidence/" in sk and "Target code never runs" in sk)
    up = read("skills/security-audit/MOADIX-UPSTREAM.sha256")
    record(G, "MOADIX-UPSTREAM.sha256: SKILL.md modified, every other file verbatim; the upstream tests are not "
              "vendored", up.count("  modified  ") == 1 and "  modified  SKILL.md  " in up and
           up.count("  verbatim  ") == 17 and not os.path.exists(os.path.join(d, "validate-findings.test.cjs")))
    man = read("gate/config/phase-manifest.yaml")
    record(G, "the phase manifest lists security-audit in phase 9", re.search(
        r'label: "9"\n    name: Security Verification\n    skills:\n      - security-audit', man))
    ok = True
    for a in ("sa-hunter", "sa-coverage-critic", "sa-verifier"):
        t = read("agents/%s.md" % a)
        ok = ok and re.search(r"^tools: Read, Grep, Glob, Bash, Write, Skill$", t, re.M) and \
            "moadix:security-audit" in t and "verdict" in t
    record(G, "three agents (sa-hunter, sa-coverage-critic, sa-verifier) with the method skill and no Agent, Edit or "
              "MCP tools", ok)


# ------------------------------------------------------------------ schedule
def test_schedule():
    G = "schedule"
    s = product("s18s", "s18s")
    record(G, "size S: SV18 is off by default, so no audit role is scheduled in phase 9",
           not [n for n in scheduled(s) if n.startswith("sa-")], scheduled(s))
    t = product("s18t", "s18t", turn_on=True)
    record(G, "size S with the operator's turn_on [SV18]: the three roles are scheduled",
           [n for n in scheduled(t) if n.startswith("sa-")] == ["sa-coverage-critic", "sa-hunter", "sa-verifier"],
           scheduled(t))
    m = product("s18m", "s18m", size="M")
    record(G, "size M: on by default", [n for n in scheduled(m) if n.startswith("sa-")] ==
           ["sa-coverage-critic", "sa-hunter", "sa-verifier"], scheduled(m))
    record(G, "phase B: the roles run there too (topic BL16 at size M)",
           {"sa-hunter", "sa-coverage-critic", "sa-verifier"} <= set(scheduled(m, "B")), scheduled(m, "B"))
    record(G, "phase 8: not scheduled", not [n for n in scheduled(m, "8") if n.startswith("sa-")])
    n = product("s18n", "s18n", size="M")
    E.write(n, ".sdlc/config/coverage-overrides.yaml", "na:\n  - topic: SV18\n    reason: audited elsewhere\n")
    E.commit(n, "operator N/A")
    record(G, "size M with the operator's recorded N/A for SV18: not scheduled",
           not [x for x in scheduled(n) if x.startswith("sa-")], scheduled(n))
    d, why, prompt = launch(m, "moadix:sa-hunter")
    record(G, "the hunter's brief: the method skill, standard profile, the whole repository, every top-level entry, "
              "the evidence path under security-audit/",
           d == "allow" and "moadix:security-audit" in prompt and "profile standard" in prompt and
           all("\n- %s\n" % x in prompt for x in TOP) and
           ".sdlc/cache/verify/9/security-audit/sa-hunter/evidence/findings.json" in prompt and
           "never built, tested or run" in prompt, short(why + prompt[:600]))
    record(G, "the schedule and brief are written under .sdlc/cache/verify/9/security-audit/sa-hunter",
           os.path.isfile(os.path.join(m, ".sdlc", "cache", "verify", "9", "security-audit", "sa-hunter",
                                       "schedule.json")))
    return m


# ------------------------------------------------------------------ order and evidence
def test_order(p):
    G = "order"
    d, why, _ = launch(p, "moadix:sa-coverage-critic")
    record(G, "the critic is refused before the hunter's evidence holds, and the reply says the order",
           d == "deny" and "run in order" in why and "sa-hunter" in why, why)
    d, why, _ = launch(p, "moadix:sa-verifier")
    record(G, "the verifier is refused before the hunter and a clean critic", d == "deny" and "sa-hunter" in why, why)
    hunt(p, ledger=LEDGER[:1])
    rc, out = run_check(p)
    record(G, "a ledger with no unit for tests/, README.md or .gitignore fails and names them",
           rc != 0 and "the ledger has no unit for tests" in out and "README.md" in out, short(out))
    hunt(p, ledger=[dict(LEDGER[1], reason="")] + LEDGER[:1] + LEDGER[2:])
    rc, out = run_check(p)
    record(G, "an out_of_scope unit with no reason fails", rc != 0 and "out_of_scope with no reason" in out,
           short(out))
    hunt(p, cands=[dict(CANDS[0], citations=["src/notes.ts:99"])])
    rc, out = run_check(p)
    record(G, "a candidate citing a line that does not exist fails", rc != 0 and "candidate SA-1" in out, short(out))
    hunt(p, cands=[dict(CANDS[0], id="X-1")])
    rc, out = run_check(p)
    record(G, "a candidate id that is not SA-<n> fails", rc != 0 and "is not SA-<n>" in out, short(out))
    hunt(p)
    d, why, prompt = critique(p, gaps=[{"id": "G1", "paths": ["src/notes.ts"], "why": "the error path of save() has "
                                        "no unit", "citations": ["src/notes.ts:2"]}])
    record(G, "after good hunter evidence the critic launches, briefed on the hunter's units",
           d == "allow" and "- U1 [covered]" in prompt and "- U3 [out_of_scope]" in prompt, short(why + prompt[:300]))
    rc, out = run_check(p)
    record(G, "a gap blocks and says to send the hunter round again", rc != 0 and "coverage gap G1" in out and
           "sa-hunter again" in out, short(out))
    d, why, _ = launch(p, "moadix:sa-verifier")
    record(G, "the verifier is refused while the critic has a gap", d == "deny" and "sa-coverage-critic" in why and
           "clean" in why, why)
    d, why, prompt = launch(p, "moadix:sa-hunter")
    record(G, "the hunter's next brief lists the critic's gap", d == "allow" and "G1 (src/notes.ts)" in prompt,
           short(prompt[-1200:]))
    write_ev(p, "9", "sa-hunter", stamp(p, "sa-hunter", prompt, reviewed=TOP, ledger=LEDGER, candidates=CANDS))
    rc, out = run_check(p)
    record(G, "a new ledger that does not cover the gap fails",
           rc != 0 and "gap G1 is not covered by a unit naming it" in out, short(out))
    write_ev(p, "9", "sa-hunter", stamp(p, "sa-hunter", prompt, reviewed=TOP, candidates=CANDS, ledger=LEDGER + [
        {"unit": "U4", "surface": "save error path", "boundary": "visitor -> store", "class": "error handling",
         "paths": ["src/notes.ts"], "status": "covered", "gap": "G1"}]))
    rc, out = run_check(p)
    record(G, "the critic's old evidence is stale once the hunter's evidence changed",
           "sa-coverage-critic" in out and "changed since" in out, short(out))
    d, why, _ = critique(p)
    rc, out = run_check(p)
    record(G, "a clean critic pass (no gaps) is accepted; the verifier is still missing",
           d == "allow" and "sa-verifier" in out and "not launched" in out and "coverage gap" not in out, short(out))


def test_block(p):
    G = "block"
    d, why, prompt = verdicts(p, REC_LOW[:1])
    record(G, "the verifier's brief lists every candidate", d == "allow" and "- SA-1 (unit U1" in prompt and
           "- SA-2 (unit U1" in prompt, short(why + prompt[-900:]))
    rc, out = run_check(p)
    record(G, "a candidate with no record fails", rc != 0 and "candidate SA-2 has no record" in out, short(out))
    verdicts(p, [dict(REC_LOW[0]), dict(REC_LOW[1], severity="low")])
    rc, out = run_check(p)
    record(G, "a severity on a record that is not confirmed fails", rc != 0 and "only confirmed records have one" in out,
           short(out))
    verdicts(p, REC_LOW)
    rc, out = run_check(p)
    record(G, "confirmed low and rejected: the audit passes", rc == 0, short(out))
    verdicts(p, [dict(REC_LOW[0], severity="high"), REC_LOW[1]])
    rc, out = run_check(p)
    record(G, "a confirmed high record blocks", rc != 0 and "SA-1 confirmed high" in out, short(out))
    c = E.prompt(p, "WAIVE sa-verifier.SA-1 reason=accepted %s" % E.fresh())
    record(G, "a confirmed high record is not waivable", "NOT recorded" in c or "not waivable" in c.lower() or
           "unwaivable" in c.lower(), short(c))
    verdicts(p, [dict(REC_LOW[0], status="needs_validation", severity=None, blocker="needs a run with 1e6 notes",
                      validation_plan="local fixture"), REC_LOW[1]])
    rc, out = run_check(p)
    record(G, "a needs_validation record blocks until triaged or waived", rc != 0 and "SA-1 needs validation" in out and
           "sf-triager" in out and "WAIVEs sa-verifier.SA-1" in out, short(out))
    record(G, "sf-triager is now scheduled for it", "sf-triager" in scheduled(p), scheduled(p))
    d, why, tprompt = launch(p, "moadix:sf-triager")
    record(G, "the triager's brief lists SA-1 with its blocker", d == "allow" and "- SA-1:" in tprompt and
           "needs a run with 1e6 notes" in tprompt, short(why + tprompt[-800:]))
    tri = {"triage": [{"id": "SA-1", "assessment": "rejected", "citations": ["src/notes.ts:2"],
                       "reasoning": "the store is per request"}], "reviewed": ["src/notes.ts"]}
    tdir = os.path.join(p, ".sdlc", "cache", "verify", "9", "sf-triager", "evidence")
    os.makedirs(tdir, exist_ok=True)
    with open(os.path.join(tdir, "findings.json"), "w") as f:
        json.dump(stamp(p, "sf-triager", tprompt, **tri), f)
    rc, out = run_check(p)
    record(G, "the triager rejects it: the audit passes", rc == 0, short(out))
    tri["triage"][0].update(assessment="confirmed", severity="critical")
    with open(os.path.join(tdir, "findings.json"), "w") as f:
        json.dump(stamp(p, "sf-triager", tprompt, **tri), f)
    rc, out = run_check(p)
    record(G, "the triager confirms it critical: it blocks and is not waivable",
           rc != 0 and "confirmed critical by moadix:sf-triager" in out, short(out))
    os.unlink(os.path.join(tdir, "findings.json"))
    c = E.prompt(p, "WAIVE sa-verifier.SA-1 reason=accepted-for-now %s" % E.fresh())
    record(G, "WAIVE sa-verifier.SA-1 records for an untriaged needs_validation record", "recorded" in c and
           "NOT recorded" not in c, short(c))
    rc, out = run_check(p)
    record(G, "after the waiver the audit passes", rc == 0, short(out))


def test_restrict(p):
    G = "restrict"
    d, why = as_verifier(p, "sa-hunter", "Skill", {"skill": "moadix:security-audit"})
    record(G, "an audit role loads its method skill", d == "allow", why)
    d, why = as_verifier(p, "sa-hunter", "Skill", {"skill": "moadix:code-review"})
    record(G, "any other skill is refused", d == "deny" and "only its method skill" in why, why)
    d, why = as_verifier(p, "sa-verifier", "Write", {"file_path": os.path.join(p, "src", "x.ts"), "content": "x"})
    record(G, "writing outside its evidence directory is refused", d == "deny", why)
    d, why = as_verifier(p, "sa-hunter", "Bash", {"command": "npm test"})
    record(G, "running target code is refused (read-only Bash)", d == "deny" and "read-only" in why, why)
    d, why = as_verifier(p, "sa-hunter", "Agent", {"subagent_type": "moadix:sa-verifier", "prompt": "x"})
    record(G, "an audit role cannot start agents", d == "deny", why)
    d, why = as_verifier(p, "sa-verifier", "Write", {"file_path": os.path.join(edir(p, "9", "sa-verifier"),
                                                                               "findings.json"), "content": "{}"})
    record(G, "it writes its own evidence file", d == "allow", why)


def test_docs():
    G = "docs"
    rep = read("docs/release-0.9.14-report.md") if os.path.exists(os.path.join(REPO, "docs/release-0.9.14-report.md")) \
        else ""
    record(G, "the report covers the vendoring, the three roles, blocking, the tests and the Terminal-only list",
           all(k in rep for k in ("c1c8a8c", "sa-hunter", "needs_validation", "rel0914", "Terminal")))
    record(G, "INSTALL has the 0.9.14 section", "## Updating from 0.9.13 to 0.9.14" in read("docs/INSTALL.md"))
    record(G, "README lists the suite", "rel0914" in read("README.md"))
    record(G, "the plan's row 10 says 0.9.14 built release 4", "0.9.14 built" in read("docs/ROUND-0.9-PLAN.md"))
    ver = json.loads(read(".claude-plugin/plugin.json"))["version"]
    record(G, "the version is 0.9.14 or later", tuple(int(x) for x in ver.split(".")) >= (0, 9, 14), ver)
    record(G, "run-all.sh lists the suite", "rel0914|fixture|tests/rel0914/run.py" in read("tests/run-all.sh"))
    cov = read("commands/coverage.md")
    record(G, "the coverage guide lists SV18 and BL16", "SV18" in cov and "BL16" in cov)


def main():
    want = set(sys.argv[1:])
    if not want or "vendor" in want:
        test_vendor()
    p = None
    if not want or want & {"schedule", "order", "block", "restrict"}:
        p = test_schedule()
    if p and (not want or want & {"order", "block"}):
        test_order(p)
        if not want or "block" in want:
            test_block(p)
    if p and (not want or "restrict" in want):
        test_restrict(p)
    if not want or "docs" in want:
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
