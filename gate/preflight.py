"""The gate's preflight before the critic (0.9.5, increment 5 of docs/ROUND-0.9-PLAN.md; task-tracker SI-4, MF-41).

task-tracker adopted SI-4 as a standing instruction: before every gap-critic run, run all the gate's linters and fix
their FAILs. The gate now runs it itself. When the agent launches the gap critic (gate/verify.py on_agent_launch) or
calls /moadix:request-review (gate/autoval.py), the gate runs:

  the phase's contract lints   coverage, discovery, adr, trace (+ ears in 2 and B, cite in 1): gate/contract.py run
  static traceability          from phase 7 on (MF-47, MF-48, task-tracker seq 70): the task format check-traceability
                               applies at phase 8 (Design, a design that exists, Satisfies SEC-IDs, every story
                               implemented by a task), and every test case in the committed test files named after a
                               story, an SF-n or a SEC-ID, read from the source, not from a test run
  proposal lints               every file in .sdlc-proposals/ checked as ADOPT or WITH-WAIVERS would check it
                               (MF-32, MF-33, MF-74, MF-80): gate/adopt.py lint

and refuses the launch or the call while any line FAILs, printing every FAIL line. MINOR and UNKNOWN never refuse.
0.9.16 (task-tracker D-9): the lines of a check the operator's DECIDE ruled broken (effect proceed-past, on a
broken-check item naming the check) are left out, only for that check and only in that phase: the contract lints are
check-contract-<phase>, static traceability is check-traceability. The proposal lints belong to no check and stay.
A preflight that cannot run is a FAIL line of its own: the refusal is the fail-closed side, and the fix is to commit
what the agent has, not to wait.
"""
import os
import re
import subprocess

from . import pathmap

TRACE_FROM = "7"
CODE = re.compile(r"\.(?:[cm]?[jt]sx?|py)$")
TEST_FILE = re.compile(r"(?:^|/)(?:tests?|__tests__|ui-tests|e2e)/|\.(?:test|spec)\.[cm]?[jt]sx?$|"
                       r"(?:^|/)test_[^/]*\.py$|_test\.py$")
JS_CASE = re.compile(r"""\b(describe|context|it|test)(?:\.(?:only|skip|todo|concurrent|each\([^)]*\)))?\s*\(\s*"""
                     r"""(['"`])((?:\\.|(?!\2).)*)\2""")
PY_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+(test\w*)\s*\(")
PY_CLASS = re.compile(r"^(\s*)class\s+(\w+)")
MAX_LINES = 40
# The suites written before 0.9.5 build fixtures whose linters fail on purpose and launch the critic or call
# request-review anyway, to test something else; they run with MOADIX_FIXTURE_NO_PREFLIGHT set
# (tests/lib/fixtures.py), and tests/rel095 runs with the preflight on. Honoured only in a fixture's copy of the
# gate, which has _testguard.py; managed/install.sh refuses to install a gate that has one.
FIXTURE = os.path.exists(os.path.join(os.path.dirname(os.path.realpath(__file__)), "_testguard.py"))


def traces(label):
    """True from phase 7 on (onboarding's B never)."""
    return label in pathmap.LABELS and label != "B" and pathmap.LABELS.index(label) >= pathmap.LABELS.index(TRACE_FROM)


CONTRACT_CHECK = "check-contract-%s"
TRACE_CHECK = "check-traceability"


def ruled_broken(st, label):
    """{check id: the DECIDE answer} for the checks the operator's DECIDE ruled broken in phase `label`."""
    return {str(a.get("check")): a for a in ((st or {}).get("_decisions") or {}).values()
            if a.get("effect") == "proceed-past" and str(a.get("phase")) == str(label) and a.get("check")}


def run(root, st, label, left_out=None):
    """Every FAIL line of the preflight for phase `label` (empty when it passes). `left_out`, a list, receives one
    line for each check whose FAIL lines a DECIDE ruling leaves out."""
    if FIXTURE and os.environ.get("MOADIX_FIXTURE_NO_PREFLIGHT"):
        return []  # a test fixture's gate only (managed/install.sh refuses a gate with _testguard.py)
    lines = []
    ruled = ruled_broken(st, label)

    def keep(check, found):
        a = ruled.get(check)
        if a is None or not found:
            return found
        if left_out is not None:
            left_out.append("NOTE %s was ruled broken by DECIDE %s (ledger seq %s): its %d FAIL line(s) are left out "
                            "of the preflight in phase %s" % (check, a.get("id"), a.get("seq"), len(found), label))
        return []
    try:
        from . import contract
        found = []
        for name, fails, _minors, _info, _unknown in contract.run(root, st, label):
            found += ["FAIL %s-lint: %s" % (name, x) for x in fails]
        lines += keep(CONTRACT_CHECK % label, found)
    except Exception as e:  # noqa: BLE001 -- a lint that cannot run is a FAIL, never a pass
        lines.append("FAIL preflight: the phase's contract lints could not run (%r)" % (e,))
    if traces(label) and not (st or {}).get("feature"):
        try:
            lines += keep(TRACE_CHECK, ["FAIL traceability: %s" % x for x in static_trace(root)])
        except Exception as e:  # noqa: BLE001
            lines.append("FAIL preflight: static traceability could not run (%r)" % (e,))
    try:
        from . import adopt
        lines += ["FAIL proposals: %s" % x for x in adopt.lint(root, st)]
    except Exception as e:  # noqa: BLE001
        lines.append("FAIL preflight: the proposal lints could not run (%r)" % (e,))
    return lines


def refusal(root, st, label, what):
    """The deny reason for `what` (the critic's launch, request-review), or None when the preflight passes."""
    lines = run(root, st, label)
    if not lines:
        return None
    shown = lines[:MAX_LINES]
    more = ["... and %d more" % (len(lines) - MAX_LINES)] if len(lines) > MAX_LINES else []
    return ("the gate's preflight (SI-4) refuses %s while %d FAIL line(s) are open in phase %s. Fix each, commit, "
            "and try again; `python3 -I \"${CLAUDE_PLUGIN_ROOT}/gate/contract.py\" preflight . %s` prints the same "
            "lines.\n%s" % (what, len(lines), label, label, "\n".join(shown + more)))


# ---------------------------------------------------------------- static traceability
def _tracked(root):
    r = subprocess.run(["/usr/bin/git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("git ls-files failed: %s" % r.stderr.decode(errors="replace").strip()[:200])
    return [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]


def test_files(root):
    return [p for p in _tracked(root) if CODE.search(p) and TEST_FILE.search(p) and "node_modules/" not in p]


def _strip_strings(line):
    return re.sub(r"""(['"`])(?:\\.|(?!\1).)*\1""", "''", line)


def cases(rel, text):
    """[(line, title, [enclosing titles])] for every test case of one file: `it(`/`test(` inside `describe(` blocks
    (JavaScript and TypeScript), and `def test_*` inside `class` blocks (Python)."""
    out = []
    if rel.endswith(".py"):
        stack = []
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            ind = len(line) - len(line.lstrip())
            while stack and ind <= stack[-1][0]:
                stack.pop()
            m = PY_DEF.match(line)
            if m:
                out.append((n, m.group(2), [t for _i, t in stack]))
                continue
            m = PY_CLASS.match(line)
            if m:
                stack.append((ind, m.group(2)))
        return out
    depth, stack = 0, []
    for n, line in enumerate(text.splitlines(), 1):
        while stack and depth < stack[-1][0]:
            stack.pop()
        for m in JS_CASE.finditer(line):
            kind, title = m.group(1), m.group(3)
            if kind in ("describe", "context"):
                stack.append((depth + 1, title))
            else:
                out.append((n, title, [t for _d, t in stack]))
        bare = _strip_strings(line)
        depth += bare.count("{") - bare.count("}")
        depth = max(depth, 0)
    return out


def static_trace(root):
    """check-traceability's static checks, from the documents and the committed test files (no test run)."""
    from .v1 import check_traceability as ct
    from .v1 import hlib
    try:
        groot = (hlib.load_paths_doc(root) or {}).get("governed_root") or ""
    except Exception:  # noqa: BLE001
        groot = ""
    d = os.path.join(root, groot, "sdlc")
    stories = ct.parse_prd(os.path.join(d, "02-prd.md"))
    tasks = ct.parse_tasks(os.path.join(d, "07-tasks.md"))
    errs = []
    if not tasks:
        errs.append("sdlc/07-tasks.md has no task (`### T-n — <title>` with **Implements stories:**, **Design:** and "
                    "**Satisfies SEC-IDs:** lines); phase 8's check-traceability reads it")
    else:
        errs += ct.task_problems(root, groot, tasks)
        errs += ct.story_task_problems(stories, tasks)
    tex = ct.traceability_exemptions(root)
    known = set(stories)
    for rel in test_files(root):
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for n, title, ctx in cases(rel, text):
            full = " ".join(ctx + [title])
            ids = [ct.norm_id(x) for x in ct.ID_RE.findall(full)]
            if not ids and not ct.FINDING_RE.search(full):
                if title in tex["untraced-case"] or full in tex["untraced-case"]:
                    continue
                errs.append("%s:%d %r cites no story, SF-n or SEC-ID. Name the test (or a describe block around "
                            "it) after what it verifies, e.g. 'US-001 ...', or record it as an untraced-case in "
                            "traceability-exemptions.yaml with a reason and an owner" % (rel, n, title[:70]))
            for sid in ids:
                if sid not in known and sid not in tex["unknown-story"]:
                    errs.append("%s:%d %r: tests reference %s, which is not a PRD story" % (rel, n, title[:70], sid))
    return errs
