"""0.9.2 (Amendment 4 proposal 8, decided 2026-12-04; task-tracker MF-42, MF-44, MF-73): the fix lane.

A later phase (8, 9, 10a, 10b, 10c) fixes the defect it finds in phase 7's code without REOPEN 7. The hook lets
it write phase 7's code paths and the test paths (pathmap.LANE_GLOBS; never phase 7's documents). Every commit of
the phase's range that changes a path the phase does not own is a LANE COMMIT, and check-lane-<phase> holds the
phase until each one is clean and proven:

  entry     the commit message carries `Fix-Lane: <entry>`, an entry of the phase's defect register that exists
            in the phase's documents at the commit: DEF-n in phases 8 and 10 (TS16), SF-n, SEC-n or a CVE in phase 9
  shape     the fix together with its test, never only the test: at least one test file and one other file.
            A dependency override, a lockfile change or a Dockerfile pin (only those files) may instead name its
            failing check, `Fix-Lane-Check: <validator id>`: that check's recorded result failed on an ancestor of
            the commit and passes on the commit or after it (the gate's check history)
  limits    the hotfix lane's (Amendment 4 section 1): at most 10 files and 300 changed lines; package.json may
            change devDependencies and overrides only (MF-44), so no new runtime dependency; no auth, payment or
            tenancy module unless the operator waived it (WAIVE FIX-LANE-<commit> reason=... <code>). oasdiff and
            squawk come with the hotfix lane (round 0.9, row 10)
  proof     the test fails at the parent and passes at the commit: the gate runs the product's tests (the confined
            `tests` gate, product-tools.yaml tests.command) on the parent's tree with the commit's test files, then
            on the commit. The result is cached by commit.

With a lane commit in the phase, check-lane also re-runs phase 7's exec checks at HEAD (gate/v1/check_lane.py).
A proven commit gets a `FIX-LANE <phase>` gate action (gate/auto.py journal, countersigned by the next code).
Phase 7's code reviewer and TypeScript reviewer review the lane's files before the phase closes (verify.scheduled,
roles with `lane: true`), and the weakening check (gate/weakening.py) reads every lane commit like any other.
"""
import json
import os
import re
import subprocess
import tempfile

from . import pathmap, state, weakening

ENTRY = re.compile(r"^Fix-Lane:[ \t]*(\S+)[ \t]*$", re.M)
CHECK = re.compile(r"^Fix-Lane-Check:[ \t]*(\S+)[ \t]*$", re.M)
ENTRY_FORMS = {"register": re.compile(r"^DEF-\d{1,4}$"),
               "security": re.compile(r"^(?:SF-\d{1,4}|SEC-\d{1,4}|CVE-\d{4}-\d{4,})$")}
SCANNER_FILES = re.compile(r"(?:^|/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|Dockerfile[^/]*|"
                           r"docker-compose\.ya?ml|compose\.ya?ml)$|^compose/")
SENSITIVE = re.compile(r"(?i)(?:auth|login|logout|session|passw|credential|oauth|token|payment|billing|checkout|"
                       r"invoice|stripe|refund|payout|tenant|tenancy)")
PACKAGE_KEYS = ("devDependencies", "overrides")
MAX_FILES = 10
MAX_LINES = 300
PROPOSALS = ".sdlc-proposals/"  # an agent's proposal is never the fix (MF-95 counts docs/ and .gitignore)
CACHE = "lane"
GATE_STATE = re.compile(r"^\.sdlc/|^\.sdlc-proposals/")  # the gate's own state: never a lane path


def _changed(root, c):
    return [f for f in _git(root, "diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "--root",
                            c).splitlines() if f and not GATE_STATE.search(f)]


def _git(root, *args, env=None, check=True):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, env=env, timeout=120)
    if check and p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout


def _owned_here(st, label, rel):
    phases = pathmap.scope_phases(st.get("mode"), st.get("feature"))
    ids = {lab: pid for pid, lab, _n, _p in phases}
    return ids.get(label) in pathmap.phase_owners(rel, phases)


def _lane_path(st, label, rel):
    """A path that makes a commit a fix-lane commit: one phase `label` does not own. 0.9.15 (task-tracker MF-86): a
    path no phase owns and every phase may write (pathmap.ALWAYS_ALLOW: docs/, .gitignore, README.md, CLAUDE.md) is
    not code, so it never makes a commit a lane commit, and needs no Fix-Lane trailer."""
    if _owned_here(st, label, rel):
        return False
    return not _exempt(st, rel)


def _exempt(st, rel):
    """MF-86's exempt paths: ones no phase owns and every phase may write (docs/, .gitignore, README.md, CLAUDE.md)."""
    phases = pathmap.scope_phases(st.get("mode"), st.get("feature"))
    return pathmap.any_glob(pathmap.ALWAYS_ALLOW, rel) and not pathmap.phase_owners(rel, phases)


def entry_kind(label):
    return "security" if label == pathmap.SECURITY else "register"


def lane_commits(root, st, label):
    """[(commit, [changed paths])] of the range whose commit changes a path phase `label` does not own."""
    from . import verify
    if label not in pathmap.LANE:
        return []
    out = []
    for c in weakening.commits(root, verify.base_commit(st, label), "HEAD"):
        files = _changed(root, c)
        if any(_lane_path(st, label, f) for f in files):
            out.append((c, files))
    return out


def files(root, st, label):
    """Every path the phase's lane commits change (the reviewers' required paths)."""
    return sorted({f for _c, fs in lane_commits(root, st, label) for f in fs if _lane_path(st, label, f)})


def _numstat(root, c):
    n, lines = 0, 0
    for ln in _git(root, "diff-tree", "--no-commit-id", "--numstat", "--no-renames", "-r", "--root", c).splitlines():
        a, d, p = (ln.split("\t", 2) + ["", ""])[:3]
        if GATE_STATE.search(p):
            continue
        n += 1
        lines += (int(a) if a.isdigit() else 0) + (int(d) if d.isdigit() else 0)
    return n, lines


def _json_at(root, rev, path):
    p = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (rev, path)], capture_output=True, text=True)
    if p.returncode != 0:
        return {}
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _entry_exists(root, c, label, entry):
    """The entry is defined in the phase's documents at the commit (a heading or a table row naming it)."""
    pats = [g for _i, lab, _n, globs in pathmap.PHASES if lab == label for g in globs if g.startswith("sdlc/")]
    if label != pathmap.SECURITY:
        pats += [g for _i, lab, _n, globs in pathmap.PHASES if lab == pathmap.LANE[0] for g in globs
                 if g.startswith("sdlc/")]
    rx = re.compile(r"^(?:#{2,4}[ \t]+|\|[ \t]*)%s\b" % re.escape(entry), re.M)
    for path in _git(root, "ls-tree", "-r", "--name-only", c).splitlines():
        if pathmap.any_glob(pats, path):
            p = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (c, path)], capture_output=True, text=True,
                               errors="replace")
            if p.returncode == 0 and rx.search(p.stdout):
                return path
    return None


def judge(root, st, label, c, changed):
    """{commit, entry, kind, check, tests, files, lines, problems}: the commit's shape, entry and limits."""
    msg = _git(root, "log", "-1", "--format=%B", c)
    out = {"commit": c, "entry": None, "kind": None, "check": None, "tests": [], "problems": []}
    pr = out["problems"]
    m = ENTRY.search(msg)
    form = ENTRY_FORMS[entry_kind(label)]
    if not m:
        pr.append("no `Fix-Lane: <entry>` trailer naming the defect it fixes")
    elif not form.match(m.group(1)):
        pr.append("Fix-Lane %s is not a %s entry (%s)" % (m.group(1), "phase 9 finding" if entry_kind(label) ==
                                                         "security" else "defect register", form.pattern))
    else:
        out["entry"] = m.group(1)
        where = _entry_exists(root, c, label, m.group(1))
        if not where:
            pr.append("Fix-Lane %s is not defined in the phase's documents at the commit (a heading or table row "
                      "naming it)" % m.group(1))
        out["entry_doc"] = where
    n, lines = _numstat(root, c)
    out["files"], out["lines"] = n, lines
    if n > MAX_FILES or lines > MAX_LINES:
        pr.append("%d files and %d changed lines; the lane allows at most %d files and %d lines (a larger change is "
                  "REOPEN 7)" % (n, lines, MAX_FILES, MAX_LINES))
    tests = [f for f in changed if weakening.TEST_PATH.search(f)]
    other = [f for f in changed if not weakening.TEST_PATH.search(f) and _lane_path(st, label, f)]
    out["tests"] = tests
    if "package.json" in changed:
        before, after = _json_at(root, c + "^", "package.json"), _json_at(root, c, "package.json")
        if before is None or after is None:
            pr.append("package.json is not valid JSON on both sides of the commit")
        else:
            moved = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k) and k not in
                           PACKAGE_KEYS)
            if moved:
                pr.append("package.json changes %s; the lane may change only %s (MF-44)" % (
                    ", ".join(moved), " and ".join(PACKAGE_KEYS)))
    sens = [f for f in other if SENSITIVE.search(f)]
    if sens:
        wid = next((w["id"] for w in st.get("waivers") or [] if str(w["id"]).startswith("FIX-LANE-") and
                    len(str(w["id"])) >= 16 and c.startswith(str(w["id"])[len("FIX-LANE-"):].lower())), None)
        if not wid:
            pr.append("it changes %s (auth, payment or tenancy); the operator waives that commit first: WAIVE "
                      "FIX-LANE-%s reason=<why> <code>" % (", ".join(sens[:3]), c[:12]))
        out["waiver"] = wid
    cm = CHECK.search(msg)
    if other and all(SCANNER_FILES.search(f) for f in other) and cm:
        out["kind"], out["check"] = "check", cm.group(1)
    elif not other and not [f for f in changed if not weakening.TEST_PATH.search(f) and _exempt(st, f) and
                            not f.startswith(PROPOSALS)]:
        # 0.9.17 (task-tracker MF-95): MF-86's exemption applies to the ownership rule only (docs/ and .gitignore never
        # make a commit a lane commit). A lane commit whose fix is in an exempt file, with its test, is a fix: its
        # test still has to fail at the parent.
        pr.append("it changes only tests: the lane carries the fix together with its test, never only the test")
    elif not tests:
        pr.append("it carries no test: the fix comes with a test that fails before it (or, for a dependency "
                  "override, a lockfile change or a Dockerfile pin, a `Fix-Lane-Check: <validator>` trailer)")
    else:
        out["kind"] = "test"
    return out


# ---------------------------------------------------------------- proof
def cache_path(root, c):
    return os.path.join(root, state.SDLC, "cache", CACHE, "%s.json" % c)


def _tree_with_tests(root, c, tests):
    """The parent's tree with the commit's versions of `tests` (a temporary index; nothing in the work tree)."""
    with tempfile.TemporaryDirectory(prefix="moadix-lane-") as d:
        env = dict(os.environ, GIT_INDEX_FILE=os.path.join(d, "index"))
        _git(root, "read-tree", c + "^", env=env)
        for t in tests:
            ls = _git(root, "ls-tree", c, "--", t).split()
            if ls:
                _git(root, "update-index", "--add", "--cacheinfo", "%s,%s,%s" % (ls[0], ls[2], t), env=env)
            else:
                _git(root, "update-index", "--force-remove", "--", t, env=env)
        return _git(root, "write-tree", env=env).strip()


def _run_tests(root, st, label, treeish):
    """(failed: bool, summary). Raises when the run says nothing about the product (UNKNOWN)."""
    import importlib
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "v1"))
    check_exec = importlib.import_module("check_exec")
    fails, notes, _data, _dest = check_exec.run_gate(root, st, "tests", label, treeish=treeish)
    return bool(fails), "; ".join((fails or notes or ["passed"])[:3])[:400]


def _unit_targets(root):
    """The unit-level targets of product-tests.yaml (what /moadix:run-tests runs), [] when it declares none."""
    import importlib
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "v1"))
    check_exec = importlib.import_module("check_exec")
    try:
        targets, _notes = check_exec.dev_targets(root, check_exec._pt(root))
    except Exception:  # noqa: BLE001 - an unreadable file is the dev-tests run's own failure, reported there
        return ["?"]
    import hlib
    if not os.path.exists(hlib.config_path(root, "product-tests.yaml")):
        return []  # without the file, dev_targets falls back to tests.command, which the lane already ran
    return [t[0] for t in targets]


def _run_units(root, st, label, treeish):
    """(failed: bool, summary) of every unit target at `treeish`. Raises when the run says nothing (UNKNOWN)."""
    import importlib
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "v1"))
    check_exec = importlib.import_module("check_exec")
    fails, notes, _data, _dest = check_exec.run_gate(root, st, "dev-tests", label, treeish=treeish)
    return bool(fails), "; ".join((fails or notes or ["passed"])[:3])[:400]


def _full_suite(root, st, label, c):
    """None when every unit target passes at the commit (or there is none), else why not. A lane commit must pass
    the product's full unit suite on its own tree, not only tests.command."""
    units = _unit_targets(root)
    if not units:
        return None, ""
    failed, summary = _run_units(root, st, label, c)
    if failed:
        return "a unit target fails at the commit (%s)" % summary, ""
    return None, " and every unit target (%s) passes there" % ", ".join(units)


def history_path(root):
    return os.path.join(root, state.SDLC, "cache", "check-history.jsonl")


def record_history(root, commit, results):
    """Called by the validator worker after a run: each validator's result on the commit."""
    os.makedirs(os.path.dirname(history_path(root)), exist_ok=True)
    with open(history_path(root), "a") as f:
        for r in results:
            if r.get("result") in ("pass", "fail"):
                f.write(json.dumps({"commit": commit, "validator": r["validator"], "result": r["result"]}) + "\n")


def _history(root):
    out = []
    try:
        with open(history_path(root)) as f:
            for ln in f:
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def _is_ancestor(root, a, b):
    return subprocess.run([state.GIT, "-C", root, "merge-base", "--is-ancestor", a, b],
                          capture_output=True).returncode == 0


def prove(root, st, label, j):
    """(True, detail) | (False, detail) | (None, detail: not yet known). Cached when decided."""
    c = j["commit"]
    try:
        with open(cache_path(root, c)) as f:
            cached = json.load(f)
        if cached.get("kind") == j["kind"]:
            return cached["ok"], cached["detail"]
    except (OSError, ValueError):
        pass
    if j["kind"] == "check":
        hist = _history(root)
        failed = [h for h in hist if h["validator"] == j["check"] and h["result"] == "fail" and h["commit"] != c and
                  _is_ancestor(root, h["commit"], c)]
        passed = [h for h in hist if h["validator"] == j["check"] and h["result"] == "pass" and
                  _is_ancestor(root, c, h["commit"])]
        if not failed:
            return False, "%s has no recorded FAIL before the commit, so it does not show the defect" % j["check"]
        if not passed:
            return None, "waiting for %s's result on the commit or after it (the next validator run)" % j["check"]
        res = (True, "%s failed at %s and passes at %s" % (j["check"], failed[-1]["commit"][:12],
                                                          passed[-1]["commit"][:12]))
        why, more = _full_suite(root, st, label, c)
        res = (False, why) if why else (True, res[1] + more)
    else:
        tree = _tree_with_tests(root, c, j["tests"])
        before, bsum = _run_tests(root, st, label, tree)
        if not before:
            res = (False, "the commit's tests PASS on its parent, so they do not show the defect (%s)" % bsum)
        else:
            after, asum = _run_tests(root, st, label, c)
            res = (False, "the commit's tests FAIL at the commit itself (%s)" % asum) if after else \
                (True, "the tests fail at the parent (%s) and pass at the commit" % bsum)
            if res[0]:
                why, more = _full_suite(root, st, label, c)
                res = (False, why) if why else (True, res[1] + more)
    os.makedirs(os.path.dirname(cache_path(root, c)), exist_ok=True)
    with open(cache_path(root, c), "w") as f:
        json.dump({"ok": res[0], "detail": res[1], "kind": j["kind"]}, f)
    return res


def check(root, st, label):
    """[(commit, ok True|False|None, text)] for every lane commit of the phase."""
    out = []
    for c, changed in lane_commits(root, st, label):
        j = judge(root, st, label, c, changed)
        if j["problems"]:
            out.append((c, False, "; ".join(j["problems"]), j))
            continue
        try:
            ok, detail = prove(root, st, label, j)
        except Exception as e:  # the run said nothing about the product: unknown, never a pass
            ok, detail = None, "the proof could not run: %s: %s" % (type(e).__name__, str(e)[:200])
        out.append((c, ok, detail, j))
    return out


def recorded(st):
    return {str(x.get("commit")) for x in st.get("_fix_lane") or []}


def to_record(root, st, label):
    """Payloads of the FIX-LANE actions for proven lane commits the state does not hold yet."""
    if label not in pathmap.LANE:
        return []
    have = recorded(st)
    out = []
    for c, ok, detail, j in check(root, st, label):
        if ok and c not in have:
            out.append({"phase": label, "commit": c, "entry": j["entry"], "entry_doc": j.get("entry_doc"),
                        "kind": j["kind"], "check": j.get("check"), "tests": j["tests"], "files": j["files"],
                        "lines": j["lines"], "proof": detail, "waiver": j.get("waiver")})
    return out
