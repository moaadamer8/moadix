#!/usr/bin/env python3
"""check-hotfix (MOADIX 0.9.11; Amendment 4 section 1, the hotfix lane): a hotfix's own checks.

    check_hotfix.py --phase <HF|11|12>

A hotfix (`HOTFIX <id> <code>`) keeps its documents in sdlc/hotfixes/<id>/ and runs three phases:

  HF  HF1 the incident brief (HF-*.md): Symptom, Severity, Blast radius, Requirement (the affected AC-n or BR-n,
          which the product's approved documents define), Reproduction and Failing test (the test files that show
          the defect).
      HF2 the failing test: the brief's tests FAIL on the hotfix's start commit (with only those tests added) and
          PASS at HEAD. Run in the gate's confined container, as the fix lane proves a commit (gate/lane.py).
      HF3 the limits: at most 10 files and 300 changed lines outside the documents; no new dependency
          (package.json may change only devDependencies and overrides); no migration, SQL, schema or API contract
          change (a hotfix that needs one is a feature); an auth, payment or tenancy module only under the
          operator's WAIVE HOTFIX-<id>.
      HF4, HF5, HF6 (the tests, the security delta and the regression) are check-exec-tests-HF and
          check-scanners-HF (gitleaks, semgrep, osv on the whole tree, stricter than the diff), and phase 7's
          reviewers review the files (check-verifiers-HF).
  11  HF7 the release record (11-*.md): Version, Deployed (a commit that contains the hotfix's HEAD at approval)
          and Rollback.
  12  HF8 the follow-up (12-*.md): Root cause, Why missed (why the earlier phases missed it), Product documents
          (the documents a later cycle updates, or `none` with a reason) and Regression test (a committed test
          path). Approved within 7 days of the release, else STATUS shows it overdue.

Exit 0 pass, 1 fail, 2 unknown.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

GATE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(GATE))
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from gate import lane, pathmap, state, xs  # noqa: E402

MAX_FILES, MAX_LINES = lane.MAX_FILES, lane.MAX_LINES
FIELD = r"(?im)^\s*[-*]?\s*\*\*%s:?\*\*:?[ \t]*(.*)$"
BRIEF = ("Symptom", "Severity", "Blast radius", "Requirement", "Reproduction", "Failing test")
RELEASE = ("Version", "Deployed", "Rollback")
FOLLOW = ("Root cause", "Why missed", "Product documents", "Regression test")
REQ_ID = re.compile(r"\b((?:AC|BR)-\d+(?:\.\d+)?)\b")
DOCS = xs.DOCS


def _git(root, *args, ok=False):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, errors="replace",
                       timeout=120)
    if p.returncode != 0 and not ok:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout if p.returncode == 0 else None


def folder(st):
    return "%s/%s" % (pathmap.HOTFIXES_DIR, pathmap.hotfix_id(st["feature"]))


def _doc(root, st, prefix):
    d = os.path.join(root, folder(st))
    try:
        names = sorted(n for n in os.listdir(d) if n.startswith(prefix) and n.endswith(".md"))
    except OSError:
        names = []
    if not names:
        return None, None
    rel = "%s/%s" % (folder(st), names[0])
    with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
        return rel, f.read()


def fields(text, names):
    out = {}
    for n in names:
        m = re.search(FIELD % re.escape(n), text)
        if m:
            v = m.group(1).strip()
            if not v:  # the value may be a list under the field
                rest = text[m.end():]
                items = []
                for ln in rest.splitlines()[1:]:
                    mm = re.match(r"^\s+[-*]\s+(.+)$", ln)
                    if mm:
                        items.append(mm.group(1).strip())
                    elif ln.strip():
                        break
                v = "\n".join(items)
            out[n] = v
    return out


def _placeholder(v):
    return not v or re.search(r"\{\{|\bTBD\b|\bTODO\b", v)


def _defined(root, rid):
    """The product's approved documents (sdlc/, not features or hotfixes) define the id (a heading, table row or
    bold lead naming it)."""
    rx = re.compile(r"(?m)^(?:#{1,4}[ \t]+|\|[ \t]*|\s*[-*][ \t]+\**)%s\b" % re.escape(rid))
    for d, dirs, fs in os.walk(os.path.join(root, "sdlc")):
        rel = os.path.relpath(d, root)
        if rel.startswith((pathmap.FEATURES_DIR, pathmap.HOTFIXES_DIR)):
            dirs[:] = []
            continue
        for n in fs:
            if n.endswith(".md"):
                with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                    if rx.search(f.read()):
                        return "%s/%s" % (rel, n)
    return None


def _paths(v):
    return [p.strip().strip("`") for p in re.split(r"[\n,]", v or "") if p.strip().strip("`")]


def check_brief(root, st, errs, notes):
    rel, text = _doc(root, st, "HF-")
    if rel is None:
        errs.append("HF1: no incident brief: %s/HF-brief.md (fields %s)" % (folder(st), ", ".join(BRIEF)))
        return None
    f = fields(text, BRIEF)
    for n in BRIEF:
        if _placeholder(f.get(n)):
            errs.append("HF1: %s has no %s" % (rel, n))
    ids = REQ_ID.findall(f.get("Requirement") or "")
    if f.get("Requirement") and not ids:
        errs.append("HF1: %s's Requirement names no AC-n or BR-n: a hotfix restores behaviour the product "
                    "already promised" % rel)
    for rid in ids:
        where = _defined(root, rid)
        if where:
            notes.append("HF1: %s is defined in %s" % (rid, where))
        else:
            errs.append("HF1: %s (in %s) is not defined in the product's approved documents" % (rid, rel))
    tests = _paths(f.get("Failing test"))
    for t in tests:
        if not os.path.isfile(os.path.join(root, t)):
            errs.append("HF1: the failing test %s is not committed" % t)
    return tests


def _cache(root, key):
    return os.path.join(root, state.SDLC, "cache", "hotfix-proof", "%s.json" % key)


def check_proof(root, st, tests, errs, notes, unknown):
    """HF2: the brief's tests fail on the start commit (those tests added) and pass at HEAD."""
    base, head = st.get("scope_base"), _git(root, "rev-parse", "HEAD").strip()
    if not base or not tests:
        return
    key = hashlib.sha256(json.dumps([base, head, sorted(tests)]).encode()).hexdigest()[:24]
    try:
        with open(_cache(root, key)) as f:
            ok, detail = json.load(f)
    except (OSError, ValueError):
        try:
            import tempfile
            with tempfile.TemporaryDirectory(prefix="moadix-hotfix-") as d:
                env = dict(os.environ, GIT_INDEX_FILE=os.path.join(d, "index"))
                subprocess.run([state.GIT, "-C", root, "read-tree", base], env=env, check=True, capture_output=True)
                for t in tests:
                    ls = (_git(root, "ls-tree", head, "--", t) or "").split()
                    if ls:
                        subprocess.run([state.GIT, "-C", root, "update-index", "--add", "--cacheinfo",
                                        "%s,%s,%s" % (ls[0], ls[2], t)], env=env, check=True, capture_output=True)
                tree = subprocess.run([state.GIT, "-C", root, "write-tree"], env=env, check=True, capture_output=True,
                                      text=True).stdout.strip()
            before, bsum = lane._run_tests(root, st, pathmap.HOTFIX, tree)
            if not before:
                ok, detail = False, "the failing tests PASS on the start commit, so they do not show the defect (%s)" % \
                    bsum
            else:
                after, asum = lane._run_tests(root, st, pathmap.HOTFIX, head)
                ok, detail = (False, "the tests still FAIL at HEAD (%s)" % asum) if after else \
                    (True, "the tests fail on the start commit (%s) and pass at HEAD" % bsum)
            os.makedirs(os.path.dirname(_cache(root, key)), exist_ok=True)
            with open(_cache(root, key), "w") as f:
                json.dump([ok, detail], f)
        except Exception as e:  # the run said nothing about the product: unknown, never a pass
            unknown.append("HF2: the proof could not run: %s: %s" % (type(e).__name__, str(e)[:200]))
            return
    (notes if ok else errs).append("HF2: %s" % detail)


def check_limits(root, st, errs, notes):
    """HF3: the lane's limits on the whole hotfix (start commit to HEAD)."""
    base = st.get("scope_base")
    if not base:
        errs.append("HF3: the hotfix has no start commit")
        return
    head = _git(root, "rev-parse", "HEAD").strip()
    pz = st.get("_paused") or {}
    if pz.get("head") and pz["head"] != base and subprocess.run(
            [state.GIT, "-C", root, "merge-base", "--is-ancestor", pz["head"], head], capture_output=True).returncode == 0:
        # 0.9.12: the hotfix starts from the last release; the paused feature's work is not part of it
        errs.append("HF3: the hotfix's history holds the paused feature %s's work (commit %s): a hotfix ships only "
                    "its fix, from the last release" % (pz.get("feature"), pz["head"][:12]))
    n, lines, changed = 0, 0, []
    for ln in _git(root, "diff", "--numstat", "--no-renames", base, head).splitlines():
        a, d, p = (ln.split("\t", 2) + ["", ""])[:3]
        if DOCS.search(p) or lane.GATE_STATE.search(p):
            continue
        n += 1
        lines += (int(a) if a.isdigit() else 0) + (int(d) if d.isdigit() else 0)
        changed.append(p)
    if n > MAX_FILES or lines > MAX_LINES:
        errs.append("HF3: %d files and %d changed lines; a hotfix allows at most %d files and %d lines (a larger "
                    "change is a feature)" % (n, lines, MAX_FILES, MAX_LINES))
    else:
        notes.append("HF3: %d files, %d changed lines" % (n, lines))
    for name, rx in (("a migration, SQL or schema file", xs.SCHEMA), ("an API contract", xs.API)):
        hit = [p for p in changed if rx.search(p)]
        if hit:
            errs.append("HF3: it changes %s (%s); a hotfix changes no schema or API (that is a feature)" % (
                name, ", ".join(hit[:3])))
    if "package.json" in changed:
        before, after = lane._json_at(root, base, "package.json"), lane._json_at(root, head, "package.json")
        if before is None or after is None:
            errs.append("HF3: package.json is not valid JSON on both sides of the hotfix")
        else:
            moved = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k) and
                           k not in lane.PACKAGE_KEYS)
            if moved:
                errs.append("HF3: package.json changes %s; a hotfix may change only %s (no new dependency)" % (
                    ", ".join(moved), " and ".join(lane.PACKAGE_KEYS)))
    sens = [p for p in changed if lane.SENSITIVE.search(p) and not lane.weakening.TEST_PATH.search(p)]
    if sens:
        wid = "HOTFIX-%s" % pathmap.hotfix_id(st["feature"])
        if any(str(w["id"]) == wid for w in st.get("waivers") or []):
            notes.append("HF3: it changes %s (auth, payment or tenancy) under the operator's waiver %s" % (
                ", ".join(sens[:3]), wid))
        else:
            errs.append("HF3: it changes %s (auth, payment or tenancy); the operator waives that first: WAIVE %s "
                        "reason=<why> <code>" % (", ".join(sens[:3]), wid))


def _approved_hf(st):
    return next((p for p in st["phases"] if p["label"] == pathmap.HOTFIX and p.get("commit")), None)


def check_release(root, st, errs, notes):
    rel, text = _doc(root, st, "11-")
    if rel is None:
        errs.append("HF7: no release record: %s/11-release.md (fields %s)" % (folder(st), ", ".join(RELEASE)))
        return
    f = fields(text, RELEASE)
    for n in RELEASE:
        if _placeholder(f.get(n)):
            errs.append("HF7: %s has no %s" % (rel, n))
    m = re.search(r"\b([0-9a-f]{7,40})\b", f.get("Deployed") or "")
    hf = _approved_hf(st)
    if f.get("Deployed") and not m:
        errs.append("HF7: %s's Deployed names no commit" % rel)
    elif m and hf:
        full = _git(root, "rev-parse", "--verify", "-q", m.group(1) + "^{commit}", ok=True)
        if not full:
            errs.append("HF7: the deployed commit %s does not exist" % m.group(1))
        elif subprocess.run([state.GIT, "-C", root, "merge-base", "--is-ancestor", hf["commit"], full.strip()],
                            capture_output=True).returncode != 0:
            errs.append("HF7: the deployed commit %s does not contain the approved hotfix (%s)" % (
                m.group(1), hf["commit"][:12]))
        else:
            notes.append("HF7: deployed %s contains the approved hotfix %s" % (m.group(1), hf["commit"][:12]))


def check_follow_up(root, st, errs, notes):
    rel, text = _doc(root, st, "12-")
    if rel is None:
        errs.append("HF8: no follow-up: %s/12-follow-up.md (fields %s)" % (folder(st), ", ".join(FOLLOW)))
        return
    f = fields(text, FOLLOW)
    for n in FOLLOW:
        if _placeholder(f.get(n)):
            errs.append("HF8: %s has no %s" % (rel, n))
    for t in _paths(f.get("Regression test")):
        if not os.path.isfile(os.path.join(root, t)):
            errs.append("HF8: the regression test %s is not committed" % t)
        elif not lane.weakening.TEST_PATH.search(t):
            errs.append("HF8: %s is not a test path" % t)
    pd = (f.get("Product documents") or "").strip()
    if pd and re.match(r"(?i)^none\b", pd) and len(pd) < 12:
        errs.append("HF8: Product documents says none without a reason")


def main(argv):
    if len(argv) != 2 or argv[0] != "--phase" or argv[1] not in (pathmap.HOTFIX, pathmap.RELEASE, pathmap.RETRO):
        print("UNKNOWN usage: check_hotfix.py --phase <%s|%s|%s>" % (pathmap.HOTFIX, pathmap.RELEASE, pathmap.RETRO))
        return 2
    label = argv[1]
    root = os.environ.get("MOADIX_PRODUCT_ROOT") or os.getcwd()
    errs, notes, unknown = [], [], []
    st = None
    try:
        st, problems = state.current_state(root)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        scope = os.environ.get("MOADIX_FEATURE") or ""
        if scope and scope != st.get("feature") and scope in (st.get("_follow_ups") or []):
            st = state.view(st, scope)  # 0.9.12: the follow-up of a hotfix whose feature runs again
        if not pathmap.is_hotfix(st.get("feature")):
            print("UNKNOWN no hotfix is active")
            return 2
        if label == pathmap.HOTFIX:
            tests = check_brief(root, st, errs, notes)
            check_limits(root, st, errs, notes)
            if tests and not any(e.startswith("HF1: the failing test") for e in errs):
                check_proof(root, st, tests, errs, notes, unknown)
        elif label == pathmap.RELEASE:
            check_release(root, st, errs, notes)
        else:
            check_follow_up(root, st, errs, notes)
    except Exception as e:  # unknown, never a pass
        unknown.append("%s: %s" % (type(e).__name__, e))
    head = "check-hotfix (hotfix %s, phase %s)" % (
        pathmap.hotfix_id(st["feature"]) if st and pathmap.is_hotfix(st.get("feature")) else "-", label)
    import toolrun
    return toolrun.report(head, notes, [], errs, unknown)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
