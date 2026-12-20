"""0.9.0 (Amendment 5 section 4): a fix may not pass by loosening a check.

The gate reads every commit of the phase's range (the commit the phase before it closed on,
to HEAD) and flags each change of one of these kinds:

  test-deleted         a test file deleted (or renamed out of the test paths)
  assertion-removed    a test file loses more assertion lines than it gains
  assertion-widened    an assertion replaced by a weaker matcher (toBeTruthy, toBeDefined, any)
  test-skipped         a skip, todo, xit, xfail or .only added to a test
  threshold-loosened   a number in a check's setting moved the loose way: a threshold, minimum,
                       score or coverage lowered, a timeout, maximum, budget or retry raised
  scope-narrowed       an exclude/ignore entry added to a check's setting, or a negated mutate entry
  allowlist-added      a line added to an allow, ignore, exemption, baseline or suppression file
  suppression-added    an inline suppression added (nosemgrep, eslint-disable, @ts-ignore, noqa, ...)

A flag is ACCEPTED when an ADR at HEAD (a file under an `adr/` folder, or `ADR-*.md`) names the
commit (at least 7 hex digits). The gap critic's brief lists every flag, so the critic reviews
each one. An unaccepted flag blocks AUTO-CLOSE (gate/auto.py); it never blocks an operator's
APPROVE, which REVIEW shows it to.

This is a heuristic, read line by line from the diff. A change it does not recognise (a test
rewritten to assert less in words it does not match) is not flagged: the critic is the backstop.
"""
import re
import subprocess

GIT = "/usr/bin/git"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MAX_FLAGS = 200
MAX_COMMITS = 400

TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|e2e|e2e-mobile|ui-tests|spec)/|\.(?:test|spec)\.[cm]?[jt]sx?$|"
                       r"(?:^|/)test_[^/]*\.py$|_test\.(?:py|go)$")
# Not checks: gate state and proposals (an allowlist there is the operator's ADOPT), lockfiles, version-control and
# packaging ignore files, documents and images.
# evidence/ holds reports of runs that already happened (judged by their own checks and the provenance audit), not
# the settings of a check.
SKIP_FILES = re.compile(r"^\.sdlc/|^\.sdlc-proposals/|^evidence/|(?:^|/)\.(?:gitignore|gitattributes|dockerignore|npmignore|"
                        r"vercelignore|helmignore)$|"
                        r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock)$|"
                        r"\.(?:md|txt|svg|png|jpe?g|gif|webp|avif|ico|pdf|lock)$")
ASSERT = re.compile(r"\bexpect\s*\(|\bassert\w*\s*[.(]|\bself\.assert\w+\s*\(|\.should\b|"
                    r"\bt\.(?:is|not|deepEqual|true|false|throws|regex|assert)\b|\bassert\s+\S")
WEAK = re.compile(r"\.toBeTruthy\s*\(|\.toBeDefined\s*\(|\.not\.toBeUndefined\s*\(|expect\.anything\s*\(|"
                  r"expect\.any\s*\(|\.toBeGreaterThan(?:OrEqual)?\s*\(\s*0\s*\)")
SKIP = re.compile(r"\b(?:it|test|describe|context)\.(?:skip|todo|only)\s*\(|\bx(?:it|describe|test)\s*\(|"
                  r"\bf(?:it|describe)\s*\(|@pytest\.mark\.(?:skip|skipif|xfail)\b|@unittest\.skip|"
                  r"\bpytest\.(?:skip|xfail)\s*\(|\.skip\s*\(\s*\)|\btest\.fixme\s*\(")
SUPPRESS = re.compile(r"(?i)nosemgrep|eslint-disable|@ts-ignore|@ts-expect-error|#\s*noqa\b|istanbul ignore|"
                      r"c8 ignore|v8 ignore|stryker disable|#\s*nosec\b|//\s*nosec\b|gitleaks:allow|"
                      r"#\s*type:\s*ignore|\bNOLINT\b|#\s*pragma:\s*no ?cover|biome-ignore|deno-lint-ignore")
ALLOW_FILE = re.compile(r"(?i)(?:^|/)[^/]*(?:allow|ignore|exemption|baseline|suppress)[^/]*$|"
                        r"(?:^|/)\.zap/[^/]*$")
KEY_NUM = re.compile(r"""["']?([A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?(-?\d+(?:\.\d+)?)""")
LOOSE_IF_DOWN = re.compile(r"(?i)threshold|^min|min[A-Z_]|minimum|\bbreak$|^break|^low$|^high$|score|coverage|"
                           r"^lines$|^branches$|^functions$|^statements$|percent|ratio")
LOOSE_IF_UP = re.compile(r"(?i)timeout|^max|max[A-Z_]|maximum|budget|retries|retry|tolerance|limit|delay|wait|"
                         r"slow|threshold_?ms")
SCOPE_KEY = re.compile(r"""(?i)["']?\b(?:exclude|excludes|ignore\w*|\w*ignore(?:patterns)?|skip\w*|"""
                       r"""paths-ignore|testPathIgnorePatterns|coveragePathIgnorePatterns)\b["']?\s*[:=]""")
# A scope key set to a value that adds no entry narrows nothing.
NARROWS_NOTHING = re.compile(r"""[:=]\s*(?:false|False|null|None|~|\[\s*\]|\{\s*\}|0|""|'')\s*,?\s*$""")
NEGATED_ENTRY = re.compile(r"""^\s*-?\s*["']!\S""")
CONFIG_FILE = re.compile(r"(?i)(?:^|/)(?:[^/]*\.config\.[cm]?[jt]s|[^/]*rc(?:\.json|\.ya?ml|\.js|\.cjs)?|"
                         r"[^/]*\.(?:json|ya?ml|toml|ini|cfg))$")
ADR_PATH = re.compile(r"(?:^|/)adr/[^/]+$|(?:^|/)ADR-[^/]*\.md$")
HEX = re.compile(r"\b[0-9a-f]{7,40}\b")


def _git(root, *args, timeout=60):
    p = subprocess.run([GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=timeout,
                       errors="replace")
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout


def commits(root, base, head):
    """The commits of the range, oldest first (first-parent: a merge's own change, not its branches')."""
    rng = head if not base or base == EMPTY_TREE else "%s..%s" % (base, head)
    out = _git(root, "rev-list", "--reverse", "--first-parent", "--max-count=%d" % MAX_COMMITS, rng)
    return [c for c in out.split() if c]


def _files(patch):
    """{path: {"status": A|M|D, "old": path, "plus": [lines], "minus": [lines]}} from a -U0 patch."""
    out, cur = {}, None
    old = None
    for ln in patch.splitlines():
        if ln.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.*?) b/(.*)$", ln)
            old = m.group(1) if m else None
            cur = {"status": "M", "old": old, "plus": [], "minus": []}
            out[m.group(2) if m else ln] = cur
        elif cur is None:
            continue
        elif ln.startswith("deleted file mode"):
            cur["status"] = "D"
        elif ln.startswith("new file mode"):
            cur["status"] = "A"
        elif ln.startswith("+++ ") or ln.startswith("--- "):
            continue
        elif ln.startswith("+"):
            cur["plus"].append(ln[1:])
        elif ln.startswith("-"):
            cur["minus"].append(ln[1:])
    return out


def _nums(lines):
    out = {}
    for ln in lines:
        if ln.lstrip().startswith(("#", "//")):
            continue
        for k, v in KEY_NUM.findall(ln):
            out.setdefault(k.split(".")[-1], float(v))
    return out


def _flag(out, commit, path, kind, line):
    out.append({"commit": commit, "path": path, "kind": kind, "line": " ".join(str(line).split())[:160]})


def commit_flags(root, commit):
    patch = _git(root, "diff-tree", "-p", "-U0", "--no-renames", "--no-color", "-r", "--root", "--no-commit-id",
                 commit)
    out = []
    for path, f in _files(patch).items():
        if SKIP_FILES.search(path):
            continue
        plus = [l for l in f["plus"] if l.strip()]
        minus = [l for l in f["minus"] if l.strip()]
        is_test = bool(TEST_PATH.search(path))
        if f["status"] == "D" and is_test:
            _flag(out, commit, path, "test-deleted", "deleted with %d line(s)" % len(minus))
            continue
        if is_test:
            a_minus = [l for l in minus if ASSERT.search(l)]
            a_plus = [l for l in plus if ASSERT.search(l)]
            if len(a_minus) > len(a_plus):
                _flag(out, commit, path, "assertion-removed", a_minus[0])
            elif a_minus and any(WEAK.search(l) for l in a_plus) and not any(WEAK.search(l) for l in a_minus):
                _flag(out, commit, path, "assertion-widened", next(l for l in a_plus if WEAK.search(l)))
            for l in plus:
                if SKIP.search(l):
                    _flag(out, commit, path, "test-skipped", l)
        for l in plus:
            if SUPPRESS.search(l):
                _flag(out, commit, path, "suppression-added", l)
        if ALLOW_FILE.search(path):
            added = [l for l in plus if not l.lstrip().startswith(("#", "//"))]
            if added:
                _flag(out, commit, path, "allowlist-added", added[0])
                continue
        if CONFIG_FILE.search(path) or is_test:
            before, after = _nums(minus), _nums(plus)
            for k in sorted(set(before) & set(after)):
                if before[k] == after[k]:
                    continue
                up = LOOSE_IF_UP.search(k)
                if (up and after[k] > before[k]) or (not up and LOOSE_IF_DOWN.search(k) and after[k] < before[k]):
                    _flag(out, commit, path, "threshold-loosened", "%s %g -> %g" % (k, before[k], after[k]))
            if CONFIG_FILE.search(path):
                for l in plus:
                    if (SCOPE_KEY.search(l) and not NARROWS_NOTHING.search(l)) or NEGATED_ENTRY.match(l):
                        _flag(out, commit, path, "scope-narrowed", l)
    return out


def flags(root, base, head):
    """Every flag in the range base..head, oldest commit first (at most MAX_FLAGS)."""
    out = []
    for c in commits(root, base, head):
        out += commit_flags(root, c)
        if len(out) >= MAX_FLAGS:
            break
    return out[:MAX_FLAGS]


def adr_commits(root, head):
    """{hex prefix: ADR path} for every commit id (7 to 40 hex digits) an ADR at head names."""
    names = [p for p in _git(root, "ls-tree", "-r", "--name-only", head).splitlines() if ADR_PATH.search(p)]
    out = {}
    for p in names:
        try:
            text = _git(root, "show", "%s:%s" % (head, p))
        except RuntimeError:
            continue
        for h in HEX.findall(text):
            out.setdefault(h, p)
    return out


def judged(root, base, head):
    """flags() with each flag's `adr` (the ADR that names its commit, or None)."""
    fl = flags(root, base, head)
    if not fl:
        return fl
    named = adr_commits(root, head)
    for f in fl:
        f["adr"] = next((p for h, p in named.items() if f["commit"].startswith(h)), None)
    return fl


def text(fl, limit=12):
    """One line per flag, for REVIEW, the critic's brief and the auto-close reason."""
    return ["%s %s in %s: %s%s" % (f["commit"][:12], f["kind"], f["path"], f["line"],
                                   " (accepted by %s)" % f["adr"] if f.get("adr") else "") for f in fl[:limit]]
