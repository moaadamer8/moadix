#!/usr/bin/python3
"""0.11 (the operator's testing rule of 2026-12-26): what tests/run-all.sh runs, and the record of what passed.

    runall.py base    --root R --file F [--base REF]     the commit --changed compares with
    runall.py select  --root R --plan P --base C         suites for the files changed since C (and uncommitted)
    runall.py record  --root R --file F --log DIR --kind full|changed|engine --commit C --clean 0|1 [--base REF]
                      [--summary total,passed,failed,notrun]
    runall.py covered --root R --file F                  exit 0 when HEAD has a passing fixture run
    runall.py engine  --root R --file F                  exit 0 when the engine suite may be skipped

select: tests/suites.map maps globs to suites (the first matching line counts). A file no line maps runs everything
("@all"), except a doc (DOCS), which needs the suites whose source names it. tests/<dir>/... maps to the suite whose command is tests/<dir>/run.py. Files of the hook, the ledger, the
checker, the signer and the operator commands add the corpus cases this sandbox can run (guard-selftest).
base: --base, else the newest passing full fixture run in the record that HEAD contains, else the merge base with
master.

record: one line per passing run, "<commit> <kind> <base or -> <UTC time> <log dir>", written only when the working
tree was clean when the run started (--clean 1: the commit C is what ran) and, for full and changed, the run log's
summary says every suite passed and none was left unrun. engine is written when the engine suite itself passed.
The record is a scheduling aid for the operator's runs, not a security control: anything that can write
~/.cache can write it, and the worst a false line does is skip a run that should have happened.

covered: HEAD has a "full" line, or a "changed" line whose base is itself covered (the changed run ran every suite
the files since that base select). engine: the newest "engine" line's commit, and every file changed since it is in
NOT_CONTAINER; anything else, or no line, or a dirty tree, runs the engine suite.
"""
import fnmatch
import os
import re
import subprocess
import sys
import time

# Files that cannot change what the real-engine suite exercises (anything else runs it: "if not sure, run it").
NOT_CONTAINER = ("docs/*", "README.md", "THIRD-PARTY.md", "commands/*", "skills/*", "agents/*", "checker/*",
                 "templates/*", "tests/*")
CONTAINER_TESTS = ("tests/confined-engine/*", "tests/lib/engine_double.py")
# The hook, the ledger, the checker, the signer, the operator commands: always with the sandbox's corpus cases.
CORE = ("gate/hook.py", "gate/pretool.py", "gate/prompt*.py", "gate/opcmd.py", "gate/state.py", "gate/ledger*.py",
        "gate/auto.py", "gate/safegit.py", "checker/*")
SANDBOX_CORPUS = ("guard-selftest",)
# The documentation: the gate's code never reads it (it names docs only in comments and messages), so a doc file
# needs the suites whose source names it; one a shared test library names (tests/lib) needs everything.
DOCS = ("docs/*", "README.md")


def git(root, *args):
    p = subprocess.run(["/usr/bin/git", "-C", root] + list(args), capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def head(root):
    return (git(root, "rev-parse", "HEAD") or "").strip()


def clean(root):
    return git(root, "status", "--porcelain") == ""


def changed(root, base):
    files = set((git(root, "diff", "--name-only", base) or "").split())
    files |= set((git(root, "ls-files", "--others", "--exclude-standard") or "").split())
    return sorted(files)


def read_record(path):
    rows = []
    try:
        for ln in open(path):
            parts = ln.split()
            if len(parts) >= 5:
                rows.append({"commit": parts[0], "kind": parts[1], "base": parts[2], "time": parts[3], "log": parts[4]})
    except OSError:
        pass
    return rows


def load_map(root):
    rows = []
    try:
        for ln in open(os.path.join(root, "tests", "suites.map")):
            ln = ln.split("#", 1)[0].split()
            if len(ln) >= 2:
                rows.append((ln[0], ln[1:]))
    except OSError:
        pass
    return rows


def plan_names(plan):
    """[(name, kind, cmd)] of run-all's plan text."""
    out = []
    for ln in plan.splitlines():
        parts = ln.split("|", 2)
        if len(parts) == 3 and parts[0]:
            out.append(tuple(parts))
    return out


def select(root, plan, base):
    rows = plan_names(plan)
    names = [r[0] for r in rows]
    by_dir = {}
    for name, _k, cmd in rows:
        m = re.match(r"tests/([^/ ]+)/run\.py", cmd)
        if m:
            by_dir.setdefault(m.group(1), []).append(name)
    mp = load_map(root)
    want, why = set(), []
    files = changed(root, base)
    sources, libs = {}, ""
    for name, _k, cmd in rows:
        for py in re.findall(r"tests/[\w/.-]+\.py", cmd):
            try:
                sources[name] = sources.get(name, "") + open(os.path.join(root, py)).read()
            except OSError:
                pass
    for py in sorted(os.listdir(os.path.join(root, "tests", "lib"))) if os.path.isdir(os.path.join(root, "tests", "lib")) else []:
        if py.endswith(".py"):
            libs += open(os.path.join(root, "tests", "lib", py)).read()
    for f in files:
        hit = next((list(ss) for g, ss in mp if fnmatch.fnmatch(f, g)), [])
        if not hit and any(fnmatch.fnmatch(f, g) for g in DOCS):
            b = os.path.basename(f)
            if b in libs:
                return names, files, ["%s is named by a shared test library: everything runs" % f]
            want |= set(n for n, src in sources.items() if b in src)
            continue
        m = re.match(r"tests/([^/]+)/", f)
        if m and m.group(1) in by_dir:
            hit += by_dir[m.group(1)]
        if any(fnmatch.fnmatch(f, g) for g in CORE):
            hit += list(SANDBOX_CORPUS)
        if not hit or "@all" in hit:
            return names, files, ["%s is not in tests/suites.map: everything runs" % f]
        if "@fixtures" in hit:
            hit = [h for h in hit if h != "@fixtures"] + [n for n, k, _c in rows if k in ("fixture", "both")]
        want |= set(h for h in hit if h in names)
    return [n for n in names if n in want], files, why


def summary_ok(logdir, counts=None):
    """(every suite passed, the commit the run log's first line names). counts "total,ok,bad,notrun": run-all's own
    numbers, given before it writes its summary line; else the run log's summary line."""
    try:
        lines = [ln for ln in open(os.path.join(logdir, "run.log")) if ln.startswith("run-all: ")]
    except OSError:
        return None, None
    first, last = lines[0] if lines else "", lines[-1] if lines else ""
    m = re.search(r"run-all: (\d+) suites, (\d+) passed, (\d+) failed, (\d+) not run", last)
    if counts:
        m = re.match(r"(\d+),(\d+),(\d+),(\d+)$", counts)
    commit = re.search(r" at ([0-9a-f]{7,40}),", first)
    if not m or int(m.group(1)) == 0 or int(m.group(3)) or int(m.group(4)) or m.group(1) != m.group(2):
        return False, commit and commit.group(1)
    return True, commit and commit.group(1)


def record(root, path, logdir, kind, base, commit, was_clean, counts=None):
    h = (git(root, "rev-parse", "--verify", (commit or "-") + "^{commit}") or "").strip()
    if not h:
        return "not recorded: %s is not a commit" % commit
    if was_clean != "1":
        return "not recorded: the working tree had changes when the run started, so no commit is what ran"
    if kind in ("full", "changed"):
        ok, short = summary_ok(logdir, counts)
        if not ok:
            return "not recorded: %s does not end in a run where every suite passed" % logdir
        if short and not h.startswith(short):
            return "not recorded: the run log names %s, not %s" % (short, h[:12])
    if kind == "changed" and not base:
        return "not recorded: a changed run needs its base"
    with open(path, "a") as f:
        f.write("%s %s %s %s %s\n" % (h, kind, base or "-", time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), logdir))
    return "recorded: %s run passed at %s%s" % (kind, h[:12], " (since %s)" % base[:12] if base else "")


def covered(root, path, commit=None, depth=0):
    commit = commit or head(root)
    rows = read_record(path)
    if any(r["commit"] == commit and r["kind"] == "full" for r in rows):
        return True, "a full fixture run passed at %s" % commit[:12]
    for r in rows:
        if r["commit"] == commit and r["kind"] == "changed" and depth < 50:
            ok, why = covered(root, path, git(root, "rev-parse", r["base"]).strip() if git(root, "rev-parse", r["base"])
                              else r["base"], depth + 1)
            if ok:
                return True, "a changed run passed at %s since %s, where %s" % (commit[:12], r["base"][:12], why)
    return False, "no passing fixture run is recorded for %s" % commit[:12]


def engine_skip(root, path):
    rows = [r for r in read_record(path) if r["kind"] == "engine"]
    if not rows:
        return False, "no engine pass is recorded"
    if not clean(root):
        return False, "the working tree has changes"
    base = rows[-1]["commit"]
    files = changed(root, base)
    if files is None:
        return False, "cannot list the changes since %s" % base[:12]
    for f in files:
        if any(fnmatch.fnmatch(f, g) for g in CONTAINER_TESTS) or not any(fnmatch.fnmatch(f, g) for g in NOT_CONTAINER):
            return False, "%s changed since the engine suite passed at %s" % (f, base[:12])
    return True, "no file that builds or runs containers changed since the engine suite passed at %s (%d file(s) " \
                 "changed, none of them container code)" % (base[:12], len(files))


def resolve_base(root, path, given):
    """The commit --changed compares with: --base, else the newest passing full fixture run that HEAD contains,
    else the merge base with master; empty when none resolves (then everything runs)."""
    def commit(ref):
        return (git(root, "rev-parse", "--verify", (ref or "-") + "^{commit}") or "").strip()
    if given:
        return commit(given)
    for r in reversed([r for r in read_record(path) if r["kind"] == "full"]):
        c = commit(r["commit"])
        if c and subprocess.run(["/usr/bin/git", "-C", root, "merge-base", "--is-ancestor", c, "HEAD"],
                                capture_output=True).returncode == 0:
            return c
    return commit((git(root, "merge-base", "HEAD", "master") or "").strip())


def main(argv):
    opts, i = {}, 1
    cmd = argv[0] if argv else ""
    while i < len(argv):
        opts[argv[i].lstrip("-")] = argv[i + 1] if i + 1 < len(argv) else ""
        i += 2
    root = opts.get("root") or os.getcwd()
    if cmd == "base":
        print(resolve_base(root, opts.get("file", ""), opts.get("base", "")))
        return 0
    if cmd == "select":
        base = opts.get("base", "")
        names, files, why = select(root, open(opts["plan"]).read(), base)
        print("run-all: %d file(s) changed since %s%s" % (len(files), base[:12], "; " + "; ".join(why) if why else ""),
              file=sys.stderr)
        print(",".join(names))
        return 0
    if cmd == "record":
        print(record(root, opts["file"], opts.get("log", ""), opts["kind"], opts.get("base"), opts.get("commit"),
                     opts.get("clean"), opts.get("summary")))
        return 0
    if cmd == "covered":
        ok, why = covered(root, opts["file"])
        print(why)
        return 0 if ok else 1
    if cmd == "engine":
        ok, why = engine_skip(root, opts["file"])
        print(why)
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
