"""Every git command the gate runs, in the forms its code uses, on one throwaway repository.

tests/corpus (group safegit, Terminal) runs them under gate/safegit.py's real profile; tests/rel0110 (group gitcmds,
anywhere) runs them under git's own trace (GIT_TRACE2_EVENT) and checks that git starts nothing but git, and that this
list has every git subcommand the gate's code names (subcommands() reads the code). The first corpus group missed the
scan's clone, which starts /bin/sh; the two together are there so that no command is missed again.
"""
import ast
import glob
import json
import os

SDLC = "." + "sdlc"
AUTHOR = ["-c", "user.name=c", "-c", "user.email=c@example.invalid"]
PATHSPEC = ["--", ".", ":(exclude)" + SDLC, ":(exclude)%s-proposals" % SDLC, ":(exclude,glob)**/.DS_Store"]
KNOWN = set("""add am apply archive bisect blame branch bundle cat-file check-attr check-ignore checkout cherry-pick
clean clone commit config describe diff diff-files diff-index diff-tree fetch for-each-ref gc grep hash-object init log
ls-files ls-remote ls-tree maintenance merge merge-base merge-tree mv name-rev notes pull push read-tree rebase reflog
remote reset restore rev-list rev-parse revert rm show show-ref sparse-checkout stash status submodule switch
symbolic-ref tag update-index update-ref worktree write-tree""".split())


def subcommands(repo):
    """{git subcommand: [file:line]} that gate/ and managed/ pass to git, read from their syntax trees: the arguments
    of a call to a function named *git*, or a list that holds the git binary."""
    out = {}
    for p in sorted(glob.glob(os.path.join(repo, "gate", "**", "*.py"), recursive=True) +
                    glob.glob(os.path.join(repo, "managed", "*.py"))):
        with open(p) as f:
            tree = ast.parse(f.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
                args = n.args if "git" in name.lower() else []
            elif isinstance(n, ast.List):
                args = n.elts if any(getattr(a, "attr", getattr(a, "id", None)) == "GIT" for a in n.elts) else []
            else:
                continue
            flat = []
            for a in args:
                flat += list(a.elts) if isinstance(a, (ast.List, ast.Tuple)) else [a]
            words = [a.value for a in flat if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            hit = next((w for w in words if w in KNOWN), None)
            if hit:
                out.setdefault(hit, []).append("%s:%d" % (os.path.relpath(p, repo), n.lineno))
    return out


def _write(repo, rel, text):
    p = os.path.join(repo, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def _setup(git, repo, work):
    yield "init", ["init", "-q", "-b", "main", repo], git(["init", "-q", "-b", "main", repo], work)
    _write(repo, "a.txt", "one\ntwo\n")
    _write(repo, "src/b.txt", "b\n")
    _write(repo, "sdlc/00-brd.md", "# brd\n")
    _write(repo, SDLC + "/product.yaml", "product: toy\n")

    def step(args):
        return " ".join(a for a in args if a not in AUTHOR)[:70], args, git(args, repo)
    yield step(["add", "-A"])
    yield step(AUTHOR + ["commit", "--no-verify", "-q", "-m", "first"])
    _write(repo, "a.txt", "one\ntwo\nthree\n")
    yield step(["add", "--", "a.txt"])
    yield step(AUTHOR + ["commit", "--no-verify", "-q", "-m", "second"])


def reads(blob, path="a.txt"):
    """The gate's reading commands; `blob` is a blob id. None changes the repository."""
    return [
        ["rev-parse", "HEAD"], ["rev-parse", "--verify", "HEAD"], ["rev-parse", "--short=12", "HEAD"],
        ["rev-parse", "--verify", "-q", "refs/heads/main"], ["rev-parse", "--verify", "--quiet", "refs/heads/none"],
        ["rev-parse", "--show-toplevel"], ["rev-parse", "--is-inside-work-tree"],
        ["rev-parse", "--git-path", "info/exclude"], ["symbolic-ref", "-q", "--short", "HEAD"],
        ["for-each-ref", "--format=%(refname)", "refs/remotes/*/main"], ["remote", "get-url", "origin"],
        ["show", "HEAD:" + path], ["cat-file", "-e", "HEAD:" + path], ["cat-file", "blob", blob],
        ["hash-object", "--", path],
        ["ls-tree", "-r", "--name-only", "HEAD"], ["ls-tree", "-r", "--name-only", "HEAD", "--", "sdlc"],
        ["ls-tree", "--name-only", "HEAD", "sdlc/"], ["ls-tree", "HEAD", "--", path],
        ["ls-files"], ["ls-files", "-z"], ["ls-files", "-z", "--", "src"], ["ls-files", "--error-unmatch", "--", path],
        ["status", "--porcelain=v1", "--untracked-files=all"] + PATHSPEC, ["status", "--porcelain"] + PATHSPEC,
        ["status", "--porcelain", "--", path],
        ["diff", "--name-only", "HEAD~1", "HEAD"], ["diff", "--name-only", "--no-renames", "HEAD~1", "HEAD"],
        ["diff", "--name-only", "--no-renames", "--diff-filter=ACMRT", "HEAD~1", "HEAD"],
        ["diff", "--name-only", "HEAD~1", "HEAD"] + PATHSPEC, ["diff", "--name-status", "--no-renames", "HEAD~1", "HEAD"],
        ["diff", "--numstat", "--no-renames", "HEAD~1", "HEAD"], ["diff", "--binary", "HEAD~1", "HEAD"] + PATHSPEC,
        ["diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "--root", "HEAD"],
        ["diff-tree", "--no-commit-id", "--numstat", "--no-renames", "-r", "--root", "HEAD~1"],
        ["diff-tree", "-p", "-U0", "--no-renames", "--no-color", "-r", "--root", "--no-commit-id", "HEAD"],
        ["log", "-1", "--format=%B", "HEAD"], ["log", "-1", "--format=%H", "--", path],
        ["rev-list", "--reverse", "--first-parent", "HEAD~1..HEAD"], ["merge-base", "--is-ancestor", "HEAD~1", "HEAD"],
        ["merge-base", "--is-ancestor", "HEAD", "HEAD~1"], ["archive", "--format=tar", "HEAD"]]


def _writes(git, repo, work):
    def step(args, **kw):
        shown = " ".join(a for a in args if a not in AUTHOR).replace(work, "<dir>")[:90]
        return shown, args, git(args, repo, **kw)

    def commit(msg, *more):
        return step(AUTHOR + ["commit", "--no-verify", "-q"] + list(more) + ["-m", msg])
    # mainguard's config read, and the gates' exports
    yield step(["config", "-z", "--list"])
    yield step(["archive", "--format=tar", "-o", os.path.join(work, "x.tar"), "HEAD"])
    # hotfix.py: the hotfix branch, its merge (clean, then one in conflict that is aborted), the check of its patch
    yield step(["checkout", "-q", "-f", "-b", "hotfix/h1", "HEAD"])
    _write(repo, "fix.txt", "fix\n")
    yield step(["add", "-f", "--", "fix.txt"])
    yield commit("fix")
    yield step(["checkout", "-q", "-f", "main"])
    _write(repo, "c.txt", "c\n")
    yield step(["add", "-A"])
    yield commit("main moves")
    yield step(AUTHOR + ["merge", "--no-ff", "--no-commit", "hotfix/h1"])
    yield step(["diff", "--name-only", "--diff-filter=U"])
    yield step(["checkout", "-q", "HEAD", "--", "a.txt"])
    yield step(["rm", "-q", "--cached", "--ignore-unmatch", "--", "nothing-here"])
    yield commit("merge the hotfix")
    patch = git(["diff", "--binary", "HEAD~1", "HEAD"], repo).stdout
    yield step(["apply", "--check", "-R", "-"], stdin=patch)
    yield step(["checkout", "-q", "-f", "-b", "hotfix/h2", "HEAD~1"])
    _write(repo, "a.txt", "one\nHOTFIX\nthree\n")
    yield commit("h2", "-a")
    yield step(["checkout", "-q", "-f", "main"])
    _write(repo, "a.txt", "one\nMAIN\nthree\n")
    yield commit("main edits the same line", "-a")
    clash = step(AUTHOR + ["merge", "--no-ff", "--no-commit", "hotfix/h2"])
    clash[2].wanted = 1
    yield clash
    yield step(["merge", "--abort"])
    # clean.py, opcmd.py (PARK)
    _write(repo, "a.txt", "edited\n")
    yield step(["restore", "--source=HEAD", "--worktree", "--", "a.txt"])
    yield step(AUTHOR + ["tag", "-a", "park-1", "-m", "parked"])
    # lane.py and check_hotfix.py: a tree built in an index of their own
    env = {"GIT_INDEX_FILE": os.path.join(work, "index")}
    blob = git(["rev-parse", "HEAD:a.txt"], repo).stdout.strip()
    yield step(["read-tree", "HEAD"], env=env)
    yield step(["update-index", "--add", "--cacheinfo", "100644,%s,copy.txt" % blob], env=env)
    yield step(["update-index", "--force-remove", "--", "c.txt"], env=env)
    yield step(["write-tree"], env=env)


def scan(git, repo, work):
    """secscan.clone's exact sequence."""
    bundle, dest = os.path.join(work, "repo.bundle"), os.path.join(work, "repo")
    head = git(["rev-parse", "HEAD"], repo).stdout.strip()
    for args, cwd in ((["bundle", "create", "--quiet", bundle, "HEAD"], repo),
                      (["clone", "--quiet", "--no-checkout", bundle, dest], work),
                      (["sparse-checkout", "set", "--no-cone", "/*", "!/%s/" % SDLC], dest),
                      (["checkout", "--quiet", "--detach", head], dest), (["rev-parse", "HEAD"], dest)):
        yield "the scan: " + " ".join(args).replace(work, "<dir>")[:80], args, git(args, cwd)


def every(git, work):
    """Run them all: (name, args, result) of each. git(args, cwd, stdin=None, env=None) runs one git command and gives
    a CompletedProcess; result.wanted is the exit code it must have (0 when not set)."""
    repo = os.path.join(work, "r")
    for x in _setup(git, repo, work):
        yield x
    git(["remote", "add", "origin", "https://example.invalid/x.git"], repo)
    blob = git(["rev-parse", "HEAD:a.txt"], repo).stdout.strip()
    no = (["rev-parse", "--verify", "--quiet", "refs/heads/none"], ["merge-base", "--is-ancestor", "HEAD", "HEAD~1"])
    for args in reads(blob):
        r = git(args, repo)
        r.wanted = 1 if args in no else 0
        yield " ".join(args)[:90], args, r
    for x in _writes(git, repo, work):
        yield x
    for x in scan(git, repo, work):
        yield x


def children(trace):
    """[(through a shell?, argv)] of every program git started, from its GIT_TRACE2_EVENT file."""
    out = []
    if os.path.exists(trace):
        with open(trace) as f:
            for ln in f:
                d = json.loads(ln)
                if d.get("event") in ("child_start", "exec"):
                    out.append((bool(d.get("use_shell")), d.get("argv") or []))
    return out


def not_git(kids):
    """Those of children() that are not git, or go through a shell."""
    return [k for k in kids if k[0] or os.path.basename((k[1] or ["?"])[0]) != "git"]
