"""0.11, the operator's Terminal run of 6ebbeed (2026-12-27): what it found, as far as the sandbox can show it.

    gitcmds     every git command the gate runs starts nothing but git, and none is missing from tests/lib/gitcmds.py
    newline     a validator never accepts its value followed by a newline ($ matches before one; fullmatch does not)
    setupstop   checker/build.sh builds the signer for a pin file whose folder does not exist yet, and
                managed/install.sh always says why it stopped
    crash       an exception in one group of a Terminal suite is a FAIL of that group, and the others still run

Run inside tests/rel0110/run.py, by those group names.
"""
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CC_VERSION = "2.1.341"


def test_gitcmds(m):
    G = "gitcmds"
    import gitcmds
    work = tempfile.mkdtemp(prefix="gitcmds-", dir=m.E.base)
    trace = os.path.join(work, "trace")
    base = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_TRACE2_EVENT=trace)

    def git(args, cwd, stdin=None, env=None):
        return subprocess.run(["/usr/bin/git"] + args, cwd=cwd, input=stdin, env=dict(base, **(env or {})),
                              capture_output=True, text=True, timeout=60)
    n, failed, others, used = 0, [], [], set()
    for name, args, r in gitcmds.every(git, work):
        n += 1
        used.add(next((a for a in args if a in gitcmds.KNOWN), None))
        if r.returncode != getattr(r, "wanted", 0):
            failed.append((name, r.returncode, r.stderr[-200:]))
        others += [(name, k) for k in gitcmds.not_git(gitcmds.children(trace))]
        if os.path.exists(trace):
            os.unlink(trace)
    m.record(G, "each of the %d git commands ends as the gate expects" % n, n > 60 and not failed, failed)
    m.record(G, "none of them starts anything but git, and none goes through a shell (git's own trace)", not others,
             others)
    want = gitcmds.subcommands(REPO)
    m.record(G, "the list has every git subcommand the gate's code names (%d)" % len(want),
             len(want) >= 25 and not set(want) - used, {k: v for k, v in want.items() if k not in used})
    # controls: the trace does see a shell
    repo = os.path.join(work, "r")
    git(["clone", "--quiet", "--no-local", "--no-checkout", repo, os.path.join(work, "old")], work)
    kids = gitcmds.not_git(gitcmds.children(trace))
    m.record(G, "control: the old clone of a path starts a shell (git-upload-pack)",
             any(sh and "git-upload-pack" in " ".join(a) for sh, a in kids), kids)
    os.unlink(trace)
    with open(os.path.join(repo, ".gitattributes"), "w") as f:
        f.write("*.txt filter=up\n")
    with open(os.path.join(repo, "new.txt"), "w") as f:
        f.write("x\n")
    git(["-c", "filter.up.clean=/usr/bin/tr a-z A-Z", "add", "-A"], repo)
    kids = gitcmds.not_git(gitcmds.children(trace))
    m.record(G, "control: a filter that a repository's configuration names starts a program too (safegit denies it)",
             any("/usr/bin/tr" in " ".join(a) for _sh, a in kids), kids)


def test_newline(m):
    G = "newline"
    from gate import composewalk, destroy, stack

    def refused(fn, exc):
        try:
            fn()
        except exc:
            return True
        return False

    def nothing(*_a, **_k):
        return None
    for tail, want in (("", False), ("\n", True)):
        what = "with a newline is refused" if want else "is accepted (control)"
        got = {
            "composewalk security_opt": refused(lambda: composewalk._service(
                {"security_opt": ["no-new-privileges:true" + tail]}, "c.yaml s", nothing, [], ""), composewalk.Refused),
            "composewalk volume source": refused(lambda: composewalk._mount(
                {"type": "volume", "source": "data" + tail, "target": "/d"}, "c.yaml s", nothing), composewalk.Refused),
            "composewalk short volume": refused(lambda: composewalk._mount("data%s:/d" % tail, "c.yaml s", nothing),
                                                composewalk.Refused),
            "destroy --security-opt": refused(lambda: destroy._secopts(["no-new-privileges" + tail], "docker run"),
                                              destroy.DockerRefused),
            "destroy -v": refused(lambda: destroy._bind("data%s:/d" % tail, "/", "/", None, "docker run"),
                                  destroy.DockerRefused)}
        for k, v in sorted(got.items()):
            m.record(G, "%s: a value %s" % (k, what), v is want, v)
    proj = "moadixfx-nl"

    def spec(**kw):
        sec = {"env": "DOTENV_PRIVATE_KEY_LOCAL", "keychain": "moadix-stack"}
        sec.update({k: kw.pop(k) for k in ("env", "keychain") if k in kw})
        d = {"project": proj, "start": m.cmdline("up -d --build --wait", proj).split(),
             "stop": m.cmdline("stop", proj).split(),
             "status": m.cmdline("ps --status running --services", proj).split(),
             "secrets": [sec], "ready": "http://localhost:3000/health"}
        return dict(d, **kw)

    def why(d):
        try:
            stack.validate(d)
        except stack.SpecError as e:
            return str(e)
        return None
    m.record(G, "stack: the plain spec validates (control)", why(spec()) is None, why(spec()))
    for k, v, name in (("project", proj, "stack.project"), ("env", "DOTENV_PRIVATE_KEY_LOCAL", "secrets[0].env"),
                       ("keychain", "moadix-stack", "secrets[0].keychain"),
                       ("ready", "http://localhost:3000/", "stack.ready"), ("ready", "http://localhost", "stack.ready")):
        w = why(spec(**{k: v + "\n"}))
        m.record(G, "stack: %s %r with a newline is refused, by name" % (name, v), w is not None and name in w, w)


def _install(m, name, stubs):
    """managed/install.sh --dry-run on a fresh stand-in, with stand-in programs first on PATH. Its keychain file does
    not exist, so it can create and read nothing."""
    d = tempfile.mkdtemp(prefix="inst-%s-" % name, dir=m.E.base)
    shim = os.path.join(d, "shim")
    os.makedirs(shim)
    os.makedirs(os.path.join(d, "root"))
    for prog, text in dict({"claude": "echo '%s (Claude Code)'" % CC_VERSION, "security": "exit 44"}, **stubs).items():
        with open(os.path.join(shim, prog), "w") as f:
            f.write("#!/bin/sh\n%s\n" % text)
        os.chmod(os.path.join(shim, prog), 0o755)
    env = dict(os.environ, PATH=shim + ":/usr/bin:/bin:/usr/sbin:/sbin", MOADIX_OVERLAY=os.path.join(d, "none.json"))
    for k in ("CLAUDECODE", "MOADIX_TEST_CORPUS", "MOADIX_TEST_STOP_AFTER_STEP1"):
        env.pop(k, None)
    r = subprocess.run(["/bin/bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run",
                        os.path.join(d, "root", "ClaudeCode"), os.path.join(d, "no", "none.keychain-db")],
                       input="", capture_output=True, text=True, env=env, timeout=300)
    return r, d


def test_setupstop(m):
    G = "setupstop"
    d = tempfile.mkdtemp(prefix="sigbuild-", dir=m.E.base)
    out, pol = os.path.join(d, "moadix-signer"), os.path.join(d, "not", "yet", "managed-settings.json")

    def build():
        r = subprocess.run(["/bin/bash", os.path.join(REPO, "checker", "build.sh"), out, "--test",
                            os.path.join(d, "none.keychain-db"), pol, os.path.join(d, "moadix-checker")],
                           capture_output=True, text=True, timeout=120)
        bid = open(out + ".build-id").read() if os.path.exists(out + ".build-id") else None
        return r, bid
    r, first = build()
    m.record(G, "the signer's test build works when the pin file's folder does not exist yet (a fresh dry run)",
             r.returncode == 0 and first, (r.returncode, r.stderr[-300:]))
    m.record(G, "... and the build does not create that folder", not os.path.exists(os.path.join(d, "not")), "")
    os.makedirs(os.path.dirname(pol))
    r, second = build()
    m.record(G, "... and once the folder exists the build is the same one (an update keeps the installed signer)",
             r.returncode == 0 and first and first == second, (first, second))
    src = open(os.path.join(REPO, "checker", "build.sh")).read()
    head, _, tail = src.partition('if [[ "${1:-}" == "--test" ]]; then')
    m.record(G, "a production build gets no test flag (defs is empty without --test)",
             "defs=()\n" in head and "MOADIX_OPSTATE" not in head and
             "MOADIX_OPSTATE" not in tail.split("cflags=", 1)[-1], "")

    r, d1 = _install(m, "fresh", {})
    steps = [ln for ln in r.stdout.splitlines() if ln.startswith("== ")]
    m.record(G, "a fresh dry run gets past step 2 (both programs built) to step 4, where no keychain stops it, saying so",
             r.returncode == 1 and any(s.startswith("== 4/6") for s in steps) and
             "MOADIX SETUP FAILED: checker init" in r.stderr, (r.returncode, steps, r.stderr[-400:]))
    left = [x for x in os.listdir(os.path.join(d1, "root")) if x.startswith(("work.", "canary."))]
    m.record(G, "a stopped install still removes its scratch folder", not left, left)
    r, _d = _install(m, "clang", {"clang": "echo no compiler here >&2; exit 3"})
    m.record(G, "a build that fails stops the installer with a message that names it",
             r.returncode == 1 and "MOADIX SETUP FAILED: the checker could not be built" in r.stderr and
             "no compiler here" in r.stderr, (r.returncode, r.stderr[-400:]))
    r, _d = _install(m, "silent", {"mktemp": "exit 7"})
    m.record(G, "a command that fails without a word stops it with the step, the line and the exit code, which it keeps",
             r.returncode == 7 and 'MOADIX SETUP FAILED: stopped in step "2/6 Building the checker"' in r.stderr and
             "managed/install.sh line " in r.stderr and "exit code 7" in r.stderr, (r.returncode, r.stderr[-400:]))
    m.record(G, "each stop is explained once", r.stderr.count("MOADIX SETUP FAILED") == 1, r.stderr[-400:])


def test_crash(m):
    G = "crash"
    import groups
    got = []

    def rec(g, n, ok, ev=""):
        got.append((g, n, ok, ev))

    def boom():
        raise AttributeError("'tuple' object has no attribute 'replace'")
    a = groups.run(rec, "one", boom)
    b = groups.run(rec, "two", lambda: 5)
    m.record(G, "an exception is one FAIL of its group with the traceback, and the next group runs",
             a == (False, None) and b == (True, 5) and len(got) == 1 and got[0][0] == "one" and got[0][2] is False and
             "AttributeError" in got[0][1] and "boom" in got[0][3], got)
    try:
        groups.run(rec, "three", boom, stop=(AttributeError,))
        stopped = False
    except AttributeError:
        stopped = True
    m.record(G, "an exception that must stop the suite (the corpus's isolation breach) still does", stopped, "")
    import importlib.util
    spec = importlib.util.spec_from_file_location("engine_suite_crash", os.path.join(REPO, "tests", "confined-engine",
                                                                                     "run.py"))
    es = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(es)

    def test_rel078(_node):
        es.record("rel078", "one", True)
        boom()
    es.run_group(test_rel078, (None,))
    m.record(G, "engine: a crash in rel078 after one check is one FAIL, and its checks that never ran are FAILs too",
             [x[2] for x in es.RESULTS] == [True] + [False] * 3 and "crashed (AttributeError)" in es.RESULTS[1][1],
             es.RESULTS)
    for rel in ("tests/corpus/run.py", "tests/install/dryrun.py", "tests/tools/run.py", "tests/confined-engine/run.py"):
        s = open(os.path.join(REPO, rel)).read()
        m.record(G, "%s runs its groups through it" % rel, "groups.run(" in s, "")
    for rel in ("tests/corpus/run.py", "tests/install/dryrun.py"):
        s = open(os.path.join(REPO, rel)).read()
        m.record(G, "%s: evidence of any type is printed (no .replace on what a caller passed)" % rel,
                 "evidence.replace(" not in s, "")
    c = open(os.path.join(REPO, "tests", "corpus", "run.py")).read()
    m.record(G, "the corpus's unconfined git runs in a process of its own that never imports the gate",
             "def plain(" in c and 'sh(["/usr/bin/git", "-C", prod, "status", "--porcelain"])' not in c, "")


def test_dryrun_standin(m):
    """tests/install/dryrun.py, whole, on stand-ins for the Keychain, code signing and the two C programs
    (tests/lib/standin.py): what 0.11 made outdated in it shows here, not in the operator's next Terminal run."""
    G = "dryrun-standin"
    import standin
    d = tempfile.mkdtemp(prefix="dry-", dir=m.E.base)
    shim = standin.shims(os.path.join(d, "shim"))
    repo = standin.copy(REPO, os.path.join(d, "repo"), shim)
    home = os.path.join(d, "home")
    os.makedirs(home)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MOADIX_", "CLAUDE"))}
    env.update(PATH=shim + ":/usr/bin:/bin:/usr/sbin:/sbin", HOME=home, GIT_CONFIG_GLOBAL="/dev/null")
    r = subprocess.run(["/usr/bin/python3", os.path.join(repo, "tests", "install", "dryrun.py")], capture_output=True,
                       text=True, env=env, cwd=repo, timeout=900)
    lines = r.stdout.splitlines()
    bad = [(ln, lines[i + 1:i + 16]) for i, ln in enumerate(lines) if ln.startswith("FAIL")]
    n = sum(1 for ln in lines if ln.startswith("PASS"))
    m.record(G, "the dry run passes on stand-ins: every stage, every expectation (%d checks)" % n,
             r.returncode == 0 and not bad and n >= 30, (r.returncode, bad, r.stderr[-1500:]))
    stages = [ln.split()[-1] for ln in lines if ln.startswith("START ")]
    m.record(G, "it says each stage as it starts", stages == ["[install]", "[gate]", "[update]", "[versions]",
                                                              "[uninstall]"], stages)
    drive = os.path.join(home, "Library", "Mobile Documents")
    m.record(G, "it writes no ledger bundle to the operator's iCloud Drive", not os.path.exists(drive), "")


GROUPS = {"gitcmds": test_gitcmds, "newline": test_newline, "setupstop": test_setupstop, "crash": test_crash,
          "dryrun-standin": test_dryrun_standin}
