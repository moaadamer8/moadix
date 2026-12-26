"""0.11 (F10): every git process a gate process starts can execute nothing but git.

The gate's hooks run outside the sandbox and run git in the product's repository. A repository's configuration can
name programs git runs (core.fsmonitor on `git status`, filter and textconv drivers, hooks, a signature program).
Claude Code's sandbox refuses writes to `.git/config` and `.git/hooks`, but a git directory built elsewhere can be
renamed into place, and a `.git` file can point git at one (measured 2026-12-25, docs/release-0.11-report.md "F10").
So the git the gate runs is confined by what it may execute, not by what its configuration says: a Seatbelt
profile that allows exec of the git binary and git's own helpers only, plus overrides that turn hooks, fsmonitor
and commit signing off. Whatever program a planted configuration names, exec is denied and git fails visibly.

install() wraps subprocess.Popen once per process (gate/__init__.py calls it), so every call site, present and
future, is covered: argv[0] "git" or "/usr/bin/git" becomes
    /usr/bin/sandbox-exec -p <profile> <developer dir>/usr/bin/git -c core.hooksPath=/dev/null ... <args>
A process that is itself inside a Seatbelt sandbox (Claude Code's, where sandbox-exec cannot nest) does not wrap:
its git is already confined with it, as the agent's own commands are. sandbox_check() says so, the same test
moadix-signer makes; it is not a guess from a failed sandbox-exec. Outside a sandbox (the hooks, Terminal, the
corpus) every git is wrapped, and if sandbox-exec then fails, git fails: closed, not unconfined. tests/corpus
attacks it with a planted fsmonitor and runs every kind of git command the gate uses under the real profile.
"""
import os
import subprocess

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_HERE = os.path.dirname(os.path.realpath(__file__))
FIXTURE = os.path.exists(os.path.join(_HERE, "_testguard.py"))
GIT_NAMES = ("git", "/usr/bin/git")
OVERRIDES = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false",
             "-c", "tag.gpgSign=false", "-c", "log.showSignature=false"]


def developer_dir():
    """The selected developer directory (xcode-select's link), else the Command Line Tools."""
    try:
        d = os.readlink("/var/db/xcode_select_link")
        if os.path.isfile(os.path.join(d, "usr", "bin", "git")):
            return d
    except OSError:
        pass
    return "/Library/Developer/CommandLineTools"


def profile(dev=None):
    dev = dev or developer_dir()
    git = os.path.join(dev, "usr", "bin", "git")
    core = os.path.join(dev, "usr", "libexec", "git-core")
    return ('(version 1)(allow default)(deny process-exec)'
            '(allow process-exec (literal "%s") (subpath "%s"))' % (git, core))


def wrap(argv, dev=None):
    """The confined argv for a git argv; any other argv unchanged."""
    if not isinstance(argv, (list, tuple)) or not argv or str(argv[0]) not in GIT_NAMES:
        return argv
    dev = dev or developer_dir()
    return [SANDBOX_EXEC, "-p", profile(dev), os.path.join(dev, "usr", "bin", "git")] + OVERRIDES + [
        str(a) for a in argv[1:]]


def sandboxed():
    """True when this process runs inside a Seatbelt sandbox (libsystem_sandbox's sandbox_check on itself)."""
    import ctypes
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib.sandbox_check.restype = ctypes.c_int
        lib.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        return lib.sandbox_check(os.getpid(), None, 0) != 0
    except (OSError, AttributeError):
        return False  # cannot tell: wrap, so git fails closed if sandbox-exec cannot apply


_ORIG = subprocess.Popen.__init__


def _init(self, *args, **kwargs):
    if args:
        args = (wrap(args[0]),) + tuple(args[1:])
    elif "args" in kwargs:
        kwargs["args"] = wrap(kwargs["args"])
    _ORIG(self, *args, **kwargs)


def install(force=False):
    """Wrap subprocess.Popen in this process, unless it is already inside a sandbox. In a fixture gate,
    MOADIX_TEST_SAFEGIT names a stand-in for sandbox-exec (the wiring test), which wraps even there."""
    global SANDBOX_EXEC
    fake = os.environ.get("MOADIX_TEST_SAFEGIT") if FIXTURE else None
    if fake:
        SANDBOX_EXEC = fake
    if getattr(subprocess.Popen, "_moadix_safegit", False):
        return
    if not force and not fake and sandboxed():
        return  # already confined with this process; sandbox-exec cannot nest here
    subprocess.Popen.__init__ = _init
    subprocess.Popen._moadix_safegit = True
