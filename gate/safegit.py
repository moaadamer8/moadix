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
A test fixture (gate/_testguard.py present) confines when sandbox-exec can apply: inside Claude Code's sandbox it
cannot nest, so there git runs unwrapped, as toolrun's tools do; in Terminal (the corpus, run-all) it runs confined,
and tests/corpus attacks it with a planted fsmonitor.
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


def _can_confine():
    try:
        return _ORIG_RUN([SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"], capture_output=True,
                         timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


_ORIG_RUN = subprocess.run
_ORIG = subprocess.Popen.__init__


def _init(self, *args, **kwargs):
    if args:
        args = (wrap(args[0]),) + tuple(args[1:])
    elif "args" in kwargs:
        kwargs["args"] = wrap(kwargs["args"])
    _ORIG(self, *args, **kwargs)


def install(force=False):
    """Wrap subprocess.Popen in this process. A fixture gate does not, unless force, or unless MOADIX_TEST_SAFEGIT
    names a stand-in for sandbox-exec (the wiring test; read in a fixture gate only)."""
    global SANDBOX_EXEC
    fake = os.environ.get("MOADIX_TEST_SAFEGIT") if FIXTURE else None
    if fake:
        SANDBOX_EXEC = fake
    if getattr(subprocess.Popen, "_moadix_safegit", False):
        return
    if FIXTURE and not force and not fake and not _can_confine():
        return  # inside Claude Code's sandbox Seatbelt cannot nest; in Terminal a fixture gate confines too
    subprocess.Popen.__init__ = _init
    subprocess.Popen._moadix_safegit = True
