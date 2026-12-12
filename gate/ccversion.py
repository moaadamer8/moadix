"""0.9.13 (Amendment 4 section 9, "Tied to Claude Code internals"): the Claude Code versions MOADIX has verified.

The gate holds a list of Claude Code versions on which the full corpus has passed:
<MOADIX_HOME>/verified-versions.json, root-owned, written only by managed/install.sh, which runs the corpus
(tests/run-all.sh, every suite) on a version that is not in it and adds the version only when every suite passed.
On any other version operator commands are not recorded and the reply says why; STATUS and REVIEW still answer.
A MOADIX home with no list (a test home) does not check.

Which Claude Code runs the hook: the hook's ancestor processes (ps), up to MAX_DEPTH. A native install runs
~/.local/share/claude/versions/<version> (the version is the file name); a `claude` binary is asked `--version`; an
npm install runs node on @anthropic-ai/claude-code/cli.js (the version is its package.json's). When none is found,
the version is unknown, and an unknown version is not a verified one. Outside Claude Code (the doctor in Terminal)
`claude --version` on PATH is asked instead.

0.9.18 (GF-13): the managed policy turns Claude Code's background update off, so the version changes only when the
operator chooses. The refusal and STATUS name the way back (managed/doctor.sh pins back to the newest verified
version, gate/ccpin.py) and the deliberate way forward (managed/install.sh --update-claude, which runs the corpus).
"""
import json
import os
import re
import subprocess

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
MOADIX_HOME = os.path.dirname(GATE_DIR)
FIXTURE = os.path.exists(os.path.join(GATE_DIR, "_testguard.py"))
LIST = os.path.join(MOADIX_HOME, "verified-versions.json")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
MAX_DEPTH = 12
PS = "/bin/ps"


def verified(path=None):
    """The verified versions ([{version, verified_at, corpus}]), or None when this home has no list."""
    try:
        with open(path or LIST) as f:
            doc = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return []  # unreadable: nothing is verified (fail closed)
    vs = doc.get("versions") if isinstance(doc, dict) else None
    return [v for v in vs if isinstance(v, dict) and VERSION.match(str(v.get("version") or ""))] if \
        isinstance(vs, list) else []


def _ps():
    """{pid: (ppid, comm, args)} of every process (the hook runs outside the sandbox)."""
    table = {}
    p = subprocess.run([PS, "-A", "-o", "pid=,ppid=,comm="], capture_output=True, text=True, timeout=10)
    for ln in p.stdout.splitlines():
        parts = ln.strip().split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = [int(parts[1]), parts[2], ""]
    p = subprocess.run([PS, "-A", "-o", "pid=,args="], capture_output=True, text=True, timeout=10)
    for ln in p.stdout.splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) in table:
            table[int(parts[0])][2] = parts[1]
    return {k: tuple(v) for k, v in table.items()}


def _ask(path):
    """`<path> --version` -> 'x.y.z', else None."""
    try:
        p = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"^\s*(\d+\.\d+\.\d+)\b", p.stdout or "")
    return m.group(1) if p.returncode == 0 and m else None


def _package_version(cli):
    try:
        with open(os.path.join(os.path.dirname(cli), "package.json")) as f:
            v = str(json.load(f).get("version") or "")
        return v if VERSION.match(v) else None
    except (OSError, ValueError, AttributeError):
        return None


def identify(comm, args, ask=_ask):
    """(version, how) when this process is Claude Code, else None."""
    base, parent = os.path.basename(comm), os.path.basename(os.path.dirname(comm))
    grand = os.path.basename(os.path.dirname(os.path.dirname(comm)))
    if VERSION.match(base) and parent == "versions" and grand == "claude":
        return base, "native install %s" % comm
    if base == "claude":
        v = ask(comm)
        return (v, "%s --version" % comm) if v else (None, "%s did not answer --version" % comm)
    if base == "node":
        m = re.search(r"(\S*@anthropic-ai/claude-code/cli\.m?js)\b", args or "")
        if m:
            v = _package_version(m.group(1))
            return (v, "npm install %s" % m.group(1)) if v else (None, "%s has no readable package.json" % m.group(1))
    return None


def find(table, start, ask=_ask):
    """(version, how) of the first Claude Code process among start's ancestors (start included), else
    (None, why)."""
    pid, seen = start, 0
    while pid and pid in table and seen < MAX_DEPTH:
        ppid, comm, args = table[pid]
        hit = identify(comm, args, ask)
        if hit:
            return hit
        pid, seen = ppid, seen + 1
    return None, "no Claude Code process among the hook's parent processes"


def running(terminal=False):
    """(version, how) of the Claude Code this hook runs under (or, in Terminal, `claude` on PATH)."""
    if FIXTURE and os.environ.get("MOADIX_TEST_CC_VERSION") is not None:  # test fixtures only
        v = os.environ["MOADIX_TEST_CC_VERSION"]
        return (v or None), "fixture"
    try:
        v, how = find(_ps(), os.getppid())
    except (OSError, subprocess.SubprocessError) as e:
        v, how = None, "ps failed (%s)" % type(e).__name__
    if v is None and terminal:
        for d in os.environ.get("PATH", "").split(os.pathsep):
            c = os.path.join(d, "claude")
            if d and os.access(c, os.X_OK):
                v2 = _ask(c)
                if v2:
                    return v2, "%s --version (PATH)" % c
    return v, how


def newest(path=None):
    """0.9.18 (GF-13): the newest verified version, by number (2.1.341 over 2.1.99), or None."""
    names = [x["version"] for x in verified(path) or []]
    return max(names, key=lambda v: tuple(int(n) for n in v.split("."))) if names else None


def _ways(path, v):
    """0.9.18 (GF-13): the way back (pin to the newest verified version) and the deliberate way forward."""
    nw = newest(path)
    back = ("In Terminal, managed/doctor.sh offers to pin Claude Code back to %s, the newest verified version "
            "(managed/doctor.sh --pin does it without asking). " % nw) if nw else ""
    return back + ("To move to %s deliberately, managed/install.sh --update-claude%s updates Claude Code and runs the "
                   "corpus on it (about 75 minutes), adding it when every suite passes" % (
                       v or "a new version", " " + v if v else ""))


def problem(version_how=None, path=None):
    """Why operator commands are not recorded on this Claude Code, or None (verified, or no list here)."""
    vs = verified(path)
    if vs is None:
        return None
    v, how = version_how or running()
    names = [x["version"] for x in vs]
    if v is None:
        return ("MOADIX could not tell which Claude Code version runs this session (%s), and it records operator "
                "commands only on a version its full corpus has passed on (%s). %s" % (
                    how, ", ".join(names) or "none yet", _ways(path, None)))
    if v in names:
        return None
    return ("Claude Code %s is not a version MOADIX has verified (its full corpus has passed on: %s), so operator "
            "commands are not recorded on it. %s" % (v, ", ".join(names) or "none yet", _ways(path, v)))


def describe(version_how=None, path=None):
    """One line for STATUS: the running version and whether it is verified."""
    vs = verified(path)
    if vs is None:
        return ""
    v, how = version_how or running()
    ok = v is not None and v in [x["version"] for x in vs]
    if ok:
        return " Claude Code %s: verified." % v
    nw = newest(path)
    return " Claude Code %s: NOT verified, so operator commands are not recorded (%s)." % (
        v or "unknown", ("managed/doctor.sh in Terminal pins back to %s, the newest verified; or managed/install.sh "
                         "--update-claude verifies this one" % nw) if nw else "re-run managed/install.sh")


def add(path, version, corpus, at):
    """The list with `version` added (or its entry refreshed); used by managed/verified_versions.py."""
    vs = verified(path) or []
    vs = [x for x in vs if x["version"] != version] + [{"version": version, "verified_at": at, "corpus": corpus}]
    return {"versions": vs}
