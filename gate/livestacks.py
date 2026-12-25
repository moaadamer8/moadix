"""The live stacks on this Mac (docs/DESIGN-0.11-safety.md item 1, decision D1).

Every product whose `stack:` the operator adopted is listed here, so the hook protects every live stack on the Mac,
not only the session product's. The list is in the operator's state directory, ~/.config/moadix/live-stacks.json,
which the agent can neither read nor write (the sandbox's denyRead and denyWrite, and the path map's overlay class).
ADOPT of `stack:` writes the product's entry, and so does each /moadix:stack run.

A fixture gate copy (gate/_testguard.py present) keeps the directory under the fixture base instead.
"""
import contextlib
import fcntl
import json
import os
import time

HERE = os.path.dirname(os.path.realpath(__file__))
FIXTURE = os.path.exists(os.path.join(HERE, "_testguard.py"))
NAME = "live-stacks.json"


def opstate_dir():
    """The operator's state directory: ~/.config/moadix (a fixture's own under its base)."""
    if FIXTURE:
        return os.environ.get("MOADIX_FIXTURE_OPSTATE") or os.path.join(
            os.environ.get("MOADIX_GUARD_ROOT") or "/nonexistent-fixture-base", "opstate")
    return os.path.join(os.path.expanduser("~"), ".config", "moadix")


def path():
    return os.path.join(opstate_dir(), NAME)


def read():
    """[{project, root, at}] (empty when the file is missing or unreadable)."""
    try:
        with open(path()) as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return []
    out = []
    for e in doc.get("stacks") or [] if isinstance(doc, dict) else []:
        if isinstance(e, dict) and isinstance(e.get("project"), str) and e["project"]:
            out.append({"project": e["project"], "root": str(e.get("root") or ""), "at": e.get("at")})
    return out


def register(root, project):
    """Add or refresh the product's entry. Never raises: a failure leaves the session's own stack protected."""
    with contextlib.suppress(Exception):
        d = opstate_dir()
        os.makedirs(d, mode=0o700, exist_ok=True)
        root = os.path.realpath(root)
        with open(os.path.join(d, NAME + ".lock"), "a") as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
            stacks = [e for e in read() if not (e["root"] == root or e["project"] == project)]
            stacks.append({"project": project, "root": root, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                 time.gmtime())})
            tmp = path() + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"stacks": sorted(stacks, key=lambda e: e["project"])}, f, indent=1)
            os.replace(tmp, path())
        return True
    return False
