"""0.9.17 (GF-10 part 2, the operator's answer 3 of 2026-12-06): the agent's write log, for CLEAN.

Every write the PreToolUse hook ALLOWS in a product (Write, Edit, MultiEdit, NotebookEdit, and each target a Bash
command names that the hook can see: >, touch, mkdir, cp, mv, rm, sed -i ...) is a line in
.sdlc/cache/writes.jsonl, written by the gate (the agent cannot write .sdlc/):

  {"ts", "id", "tool", "session", "agent", "path", "head", "before"}     the PreToolUse hook, before the write
  {"ts", "id", "path", "head", "after"}                                    the PostToolUse hook, after it

`path` is repo-relative; `head` is the commit the write was made on; `before` and `after` are the sha256 of the
file's bytes, "dir" for a directory, "link" for a symbolic link, or null when nothing is there. A Write also logs
each missing parent directory it creates. `id` is Claude Code's tool_use_id, which pairs the two lines.

The log only grows from what the gate saw; a write it cannot attribute (npm, docker, a test run) is not in it, and
CLEAN refuses those files. A tool call the user then declined has a `before` line and no `after` line: CLEAN treats
it as no change, and the file's current bytes decide.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import subprocess
import time

from . import state

LOG = "writes.jsonl"
MAX_BYTES = 4 * 1024 * 1024  # past this the oldest half is dropped (a dropped record only makes CLEAN refuse)


def path(root):
    return os.path.join(root, state.SDLC, "cache", LOG)


def digest(ab):
    """sha256 hex of a file, "dir", "link", or None when nothing is there."""
    if os.path.islink(ab):
        return "link"
    if os.path.isdir(ab):
        return "dir"
    try:
        h = hashlib.sha256()
        with open(ab, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def rel_in(root, ab):
    """The repo-relative path when `ab` is inside the product and not gate state or .git, else None."""
    r = os.path.realpath(root)
    ab = os.path.normpath(ab)
    if not ab.startswith(r + os.sep):
        return None
    rel = os.path.relpath(ab, r)
    if rel.split(os.sep, 1)[0] in (state.SDLC, ".git"):
        return None
    return rel


def _head(root):
    try:
        p = subprocess.run([state.GIT, "-C", root, "rev-parse", "--verify", "HEAD"], capture_output=True, text=True,
                           timeout=10)
        return p.stdout.strip() if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


@contextlib.contextmanager
def _locked(root):
    p = path(root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".lock", "a") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _append(root, lines):
    if not lines:
        return
    p = path(root)
    with _locked(root):
        with contextlib.suppress(OSError):
            if os.path.getsize(p) > MAX_BYTES:
                with open(p) as f:
                    keep = f.readlines()
                keep = keep[len(keep) // 2:]
                with open(p + ".tmp", "w") as f:
                    f.writelines(keep)
                os.replace(p + ".tmp", p)
        with open(p, "a") as f:
            f.write("".join(json.dumps(x, sort_keys=True) + "\n" for x in lines))


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def intent(root, targets, tool, hook_input, parents=False):
    """Log the writes the hook just allowed (`targets`: absolute paths). Never raises."""
    with contextlib.suppress(Exception):
        root = os.path.realpath(root)
        tid = hook_input.get("tool_use_id")
        head = _head(root)
        lines, seen = [], set()
        base = {"ts": _now(), "id": tid, "tool": tool, "session": hook_input.get("session_id"),
                "agent": hook_input.get("agent_id"), "head": head}
        for ab in targets:
            ab = os.path.normpath(ab)
            if parents:  # a Write creates the directories it needs: they are the agent's too
                d, missing = os.path.dirname(ab), []
                while rel_in(root, d) and not os.path.lexists(d):
                    missing.append(d)
                    d = os.path.dirname(d)
                for m in reversed(missing):
                    rel = rel_in(root, m)
                    if rel not in seen:
                        seen.add(rel)
                        lines.append(dict(base, path=rel, before=None))
            rel = rel_in(root, ab)
            if rel and rel not in seen:
                seen.add(rel)
                lines.append(dict(base, path=rel, before=digest(ab)))
        _append(root, lines)


def done(hook_input):
    """PostToolUse: log the bytes after each write the PreToolUse line of this tool_use_id named. Never raises."""
    with contextlib.suppress(Exception):
        tid = hook_input.get("tool_use_id")
        cwd = hook_input.get("cwd") or os.getcwd()
        root = state.find_root(cwd)
        if not tid or not root:
            return
        root = os.path.realpath(root)
        p = path(root)
        if not os.path.exists(p):
            return
        with open(p) as f:
            tail = f.readlines()[-2000:]
        mine, done_ = [], set()
        for ln in tail:
            with contextlib.suppress(ValueError):
                x = json.loads(ln)
                if x.get("id") == tid and "before" in x:
                    mine.append(x)
                elif x.get("id") == tid and "after" in x:
                    done_.add(x.get("path"))
        out = []
        for x in mine:
            if x["path"] in done_:
                continue
            done_.add(x["path"])
            out.append({"ts": _now(), "id": tid, "path": x["path"], "head": x.get("head"),
                        "after": digest(os.path.join(root, x["path"]))})
        _append(root, out)


def events(root):
    """{path: [event]} in log order; an event is {"id", "head", "before", "after" (absent when unknown), "ts"}."""
    p = path(root)
    out, index = {}, {}
    try:
        with open(p) as f:
            raw = f.readlines()
    except OSError:
        return out
    for ln in raw:
        try:
            x = json.loads(ln)
        except ValueError:
            continue
        rel = x.get("path")
        if not isinstance(rel, str):
            continue
        key = (x.get("id"), rel)
        if "before" in x:
            ev = {"id": x.get("id"), "head": x.get("head"), "before": x.get("before"), "ts": x.get("ts"),
                  "tool": x.get("tool")}
            out.setdefault(rel, []).append(ev)
            index[key] = ev
        elif "after" in x and key in index and "after" not in index[key]:
            index[key]["after"] = x.get("after")
    return out
