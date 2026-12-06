"""0.9.17 (GF-10 part 2, docs/DESIGN-stack-control.md, the operator's answer 3 of 2026-12-06): CLEAN.

`/moadix:clean <path>...` is a gate command the AGENT calls, with no operator code. The PreToolUse hook sees the call
and does the work at once; the result is .sdlc/cache/clean.json, which the agent reads. It acts only on what the
gate's write log (gate/writelog.py) shows the agent did:

  - an UNTRACKED file is removed when the log shows the agent creating it and every change since is the agent's
    own recorded write, ending in the file's current bytes;
  - a TRACKED file is restored to HEAD when the log shows the agent's writes to it since the current HEAD, the first
    of them starting from HEAD's own bytes (so no operator edit came first), every later one starting where the one
    before ended, and the last ending in the file's current bytes (so nobody changed it after the agent);
  - a directory is removed only when CLEAN emptied it and the log shows the agent creating it.

Everything else is refused, each with its reason: a path the log does not show the agent writing, a tracked file
whose change is not wholly the agent's since HEAD, a protected path (gate state, Claude Code configuration, secrets
and key material, the Keychain, the managed home, _bmad, .git), a link, a path outside the product. A refusal the
operator may act on names the operator's command. The path map's phase rule does not apply: a file of another
phase is removed when it is the agent's (MF-75).

Each CLEAN that removes or restores is a journal line `CLEAN` (gate/auto.py) listing the paths and their digests,
countersigned by the next operator code.
"""
import contextlib
import hashlib
import json
import os
import shlex
import subprocess
import time

from . import pathmap, state, writelog

PROTECTED = {"gate-state", "cc-config", "managed", "keychain", "shell-rc", "secret", "bmad"}
FORM = "/moadix:clean <path>... (the files or directories to remove or restore, relative to the product root)"


def result_path(root):
    return os.path.join(root, state.SDLC, "cache", "clean.json")


def _git(root, *args, text=True):
    return subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=text, timeout=30)


def _tracked(root, rel):
    return _git(root, "ls-files", "--error-unmatch", "--", rel).returncode == 0


def _head_sha(root, rel):
    p = _git(root, "cat-file", "blob", "HEAD:%s" % rel, text=False)
    return hashlib.sha256(p.stdout).hexdigest() if p.returncode == 0 else None


def _chain(evs, start):
    """(state after the chain, None) when every event starts where the one before ended, else (None, the event)."""
    s = start
    for ev in evs:
        if ev["before"] != s:
            return None, ev
        s = ev["after"] if "after" in ev else ev["before"]
    return s, None


def _protected(root, ab, rel):
    if rel == ".git" or rel.startswith(".git" + os.sep) or "/.git/" in "/" + rel + "/":
        return "it is the repository's own data (.git), which CLEAN never touches"
    d = pathmap.classify(ab, root, 0)
    if d.klass in PROTECTED:
        return d.reason
    return None


def _file(root, rel, head, log):
    """('removed'|'restored', entry) or ('refused', entry)."""
    ab = os.path.join(root, rel)
    evs = log.get(rel) or []
    cur = writelog.digest(ab)
    q = shlex.quote(rel)
    if cur == "link":
        return "refused", {"path": rel, "reason": "it is a link; CLEAN removes plain files only",
                           "operator_command": "rm -- %s" % q}
    if _tracked(root, rel):
        mine = [e for e in evs if e.get("head") == head]
        if not mine:
            why = ("the write log shows the agent editing it only before the current commit (HEAD %s); a restore "
                   "needs the agent's writes since that commit" % head[:12]) if evs else (
                "the write log shows no agent write to this tracked file since the current commit, so its change is "
                "not the agent's")
            return "refused", {"path": rel, "reason": why, "operator_command": "git restore -- %s" % q}
        want = _head_sha(root, rel)
        if cur == want:
            return "refused", {"path": rel, "reason": "it already matches HEAD; there is nothing to restore"}
        end, bad = _chain(mine, want)
        if bad is not None and bad is mine[0]:
            return "refused", {"path": rel, "reason": (
                "its bytes before the agent's first write since the current commit (%s) were not the committed ones: "
                "someone else (the operator) edited it first, and a restore would discard that edit; CLEAN never "
                "restores an operator's edit" % bad.get("ts")), "operator_command": "git restore -- %s" % q}
        if bad:
            return "refused", {"path": rel, "reason": "it was changed by someone other than the agent between the "
                                                      "agent's writes (before %s)" % bad.get("ts"),
                               "operator_command": "git restore -- %s" % q}
        if cur != end:
            return "refused", {"path": rel, "reason": "it was changed since the agent's last write, so it is not the "
                                                      "agent's alone any more", "operator_command": "git restore -- %s" % q}
        p = _git(root, "restore", "--source=HEAD", "--worktree", "--", rel)
        if p.returncode != 0 or writelog.digest(ab) != want:
            return "refused", {"path": rel, "reason": "git restore failed: %s" % (p.stderr or "").strip()[:200]}
        return "restored", {"path": rel, "sha256": want, "was": cur}
    if cur is None:
        return "refused", {"path": rel, "reason": "nothing is there"}
    created = max((i for i, e in enumerate(evs) if e["before"] is None), default=None)
    if created is None:
        return "refused", {"path": rel, "reason": "the write log does not show the agent creating it (a file of the "
                                                  "operator's, or one written by a tool the gate cannot attribute)",
                           "operator_command": "rm -- %s" % q}
    end, bad = _chain(evs[created:], None)
    if bad:
        return "refused", {"path": rel, "reason": "it was changed by someone other than the agent between the agent's "
                                                  "writes (before %s)" % bad.get("ts"), "operator_command": "rm -- %s" % q}
    if cur != end:
        return "refused", {"path": rel, "reason": "it was changed since the agent's last write, so it is not the "
                                                  "agent's alone any more", "operator_command": "rm -- %s" % q}
    os.unlink(ab)
    return "removed", {"path": rel, "kind": "file", "sha256": cur}


def _agent_dir(rel, log):
    return any(e["before"] is None and e.get("after", "dir") == "dir" for e in log.get(rel) or [])


def run(cwd, args):
    """The deny reason, or None when CLEAN ran (its result in .sdlc/cache/clean.json). Never raises."""
    try:
        root = state.find_root(cwd)
        if not root:
            return "/moadix:clean runs in a MOADIX product"
        root = os.path.realpath(root)
        st, problems = state.current_state(root)
        if problems:
            return "/moadix:clean: the gate state failed its integrity check"
        try:
            reqs = shlex.split(args or "")
        except ValueError as e:
            return "/moadix:clean: the paths could not be read (%s); the form is %s" % (e, FORM)
        if not reqs:
            return "/moadix:clean names no path; the form is %s" % FORM
        head = writelog._head(root) or ""
        log = writelog.events(root)
        removed, restored, refused, dirs = [], [], [], []
        base = os.path.realpath(cwd) if cwd else root
        for r in reqs:
            ab = os.path.normpath(os.path.join(base, os.path.expanduser(r)))
            if os.path.basename(ab):  # the parents as they really are: a link never leads CLEAN out of the product
                ab = os.path.join(os.path.realpath(os.path.dirname(ab)), os.path.basename(ab))
            if not (ab == root or ab.startswith(root + os.sep)):
                refused.append({"path": r, "reason": "it is outside the product (%s)" % root})
                continue
            rel = os.path.relpath(ab, root)
            if rel == ".":
                refused.append({"path": r, "reason": "CLEAN never removes the product root"})
                continue
            why = _protected(root, ab, rel)
            if why:
                refused.append({"path": r, "reason": "protected: %s" % why})
                continue
            if os.path.isdir(ab) and not os.path.islink(ab):
                for dp, dns, fns in os.walk(ab, topdown=True):
                    dns[:] = [d for d in dns if not _protected(root, os.path.join(dp, d),
                                                               os.path.relpath(os.path.join(dp, d), root))]
                    dirs.append(os.path.relpath(dp, root))
                    for fn in sorted(fns):
                        fa = os.path.join(dp, fn)
                        frel = os.path.relpath(fa, root)
                        why = _protected(root, fa, frel)
                        if why:
                            refused.append({"path": frel, "reason": "protected: %s" % why})
                            continue
                        kind, entry = _file(root, frel, head, log)
                        {"removed": removed, "restored": restored, "refused": refused}[kind].append(entry)
                continue
            kind, entry = _file(root, rel, head, log)
            {"removed": removed, "restored": restored, "refused": refused}[kind].append(entry)
            if kind == "removed":
                d = os.path.dirname(rel)
                while d and d != ".":
                    dirs.append(d)
                    d = os.path.dirname(d)
        for d in sorted(set(dirs), key=lambda x: -x.count(os.sep)):
            ad = os.path.join(root, d)
            with contextlib.suppress(OSError):
                if os.path.isdir(ad) and not os.listdir(ad) and _agent_dir(d, log) and not _git(
                        root, "ls-files", "--", d).stdout.strip():
                    os.rmdir(ad)
                    removed.append({"path": d, "kind": "dir"})
        doc = {"commit": head, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "removed": removed,
               "restored": restored, "refused": refused}
        if removed or restored:
            try:
                from . import auto
                with auto._locked(root):
                    auto._append(root, "CLEAN", {"commit": head, "removed": removed, "restored": restored})
                with contextlib.suppress(Exception):
                    from . import inbox
                    inbox.render(root, state.current_state(root)[0])
            except Exception as e:  # noqa: BLE001 (the files changed; say the record failed)
                doc["journal_error"] = "the journal line could not be written: %s" % e
        p = result_path(root)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".tmp", "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        os.replace(p + ".tmp", p)
        return None
    except Exception as e:  # noqa: BLE001
        return "/moadix:clean failed: %r" % (e,)
