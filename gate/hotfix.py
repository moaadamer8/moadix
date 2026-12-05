"""0.9.11 (Amendment 4 section 1): the hotfix lane's gate-side helpers (the scope itself is gate/pathmap.py
HOTFIX, the command HOTFIX <id> <code> in gate/opcmd.py, the checks gate/v1/check_hotfix.py).

HF8, the follow-up (the hotfix's phase 12), is approved within FOLLOW_UP_DAYS of the release (its phase 11's
approval); past that STATUS shows it overdue.
"""
import calendar
import time

from . import pathmap

FOLLOW_UP_DAYS = 7


def _epoch(ts):
    try:
        return calendar.timegm(time.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def follow_up(st, now=None):
    """(days since the release, overdue: bool) for an active hotfix at its follow-up, else None."""
    if not pathmap.is_hotfix(st.get("feature")) or st.get("current_phase") != pathmap.RETRO:
        return None
    rel = next((p for p in st["phases"] if p["label"] == pathmap.RELEASE), None)
    t = _epoch((rel or {}).get("at"))
    if t is None:
        return None
    days = int(((now if now is not None else time.time()) - t) // 86400)
    return days, days >= FOLLOW_UP_DAYS


def status_text(st, now=None):
    f = follow_up(st, now)
    if f is None:
        return ""
    days, overdue = f
    hid = pathmap.hotfix_id(st["feature"])
    if overdue:
        return (" HOTFIX %s FOLLOW-UP OVERDUE: released %d days ago; HF8 (phase %s: the regression test, the product "
                "documents to update, the root-cause follow-up) is due within %d days of the release." % (
                    hid, days, pathmap.RETRO, FOLLOW_UP_DAYS))
    return " Hotfix %s: follow-up (HF8, phase %s) due within %d days of the release (%d left)." % (
        hid, pathmap.RETRO, FOLLOW_UP_DAYS, FOLLOW_UP_DAYS - days)


# ---------------------------------------------------------------- 0.9.12: a hotfix pauses the active feature
# Ruling of 2026-12-05 (docs/ROUND-0.9-PLAN.md section 5, item 7): HOTFIX while a feature is active is allowed and
# pauses the feature. The hotfix starts from the last release, on branch hotfix/<id>; after its release (APPROVE 11)
# the feature resumes on its own branch and must merge the hotfix's changes before its next phase can close. The
# gate switches the work tree itself (the agent's checkout and merge are refused: they rewrite .sdlc/), keeping the
# gate's state as it is: every .sdlc/ and .sdlc-proposals/ path a switch would touch is put back afterwards.
import os  # noqa: E402
import subprocess  # noqa: E402

BRANCH = "hotfix/%s"
STATE_DIRS = (".sdlc", ".sdlc-proposals")
EXCLUDE = [":(exclude).sdlc", ":(exclude).sdlc-proposals"]


def branch_of(hid):
    return BRANCH % hid


def _git(root, *args, timeout=60):
    from . import state
    from .feature import GATE_AUTHOR
    try:
        p = subprocess.run([state.GIT, "-C", root] + GATE_AUTHOR + list(args), capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)


def current_branch(root):
    rc, out, _e = _git(root, "symbolic-ref", "-q", "--short", "HEAD")
    return out if rc == 0 and out else None


def dirty(root):
    """The paths outside the gate's state that are not committed (git status, untracked included)."""
    from . import validation
    rc, out, _e = _git(root, "status", "--porcelain", *validation.status_pathspec())
    return validation.changed_paths(root, out) if rc == 0 else ["(git status failed)"]


def _state_paths(root, *refs):
    """Every gate-state path tracked at HEAD or at one of refs: the paths a checkout or a merge may write."""
    out = set()
    for ref in ("HEAD",) + refs:
        rc, ls, _e = _git(root, "ls-tree", "-r", "--name-only", ref, "--", *STATE_DIRS)
        if rc == 0:
            out.update(x for x in ls.splitlines() if x)
    return sorted(out)


def _snapshot(root, rels):
    snap = {}
    for rel in rels:
        try:
            with open(os.path.join(root, rel), "rb") as f:
                snap[rel] = f.read()
        except FileNotFoundError:
            snap[rel] = None
    return snap


def _restore(root, snap):
    for rel, data in snap.items():
        path = os.path.join(root, rel)
        if data is None:
            if os.path.lexists(path):
                os.unlink(path)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".moadix-tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)


def switch(root, ref, create=None):
    """Check out `ref` (or create branch `create` at `ref`) with the gate's state kept. None, or the error."""
    snap = _snapshot(root, _state_paths(root, ref))
    args = ["checkout", "-q", "-f"] + (["-b", create, ref] if create else [ref])
    rc, _o, err = _git(root, *args)
    _restore(root, snap)
    return None if rc == 0 else "git checkout %s failed: %s" % (create or ref, err[:200])


def start(root, hid, release):
    """HOTFIX during a feature: branch hotfix/<id> at the last release. None, or the error (nothing changed)."""
    br = branch_of(hid)
    rc, _o, _e = _git(root, "rev-parse", "--verify", "-q", "refs/heads/" + br)
    if rc == 0:
        return "branch %s already exists" % br
    return switch(root, release, create=br)


def resume(root, hid, paused):
    """The hotfix's APPROVE 11 recorded: back to the paused feature's branch (or its commit), then merge
    hotfix/<id>. Returns (merged, text). A merge that conflicts outside the gate's state is aborted: the feature
    then owes it (owed_reason), and the agent ports the change by hand."""
    br = branch_of(hid)
    err = switch(root, paused.get("branch") or paused.get("head"))
    if err:
        return False, " The gate could NOT switch back to feature %s's branch (%s). Tell the operator." % (
            paused.get("feature"), err)
    snap = _snapshot(root, _state_paths(root, br))
    # the gate's state as HEAD has it while git merges (git refuses to merge over changed or untracked paths);
    # the snapshot is put back after, and the merge commit records it
    at_head = set(_state_paths(root))
    if at_head:
        _git(root, "checkout", "-q", "HEAD", "--", *sorted(at_head))
    for rel in snap:
        if rel not in at_head and os.path.lexists(os.path.join(root, rel)):
            os.unlink(os.path.join(root, rel))
    rc, _o, err = _git(root, "merge", "--no-ff", "--no-commit", br)
    _rc2, unmerged, _e = _git(root, "diff", "--name-only", "--diff-filter=U")
    bad = [x for x in unmerged.splitlines() if x and not x.startswith(tuple(d + "/" for d in STATE_DIRS))]
    if bad or (rc != 0 and not unmerged):
        _git(root, "merge", "--abort")
        _restore(root, snap)
        return False, (" Feature %s resumed on %s. The gate's merge of %s into it hit a conflict in %s and was "
                       "aborted: the feature owes the hotfix's change, and none of its phases closes until HEAD holds "
                       "it (port the change, its test included, by hand where the phase allows; REVIEW and STATUS "
                       "name what is missing)." % (
                           paused.get("feature"), paused.get("branch") or str(paused.get("head"))[:12], br,
                           ", ".join(bad[:8]) or err[:200]))
    _restore(root, snap)
    tracked = [r for r, d in snap.items() if d is not None]
    gone = [r for r, d in snap.items() if d is None]
    if tracked:
        _git(root, "add", "-f", "--", *tracked)
    if gone:
        _git(root, "rm", "-q", "--cached", "--ignore-unmatch", "--", *gone)
    rc, _o, err = _git(root, "commit", "--no-verify", "-q", "-m",
                       "MOADIX: merge hotfix %s into feature %s (the hotfix's release resumed it)" % (
                           hid, paused.get("feature")))
    if rc != 0:
        _git(root, "merge", "--abort")
        _restore(root, snap)
        return False, " Feature %s resumed, but committing the merge of %s failed (%s); the feature owes it." % (
            paused.get("feature"), br, err[:200])
    return True, " Feature %s resumed on %s, and the gate merged %s into it (commit %s)." % (
        paused.get("feature"), paused.get("branch") or "its commit", br,
        _git(root, "rev-parse", "--short=12", "HEAD")[1])


def _patch(root, o):
    rc, out, _e = _git(root, "diff", "--binary", o["base"], o["commit"], "--", ".", *EXCLUDE,
                       ":(exclude)%s/%s" % (pathmap.HOTFIXES_DIR, pathmap.hotfix_id(o["hotfix"])))
    if rc != 0:
        return None
    return out + "\n" if out else ""


def owed(root, st):
    """The hotfixes the active feature still owes: those whose release commit HEAD does not contain and whose
    change (the diff from the hotfix's start to its release, outside the gate's state and its own documents) is not
    already in the tree."""
    from . import state
    out = []
    for o in st.get("_owed") or []:
        if not o.get("commit") or not o.get("base"):
            continue
        rc, _x, _e = _git(root, "merge-base", "--is-ancestor", o["commit"], "HEAD")
        if rc == 0:
            continue
        patch = _patch(root, o)
        if patch == "":
            continue
        if patch is not None:
            p = subprocess.run([state.GIT, "-C", root, "apply", "--check", "-R", "-"], input=patch,
                               capture_output=True, text=True, timeout=60)
            if p.returncode == 0:
                continue
        out.append(o)
    return out


def owed_reason(root, st):
    """None, or why no phase of the active feature may close yet."""
    if not st.get("_owed") or st.get("_view"):
        return None
    left = owed(root, st)
    if not left:
        return None
    return ("feature %s has not merged %s: its phases close only once HEAD holds each hotfix's release commit or its "
            "change (the gate merges it when the feature resumes; when that merge conflicted, port the change, its "
            "test included, by hand)" % (st.get("feature"), ", ".join(
                "hotfix %s (released at %s, branch %s)" % (pathmap.hotfix_id(o["hotfix"]), str(o["commit"])[:12],
                                                          branch_of(pathmap.hotfix_id(o["hotfix"]))) for o in left)))


def pause_text(root, st, now=None):
    """STATUS lines (0.9.12): a paused feature, a merge owed, each follow-up due."""
    from . import state
    out = ""
    pz = st.get("_paused")
    if pz:
        out += (" Feature %s is paused by hotfix %s; it resumes on %s when the hotfix's phase %s is approved." % (
            pz.get("feature"), pathmap.hotfix_id(st.get("feature")), pz.get("branch") or str(pz.get("head"))[:12],
            pathmap.RELEASE))
    why = owed_reason(root, st) if st.get("_owed") else None
    if why:
        out += " Merge owed: %s." % why
    for sid in st.get("_follow_ups") or []:
        try:
            t = status_text(state.view(st, sid), now)
        except state.GateError:
            continue
        if t:
            out += t.rstrip(".") + "; approve it with APPROVE %s %s <code>." % (pathmap.RETRO, sid)
    return out
