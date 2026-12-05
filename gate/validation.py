"""Validator results, computed ahead of time and cached per commit.

APPROVE must answer inside the UserPromptSubmit hook's timeout, and the ported
v1 validators take seconds to minutes (check-lld provisions PyYAML through uv).
So the validators never run inside APPROVE:

  the gate       starts a detached worker (gate/validate.py) for the current
                 phase when the agent's turn ends (Stop hook) or when the agent
                 calls /moadix:request-review, if the tree is clean and there is
                 no fresh result (ruling 2, increment 3). Only the gate starts
                 it; only the worker writes the cache.
  REVIEW <phase> optional and read-only: prints what the cache holds.
  APPROVE        reads the cache only. Missing, running, stale or dirty
                 counts as a FAILURE, never as a pass. The ledger line records
                 the sha256 of the exact cache file it relied on (`digest`).

A cache entry is fresh only when every part of its key still holds:
  commit      HEAD of the product repo when the run started
  clean       the working tree had no changes outside .sdlc/ (tracked or
              untracked; gitignored files are not part of the key)
  gate        sha256 of the gate's own code and config (an update invalidates)
  config      sha256 of .sdlc/product.yaml and .sdlc/config/*
  ledger      the ledger's length and head hash (a waiver changes results)
  verifiers   sha256 of .sdlc/cache/verify/<phase>/ (increment 4): a verifier's
              new evidence or a new launch makes the result stale

Exit-code contract (v1, kept): 0 pass, 2 unknown (the instrument could not
run), anything else fail. `n/a-by-profile` is recorded, never counted as a pass
or a failure. The verdict is "pass" only when no result is fail or unknown.

The cache lives in .sdlc/cache/, which the agent cannot write (hook + sandbox).
"""
import contextlib
import hashlib
import json
import os
import subprocess
import sys
import time

from . import state

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
WORKER = os.path.join(GATE_DIR, "validate.py")
STALE_LOCK_SECONDS = 3 * 3600  # increment 5: phase 9's scanners and 10c's load test run long


def cache_dir(root):
    return os.path.join(root, state.SDLC, "cache")


def slot(label, st=None):
    """0.9.12: the cache slot of a phase's result: the label, or `<label>.<scope>` for a scope seen through
    state.view (a hotfix's follow-up while the feature it paused runs again)."""
    return "%s.%s" % (label, st["_view"]) if st and st.get("_view") else label


def cache_file(root, label):
    return os.path.join(cache_dir(root), "validation-%s.json" % label)


def lock_file(root, label):
    return os.path.join(cache_dir(root), "validation-%s.lock" % label)


def _git(root, *args):
    try:
        p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=10)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


# 0.6.4 (F-2): files the operating system drops into folders (Finder, Explorer). They are never a
# deliverable, so the clean-tree checks ignore them, and INIT adds them to the repository's local
# exclude (.git/info/exclude) so git ignores them too.
OS_METADATA = (".DS_Store", "._*", ".Spotlight-V100", ".Trashes", "Thumbs.db", "desktop.ini")


def status_pathspec():
    """The pathspec every clean-tree check passes to `git status`: the whole tree except gate
    state, pending proposals and OS metadata files."""
    return ["--", ".", ":(exclude).sdlc", ":(exclude).sdlc-proposals"] + [
        ":(exclude,glob)**/%s" % n for n in OS_METADATA] + [":(exclude,glob)**/%s/**" % n for n in OS_METADATA[2:4]]


# 0.7.6 (task-tracker MF-46): check-traceability wrote its generated matrix to sdlc/08-traceability.md (phase 8's
# path) through 0.7.5, untracked. In a reopened phase 7 that file blocked a verifier launch and the clean-tree
# check, and the agent could neither remove nor commit it. 0.7.6 writes it into the gate's cache; a leftover copy
# is not counted as a change while it is untracked and is still the gate's own output (its generated header).
GATE_GENERATED = {"sdlc/08-traceability.md": ("# Traceability Matrix", "Do not hand-edit: it is regenerated on every "
                                                                         "phase-8 validation.")}


def gate_generated(root, rel):
    """True when rel is an untracked file the gate itself generated (a 0.7.5 leftover)."""
    marks = GATE_GENERATED.get(rel)
    if not marks:
        return False
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            head = f.read(1024)
    except OSError:
        return False
    return head.startswith(marks[0]) and marks[1] in head


def changed_paths(root, porcelain):
    """The paths of `git status --porcelain=v1` output, without an untracked file the gate generated."""
    out = []
    for ln in porcelain.splitlines():
        if not ln.strip():
            continue
        if ln.startswith("?? ") and gate_generated(root, ln[3:]):
            continue
        out.append(ln[3:])
    return out


def exclude_os_metadata(root):
    """Append the OS metadata names missing from the repository's local exclude file (never
    committed). Returns the names added; [] when there was nothing to add or git cannot say
    where the file is."""
    rc, out = _git(root, "rev-parse", "--git-path", "info/exclude")
    if rc != 0 or not out.strip():
        return []
    path = out.strip()
    if not os.path.isabs(path):
        path = os.path.join(root, path)
    try:
        with open(path) as f:
            have = {ln.strip() for ln in f}
    except FileNotFoundError:
        have = set()
    except OSError:
        return []
    add = [n for n in OS_METADATA if n not in have]
    if not add:
        return []
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as f:
        f.write("# OS metadata files, added by MOADIX INIT\n" + "".join(n + "\n" for n in add))
    return add


def tree_state(root):
    """(head or None, [changed paths outside .sdlc/ and .sdlc-proposals/]).
    .sdlc-proposals/ holds settings the agent proposes for ADOPT; validators do
    not read it, so a pending proposal does not make results stale."""
    rc, out = _git(root, "rev-parse", "--verify", "HEAD")
    head = out.strip() if rc == 0 and out.strip() else None
    rc, out = _git(root, "status", "--porcelain=v1", "--untracked-files=all", *status_pathspec())
    if rc != 0:
        return head, ["(git status failed)"]
    return head, changed_paths(root, out)


def _digest_files(paths):
    h = hashlib.sha256()
    for p in paths:
        h.update(p.encode() + b"\0")
        try:
            with open(p, "rb") as f:
                h.update(f.read())
        except OSError:
            h.update(b"(missing)")
        h.update(b"\0")
    return h.hexdigest()


def gate_version():
    """sha256 over the gate's code and config, by path relative to the gate."""
    h = hashlib.sha256()
    for d, dirs, fs in os.walk(GATE_DIR):
        dirs[:] = sorted(x for x in dirs if x != "__pycache__")
        for f in sorted(fs):
            if f.endswith((".py", ".yaml", ".toml", ".ini", ".js")):  # .js: the k6 wrapper (increment 5)
                full = os.path.join(d, f)
                h.update(os.path.relpath(full, GATE_DIR).encode() + b"\0")
                with open(full, "rb") as fh:
                    h.update(fh.read())
    return h.hexdigest()


def _auto_digest(root):
    """0.9.1: the gate's journal (gate/auto.py): a POLICY-ACCEPT changes what check-trivy accepts."""
    return _digest_files([os.path.join(root, state.SDLC, "auto.jsonl")])


def config_digest(root):
    p = state.paths(root)
    cfg = os.path.join(p["dir"], "config")
    files = [p["product"]]
    if os.path.isdir(cfg):
        files += [os.path.join(cfg, f) for f in sorted(os.listdir(cfg))]
    return _digest_files(files)


def key(root, st, label=None):
    from . import verify
    head, dirty = tree_state(root)
    lines = state.read_ledger(root)
    lhead = lines[-1].get("hash") if lines else "GENESIS"
    return {"commit": head, "clean": not dirty, "dirty": dirty[:20], "gate": gate_version(),
            "config": config_digest(root), "ledger": "%d:%s" % (st["ledger_seq"], lhead),
            "verifiers": verify.evidence_digest(root, label or st.get("current_phase")),
            "auto": _auto_digest(root),
            "scope": scope_of(st)}


def scope_of(st):
    """Increment 6: which phase table the result belongs to. A feature's phase 3 and the
    product's phase 3 share a label, never a result."""
    return "feature:%s" % st["feature"] if st.get("feature") else "product"


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def running(root, label):
    """Seconds the worker has been running, or None."""
    lf = lock_file(root, label)
    try:
        with open(lf) as f:
            pid, started = f.read().split()
        pid, started = int(pid), float(started)
    except (OSError, ValueError):
        return None
    if not _pid_alive(pid) or time.time() - started > STALE_LOCK_SECONDS:
        return None
    return time.time() - started


def read(root, label, st):
    """(status, data, detail). status: fresh | missing | running | stale | dirty | unreadable."""
    now_key = key(root, st, label)
    sl = slot(label, st)
    try:
        with open(cache_file(root, sl), "rb") as f:
            raw = f.read()
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
        data["_digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()  # what APPROVE records it relied on
    except FileNotFoundError:
        data = None
    except (OSError, ValueError) as e:
        return "unreadable", None, "the cached result could not be read (%s)" % type(e).__name__
    run_for = running(root, sl)
    if not now_key["commit"]:
        return "stale", data, "the repository has no commit yet; validators run against a commit"
    if not now_key["clean"]:
        return "dirty", data, "the working tree has uncommitted changes (%s); commit them first" % (
            ", ".join(now_key["dirty"][:5]))
    if data is None:
        if run_for is not None:
            return "running", None, "validators started %ds ago for commit %s" % (run_for, now_key["commit"][:12])
        return "missing", None, "no validator results for commit %s" % now_key["commit"][:12]
    k = data.get("key") or {}
    for field, what in (("commit", "a different commit (%s)" % str(k.get("commit"))[:12]),
                        ("clean", "a working tree with uncommitted changes"),
                        ("gate", "a different version of the gate"),
                        ("config", "a different .sdlc/product.yaml or .sdlc/config/"),
                        ("ledger", "a different ledger (an operator action was recorded since)"),
                        ("verifiers", "different verifier evidence (a verifier ran or was launched since)"),
                        ("scope", "another scope (the product's phases, or a different feature)")):
        if k.get(field) != now_key[field]:
            if run_for is not None:
                return "running", data, "validators started %ds ago for commit %s" % (run_for, now_key["commit"][:12])
            return "stale", data, "the cached results describe %s" % what
    if data.get("phase") != label:
        return "stale", data, "the cached results are for another phase"
    return "fresh", data, "validators ran %s on commit %s" % (data.get("finished_at"), now_key["commit"][:12])


def ensure(root, st):
    """Gate-side trigger (Stop hook, request-review): start the current phase's
    validators when its result is missing or stale and the tree is clean.
    Returns (started, status, detail). Never raises."""
    label = st.get("current_phase")
    if not label or label == "done":
        return False, "done", "every phase is approved"
    try:
        status, _data, detail = read(root, label, st)
    except Exception as e:  # best effort: APPROVE fails closed on a missing result anyway
        return False, "error", repr(e)
    for sid in st.get("_follow_ups") or []:  # 0.9.12: a hotfix's follow-up while the feature it paused runs
        with contextlib.suppress(Exception):  # best effort, as above
            v = state.view(st, sid)
            if v["current_phase"] != "done" and read(root, v["current_phase"], v)[0] in ("missing", "stale"):
                start(root, v["current_phase"], sid)
    if status in ("missing", "stale"):
        return start(root, label), status, detail
    return False, status, detail


def start(root, label, scope=None):
    """Start the worker unless one is running. Never raises. scope (0.9.12): a hotfix awaiting its follow-up."""
    sl = "%s.%s" % (label, scope) if scope else label
    if running(root, sl) is not None:
        return False
    try:
        os.makedirs(cache_dir(root), exist_ok=True)
        with open(os.path.join(cache_dir(root), "validation-%s.log" % sl), "w") as log:
            subprocess.Popen([sys.executable, "-I", WORKER, root, label] + ([scope] if scope else []), cwd=root,
                             stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log, start_new_session=True, close_fds=True)
        return True
    except OSError:
        return False


def wait(root, label, st, budget):
    deadline = time.time() + budget
    while True:
        status, data, detail = read(root, label, st)
        if status != "running" and not (status in ("missing", "stale") and running(root, label) is not None):
            return status, data, detail
        if time.time() >= deadline:
            return status, data, detail
        time.sleep(0.25)


def minor_file(root, label, st=None):
    """Increment 7 (Amendment 3 section 5): the phase's MINOR findings, outside the summary."""
    return os.path.join(cache_dir(root), "minor", "%s-%s.md" % ((scope_of(st) if st else "product").replace(":", "-"), label))


def summary(data, limit=8):
    """Operator-facing lines for a result set. Increment 7: only BLOCKER and MAJOR findings are
    shown; MINOR findings are counted and left in their file."""
    rows = []
    for r in (data or {}).get("results") or []:
        line = "%s: %s" % (r.get("validator"), r.get("result").upper())
        if r.get("result") not in ("pass",):
            line += " (%s)" % (r.get("first_line") or "").strip()[:160]
        rows.append(line)
    if not rows:
        rows.append("no validators are registered for this phase")
    out = rows[:limit] + (["... and %d more" % (len(rows) - limit)] if len(rows) > limit else [])
    if (data or {}).get("minor"):
        out.append("%d MINOR finding(s), not shown: %s" % (data["minor"], data.get("minor_file")))
    fz = frozen_text(data)
    if fz:
        out.append(fz)
    al = (data or {}).get("allowlisted") or []
    if al:
        out.append("%s (%d): %s" % (ALLOWLISTED_HEAD, len(al), " | ".join(al[:40]) + (
            " | ... and %d more" % (len(al) - 40) if len(al) > 40 else "")))
    un = unfixed_text(data)
    if un:
        out.append(un)
    return out


UNFIXED_HEAD = "Unfixed High/Critical image vulnerabilities (no fixed version; residual risk)"


def unfixed_key(u):
    """0.8.2: what an APPROVE's acceptance of one unfixed finding is bound to.
    - A declared image (`images:`, pinned by digest): CVE, package and the image's digest, which is stable.
    - An image the gate builds (`dockerfile` set): CVE, package, installed version and the Dockerfile's path (the
      image's role). Its image ID is NOT in the key: every build carries its run's label (moadix.run=<id>) in the
      image config, so Docker's ID and trivy's change on every run. A new installed version is a new finding.
    The ID stays in the evidence (`digest`) for tracing."""
    if u.get("dockerfile"):
        # 0.9.7 (MF-67): an image built at a compose build.target is bound to (Dockerfile, target): the same file at
        # another stage is another image. With no target the key is the 0.8.2 one, so earlier acceptances still hold.
        if u.get("stage"):
            return ("built", str(u.get("cve")), str(u.get("package")), str(u.get("installed")), str(u.get("dockerfile")),
                    str(u.get("stage")))
        return ("built", str(u.get("cve")), str(u.get("package")), str(u.get("installed")), str(u.get("dockerfile")))
    return ("image", str(u.get("cve")), str(u.get("package")), str(u.get("digest")))


def unfixed_digest(items):
    """0.8.2: the sha256 of an unfixed set: its sorted acceptance keys (unfixed_key), as JSON."""
    import hashlib
    rows = sorted({unfixed_key(u) for u in items or [] if isinstance(u, dict)})
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def unfixed_of(output):
    """0.8.2: ([unfixed finding], only) from a validator's output: its `UNFIXED <json>` lines, and whether it printed
    UNFIXED-ONLY (its only failures are unfixed findings the last APPROVE did not accept)."""
    got, only = [], False
    for ln in (output or "").splitlines():
        s = ln.strip()
        if s == "UNFIXED-ONLY":
            only = True
        elif s.startswith("UNFIXED {"):
            try:
                u = json.loads(s[len("UNFIXED "):])
            except ValueError:
                continue
            if isinstance(u, dict):
                got.append(u)
    return got, only


def unfixed_text(data):
    """0.8.2: REVIEW's line for the unfixed set: every finding (CVE, package, image digest, or for a built image its
    Dockerfile and this build's ID) and whether the last APPROVE accepted it; APPROVE records this set."""
    un = (data or {}).get("unfixed") or []
    if not un:
        return ""
    rows = ["%s [%s] %s@%s in %s (%s)%s" % (u.get("cve"), u.get("severity"), u.get("package"), u.get("installed"),
                                          u.get("image"), "Dockerfile %s%s, this build %s%s" % (
                                              u.get("dockerfile"), " target %s" % u["stage"] if u.get("stage") else "",
                                              u.get("digest"), "; %s" % u["rating"] if u.get("rating") else "")
                                          if u.get("dockerfile") else u.get("digest"),
                                          " accepted at ledger seq %s" % u["accepted_seq"] if u.get("accepted_seq")
                                          else " NOT YET ACCEPTED") for u in un]
    return "%s (%d, set sha256 %s): %s. APPROVE %s records this set as the operator's acceptance" % (
        UNFIXED_HEAD, len(un), str(data.get("unfixed_sha256") or unfixed_digest(un))[:12], " | ".join(rows),
        data.get("phase") or "")


ALLOWLISTED_HEAD ="Allowlisted test-fixture findings, by the operator's adopted allowlist (not blocking)"


def allowlisted(results):
    """0.8.0 (task-tracker MF-59): every finding a validator allowlisted (its "ALLOWLISTED ..." output lines), so REVIEW
    shows what was let through and why."""
    out = []
    for r in results or []:
        for ln in (r.get("output") or "").splitlines():
            if ln.strip().startswith("ALLOWLISTED "):
                out.append("%s: %s" % (r.get("validator"), ln.strip()[len("ALLOWLISTED "):][:400]))
    return out


FROZEN_HEAD = "Frozen findings rated BLOCKER by the critic, not blocking"


DROPPED_HEAD = "Dropped critic findings (malformed, not counted; the critic raises them again on its next run)"


def frozen_text(data):
    """0.7.2 (ruling A1): the frozen-text findings the critic rated BLOCKER, in full, or "". 0.9.3 (MF-79): and
    the critic findings dropped as malformed."""
    fb = (data or {}).get("frozen_blockers") or []
    dr = (data or {}).get("dropped") or []
    parts = (["%s: %s" % (FROZEN_HEAD, " | ".join(fb))] if fb else []) + (
        ["%s: %s" % (DROPPED_HEAD, " | ".join(dr))] if dr else [])
    return ". ".join(parts)


def findings(data, limit=6):
    """The failing/unknown validators' own output lines (the 'findings')."""
    out = []
    for r in (data or {}).get("results") or []:
        if r.get("result") in ("fail", "unknown", "stale"):
            lines = [ln.strip() for ln in (r.get("output") or "").splitlines()
                     if not ln.strip().startswith("MINOR") and (
                         ln.strip().startswith(("FAIL", "ERR", "MISSING", "UNKNOWN", "BLOCKER", "MAJOR", "STALE"))
                         or "FAIL" in ln[:12])]
            out.append("%s %s: %s" % (r.get("validator"), r.get("result").upper(),
                                       "; ".join(lines[:limit]) or (r.get("first_line") or "")[:200]))
    return out
