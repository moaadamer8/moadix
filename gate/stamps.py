"""0.9.16: the operator's stamp on evidence the operator produced (STAMP <code>).

Some evidence only the operator can make: a Lighthouse run signed in, a check in Firefox or Safari (the live verifier
drives only Chromium, GF-9). The provenance audit (gate/v1/provenance.py) needs to know where each cited file came
from, and at release it blocks on a file whose origin it cannot establish (Constitution 4.5). An agent can write any
sidecar, so a sidecar cannot say "the operator made this". The ledger can: STAMP is an operator command, under a code.

The agent commits the operator's files under evidence/ and proposes the stamp in .sdlc-proposals/stamps.yaml:

    stamps:
      - path: evidence/live/operator/lighthouse.json
        for: [10a:lighthouse]                    # the claims it supports, as provenance writes them
        method: Lighthouse 12.6 in Chrome DevTools, signed in, run by the operator on 2026-12-06

The operator types STAMP <code>. The gate checks each file is committed and unchanged since the commit, records each
path with its sha256, claims and method in the ledger, and removes the proposal. The provenance audit then treats each
file as produced by the operator, for its claims, at the commit of the STAMP line, while its bytes keep that sha256.
A file changed after the stamp loses it. Nothing is written beside the evidence: the ledger is the stamp.
"""
import contextlib
import hashlib
import os
import re
import subprocess

from . import state

FILE = "stamps.yaml"
MAX = 50
MAX_BYTES = 50 << 20
KEYS = ("path", "for", "method")
CLAIM_RE = re.compile(r"^[0-9]{1,2}[a-z]?:[A-Za-z0-9][A-Za-z0-9._-]*(?::[A-Za-z0-9._-]+)?$")  # as provenance.CLAIM_RE
PATH_RE = re.compile(r"^evidence/[A-Za-z0-9._@+-][A-Za-z0-9._@+/ -]{0,250}$")


class StampError(Exception):
    pass


class NothingToStamp(StampError):
    pass


def proposal(root):
    return os.path.join(root, ".sdlc-proposals", FILE)


def _entries(root):
    """The proposal's entries, checked for shape: [{path, for, method}]. Raises StampError."""
    from .v1 import hlib
    p = proposal(root)
    if not os.path.isfile(p) or os.path.islink(p):
        raise NothingToStamp(".sdlc-proposals/%s does not exist: the agent writes it first, naming each file the "
                             "operator made, its claims and how it was made" % FILE)
    try:
        doc = hlib.load_yaml(p)
    except Exception as e:  # noqa: BLE001
        raise StampError("it does not parse (%s)" % e) from None
    raw = (doc or {}).get("stamps") if isinstance(doc, dict) else None
    if not isinstance(raw, list) or not raw:
        raise StampError("`stamps:` must be a list of entries, each with path, for and method")
    if len(raw) > MAX:
        raise StampError("it lists %d files; at most %d per STAMP" % (len(raw), MAX))
    out, probs, seen = [], [], set()
    for n, ent in enumerate(raw, 1):
        if not isinstance(ent, dict):
            probs.append("entry %d is not a mapping" % n)
            continue
        extra = sorted(set(ent) - set(KEYS))
        if extra:
            probs.append("entry %d: unknown key(s) %s (only path, for and method)" % (n, ", ".join(extra)))
        path = ent.get("path")
        if not isinstance(path, str) or not PATH_RE.match(path) or ".." in path.split("/") or "//" in path or \
                path.endswith(".provenance.yaml"):
            probs.append("entry %d: path %r must be a committed file under evidence/ (repo-relative, no `..`)" % (
                n, path))
        elif path in seen:
            probs.append("entry %d: %s is listed twice" % (n, path))
        claims = ent.get("for")
        if isinstance(claims, str):
            claims = [claims]
        if not isinstance(claims, list) or not claims or len(claims) > 10 or not all(
                isinstance(c, str) and CLAIM_RE.match(c) for c in claims):
            probs.append("entry %d: for must list 1 to 10 claim ids, <phase>:<id>[:<qualifier>] such as "
                         "10a:lighthouse or 10a:US-3:firefox (got %r)" % (n, ent.get("for")))
        method = ent.get("method")
        if not isinstance(method, str) or len(method.split()) < 4 or len(method) > 300 or "\n" in method.strip():
            probs.append("entry %d: method must say in one line of four words or more (300 characters at most) "
                         "how the operator made the file" % n)
        if isinstance(path, str):
            seen.add(path)
        out.append({"path": path, "for": claims, "method": " ".join(str(method or "").split())})
    if probs:
        raise StampError("; ".join(probs))
    return out


def lint(root):
    """Problems of .sdlc-proposals/stamps.yaml, checked when written ([] when it is absent or well formed)."""
    try:
        _entries(root)
    except NothingToStamp:
        return []
    except StampError as e:
        return [".sdlc-proposals/%s: %s" % (FILE, e)]
    return []


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout.strip()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def plan(root):
    """[{path, sha256, for, method}] for STAMP to record. Raises NothingToStamp or StampError."""
    out, probs = [], []
    for e in _entries(root):
        full = os.path.join(root, e["path"])
        if not os.path.isfile(full) or os.path.islink(full):
            probs.append("%s is not a file in the work tree" % e["path"])
            continue
        if os.path.getsize(full) > MAX_BYTES:
            probs.append("%s is larger than %d MiB" % (e["path"], MAX_BYTES >> 20))
            continue
        rc, blob = _git(root, "rev-parse", "HEAD:%s" % e["path"])
        if rc != 0:
            probs.append("%s is not committed: the agent commits the operator's file first, so the stamp is on a "
                         "commit" % e["path"])
            continue
        rc, now = _git(root, "hash-object", "--", e["path"])
        if rc != 0 or now != blob:
            probs.append("%s differs from its committed bytes: commit it (or restore it) first, so the stamp is on "
                         "a commit" % e["path"])
            continue
        out.append(dict(e, sha256=sha256(full)))
    if probs:
        raise StampError("; ".join(probs))
    return out


def done(root):
    """Remove the proposal once STAMP is recorded."""
    with contextlib.suppress(FileNotFoundError):
        os.remove(proposal(root))


def recorded(st):
    """{path: [stamp, ...]} from the verified ledger's STAMP lines, oldest first; each stamp has path, sha256, for,
    method, seq, at and source_commit."""
    out = {}
    for e in (st or {}).get("_entries") or []:
        if str(e.get("action") or "").split(" ", 1)[0] != "STAMP":
            continue
        pl = state.decode_payload(e)
        for s in pl.get("stamps") or []:
            if isinstance(s, dict) and s.get("path") and s.get("sha256"):
                out.setdefault(str(s["path"]), []).append(dict(s, seq=e.get("seq"), at=e.get("ts"),
                                                               source_commit=pl.get("source_commit")))
    return out
