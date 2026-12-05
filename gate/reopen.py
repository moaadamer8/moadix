"""0.9.10 (Amendment 5 sections 3.2 and 3.2.1, rulings R6 and R7; round 0.9 row 18): the agent's AUTO-REOPEN.

The agent may reopen an earlier phase without a code when a correction belongs there. It asks with a request:

    .sdlc-proposals/reopen/<any name>.yaml      (one at a time)
        phase: "3"                  the phase to reopen: closed, earlier than the current one, not a mandatory gate
        finding: gap-critic.GC-7-2  the finding that needs it: a verifier or critic finding (<role>.<id>), SF-n,
                                    SEC-nnn, CARRY-..., a failing validator of the current phase, or an open inbox
                                    item D-n; for phase 4 also `new-risk:<slug>` (R7: an implementation change
                                    revealed a new risk), with `evidence`
        why: "..."                  why the correction belongs in that phase
        paths: [sdlc/03-hld.md]     every file the fix will change (repository paths, no globs)
        attempts: [{fix, rerun, failed}]   the fix cycles already tried for the finding (they count toward R6)
        evidence: ["src/x.ts:12"]   path:line in files at HEAD (required for new-risk:)
        why_not_lane: "..."         only when the fix lane would apply (phase 7's code from phases 8 to 10c): why not

The gate reads it when the agent's turn ends (gate/auto.py advance, under the operator's `auto_reopen: on` in
autonomy.yaml) and checks it against 3.2:
  - the target is not a mandatory gate (0, 2, 6, 11, 11b, 12, B);
  - it names a finding the gate knows, and the path map confirms every path is the target phase's (and no
    mandatory gate's) own;
  - it stays inside the approved requirements: no path of a mandatory gate (the PRD's acceptance criteria are phase
    2's, the UX decisions phase 6's), no collapsed phase (a collapse is a ruling), no item the operator answered;
  - the issue's correction budget is not used up (R6): the AUTO-REOPENs already counted for the issue, plus the
    attempts listed, plus this one, at most three.

Passed, the gate writes `AUTO-REOPEN <phase>` to its journal (countersigned by the next operator code like every
gate action): the target and every later phase go back to draft, carries are handled as for REOPEN, and the cycle
counts toward R6. While the target is open again, it auto-closes only when its commits since the reopen touched the
declared paths (and the phase's own sdlc/<label>/ contract files) and nothing else (gate/auto.py clean).

A request that breaks a rule is refused and becomes an escalation: the gate writes an inbox item of its own (kind
auto-refused, with the history of the issue's cycles when R6 is used up) and removes the request. A request that is
malformed, or names a finding the gate does not know, stays where it is, and REVIEW says why (the agent's to fix).

Phase 4 (3.2.1, R7). AUTO-REOPEN of phase 4 is allowed and counts toward R6. When phase 4 closes again its threat
model is compared with the one it was last closed on (`threat_model_changes`): a SEC-ID removed, a severity
lowered, a mitigation, threat, trust boundary or STRIDE category dropped or rewritten is a weakening, and a SEC-ID
added (or whose severity rose) that is critical or high and not mitigated, or that states no severity, is an
unresolved risk. Either keeps phase
4 open for the operator (escalated, never auto-closed); a check a DECIDE ruled broken does not pass a phase 4 the
agent reopened (security checks are never bypassed by the gate's own action). The audit trail is the journal line
(then the ledger line), the commits, and the registry entry the gate renders in .sdlc/decisions.md.
"""
import contextlib
import json
import os
import re
import subprocess

from . import pathmap, state

DIR = os.path.join(".sdlc-proposals", "reopen")
FIELDS = ("phase", "finding", "why", "paths", "attempts", "evidence", "why_not_lane")
MAX_PATHS = 50
R6_CYCLES = 3  # ruling R6 (the same budget as gate/opcmd.py R6_CYCLES)
FINDING = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")
NEW_RISK = re.compile(r"^new-risk:[a-z0-9][a-z0-9-]{0,47}$")
SEC_ID = re.compile(r"^SEC-\d{3}$")
INBOX_ID = re.compile(r"^D-\d{1,4}$")
GLOB_CHARS = re.compile(r"[*?\[\]{}]")


class RequestError(Exception):
    """The agent's to fix: the request stays, REVIEW says why."""


class Refused(Exception):
    """A rule of 3.2 is broken: the request is refused and becomes an escalation (an inbox item)."""

    def __init__(self, msg, history=None):
        super().__init__(msg)
        self.history = history or []


def requests(root):
    d = os.path.join(root, DIR)
    if not os.path.isdir(d):
        return []
    return sorted(os.path.join(d, f) for f in os.listdir(d) if not f.startswith("."))


def errors_path(root):
    return os.path.join(root, state.SDLC, "cache", "reopen-errors.json")


def request_errors(root):
    try:
        with open(errors_path(root)) as f:
            errs = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in errs.items() if os.path.exists(os.path.join(root, k))}


def _set_errors(root, errs):
    if errs:
        os.makedirs(os.path.dirname(errors_path(root)), exist_ok=True)
        with open(errors_path(root), "w") as f:
            json.dump(errs, f, sort_keys=True, indent=1)
    else:
        with contextlib.suppress(OSError):
            os.unlink(errors_path(root))


def _git_show(root, rev, rel):
    p = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (rev, rel)], capture_output=True)
    return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else None


def _head(root):
    p = subprocess.run([state.GIT, "-C", root, "rev-parse", "--verify", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


# ---------------------------------------------------------------- the request
def parse(doc):
    """The normalized request, or RequestError."""
    from . import inbox
    if not isinstance(doc, dict):
        raise RequestError("a reopen request must be a YAML mapping")
    bad = sorted(str(k) for k in doc if k not in FIELDS)
    if bad:
        raise RequestError("unknown field(s) %s; allowed: %s" % (", ".join(bad), ", ".join(FIELDS)))
    phase = str(doc.get("phase") or "")
    finding = str(doc.get("finding") or "").strip()
    if not finding or not FINDING.match(finding):
        raise RequestError("finding is required: the id of the finding that needs the reopen (letters, digits and "
                           "`_.:-`, at most 80)")
    try:
        why = inbox._text(doc.get("why"), "why")
        attempts = inbox.attempts_of(doc.get("attempts"))
        lane = inbox._text(doc.get("why_not_lane"), "why_not_lane", False)
        ev = doc.get("evidence") or []
        if not isinstance(ev, list) or len(ev) > 20:
            raise RequestError("evidence must be a list of at most 20 path:line references")
        ev = [inbox._text(x, "evidence") for x in ev]
    except inbox.InboxError as e:
        raise RequestError(str(e)) from e
    paths = doc.get("paths")
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_PATHS:
        raise RequestError("paths must list 1 to %d files the fix will change" % MAX_PATHS)
    norm = []
    for x in paths:
        rel = str(x or "").strip()
        if not rel or rel.startswith("/") or GLOB_CHARS.search(rel) or ".." in rel.split("/") or \
                os.path.normpath(rel) != rel:
            raise RequestError("path %r must be a repository-relative file path, with no glob, `..` or `./`" % x)
        norm.append(rel)
    return {"phase": phase, "finding": finding, "why": why, "paths": sorted(set(norm)), "attempts": attempts,
            "evidence": ev, "why_not_lane": lane}


def _known_finding(root, st, req):
    """None when the gate knows the finding; else RequestError. Refused for an item the operator answered."""
    from . import auto, critic, inbox, opcmd, validation
    f, target, cur = req["finding"], req["phase"], st["current_phase"]
    if INBOX_ID.match(f):
        items = {it.get("id"): it for it in inbox.read(root) if "_malformed" not in it}
        if f not in items:
            raise RequestError("%s is not an item of the decision inbox" % f)
        if f in (st.get("_decisions") or {}):
            raise Refused("%s was answered by the operator's DECIDE (ledger seq %s): that answer is an operator "
                          "ruling, and a reopen to change what it settled is outside the approved requirements" % (
                              f, st["_decisions"][f].get("seq")))
        return
    if NEW_RISK.match(f):
        if target != pathmap.THREAT_MODEL:
            raise RequestError("`new-risk:` names a risk the threat model does not hold yet; only phase %s is "
                               "reopened for one (R7)" % pathmap.THREAT_MODEL)
        head = _head(root)
        if not req["evidence"] or not all(auto._cited(root, head, e) for e in req["evidence"]):
            raise RequestError("a new risk needs evidence: path:line in a file at HEAD, for each reference")
        return
    if SEC_ID.match(f) and f in _sec_blocks(root, st, _head(root)):
        return
    if critic.CARRY_ID.match(f):
        if f in (st.get("_carries") or {}):
            return
        raise RequestError("%s is not a carry of this product" % f)
    status, data, _d = validation.read(root, cur, st)
    if status == "fresh" and any(r.get("validator") == f and r.get("result") == "fail"
                                 for r in data.get("results") or []):
        return
    vf = None
    with contextlib.suppress(Exception):
        vf = opcmd._verifier_finding(root, f)
    if vf is not None and vf[0] is not None:
        return
    key = f.split(":", 1)[0].upper()
    if opcmd.FINDING_ID.match(key) and key in (opcmd._finding_severities(root) or {}):
        return
    raise RequestError("%s names no finding the gate knows: a verifier or critic finding (<role>.<id>) in the "
                       "evidence, SF-n or SEC-nnn in the documents at HEAD, a carry, a validator that failed in phase "
                       "%s's fresh result, or an inbox item D-n%s" % (
                           f, cur, " (for phase %s also new-risk:<slug> with evidence)" % pathmap.THREAT_MODEL
                           if target == pathmap.THREAT_MODEL else ""))


def judge(root, st, req):
    """The AUTO-REOPEN payload, or RequestError (stays) or Refused (escalated)."""
    from . import auto
    cfg = auto.settings(root)
    if not cfg or not cfg.get("reopen"):
        raise RequestError("AUTO-REOPEN is not adopted: the operator adopts `auto_reopen: on` in "
                           ".sdlc-proposals/config/autonomy.yaml (ADOPT <code>). Until then, propose an inbox item "
                           "asking for REOPEN %s" % req["phase"])
    cur, target = st["current_phase"], req["phase"]
    if cur == "done":
        raise RequestError("every phase of this scope is closed; there is no current phase to reopen from")
    phases = {p["label"]: p for p in st["phases"]}
    order = [p["label"] for p in st["phases"]]
    if target not in phases:
        raise RequestError("phase %r is not a phase of this scope" % target)
    if target in auto.MANDATORY:
        raise Refused("phase %s is a mandatory gate: reopening it is always the operator's REOPEN %s <reason> <code> "
                      "(Amendment 5 section 3.2)" % (target, target))
    if order.index(target) >= order.index(cur):
        raise RequestError("phase %s is not earlier than the current phase %s; fix it where you are" % (target, cur))
    ph = phases[target]
    if ph["status"] == "COLLAPSED":
        raise Refused("phase %s was collapsed by a recorded ruling; reopening it changes that ruling, which is the "
                      "operator's (outside the approved requirements)" % target)
    if ph["status"] not in state.DECIDED:
        raise RequestError("phase %s is %s, not closed" % (target, ph["status"]))
    _known_finding(root, st, req)
    # the path map (3.2): every path the fix changes is the target phase's own, and no mandatory gate's
    table = state.scope_table(st)
    ids = {lab: pid for pid, lab, _n, _p in table}
    mand = {ids[x] for x in auto.MANDATORY if x in ids}
    for rel in req["paths"]:
        prot = next((why for g, _c, why in pathmap.PROTECTED_ALWAYS if pathmap.glob_match(g, rel)), None)
        if prot and not pathmap.any_glob(pathmap.PROTECTED_EXCEPTIONS, rel):
            raise Refused("%s %s; no reopen lets the agent write it" % (rel, prot))
        owners = pathmap.phase_owners(rel, table)
        if ids[target] not in owners:
            names = [lab for pid, lab, _n, _p in table if pid in owners]
            raise Refused("the path map does not confirm the fix: %s is %s, not phase %s's" % (
                rel, "phase %s's" % "/".join(names) if names else "no phase's", target))
        if owners and set(owners) & mand:
            m = [lab for pid, lab, _n, _p in table if pid in set(owners) & mand]
            raise Refused("%s is also phase %s's, a mandatory gate: a fix there changes approved requirements (a PRD "
                          "acceptance criterion, a UX decision or a release), which only the operator reopens" % (
                              rel, "/".join(m)))
    # the fix lane is preferred when it applies (3.2)
    if target == pathmap.IMPL and cur in pathmap.LANE and \
            all(pathmap.any_glob(pathmap.LANE_GLOBS, r) for r in req["paths"]) and not req["why_not_lane"]:
        raise RequestError("the fix lane applies: phase %s fixes phase %s's code without a reopen (Fix-Lane: "
                           "<entry> in the commit message). Reopen only when the lane's limits rule it out, and say "
                           "why in why_not_lane" % (cur, pathmap.IMPL))
    # R6: the correction budget of the issue
    issue = req["finding"]
    so_far = (st.get("_reopen_cycles") or {}).get(issue, 0)
    cycle = so_far + len(req["attempts"]) + 1
    if cycle > R6_CYCLES:
        hist = (st.get("_reopen_history") or {}).get(issue) or []
        raise Refused("the correction budget of %s is used up (ruling R6: %d unsuccessful cycles per issue; %d "
                      "counted from reopens, %d attempts listed). Escalated with the history" % (
                          issue, R6_CYCLES, so_far, len(req["attempts"])), history=hist)
    out = {"phase": target, "finding": issue, "issue": issue, "why": req["why"], "paths": req["paths"],
           "attempts": req["attempts"], "evidence": req["evidence"], "from_phase": cur, "cycle": cycle,
           "budget": R6_CYCLES, "cycles_before": so_far, "closed_commit": ph.get("commit"),
           "closed_status": ph["status"], "source_commit": _head(root)}
    if req["why_not_lane"]:
        out["why_not_lane"] = req["why_not_lane"]
    if st.get("feature"):
        out["feature"] = st["feature"]
    return out


def _escalate(root, st, req, why, history):
    """The inbox item for a refused request (12.3: a refused AUTO action is not done)."""
    from . import inbox
    att = list(req.get("attempts") or [])
    for h in history:
        att.append({"fix": "AUTO-REOPEN of phase %s (%s)" % (h.get("phase"), h.get("why") or h.get("by")),
                    "rerun": "the phase's checks, cycle %s of %s" % (h.get("cycle"), h.get("budget")),
                    "failed": "the issue came back (%s)" % ("ledger seq %s" % h["seq"] if h.get("seq") else
                                                           "awaiting countersignature")})
    doc = {"phase": st["current_phase"], "kind": "auto-refused",
           "what": "AUTO-REOPEN of phase %s for %s refused: %s" % (req.get("phase"), req.get("finding"), why),
           "evidence": (req.get("evidence") or []) + (req.get("paths") or [])[:20 - len(req.get("evidence") or [])],
           "choice": "not done: phase %s stays closed and %s stays open (12.3: a refused AUTO action is not done)" % (
               req.get("phase"), req.get("finding")),
           "options": [{"key": "not-done", "effect": "strict", "text": "leave phase %s closed; the finding stays "
                                                                       "open" % req.get("phase")},
                       {"key": "operator-reopen", "effect": "other",
                        "text": "the operator reopens it: REOPEN %s <reason> <code>" % req.get("phase")}],
           "recommendation": "operator-reopen", "why": req.get("why") or why, "blocks": "nothing",
           "finding": req.get("finding"), "attempts": att[:10]}
    return inbox.add_gate_item(root, doc, st)


def process(root):
    """Called from gate/auto.py advance (the journal lock held). The AUTO-REOPEN journal entry written, or None."""
    from . import auto, inbox
    from .v1 import hlib
    reqs = requests(root)
    if not reqs:
        _set_errors(root, {})
        return None
    st, problems = state.current_state(root)
    if problems:
        return None
    if len(reqs) > 1:
        _set_errors(root, {os.path.relpath(p, root): "one reopen request at a time: %d are waiting in %s/" % (
            len(reqs), DIR) for p in reqs})
        return None
    p = reqs[0]
    rel = os.path.relpath(p, root)
    req = {}
    try:
        if os.path.islink(p) or not os.path.isfile(p) or os.lstat(p).st_nlink > 1:
            raise RequestError("not a plain file")
        if os.path.getsize(p) > 32768:
            raise RequestError("larger than 32 KiB")
        with open(p, encoding="utf-8") as f:
            raw = hlib.parse_yaml(f.read())
        if isinstance(raw, dict):
            req = {k: raw.get(k) for k in ("phase", "finding", "why", "paths", "evidence")}
            req["phase"] = str(req.get("phase") or "")
        req = parse(raw)
        payload = judge(root, st, req)
    except RequestError as e:
        _set_errors(root, {rel: str(e)})
        return None
    except Refused as e:
        try:
            did = _escalate(root, st, dict({"attempts": []}, **req), str(e), e.history)
        except inbox.InboxError as e2:
            _set_errors(root, {rel: "%s; and the escalation could not be written: %s" % (e, e2)})
            return None
        auto._log(root, "AUTO-REOPEN refused, escalated as %s: %s" % (did, e))
        os.unlink(p)
        with contextlib.suppress(OSError):
            os.rmdir(os.path.join(root, DIR))
        _set_errors(root, {})
        return None
    except Exception as e:  # noqa: BLE001 (unreadable YAML and the like: the agent's to fix)
        _set_errors(root, {rel: "could not be read: %s" % e})
        return None
    j = auto._append(root, "AUTO-REOPEN %s" % payload["phase"], payload)
    os.unlink(p)
    with contextlib.suppress(OSError):
        os.rmdir(os.path.join(root, DIR))
    _set_errors(root, {})
    st2, problems2 = state.current_state(root)
    if not problems2 or all("phase.yaml differs" in x for x in problems2):
        state.write_phase(root, st2)
    with contextlib.suppress(Exception):
        inbox.render(root, st2)
    return j


# ---------------------------------------------------------------- the open reopen (3.2): only the declared paths
def undeclared(root, st, label):
    """Paths changed since the AUTO-REOPEN of `label` that it did not declare (or None when `label` is not open
    under an AUTO-REOPEN). Its own contract files (sdlc/<label>/) and the always-allowed paths are not counted."""
    from . import contract
    ro = st.get("_auto_reopen")
    if not ro or ro.get("phase") != label or not ro.get("source_commit"):
        return None
    head = _head(root)
    p = subprocess.run([state.GIT, "-C", root, "diff", "--name-only", "--no-renames", ro["source_commit"], head],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return ["(the commits since the reopen could not be read: %s)" % p.stderr.strip()[:120]]
    own = contract.contract_dir(st, label).rstrip("/") + "/"
    allowed = set(ro.get("paths") or [])
    return [x for x in sorted(set(p.stdout.split())) if x not in allowed and not x.startswith(own) and
            not pathmap.any_glob(pathmap.ALWAYS_ALLOW, x) and not x.startswith(state.SDLC + "/")]


# ---------------------------------------------------------------- phase 4 (3.2.1, R7)
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "info": 0, "informational": 0}
SEV_FIELDS = ("Severity", "Risk", "Risk rating", "Residual risk")
STATUS_FIELDS = ("Current status", "Status")
RESOLVED = ("mitigated", "resolved", "closed", "fixed")
TEXT_FIELDS = (("Mitigation requirement", "mitigation"), ("Threat", "threat"))


def _tm_files(root, st, rev):
    """The threat model's documents at `rev`: phase 4's own markdown files named 04-*."""
    if not rev:
        return []
    p = subprocess.run([state.GIT, "-C", root, "ls-tree", "-r", "--name-only", rev], capture_output=True, text=True)
    if p.returncode != 0:
        return []
    table = state.scope_table(st)
    tid = next(pid for pid, lab, _n, _p in table if lab == pathmap.THREAT_MODEL)
    return [x for x in p.stdout.split() if os.path.basename(x).startswith("04-") and x.endswith(".md") and
            tid in pathmap.phase_owners(x, table)]


def _sec_blocks(root, st, rev):
    from .v1 import check_threat_model as ctm
    out = {}
    for rel in _tm_files(root, st, rev):
        text = _git_show(root, rev, rel)
        if text:
            for sid, blk in ctm.parse_blocks(text).items():
                out.setdefault(sid, blk)
    return out


def _field(blk, names):
    from .v1 import check_threat_model as ctm
    for n in names:
        v = ctm.field(blk, n)
        if v:
            return v
    return None


def _sev(blk):
    v = _field(blk, SEV_FIELDS)
    if not v:
        return None, None
    w = v.strip().lower().split()[0].strip(".,;:*_") if v.strip() else ""
    return w, SEVERITY.get(w)


def _norm(t):
    return " ".join((t or "").lower().split()).rstrip(".")


def _refs(blk, name, rx):
    return set(re.findall(rx, _field(blk, (name,)) or ""))


def _stride(blk):
    return {c.strip().lower() for c in re.split(r"[,/|]", _field(blk, ("STRIDE",)) or "") if c.strip()}


def threat_model_changes(root, st, base, head):
    """{added, strengthened, changed, weakened: [text], unresolved: [text]} between phase 4's last closed commit
    `base` and `head`. weakened and unresolved keep phase 4 open for the operator (3.2.1)."""
    old, new = _sec_blocks(root, st, base), _sec_blocks(root, st, head)
    out = {"base": base, "added": sorted(set(new) - set(old)), "strengthened": [], "changed": [], "weakened": [],
           "unresolved": []}
    for sid in sorted(old):
        if sid not in new:
            out["weakened"].append("%s was removed" % sid)
            continue
        o, n = old[sid], new[sid]
        if _norm(o) == _norm(n):
            continue
        out["changed"].append(sid)
        weak = []
        (ow, orank), (nw, nrank) = _sev(o), _sev(n)
        if orank is not None and (nrank is None or nrank < orank):
            weak.append("its severity went from %s to %s" % (ow, nw or "none"))
        for fname, word in TEXT_FIELDS:
            ot, nt = _norm(_field(o, (fname,))), _norm(_field(n, (fname,)))
            if ot and not nt:
                weak.append("its %s was removed" % word)
            elif ot and ot not in nt:
                weak.append("its %s was rewritten, not extended (a narrowing unless the operator rules otherwise)" %
                            word)
        lost = _refs(o, "Trust boundary", r"\bTB-\d+\b") - _refs(n, "Trust boundary", r"\bTB-\d+\b")
        if lost:
            weak.append("it no longer covers %s" % ", ".join(sorted(lost)))
        gone = _stride(o) - _stride(n)
        if gone:
            weak.append("it dropped STRIDE %s" % ", ".join(sorted(gone)))
        if weak:
            out["weakened"].append("%s: %s" % (sid, "; ".join(weak)))
        else:
            out["strengthened"].append(sid)
    rose = [sid for sid in out["changed"] if (_sev(new[sid])[1] or 0) > (_sev(old[sid])[1] or 0)]
    for sid in out["added"] + rose:  # a new risk, or one that got worse; the rest the operator approved before
        blk = new[sid]
        w, rank = _sev(blk)
        if rank is None:
            out["unresolved"].append("%s was added and states no severity (**Severity:** critical, high, "
                                     "medium or low), so the gate cannot tell whether it is a critical or high risk"
                                     % sid)
            continue
        status = _norm(_field(blk, STATUS_FIELDS))
        if rank >= SEVERITY["high"] and not any(status.startswith(r) for r in RESOLVED):
            out["unresolved"].append("%s is a %s risk and is not mitigated (status: %s)" % (sid, w, status or "none"))
    return out
