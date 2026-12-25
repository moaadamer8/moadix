"""0.10 (item 6): REOPEN holds the later closed phases instead of resetting them.

A REOPEN of phase X marks every closed phase after X as HELD, keeping its closure (gate/state.py _apply). When X
closes again, the gate compares X's closure commits, the one before the reopen and the new one, and decides for
each held phase in order, as it becomes the current phase:

- unaffected: RESTORE, its old closure back;
- affected and not a mandatory gate: SUSPECT, its validators run on the new commit; a pass restores it, a failure
  resets it to draft (RESET) and the phase closes the normal way;
- directly affected and a mandatory gate: RESET; it needs APPROVE <ph> <code> again;
- potentially affected and a mandatory gate: it stays HELD until the operator approves it (APPROVE restores it).

What changed is read from the derived ID index (Amendment 5, 6.5): the trace IDs the documents define at each
commit (gate/contract.py _definitions), the text of each definition, and the IDs each document references. A
phase is directly affected when its documents reference a changed ID, potentially affected when it reaches one
only through other IDs. A change to any path outside sdlc/ documents makes every held phase from phase 7 on
directly affected (their checks run on the tree); a changed threat-model or SEC-ID makes 8, 9 and 10a directly
affected; a held phase 9 is never restored without its validators while anything changed.

RESTORE, SUSPECT and RESET are gate journal entries, countersigned by the next operator line like AUTO-CLOSE.
REOPEN <ph> without a code is a free preview of the price; a coded REOPEN needs one (D5).
"""
import contextlib
import hashlib
import json
import os
import re
import subprocess
import time

from . import pathmap, state

PREVIEW_FILE = "reopen-preview.json"
PREVIEW_WINDOW = 1800  # seconds: a coded REOPEN needs a preview of the same phase this recent
GATE_PATHS = (".sdlc/", ".sdlc-proposals/")
TREE_FROM = "7"  # the first phase whose checks run on the tree (code, tests, containers)
SECURITY_PHASES = ("8", "9", "10a")
SECURITY_PREFIXES = ("SEC", "TH", "TB")


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout


def _index(root, commit, table):
    """({id: digest of its definition text}, {phase id: set of IDs its documents mention}) at `commit`."""
    from . import contract
    defs, refs = {}, {}
    if not commit:
        return defs, refs
    rc, files = _git(root, "ls-tree", "-r", "--name-only", commit, "--", "sdlc")
    if rc != 0:
        return defs, refs
    for rel in files.splitlines():
        if not rel.endswith(".md") or os.path.basename(rel) in contract.SKIP_FILES:
            continue
        rc2, text = _git(root, "show", "%s:%s" % (commit, rel))
        if rc2 != 0:
            continue
        for ident, _n, ctx in contract._definitions(rel, text):
            if not ctx.startswith(contract.WEAK):
                defs[ident] = hashlib.sha256(ctx.strip().encode()).hexdigest()
                defs.setdefault("@text:" + ident, ctx)
        mentioned = {"%s-%s" % m.groups() for m in contract.TRACE_ID.finditer(text)}
        for pid in pathmap.phase_owners(rel, table):
            refs.setdefault(pid, set()).update(mentioned)
    return defs, refs


def _changed_paths(root, old, new):
    if not old or not new:
        return None
    rc, out = _git(root, "diff", "--name-only", old, new)
    if rc != 0:
        return None
    return [x for x in out.splitlines() if x and not x.startswith(GATE_PATHS)]


def _closure(defs, changed):
    """Changed IDs plus every ID whose definition mentions one of them, transitively."""
    from . import contract
    out = set(changed)
    texts = {k[6:]: v for k, v in defs.items() if k.startswith("@text:")}
    grew = True
    while grew:
        grew = False
        for ident, text in texts.items():
            if ident in out:
                continue
            if {"%s-%s" % m.groups() for m in contract.TRACE_ID.finditer(text)} & out:
                out.add(ident)
                grew = True
    return out


def _phase(st, label):
    return next((p for p in st["phases"] if p["label"] == label), None)


def analysis(root, st, target):
    """What changed in `target` between its closure before the reopen and its closure now (None while it is
    open): {"old", "new", "paths", "ids", "reach", "tree", "security", "refs"}."""
    tp = _phase(st, target)
    if tp is None or tp["status"] not in state.DONE:
        return None
    held = [p for p in st["phases"] if p.get("held") and p["held"].get("target") == target]
    old = next((p["held"].get("target_commit") for p in held if p["held"].get("target_commit")), None)
    new = tp.get("commit")
    table = state.scope_table(st)
    paths = _changed_paths(root, old, new)
    d_old, _r = _index(root, old, table)
    d_new, refs = _index(root, new, table)
    keys = {k for k in set(d_old) | set(d_new) if not k.startswith("@text:")}
    ids = sorted(k for k in keys if d_old.get(k) != d_new.get(k))
    docs_only = paths is not None and all(re.match(r"^sdlc/.*\.md$", x) for x in paths)
    tm = any(re.match(r"^sdlc/04-", x) for x in paths or [])
    return {"old": old, "new": new, "paths": paths, "ids": ids, "reach": sorted(_closure(d_new, ids)),
            "tree": not docs_only, "security": tm or any(i.split("-")[0] in SECURITY_PREFIXES for i in ids),
            "refs": {k: sorted(v) for k, v in refs.items()}}


def classify(root, st, label, an=None):
    """(decision, why) for held phase `label`: decision is restore, suspect, reset or held."""
    from . import auto
    ph = _phase(st, label)
    if ph is None or not ph.get("held"):
        return ("none", "phase %s is not held" % label)
    an = an or analysis(root, st, ph["held"].get("target"))
    if an is None:
        return ("held", "phase %s is still open" % ph["held"].get("target"))
    ids = {p["label"]: p["id"] for p in st["phases"]}
    mine = set(an["refs"].get(ph["id"], []))
    direct = sorted(mine & set(an["ids"]))
    potential = sorted(mine & set(an["reach"]))
    why = None
    if an["paths"] is None:
        why = "the gate could not compare the commits"
    elif an["tree"] and ph["id"] >= ids.get(TREE_FROM, 99):
        why = "the reopen changed paths outside the sdlc documents (%s)" % ", ".join(
            [x for x in an["paths"] if not x.startswith("sdlc/")][:4] or an["paths"][:4])
    elif an["security"] and label in SECURITY_PHASES:
        why = "the threat model or a SEC-ID changed"
    elif any(pathmap.phase_owners(x, state.scope_table(st)) == [ph["id"]] for x in an["paths"] or []):
        why = "its own documents changed"
    elif direct:
        why = "it references changed ID(s) %s" % ", ".join(direct[:6])
    mandatory = label in auto.MANDATORY
    kept = sorted(w for w, k in (st.get("_kept_expired") or {}).items() if label in (k.get("phases") or []))
    if not why and kept:  # 0.11 (item 5, F3): strict kept the waivers it relied on expired, so it is judged again
        why = "it was closed relying on waiver(s) %s, which a DECIDE kept expired: the findings count open" % ", ".join(
            kept[:6])
    if why:
        return ("reset" if mandatory else "suspect", why)
    if label == "9" and (an["ids"] or an["tree"]):
        return ("suspect", "phase 9 is never restored without its security validators while anything changed")
    if potential:
        why = "it reaches changed ID(s) %s through other IDs" % ", ".join(potential[:6])
        return ("held" if mandatory else "suspect", why)
    return ("restore", "nothing it references changed (changed IDs: %s)" % (", ".join(an["ids"][:8]) or "none"))


def decide_suspect(root, st, label):
    """RESTORE when the phase's fresh validator result passes on the new commit, RESET when it fails, None while
    it is not fresh yet."""
    from . import validation
    status, data, _d = validation.read(root, label, st)
    if status != "fresh":
        return None
    return "RESTORE" if (data or {}).get("verdict") == "pass" else "RESET"


def process(root):
    """Decide the current phase while it is held or suspect. Caller holds the journal lock. Returns the journal
    entries written."""
    from . import auto
    written = []
    for _ in range(64):
        st, problems = state.current_state(root)
        if problems or st["current_phase"] in (None, "done"):
            break
        ph = _phase(st, st["current_phase"])
        if ph is None or ph["status"] not in ("HELD", "SUSPECT"):
            break
        base = {"phase": ph["label"], "source_commit": auto._head(root)}
        if st.get("feature"):
            base["feature"] = st["feature"]
        if ph["status"] == "SUSPECT":
            verdict = decide_suspect(root, st, ph["label"])
            if verdict is None:
                break
            j = auto._append(root, "%s %s" % (verdict, ph["label"]), dict(base, reason=(
                "its validators pass on the new commit" if verdict == "RESTORE" else
                "its validators fail on the new commit; it closes the normal way")))
        else:
            an = analysis(root, st, ph["held"].get("target"))
            decision, why = classify(root, st, ph["label"], an)
            if decision == "held":
                break
            verb = {"restore": "RESTORE", "suspect": "SUSPECT", "reset": "RESET"}[decision]
            j = auto._append(root, "%s %s" % (verb, ph["label"]), dict(
                base, reason=why, old_commit=an and an["old"], new_commit=an and an["new"],
                changed_ids=(an or {}).get("ids") or [], index_sha256=hashlib.sha256(json.dumps(
                    an or {}, sort_keys=True, default=str).encode()).hexdigest()))
        written.append(j)
        st2, problems2 = state.current_state(root)
        if not problems2 or all("phase.yaml differs" in p for p in problems2):
            state.write_phase(root, st2)
    return written


# ---------------------------------------------------------------- the price

def price(root, st, label):
    """Lines naming what REOPEN <label> would hold."""
    from . import auto
    tp = _phase(st, label)
    out = []
    ids = {p["label"]: p["id"] for p in st["phases"]}
    table = state.scope_table(st)
    _defs, refs = _index(root, tp.get("commit") if tp else None, table)
    tdefs = set()
    if tp and tp.get("commit"):
        from . import contract
        rc, files = _git(root, "ls-tree", "-r", "--name-only", tp["commit"], "--", "sdlc")
        for rel in files.splitlines() if rc == 0 else []:
            if rel.endswith(".md") and tp["id"] in pathmap.phase_owners(rel, table):
                rc2, text = _git(root, "show", "%s:%s" % (tp["commit"], rel))
                if rc2 == 0:
                    tdefs |= {i for i, _n, c in contract._definitions(rel, text) if not c.startswith(contract.WEAK)}
    reach = _closure(_defs, tdefs)
    for p in st["phases"]:
        if tp is None or p["id"] <= tp["id"]:
            continue
        closed = p["status"] in state.DONE or p["status"] in ("HELD", "SUSPECT")
        if not closed:
            continue
        h = p.get("held") or p
        waivers = [w["id"] for w in st.get("waivers") or [] if (st.get("_wpay") or {}).get(w["id"], {}).get(
            "phase_at") == p["label"]]
        carries = [c["id"] for c in st.get("_carries") or [] if c.get("from") == p["label"]] \
            if isinstance(st.get("_carries"), list) else []
        can = p["id"] >= ids.get(TREE_FROM, 99) or bool(set(refs.get(p["id"], [])) & reach)
        out.append("phase %s (%s, %s%s%s%s): %s%s" % (
            p["label"], p["name"], h.get("status"), " seq %s" % h.get("seq") if h.get("seq") else "",
            "; waivers %s" % ", ".join(waivers) if waivers else "", "; carries %s" % ", ".join(carries)
            if carries else "", "can be affected" if can else "keeps its closure",
            " (a mandatory gate: if its inputs change it returns to draft and needs APPROVE %s <code>)" % p["label"]
            if p["label"] in auto.MANDATORY else ""))
    return out


def preview_text(root, st, label):
    tp = _phase(st, label)
    if tp is None:
        return "REOPEN %s: there is no phase %s." % (label, label)
    if tp["status"] not in state.DECIDED:
        return "REOPEN %s: phase %s is not closed, so there is nothing to reopen." % (label, label)
    lines = price(root, st, label)
    _note_preview(root, label)
    held = ("It would hold %d closed phase(s), each keeping its closure until phase %s closes again; then the gate "
            "restores the ones nothing changed for, re-runs the validators of the affected ones, and returns an "
            "affected mandatory gate to draft: %s." % (len(lines), label, "; ".join(lines))) if lines else \
        "No closed phase after it would be held."
    return ("REOPEN %s (preview; no code spent, nothing changed): phase %s (%s, %s) would be open again. %s To "
            "reopen it, send: REOPEN %s <reason> <code>." % (label, label, tp["name"], tp["status"], held, label))


def _preview_path(root):
    return os.path.join(root, state.SDLC, "cache", PREVIEW_FILE)


def _note_preview(root, label):
    with contextlib.suppress(OSError):
        os.makedirs(os.path.dirname(_preview_path(root)), exist_ok=True)
        with open(_preview_path(root), "w") as f:
            json.dump({"phase": label, "at": time.time()}, f)


def preview_missing(root, label):
    """A refusal reason when no preview of `label` was shown in the last 30 minutes, else None."""
    try:
        with open(_preview_path(root)) as f:
            d = json.load(f)
        if d.get("phase") == label and time.time() - float(d.get("at") or 0) <= PREVIEW_WINDOW:
            return None
    except (OSError, ValueError, TypeError):
        pass
    return ("a coded REOPEN needs the free preview of the same phase first, so the price is seen before the code "
            "is spent: send REOPEN %s (no code), read what it would hold, then REOPEN %s <reason> <code>" % (
                label, label))
