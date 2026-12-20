"""Severity routing (docs/DESIGN-0.10-operator-load.md item 1).

MINOR, low and info findings never become decision-inbox items. The gate journals each one as an AUTO-CARRY entry
(countersigned by the operator's next line, like every gate action) and lists it in `.sdlc/carried.md`.

- From the agent's inbox proposals: a finding, broken-check, risk, unknown or carry item whose severity is minor, low
  or info (inbox.ingest calls `carry_proposals`). A business, proposal or budget question still goes to the inbox
  whatever its severity: those are the operator's decisions.
- From the validators: when a phase closes, the lines of its MINOR file. Only phases closed after this code first ran
  are carried: older MINOR files were never carried, and the first run records where it started (`cache/route.json`).

The class (security, privacy, tenant-isolation or other) is computed by the gate from the catalogue's class keywords.
The agent's `security: true` can raise it to security, never lower it. A class-other carry is a record only; a
protected one is an open carry in the register, so phase 9 cannot close while it is open (auto.clean).
"""
import hashlib
import json
import os
import re
import time

from . import state

LOW = ("minor", "low", "info")
ROUTED_KINDS = ("finding", "broken-check", "risk", "unknown", "carry")
PROTECTED = ("security", "privacy", "tenant-isolation")
CARRIED_MD = "carried.md"
MARKER = os.path.join("cache", "route.json")
MAX_TEXT = 1200


def routed(item):
    return item.get("kind") in ROUTED_KINDS and str(item.get("severity") or "") in LOW and \
        item.get("source") != "gate"


def classify(text, security=False):
    from . import critic
    if security:
        return "security"
    kw = critic.rules().get("class_keywords") or {}
    for c in PROTECTED:
        if critic._kw(kw.get(c) or [], text):
            return c
    return "other"


def key(scope, label, text):
    norm = re.sub(r"\s+", " ", str(text or "")).strip().lower()
    return hashlib.sha256(("%s|%s|%s" % (scope, label, norm)).encode()).hexdigest()[:16]


def target(st, label, carry_to=None):
    """The later phase the item names when it is still to come, else the feature cycle after the release."""
    from . import critic
    to = str(carry_to or "")
    o_from, o_to = critic.order(st, label), critic.order(st, to)
    if to and o_to is not None and o_from is not None and o_to > o_from and not critic.closed(
            critic.phase_status(st, to)):
        return to
    return critic.FEATURE_TARGET


def carried(st):
    """The AUTO-CARRY items replay holds (signed and pending)."""
    return list((st or {}).get("_auto_carries") or [])


def _keys(st):
    return {c.get("key") for c in carried(st)}


def _scope(st):
    return (st or {}).get("feature") or "product"


def _record(root, st, label, items):
    """One AUTO-CARRY journal entry for `items` (not yet carried). Returns the entry or None."""
    from . import auto
    seen = _keys(st)
    items = [i for i in items if i["key"] not in seen]
    if not items:
        return None
    pl = {"phase": label, "items": items, "source_commit": auto._head(root)}
    if st.get("feature"):
        pl["feature"] = st["feature"]
    with auto._locked(root):
        return auto._append(root, "AUTO-CARRY %s" % label, pl)


def item_of(st, label, what, severity, source, evidence=(), security=False, carry_to=None, ref=None):
    text = str(what or "")[:MAX_TEXT]
    cls = classify(text, security)
    out = {"key": key(_scope(st), label, text), "from": str(label), "to": target(st, label, carry_to),
           "severity": str(severity), "class": cls, "what": text, "source": source,
           "evidence": [str(x)[:300] for x in list(evidence)[:20]]}
    if ref:
        out["ref"] = str(ref)[:200]
    return out


def carry_proposals(root, st, docs):
    """[(proposal, item)] validated routed items -> one AUTO-CARRY per phase. Returns the entries written."""
    by_phase = {}
    for rel, it in docs:
        by_phase.setdefault(it["phase"], []).append(item_of(
            st, it["phase"], it["what"], it["severity"], "inbox", it.get("evidence") or [], it.get("security"),
            None, rel))
    out = []
    for label, items in by_phase.items():
        j = _record(root, st, label, items)
        if j:
            out.append(j)
            st = state.unverified_state(root)
    return out


def first_run(root, st):
    """The record of 0.10's first run on this product ({"after_seq", "day", "at"}), and whether this call made it.
    Losing the file only moves the start later: fewer MINOR files are carried, and every waiver expired by then counts
    as expired before the install (one migration item, nothing reopened before the answer)."""
    p = os.path.join(root, state.SDLC, MARKER)
    try:
        with open(p) as f:
            doc = json.load(f)
        return {"after_seq": int(doc["after_seq"]), "day": str(doc.get("day") or doc.get("at", "")[:10]),
                "at": doc.get("at")}, False
    except (OSError, ValueError, KeyError, TypeError):
        pass
    doc = {"after_seq": int(st.get("ledger_seq") or 0), "day": time.strftime("%Y-%m-%d"),
           "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w") as f:
        json.dump(doc, f)
    os.replace(p + ".tmp", p)
    return doc, True


MINOR_LINE = re.compile(r"^- (?P<vid>[A-Za-z0-9_.-]+): (?P<text>.+)$")


def carry_closed(root):
    """The validators' MINOR lines of each phase closed since the marker, as AUTO-CARRY entries."""
    from . import validation
    st, problems = state.current_state(root)
    if problems:
        return []
    first, made = first_run(root, st)
    if made:
        return []  # the first run: nothing closed before it is carried
    mark = first["after_seq"]
    out = []
    for ph in st.get("phases") or []:
        if ph.get("status") not in state.DONE or ph.get("status") == "COLLAPSED":
            continue
        if ph.get("seq") is not None and int(ph["seq"]) <= mark:
            continue
        mf = validation.minor_file(root, ph["label"], st)
        if not os.path.isfile(mf):
            continue
        items = []
        with open(mf, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = MINOR_LINE.match(ln.rstrip("\n"))
                if m:
                    items.append(item_of(st, ph["label"], m.group("text"), "minor", "validator",
                                         [os.path.relpath(mf, root)], ref=m.group("vid")))
        j = _record(root, st, ph["label"], items)
        if j:
            out.append(j)
            st = state.unverified_state(root)
    return out


def render(root, st=None):
    """`.sdlc/carried.md`: every AUTO-CARRY item, grouped by target phase, newest last."""
    st = st or state.unverified_state(root)
    rows = carried(st)
    groups = {}
    for c in rows:
        groups.setdefault(str(c.get("to")), []).append(c)
    L = ["# Carried findings (written by the gate; do not edit)", "",
         "MINOR, low and info findings the gate carried instead of filing them to the decision inbox. A class-other "
         "carry blocks nothing; a security, privacy or tenant-isolation carry stays open until settled, and phase 9 "
         "cannot close while one is open.", ""]
    if not rows:
        L.append("(none)")
    for to in sorted(groups, key=lambda t: (t == "feature", t)):
        L += ["## To %s" % ("the next feature cycle" if to == "feature" else "phase %s" % to), ""]
        for c in groups[to]:
            L.append("- [%s] %s, from phase %s (%s, %s%s): %s" % (
                c.get("id") or c.get("key"), c.get("severity"), c.get("from"), c.get("class"), c.get("source"),
                ", pending countersign" if c.get("auto") == "pending" else ", ledger seq %s" % c.get("seq"),
                c.get("what")))
        L.append("")
    p = os.path.join(root, state.SDLC, CARRIED_MD)
    try:
        with open(p + ".tmp", "w") as f:
            f.write("\n".join(L) + "\n")
        os.replace(p + ".tmp", p)
    except OSError:
        pass  # the register is a view; the ledger and the journal hold the carries
