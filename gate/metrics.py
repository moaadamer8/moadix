"""Codes per phase: how many authenticator codes the operator types, and where (docs/DESIGN-0.10-operator-load.md,
"Goal and how it is measured").

Recorded codes come from the verified ledger: every line but INIT, assigned to the phase its payload names, else to
the phase that was current when it was recorded. An APPROVE of a mandatory gate is a gate code. Codes that never
reached the ledger (a gate rule refused the command, or its format was wrong) are counted from
.sdlc/metrics/codes.jsonl, which the prompt hook appends to: time, verb, phase, outcome and whether a code was typed;
never the code or the message. No decision reads this file; it is for measurement only.
"""
import contextlib
import datetime
import hashlib
import json
import os
import time

from . import state

DIR = "metrics"
FILE = "codes.jsonl"
LAST = "last-message.json"
SAME_WINDOW = 600  # Claude Code may run the prompt hook twice for one message: count it once
BUDGET_PER_DAY = 1
DAYS = 7
NOT_COUNTED = ("STATUS", "REVIEW", "INIT", "REOPEN-PREVIEW", None)


def _dir(root):
    return os.path.join(root, state.SDLC, DIR)


def _today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def note(root, message, verb, phase, outcome, typed_code, seq=None):
    """Append one line for a typed command. Never raises: measurement must not break a command."""
    try:
        d = _dir(root)
        os.makedirs(d, exist_ok=True)
        digest = hashlib.sha256(message.strip().encode()).hexdigest()
        last = os.path.join(d, LAST)
        try:
            with open(last) as f:
                prev = json.load(f)
            if prev.get("sha256") == digest and time.time() - float(prev.get("at") or 0) < SAME_WINDOW:
                return
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        with open(last + ".tmp", "w") as f:
            json.dump({"sha256": digest, "at": time.time()}, f)
        os.replace(last + ".tmp", last)
        row = {"ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "verb": verb,
               "phase": phase, "outcome": outcome, "code": bool(typed_code)}
        if seq:
            row["seq"] = seq
        with open(os.path.join(d, FILE), "a") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    except Exception:  # noqa: BLE001 - best effort by design
        return


def read(root):
    try:
        with open(os.path.join(_dir(root), FILE)) as f:
            rows = [json.loads(x) for x in f.read().splitlines() if x.strip()]
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict)]


def _label(pl, current):
    ph = pl.get("phase") if isinstance(pl.get("phase"), str) else None
    label = ph or current or "?"
    return ("%s/%s" % (pl["feature"], label)) if isinstance(pl.get("feature"), str) else label


def note_stop(root, decision, left, second):
    """0.10 (item 5): every Stop decision, in .sdlc/metrics/stops.jsonl."""
    with contextlib.suppress(OSError):
        d = os.path.join(root, state.SDLC, DIR)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "stops.jsonl"), "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "decision": decision,
                                "work_left": left, "second": second}, sort_keys=True) + "\n")


def recorded(root, st):
    """[(label, verb, is_gate, day)] for every recorded operator line but INIT."""
    entries = list(st.get("_entries") or [])
    if not entries:
        return []
    from . import auto
    try:
        signed, _p = auto.load_signed(root, entries)
    except Exception:  # noqa: BLE001
        signed = {}
    pid = entries[0].get("product")
    out = []
    for i, e in enumerate(entries):
        verb = str(e.get("action") or "").split(" ", 1)[0]
        if verb == "INIT":
            continue
        pl = state.decode_payload(e)
        current = None
        if not isinstance(pl.get("phase"), str):
            try:
                current = state.replay(pid, entries[:i], (), signed).get("current_phase")
            except Exception:  # noqa: BLE001
                current = None
        label = _label(pl, current)
        gate = verb == "APPROVE" and pl.get("phase") in state.AUTO_MANDATORY
        out.append((label, verb, gate, str(e.get("ts") or "")[:10]))
    return out


def counts(root, st):
    """{label: [gate, other, refused, format]} in phase order."""
    table = {}
    for label, _verb, gate, _day in recorded(root, st):
        table.setdefault(label, [0, 0, 0, 0])[0 if gate else 1] += 1
    for r in read(root):
        col = {"refused": 2, "format": 3}.get(r.get("outcome"))
        if col:
            table.setdefault(str(r.get("phase") or "?"), [0, 0, 0, 0])[col] += 1
    order = {lab: i for i, lab in enumerate(p["label"] for p in st.get("product_phases") or st.get("phases") or [])}
    return dict(sorted(table.items(), key=lambda kv: (order.get(kv[0], 99), kv[0])))


def per_day(root, st, days=DAYS):
    """{day: non-gate codes typed} for the last `days` days with any."""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days - 1)).strftime("%Y-%m-%d")
    out = {}
    for _label, _verb, gate, day in recorded(root, st):
        if not gate and day >= since:
            out[day] = out.get(day, 0) + 1
    for r in read(root):
        day = str(r.get("ts") or "")[:10]
        if r.get("outcome") in ("refused", "format") and r.get("code") and day >= since:
            out[day] = out.get(day, 0) + 1
    return dict(sorted(out.items()))


def status_text(root, st, only=None):
    table = counts(root, st)
    if only is not None:
        table = {k: v for k, v in table.items() if k == only}
    if not table:
        return " Codes per phase: none yet."
    rows = "; ".join("%s: gate %d, other %d, refused %d, format %d" % (lab, *v) for lab, v in table.items())
    text = " Codes per phase (gate = APPROVE of a mandatory gate; refused and format never reached the ledger): %s." % rows
    if only is None:
        days = per_day(root, st)
        if days:
            text += " Non-gate codes per day (last %d days, budget %d): %s." % (DAYS, BUDGET_PER_DAY, ", ".join(
                "%s: %d%s" % (d, n, " (over budget)" if n > BUDGET_PER_DAY else "") for d, n in days.items()))
    return text
