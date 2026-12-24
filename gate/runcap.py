"""The gap critic's run allowance per phase (docs/DESIGN-0.10-operator-load.md item 3).

- `critic.max_runs` (default 3) and `critic.phases` (per-phase values, 1 to 6) in the adopted autonomy.yaml set the
  runs of a phase's first epoch. Without an adopted file the default applies.
- Every reopen that resets a phase starts a new epoch for it (state.replay, `_critic_epochs`); a later epoch allows
  one run, scoped to the diff since the phase was last closed.
- Each `extra-run` answer in a DECIDE adds one run to the epoch it was given in (`_extra_runs`).
- Runs are counted from the critic registry, each run tagged with the epoch it was taken in. A run archived before
  epochs existed counts toward no allowance: no cap was in force when it ran.

The allowance comes from the ledger alone, so nothing the agent writes can raise it.
"""
import os

from . import state

DEFAULT_MAX_RUNS = 3
MIN_RUNS, MAX_RUNS = 1, 6
LATER_EPOCH_RUNS = 1


def settings(root):
    """{"max_runs": int, "phases": {label: int}} from the adopted autonomy.yaml, else the default."""
    out = {"max_runs": DEFAULT_MAX_RUNS, "phases": {}}
    p = os.path.join(root, state.SDLC, "config", "autonomy.yaml")
    if not os.path.isfile(p):
        return out
    try:
        from .v1 import hlib
        doc = hlib.load_yaml(p) or {}
    except Exception:  # noqa: BLE001 - an unreadable file leaves the default, never more runs
        return out
    c = doc.get("critic") if isinstance(doc, dict) else None
    if not isinstance(c, dict):
        return out
    if isinstance(c.get("max_runs"), int) and MIN_RUNS <= c["max_runs"] <= MAX_RUNS:
        out["max_runs"] = c["max_runs"]
    for k, v in (c.get("phases") or {}).items() if isinstance(c.get("phases"), dict) else ():
        if isinstance(v, int) and MIN_RUNS <= v <= MAX_RUNS:
            out["phases"][str(k)] = v
    return out


def validate(doc):
    """Problems with an autonomy.yaml `critic` block, [] when adoptable."""
    if doc is None:
        return []
    if not isinstance(doc, dict):
        return ["critic must be a mapping (max_runs, phases)"]
    out = []
    bad = sorted(str(k) for k in doc if k not in ("max_runs", "phases"))
    if bad:
        out.append("critic: unknown key(s) %s; allowed: max_runs, phases" % ", ".join(bad))
    mr = doc.get("max_runs")
    if mr is not None and not (isinstance(mr, int) and not isinstance(mr, bool) and MIN_RUNS <= mr <= MAX_RUNS):
        out.append("critic.max_runs must be a whole number from %d to %d" % (MIN_RUNS, MAX_RUNS))
    ph = doc.get("phases")
    if ph is not None:
        if not isinstance(ph, dict):
            out.append("critic.phases maps phase labels to run counts")
        else:
            from . import pathmap
            for k, v in ph.items():
                if str(k) not in pathmap.LABELS:
                    out.append("critic.phases names %r, which is not a phase" % k)
                if not (isinstance(v, int) and not isinstance(v, bool) and MIN_RUNS <= v <= MAX_RUNS):
                    out.append("critic.phases %s: runs must be a whole number from %d to %d" % (k, MIN_RUNS, MAX_RUNS))
    return out


def epoch(st, label):
    return int((st.get("_critic_epochs") or {}).get(str(label), 0))


def grants(st, label, ep=None):
    ep = epoch(st, label) if ep is None else ep
    return int((st.get("_extra_runs") or {}).get("%s@%d" % (label, ep), 0))


def allowance(root, st, label):
    ep = epoch(st, label)
    if ep == 0:
        s = settings(root)
        base = s["phases"].get(str(label), s["max_runs"])
    else:
        base = LATER_EPOCH_RUNS
    return base + grants(st, label, ep)


def run_epoch(run):
    """The epoch a run was taken in, or None for a run taken before run caps existed (0.10.1: it counts toward no
    epoch's allowance, since no cap was in force when it ran; the gate tags every run it ingests)."""
    if "epoch" not in run:
        return None
    try:
        return int(run["epoch"])
    except (TypeError, ValueError):
        return 0


def used(st, label, reg):
    ep = epoch(st, label)
    return sum(1 for r in reg.get("runs") or [] if run_epoch(r) == ep)


def epoch_runs(st, label, reg):
    ep = epoch(st, label)
    return [r for r in reg.get("runs") or [] if run_epoch(r) == ep]


def status(root, st, label, reg=None):
    """{"allowance", "used", "left", "epoch", "first_epoch"}."""
    from . import critic
    reg = critic.load(root, st, label) if reg is None else reg
    a, u = allowance(root, st, label), used(st, label, reg)
    return {"allowance": a, "used": u, "left": max(0, a - u), "epoch": epoch(st, label),
            "first_epoch": epoch(st, label) == 0}


def at_cap(root, st, label, run, reg=None):
    """True when `run` is the last run the phase's current epoch allows (or past it)."""
    if not run:
        return False
    s = status(root, st, label, reg)
    return run_epoch(run) == s["epoch"] and s["used"] >= s["allowance"]


def refusal(root, st, label, reg=None):
    """Why another gap-critic launch is refused now, or None."""
    s = status(root, st, label, reg)
    if s["used"] < s["allowance"]:
        return None
    return ("phase %s has used %d of %d gap-critic run%s %s. Do not launch it again: file the at-cap items to the "
            "decision inbox (each BLOCKER and security finding; the gate carries the rest), take the strict option "
            "and continue with other work. The operator can grant one more run with an extra-run answer" % (
                label, s["used"], s["allowance"], "" if s["allowance"] == 1 else "s",
                "allowed" if s["first_epoch"] else "allowed since the phase was reopened"))


def escalate(root):
    """At the cap, file one gate inbox item (kind critic-cap) for the current phase's last allowed run when it leaves
    a BLOCKER or a security finding open; the gate carries the other MAJORs (critic.auto_carries). Once per run.
    Returns the item id or None."""
    from . import critic, inbox, verify
    st, problems = state.current_state(root)
    if problems or st.get("current_phase") in (None, "done"):
        return None
    label = st["current_phase"]
    ev, run, _sch = verify.current_critic(root, st, label)
    if not run or not isinstance(ev, dict) or not at_cap(root, st, label, run):
        return None
    tag = "critic-run:%s:%d:%d" % (label, run_epoch(run) or 0, int(run.get("n") or 0))
    if any(tag in (it.get("evidence") or []) for it in inbox.read(root)):
        return None
    active = verify.active_waivers(st)
    hits, security = [], False
    for f in ev.get("findings") or []:
        if not isinstance(f, dict):
            continue
        gid = (run.get("map") or {}).get(str(f.get("id")))
        sev = (run.get("severity") or {}).get(gid) or f.get("severity")
        if not gid or sev not in ("BLOCKER", "MAJOR"):
            continue
        prot = critic.protected(f)
        if sev == "MAJOR":
            covered, _l = critic.waiver_covers(root, st, label, gid, str(f.get("topic")),
                                               (run.get("prints") or {}).get(gid), active)
            if not prot or covered:
                continue
        hits.append("%s %s (%s) at %s" % (gid, sev, f.get("topic"), f.get("citation")))
        security = security or prot
    if not hits:
        return None
    s = status(root, st, label)
    doc = {"phase": label, "kind": "critic-cap",
           "what": ("phase %s used its %d gap-critic run%s and the last one leaves open: %s" % (
               label, s["allowance"], "" if s["allowance"] == 1 else "s", "; ".join(hits)))[:1200],
           "evidence": [tag, ".sdlc/cache/verify/%s/gap-critic/evidence/CRITIC.json" % label],
           "choice": "no further critic run: the phase stays open until the findings are fixed and the operator "
                     "grants a run",
           "options": [{"key": "keep-open", "effect": "strict",
                        "text": "no more runs; the phase stays open with these findings"},
                       {"key": "extra-run", "effect": "extra-run",
                        "text": "one more gap-critic run, scoped to what changed since the last one"}],
           "recommendation": "extra-run",
           "why": "a BLOCKER or a security finding is never carried by the gate; another run can confirm the fix",
           "blocks": "phase %s" % label, "severity": "blocker" if any(" BLOCKER " in h for h in hits) else "major",
           "security": security}
    return inbox.add_gate_item(root, doc, st)
