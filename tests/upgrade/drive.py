"""The upgrade suite's hands on one fixture gate copy: run with `python3 -I drive.py <home> <op> <product> ...`.

It imports the gate installed at <home>/gate (a released gate built from its tag, or this repository's), so the same
operation runs on whichever gate the fixture holds at that moment. Every op prints one JSON document.

  line <product> <pid> <code> <action> <payload-json>   one ledger line through the stub checker; like an operator
                                                        line it countersigns the gate's pending journal entries
  journal <product> <action> <payload-json>             one gate journal entry (pending until the next line)
  dump <product>                                        the replayed state and STATUS's integrity problems
  waiver-hold <product> <label>                         the waivers that hold auto-close of <label> (0.10 on)
  runcap <product> <label> <registry-json>              the gap critic's allowance for <label> with this registry
"""
import base64
import json
import os
import sys

home, op, root = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, home)
if os.path.exists(os.path.join(home, "gate", "_testguard.py")):
    import gate._testguard  # noqa: F401
from gate import auto, state  # noqa: E402

# The replayed state the suite compares across gates: every key a 0.9 gate already had.
KEYS = ("mode", "ledger_seq", "feature", "current_phase", "phases", "product_phases", "features", "waivers",
        "parked", "_carries", "_uncarried", "_decisions", "_reopen_cycles", "_reopen_history", "_prior_commits",
        "_auto_reopen", "_auto_rejected", "_policy_accepts", "_fix_lane", "_size_override", "_auto_pending")


def out(doc):
    print(json.dumps(doc, sort_keys=True, default=str))


if op == "line":
    pid, code, action, pl = sys.argv[4], sys.argv[5], sys.argv[6], json.loads(sys.argv[7])
    seq = len(state.read_ledger(root)) + 1
    ref, items = auto.countersign_prepare(root, seq)
    if ref:
        pl = dict(pl, countersigned=ref)
    rc, line = state.run_checker(["record", "--product", pid, "--action", action, "--code", code, "--payload-b64",
                                  base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode()])
    if rc != 0:
        if ref:
            auto.countersign_abort(root, seq)
        out({"ok": False, "error": line})
        sys.exit(1)
    state.append_line(root, line)
    if items:
        auto.clear(root, items)
    state.write_phase(root, state.current_state(root)[0])  # as the gate does after recording a line
    out({"ok": True, "seq": seq, "problems": state.current_state(root)[1]})
elif op == "journal":
    action, pl = sys.argv[4], json.loads(sys.argv[5])
    with auto._locked(root):
        j = auto._append(root, action, pl)
    state.write_phase(root, state.current_state(root)[0])  # as the gate does after journaling its own action
    out({"ok": True, "n": j["n"], "problems": state.current_state(root)[1]})
elif op == "dump":
    st, problems = state.current_state(root)
    out({"problems": problems, "phase_yaml": state.render_phase(st), "state": {k: st.get(k) for k in KEYS}})
elif op == "waiver-hold":
    st, problems = state.current_state(root)
    reasons, relied = auto.waiver_hold(st, sys.argv[4])
    out({"problems": problems, "reasons": reasons, "relied": relied})
elif op == "runcap":
    from gate import runcap
    st, problems = state.current_state(root)
    out({"problems": problems, "status": runcap.status(root, st, sys.argv[4], json.loads(sys.argv[5]))})
else:
    out({"ok": False, "error": "unknown op %s" % op})
    sys.exit(2)
