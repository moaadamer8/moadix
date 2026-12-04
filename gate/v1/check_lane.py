#!/usr/bin/env python3
"""check-lane (MOADIX 0.9.2; new in v2): the fix lane's commits (gate/lane.py).

    check_lane.py --phase <label>

For phases 8, 9, 10a, 10b and 10c. Every commit of the phase's range that changes a path the phase does not own
(phase 7's code, an earlier phase's tests) must name its register entry, keep to the lane's limits, and carry a
test that fails at its parent and passes at the commit (or, for a dependency, lockfile or Dockerfile pin, name the
check that failed before and passes now). When the phase has a lane commit, phase 7's exec checks (tsc, eslint,
knip, dependency-cruiser) run again at HEAD, as phase 7's COVERAGE.md decided them.

Exit 0: no lane commit, or every one is clean and proven. 1: one is not. 2: unknown (the proof could not run,
or is waiting for a result).
"""
import os
import sys

GATE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(GATE))
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from gate import lane, pathmap, state  # noqa: E402


def main(argv):
    if len(argv) != 2 or argv[0] != "--phase":
        print("UNKNOWN usage: check_lane.py --phase <label>")
        return 2
    label = argv[1]
    root = os.environ.get("MOADIX_PRODUCT_ROOT") or os.getcwd()
    try:
        st, problems = state.current_state(root)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        rows = lane.check(root, st, label)
    except Exception as e:  # unknown, never a pass
        print("UNKNOWN the fix lane could not be checked: %s: %s" % (type(e).__name__, e))
        return 2
    if not rows:
        print("OK no fix-lane commit in phase %s" % label)
        return 0
    rc = 0
    for c, ok, text, j in rows:
        tag = "OK" if ok else ("FAIL" if ok is False else "UNKNOWN")
        print("%s fix lane %s (%s): %s" % (tag, c[:12], j.get("entry") or "no entry", text))
        if ok is False:
            rc = 1
        elif ok is None and rc == 0:
            rc = 2
    for gate, verdict, text in impl_checks(root, st, label):
        print("%s phase %s's check-exec-%s on the lane: %s" % (verdict, pathmap.IMPL, gate, text))
        if verdict == "FAIL":
            rc = 1
        elif verdict == "UNKNOWN" and rc == 0:
            rc = 2
    return rc


def impl_checks(root, st, label):
    """Phase 7's exec checks (tsc, eslint, knip, dependency-cruiser), re-run at HEAD because the lane changed phase
    7's code; each as phase 7's COVERAGE.md decided it (an N/A there is N/A here). [(gate, verdict, text)]"""
    import check_exec as X
    from gate import confined
    out = []
    for gate in sorted(g for g in X.GATES if pathmap.IMPL in X.GATES[g]["phases"]):
        try:
            ok, why = X.applies(root, st, gate, pathmap.IMPL)
            if not ok:
                out.append((gate, "OK", "N/A: %s" % why))
                continue
            pre = X.preflight(root, gate, X.tracked(root))
            if pre:
                out.append((gate, "FAIL", "; ".join(pre)))
                continue
            fails, notes, _data, _dest = X.run_gate(root, st, gate, label)
            out.append((gate, "FAIL" if fails else "OK", "; ".join((fails or notes)[:5])[:600]))
        except confined.Refused as e:
            out.append((gate, "FAIL", str(e)[:300]))
        except Exception as e:  # unknown, never a pass
            out.append((gate, "UNKNOWN", "%s: %s" % (type(e).__name__, str(e)[:300])))
    return out


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
