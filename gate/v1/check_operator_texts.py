#!/usr/bin/env python3
"""check-operator-texts (MOADIX 0.9.15; task-tracker DEF-1, generalised): the product's shipped operator texts (terms,
privacy, design/copy/, content/) hold no unfilled template placeholder at 10a and at release, and at 6b each one that
still holds one is listed as an operator text to fill (gate/optexts.py).

    check_operator_texts.py --phase <6b|10a|11>

Exit 0 pass, 1 fail, 2 unknown.
"""
import os
import sys

GATE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(GATE))

from gate import optexts, state  # noqa: E402


def main(argv):
    if len(argv) != 2 or argv[0] != "--phase":
        print("UNKNOWN usage: check_operator_texts.py --phase <label>")
        return 2
    root = os.environ.get("MOADIX_PRODUCT_ROOT") or os.getcwd()
    try:
        st, problems = state.current_state(root)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        rows = optexts.check(root, st, argv[1])
    except Exception as e:  # unknown, never a pass
        print("UNKNOWN the operator texts could not be checked: %s: %s" % (type(e).__name__, e))
        return 2
    rc = 0
    for verdict, text in rows:
        print("%s operator texts: %s" % (verdict, text))
        if verdict == "FAIL":
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
