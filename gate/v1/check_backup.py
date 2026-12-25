#!/usr/bin/env python3
"""check-backup (MOADIX 0.11, docs/DESIGN-0.11-safety.md item 3): backups of product data.

    check_backup.py --phase 6b    check-backup-6b: the `## Backups` plan in sdlc/06b-*.md (exempt without real data)
    check_backup.py --phase 11    check-backup-drill: the plan (6b, or 11 under D5), the gate's listing of the
                                  off-machine copy (STACK offsite) and a restore drill the gate ran (STACK drill)

Exit 0 pass, 1 fail, 2 unknown.
"""
import os
import sys

GATE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(GATE))

from gate import backup, pathmap, state  # noqa: E402

PROVISIONING = next(lab for _i, lab, name, _p in pathmap.PHASES if name == "Provisioning")


def main(argv):
    if len(argv) != 2 or argv[0] != "--phase" or argv[1] not in (PROVISIONING, pathmap.RELEASE):
        print("UNKNOWN usage: check_backup.py --phase <%s|%s>" % (PROVISIONING, pathmap.RELEASE))
        return 2
    root = os.environ.get("MOADIX_PRODUCT_ROOT") or os.getcwd()
    try:
        st, problems = state.current_state(root)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        rows = backup.plan_check(root, st, argv[1]) if argv[1] == PROVISIONING else backup.release_check(root, st)
    except Exception as e:  # unknown, never a pass
        print("UNKNOWN the backups could not be checked: %s: %s" % (type(e).__name__, e))
        return 2
    rc = 0
    for verdict, text in rows:
        print("%s backups: %s" % (verdict, text))
        if verdict == "FAIL":
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
