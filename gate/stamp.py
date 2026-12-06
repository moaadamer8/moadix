#!/usr/bin/env python3
"""0.9.16 (task-tracker MF-90): stamp the agent's own captures with their provenance, at capture time.

    python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/stamp.py" <product-root> --for <claim> [--for <claim>...] \\
        --by <who captured it> --method <how> <file> [<file>...]

Writes <file>.provenance.yaml beside each file (gate/v1/provenance.py stamp()): the claims it supports, the commit
it describes (HEAD), whether the product had uncommitted changes, and when. The release gate blocks on cited evidence
without one, so stamp each capture as it is made: stamping later records the wrong commit and time. The capture's own
files (evidence/, the sidecars, .sdlc/) never count as uncommitted changes. Evidence the operator made is not stamped
here: the operator stamps it with STAMP <code> (gate/stamps.py).

Exit 0 when every file was stamped, 1 when one was refused, 2 on a usage error.
"""
import argparse
import os
import sys

GATE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(GATE, "v1"))

import provenance  # noqa: E402


def main(argv):
    ap = argparse.ArgumentParser(prog="stamp.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--for", dest="claims", action="append", required=True,
                    help="a claim the file supports, <phase>:<id>[:<qualifier>], such as 10a:US-3")
    ap.add_argument("--by", required=True, help="who captured it (the agent's pass, a tool)")
    ap.add_argument("--method", required=True, help="how it was captured")
    ap.add_argument("files", nargs="+")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    root = os.path.realpath(a.root)
    bad = [c for c in a.claims if not provenance.CLAIM_RE.match(c)]
    if bad:
        print("REFUSED malformed claim id(s) %s: a claim is <phase>:<id>[:<qualifier>], such as 10a:US-3" %
              ", ".join(bad))
        return 1
    rc = 0
    for f in a.files:
        full = os.path.realpath(os.path.join(root, f))
        rel = os.path.relpath(full, root)
        if rel.startswith("..") or rel.split(os.sep)[0] in (".sdlc", ".sdlc-proposals", ".git"):
            print("REFUSED %s: not a file of the product's work tree" % f)
            rc = 1
            continue
        if not os.path.isfile(full) or os.path.getsize(full) == 0:
            print("REFUSED %s: no such file, or it is empty" % f)
            rc = 1
            continue
        try:
            out = provenance.stamp(full, a.by, a.claims, a.method, root=root)
        except (ValueError, RuntimeError, OSError) as e:
            print("REFUSED %s: %s" % (f, e))
            rc = 1
            continue
        prov = provenance.read(full) or {}
        print("OK %s stamped (%s): for %s, source_sha %s, source_dirty %s" % (
            rel, os.path.relpath(out, root), ", ".join(prov.get("produced_for") or []),
            str(prov.get("source_sha"))[:12], prov.get("source_dirty")))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
