#!/usr/bin/python3
"""0.9.13: the list of Claude Code versions MOADIX's full corpus has passed on (Amendment 4 section 9).

    verified_versions.py has <list> <version>            exit 0 when the version is in the list
    verified_versions.py add <list> <version> <corpus>   print the list with the version added (JSON)

managed/install.sh calls `has` before it runs the corpus, and `add` after the corpus passed; it installs the
printed list root-owned at <MOADIX_HOME>/verified-versions.json, which the gate reads (gate/ccversion.py).
"""
import json
import re
import sys
import time

VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def load(path):
    try:
        with open(path) as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return []
    vs = doc.get("versions") if isinstance(doc, dict) else None
    return [v for v in vs if isinstance(v, dict) and VERSION.match(str(v.get("version") or ""))] if \
        isinstance(vs, list) else []


def main(argv):
    if len(argv) == 3 and argv[0] == "has":
        return 0 if any(v["version"] == argv[2] for v in load(argv[1])) else 1
    if len(argv) == 4 and argv[0] == "add" and VERSION.match(argv[2]):
        vs = [v for v in load(argv[1]) if v["version"] != argv[2]]
        vs.append({"version": argv[2], "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "corpus": argv[3][:400]})
        print(json.dumps({"versions": vs}, indent=1, sort_keys=True))
        return 0
    sys.stderr.write("usage: verified_versions.py has <list> <version> | add <list> <version> <corpus line>\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
