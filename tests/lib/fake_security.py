#!/usr/bin/python3
"""TEST DOUBLE for /usr/bin/security, used by fixture gate copies (gate/stack.py reads MOADIX_TEST_SECURITY only
when gate/_testguard.py exists). It never touches a Keychain.

    security find-generic-password -s <service> -a <account> [-w]

reads keychain.json beside itself ({"<service>/<account>": "<value>"}). With -w it prints the value; without, a line
of attributes only (as the real one does, never the value). A missing item exits 44, as the real one does. Every call
is appended to security-calls.log beside it (argv only).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))


def main(argv=None):
    inner = argv is not None  # a command read from stdin in -i mode: not a process, so no argv to log
    argv = sys.argv[1:] if argv is None else argv
    if not inner:
        with open(os.path.join(HERE, "security-calls.log"), "a") as f:
            f.write(json.dumps({"argv": argv}) + "\n")
    if argv == ["-i"]:  # interactive mode: one command per stdin line (the value never on the command line)
        import shlex
        rc = 0
        for line in sys.stdin.read().splitlines():
            if line.strip():
                rc = main(shlex.split(line)) or rc
        return rc
    verbs = ("find-generic-password", "delete-generic-password", "add-generic-password")
    if not argv or argv[0] not in verbs:
        print("security: fake supports %s only" % ", ".join(verbs), file=sys.stderr)
        return 2
    svc = argv[argv.index("-s") + 1] if "-s" in argv else ""
    acct = argv[argv.index("-a") + 1] if "-a" in argv else ""
    kc = os.path.join(HERE, "keychain.json")
    try:
        items = json.load(open(kc))
    except (OSError, ValueError):
        items = {}
    key = "%s/%s" % (svc, acct)
    if argv[0] == "add-generic-password":  # 0.11 (F11): an item `security` makes is {"legacy": value}
        if key in items:
            return 45
        items[key] = {"legacy": argv[argv.index("-w") + 1]}
        json.dump(items, open(kc, "w"))
        return 0
    if key not in items:
        print("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
              file=sys.stderr)
        return 44
    if argv[0] == "delete-generic-password":
        del items[key]
        json.dump(items, open(kc, "w"))
        return 0
    if "-w" in argv:
        v = items[key]
        if isinstance(v, dict) and "legacy" not in v:
            return 51
        # an item the signer made does not trust /usr/bin/security: the real one would prompt; the fake refuses
        if not isinstance(v, dict):
            print("security: SecKeychainItemCopyContent: user interaction is not allowed.", file=sys.stderr)
            return 36
        print(v["legacy"])
    else:
        print('keychain: "login.keychain-db"\nattributes:\n    "acct"<blob>="%s"\n    "svce"<blob>="%s"' % (acct, svc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
