"""Stand-ins for the programs a Terminal suite needs and a sandbox does not have, so the suite's own code runs here too.

tests/rel0110 (group dryrun-standin) runs tests/install/dryrun.py whole in a copy of this repository whose checker
build makes these instead of the C programs. They keep their secrets as items of one JSON file at the keychain's path,
so the stand-in `security` sees and deletes them as the real one does. What it cannot show is the Keychain's own
behaviour, code signing and the C programs: the Terminal run shows those. What it does show is every line of the
suite, the installer, the uninstaller and the installed gate, before the operator spends a Terminal run on them.

  program("checker"|"signer", keychain, pin file, checker path)   what the stand-in builds run
  copy(repo, dest)                                                 the repository copy
  shims(dest)                                                      the folder of stand-in `security`, `codesign`, `claude`
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
CC_VERSION = "2.1.341"

BUILD = r'''#!/bin/bash
# stand-in build (tests/lib/standin.py): build.sh <out> --test <keychain> <pinfile> [<checker>]
set -euo pipefail
[[ "$2" == --test ]] || { echo "stand-in build: test builds only" >&2; exit 2; }
kind="$(basename "$1")"; kind="${kind#moadix-}"
chk="${5:--}"   # a checker build has none; naming its output folder would make each update a changed program
printf '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "%s")\nimport standin\nstandin.program("%s", "%s", "%s", "%s")\n' \
  "@LIB@" "$kind" "$3" "$4" "$chk" > "$1"
chmod 755 "$1"
/usr/bin/shasum -a 256 < "$1" | cut -d' ' -f1 > "$1.build-id"
'''
SHIM = '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "%s")\nimport standin\nstandin.%s(sys.argv[1:])\n'


# ---------------------------------------------------------------- the keychain file: {"<service>|<account>": value}
def _load(kc):
    try:
        with open(kc) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def _save(kc, items):
    with open(kc + ".tmp", "w") as f:
        json.dump(items, f, sort_keys=True)
    os.replace(kc + ".tmp", kc)


def security(argv):
    cmd, kc = argv[0], argv[-1]
    opt = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i] in ("-s", "-a", "-w", "-p")}
    if cmd == "list-keychains":
        print('    "/stand-in/login.keychain-db"')
    elif cmd == "create-keychain":
        _save(kc, {})
    elif cmd == "delete-keychain":
        os.unlink(kc)
    elif cmd in ("set-keychain-settings", "unlock-keychain"):
        sys.exit(0 if os.path.exists(kc) else 50)
    elif cmd == "add-generic-password":
        items = _load(kc)
        items["%s|%s" % (opt["-s"], opt["-a"])] = opt["-w"]
        _save(kc, items)
    elif cmd == "delete-generic-password":
        items = _load(kc) or {}
        hit = [k for k in sorted(items) if k.split("|")[0] == opt["-s"] and opt.get("-a") in (None, k.split("|")[1])]
        if not hit:
            sys.exit(44)
        del items[hit[0]]
        _save(kc, items)
    elif cmd == "dump-keychain":
        for k in sorted(_load(kc) or {}):
            svc, acct = k.split("|")
            print('keychain: "%s"\nattributes:\n    "acct"<blob>="%s"\n    "svce"<blob>="%s"' % (kc, acct, svc))
    else:
        sys.stderr.write("stand-in security: %s\n" % cmd)
        sys.exit(2)


def codesign(argv):
    if argv[0].startswith("-d"):  # the stand-in cdhash is the file's sha1, as the stub signer checks it
        with open(argv[-1], "rb") as f:
            sys.stderr.write("CDHash=%s\n" % hashlib.sha1(f.read()).hexdigest())


def claude(_argv):
    print("%s (Claude Code)" % CC_VERSION)


# ---------------------------------------------------------------- the two programs, from the suites' stubs
NAMES = {"secrets.json": "moadix-totp", "state.json": "moadix-state"}


def _checker(kc):
    import base64
    import stub_checker as c

    def load(name, default):
        items = _load(kc) or {}
        if name == "anchors.json":
            return {k.split("|")[1]: v for k, v in items.items() if k.startswith("moadix-anchor|")}
        if name == "secrets.json":
            t, k = items.get("moadix-totp|operator"), items.get("moadix-ledger-key|operator")
            return {"totp": t, "key": k} if t and k else default
        v = items.get(NAMES[name] + "|operator")
        return json.loads(v) if v else default

    def save(name, obj):
        items = _load(kc)
        if name == "anchors.json":
            items.update({"moadix-anchor|" + p: v for p, v in obj.items()})
        else:
            items[NAMES[name] + "|operator"] = json.dumps(obj)
        _save(kc, items)
    c.load, c.save = load, save
    if sys.argv[1:2] == ["init"]:
        items = _load(kc)
        if items is None or "moadix-totp|operator" in items:
            c.die(20, "already-initialised" if items else "no keychain")
        totp = base64.b32encode(os.urandom(20)).decode()
        items.update({"moadix-totp|operator": totp, "moadix-ledger-key|operator": os.urandom(32).hex()})
        _save(kc, items)
        print("OK uri=otpauth://totp/MOADIX:operator?secret=%s&issuer=MOADIX pin=%s" % (
            totp, hashlib.sha256(totp.encode()).hexdigest()[:32]))
        return 0
    return c.main()


def _signer(kc, pinfile, checker):
    import stub_signer as s
    item = "moadix-ledger-sig|operator"
    with tempfile.TemporaryDirectory() as d:
        s.HERE, s.KEY = d, os.path.join(d, "stub", "signer.pem")
        s.PINFILE, s.CHECKER, s.BASE = pinfile, checker, os.path.dirname(pinfile)
        had = (_load(kc) or {}).get(item)
        if had:
            os.makedirs(os.path.dirname(s.KEY))
            with open(s.KEY, "w") as f:
                f.write(had)
        try:
            rc = s.main(sys.argv[1:])
        except s.Die as e:
            print("ERR " + e.msg)
            return e.rc
        if not had and os.path.exists(s.KEY):
            items = _load(kc)
            with open(s.KEY) as f:
                items[item] = f.read()
            _save(kc, items)
        return rc


def program(kind, kc, pinfile, checker):
    sys.exit(_checker(kc) if kind == "checker" else _signer(kc, pinfile, checker))


# ---------------------------------------------------------------- setting one up
def shims(dest):
    os.makedirs(dest)
    for name in ("security", "codesign", "claude"):
        with open(os.path.join(dest, name), "w") as f:
            f.write(SHIM % (HERE, name))
        os.chmod(os.path.join(dest, name), 0o755)
    return dest


def copy(repo, dest, shim):
    """The repository without .git and the operator's state, with the stand-in build. The copy's doctor asks the
    stand-in codesign, which it names by its full path."""
    skip = shutil.ignore_patterns(".git", "." + "sdlc", "__pycache__", "node_modules", ".claude")
    for d in ("gate", "managed", "checker", "tests", ".claude-plugin", "agents", "skills"):
        shutil.copytree(os.path.join(repo, d), os.path.join(dest, d), ignore=skip, symlinks=True)
    with open(os.path.join(dest, "checker", "build.sh"), "w") as f:
        f.write(BUILD.replace("@LIB@", HERE))
    p = os.path.join(dest, "gate", "doctor.py")
    with open(p) as f:
        text = f.read()
    assert 'CODESIGN = "/usr/bin/codesign"' in text
    with open(p, "w") as f:
        f.write(text.replace('CODESIGN = "/usr/bin/codesign"', "CODESIGN = %s" % json.dumps(
            os.path.join(shim, "codesign"))))
    return dest
