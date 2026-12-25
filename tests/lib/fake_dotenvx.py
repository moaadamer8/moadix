#!/usr/bin/python3
"""TEST DOUBLE for dotenvx, installed by tests/rel0917 in a fixture's trusted bin directory (next to the docker shim).

It never decrypts anything and never runs docker. It records each call in dotenvx-calls.log beside itself: the argv,
the names of the environment variables it received, and the sha256 of DOTENV_PRIVATE_KEY_LOCAL (never the value), so
the suite can check that the gate passed the Keychain secret in the child's environment only.

For `dotenvx run ... -- docker compose -p <project> <sub> ...` it prints what Compose would:
  up              "Container <project>-db-1  Started" and "Container <project>-app-1  Started"
  ps --services   "db" and "app", one per line
  stop, down      "Container <project>-app-1  Stopped"
`get -f <file>` prints a fixture plaintext marker when the key's sha256 is in dotenvx-valid-key, else the value still
encrypted.
Driven by files beside it:
  dotenvx-leak    "raw", "b64" or "hex": also print the secret in that form (the gate must withhold the output)
  dotenvx-exit    an exit code to return
"""
import base64
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
KEY = "DOTENV_PRIVATE_KEY_LOCAL"


VOL = os.path.join(HERE, "volumes")


def _sub(inner):
    """(subcommand, the rest) of `docker compose [opts] <sub> ...`."""
    i = 2
    while i < len(inner) and inner[i].startswith("-"):
        i += 2 if inner[i] in ("-p", "--project-name", "-f", "--file", "--profile") else 1
    return (inner[i], inner[i + 1:]) if i < len(inner) else ("", [])


def _ctl(name, default=None):
    p = os.path.join(HERE, name)
    return open(p).read().strip() if os.path.exists(p) else default


def _data_verbs(inner, proj):
    """0.11 (item 3): a fake database in volumes/<project>_dbdata. exec -T db pg_dump prints it; pg_restore writes
    stdin into it; psql prints a digest of it (drill-mismatch: the drill project's digest differs); run --rm
    backup-list prints offsite.jsonl; up of a -drill project creates its empty volume; down -v removes them."""
    sub, rest = _sub(inner)
    os.makedirs(VOL, exist_ok=True)
    vol = os.path.join(VOL, "%s_dbdata" % proj)
    words = " ".join(rest)
    if sub == "exec" or sub == "run":
        if "pg_dump" in words:
            sys.stdout.buffer.write(open(vol, "rb").read() if os.path.exists(vol) else b"")
            print("pg_dump: dumped", file=sys.stderr)
            return int(_ctl("dotenvx-backup-exit", "0"))
        if "pg_restore" in words:
            data = sys.stdin.buffer.read()
            delay = float(_ctl("dotenvx-restore-sleep", "0"))
            if delay:
                time.sleep(delay)
            code = int(_ctl("dotenvx-restore-exit", "0"))
            if code == 0:
                with open(vol, "wb") as f:
                    f.write(data)
            else:
                with open(vol, "wb") as f:
                    f.write(data[: len(data) // 2])  # a half-restored scratch volume: cleanup must remove it
            return code
        if "psql" in words:
            data = open(vol, "rb").read() if os.path.exists(vol) else b""
            if proj.endswith("-drill") and _ctl("drill-mismatch"):
                data += b"x"
            print(hashlib.sha256(data).hexdigest())
            return 0
        if "backup-list" in words:
            sys.stdout.write(_ctl("offsite.jsonl", "") + "\n")
            return int(_ctl("dotenvx-offsite-exit", "0"))
        return None
    if sub == "up" and proj.endswith("-drill"):
        open(vol, "ab").close()
        print("Container %s-db-1  Started" % proj, file=sys.stderr)
        return int(_ctl("dotenvx-drill-up-exit", "0"))
    if sub == "down" and ("-v" in rest or "--volumes" in rest):
        if _ctl("dotenvx-down-exit", "0") != "0":
            return int(_ctl("dotenvx-down-exit"))
        for n in os.listdir(VOL):
            if n.startswith(proj + "_"):
                os.unlink(os.path.join(VOL, n))
        print("Container %s-db-1  Removed" % proj, file=sys.stderr)
        return 0
    return None


def main():
    argv = sys.argv[1:]
    val = os.environ.get(KEY)
    with open(os.path.join(HERE, "dotenvx-calls.log"), "a") as f:
        f.write(json.dumps({"argv": argv, "env": sorted(os.environ), "cwd": os.getcwd(),
                            "key_sha256": hashlib.sha256(val.encode()).hexdigest() if val else None}) + "\n")
    if argv[:1] == ["get"]:
        # 0.11 (item 2): `get -f <file>` decrypts only with the key whose sha256 is in dotenvx-valid-key; it prints
        # the fixture's plaintext marker (which must never reach any output the agent reads)
        try:
            good = open(os.path.join(HERE, "dotenvx-valid-key")).read().strip()
        except OSError:
            good = ""
        if val and hashlib.sha256(val.encode()).hexdigest() == good:
            print(json.dumps({"APP_DB_PASSWORD": "PLAIN-MARKER-%s" % good[:8]}))
        else:
            print(json.dumps({"APP_DB_PASSWORD": "encrypted:BDx"}))
        return 0
    inner = argv[argv.index("--") + 1:] if "--" in argv else []
    proj = inner[inner.index("-p") + 1] if "-p" in inner else "?"
    r = _data_verbs(inner, proj)
    if r is not None:
        return r
    subs = [a for a in inner if a in ("up", "ps", "stop", "down", "start", "restart")]
    sub = subs[0] if subs else ""
    if sub == "up":
        print("Container %s-db-1  Started\nContainer %s-app-1  Started" % (proj, proj))
    elif sub == "ps":
        print("db\napp")
    elif sub in ("stop", "down"):
        print("Container %s-app-1  Stopped" % proj)
    leak = os.path.join(HERE, "dotenvx-leak")
    if os.path.exists(leak) and val:
        mode = open(leak).read().strip()
        print({"raw": val, "b64": base64.b64encode(val.encode()).decode(),
               "hex": val.encode().hex()}.get(mode, val))
    code = os.path.join(HERE, "dotenvx-exit")
    return int(open(code).read().strip()) if os.path.exists(code) else 0


if __name__ == "__main__":
    sys.exit(main())
