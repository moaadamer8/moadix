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

HERE = os.path.dirname(os.path.realpath(__file__))
KEY = "DOTENV_PRIVATE_KEY_LOCAL"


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
