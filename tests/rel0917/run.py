#!/usr/bin/python3
"""0.9.17 suite: GF-10, operator-free stack control (/moadix:stack) and CLEAN (/moadix:clean), as designed in
docs/DESIGN-stack-control.md with the operator's four answers. Written before the build; on 0.9.16 its checks fail.

    /usr/bin/python3 tests/rel0917/run.py

  adopt    ADOPT takes a `stack:` section in .sdlc-proposals/product.yaml only when each command is in the approved 6b
           runbook (after removing `-fk env/.env.keys`), runs docker or dotenvx from the trusted directories, uses an
           allowed Compose subcommand (no exec, config, cp, `down -v`), names the stack's own project (never a gate
           or -test one), and keeps one Keychain secret: the dotenvx private key (answer 2)
  run      /moadix:stack start|stop|restart|status takes no code (answer 1); the gate reads the key from the Keychain
           and gives it to the child's environment only: never argv, a file, the journal, evidence or the reply
  withheld output holding the secret (raw, base64 or hex) is withheld, not returned
  refuse   a dirty tree, 6b not approved, a run already going, the rate limit, no `stack:`, a missing Keychain item
  record   each run is a journal line (STACK <verb>), countersigned by the next operator code; STATUS shows the last
           one; decisions.md lists the runs
  doors    once `stack:` is adopted the hook refuses docker inspect/exec/cp/export/commit and compose
           exec/config/cp against the stack, and dotenvx run/get/decrypt with the stack's files (answer 4)
  doctor   the stack's Keychain item is checked without reading its value
  wlog     the write log: every agent write the hook allows (Write, Edit, Bash targets) is recorded with the HEAD it
           was made on, and the PostToolUse hook records the bytes after it
  clean    /moadix:clean removes the agent's own untracked files (any phase) and restores the agent's own uncommitted
           edits of tracked files to HEAD (answer 3); it refuses everything else, each with its reason
  once     MF-92: one operator message is judged once: a recorded command replies recorded, and a second check of
           the same message (Claude Code may run the prompt hook twice) is a no-op, never "NOT recorded"
  testsonly MF-93: check-live-verification's TESTS-ONLY verdict ("verified by automated tests, not observed live"),
           counted when it cites existing tests and a DECIDE answer of phase 10a that accepts it
  optship  MF-94: check-operator-texts and the live verifier's launch count only the texts the image ships
           (.dockerignore, the build context) or Compose mounts; a regex character class is not a placeholder
  lanedoc  MF-95: a fix-lane commit whose fix is in docs/ or .gitignore, with its test, is not "changes only tests"
  docs     the command files, the manifest, the managed hook, INSTALL, the report, the README, the plan, the version

Fixtures only: throwaway repos under $TMPDIR, the docker shim, a fake dotenvx and a fake `security`.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r917").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim,
                  MOADIX_TEST_SECURITY=os.path.join(E.shim, "security"))
import _testguard  # noqa: E402,F401
from gate import pathmap, state  # noqa: E402

for name, src in (("dotenvx", "fake_dotenvx.py"), ("security", "fake_security.py")):
    shutil.copy(os.path.join(REPO, "tests", "lib", src), os.path.join(E.shim, name))
    os.chmod(os.path.join(E.shim, name), 0o755)

RESULTS = []
T0 = time.time()
SD = "." + "sdlc"
SECRET = "dotenv-private-key-" + os.urandom(16).hex()


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def stub_line(p, pid, action, pl):
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    state.write_phase(p, state.replay(pid, [json.loads(ln["body"]) for ln in E.ledger(p)]))


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


def product(name, phase=None, files=None):
    p = E.repo(name)
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(p, name + "fx")
    for rel, text in (files or {}).items():
        E.write(p, rel, text)
    if files:
        E.commit(p, "fixture")
    if phase:
        approve_until(p, name + "fx", phase)
    return p


def short(s, n=300):
    return " ".join(str(s).split())[:n]


# ------------------------------------------------------------------ the stack fixture
PROJ = "moadixfx-st"
DX = "dotenvx run -fk env/.env.keys -f env/local.env --no-native -- docker compose -p %s"
RUNBOOK = """# Provisioning: st

## Operator's runbook
Only the operator runs these, from the repository root.

- **Start:** `{dx} up -d --build --wait`
- **Stop:** `{dx} stop`
- **Stop and remove:** `{dx} down`
- **Status:** `{dx} ps --status running --services`
- **Debugging (operator only):** `{dx} exec db psql -U postgres`, `{dx} config`, `{dx} down -v`
- **The test stack:** `{dxt} up -d --wait`
- **Through a shell:** `sh -c "{dx} up -d"`
- **By script:** `node scripts/start.js`
""".format(dx=DX % PROJ, dxt=DX % (PROJ + "-test"))
# 0.11 (item 2, F2): ADOPT refuses an image by tag, so the fixture pins it by digest
COMPOSE = "name: %s\nservices:\n  db:\n    image: postgres@sha256:abababababababababababababababababababababababababababababababab\n  app:\n    build: .\n" % PROJ


def fl(cmd):
    return "[" + ", ".join(cmd.split()) + "]"


def cmdline(sub, proj=PROJ):
    return "dotenvx run -f env/local.env --no-native -- docker compose -p %s %s" % (proj, sub)


def stack_yaml(start=None, stop=None, status=None, project=PROJ, secrets=None, ready=None):
    start = start or cmdline("up -d --build --wait", project)
    stop = stop or cmdline("stop", project)
    status = status or cmdline("ps --status running --services", project)
    secrets = secrets if secrets is not None else [("DOTENV_PRIVATE_KEY_LOCAL", "moadix-stack")]
    out = "stack:\n  project: %s\n  start: %s\n  stop: %s\n  status: %s\n  secrets:\n" % (
        project, start if start.startswith("[") else fl(start), fl(stop), fl(status))
    for env, kc in secrets:
        out += "    - env: %s\n      keychain: %s\n" % (env, kc)
    if ready:
        out += "  ready: %s\n" % ready
    return out


def keychain(items):
    with open(os.path.join(E.shim, "keychain.json"), "w") as f:
        json.dump(items, f)


def calls(name):
    p = os.path.join(E.shim, name)
    return [json.loads(x) for x in open(p).read().splitlines() if x.strip()] if os.path.exists(p) else []


def ledger_n(p):
    return len(E.ledger(p))


def adopt(p, text):
    shutil.rmtree(os.path.join(p, ".sdlc-proposals"), ignore_errors=True)
    E.write(p, ".sdlc-proposals/product.yaml", text)
    return E.prompt(p, "ADOPT %s" % E.fresh())


def stack(p, args):
    return E.pretool(p, "Skill", {"skill": "moadix:stack", "args": args})


def result(p, wait=True):
    path = os.path.join(p, SD, "cache", "stack.json")
    for _ in range(240 if wait else 1):
        try:
            doc = json.load(open(path))
        except (OSError, ValueError):
            doc = None
        if doc and doc.get("status") != "running":
            return doc
        time.sleep(0.25)
    return doc


def journal(p):
    path = os.path.join(p, SD, "auto.jsonl")
    return [json.loads(x) for x in open(path).read().splitlines() if x.strip()] if os.path.exists(path) else []


def secret_files(root):
    """Every file under root (not .git) that holds the secret in any form."""
    forms = [SECRET.encode(), base64.b64encode(SECRET.encode()), SECRET.encode().hex().encode()]
    hits = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in fns:
            fp = os.path.join(dp, fn)
            if fp == os.path.join(E.shim, "keychain.json"):
                continue
            try:
                b = open(fp, "rb").read()
            except OSError:
                continue
            if any(x in b for x in forms):
                hits.append(os.path.relpath(fp, root))
    return hits


STP = None  # the product with `stack:` adopted


def setup_stack():
    global STP
    if STP:
        return STP
    STP = product("st", "7", files={"sdlc/06b-provisioning.md": RUNBOOK, "compose.yaml": COMPOSE,
                                    "env/local.env": "DOTENV_PUBLIC_KEY_LOCAL=pub\nAPP_DB_PASSWORD=encrypted:x\n",
                                    "src/app.ts": "export const a = 1;\n"})
    keychain({"moadix-stack/stfx": SECRET})
    return STP


# ------------------------------------------------------------------ adopt
def test_adopt():
    G = "adopt"
    p = setup_stack()
    n = ledger_n(p)
    bad = [
        ("a start command the runbook lacks", stack_yaml(start=cmdline("up -d")), "runbook"),
        ("compose exec", stack_yaml(start=cmdline("exec db psql -U postgres")), "exec"),
        ("compose config", stack_yaml(status=cmdline("config")), "config"),
        ("down -v", stack_yaml(stop=cmdline("down -v")), "-v"),
        ("a shell", stack_yaml(start='[sh, -c, "%s"]' % cmdline("up -d")), "shell"),
        ("an untrusted program", stack_yaml(start="[node, scripts/start.js]"), "docker or dotenvx"),
        ("a gate test project", stack_yaml(project=PROJ + "-test", start=cmdline("up -d --wait", PROJ + "-test")),
         "-test"),
        ("a command naming another project than project:", stack_yaml(start=cmdline("up -d --wait", PROJ + "-test")),
         "project"),
        ("two Keychain secrets", stack_yaml(secrets=[("DOTENV_PRIVATE_KEY_LOCAL", "moadix-stack"),
                                                     ("DOTENV_PRIVATE_KEY_PROD", "moadix-stack")]), "one"),
        ("a secret that is not the dotenvx key", stack_yaml(secrets=[("APP_DB_PASSWORD", "moadix-stack")]),
         "DOTENV_PRIVATE_KEY"),
        ("a ready URL off this machine", stack_yaml(ready="http://example.com/"), "localhost"),
    ]
    for what, text, want in bad:
        ctx = adopt(p, text)
        record(G, "ADOPT refuses %s" % what, "NOT recorded" in ctx and want in ctx and ledger_n(p) == n,
               short(ctx, 400))
    ctx = adopt(p, stack_yaml(ready="http://127.0.0.1:9/"))
    doc = open(os.path.join(p, SD, "product.yaml")).read()
    record(G, "ADOPT takes a stack: whose commands are the runbook's without -fk env/.env.keys",
           "NOT recorded" not in ctx and "stack:" in doc and ledger_n(p) == n + 1, short(ctx, 400))
    q = product("sq", "6b", files={"sdlc/06b-provisioning.md": RUNBOOK.replace(PROJ, "moadixfx-sq")})
    ctx = adopt(q, stack_yaml(project="moadixfx-sq", start=cmdline("up -d --build --wait", "moadixfx-sq"),
                              stop=cmdline("stop", "moadixfx-sq"),
                              status=cmdline("ps --status running --services", "moadixfx-sq")))
    record(G, "ADOPT refuses stack: while 6b is not approved (no approved runbook to compare with)",
           "NOT recorded" in ctx and "6b" in ctx, short(ctx, 300))


# ------------------------------------------------------------------ run
def test_run():
    G = "run"
    p = setup_stack()
    d, why = stack(p, "status")
    doc = result(p)
    record(G, "/moadix:stack status takes no code and runs", d in ("none", "allow") and doc and doc.get(
        "exit") == 0 and doc.get("verb") == "status", (d, why, doc))
    record(G, "status gives the running service names", doc and doc.get("services") == ["db", "app"], doc)
    record(G, "status asks the ready URL and says what it got", doc and "ready" in doc, doc)
    os.unlink(os.path.join(E.shim, "dotenvx-calls.log")) if os.path.exists(
        os.path.join(E.shim, "dotenvx-calls.log")) else None
    d, why = stack(p, "start")
    doc = result(p)
    c = calls("dotenvx-calls.log")
    record(G, "start runs the adopted start command, from the trusted dotenvx", d in ("none", "allow") and doc and
           doc.get("exit") == 0 and c and c[-1]["argv"][:2] == ["run", "-f"] and "up" in c[-1]["argv"], (d, why, doc, c))
    record(G, "the key reaches the child in DOTENV_PRIVATE_KEY_LOCAL", c and c[-1]["key_sha256"] == sha(SECRET), c)
    record(G, "the child's environment is minimal: no MOADIX variable, no session variable",
           c and not [x for x in c[-1]["env"] if x.startswith(("MOADIX", "CLAUDE"))], c and c[-1]["env"])
    record(G, "the key is not in the child's argv", c and not any(SECRET in a for a in c[-1]["argv"]), c)
    record(G, "start names the commit it ran", doc and doc.get("commit") == head(p), doc)
    record(G, "the reply holds the redacted tail of the output", doc and "Started" in (doc.get("output") or ""), doc)
    sc = calls("signer-calls.log")
    record(G, "the signer started the command with the key (0.11 review, point 7): moadix-signer stack-run "
              "moadix-stack <product> ...; the gate never asked for the value", sc and any(
               c["argv"][:4] == ["stack-run", "moadix-stack", "stfx", "DOTENV_PRIVATE_KEY_LOCAL"] for c in sc) and
           not [c for c in sc if c["argv"][0] == "secret-get"], sc[-3:])
    record(G, "the child's environment is the signer's: PATH, HOME, DOCKER_CONFIG and the key; nothing of the "
              "gate's (no DOCKER_HOST, COMPOSE_*, MOADIX*, CLAUDE*, TMPDIR)", c and
           {"PATH", "HOME", "DOCKER_CONFIG", "DOTENV_PRIVATE_KEY_LOCAL"} <= set(c[-1]["env"]) and not [
               x for x in c[-1]["env"] if x.startswith(("DOCKER_HOST", "COMPOSE_", "MOADIX", "CLAUDE", "TMPDIR"))],
           c and c[-1]["env"])
    with open(os.path.join(E.shim, "dotenvx-calls.log"), "w"):
        pass
    stack(p, "restart")
    doc = result(p)
    subs = [[a for a in x["argv"] if a in ("up", "stop")] for x in calls("dotenvx-calls.log")]
    record(G, "restart is stop, then start", doc and doc.get("exit") == 0 and subs == [["stop"], ["up"]], (doc, subs))
    stack(p, "stop")
    doc = result(p)
    record(G, "stop runs the stop command", doc and doc.get("exit") == 0 and doc.get("verb") == "stop", doc)
    hits = secret_files(p) + secret_files(E.shim)
    record(G, "the key is in no file: not the journal, the ledger, the cache, evidence or a log", not hits, hits)
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "r917", "cwd": p,
                                      "tool_name": "Skill", "tool_input": {"skill": "moadix:stack", "args": "status"}})
    result(p)
    record(G, "the key is not in the hook's reply", SECRET not in json.dumps(out) + err, (out, err))
    d, why = stack(p, "explode")
    record(G, "an unknown verb is refused, naming the six (0.11 adds drill and offsite)", d == "deny" and
           "start, stop, restart, status, drill or offsite" in why, why)


def test_withheld():
    G = "withheld"
    p = setup_stack()
    for mode in ("raw", "b64", "hex"):
        with open(os.path.join(E.shim, "dotenvx-leak"), "w") as f:
            f.write(mode)
        stack(p, "status")
        doc = result(p)
        text = json.dumps(doc)
        record(G, "output holding the key (%s) is withheld, not returned" % mode, doc and doc.get(
            "output_withheld") and "output withheld: it contained a secret" in text and SECRET not in text and
            base64.b64encode(SECRET.encode()).decode() not in text and SECRET.encode().hex() not in text, doc)
        record(G, "withheld (%s): no service names are taken from that output" % mode, doc and not doc.get("services"),
               doc)
    os.unlink(os.path.join(E.shim, "dotenvx-leak"))
    hits = secret_files(p)
    record(G, "after the leaking runs the key is still in no file", not hits, hits)


# ------------------------------------------------------------------ refuse
def test_refuse():
    G = "refuse"
    p = setup_stack()
    E.write(p, "src/wip.ts", "export const wip = 1;\n")
    d, why = stack(p, "start")
    record(G, "start is refused on a dirty tree (it names the commit it runs)", d == "deny" and "commit" in why, why)
    d, why = stack(p, "restart")
    record(G, "restart is refused on a dirty tree", d == "deny" and "commit" in why, why)
    d, why = stack(p, "stop")
    result(p)
    record(G, "control: stop runs on a dirty tree (it starts nothing)", d in ("none", "allow"), why)
    os.unlink(os.path.join(p, "src", "wip.ts"))
    cache = os.path.join(p, SD, "cache")
    with open(os.path.join(cache, "stack.json"), "w") as f:
        json.dump({"status": "running", "verb": "start", "pid": os.getpid()}, f)
    d, why = stack(p, "status")
    record(G, "a second stack command is refused while one runs", d == "deny" and "running" in why, why)
    os.unlink(os.path.join(cache, "stack.json"))
    now = time.time()
    with open(os.path.join(cache, "stack-starts.json"), "w") as f:
        json.dump([now - 60 * i for i in range(30)], f)
    d, why = stack(p, "start")
    record(G, "a 31st start within the hour is refused", d == "deny" and "30" in why, why)
    d, why = stack(p, "status")
    result(p)
    record(G, "control: status is not rate-limited", d in ("none", "allow"), why)
    with open(os.path.join(cache, "stack-starts.json"), "w") as f:
        json.dump([now - 3700 - i for i in range(30)], f)
    d, why = stack(p, "start")
    result(p)
    record(G, "starts older than an hour do not count", d in ("none", "allow"), why)
    keychain({})
    stack(p, "status")
    doc = result(p)
    record(G, "a missing Keychain item: nothing runs, and the reply names the setup command", doc and doc.get(
        "exit") is None and "secret-put moadix-stack stfx" in json.dumps(doc), doc)
    keychain({"moadix-stack/stfx": SECRET})
    q = product("nost", "7")
    d, why = stack(q, "status")
    record(G, "a product with no stack: is refused, naming ADOPT", d == "deny" and "stack:" in why and "ADOPT" in why, why)
    r = product("early", "6b", files={"sdlc/06b-provisioning.md": RUNBOOK.replace(PROJ, "moadixfx-early")})
    E.write(r, SD + "/product.yaml", open(os.path.join(r, SD, "product.yaml")).read() + stack_yaml(
        project="moadixfx-early", start=cmdline("up -d --build --wait", "moadixfx-early"),
        stop=cmdline("stop", "moadixfx-early"), status=cmdline("ps --status running --services", "moadixfx-early")))
    raw = open(os.path.join(r, SD, "product.yaml"), "rb").read()
    stub_line(r, "earlyfx", "ADOPT", {"files": [{"target": SD + "/product.yaml", "result_sha256": sha(raw),
                                                 "proposal": ".sdlc-proposals/product.yaml", "kind": "product",
                                                 "proposal_sha256": sha(raw), "bytes": len(raw)}]})
    d, why = stack(r, "start")
    record(G, "start is refused while 6b is not approved", d == "deny" and "6b" in why, why)
    s = product("drift", "7", files={"sdlc/06b-provisioning.md": RUNBOOK.replace(PROJ, "moadixfx-drift")})
    E.write(s, SD + "/product.yaml", open(os.path.join(s, SD, "product.yaml")).read() + stack_yaml(
        project="moadixfx-drift", start=cmdline("up -d --build --wait", "moadixfx-drift"),
        stop=cmdline("stop", "moadixfx-drift"), status=cmdline("ps --status running --services", "moadixfx-drift")))
    d, why = stack(s, "status")
    record(G, "a stack: that ADOPT did not record (hand-edited .sdlc/product.yaml) is refused",
           d == "deny" and "ADOPT" in why, why)


# ------------------------------------------------------------------ record
def test_record():
    G = "record"
    p = setup_stack()
    stack(p, "status")
    result(p)
    j = [x for x in journal(p) if str(x.get("action", "")).startswith("STACK")]
    last = j[-1] if j else {}
    pl = last.get("payload") or {}
    record(G, "each run is a gate journal line STACK <verb>", j and last["action"] == "STACK status", j[-2:])
    record(G, "the line holds the verb, commit, exit code and the services; no output",
           pl.get("verb") == "status" and pl.get("commit") == head(p) and pl.get("exit") == 0 and
           pl.get("services") == ["db", "app"] and "output" not in pl, pl)
    st, problems = state.current_state(p)
    record(G, "pending STACK lines keep the state's integrity", not problems, problems)
    ctx = E.prompt(p, "STATUS")
    record(G, "STATUS shows the last stack command", "INTEGRITY OK" in ctx and "Stack: last /moadix:stack status" in ctx,
           short(ctx, 2000))
    record(G, "STATUS shows the stack's Keychain item, without its value", "Keychain item moadix-stack" in ctx and
           SECRET not in ctx, short(ctx, 2000))
    n = ledger_n(p)
    ctx = adopt(p, stack_yaml(ready="http://localhost:9/"))
    body, pay = E.payload(p, n + 1)
    cs = pay.get("countersigned") or {}
    record(G, "the next operator code countersigns the STACK lines", ledger_n(p) == n + 1 and any(
        str(a).startswith("STACK") for a in cs.get("actions") or []), (short(ctx), cs))
    st, problems = state.current_state(p)
    record(G, "after the countersignature the state verifies", not problems and not journal(p), problems)
    reg = open(os.path.join(p, SD, "decisions.md")).read() if os.path.exists(os.path.join(p, SD, "decisions.md")) else ""
    record(G, "decisions.md lists the stack runs", "STACK status" in reg and "STACK start" in reg, reg[-800:])


# ------------------------------------------------------------------ doors
def test_doors():
    G = "doors"
    p = setup_stack()
    deny = [
        "docker inspect %s-app-1" % PROJ,
        "docker container inspect %s-db-1" % PROJ,
        "docker exec -it %s-db-1 env" % PROJ,
        "docker cp %s-db-1:/etc/hostname src/x" % PROJ,
        "docker export %s-app-1" % PROJ,
        "docker commit %s-app-1 snap" % PROJ,
        "docker inspect $(docker ps -q)",
        "docker compose -p %s exec db env" % PROJ,
        "docker compose -p %s config" % PROJ,
        "docker compose --project-name %s cp db:/etc/hostname src/x" % PROJ,
        "docker compose exec db env",
        "dotenvx run -f env/local.env -- env",
        "dotenvx get -f env/local.env",
        "dotenvx decrypt -f env/local.env",
        "dotenvx run -f ./env/local.env --no-native -- printenv",
        'sh -c "docker inspect %s-app-1"' % PROJ,
    ]
    from gate import bashcls, stack as gstack
    for cmd in deny:
        d, why = E.pretool(p, "Bash", {"command": cmd})
        if "outside the sandbox" in (why or ""):
            # 0.11 (F8): the main-branch guard now refuses an unsandboxed command with anything around it before the
            # stack rule runs; the stack rule must still refuse the form on its own
            own = gstack.side_door(bashcls.analyse(cmd, os.path.realpath(p)), os.path.realpath(p), cmd)
            record(G, "refused once stack: is adopted: %s (main-branch guard first; the stack rule alone too)" % cmd,
                   d == "deny" and bool(own) and ("stack" in own or "SI-3" in own), (why, own))
            continue
        record(G, "refused once stack: is adopted: %s" % cmd, d == "deny" and ("stack" in why or "SI-3" in why), why)
    allow = [
        "docker compose -p %s-test exec db env" % PROJ,
        "docker inspect %s-test-db-1" % PROJ,
        "docker compose -p %s ps" % PROJ,
        "dotenvx run -f env/test.env -- npm test",
        "docker ps",
        'sh -c "ls %s/src && echo %s"' % (p, PROJ),
    ]
    for cmd in allow:
        d, why = E.pretool(p, "Bash", {"command": cmd})
        record(G, "control, still allowed: %s" % cmd, d != "deny", why)
    q = product("nodoor", "7")
    d, why = E.pretool(q, "Bash", {"command": "docker inspect %s-app-1" % PROJ})
    record(G, "control: with no stack: adopted, the hook leaves docker inspect to SI-3", d != "deny", why)


# ------------------------------------------------------------------ doctor
def test_doctor():
    G = "doctor"
    p = setup_stack()
    from gate import doctor
    keychain({})
    open(os.path.join(E.shim, "security-calls.log"), "w").close()
    ok, name, detail = doctor.check_stack(p)
    sc = calls("security-calls.log")
    record(G, "doctor reports a missing stack Keychain item and names the setup command", not ok and
           "secret-put moadix-stack stfx" in detail, (ok, name, detail))
    keychain({"moadix-stack/stfx": SECRET})
    open(os.path.join(E.shim, "signer-calls.log"), "w").close()
    ok, name, detail = doctor.check_stack(p)
    sc = calls("security-calls.log") + calls("signer-calls.log")
    record(G, "doctor finds the item and prints no value", ok and SECRET not in detail, (ok, detail))
    record(G, "doctor never asks for the value (no -w, no secret-get; 0.11: the signer's secret-check)",
           sc and all("-w" not in x["argv"] and "secret-get" not in x["argv"] for x in sc) and
           any(x["argv"][:1] == ["secret-check"] for x in sc), sc)
    q = product("nodoc", "7")
    record(G, "control: a product with no stack: has no stack line", doctor.check_stack(q) is None)


# ------------------------------------------------------------------ wlog and clean
def agent_write(p, rel, content, tid, tool="Write"):
    ti = {"file_path": os.path.join(p, rel), "content": content}
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "r917", "cwd": p,
                                      "tool_name": tool, "tool_input": ti, "tool_use_id": tid})
    d = (out.get("hookSpecificOutput") or {}).get("permissionDecision", "none")
    if d != "deny":
        E.write(p, rel, content)
        E.hook("posttool", {"hook_event_name": "PostToolUse", "session_id": "r917", "cwd": p, "tool_name": tool,
                            "tool_input": ti, "tool_use_id": tid, "tool_response": {}})
    return d


def agent_bash(p, cmd, tid):
    rc, out, err = E.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "r917", "cwd": p,
                                      "tool_name": "Bash", "tool_input": {"command": cmd}, "tool_use_id": tid})
    d = (out.get("hookSpecificOutput") or {}).get("permissionDecision", "none")
    if d != "deny":
        subprocess.run(["/bin/sh", "-c", cmd], cwd=p, capture_output=True)
        rc2, out2, err2 = E.hook("posttool", {"hook_event_name": "PostToolUse", "session_id": "r917", "cwd": p,
                                              "tool_name": "Bash", "tool_input": {"command": cmd}, "tool_use_id": tid,
                                              "tool_response": {}})
        return d, rc2, out2, err2
    return d, None, None, None


def wlog(p):
    path = os.path.join(p, SD, "cache", "writes.jsonl")
    return [json.loads(x) for x in open(path).read().splitlines() if x.strip()] if os.path.exists(path) else []


def clean(p, args):
    d, why = E.pretool(p, "Skill", {"skill": "moadix:clean", "args": args})
    try:
        doc = json.load(open(os.path.join(p, SD, "cache", "clean.json")))
    except (OSError, ValueError):
        doc = None
    return d, why, doc


def refused(doc, rel):
    return next((x for x in (doc or {}).get("refused") or [] if x.get("path") == rel), None)


CLP = None


def setup_clean():
    global CLP
    if not CLP:
        CLP = product("cl", "7", files={"src/app.ts": "export const app = 1;\n", "src/b.ts": "export const b = 1;\n",
                                        "src/c.ts": "export const c = 1;\n", "src/d.ts": "export const d = 1;\n",
                                        "src/e.ts": "export const e = 1;\n"})
    return CLP


def test_wlog():
    G = "wlog"
    p = setup_clean()
    h = head(p)
    agent_write(p, "src/new.ts", "export const n = 1;\n", "tw1")
    lines = [x for x in wlog(p) if x.get("path") == "src/new.ts"]
    pre = next((x for x in lines if "before" in x), {})
    post = next((x for x in lines if "after" in x), {})
    record(G, "a Write the hook allows is logged with its HEAD, tool and session, and no earlier bytes",
           pre.get("head") == h and pre.get("tool") == "Write" and pre.get("session") == "r917" and
           pre.get("before") is None, lines)
    record(G, "the PostToolUse hook logs the bytes after the write", post.get("after") == sha(
        "export const n = 1;\n") and post.get("id") == "tw1", lines)
    d, rc, out, err = agent_bash(p, "touch src/t1.ts && echo hi > src/t2.ts && mkdir src/d1 && cp README.md src/t3.md"
                                    " && mv src/t3.md src/t4.md", "tb1")
    got = {x["path"]: x for x in wlog(p) if x.get("id") == "tb1" and "after" in x}
    record(G, "a Bash command's targets are logged (>, touch, mkdir, cp, mv)", {"src/t1.ts", "src/t2.ts", "src/d1",
                                                                                "src/t4.md", "src/t3.md"} <= set(got),
           sorted(got))
    record(G, "after the command: the files' digests, the directory as a directory, the moved source as gone",
           got.get("src/t2.ts", {}).get("after") == sha("hi\n") and got.get("src/d1", {}).get("after") == "dir" and
           got.get("src/t3.md", {}).get("after", 1) is None, got)
    record(G, "the PostToolUse hook answers nothing and never fails", rc == 0 and not out and not err.strip(),
           (rc, out, err))
    agent_write(p, "src/pkg/deep/a.ts", "export const a = 1;\n", "tw2")
    dirs = {x["path"] for x in wlog(p) if x.get("id") == "tw2" and x.get("after") == "dir"}
    record(G, "the directories a Write creates are logged as the agent's", {"src/pkg", "src/pkg/deep"} <= dirs, dirs)
    n = len(wlog(p))
    d = E.pretool(p, "Write", {"file_path": os.path.join(p, SD, "phase.yaml"), "content": "x"})[0]
    record(G, "a write the hook refuses is not logged", d == "deny" and len(wlog(p)) == n, d)


def test_clean():
    G = "clean"
    p = setup_clean()
    # files from test_wlog: src/new.ts, src/t1.ts, src/t2.ts, src/d1/, src/t4.md, src/pkg/deep/a.ts
    agent_write(p, "sdlc/07-notes.md", "# notes\n", "tc0")
    stub_line(p, "clfx", "APPROVE 7", {"phase": "7", "source_commit": head(p), "validation": {
        "verdict": "pass", "results": [], "digest": "sha256:fixture"}})
    d0, _w = E.pretool(p, "Write", {"file_path": os.path.join(p, "sdlc", "07-notes.md"), "content": "x"})
    d, why, doc = clean(p, "sdlc/07-notes.md src/t1.ts src/t2.ts src/d1 src/t4.md src/pkg")
    removed = {x["path"] for x in (doc or {}).get("removed") or []}
    record(G, "CLEAN removes the agent's file of a phase that is no longer current (the path map refuses it: %s)" % d0,
           d0 == "deny" and "sdlc/07-notes.md" in removed and not os.path.exists(os.path.join(p, "sdlc/07-notes.md")),
           (d, why, doc))
    record(G, "CLEAN removes logged, untracked, unchanged files", {"src/t1.ts", "src/t2.ts", "src/t4.md"} <= removed and
           not os.path.exists(os.path.join(p, "src/t1.ts")), doc)
    record(G, "CLEAN removes a directory it emptied that the agent created", "src/d1" in removed and not os.path.isdir(
        os.path.join(p, "src/d1")) and not os.path.isdir(os.path.join(p, "src/pkg")), doc)
    record(G, "each removed path is listed with its digest", all(x.get("sha256") for x in (doc or {}).get("removed") or []
                                                                 if x["path"] != "src/d1" and "pkg" not in x["path"]
                                                                 and x.get("kind") != "dir"), doc)
    E.write(p, "src/op.ts", "operator's\n")
    E.write(p, "README.md", "operator edit\n")
    agent_write(p, "src/ch.ts", "v1\n", "tc1")
    with open(os.path.join(p, "src/ch.ts"), "a") as f:
        f.write("changed by someone else\n")
    d, why, doc = clean(p, "src/op.ts README.md src/ch.ts .sdlc/phase.yaml .git/config ../outside.txt "
                           ".claude/settings.json")
    for rel, want, what in (("src/op.ts", "write log", "a file the log does not show the agent creating"),
                            ("README.md", "agent", "a tracked file the agent did not edit (the operator's edit)"),
                            ("src/ch.ts", "changed", "a file changed since the agent's last write"),
                            (".sdlc/phase.yaml", "protected", "gate state"),
                            (".git/config", "protected", "the repository's own files"),
                            ("../outside.txt", "outside", "a path outside the product"),
                            (".claude/settings.json", "protected", "Claude Code configuration")):
        r = refused(doc, rel)
        record(G, "CLEAN refuses %s, saying why" % what, r and want in r.get("reason", ""), (r, doc))
    record(G, "refused files are left as they were", open(os.path.join(p, "src/op.ts")).read() == "operator's\n" and
           open(os.path.join(p, "README.md")).read() == "operator edit\n" and os.path.exists(
               os.path.join(p, SD, "phase.yaml")), "")
    r = refused(doc, "src/op.ts")
    record(G, "a refusal the operator may act on names the operator's command", r and "rm" in (
        r.get("operator_command") or ""), r)
    r = refused(doc, "README.md")
    record(G, "...and for a tracked file, the restore command", r and "git restore" in (r.get("operator_command") or ""), r)
    agent_write(p, "src/app.ts", "export const app = 2; // agent\n", "tc2", tool="Write")
    agent_bash(p, "rm src/d.ts", "tc3")
    d, why, doc = clean(p, "src/app.ts src/d.ts")
    restored = {x["path"] for x in (doc or {}).get("restored") or []}
    record(G, "CLEAN restores the agent's uncommitted edit of a tracked file to HEAD (answer 3)",
           "src/app.ts" in restored and open(os.path.join(p, "src/app.ts")).read() == "export const app = 1;\n", doc)
    record(G, "...and a tracked file the agent deleted", "src/d.ts" in restored and open(
        os.path.join(p, "src/d.ts")).read() == "export const d = 1;\n", doc)
    E.write(p, "src/b.ts", "operator first\n")
    agent_write(p, "src/b.ts", "then the agent\n", "tc4")
    d, why, doc = clean(p, "src/b.ts")
    r = refused(doc, "src/b.ts")
    record(G, "a tracked file the operator edited before the agent is not restored (never an operator edit)",
           r and "operator" in r.get("reason", "") and open(os.path.join(p, "src/b.ts")).read() == "then the agent\n",
           (r, doc))
    agent_write(p, "src/c.ts", "agent edit before a commit\n", "tc5")
    subprocess.run([fixtures.GIT, "-C", p, "add", "src/e.ts"], capture_output=True)
    E.write(p, "src/e.ts", "export const e = 2;\n")
    subprocess.run([fixtures.GIT, "-C", p, "-c", "user.email=f@x.invalid", "-c", "user.name=f", "commit", "-qm",
                    "another commit", "--", "src/e.ts"], capture_output=True)
    d, why, doc = clean(p, "src/c.ts")
    r = refused(doc, "src/c.ts")
    record(G, "an edit the log shows only before the current commit is not restored", r and "commit" in r.get(
        "reason", "") and open(os.path.join(p, "src/c.ts")).read() == "agent edit before a commit\n", (r, doc))
    agent_bash(p, "mkdir src/d2", "tc6")
    E.write(p, "src/d2/op.txt", "operator\n")
    d, why, doc = clean(p, "src/d2")
    record(G, "a directory holding an operator's file is kept, the file refused", os.path.exists(
        os.path.join(p, "src/d2/op.txt")) and refused(doc, "src/d2/op.txt"), doc)
    os.makedirs(os.path.join(E.base, "outside"), exist_ok=True)
    E.write(E.base, "outside/x.txt", "not the product's\n")
    os.symlink(os.path.join(E.base, "outside"), os.path.join(p, "src", "out"))
    d, why, doc = clean(p, "src/out/x.txt")
    record(G, "a path through a link to a directory outside the product is refused as outside", refused(
        doc, "src/out/x.txt") and "outside" in refused(doc, "src/out/x.txt")["reason"] and os.path.exists(
        os.path.join(E.base, "outside", "x.txt")), doc)
    os.unlink(os.path.join(p, "src", "out"))
    j = [x for x in journal(p) if str(x.get("action", "")).startswith("CLEAN")]
    pls = [x["payload"] for x in j]
    entries = [e for pl in pls for e in (pl.get("removed") or []) + (pl.get("restored") or [])]
    record(G, "each CLEAN that changed something is a journal line listing the paths and digests",
           j and any(e.get("path") == "src/app.ts" and e.get("sha256") for e in entries) and
           any(e.get("path") == "src/t1.ts" and e.get("sha256") for e in entries), pls)
    st, problems = state.current_state(p)
    record(G, "pending CLEAN lines keep the state's integrity", not problems, problems)
    d, why = E.pretool(p, "Skill", {"skill": "moadix:clean", "args": ""})
    record(G, "CLEAN with no path is refused, naming the form", d == "deny" and "/moadix:clean <path>" in why, why)


# ------------------------------------------------------------------ once (MF-92)
def inbox_item(p, name, phase):
    doc = {"phase": phase, "kind": "business", "what": "the BRD does not say whether archived tasks count "
           "(sdlc/00-brd.md:3)", "evidence": ["sdlc/00-brd.md:3"], "choice": "archived tasks are not counted",
           "options": [{"key": "narrow", "effect": "strict", "text": "do not count them"},
                       {"key": "wide", "effect": "wider-reading", "text": "count them"}],
           "recommendation": "narrow", "why": "nothing in the BRD asks for it", "blocks": "nothing"}
    lines = []
    for k, v in doc.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            lines.append("%s:" % k)
            for d in v:
                lines.append("  - " + "\n    ".join("%s: %s" % (kk, json.dumps(vv)) for kk, vv in d.items()))
        else:
            lines.append("%s: %s" % (k, json.dumps(v)))
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, "\n".join(lines) + "\n")
    E.stop(p)
    for _ in range(60):
        if not os.path.exists(os.path.join(p, ".sdlc-proposals", "inbox", "%s.yaml" % name)):
            break
        time.sleep(0.25)


def test_once():
    G = "once"
    p = E.repo("once", docs=("00-brd.md", "01-research.md"))
    E.init(p, "oncefx")
    approve_until(p, "oncefx", "1")
    inbox_item(p, "a", "1")
    n0 = ledger_n(p)
    msg = "DECIDE %s\nD-1 wide" % E.fresh()
    ctx1 = E.prompt(p, msg)
    record(G, "a recorded DECIDE replies recorded, once", ctx1.count(" recorded (ledger seq %d)" % (n0 + 1)) == 1 and
           "NOT recorded" not in ctx1 and ledger_n(p) == n0 + 1, ctx1[-400:])
    ctx2 = E.prompt(p, msg)
    record(G, "a second check of the same message is a no-op: no line, no refusal, the same reply",
           ledger_n(p) == n0 + 1 and "NOT recorded" not in ctx2 and " recorded (ledger seq %d)" % (n0 + 1) in ctx2,
           ctx2[-400:])
    pend = open(os.path.join(p, SD, "DECISIONS-PENDING.md")).read()
    record(G, "DECISIONS-PENDING.md no longer lists the answered item", "## D-1 " not in pend, pend[-400:])
    st, problems = state.current_state(p)
    record(G, "the state verifies after the second check", not problems, problems)
    inbox_item(p, "b", "1")
    n1 = ledger_n(p)
    msg = "DECIDE %s\nD-2 narrow" % E.fresh()
    import threading
    outs = []

    def one():
        outs.append(E.prompt(p, msg))
    ts = [threading.Thread(target=one) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    record(G, "two evaluations at the same time record one line, and neither says NOT recorded",
           ledger_n(p) == n1 + 1 and len(outs) == 2 and all(
               " recorded (ledger seq %d)" % (n1 + 1) in o and "NOT recorded" not in o for o in outs), outs)
    E.write(p, ".sdlc-proposals/product.yaml", "size: S\n")
    n2 = ledger_n(p)
    msg = "ADOPT %s" % E.fresh()
    a1, a2 = E.prompt(p, msg), E.prompt(p, msg)
    record(G, "any recorded command, not only DECIDE: a second ADOPT check is a no-op (not 'nothing to adopt')",
           ledger_n(p) == n2 + 1 and "NOT recorded" not in a2 and " recorded (ledger seq %d)" % (n2 + 1) in a2,
           (a1[-200:], a2[-300:]))
    ctx = E.prompt(p, "DECIDE %s\nD-2 narrow" % E.fresh())
    record(G, "control: the same answer under a new code is a new message, judged afresh (already answered)",
           "NOT recorded" in ctx and "already answered" in ctx and ledger_n(p) == n2 + 1, ctx[-300:])
    bad = "DECIDE %s\nD-9 wide" % E.fresh()
    r1, r2 = E.prompt(p, bad), E.prompt(p, bad)
    record(G, "control: a refused message is not remembered as recorded (both checks refuse it)",
           "NOT recorded" in r1 and "NOT recorded" in r2 and ledger_n(p) == n2 + 1, (r1[-200:], r2[-200:]))


# ------------------------------------------------------------------ testsonly (MF-93)
LV_PRD = ("# PRD\n\n## Stories\n\n### US-1 Sign in\n\nFrom BR-1.\n\n### US-2 Announce\n\nFrom BR-1.\n")


def lv_report(us2):
    return ("# Live verification\n\n- **Target URL:** http://localhost:3000\n\n### US-1\n\n- **Verdict:** PASS\n"
            "- **Evidence:** evidence/live/us1.json\n\n### US-2\n\n" + us2 + "\n\n"
            "| Check | Verdict | Evidence |\n|---|---|---|\n"
            "| negative-inputs | PASS | evidence/live/us1.json |\n| double-submit | PASS | evidence/live/us1.json |\n"
            "| back-button | PASS | evidence/live/us1.json |\n| refresh-mid-flow | PASS | evidence/live/us1.json |\n"
            "| unauthorized-access | PASS | evidence/live/us1.json |\n"
            "| mobile-viewport | TESTS-ONLY | evidence/live/us1.json |\n")


def live_check(p):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "check_live_verification.py")], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p))
    return r.returncode, r.stdout + r.stderr


def us2_lines(out):
    return [ln for ln in out.splitlines() if "US-2" in ln]


def test_testsonly():
    G = "testsonly"
    p = product("to", "10a", files={"sdlc/02-prd.md": LV_PRD, "evidence/live/us1.json": "{\"ok\": true}\n",
                                    "tests/us2.test.ts": "test('announces', () => {});\n"})
    stub_line(p, "tofx", "DECIDE D-1=accept-tests D-2=keep-blocked D-3=accept-tests", {"answers": [
        {"id": "D-1", "key": "accept-tests", "effect": "other", "phase": "10a", "kind": "evidence"},
        {"id": "D-2", "key": "keep-blocked", "effect": "strict", "phase": "10a", "kind": "evidence"},
        {"id": "D-3", "key": "accept-tests", "effect": "other", "phase": "9", "kind": "evidence"}],
        "source_commit": head(p)})
    ok = ("- **Verdict:** TESTS-ONLY\n- **Tests:** tests/us2.test.ts\n- **Decision:** D-1\n"
          "- **Why:** the screen-reader announcement is verified by automated tests, not observed live")
    E.write(p, "sdlc/10a-live-verification.md", lv_report(ok))
    rc, out = live_check(p)
    fails = [ln for ln in us2_lines(out) if "FAIL" in ln]
    record(G, "TESTS-ONLY with its tests and an accepting DECIDE answer is not a failure", not fails, out[-1500:])
    record(G, "...and the note says verified by automated tests, not observed live, by D-1 (ledger seq), owed live",
           any("TESTS-ONLY" in ln and "not observed live" in ln and "D-1" in ln and "ledger seq" in ln and
               "owed" in ln for ln in us2_lines(out)), us2_lines(out))
    record(G, "a mandatory row cannot be TESTS-ONLY (stories only)", any(
        "mobile-viewport" in ln and "FAIL" in ln for ln in out.splitlines()), out[-800:])
    bad = [
        ("no Decision line", ok.replace("- **Decision:** D-1\n", ""), "Decision"),
        ("a D-n never answered", ok.replace("D-1", "D-9"), "D-9"),
        ("an answer that keeps it failing (effect strict)", ok.replace("D-1", "D-2"), "strict"),
        ("an answer given in another phase", ok.replace("D-1", "D-3"), "10a"),
        ("no Tests line", ok.replace("- **Tests:** tests/us2.test.ts\n", ""), "Tests"),
        ("a test file that is not there", ok.replace("tests/us2.test.ts", "tests/missing.test.ts"), "does not exist"),
    ]
    for what, text, want in bad:
        E.write(p, "sdlc/10a-live-verification.md", lv_report(text))
        rc, out = live_check(p)
        record(G, "TESTS-ONLY with %s fails on US-2, saying so" % what, rc != 0 and any(
            "FAIL" in ln and want in ln for ln in us2_lines(out)), us2_lines(out))
    E.write(p, "sdlc/10a-live-verification.md", lv_report("- **Verdict:** BLOCKED\n- **Evidence:** none"))
    rc, out = live_check(p)
    record(G, "control: BLOCKED without a waiver still fails", any("US-2 is BLOCKED" in ln for ln in out.splitlines()),
           us2_lines(out))


# ------------------------------------------------------------------ optship (MF-94)
DRAFT = "# Terms\n\nRun by [operator contact]. Effective [date]. Usernames use [A-Za-z0-9._-] only.\n"
DOCKERFILE = "FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nCMD [\"node\", \"dist/server.js\"]\n"
TT_IGNORE = "env\n**/.env*\n.git\n" + SD + "\nnode_modules\ntests\nsdlc\ndocs\ndesign\n"
TT_COMPOSE = ("services:\n  app:\n    build: .\n    environment:\n      TERMS_FILE: /app/content/terms.md\n"
              "    volumes:\n      - ./content/terms.md:/app/content/terms.md:ro\n      - appdata:/data\n"
              "volumes:\n  appdata: {}\n")


def ot_rows(p, label="10a"):
    st, _pr = state.current_state(p)
    from gate import optexts
    return optexts.check(p, st, label), optexts.launch_refusal(p)


def ot_cli(p, label="10a"):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "check_operator_texts.py"), "--phase",
                     label], cwd=p, env=E.env(MOADIX_PRODUCT_ROOT=p))
    return r.returncode, r.stdout + r.stderr


def test_optship():
    G = "optship"
    from gate import optexts
    got = [ph for _n, ph in optexts.placeholders(DRAFT)]
    record(G, "a regex character class is not a placeholder; [operator contact] and [date] are",
           got == ["[operator contact]", "[date]"], got)
    got = [ph for _n, ph in optexts.placeholders("Pick [a-z] or [Company name] or [ADDRESS]")]
    record(G, "...[a-z] is a class too, [Company name] and [ADDRESS] are still placeholders",
           got == ["[Company name]", "[ADDRESS]"], got)
    # task-tracker's layout (DEF-2, DEF-14): the drafts are committed in design/copy/, the image leaves design/ out,
    # and the app reads the operator's filled copies from content/, which git ignores and Compose mounts
    files = {"design/copy/terms.md": DRAFT, "design/copy/privacy-notice.md": DRAFT.replace("Terms", "Privacy"),
             "Dockerfile": DOCKERFILE, ".dockerignore": TT_IGNORE, "compose.yaml": TT_COMPOSE,
             ".gitignore": "content/\n", "src/server.ts": "export {};\n"}
    p = product("ship", "10a", files=files)
    E.write(p, "content/terms.md", "# Terms\n\nRun by Example Ltd.\n")
    rows, why = ot_rows(p)
    record(G, "drafts the image leaves out (.dockerignore) and Compose does not mount pass check-operator-texts-10a",
           rows and all(v == "OK" for v, _t in rows), rows)
    record(G, "...and the OK line names the texts not counted, and why",
           any("design/copy/terms.md" in t and ".dockerignore" in t for _v, t in rows), rows)
    record(G, "the live verifier's launch is not refused on them (no move, no REOPEN 6)", why is None, why)
    rc, out = ot_cli(p, "11")
    record(G, "check-operator-texts-11 passes too", rc == 0, out[-600:])
    rows6, _w = ot_rows(p, "6b")
    record(G, "6b does not ask to list a text the product does not ship", all(v == "OK" for v, _t in rows6), rows6)
    cases = [
        ("the image ships design/ (no .dockerignore line for it)", {".dockerignore": TT_IGNORE.replace("design\n", "")},
         "design/copy/terms.md:3"),
        ("a .dockerignore exception brings one draft back", {".dockerignore": TT_IGNORE + "!design/copy/terms.md\n"},
         "design/copy/terms.md:3"),
        ("Compose bind-mounts the drafts (short form)", {"compose.yaml": TT_COMPOSE.replace(
            "./content/terms.md:/app/content/terms.md:ro", "./design/copy:/app/content:ro")}, "design/copy/terms.md:3"),
        ("Compose bind-mounts one draft (long form)", {"compose.yaml": TT_COMPOSE.replace(
            "      - ./content/terms.md:/app/content/terms.md:ro\n",
            "      - type: bind\n        source: ./design/copy/privacy-notice.md\n        target: /app/p.md\n")},
         "design/copy/privacy-notice.md:3"),
        ("Compose mounts the whole tree", {"compose.yaml": TT_COMPOSE.replace(
            "./content/terms.md:/app/content/terms.md:ro", ".:/app")}, "design/copy/terms.md:3"),
    ]
    for n, (what, change, want) in enumerate(cases):
        q = product("ship%d" % n, "10a", files=dict(files, **change))
        rows, why = ot_rows(q)
        record(G, "counted when %s: FAIL naming it, and the launch is refused" % what,
               any(v == "FAIL" and want in t for v, t in rows) and bool(why) and want.split(":")[0] in why,
               (rows, why))
    ctx_files = {k: v for k, v in files.items() if k not in ("Dockerfile", ".dockerignore")}
    q = product("shipctx", "10a", files=dict(ctx_files, **{
        "app/Dockerfile": DOCKERFILE, "app/.dockerignore": "\n",
        "compose.yaml": TT_COMPOSE.replace("build: .", "build:\n      context: ./app")}))
    rows, why = ot_rows(q)
    record(G, "a build context of ./app does not ship design/copy/ at the root",
           all(v == "OK" for v, _t in rows) and why is None, (rows, why))
    q = product("shipnone", "10a", files={"design/copy/terms.md": DRAFT})
    rows, why = ot_rows(q)
    record(G, "control: with no Dockerfile and no Compose file, every committed text counts, as before",
           any(v == "FAIL" and "design/copy/terms.md:3" in t for v, t in rows) and bool(why), (rows, why))
    q = product("shipbad", "10a", files=dict(files, **{"compose.yaml": "services: [\n"}))
    rows, why = ot_rows(q)
    record(G, "control: a Compose file the gate cannot read counts every text (fails closed)",
           any(v == "FAIL" for v, _t in rows) and bool(why), (rows, why))


# ------------------------------------------------------------------ lanedoc (MF-95)
def test_lanedoc():
    G = "lanedoc"
    from gate import lane
    p = product("ld", "10a", files={"src/app.ts": "export const a = 1;\n", "tests/unit/a.test.ts": "x\n",
                                    "sdlc/10a-live-verification.md": "# LV\n\n| DEF-5 | x |\n| DEF-15 | y |\n"})
    E.write(p, ".gitignore", "docker-compose.override.yml\n")
    E.write(p, "docs/operator-texts.md", "# steps\n")
    E.write(p, "tests/unit/operator-texts.test.ts", "test('override is ignored', () => {});\n")
    E.commit(p, "DEF-5: keep the override out of git\n\nFix-Lane: DEF-5")
    st, _pr = state.current_state(p)
    got = lane.lane_commits(p, st, "10a")
    j = lane.judge(p, st, "10a", got[-1][0], got[-1][1]) if got else {"problems": ["no lane commit"]}
    record(G, "a fix in .gitignore and docs/ with its test is not 'changes only tests' (DEF-5's cc9ffca)",
           not any("only tests" in x for x in j["problems"]), j)
    record(G, "...it is a test-proven fix, with no problem", j.get("kind") == "test" and not j["problems"], j)
    E.write(p, "tests/unit/a.test.ts", "y\n")
    E.commit(p, "DEF-15: the test expects the fixed heading\n\nFix-Lane: DEF-15")
    st, _pr = state.current_state(p)
    got = lane.lane_commits(p, st, "10a")
    j = lane.judge(p, st, "10a", got[-1][0], got[-1][1])
    record(G, "control: a commit that changes only a test still fails as 'changes only tests'",
           any("only tests" in x for x in j["problems"]), j)
    E.write(p, "docs/operator-texts.md", "# steps, again\n")
    E.write(p, ".gitignore", "docker-compose.override.yml\nnode_modules/\n")
    E.commit(p, "docs only")
    st, _pr = state.current_state(p)
    record(G, "control: docs and .gitignore alone are still no lane commit (MF-86)",
           len(lane.lane_commits(p, st, "10a")) == 2, lane.lane_commits(p, st, "10a"))
    record(G, "the lane's own paths are unchanged: docs/ and .gitignore are not the reviewers' paths",
           ".gitignore" not in lane.files(p, st, "10a") and "docs/operator-texts.md" not in lane.files(p, st, "10a"),
           lane.files(p, st, "10a"))


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    for c in ("stack", "clean"):
        path = os.path.join(REPO, "commands", "%s.md" % c)
        record(G, "commands/%s.md exists" % c, os.path.exists(path))
    man = open(os.path.join(REPO, "gate", "config", "phase-manifest.yaml")).read().split("phases:", 1)[0]
    record(G, "the manifest allows stack and clean in every phase", "- stack" in man and "- clean" in man)
    ms = json.load(open(os.path.join(REPO, "managed", "managed-settings.json")))
    post = json.dumps((ms.get("hooks") or {}).get("PostToolUse") or [])
    record(G, "the managed policy runs the PostToolUse hook (the write log)", "posttool" in post, post)
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.16 to 0.9.17 update section", "## Updating from 0.9.16 to 0.9.17" in inst)
    sec = inst.split("## Updating from 0.9.16 to 0.9.17", 1)[-1].split("\n## ", 1)[0]
    record(G, "it gives the Keychain setup and the revised SI-3", "security add-generic-password -s moadix-stack" in sec and
           "/moadix:stack" in sec and "SI-3" in sec, "")
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.17-report.md")))
    record(G, "the README lists the suite", "rel0917" in open(os.path.join(REPO, "README.md")).read())
    plan = open(os.path.join(REPO, "docs", "ROUND-0.9-PLAN.md")).read()
    record(G, "the plan marks GF-10 built in 0.9.17", "**Built in 0.9.17**" in plan.split(
        "- **GF-10:", 1)[-1].split("\n- **", 1)[0])
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.17 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 17), v)
    record(G, "run-all.sh lists the suite", "rel0917|fixture|tests/rel0917/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())
    des = open(os.path.join(REPO, "docs", "DESIGN-stack-control.md")).read()
    record(G, "the design says it is built", "built in 0.9.17" in des.lower(), des[:300])


def main():
    try:
        for t in (test_adopt, test_run, test_withheld, test_refuse, test_record, test_doors, test_doctor, test_wlog,
                  test_clean, test_once, test_testsonly, test_optship, test_lanedoc, test_docs):
            try:
                t()
            except Exception as e:  # noqa: BLE001 (a crash is a failure, and the rest still runs)
                import traceback
                record(t.__name__[5:], "crashed: %r" % (e,), False, traceback.format_exc()[-1200:])
    finally:
        bad = list(E.violations())
        record("guard", "no test read, wrote or started a real product, keychain or ~/.claude", not bad, bad[:3])
        E.remove() if not os.environ.get("KEEP") else print("kept", E.base)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
