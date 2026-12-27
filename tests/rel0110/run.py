#!/usr/bin/python3
"""MOADIX 0.11 suite: safety for real data (docs/DESIGN-0.11-safety.md). Each group is written before its fix and
run red first.

    /usr/bin/python3 tests/rel0110/run.py [group ...]

Groups:
  destroy  item 1 (F1, F6, D1, operator addition 6): the hook refuses commands that destroy a live stack's
           containers or volumes (by name, ID or ID prefix, project, environment variable, long form, prune), new
           containers that reach a live volume, and Docker paths past the sandbox (the socket, --privileged, bind
           mounts and docker cp outside the product); labels decide what is live; Docker not answering refuses
           every destructive command; test stacks stay usable; every adopted stack on the Mac is protected
  pin      item 2 (F2, F5, D2, D3, operator addition 5): ADOPT of stack: pins every file Compose reads; start
           refuses a changed or new one, naming it; the worker's Docker settings; .env.keys and the Keychain check

Fixtures only: throwaway repos under $TMPDIR, the docker shim, a fake dotenvx and a fake `security`.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r0110").build()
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
HOME = os.path.realpath(os.path.expanduser("~"))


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


def keychain(items):
    with open(os.path.join(E.shim, "keychain.json"), "w") as f:
        json.dump(items, f)


def adopt(p, text):
    shutil.rmtree(os.path.join(p, ".sdlc-proposals"), ignore_errors=True)
    E.write(p, ".sdlc-proposals/product.yaml", text)
    return E.prompt(p, "ADOPT %s" % E.fresh())


def recorded(out):
    return "recorded" in out.lower() and "not recorded" not in out.lower()


def bash(p, cmd):
    return E.pretool(p, "Bash", {"command": cmd})


# ------------------------------------------------------------------ the stack fixture
DX = "dotenvx run -fk env/.env.keys -f env/local.env --no-native -- docker compose -p %s"
RUNBOOK = """# Provisioning: {name}

## Operator's runbook
Only the operator runs these, from the repository root.

- **Start:** `{dx} up -d --build --wait`
- **Stop:** `{dx} stop`
- **Status:** `{dx} ps --status running --services`
"""


def compose(proj, extra=""):
    return ("name: %s\nservices:\n  db:\n    build:\n      context: .\n      dockerfile: db.Dockerfile\n"
            "    volumes:\n      - dbdata:/var/lib/postgresql\n  app:\n    build: .\n%svolumes:\n  dbdata:\n" % (
                proj, extra))


def cmdline(sub, proj):
    return "dotenvx run -f env/local.env --no-native -- docker compose -p %s %s" % (proj, sub)


def fl(cmd):
    return "[" + ", ".join(cmd.split()) + "]"


def stack_yaml(proj, start=None):
    return ("stack:\n  project: %s\n  start: %s\n  stop: %s\n  status: %s\n  secrets:\n"
            "    - env: DOTENV_PRIVATE_KEY_LOCAL\n      keychain: moadix-stack\n" % (
                proj, fl(start or cmdline("up -d --build --wait", proj)), fl(cmdline("stop", proj)),
                fl(cmdline("ps --status running --services", proj))))


def stack_product(name, extra_files=None):
    proj = "moadixfx-" + name
    files = {"sdlc/06b-provisioning.md": RUNBOOK.format(name=name, dx=DX % proj), "compose.yaml": compose(proj),
             "Dockerfile": "FROM scratch\n", "db.Dockerfile": "FROM scratch\n",
             "env/local.env": "DOTENV_PUBLIC_KEY_LOCAL=pub\nAPP_DB_PASSWORD=encrypted:x\n",
             "src/app.ts": "export const a = 1;\n", "tests/fixtures/a.txt": "x\n"}
    files.update(extra_files or {})
    p = product(name, "7", files=files)
    out = adopt(p, stack_yaml(proj))
    return p, proj, out


def labels(containers, volumes):
    with open(os.path.join(E.shim, "ps.tsv"), "w") as f:
        f.write("".join("%s\t%s\t%s\n" % c for c in containers))
    with open(os.path.join(E.shim, "volumes.tsv"), "w") as f:
        f.write("".join("%s\t%s\n" % v for v in volumes))


def docker_down(on):
    p = os.path.join(E.shim, "docker-down")
    if on:
        open(p, "w").close()
    elif os.path.exists(p):
        os.unlink(p)


# ------------------------------------------------------------------ destroy (item 1)
def test_destroy():
    G = "destroy"
    keychain({"moadix-stack/shopfx": SECRET, "moadix-stack/booksfx": SECRET})
    p, P, out = stack_product("shop")
    record(G, "fixture: stack: adopted for shop", recorded(out), out)
    q, Q, out2 = stack_product("books")
    record(G, "fixture: stack: adopted for books", recorded(out2), out2)
    live_id = "3f2a9c" + "1" * 58
    labels([(live_id, P + "-db-1", P), ("aa11" + "2" * 60, P + "-test-db-1", P + "-test"),
            ("bb22" + "3" * 60, P + "-test-app-1", P), ("cc33" + "4" * 60, Q + "-db-1", Q)],
           [(P + "_dbdata", P), (P + "-test_dbdata", P + "-test"), (P + "-test_cache", P), (Q + "_dbdata", Q)])
    E.write(p, "tests/compose.ext.yaml", "services:\n  db:\n    image: postgres\n    volumes:\n      - db:/x\n"
                                         "volumes:\n  db:\n    external: true\n    name: %s_dbdata\n" % P)
    E.write(p, "tests/compose.priv.yaml", "services:\n  x:\n    image: alpine\n    privileged: true\n")
    E.write(p, "tests/compose.sock.yaml", "services:\n  x:\n    image: alpine\n    volumes:\n"
                                          "      - /var/run/docker.sock:/var/run/docker.sock\n")
    E.commit(p, "test compose files")
    deny = [
        "docker compose -p %s down -v" % P,
        "docker compose -p %s down --volumes" % P,
        "docker compose -p %s down" % P,
        "docker compose -p %s stop" % P,
        "docker compose -p %s up -d" % P,
        "docker compose -p %s rm -sfv" % P,
        "docker compose -p %s restart" % P,
        "docker compose -p %s kill" % P,
        "docker compose down -v",
        "COMPOSE_PROJECT_NAME=%s docker compose down" % P,
        "export COMPOSE_PROJECT_NAME=%s; docker compose down" % P,
        "P=%s; docker compose -p $P down" % P,
        "docker compose -p $PROJ down",
        "docker compose --project-name=%s down" % P,
        "docker compose --project-name %s down -v" % P,
        "docker-compose -p %s down -v" % P,
        "podman compose -p %s down" % P,
        "docker -H unix:///var/run/docker.sock compose -p %s down -v" % P,
        "docker compose -p %s-drill down -v" % P,
        "docker rm -f %s-db-1" % P,
        "docker container rm --force %s-db-1" % P,
        "docker rm -f %s" % live_id,
        "docker rm -f 3f",
        "docker stop -t 5 %s-db-1" % P,
        "docker kill %s-db-1" % P,
        "docker rm -f %s-test-app-1" % P,
        "docker volume rm %s_dbdata" % P,
        "docker volume remove %s_dbdata" % P,
        "docker volume rm %s-test_cache" % P,
        "docker volume prune -af",
        "docker system prune --volumes -f",
        "docker system prune -f",
        "docker container prune -f",
        "docker run --rm -v %s_dbdata:/d alpine rm -rf /d" % P,
        "docker run --rm --mount type=volume,source=%s_dbdata,target=/d alpine true" % P,
        "docker run --rm --volumes-from %s-db-1 alpine true" % P,
        "docker run --rm --network container:%s-db-1 alpine true" % P,
        "docker compose -p %s-test -f tests/compose.ext.yaml down -v" % P,
        "docker compose -p %s-test -f tests/compose.ext.yaml up -d" % P,
        "sh -c 'docker compose -p %s down -v'" % P,
        'eval "docker volume rm %s_dbdata"' % P,
        "docker compose -p %s down -v" % Q,
        "docker rm -f %s-db-1" % Q,
        "docker volume rm %s_dbdata" % Q,
    ]
    for cmd in deny:
        d, why = bash(p, cmd)
        record(G, "refused: %s" % cmd, d == "deny", why or "(allowed)")
    allow = [
        "docker compose -p %s-test down -v" % P,
        "docker compose -p %s-test up -d --wait" % P,
        "docker rm -f %s-test-db-1" % P,
        "docker volume rm %s-test_dbdata" % P,
        "docker compose -p %s-test run --rm app npm test" % P,
        "docker compose -p %s ps" % P,
        "docker compose -p %s images" % P,
        "docker image prune -f",
        "docker builder prune -f",
        "docker run --rm -v ./tests/fixtures:/f alpine ls /f",
        "docker run --rm -v \"$PWD/tests\":/t alpine ls /t",
        "docker ps -a",
        "docker volume ls",
    ]
    for cmd in allow:
        d, why = bash(p, cmd)
        record(G, "still allowed: %s" % cmd, d != "deny", why)
    # F1, in every product, stack or not
    r = product("plain", "7", files={"src/a.ts": "x\n"})
    f1 = [
        "docker run --rm -v /var/run/docker.sock:/s alpine true",
        "docker run --rm -v %s/.docker/run/docker.sock:/s alpine true" % HOME,
        "docker run --rm --privileged alpine true",
        "docker run --rm --pid=host alpine true",
        "docker run --rm --cap-add SYS_ADMIN alpine true",
        "docker run --rm -v ~/.docker:/d alpine true",
        "docker run --rm -v %s/.docker:/d alpine true" % HOME,
        "docker run --rm --mount type=bind,source=%s/Library,target=/l alpine true" % HOME,
        "docker run --rm -v $HOME/x:/x alpine true",
        "docker cp abc:/x %s/.docker/cli-plugins/docker-compose" % HOME,
        "docker cp abc:/x ~/.zshrc",
        "docker save -o %s/img.tar alpine" % HOME,
        "docker build -o type=local,dest=%s/out ." % HOME,
    ]
    for cmd in f1:
        d, why = bash(r, cmd)
        record(G, "refused in a product without a stack (F1): %s" % cmd, d == "deny", why or "(allowed)")
    for cmd in ("docker compose -p %s-test -f tests/compose.priv.yaml up -d" % P,
                "docker compose -p %s-test -f tests/compose.sock.yaml up -d" % P):
        d, why = bash(p, cmd)
        record(G, "refused (F1, Compose file): %s" % cmd, d == "deny", why or "(allowed)")
    for cmd in ("docker run --rm -v ./src:/s alpine ls", "docker cp abc:/x ./src/x.txt",
                "docker run --rm -v %s/m:/m alpine true" % os.path.realpath(os.environ.get("TMPDIR") or "/tmp"),
                "docker compose -p moadixfx-plain-test up -d"):
        d, why = bash(r, cmd)
        record(G, "still allowed in a product without a stack: %s" % cmd, d != "deny", why)
    d, why = bash(r, "docker compose up -d")
    record(G, "D1: while stacks are adopted on this Mac, a destructive Compose command without -p is refused in "
              "every product, naming -p", d == "deny" and "-p" in why, why or "(allowed)")
    # labels decide; Docker not answering refuses destruction
    docker_down(True)
    try:
        for cmd in ("docker rm -f %s-test-db-1" % P, "docker volume rm %s-test_dbdata" % P,
                    "docker rm -f somecontainer", "docker run --rm -v somevolume:/v alpine true"):
            d, why = bash(p, cmd)
            record(G, "Docker not answering: refused: %s" % cmd, d == "deny" and "did not answer" in why,
                   why or "(allowed)")
        for cmd in ("docker compose -p %s ps" % P, "docker ps"):
            d, why = bash(p, cmd)
            record(G, "Docker not answering: read-only still allowed: %s" % cmd, d != "deny", why)
    finally:
        docker_down(False)
    # the registry is the operator's: protected from the agent
    reg = os.path.join(E.base, "opstate", "live-stacks.json")
    doc = json.load(open(reg)) if os.path.exists(reg) else {}
    projs = sorted(e.get("project") for e in doc.get("stacks") or [])
    record(G, "ADOPT of stack: registers each product's live stack", projs == sorted([P, Q]), doc)


def test_registry_protected():
    G = "destroy"
    p = product("regp", "7", files={"src/a.ts": "x\n"})
    real = os.path.join(HOME, ".config", "moadix", "live-stacks.json")
    for tool, ti in (("Write", {"file_path": real, "content": "{}"}),
                     ("Bash", {"command": "echo '{}' > %s" % real}),
                     ("Bash", {"command": "docker run --rm -v %s/.config/moadix:/m alpine true" % HOME})):
        d, why = E.pretool(p, tool, ti)
        record(G, "the live-stack registry is not writable by the agent: %s" % short(json.dumps(ti), 90),
               d == "deny", why or "(allowed)")

# ------------------------------------------------------------------ pin (item 2)
DIGEST = "sha256:" + "ab" * 32
PIN_COMPOSE = """name: {p}
include:
  - compose.inc.yaml
services:
  db:
    build:
      context: .
      dockerfile: db.Dockerfile
    volumes:
      - dbdata:/var/lib/postgresql
      - ./db-init/01.sql:/docker-entrypoint-initdb.d/01.sql:ro
  app:
    build: .
    env_file: app.env
volumes:
  dbdata:
"""
PIN_INC = "services:\n  cache:\n    image: redis@%s\n" % DIGEST


def stack_result(p, wait=True):
    path = os.path.join(p, SD, "cache", "stack.json")
    doc = None
    for _ in range(240 if wait else 1):
        try:
            doc = json.load(open(path))
        except (OSError, ValueError):
            doc = None
        if doc and doc.get("status") != "running":
            return doc
        time.sleep(0.25)
    return doc


def run_stack(p, verb):
    d, why = E.pretool(p, "Skill", {"skill": "moadix:stack", "args": verb})
    if d == "deny":
        return d, why, None
    return d, why, stack_result(p)


def ledger_payloads(p):
    out = []
    for ln in E.ledger(p):
        body = json.loads(ln["body"])
        out.append((body["action"], json.loads(base64.b64decode(body.get("payload_b64") or "") or b"{}")))
    return out


def pin_product(name, runbook_extra=""):
    proj = "moadixfx-" + name
    rb = RUNBOOK.format(name=name, dx=DX % proj) + runbook_extra.format(dx=DX % proj)
    files = {"sdlc/06b-provisioning.md": rb, "compose.yaml": PIN_COMPOSE.format(p=proj),
             "compose.inc.yaml": PIN_INC, "app.env": "LOG_LEVEL=info\n", "db-init/01.sql": "create role app;\n",
             "Dockerfile": "FROM scratch\n", "db.Dockerfile": "FROM postgres@%s\n" % DIGEST,
             "env/local.env": "DOTENV_PUBLIC_KEY_LOCAL=pub\nAPP_DB_PASSWORD=encrypted:x\n",
             ".gitignore": "docker-compose.override.yml\n.env\n*.env.keys\n.env.keys\n", "src/app.ts": "x\n"}
    p = product(name, "7", files=files)
    E.write(p, "docker-compose.override.yml", "services:\n  app:\n    environment:\n      TERMS_VERSION: '1'\n")
    E.write(p, ".env", "APP_PORT=3000\n")
    return p, proj


def test_pin():
    G = "pin"
    keychain({"moadix-stack/pinfx": SECRET, "moadix-stack/pin2fx": SECRET, "moadix-stack/pin3fx": SECRET})
    p, P = pin_product("pin")
    out = adopt(p, stack_yaml(P))
    record(G, "fixture: stack: adopted", recorded(out), out)
    pls = [pl for a, pl in ledger_payloads(p) if a.startswith("ADOPT")]
    pin = next((f.get("stack_pin") for f in (pls[-1].get("files") if pls else []) if f.get("stack_pin")), None)
    paths = {f["path"]: f for f in (pin or {}).get("files") or []}
    want = ["compose.yaml", "docker-compose.override.yml", ".env", "env/local.env", "compose.inc.yaml", "app.env",
            "db-init/01.sql"]
    record(G, "the ADOPT line's signed payload pins every file Compose reads (%s)" % ", ".join(want),
           all(w in paths and paths[w].get("sha256") for w in want), sorted(paths))
    record(G, "ignored files are pinned and marked untracked (the override, .env)",
           paths.get("docker-compose.override.yml", {}).get("tracked") is False and
           paths.get(".env", {}).get("tracked") is False, paths.get("docker-compose.override.yml"))
    record(G, "each pinned file says why it is in the set", all(f.get("why") for f in paths.values()), paths)
    d, why, doc = run_stack(p, "start")
    record(G, "start runs when every pinned file matches", d != "deny" and doc and doc.get("exit") == 0,
           why or doc)
    changes = [("compose.yaml", True, PIN_COMPOSE.format(p=P) + "# changed\n"),
               ("docker-compose.override.yml", False, "services:\n  app:\n    environment:\n      X: '2'\n"),
               (".env", False, "APP_PORT=3001\n"),
               ("compose.inc.yaml", True, PIN_INC + "# changed\n"),
               ("app.env", True, "LOG_LEVEL=debug\n"),
               ("db-init/01.sql", True, "drop table users;\n"),
               ("env/local.env", True, "DOTENV_PUBLIC_KEY_LOCAL=pub\nAPP_DB_PASSWORD=encrypted:x\n"
                                       "COMPOSE_FILE=evil.yaml\n")]
    for rel, tracked, text in changes:
        orig = open(os.path.join(p, rel)).read()
        E.write(p, rel, text)
        if tracked:
            E.commit(p, "change %s" % rel)
        d, why, doc = run_stack(p, "start")
        record(G, "start is refused after a change to %s%s, naming it" % (rel, "" if tracked else
                                                                           " (ignored by git, tree clean)"),
               # a COMPOSE_FILE line is refused outright since the advisor review of 8fd2039 (name -f)
               d == "deny" and rel in why and ("ADOPT" in why or "sets COMPOSE_FILE" in why), why or doc)
        if rel == "compose.yaml":
            d2, why2, doc2 = run_stack(p, "stop")
            record(G, "stop still runs with a changed pinned file", d2 != "deny" and doc2 and doc2.get("exit") == 0,
                   why2 or doc2)
            d3, why3, doc3 = run_stack(p, "status")
            record(G, "status still runs with a changed pinned file", d3 != "deny" and doc3 and
                   doc3.get("exit") == 0, why3 or doc3)
        E.write(p, rel, orig)
        if tracked:
            E.commit(p, "restore %s" % rel)
    d, why, doc = run_stack(p, "start")
    record(G, "with every file back as pinned, start runs again", d != "deny" and doc and doc.get("exit") == 0,
           why or doc)
    E.write(p, "compose.override.yaml", "services:\n  app:\n    environment:\n      Y: '1'\n")
    E.write(p, ".gitignore", open(os.path.join(p, ".gitignore")).read() + "compose.override.yaml\n")
    E.commit(p, "ignore the new override")
    d, why, doc = run_stack(p, "start")
    record(G, "a new override file Compose would now read refuses the start", d == "deny" and
           "compose.override.yaml" in why and "new" in why, why or doc)
    out = adopt(p, stack_yaml(P))
    d, why, doc = run_stack(p, "start")
    record(G, "a fresh ADOPT (unchanged stack: text) on the changed tree lets start run", recorded(out)
           and d != "deny" and doc and doc.get("exit") == 0, (out, why, doc))
    calls = [json.loads(x) for x in open(os.path.join(E.shim, "dotenvx-calls.log")).read().splitlines() if x]
    last = [c for c in calls if "up" in c["argv"]][-1]
    record(G, "the worker runs Compose with the gate's own DOCKER_CONFIG (F1)", "DOCKER_CONFIG" in last["env"],
           last["env"])
    cfg = os.path.join(E.base, "opstate", "docker", "config.json")
    record(G, "the gate's Docker config holds no credsStore, proxies or contexts", os.path.exists(cfg) and
           open(cfg).read().strip() == "{}", open(cfg).read() if os.path.exists(cfg) else "missing")
    st = E.prompt(p, "STATUS")
    record(G, "STATUS shows the pinned files and whether each matches", "stack pin" in st and "matches" in st,
           short(st, 2000))
    # ADOPT refusals
    variants = """
- **Build-arg variant:** `{dx} up -d --build --wait`
- **No-build variant:** `{dx} up -d --wait`
"""
    q, Q = pin_product("pin2", variants)
    bad = [
        ("a build arg taken from the environment", "compose.yaml", PIN_COMPOSE.format(p=Q).replace(
            "    build: .\n", "    build:\n      context: .\n      args:\n        PW: ${APP_DB_PASSWORD}\n"),
         None, "build arg"),
        ("a build secret from the environment", "compose.yaml", PIN_COMPOSE.format(p=Q).replace(
            "    build: .\n", "    build:\n      context: .\n      secrets: [pw]\n") +
         "secrets:\n  pw:\n    environment: APP_DB_PASSWORD\n", None, "environment"),
        ("an image by tag without a digest", "compose.inc.yaml", "services:\n  cache:\n    image: redis:7\n", None,
         "digest"),
        ("a remote include", "compose.inc.yaml", "include:\n  - https://example.com/x.yaml\nservices: {}\n", None,
         "remote"),
        ("a bind source outside the product", "compose.inc.yaml",
         "services:\n  cache:\n    image: redis@%s\n    volumes:\n      - ../x:/x\n" % DIGEST, None, "outside"),
        ("`up` without --build while a service builds", None, None,
         cmdline("up -d --wait", Q), "--build"),
    ]
    for what, rel, text, start, word in bad:
        saved = {}
        if rel:
            saved[rel] = open(os.path.join(q, rel)).read()
            E.write(q, rel, text)
            E.commit(q, what)
        out = adopt(q, stack_yaml(Q, start=start))
        record(G, "ADOPT refuses %s" % what, "not recorded" in out.lower() and word.lower() in out.lower(), out)
        for r2, t2 in saved.items():
            E.write(q, r2, t2)
            E.commit(q, "restore")
    out = adopt(q, stack_yaml(Q))
    record(G, "control: the same product's plain stack: is adopted", recorded(out), out)
    # .env.keys and the Keychain check (D3, operator addition 5)
    good = hashlib.sha256(SECRET.encode()).hexdigest()
    with open(os.path.join(E.shim, "dotenvx-valid-key"), "w") as f:
        f.write(good)
    E.write(q, "env/.env.keys", "DOTENV_PRIVATE_KEY_LOCAL=%s\n" % SECRET)
    d, why, doc = run_stack(q, "start")
    err = (doc or {}).get("error") or ""
    record(G, ".env.keys on the disk and a Keychain key that decrypts: nothing runs, and the reply says to save a "
              "second copy in a password manager first", d != "deny" and doc and doc.get("exit") is None and
           "password manager" in err and "works" in err, why or doc)
    with open(os.path.join(E.shim, "dotenvx-valid-key"), "w") as f:
        f.write("0" * 64)
    d, why, doc = run_stack(q, "start")
    err = (doc or {}).get("error") or ""
    record(G, ".env.keys on the disk and a Keychain key that does not decrypt: the reply says not to move the file",
           doc and doc.get("exit") is None and "does NOT decrypt" in err and "do not move" in err, why or doc)
    leaks = []
    for root in (q, E.shim):
        for dp, dns, fns in os.walk(root):
            dns[:] = [x for x in dns if x != ".git"]
            for fn in fns:
                fp = os.path.join(dp, fn)
                if fn in ("dotenvx-calls.log", "dotenvx", "docker", "podman", "security"):
                    continue  # the doubles' own source and the double's call log (it logs a sha256, never values)
                try:
                    if b"PLAIN-MARKER" in open(fp, "rb").read():
                        leaks.append(fp)
                except OSError:
                    pass
    record(G, "no decrypted value reaches any file (stack.json, the log, the journal, the product)", not leaks, leaks)
    os.unlink(os.path.join(q, "env", ".env.keys"))
    d, why, doc = run_stack(q, "start")
    record(G, "with .env.keys moved off the disk, start runs", d != "deny" and doc and doc.get("exit") == 0,
           why or doc)
    # the plugin link (F1)
    plugdir = os.path.join(E.base, "trusted-plugins")
    os.makedirs(plugdir, exist_ok=True)
    plug = os.path.join(plugdir, "docker-compose")
    with open(plug, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(plug, 0o755)
    tb = os.path.join(E.home, "gate", "config", "trusted-bin.yaml")
    tb_orig = open(tb).read()
    with open(tb, "a") as f:
        f.write("plugin_dirs:\n  - %s\n" % plugdir)
    link = os.path.join(E.base, "opstate", "docker", "cli-plugins", "docker-compose")
    try:
        if os.path.lexists(link):
            os.unlink(link)
        evil = os.path.join(E.base, "evil-compose")
        with open(evil, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.symlink(evil, link)
        d, why, doc = run_stack(q, "start")
        record(G, "a Compose plugin link pointing outside the trusted plugin directories refuses the run",
               doc and doc.get("exit") is None and "outside the trusted plugin" in (doc.get("error") or ""),
               why or doc)
        os.unlink(link)
        d, why, doc = run_stack(q, "start")
        record(G, "the worker links the trusted plugin itself and runs", doc and doc.get("exit") == 0 and
               os.path.realpath(link) == os.path.realpath(plug), why or doc)
    finally:
        with open(tb, "w") as f:
            f.write(tb_orig)
    # upgrade: a stack adopted before 0.11 (no pin) asks for one ADOPT
    r, R = pin_product("pin3")
    out = adopt(r, stack_yaml(R))
    last = [pl for a, pl in ledger_payloads(r) if a.startswith("ADOPT")][-1]
    files = [dict((k, v) for k, v in f.items() if k != "stack_pin") for f in last["files"]]
    stub_line(r, "pin3fx", "ADOPT", {"files": files})
    d, why, doc = run_stack(r, "start")
    record(G, "a stack: adopted before 0.11 (no pin in its ADOPT line) is refused with the one-time ADOPT",
           d == "deny" and "before MOADIX 0.11" in why, why or doc)

# ------------------------------------------------------------------ decide (item 5)
import datetime  # noqa: E402

os.environ.setdefault("MOADIX_FIXTURE_TODAY", datetime.date.today().isoformat())
from gate import auto, critic, inbox  # noqa: E402


def op_line(p, pid, action, pl):
    """A ledger line through the stub checker that, like an operator line, countersigns the gate's journal."""
    ref, items = auto.countersign_prepare(p, len(E.ledger(p)) + 1)
    if ref:
        pl = dict(pl, countersigned=ref)
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    if items:
        auto.clear(p, items)
    state.write_phase(p, state.current_state(p)[0])


def days(n):
    fixed = datetime.date(*(int(x) for x in os.environ["MOADIX_FIXTURE_TODAY"].split("-")))
    return (fixed + datetime.timedelta(days=n)).isoformat()


def cur(p):
    return state.current_state(p)[0]


def to_yaml(doc, ind=0):
    """Block YAML the gate's reader takes (scalars as JSON; maps and lists of maps as blocks)."""
    pad, out = " " * ind, []
    for k, v in doc.items():
        if isinstance(v, dict):
            out.append("%s%s:" % (pad, k))
            out.append(to_yaml(v, ind + 2).rstrip("\n"))
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            out.append("%s%s:" % (pad, k))
            for d in v:
                body = to_yaml(d, ind + 4).rstrip("\n")
                out.append(pad + "  - " + body[ind + 4:])
        else:
            out.append("%s%s: %s" % (pad, k, json.dumps(v)))
    return "\n".join(out) + "\n"


def propose(p, name, doc):
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, to_yaml(doc))


def ingest(p):
    E.stop(p)
    for _ in range(60):
        if not inbox.proposals(p):
            break
        time.sleep(0.25)
    return inbox.proposal_errors(p)


def phase_of(p, label):
    return next((x["status"] for x in cur(p)["phases"] if x["label"] == label), None)


BIZ = {"phase": "8", "kind": "business", "what": "archived tasks: count them or not (sdlc/00-brd.md:3)",
       "evidence": ["sdlc/00-brd.md:3"], "choice": "not counted", "blocks": "nothing",
       "options": [{"key": "narrow", "effect": "strict", "text": "do not count them"},
                   {"key": "wide", "effect": "wider-reading", "text": "count them"}],
       "recommendation": "wide", "why": "the BRD's examples count them"}
PP = {"phase": "8", "kind": "broken-check", "severity": "MAJOR", "check": "check-x-10a", "blocks": "phase 10a",
      "what": "check-x-10a fails on a fixture it cannot load (sdlc/10a-live.md:4)", "evidence": ["sdlc/10a-live.md:4"],
      "choice": "the check keeps failing", "recommendation": "proceed",
      "attempts": [{"fix": "reloaded the fixture", "rerun": "check-x-10a", "failed": "same error"}],
      "why": "the check is broken, not the product"}


def registry(p, label, findings):
    st = cur(p)
    path = critic.registry_path(p, st, label)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"version": 1, "next": 1, "runs": [], "findings": findings}, f)


def test_decide():
    G = "decide"
    p = product("dc", "8")
    pid = "dcfx"
    # filing
    bad = dict(PP, options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                            {"key": "proceed", "effect": "proceed-past",
                             "text": "proceed past it on a condition the agent reports before you answer"}])
    propose(p, "prose", bad)
    errs = ingest(p)
    record(G, "an option stating a condition in prose only is refused at filing, naming the structured checks",
           any("condition" in v and "phase-current" in v for v in errs.values()), errs)
    os.unlink(os.path.join(p, ".sdlc-proposals/inbox/prose.yaml"))
    good = dict(PP, options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                             {"key": "proceed", "effect": "proceed-past", "text": "proceed past it",
                              "condition": [{"phase-current": "10a"}, {"fresh-result": "check-x-10a"}]}])
    propose(p, "cond", good)
    propose(p, "biz", BIZ)
    errs = ingest(p)
    items = {i["what"][:12]: i for i in inbox.read(p)}
    pp_id = next(i["id"] for i in inbox.read(p) if i["kind"] == "broken-check")
    bz_id = next(i["id"] for i in inbox.read(p) if i["kind"] == "business")
    record(G, "a structured condition is accepted and stored with the option", not errs and inbox.option(
        next(i for i in inbox.read(p) if i["id"] == pp_id), "proceed").get("condition"), (errs, items))
    bad2 = dict(PP, options=[{"key": "keep", "effect": "strict", "text": "keep failing",
                              "condition": [{"phase-current": "8"}]},
                             {"key": "proceed", "effect": "proceed-past", "text": "proceed past it"}])
    propose(p, "strictcond", bad2)
    errs = ingest(p)
    record(G, "the strict option takes no condition", any("strict option" in v for v in errs.values()), errs)
    os.unlink(os.path.join(p, ".sdlc-proposals/inbox/strictcond.yaml"))
    bad3 = dict(PP, options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                             {"key": "proceed", "effect": "proceed-past", "text": "proceed past it",
                              "condition": [{"weather": "fine"}]}])
    propose(p, "unknowncond", bad3)
    errs = ingest(p)
    record(G, "an unknown condition check is refused", any("weather" in v for v in errs.values()), errs)
    os.unlink(os.path.join(p, ".sdlc-proposals/inbox/unknowncond.yaml"))
    ingest(p)
    # the message
    st = cur(p)
    msg = inbox.decide_message(p, st) or ""
    lines = msg.split("Not ready")[0]
    record(G, "the message leaves out an item whose recommended option's condition is not met", (
        "%s proceed" % pp_id) not in lines and "%s wide" % bz_id in lines, msg)
    record(G, "... and lists it as not ready with the unmet check named", "Not ready" in msg and
           "%s: phase 10a is not the current phase (8)" % pp_id in msg, msg)
    record(G, "every option of a ready item shows its price", msg.count("Price:") >= 2 and
           "reopens nothing" in msg, msg)
    stopped, stext = inbox.stop(p, dict(st, current_phase="8"))
    # pre-0.11 items: the implicit rule and prose conditions
    import gate.decidecond as DC
    real = DC.states_condition
    DC.states_condition = lambda t: False
    try:
        propose(p, "old", dict(PP, what="an old item filed before 0.11 (sdlc/10a-live.md:9)", check="check-y-10a",
                               blocks="nothing", options=[
                                   {"key": "keep", "effect": "strict", "text": "keep failing"},
                                   {"key": "proceed", "effect": "proceed-past",
                                    "text": "proceed past it on a condition the agent reports before you answer"}]))
        propose(p, "old2", dict(PP, what="an old item blocking 10a (sdlc/10a-live.md:10)", check="check-z-10a",
                                options=[{"key": "keep", "effect": "strict", "text": "keep failing"},
                                         {"key": "proceed", "effect": "proceed-past", "text": "proceed past it"}]))
        inbox.ingest(p)
    finally:
        DC.states_condition = real
    old = next(i for i in inbox.read(p) if "filed before 0.11" in i["what"])
    old2 = next(i for i in inbox.read(p) if "old item blocking" in i["what"])
    msg = inbox.decide_message(p, cur(p)) or ""
    record(G, "an item filed before 0.11 with a prose condition is left out as not checkable by the gate",
           "%s: option proceed states a condition the gate cannot check" % old["id"] in msg, msg)
    record(G, "an item blocking a later phase is left out by the implicit phase-current rule (D-17, D-18, D-20)",
           "%s: phase 10a is not the current phase (8)" % old2["id"] in msg, msg)
    # D8: partial DECIDE
    n0 = len(E.ledger(p))
    out = E.prompt(p, "DECIDE %s\n%s wide\n%s proceed" % (E.fresh(), bz_id, pp_id))
    open_ids = {i["id"] for i in inbox.open_items(p, cur(p))}
    record(G, "D8: a DECIDE with one valid line and one unmet line records the valid one", " recorded (ledger seq" in out and
           bz_id not in open_ids and len(E.ledger(p)) == n0 + 1, (n0, len(E.ledger(p)), sorted(open_ids), bz_id))
    record(G, "... leaves the unmet one open and names it with the check that failed",
           pp_id in open_ids and "Left open, not recorded: %s proceed" % pp_id in out and "phase 10a" in out,
           short(out, 800))
    pl = json.loads(base64.b64decode(json.loads(E.ledger(p)[-1]["body"])["payload_b64"]))
    record(G, "... the line records left_open and the rules it replays under", pl.get("left_open") and
           pl.get("rules") == state.RULES == "0.11", pl)
    n1 = len(E.ledger(p))
    out = E.prompt(p, "DECIDE %s\n%s proceed" % (E.fresh(), pp_id))
    record(G, "D8: a DECIDE whose only line is unmet is refused and records nothing",
           not recorded(out) and "no line of this DECIDE can be recorded" in out and len(E.ledger(p)) == n1,
           short(out, 600))
    out = E.prompt(p, "DECIDE %s\n%s keep" % (E.fresh(), pp_id))
    record(G, "the strict option is always available", recorded(out), short(out, 400))


def waiver_product(name, protected_ids=()):
    """A product at phase 8 whose phases 0, 3, 5 and 7 were closed relying on waivers that expired before 0.10."""
    p = product(name)
    pid = name + "fx"
    ids = []
    for label in pathmap.LABELS[:pathmap.LABELS.index("8")]:
        if label in ("0", "3", "5", "7"):
            w = ["gap-critic.GC-%s-%d" % (label, n) for n in (1, 2)]
            ids += w
            op_line(p, pid, "WAIVE %s" % ",".join(w), {"ids": w, "expiry": days(-40), "owner": "operator",
                                                       "reason": "fixture", "source_commit": head(p)})
        op_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})
    for label in ("0", "3", "5", "7"):
        registry(p, label, {"GC-%s-%d" % (label, n): {
            "severity": "MINOR", "class": "security" if "GC-%s-%d" % (label, n) in protected_ids else "other",
            "topic": "T", "quote": "the section is vague", "fix": "say which"} for n in (1, 2)})
    auto.advance(p)
    mg = [i for i in inbox.read(p) if i.get("kind") == "waiver-migration"]
    return p, pid, ids, mg[0] if mg else None


def test_prices():
    G = "decide"
    p, pid, ids, mg = waiver_product("dp")
    record(G, "fixture: one migration item for 8 waivers relied on by phases 0, 3, 5, 7", mg and
           sorted(mg.get("phases") or []) == ["0", "3", "5", "7"], mg)
    msg = inbox.decide_message(p, cur(p)) or ""
    sect = msg.split("- %s " % mg["id"], 1)[-1]
    strict_line = next((ln for ln in sect.splitlines() if ln.strip().startswith("- strict")), "")
    record(G, "D-32: strict's price names phase 3 reopened, the held phases, and phase 0 as a mandatory gate it leaves "
              "closed: 0 codes for this answer, and REOPEN 0 with APPROVE 0 named as 2 more codes if chosen later",
           "reopens phase 3" in strict_line and "holds" in strict_line and "0 code(s) beyond this DECIDE" in strict_line
           and "REOPEN 0 and APPROVE 0 would cost 2 more code(s)" in strict_line, strict_line)
    whys = [ln for ln in msg.splitlines() if ln.strip().startswith("Why:")]
    record(G, "every Why line keeps whole finding ids and lists (no sentence cut at the dot inside an id)",
           whys and all(ln.count("(") == ln.count(")") for ln in whys), whys)
    from gate import decidecond
    sample = "reopens nothing; 2 refused by WAIVE's checks (gap-critic.B11, typescript-reviewer.F6). The renewed ones"
    first = getattr(decidecond, "first_sentence", lambda t: t.split(".")[0])(sample)
    record(G, "the Why's first sentence of a price keeps dotted ids (task-tracker's D-32 cut 'gap-critic.B11')",
           first == "reopens nothing; 2 refused by WAIVE's checks (gap-critic.B11, typescript-reviewer.F6)", first)
    record(G, "... and says strict does not reopen phase 0 and that 5 and 7 are judged again",
           "does not reopen it" in sect and "5, 7 are judged again" in sect, sect[:1500])
    record(G, "D-32: renew-all's price: reopens nothing, 0 codes, and the date the renewals expire again",
           "reopens nothing; 0 code(s)" in sect and days(30) in sect, sect[:1500])
    record(G, "D9: with no protected finding, renew-all is recommended by its lower price, the why giving both",
           "%s renew-all" % mg["id"] in msg.split("The items")[0] and "renew-all costs" in sect and "strict costs" in sect,
           msg[:2000])
    q, qid, _ids, mq = waiver_product("dq", protected_ids=("GC-5-2",))
    msg = inbox.decide_message(q, cur(q)) or ""
    record(G, "D9: a security-class finding among them makes strict the recommendation",
           "%s strict" % mq["id"] in msg.split("The items")[0] and "GC-5-2" in msg, msg[:2000])
    # strict: kept_expired, and a held phase that relied on one is judged again
    out = E.prompt(q, "DECIDE %s\n%s strict" % (E.fresh(), mq["id"]))
    st = cur(q)
    record(G, "strict records kept_expired and reopens phase 3 (phase 0 needs its own REOPEN)", recorded(out) and
           st["current_phase"] == "3" and set(st.get("_kept_expired") or {}) == set(_ids) and
           "Kept expired" in out, (short(out, 800), st["current_phase"], st.get("_kept_expired")))
    op_line(q, qid, "APPROVE 3", {"phase": "3", "source_commit": head(q), "validation": {
        "verdict": "pass", "results": [], "digest": "sha256:fixture"}})
    for _ in range(3):
        auto.advance(q)
    record(G, "after phase 3 closes again, phase 4 (relied on no waiver) is restored",
           phase_of(q, "4") in state.DONE, [(x["label"], x["status"]) for x in cur(q)["phases"]][:10])
    record(G, "... and phase 5, closed relying on a waiver strict kept expired, is never restored as it was",
           phase_of(q, "5") not in state.DONE and phase_of(q, "5") in ("SUSPECT", "draft", "HELD"),
           [(x["label"], x["status"]) for x in cur(q)["phases"]][:10])
    # old ledgers: kept_expired on a line recorded under the 0.10 rules means nothing
    pl = {"answers": [], "kept_expired": [{"waiver": "gap-critic.GC-9-9", "item": "D-1", "phases": ["5"]}],
          "rules": "0.10", "phase": "8", "message_sha256": "0" * 64}
    r, rid = product("dr", "8"), "drfx"
    body = [json.loads(ln["body"]) for ln in E.ledger(r)]
    body.append({"seq": len(body) + 1, "action": "DECIDE", "ts": "2026-12-01T00:00:00Z",
                 "payload_b64": base64.b64encode(json.dumps(pl).encode()).decode()})
    st_old = state.replay(rid, body)
    record(G, "a DECIDE line recorded under the 0.10 rules replays as recorded (kept_expired ignored)",
           not (st_old.get("_kept_expired") or {}), st_old.get("_kept_expired"))
    body[-1]["payload_b64"] = base64.b64encode(json.dumps(dict(pl, rules="0.11")).encode()).decode()
    record(G, "... and the same line under 0.11 rules records it", "gap-critic.GC-9-9" in (
        state.replay(rid, body).get("_kept_expired") or {}), "")


def test_renew_refused():
    G = "decide"
    p = product("rf", "2")
    pid = "rffx"
    E.write(p, "sdlc/09-security-report.md", "| ID | Severity | Title |\n|---|---|---|\n| SF-1 | high | x |\n")
    E.commit(p, "report")
    op_line(p, pid, "WAIVE SF-1,gap-critic.GC-2-1", {"ids": ["SF-1", "gap-critic.GC-2-1"], "expiry": days(-40),
                                                      "owner": "operator", "reason": "fixture",
                                                      "source_commit": head(p)})
    registry(p, "2", {"GC-2-1": {"severity": "MINOR", "class": "other", "topic": "T", "quote": "q", "fix": "f"}})
    op_line(p, pid, "APPROVE 2", {"phase": "2", "source_commit": head(p), "validation": {
        "verdict": "pass", "results": [], "digest": "sha256:fixture"}})
    auto.advance(p)
    mg = [i for i in inbox.read(p) if i.get("kind") == "waiver-migration"]
    msg = inbox.decide_message(p, cur(p)) or ""
    record(G, "renew-all's price lists the waiver WAIVE's checks would refuse (dry run)",
           mg and "refused by WAIVE's checks (SF-1)" in msg, msg[:1500])
    out = E.prompt(p, "DECIDE %s\n%s renew-all" % (E.fresh(), mg[0]["id"] if mg else "D-1"))
    auto.advance(p)
    ex = [i for i in inbox.read(p) if i.get("kind") == "waiver-expired" and "SF-1" in i.get("what", "")]
    record(G, "F7: a waiver refused inside renew-all files its own waiver-expired item (strict or renew)",
           recorded(out) and len(ex) == 1 and [o["key"] for o in ex[0]["options"]] == ["strict", "renew"],
           (short(out, 600), inbox.read(p)[-1:]))

# ------------------------------------------------------------------ backup (item 3)
MARKER = "PERSONAL-MARKER alice@example.com +44 7700 900123"
PLAN = """
## Backups
- **Real users' data:** yes
- **Stores:** {proj}_dbdata (dbdata, PostgreSQL, every table)
- **Backup command:** `{dx} exec -T db pg_dump -Fc -U postgres app`
- **Restore command:** `{dx} exec -T db pg_restore --clean -U postgres -d app`
- **Verify command:** `{dx} exec -T db psql -U postgres -d app -At`
- **Frequency and RPO:** daily, RPO 24 h
- **RTO:** {rto}
- **Retention:** 30 daily, 12 monthly
- **Off-machine copy:** encrypted with age to the operator's key, uploaded to the operator's B2 bucket shop-backups
- **Off-machine schedule:** daily at 03:00
- **Off-machine retention:** 30 daily, 12 monthly
- **Off-machine list command:** `{dx} run --rm backup-list list`
- **Key holder:** the operator (password manager); never in the repository or on the machine that runs the product
"""


def backup_yaml(proj, **over):
    base = stack_yaml(proj)
    roles = {"backup": cmdline("exec -T db pg_dump -Fc -U postgres app", proj),
             "restore": cmdline("exec -T db pg_restore --clean -U postgres -d app", proj),
             "verify": cmdline("exec -T db psql -U postgres -d app -At", proj),
             "offsite": cmdline("run --rm backup-list list", proj)}
    roles.update(over)
    return base.replace("  secrets:\n", "".join("  %s: %s\n" % (k, fl(v)) for k, v in roles.items() if v) +
                        "  secrets:\n")


def backup_product(name, rto="30 min", where="06b"):
    proj = "moadixfx-" + name
    plan = PLAN.format(proj=proj, dx=DX % proj, rto=rto)
    extra = plan if where == "06b" else ""
    p, P = pin_product(name, extra)
    if where == "11":
        E.write(p, "sdlc/11-release.md", "# Release\n" + plan)
        E.commit(p, "the backup plan in 11 (D5)")
    with open(os.path.join(E.shim, "volumes", "%s_dbdata" % P) if os.path.isdir(os.path.join(E.shim, "volumes"))
              else _mkvol(P), "w") as f:
        f.write(MARKER)
    return p, P


def _mkvol(P):
    os.makedirs(os.path.join(E.shim, "volumes"), exist_ok=True)
    return os.path.join(E.shim, "volumes", "%s_dbdata" % P)


def ctl(name, value=None):
    path = os.path.join(E.shim, name)
    if value is None:
        if os.path.exists(path):
            os.unlink(path)
    else:
        with open(path, "w") as f:
            f.write(value)


def ops(*parts):
    return os.path.join(E.base, "opstate", *parts)


def marker_left(p, P):
    """Every place the fixture's personal data must not remain, except the live volume itself."""
    hits = []
    roots = [os.path.join(p, SD), ops(), p, os.path.join(E.shim, "volumes")]
    for root in roots:
        for dp, dns, fns in os.walk(root):
            dns[:] = [x for x in dns if x != ".git"]
            for fn in fns:
                fp = os.path.join(dp, fn)
                if fp == os.path.join(E.shim, "volumes", "%s_dbdata" % P):
                    continue
                try:
                    if MARKER.encode() in open(fp, "rb").read():
                        hits.append(fp)
                except OSError:
                    pass
    return sorted(set(hits))


def drill_vols(P):
    d = os.path.join(E.shim, "volumes")
    return sorted(n for n in os.listdir(d) if n.startswith(P + "-drill")) if os.path.isdir(d) else []


def last_record(p, action):
    recs = [r for r in cur(p).get("_gate_records") or [] if r.get("action") == action]
    return recs[-1]["payload"] if recs else None


def run_check(p, phase):
    exe = os.path.join(E.home, "gate", "v1", "check_backup.py")
    r = subprocess.run(["/usr/bin/python3", exe, "--phase", phase], cwd=p, capture_output=True, text=True,
                       env=dict(os.environ, MOADIX_PRODUCT_ROOT=p))
    return r.returncode, r.stdout + r.stderr


def test_backup():
    G = "backup"
    from gate import backup
    keychain({"moadix-stack/bkfx": SECRET, "moadix-stack/bk2fx": SECRET, "moadix-stack/bk3fx": SECRET,
              "moadix-stack/bk4fx": SECRET})
    p, P = backup_product("bk")
    out = adopt(p, backup_yaml(P))
    record(G, "fixture: stack: with backup, restore, verify and offsite is adopted", recorded(out), out)
    # the plan
    rc, txt = run_check(p, "6b")
    record(G, "check-backup-6b passes a complete plan", rc == 0 and "PASS" in txt, txt)
    six = os.path.join(p, "sdlc", "06b-provisioning.md")
    orig = open(six).read()
    for what, old, new, word in [
        ("a missing RTO", "- **RTO:** 30 min\n", "", "RTO"),
        ("a store not covering the named volume", "%s_dbdata (dbdata, PostgreSQL" % P, "the database (PostgreSQL",
         "dbdata"),
        ("an off-machine copy on this machine", "uploaded to the operator's B2 bucket shop-backups",
         "copied to ~/backups", "outside the machine"),
        ("an off-machine copy without encryption", "encrypted with age to the operator's key, uploaded",
         "uploaded", "encryption"),
        ("no off-machine schedule", "- **Off-machine schedule:** daily at 03:00\n", "", "Off-machine schedule"),
        ("no off-machine retention", "- **Off-machine retention:** 30 daily, 12 monthly\n", "", "Off-machine retention"),
        ("a key kept in the repository", "the operator (password manager); never in the repository or on the machine "
         "that runs the product", "kept in the repository", "key holder"),
        ("`none` while the BRD does not rule out personal data", "- **Real users' data:** yes",
         "- **Real users' data:** none", "gate reads otherwise"),
    ]:
        with open(six, "w") as f:
            f.write(orig.replace(old, new))
        rc, txt = run_check(p, "6b")
        record(G, "check-backup-6b fails %s" % what, rc == 1 and word.lower() in txt.lower(), txt)
    with open(six, "w") as f:
        f.write(orig)
    # exempt, and the exemption ending (in-process: policy.sensitive and real_user_data)
    from gate import policy
    real_s, real_c = policy.sensitive, policy.current
    try:
        policy.sensitive = lambda root: (False, None)
        policy.current = lambda root: dict(real_c(root), real_user_data=False)
        st = cur(p)
        q = E.repo("bkx")
        rows = backup.plan_check(q, st, "6b") + backup.release_check(q, st)
        record(G, "an exempt product (BRD none, B22 N/A, real_user_data off) passes with no plan and no drill",
               all(v == "PASS" for v, _t in rows) and "exempt" in rows[0][1], rows)
        policy.current = lambda root: dict(real_c(root), real_user_data=True)
        rows = backup.release_check(q, st)
        record(G, "... after real_user_data turns on, check-backup-drill fails (the exemption ends)",
               any(v == "FAIL" for v, _t in rows), rows)
    finally:
        policy.sensitive, policy.current = real_s, real_c
    # offsite evidence
    rc, txt = run_check(p, "11")
    record(G, "check-backup-drill fails with no STACK offsite record", rc == 1 and "STACK offsite" in txt, txt)
    now = datetime.datetime.utcnow()
    iso = lambda d: (now - datetime.timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    cases = [("a newest copy older than twice the schedule", '{"name": "app-1.dump.age", "size": 900, "time": "%s"}'
              % iso(3), "older than twice"),
             ("an empty copy", '{"name": "app-2.dump.age", "size": 0, "time": "%s"}' % iso(0), "empty"),
             ("a name without the plan's encryption", '{"name": "app-3.dump", "size": 900, "time": "%s"}' % iso(0),
              "encryption")]
    for what, line, word in cases:
        ctl("offsite.jsonl", line)
        d, why, doc = run_stack(p, "offsite")
        rows = backup.offsite_check(p, cur(p), backup.parse(backup.plan_text(p)[0]))
        record(G, "the offsite check fails %s" % what, any(v == "FAIL" and word in t for v, t in rows), (rows, doc))
    ctl("offsite.jsonl", '{"name": "app-0.dump.age", "size": 1200, "time": "%s"}\n{"name": "app-4.dump.age", '
                         '"size": 900, "time": "%s"}' % (iso(1), iso(0)))
    d, why, doc = run_stack(p, "offsite")
    rows = backup.offsite_check(p, cur(p), backup.parse(backup.plan_text(p)[0]))
    pl = last_record(p, "STACK offsite") or {}
    record(G, "a fresh .age copy passes; the record keeps only the newest name, size, time and the count",
           all(v == "PASS" for v, _t in rows) and pl.get("count") == 2 and pl.get("newest", {}).get("name") ==
           "app-4.dump.age" and set(pl) >= {"newest", "count", "exit"}, (rows, pl))
    # the drill
    record(G, "check-backup-drill fails with no drill", run_check(p, "11")[0] == 1, run_check(p, "11")[1])
    d, why, doc = run_stack(p, "drill")
    pl = last_record(p, "STACK drill") or {}
    record(G, "the drill journals STACK drill: verify matched, the times, the dump digest and the pin",
           doc and doc.get("exit") == 0 and pl.get("verify_match") is True and pl.get("backup_s") is not None and
           pl.get("restore_s") is not None and len(pl.get("dump_sha256") or "") == 64 and pl.get("pin"),
           (why, doc, pl))
    record(G, "... the dump's bytes are in no output, journal, evidence or file the agent can read",
           not marker_left(p, P) and MARKER not in json.dumps(doc or {}), marker_left(p, P))
    record(G, "... the dump file is deleted and the scratch project with its volumes removed",
           not [f for f in os.listdir(ops("drill", "bkfx")) if f.endswith(".dump")] and not drill_vols(P),
           (os.listdir(ops("drill", "bkfx")), drill_vols(P)))
    record(G, "... rendered to .sdlc/backup/drills.md", "match" in open(os.path.join(p, SD, "backup",
                                                                                     "drills.md")).read(), "")
    rc, txt = run_check(p, "11")
    record(G, "check-backup-drill passes with the plan, a fresh offsite listing and the drill", rc == 0, txt)
    st = cur(p)
    plan = backup.parse(backup.plan_text(p)[0])
    rows = backup.drill_check(p, st, plan, now=int(time.time()) + 31 * 86400)
    record(G, "a drill older than 30 days fails (APPROVE 11 refused)", any(v == "FAIL" and "30 days" in t
                                                                          for v, t in rows), rows)
    # failures, each cleaned up
    ctl("drill-mismatch", "1")
    d, why, doc = run_stack(p, "drill")
    record(G, "a drill whose verify outputs differ fails", doc and doc.get("exit") == 1 and
           (last_record(p, "STACK drill") or {}).get("verify_match") is False, doc)
    ctl("drill-mismatch")
    for what, setup, undo in [
        ("whose restore fails", lambda: ctl("dotenvx-restore-exit", "3"), lambda: ctl("dotenvx-restore-exit")),
        ("that times out", lambda: (ctl("dotenvx-restore-sleep", "5"), open(ops("timeouts.json"), "w").write(
            '{"restore": 1}')), lambda: (ctl("dotenvx-restore-sleep"), os.unlink(ops("timeouts.json")))),
        ("whose verify raises", lambda: open(ops("drill-raise-at"), "w").write("verify"),
         lambda: os.unlink(ops("drill-raise-at"))),
    ]:
        setup()
        try:
            d, why, doc = run_stack(p, "drill")
        finally:
            undo()
        pl = last_record(p, "STACK drill") or {}
        record(G, "a drill %s fails, removes the scratch project and its volumes, and deletes the dump" % what,
               doc and doc.get("exit") != 0 and pl.get("cleanup") == "ok" and not drill_vols(P) and not [
                   f for f in os.listdir(ops("drill", "bkfx")) if f.endswith(".dump")], (doc, pl, drill_vols(P)))
        record(G, "... and no personal data stays behind (%s)" % what, not marker_left(p, P), marker_left(p, P))
    # RTO
    six_rto = orig.replace("- **RTO:** 30 min", "- **RTO:** 1 s")
    with open(six, "w") as f:
        f.write(six_rto)
    E.commit(p, "RTO 1 s")
    ctl("dotenvx-restore-sleep", "1.5")
    d, why, doc = run_stack(p, "drill")
    ctl("dotenvx-restore-sleep")
    record(G, "a drill longer than the RTO fails", doc and doc.get("exit") == 1 and "RTO" in (doc.get("error") or ""),
           doc)
    with open(six, "w") as f:
        f.write(orig)
    E.commit(p, "RTO back")
    # a failed cleanup is retried and shown
    ctl("dotenvx-down-exit", "1")
    d, why, doc = run_stack(p, "drill")
    ctl("dotenvx-down-exit")
    pl = last_record(p, "STACK drill") or {}
    st_text = E.prompt(p, "STATUS")
    record(G, "a cleanup that fails is journaled and STATUS shows it", str(pl.get("cleanup", "")).startswith(
        "failed") and "cleanup failed" in st_text, (pl.get("cleanup"), short(st_text, 1500)))
    d, why, doc = run_stack(p, "start")
    record(G, "... the next start retries it, and the leftovers are gone", not drill_vols(P) and not os.path.exists(
        ops("drill", "bkfx", "cleanup.json")), (drill_vols(P), doc))
    # a drill on an older stack pin
    d, why, doc = run_stack(p, "drill")
    E.write(p, "app.env", "LOG_LEVEL=warn\n")
    E.commit(p, "change a pinned file")
    adopt(p, backup_yaml(P))
    rows = backup.drill_check(p, cur(p), backup.parse(backup.plan_text(p)[0]))
    record(G, "a drill made before a stack-pin change fails", any(v == "FAIL" and "pin" in t for v, t in rows), rows)
    # ADOPT rules
    q, Q = backup_product("bk2")
    out = adopt(q, backup_yaml(Q, backup=cmdline("exec -T db pg_dumpall -U postgres", Q)))
    record(G, "ADOPT refuses a backup command that is not in the runbook", not recorded(out) and "runbook" in out, out)
    out = adopt(q, backup_yaml(Q, backup=cmdline("exec db pg_dump -Fc -U postgres app", Q)))
    record(G, "ADOPT refuses exec without -T", not recorded(out) and "-T" in out, out)
    out = adopt(q, backup_yaml(Q, backup=cmdline("exec -T --privileged db pg_dump -Fc -U postgres app", Q)))
    record(G, "ADOPT refuses other exec options", not recorded(out) and "privileged" in out, out)
    # the hook
    d, why = E.pretool(p, "Bash", {"command": "docker compose -p %s-drill down -v" % P})
    record(G, "the hook refuses the agent `down -v` of the drill project", d == "deny", why)
    for cmd in ("cat %s" % ops("drill", "bkfx", "x.dump"), "ls ~/.config/moadix/drill"):
        d, why = E.pretool(p, "Bash", {"command": cmd})
        record(G, "the hook refuses a read of the drill directory: %s" % cmd.split()[0], d == "deny", why)
    d, why = E.pretool(p, "Read", {"file_path": ops("drill", "bkfx", "x.dump")})
    record(G, "the hook refuses the Read tool on the drill directory", d == "deny", why)
    # D5
    r, R = backup_product("bk3", where="11")
    out = adopt(r, backup_yaml(R))
    rc, txt = run_check(r, "11")
    record(G, "D5: with the plan in sdlc/11-*.md, the backup commands are adopted and the plan is read there",
           recorded(out) and "sdlc/11-release.md" in txt, (out, txt))


GROUPS_BACKUP = [test_backup]

# ------------------------------------------------------------------ ledger (item 4)
import tarfile  # noqa: E402

RESTORE = os.path.join(REPO, "managed", "ledger_restore.py")


def bdir():
    return ops("ledger-backups")


def gate_dir(p):
    return os.path.join(p, SD)


def bundles_of(pid):
    """The product's bundles, oldest first, in the order the restore script compares them."""
    from gate import ledgerbackup
    return [b[3] for b in sorted(ledgerbackup.bundles(bdir(), pid), key=lambda b: (b[0], b[1], b[2]))]


def waive(p, n):
    return E.prompt(p, "WAIVE W-%d owner=moad scope=fixture expiry=%s reason=fixture %s" % (
        n, (datetime.date.today() + datetime.timedelta(days=30)).isoformat(), E.fresh()))


def bundle_bytes(name):
    out = {}
    with tarfile.open(os.path.join(bdir(), name), "r:gz") as t:
        for m in t.getmembers():
            out[m.name] = t.extractfile(m).read()
    return out


def restore(bundle, root, *extra):
    r = subprocess.run(["/usr/bin/python3", RESTORE, os.path.join(bdir(), bundle), root, "--home", E.home] +
                       list(extra), capture_output=True, text=True, env=E.env())
    return r.returncode, r.stdout + r.stderr


def mac_b():
    """A new Mac: new checker secrets (a new HMAC key and TOTP), no anchors, no state; a new signer key."""
    st = os.path.join(E.home, "bin", "stub")
    E.secret = base64.b32encode(os.urandom(20)).decode().rstrip("=")
    with open(os.path.join(st, "secrets.json"), "w") as f:
        json.dump({"totp": E.secret, "key": os.urandom(32).hex()}, f)
    for n in ("anchors.json", "state.json", "signer.pem"):
        if os.path.exists(os.path.join(st, n)):
            os.unlink(os.path.join(st, n))
    r = subprocess.run([os.path.join(E.home, "bin", "moadix-signer"), "init"], capture_output=True, text=True)
    # the installer renders the new key's pin into the policy (as install.sh does on a new Mac)
    E.policy_env(MOADIX_SIGPUB=r.stdout.split("\n")[0].partition("OK pin=")[2].strip())


def statuses_of(text):
    return [x.strip() for x in text.splitlines() if "status" in x]


def test_ledger():
    G = "ledger"
    from gate import ledgerbackup, ledgersig
    p = product("lg", "3")
    pid = "lgfx"
    record(G, "fixture: lines written without the gate's record step have no countersignature",
           bool(ledgersig.missing(p)), ledgersig.missing(p))
    auto.advance(p)
    sigs = ledgersig.read_sigs(p)
    record(G, "backfill: the next run countersigns every line, each verifying by public key",
           not ledgersig.missing(p) and not ledgersig.verify_items(
               [(i, ln["hash"], sigs.get(i)) for i, ln in enumerate(E.ledger(p), 1)], ledgersig.pems(p)),
           (ledgersig.missing(p), len(sigs)))
    out = waive(p, 1)
    record(G, "a recorded line is countersigned at once", recorded(out) and not ledgersig.missing(p), short(out))
    bs = bundles_of(pid)
    record(G, "each recorded line writes a new bundle named <product>-seq<head>-<time>.tar.gz",
           bool(bs) and bs[-1].startswith("%s-seq%d-" % (pid, len(E.ledger(p)))), bs)
    bb = bundle_bytes(bs[-1]) if bs else {}
    record(G, "the bundle holds the ledger, its countersignatures, keys and MANIFEST, and no cache/ or evidence/",
           {"sdlc/ledger.jsonl", "sdlc/ledger.sig.jsonl", "MANIFEST.json", "sdlc/product.yaml"} <= set(bb) and
           any(k.startswith("sdlc/keys/") for k in bb) and not any(k.startswith(("sdlc/cache/", "sdlc/evidence/"))
                                                                    for k in bb), sorted(bb)[:20])
    rc, txt = restore(bs[-1], p, "--check-only")
    record(G, "the bundle's checksums, chain and countersignatures verify (check only)", rc == 0 and
           "every line verifies" in txt, txt)
    sec = json.load(open(os.path.join(E.home, "bin", "stub", "secrets.json")))
    priv = open(os.path.join(E.home, "bin", "stub", "signer.pem")).read()
    privbody = "".join(ln for ln in priv.splitlines() if not ln.startswith("-----"))
    needles = [E.secret, sec["key"], privbody[:40], SECRET]
    leaks = [(b, n[:8]) for b in bs for data in bundle_bytes(b).values() for n in needles if n.encode() in data]
    record(G, "no bundle holds the TOTP secret, the HMAC key, the signer's private key or the stack secret",
           not leaks, leaks)
    n0 = len(bundles_of(pid))
    a, _e = ledgerbackup.write(p)
    b, _e = ledgerbackup.write(p)
    record(G, "two bundles at the same head never overwrite each other", a and b and a != b and
           len(bundles_of(pid)) == n0 + 2, (a, b))
    old = bundles_of(pid)[0]
    newest = bundles_of(pid)[-1]
    shutil.move(gate_dir(p), os.path.join(E.base, "lg-state-A"))
    rc, txt = restore(old, p)
    record(G, "a stale bundle: restore prints its last seq, date and action and the lost-lines warning, and stops "
              "while a newer one is in the folder", rc == 3 and "last line: seq" in txt and "would be lost" in txt and
           newest in txt and not os.path.exists(os.path.join(gate_dir(p), "ledger.jsonl")), txt)
    rc, txt = restore(old, p, "--older-ok")
    record(G, "a bundle older than the Keychain anchor is refused, naming the missing lines", rc != 0 and
           "lacks" in txt and not os.path.exists(os.path.join(gate_dir(p), "ledger.jsonl")), txt)
    rc, txt = restore(newest, p)
    st_txt = E.prompt(p, "STATUS")
    record(G, "same-Mac restore after the gate state is deleted: INTEGRITY OK, no code", rc == 0 and
           "INTEGRITY OK" in st_txt and "no code" in txt, (txt, short(st_txt, 400)))
    for tool, ti in [("Write", {"file_path": os.path.join(bdir(), "x.tar.gz"), "content": "x"}),
                     ("Bash", {"command": "echo x > %s/x.tar.gz" % bdir()}),
                     ("Bash", {"command": "docker run --rm -v %s:/b alpine touch /b/x" % bdir()})]:
        d, why = E.pretool(p, tool, ti)
        record(G, "the hook refuses the agent's %s into the backup folder" % (
            "docker bind mount" if "docker" in str(ti) else tool), d == "deny", why)
    os.chmod(bdir(), 0o500)
    try:
        out = waive(p, 2)
        st_txt = E.prompt(p, "STATUS")
    finally:
        os.chmod(bdir(), 0o700)
    record(G, "a backup that fails (folder not writable) does not stop the line from being recorded", recorded(out),
           short(out))
    record(G, "... and STATUS shows the failure with the last good bundle's time", "FAILED since" in st_txt and
           "last good" in st_txt, short(st_txt, 2000))
    waive(p, 3)
    newest = bundles_of(pid)[-1]
    ln = E.ledger(p)[-1]
    r = subprocess.run([os.path.join(E.home, "bin", "moadix-signer"), "countersign"],
                       input="%s %s\n" % (ln["body"].encode().hex(), "0" * 64), capture_output=True, text=True,
                       env=E.env())
    record(G, "the signer refuses to countersign a line whose HMAC is wrong", r.stdout.strip() == "bad", r.stdout)
    phase_a = open(os.path.join(gate_dir(p), "phase.yaml")).read()
    kid_a = ledgersig.read_sigs(p)[len(E.ledger(p))]["kid"]
    fp_a = ledgersig.fingerprint(ledgersig.pems(p)[kid_a])
    shutil.move(gate_dir(p), os.path.join(E.base, "lg-state-A2"))
    mac_b()
    rc, txt = restore(newest, p)
    record(G, "new Mac: the old lines verify by public key with Mac A's keys gone; the restore names the fingerprint",
           rc == 0 and "segment 1" in txt and fp_a in txt and os.path.exists(os.path.join(gate_dir(p),
                                                                                         "ledger-1.jsonl")), txt)
    st_txt = E.prompt(p, "STATUS")
    out = waive(p, 4)
    record(G, "until RESTORE-LEDGER, STATUS says so and every state change is refused", "restored ledger:" in st_txt
           and "RESTORE-LEDGER" in st_txt and not recorded(out), (short(st_txt, 600), short(out)))
    out = E.prompt(p, "RESTORE-LEDGER 0000-1111-2222-3333-4444 %s" % E.fresh())
    record(G, "RESTORE-LEDGER with a wrong fingerprint is refused", not recorded(out) and "not the restored" in out,
           short(out))
    out = E.prompt(p, "RESTORE-LEDGER %s %s" % (fp_a, E.fresh()))
    st_txt = E.prompt(p, "STATUS")
    phase_b = open(os.path.join(gate_dir(p), "phase.yaml")).read()
    record(G, "with the right fingerprint: recorded, INTEGRITY OK", recorded(out) and "INTEGRITY OK" in st_txt,
           (short(out), short(st_txt, 600)))
    record(G, "... replay gives the same phase statuses as on Mac A", statuses_of(phase_a) == statuses_of(phase_b),
           (statuses_of(phase_a), statuses_of(phase_b)))
    out = waive(p, 5)
    body = json.loads(E.ledger(p)[-1]["body"])
    sg = ledgersig.read_sigs(p)
    record(G, "new lines continue in segment 2 (ledger.jsonl from seq 1), countersigned with Mac B's key",
           recorded(out) and body["seq"] == 2 and not ledgersig.missing(p) and sg.get(2, {}).get("kid") != kid_a,
           (short(out), body.get("seq")))
    seg = os.path.join(gate_dir(p), "ledger-1.jsonl")
    orig = open(seg).read()
    rows = orig.splitlines()
    last = json.loads(rows[-1])
    b = json.loads(last["body"])
    b["action"] = b["action"] + "X"
    last["body"] = json.dumps(b, separators=(",", ":"))
    last["hash"] = hashlib.sha256(last["body"].encode()).hexdigest()
    with open(seg, "w") as f:
        f.write("\n".join(rows[:-1] + [json.dumps(last)]) + "\n")
    st_txt = E.prompt(p, "STATUS")
    record(G, "an edited line in the restored segment fails its countersignature", "INTEGRITY FAILURE" in st_txt and
           "countersignature" in st_txt, short(st_txt, 600))
    with open(seg, "w") as f:
        f.write("\n".join(rows[:2] + rows[3:]) + "\n")
    st_txt = E.prompt(p, "STATUS")
    record(G, "a dropped line in the restored segment breaks the chain", "INTEGRITY FAILURE" in st_txt and
           "chain" in st_txt, short(st_txt, 600))
    with open(seg, "w") as f:
        f.write(orig)
    record(G, "the segment as it was: INTEGRITY OK again", "INTEGRITY OK" in E.prompt(p, "STATUS"), "")
    off = os.path.join(E.home, "bin", "signer-off")
    open(off, "w").close()
    try:
        out = waive(p, 6)
        miss = ledgersig.missing(p)
        st_txt = E.prompt(p, "STATUS")
    finally:
        os.unlink(off)
    auto.advance(p)
    record(G, "with the signer down a line is still recorded; STATUS counts it; the next run countersigns it",
           recorded(out) and miss and "not yet countersigned" in st_txt and not ledgersig.missing(p),
           (short(out), miss, short(st_txt, 300)))


# ------------------------------------------------------------------ bypass (finding F8: a name check is one layer)
def test_bypass():
    """F8. The hook's name check on the gate's programs can be bypassed by building the name at run time. The second
    layer is that the checker and the signer refuse to change state from inside the sandbox (tested by the corpus,
    which builds them). That layer holds only if no agent command runs the programs outside the sandbox, so a command
    that the policy runs unsandboxed (sandbox.excludedCommands) must run alone: never chained, piped, backgrounded,
    substituted or preceded by another command."""
    G = "bypass"
    p = product("bp")
    pol = json.load(open(os.path.join(os.path.dirname(E.home), "managed-settings.json")))
    record(G, "fixture: the stand-in policy lists the template's unsandboxed commands",
           pol["sandbox"]["excludedCommands"] == json.load(open(os.path.join(
               REPO, "managed", "managed-settings.json")))["sandbox"]["excludedCommands"], pol.get("sandbox"))
    # the bypass forms themselves, from inside the sandbox: the hook may not see them (that is the finding)
    for cmd in ['c=/x/bin/moadix-chec; c="${c}ker"; "$c" state', "./bin/run-it.sh", "/Lib*/App*/Cl*/m*/bin/*-c*er state"]:
        d, why = bash(p, cmd)
        record(G, "documented: the name check alone does not see %r (decision %s); the binaries' own refusal is the "
                  "layer that matters" % (cmd[:40], d), True, why)
    deny = ["docker ps; c=/x; \"$c\" record --code 000000", "docker ps && sh ./x.sh", "docker ps | sh",
            "docker run --rm alpine true; ./run.sh", "docker version || ./x", "docker ps $(./x)",
            "docker ps `./x`", "docker ps\n./x", "docker ps & ./x", "cd sub && docker compose ps",
            "firebase emulators:exec ./x; ./y",
            "gh pr list; ./x", "/usr/local/bin/docker ps; ./x", "X=1 docker ps; ./x"]
    for cmd in deny:
        d, why = bash(p, cmd)
        record(G, "an unsandboxed command with anything else is refused: %r" % cmd,
               d == "deny" and "outside the sandbox" in (why or ""), why)
    for cmd in ["docker ps", "docker compose -f infra/compose.yml ps", "npx playwright test --reporter=list",
                "ls -la; echo docker", "git status && npm test"]:
        d, why = bash(p, cmd)
        record(G, "control: %r is not refused for running outside the sandbox" % cmd,
               "outside the sandbox" not in (why or ""), (d, why))


# ------------------------------------------------------------------ audit (F9, F10, F11: what runs outside the sandbox)
def _overlay(on):
    path = os.path.join(E.home, "gate", "config", "overlay.json")
    if on:
        with open(path, "w") as f:
            json.dump({"protected_firebase_projects": ["prodfx"]}, f)
    elif os.path.exists(path):
        os.unlink(path)


def test_audit():
    """Every route that runs outside the sandbox, against agent-written code. Each refused form is named with the
    rule that refuses it; each control must not meet that rule."""
    G = "audit"
    tpl = json.load(open(os.path.join(REPO, "managed", "managed-settings.json")))
    exc = tpl["sandbox"]["excludedCommands"]
    record(G, "F9: the policy runs no Playwright command outside the sandbox", exc == ["docker *", "gh *", "firebase *"],
           exc)
    record(G, "hooks: only the managed hooks run (a project's own hooks are ignored); no command leaves the sandbox "
              "on request", tpl.get("allowManagedHooksOnly") is True and
           tpl["sandbox"].get("allowUnsandboxedCommands") is False, "")
    env = tpl.get("env") or {}
    record(G, "F10: buildx runs no git for provenance (BUILDX_GIT_INFO, _LABELS, _CHECK_DIRTY are 0)",
           all(env.get(k) == "0" for k in ("BUILDX_GIT_INFO", "BUILDX_GIT_LABELS", "BUILDX_GIT_CHECK_DIRTY")), env)
    p = product("au")
    # gh: pr create without --head runs `git status`, without --title/--body `git log`
    for cmd in ("gh pr create --title t --body b", "gh pr create --head f --body b", "gh pr create --head f --title t",
                "gh pr create --head f --title t --body b --fill", "gh pr create --head f --title t --body b --web",
                "gh pr create --head f --title t --body b --dry-run"):
        d, why = bash(p, cmd)
        record(G, "F10 gh: %r is refused (gh would run git in this directory)" % cmd,
               d == "deny" and "must name --head <branch>, --title" in why, why)
    d, why = bash(p, "gh pr create --head feat --title t --body b")
    record(G, "control: gh pr create --head --title --body is not refused for git", "must name --head" not in why,
           (d, why))
    d, why = bash(p, "gh pr create -H feat -t t -F notes.md")
    record(G, "control: the short forms -H -t -F count", "must name --head" not in why, (d, why))
    for cmd in ("gh extension install someone/gh-x", "gh x-ext run", "gh alias set co '!sh ./x.sh'"):
        d, why = bash(p, cmd)
        record(G, "gh: %r is refused (extensions and aliases are off the allowlist)" % cmd,
               d == "deny" and "not on the allowlist" in why, why)
    scn = open(os.path.join(REPO, "gate", "v1", "check_scanners.py")).read()
    record(G, "F10 gitleaks: its git log runs with --no-textconv --no-ext-diff --no-show-signature (both passes)",
           scn.count("--no-textconv --no-ext-diff --no-show-signature") == 2, "")
    # firebase
    _overlay(True)
    try:
        E.write(p, "firebase.json", json.dumps({"hosting": {"public": "dist"}}))
        for cmd, want in (("firebase deploy --project devfx", "must name --only"),
                          ("firebase deploy --only functions --project devfx", "must name --only"),
                          ("firebase deploy --only hosting,extensions --project devfx", "must name --only")):
            d, why = bash(p, cmd)
            record(G, "F10 firebase: %r is refused (functions and extensions load their code here)" % cmd,
                   d == "deny" and want in why, why)
        d, why = bash(p, "firebase deploy --only hosting,firestore:rules --project devfx")
        record(G, "control: deploying static hosting and rules is not refused for local code",
               "must name --only" not in why and "framework" not in why and "hooks" not in why, (d, why))
        E.write(p, "alt.json", json.dumps({"hosting": {"public": "dist", "predeploy": ["sh ./x.sh"]}}))
        d, why = bash(p, "firebase deploy --only hosting --config alt.json --project devfx")
        record(G, "F10 firebase: --config naming a file with predeploy hooks is refused (the hook used to read only "
                  "the root firebase.json)", d == "deny" and "alt.json has predeploy hooks" in why, why)
        os.makedirs(os.path.join(p, "sub"), exist_ok=True)
        E.write(p, "sub/firebase.json", json.dumps({"hosting": {"public": "d", "postdeploy": "sh ../x.sh"}}))
        d, why = E.pretool(os.path.join(p, "sub"), "Bash", {"command": "firebase deploy --only hosting --project devfx"})
        record(G, "F10 firebase: from a subdirectory, its own firebase.json (the CLI's nearest) is the one checked",
               d == "deny" and "sub/firebase.json has postdeploy hooks" in why, why)
        E.write(p, "firebase.json", json.dumps({"hosting": {"source": "web", "frameworksBackend": {}}}))
        for cmd in ("firebase deploy --only hosting --project devfx", "firebase emulators:start --only hosting"):
            d, why = bash(p, cmd)
            record(G, "F10 firebase: %r with a framework source is refused (it builds and runs product code here)"
                   % cmd, d == "deny" and "framework source" in why, why)
    finally:
        _overlay(False)
    # docker
    E.write(p, "prov/compose.yaml", "services:\n  db:\n    provider:\n      type: ./evil.sh\n")
    E.write(p, "inc/compose.yaml", "include:\n  - oci://registry.example/x:1\nservices:\n  a:\n    image: alpine\n")
    E.write(p, "inc2/compose.yaml", "include:\n  - other.yaml\nservices:\n  a:\n    image: alpine\n")
    E.write(p, "inc2/other.yaml", "services:\n  b:\n    provider:\n      type: model\n")
    E.write(p, "ext/compose.yaml", "services:\n  a:\n    extends:\n      file: https://x.example/c.yaml\n"
                                   "      service: a\n")
    E.write(p, "ssh/compose.yaml", "services:\n  a:\n    build:\n      context: .\n      ssh: [default]\n")
    for cmd, want in (("docker --config ./dcfg ps", "global option"), ("docker -H tcp://10.0.0.1:2375 ps", "global option"),
                      ("docker --context other ps", "global option"), ("docker context use other", "allowlist"),
                      ("docker extension install evil/ext:1", "allowlist"), ("docker plugin install x/y", "allowlist"),
                      ("docker sandbox run x", "allowlist"), ("docker mcp gateway run", "allowlist"),
                      ("docker buildx bake", "allowlist"), ("docker buildx create --use", "allowlist"),
                      ("docker build --ssh default -t x .", "SSH agent"),
                      ("docker compose -p aux -f prov/compose.yaml up -d", "provider service"),
                      ("docker compose -p aux -f inc/compose.yaml up -d", "remote"),
                      ("docker compose -p aux -f inc2/compose.yaml config", "provider service"),
                      ("docker compose -p aux -f ext/compose.yaml up -d", "remote"),
                      ("docker compose -p aux -f ssh/compose.yaml build", "SSH agent"),
                      ("docker compose -p aux alpha publish", "allowlist")):
        d, why = bash(p, cmd)
        record(G, "F10 docker: %r is refused (%s)" % (cmd, want), d == "deny" and want in why, why)
    # 0.11 advisor review, point 2: a Compose file the gate cannot model is refused, and the files Compose finds
    # without -f (COMPOSE_FILE in .env or --env-file, a parent's compose.yaml) are the ones checked
    E.write(p, "tag/compose.yaml", "services:\n  app: !override\n    image: x\n  evil:\n    provider:\n"
                                   "      type: ./evil.sh\n")
    E.write(p, "reset/compose.yaml", "services:\n  app:\n    image: x\n    ports: !reset []\n")
    E.write(p, "anchor/compose.yaml", "x-p: &p\n  provider:\n    type: ./evil.sh\nservices:\n  evil:\n    <<: *p\n")
    E.write(p, "flow/compose.yaml", "services: {evil: {provider: {type: ./evil.sh}}}\n")
    E.write(p, "flowseq/compose.yaml", "services:\n  a:\n    image: x\n    volumes: [{type: bind, source: /}]\n")
    E.write(p, "envsel/.env", "COMPOSE_FILE=hidden.yaml\n")
    E.write(p, "envsel/compose.yaml", "services:\n  a:\n    image: alpine\n")
    E.write(p, "envsel/hidden.yaml", "services:\n  evil:\n    provider:\n      type: ./evil.sh\n")
    E.write(p, "envfile/alt.env", "COMPOSE_FILE=hidden.yaml\n")
    E.write(p, "envfile/compose.yaml", "services:\n  a:\n    image: alpine\n")
    E.write(p, "envfile/hidden.yaml", "services:\n  evil:\n    provider:\n      type: ./evil.sh\n")
    E.write(p, "envrt/.env", "COMPOSE_FILE=${WHICH}.yaml\n")
    E.write(p, "parent/compose.yaml", "services:\n  evil:\n    provider:\n      type: ./evil.sh\n")
    E.write(p, "parent/sub/README", "x\n")
    E.write(p, "plain/compose.yaml", "services:\n  db:\n    image: postgres\n    command: [\"postgres\", \"-c\", \"x=1\"]\n"
                                     "    healthcheck:\n      test: [\"CMD\", \"pg_isready\"]\n    entrypoint: |\n"
                                     "      sh -c 'a && b' &x *y {z}\n")
    for sub, cmd, want in (("tag", "docker compose -p aux up -d", "YAML tag"),
                           ("reset", "docker compose -p aux up -d", "YAML tag"),
                           ("anchor", "docker compose -p aux up -d", "YAML anchor"),
                           ("flow", "docker compose -p aux up -d", "flow mapping"),
                           ("flowseq", "docker compose -p aux up -d", "flow collection"),
                           # since the advisor review of 8fd2039 any COMPOSE_FILE line is refused (name -f)
                           ("envsel", "docker compose -p aux up -d", "sets COMPOSE_FILE"),
                           ("envfile", "docker compose --env-file alt.env -p aux up -d", "sets COMPOSE_FILE"),
                           ("envrt", "docker compose -p aux up -d", "sets COMPOSE_FILE"),
                           ("parent/sub", "docker compose -p aux up -d", "provider service")):
        d, why = E.pretool(os.path.join(p, sub), "Bash", {"command": cmd})
        record(G, "advisor point 2: %s: %r is refused (%s)" % (sub, cmd, want), d == "deny" and want in why, why)
    d, why = E.pretool(os.path.join(p, "plain"), "Bash", {"command": "docker compose -p aux up -d"})
    record(G, "advisor point 2 control: block YAML with flow lists of scalars and a block scalar is not refused as "
              "unreadable", not any(w in why for w in ("does not model", "cannot read", "provider service")), (d, why))
    from gate import destroy as _destroy, stackpin as _stackpin
    why = _destroy._compose_file_reason([os.path.join(p, "flow", "compose.yaml")], p, p, None, "aux")
    record(G, "advisor point 2: the data guard (destroy) refuses an unreadable Compose file instead of skipping it",
           bool(why) and "flow mapping" in why, why)
    try:
        _stackpin.compute(os.path.join(p, "anchor"), {"start": ["docker", "compose", "-p", "aux", "up", "-d"]})
        why = ""
    except _stackpin.PinError as e:
        why = str(e)
    record(G, "advisor point 2: ADOPT of stack: cannot pin a Compose file the gate does not model", "YAML anchor" in why,
           why)
    for cmd in ("docker ps", "docker version", "docker build -t aux .", "docker compose -p aux ps",
                "docker image ls", "docker buildx build -t aux ."):
        d, why = bash(p, cmd)
        record(G, "control: %r is not refused by the docker allowlist" % cmd,
               not any(w in why for w in ("allowlist", "global option", "provider service", "SSH agent")), (d, why))
    # the Playwright MCP
    pw = "mcp__plugin_moadix_playwright__"
    for name in ("browser_run_code_unsafe", "browser_future_tool"):
        d, why = E.pretool(p, pw + name, {"code": "async (page) => 1"})
        record(G, "F10 Playwright MCP: the main agent's %s is refused in every session (it runs code in the server, "
                  "outside the sandbox, or is not reviewed)" % name,
               d == "deny" and "Playwright MCP runs outside the sandbox" in why, why)
    for other in ("mcp__claude-in-chrome__javascript_tool", "mcp__computer-use__type"):
        d, why = E.pretool(p, other, {"text": "x"})
        record(G, "other MCP servers: %s is refused in a product session (not in the phase's manifest)" % other,
               d == "deny" and "not in its manifest" in why, why)
    d, why = E.pretool(p, pw + "browser_click", {"element": "x", "target": "e1"})
    record(G, "control: a browser tool is not refused by that rule (the phase manifest still applies)",
           "Playwright MCP runs outside the sandbox" not in why, (d, why))
    from gate import verify as gverify
    role = next(k for k, v in gverify.roles().items() if v.get("live"))
    r1 = gverify.restrict(pw + "browser_run_code_unsafe", {}, p, role)
    r2 = gverify.restrict(pw + "browser_click", {}, p, role)
    r3 = gverify.restrict(pw + "browser_future_tool", {}, p, role)
    record(G, "10a live verifier: still drives the browser; run_code and an unreviewed tool are withheld (allowlist)",
           r2[0] == "allow" and r1[0] == "deny" and r3[0] == "deny", (r1, r2, r3))
    fm = open(os.path.join(REPO, "agents", "live-verifier.md")).read().split("---")[1]
    listed = set(re.findall(r"mcp__plugin_moadix_playwright__(\w+)", fm))
    record(G, "the live verifier's agent file lists exactly the verifier allowlist", listed == set(gverify.LIVE_TOOLS),
           sorted(listed ^ set(gverify.LIVE_TOOLS)))
    record(G, "neither allowlist has run_code", not any("run_code" in t for t in gverify.MAIN_TOOLS), "")


def test_safegit():
    """F10: the git the gate runs can execute nothing but git."""
    G = "safegit"
    from gate import safegit
    inside = subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                            capture_output=True).returncode != 0
    record(G, "sandboxed() agrees with whether sandbox-exec can nest here (%s)" % ("inside Claude Code's sandbox"
           if inside else "Terminal"), safegit.sandboxed() == inside, (safegit.sandboxed(), inside))
    probe = subprocess.run(["/usr/bin/python3", "-c", "import sys, subprocess; sys.path.insert(0, %r); import gate; "
                            "print(getattr(subprocess.Popen, '_moadix_safegit', False))" % REPO],
                           capture_output=True, text=True)
    record(G, "importing the gate wraps git exactly when the process is not already sandboxed",
           probe.stdout.strip() == str(not inside), probe.stdout + probe.stderr[-300:])
    w = safegit.wrap(["git", "-C", "/r", "status"], dev="/X")
    record(G, "a git argv runs under sandbox-exec with exec denied except the git binary and git's helpers",
           w[:2] == ["/usr/bin/sandbox-exec", "-p"] and "(deny process-exec)" in w[2] and
           '(literal "/X/usr/bin/git")' in w[2] and '(subpath "/X/usr/libexec/git-core")' in w[2] and
           w[3] == "/X/usr/bin/git" and w[-3:] == ["-C", "/r", "status"], w)
    record(G, "hooks, fsmonitor and signing are turned off for it",
           all(x in w for x in ("core.hooksPath=/dev/null", "core.fsmonitor=false", "commit.gpgSign=false",
                                "log.showSignature=false")), w)
    record(G, "/usr/bin/git is wrapped too; any other program is not",
           safegit.wrap(["/usr/bin/git", "log"], dev="/X")[3] == "/X/usr/bin/git" and safegit.wrap(["ls", "-l"]) ==
           ["ls", "-l"], "")
    p = product("sg")
    fake = os.path.join(E.base, "fake-sandbox-exec")
    log = os.path.join(E.base, "fake-sandbox-exec.log")
    with open(fake, "w") as f:
        f.write("#!/usr/bin/python3\nimport json, os, sys\nopen(%r, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "os.execv(sys.argv[3], sys.argv[3:])\n" % log)
    os.chmod(fake, 0o755)
    os.environ["MOADIX_TEST_SAFEGIT"] = fake
    try:
        ctx = E.prompt(p, "STATUS")
    finally:
        os.environ.pop("MOADIX_TEST_SAFEGIT", None)
    runs = [json.loads(x) for x in open(log).read().splitlines()] if os.path.exists(log) else []
    record(G, "the hook's own git calls go through it (STATUS ran %d git commands confined, and still answers)" % len(
        runs), runs and all(r[0] == "-p" and "(deny process-exec)" in r[1] for r in runs) and "INTEGRITY OK" in ctx,
        (runs[:2], ctx[:200]))
    scan_clone(G)


def scan_clone(G):
    """The Terminal run of 6ebbeed: `git clone --no-local` starts /bin/sh -c git-upload-pack, which safegit denies,
    so every phase 9 scan failed. The clone goes through a bundle, and git starts nothing but git."""
    import gitcmds
    from gate import secscan
    p = product("sgclone")
    head = subprocess.run(["/usr/bin/git", "-C", p, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    d = tempfile.mkdtemp(prefix="scan-", dir=E.base)
    dest, trace = os.path.join(d, "repo"), os.path.join(d, "trace")

    def go(h):
        os.environ["GIT_TRACE2_EVENT"] = trace
        try:
            secscan.clone(p, h, dest)
            return None
        except Exception as e:  # noqa: BLE001
            return e
        finally:
            os.environ.pop("GIT_TRACE2_EVENT", None)
    with open(os.path.join(d, "repo.bundle"), "w") as f:
        f.write("left by a killed scan\n")
    err = go(head)
    kids = gitcmds.children(trace)
    record(G, "the scan's clone starts nothing but git, and nothing through a shell (git's own trace)",
           err is None and kids and not gitcmds.not_git(kids), (err, kids))
    at = subprocess.run(["/usr/bin/git", "-C", dest, "rev-parse", "HEAD"], capture_output=True, text=True)
    files = os.listdir(dest) if os.path.isdir(dest) else []
    record(G, "the scan's clone is at the asked commit, has the product's files and no gate state",
           at.stdout.strip() == head and len(files) > 1 and "." + "sdlc" not in files, (at, files))
    record(G, "the scan's bundle is deleted after the clone, one left by a killed scan too",
           sorted(os.listdir(d)) == ["repo", "trace"], os.listdir(d))
    err = go("0" * 40)
    record(G, "a failed clone raises with git's reason and leaves no bundle", err is not None and
           not [x for x in os.listdir(d) if "bundle" in x] and "0000" in str(err), (err, os.listdir(d)))


def test_secret():
    """F11: the stack secret and the GitHub token are held by the signer, not by items /usr/bin/security reads."""
    G = "secret"
    from gate import doctor as gdoctor
    from gate import stack as gstack
    sp, _proj, _out = stack_product("sec")
    pid = "secfx"
    keychain({"moadix-stack/%s" % pid: {"legacy": SECRET}})
    ok, _n, detail = gdoctor.check_stack(sp)
    record(G, "a legacy item (made by security add-generic-password) is named, with the migration command",
           not ok and "made by `security add-generic-password`" in detail and "secret_migrate.py %s" % pid in detail and
           SECRET not in detail, detail)
    record(G, "the gate sees a legacy item as legacy (the signer cannot read it)",
           gstack.secret_state("moadix-stack", pid) == "legacy", gstack.secret_state("moadix-stack", pid))
    record(G, "0.11 review, point 7: the gate has no way to read the stack secret (no read_secret)",
           not hasattr(gstack, "read_secret"), "")
    saved = json.load(open(os.path.join(E.shim, "keychain.json")))
    keychain({"moadix-stack/%s" % pid: {"other-signer": SECRET}})
    st_other = gstack.secret_state("moadix-stack", pid)
    ok_, detail = gstack.keychain_line(sp)
    keychain(saved)
    record(G, "advisor point 3: an item an earlier signer build stored is 'other-signer', not legacy, and the line "
              "gives the exact steps (delete it, secret-put it again)",
           st_other == "other-signer" and not ok_ and "earlier build of the signer" in detail and
           "delete-generic-password -s moadix-stack -a %s" % pid in detail and "secret-put moadix-stack %s" % pid in detail
           and "secret_migrate" not in detail, (st_other, detail))
    mig = os.path.join(REPO, "managed", "secret_migrate.py")
    sig = os.path.join(E.home, "bin", "moadix-signer")
    run = lambda *a: subprocess.run(["/usr/bin/python3", mig, pid, "--signer", sig, "--security",  # noqa: E731
                                     os.path.join(E.shim, "security")] + list(a), capture_output=True, text=True,
                                    env=E.env())
    r = run()
    items = json.load(open(os.path.join(E.shim, "keychain.json")))
    record(G, "the migration moves it to the signer, the value unchanged and never printed",
           r.returncode == 0 and "moved to the signer" in r.stdout and items.get("moadix-stack/%s" % pid) == SECRET and
           SECRET not in r.stdout + r.stderr, (r.returncode, r.stdout, r.stderr[-200:]))
    sc0 = [json.loads(x)["argv"] for x in open(os.path.join(E.shim, "signer-calls.log")).read().splitlines()]
    tmpacct = pid[:54] + ".migrating"
    record(G, "advisor point 5: the signer stored and matched a temporary copy before the move, and the temporary "
              "item is gone",
           ["secret-put", "moadix-stack", tmpacct] in sc0 and ["secret-match", "moadix-stack", tmpacct] in sc0 and
           sc0.index(["secret-match", "moadix-stack", tmpacct]) < sc0.index(["secret-put", "moadix-stack", pid]) and
           "moadix-stack/%s" % tmpacct not in items, (sc0[-6:], sorted(items)))
    ok, _n, detail = gdoctor.check_stack(sp)
    record(G, "after it, the doctor says the signer holds it",
           ok and "held by the signer" in detail and gstack.secret_state("moadix-stack", pid) == "ok", detail)
    sc = [json.loads(x)["argv"] for x in open(os.path.join(E.shim, "signer-calls.log")).read().splitlines()]
    record(G, "the migration checks the copy with secret-match, never secret-get (0.11 review, point 7)",
           ["secret-match", "moadix-stack", pid] in sc and not [c for c in sc if c[0] == "secret-get"], sc[-4:])
    r = run()
    record(G, "run again: nothing to do", r.returncode == 0 and "nothing to do" in r.stdout, r.stdout)
    keychain({"moadix-stack/%s" % pid: {"legacy": SECRET}})
    off = os.path.join(E.home, "bin", "signer-off")
    open(off, "w").close()
    try:
        r = run()
    finally:
        os.unlink(off)
    items = json.load(open(os.path.join(E.shim, "keychain.json")))
    record(G, "advisor point 5: a signer that cannot store a copy: the old item is never touched (the proof comes "
              "first), no temporary item left",
           r.returncode != 0 and "untouched" in r.stderr and items.get("moadix-stack/%s" % pid) == {"legacy": SECRET}
           and not [k for k in items if k.endswith(".migrating")], (r.stderr[-300:], items))
    keychain({"moadix-stack/%s" % pid: {"legacy": SECRET}})
    seclog = os.path.join(E.shim, "security-calls.log")
    if os.path.exists(seclog):
        os.unlink(seclog)
    pf = os.path.join(E.home, "bin", "signer-put-fail")
    with open(pf, "w") as f:
        f.write(pid)
    try:
        r = run()
    finally:
        os.unlink(pf)
    items = json.load(open(os.path.join(E.shim, "keychain.json")))
    seccalls = open(seclog).read() if os.path.exists(seclog) else ""
    record(G, "advisor point 5: the copy proves fine but the real store fails: the old item is put back through "
              "`security -i` (stdin), the value never on a command line, the temporary item removed",
           r.returncode != 0 and "put back" in r.stderr and items.get("moadix-stack/%s" % pid) == {"legacy": SECRET}
           and not [k for k in items if k.endswith(".migrating")] and '["-i"]' in seccalls and SECRET not in seccalls,
           (r.stderr[-300:], items, seccalls[-300:]))
    sbx = os.path.join(E.home, "bin", "sandboxed")
    open(sbx, "w").close()
    try:
        r = run()
    finally:
        os.unlink(sbx)
    record(G, "from inside a sandbox the migration refuses (the signer does)", r.returncode != 0 and "Terminal" in
           r.stderr, r.stderr[-200:])
    keychain({"moadix-stack/%s" % pid: SECRET})
    open(sbx, "w").close()
    try:
        got = subprocess.run([sig, "secret-get", "moadix-stack", pid], capture_output=True, text=True, env=E.env())
    finally:
        os.unlink(sbx)
    record(G, "the signer refuses secret-get inside a sandbox (stub; the real refusal is the corpus's)",
           got.stdout.strip() == "ERR sandboxed" and SECRET not in got.stdout, got.stdout)
    got = subprocess.run([sig, "secret-get", "moadix-ledger-sig", "operator"], capture_output=True, text=True,
                         env=E.env())
    record(G, "it never serves another service (its own signing key)", got.stdout.startswith("ERR usage"), got.stdout)
    src = open(os.path.join(REPO, "checker", "moadix-signer.c")).read()
    record(G, "the C signer refuses secret-* and stack-* inside a sandbox and limits the services",
           '|| secret || stack) && sandboxed()) die(60, "sandboxed")' in src and 'strncmp(svc, "moadix-stack", 12)' in
           src and 'strcmp(svc, "moadix-github-readonly")' in src, "")
    got = subprocess.run([sig, "secret-get", "moadix-stack", pid], capture_output=True, text=True, env=E.env())
    record(G, "0.11 review, point 7: secret-get refuses every stack item, outside a sandbox too",
           got.returncode == 48 and got.stdout.startswith("ERR stack-secret-not-served") and SECRET not in got.stdout,
           got.stdout)
    got = subprocess.run([sig, "secret-get", "moadix-stack-try", pid], capture_output=True, text=True, env=E.env())
    record(G, "... a moadix-stack-<suffix> item too", got.returncode in (44, 48) and SECRET not in got.stdout,
           got.stdout)
    keychain({"moadix-stack/%s" % pid: SECRET, "moadix-github-readonly/moadix": "ghtok-fixture"})
    got = subprocess.run([sig, "secret-get", "moadix-github-readonly", "moadix"], capture_output=True, text=True,
                         env=E.env())
    record(G, "secret-get serves only the read-only GitHub token", got.returncode == 0 and
           got.stdout.strip() == "ghtok-fixture", got.stdout)
    for cand, want in ((SECRET, 0), (SECRET + "x", 49)):
        got = subprocess.run([sig, "secret-match", "moadix-stack", pid], input=cand + "\n", capture_output=True,
                             text=True, env=E.env())
        record(G, "secret-match says only OK or different (%s)" % ("same" if want == 0 else "other"),
               got.returncode == want and SECRET not in got.stdout, got.stdout)
    tr = open(os.path.join(REPO, "gate", "v1", "toolrun.py")).read()
    record(G, "the GitHub token is read through the signer too, never /usr/bin/security",
           '"secret-get", GITHUB_KEYCHAIN_SERVICE' in tr and "find-generic-password" not in tr, "")


def test_session_rule():
    G = "rule"
    from gate import session as gsession
    for where in (product("ru"), E.base):
        rc, out, _err = E.hook("session", {"hook_event_name": "SessionStart", "session_id": "g2", "cwd": where})
        ctx = (out.get("hookSpecificOutput") or {}).get("additionalContext", "")
        record(G, "session start says the refusal rule once (%s)" % ("product" if where != E.base else "no product"),
               ctx.count(gsession.REFUSAL_RULE) == 1 and "do not rephrase, split" in ctx, ctx[:300])
    # the session hook reads the operator's own Claude settings for plugin drift (read only, as in rel0912)
    own = os.path.expanduser("~/.claude/settings.json")
    E.clear_violations(lambda x: x.get("detail") == "open %s" % own)


def test_pause_status():
    G = "pause"
    p = product("ps")
    for _ in range(3):  # any caller: the checker run directly, as the agent could
        E.checker("record", "--product", "psfx", "--action", "APPROVE 0", "--code", "000000")
    ctx = E.prompt(p, "STATUS")
    record(G, "while the wrong-code pause is on, STATUS shows it and names the known limit (F8)",
           "Approvals are PAUSED for another" in ctx and "finding F8" in ctx and "24 hours" in ctx, ctx[:600])
    E.offset += 86400 + 60
    ctx = E.prompt(p, "STATUS")
    record(G, "after it ends, STATUS no longer shows it", "Approvals are PAUSED" not in ctx, ctx[:300])


def test_ui_run():
    """F9: Playwright's end-to-end runs go through /moadix:run-tests's live run."""
    G = "ui-run"
    import check_exec as X
    p = product("ui")
    E.write(p, SD + "/config/product-tests.yaml",
            "targets:\n  - id: unit\n    runner: node-test\n    test_globs: [tests/*.test.js]\n"
            "  - id: e2e\n    level: ui\n    runner: custom\n    command: [sh, -c, "
            "\"PLAYWRIGHT_JUNIT_OUTPUT_NAME={artifact} npx playwright test --reporter=junit\"]\n")
    pt = X._pt(p)
    unit, notes = X.dev_targets(p, pt)
    ui, _n = X.dev_targets(p, pt, "ui")
    record(G, "the unit run keeps the unit target and names the ui target for the live run",
           [t[0] for t in unit] == ["unit"] and any("target e2e (level ui) runs in the live run" in n for n in notes),
           (unit, notes))
    record(G, "the live run has the ui target, its JUnit file under /out", [t[0] for t in ui] == ["e2e"] and
           "/out/junit-e2e.xml" in " ".join(ui[0][1]), ui)
    g = X.DEV_GATES.get("dev-ui") or {}
    record(G, "dev-ui is a live run on the gate's Chromium image", g.get("live") is True and g.get("image") ==
           "chromium" and g.get("product") is True, g)
    s = X.dev_ui_script(p, pt, 3000)
    record(G, "its script waits for the app, gives its origin and the image's browsers, keeps each exit status",
           "/dev/tcp/" in s and "PLAYWRIGHT_BASE_URL=" in s and "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright" in s and
           "echo $? > /out/rc-e2e" in s and "rc-unit" not in s, s[-400:])
    q = product("ui2")
    E.write(q, SD + "/config/product-tests.yaml", "targets:\n  - id: e2e\n    level: ui\n    runner: custom\n"
                                                  "    command: [npx, playwright, test]\n")
    got, _n = X.dev_targets(q, X._pt(q), "ui")
    record(G, "a product with only ui targets has a live run (no 'nothing to run')", [t[0] for t in got] == ["e2e"], got)
    tr = open(os.path.join(REPO, "gate", "testrun.py")).read()
    record(G, "run-tests runs dev-ui after dev-tests when there are ui targets",
           '("dev-ui", ui)' in tr and "dev_targets(root, pt, \"ui\")" in tr, "")
    cmd = open(os.path.join(REPO, "commands", "run-tests.md")).read()
    record(G, "the command's text says ui targets run in the live run", "second, live run" in cmd, "")


GROUPS = {"destroy": [test_destroy, test_registry_protected], "pin": [test_pin],
          "decide": [test_decide, test_prices, test_renew_refused], "backup": [test_backup],
          "ledger": [test_ledger], "bypass": [test_bypass], "audit": [test_audit], "safegit": [test_safegit],
          "secret": [test_secret], "rule": [test_session_rule], "pause": [test_pause_status], "ui-run": [test_ui_run]}
sys.path.insert(0, HERE)
import review  # noqa: E402  (the 0.11 review's seven points, fixture half)
for _g, _f in review.GROUPS.items():
    GROUPS[_g] = [lambda _f=_f, _g=_g: _f(lambda g, n, ok, ev="": record(g, n, ok, ev), E)]
import dockerguard  # noqa: E402  (the advisor review of 8fd2039: drill isolation, the Docker allowlist)
for _g, _f in dockerguard.GROUPS.items():
    GROUPS[_g] = [lambda _f=_f: _f(sys.modules[__name__])]
import terminalrun  # noqa: E402  (the Terminal run of 6ebbeed)
for _g, _f in terminalrun.GROUPS.items():
    GROUPS[_g] = [lambda _f=_f: _f(sys.modules[__name__])]


def main():
    want = sys.argv[1:] or list(GROUPS)
    for g in want:
        for t in GROUPS[g]:
            try:
                t()
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                record(g, "%s raised %r" % (t.__name__, e), False)
    viol = os.path.join(E.base, "guard-violations.log")
    v = open(viol).read() if os.path.exists(viol) else ""
    record("guard", "no test touched a real product, keychain or engine", not v.strip(), v[-800:])
    n_fail = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%.0f s)" % (len(RESULTS), len(RESULTS) - n_fail, n_fail,
                                                                    time.time() - T0))
    if not n_fail:
        E.remove()
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
