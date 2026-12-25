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
import shutil
import subprocess
import sys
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
               d == "deny" and rel in why and "ADOPT" in why, why or doc)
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
    record(G, "D-32: strict's price names phase 3 reopened, the held phases, and phase 0 as a mandatory gate (2 codes)",
           "reopens phase 3" in sect and "holds" in sect and "mandatory gate(s) 0" in sect and "2 code(s)" in sect,
           sect[:1500])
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


GROUPS = {"destroy": [test_destroy, test_registry_protected], "pin": [test_pin],
          "decide": [test_decide, test_prices, test_renew_refused]}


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
    print("\nrel0110: %d checks, %d failed, %.0f s" % (len(RESULTS), n_fail, time.time() - T0))
    if not n_fail:
        E.remove()
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
