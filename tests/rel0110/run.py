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
    record(G, "fixture: stack: adopted for shop", "recorded" in out.lower() or "adopted" in out.lower(), out)
    q, Q, out2 = stack_product("books")
    record(G, "fixture: stack: adopted for books", "recorded" in out2.lower() or "adopted" in out2.lower(), out2)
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
                "docker compose up -d"):
        d, why = bash(r, cmd)
        record(G, "still allowed in a product without a stack: %s" % cmd, d != "deny", why)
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


GROUPS = {"destroy": [test_destroy, test_registry_protected]}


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
