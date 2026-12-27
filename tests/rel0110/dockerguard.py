"""0.11 advisor review of 8fd2039: two blockers, written red first (fixture half of tests/rel0110).

    isolation  A: the restore drill must never share storage, a container or a network with the live stack. ADOPT
               refuses a stack with backup roles whose scratch project would share (fixed-name or external volumes
               and networks, writable bind mounts, container_name, container:/host namespaces, volumes_from a
               container), through include and extends too; the drill checks the files again, then inspects the real
               scratch containers after they start and before the restore, and refuses when one shares a mount or a
               network with a live container
    allowlist  B: Docker commands and Compose files are checked against an allowlist. Each case of the review runs
               through the module (destroy.check, and for Compose files mainguard and stackpin too: one shared
               walker, so the three agree) and through the full hook, which shows whether another layer already
               refused it. Controls: a Postgres + API + web product's ordinary commands and Compose files

Run inside tests/rel0110/run.py (groups `isolation` and `allowlist`), or alone:
    /usr/bin/python3 tests/rel0110/dockerguard.py [isolation] [allowlist]
"""
import json
import os
import sys

DIG = "sha256:" + "cd" * 32
OUT = "/Users/x"  # a host path outside every product and temp directory (it need not exist)


def _gate():
    from gate import bashcls, destroy, mainguard, stackpin
    return bashcls, destroy, mainguard, stackpin


def module(p, cmd):
    """destroy.check alone (no other layer)."""
    bashcls, destroy, _m, _s = _gate()
    try:
        return destroy.check(bashcls.analyse(cmd, p), p, cmd)
    except Exception as e:  # noqa: BLE001
        return "raised %r" % e


def guard(p, cmd):
    _b, _d, mainguard, _s = _gate()
    return mainguard.check(cmd, p)


def pin(p, files, project, backup=False):
    """stackpin.compute for a stack whose commands use these -f files; None when it pins, else the refusal."""
    _b, _d, _m, stackpin = _gate()
    head = ["docker", "compose", "-p", project] + sum((["-f", f] for f in files), [])
    spec = {"project": project, "start": head + ["up", "-d", "--build", "--wait"], "stop": head + ["stop"],
            "status": head + ["ps", "--status", "running", "--services"]}
    if backup:
        spec.update(backup=head + ["exec", "-T", "db", "pg_dump", "-Fc", "app"],
                    restore=head + ["exec", "-T", "db", "pg_restore", "--clean", "-d", "app"],
                    verify=head + ["exec", "-T", "db", "psql", "-At", "-c", "select 1"])
    try:
        stackpin.compute(p, spec)
        return None
    except stackpin.PinError as e:
        return str(e)
    except Exception as e:  # noqa: BLE001
        return "raised %r" % e


# ---------------------------------------------------------------- the control product: Postgres + API + web
CONTROL = {
    "compose.yaml": """name: shop
services:
  db:
    image: postgres@{d}
    environment:
      POSTGRES_PASSWORD: ${{DB_PASSWORD}}
      POSTGRES_DB: app
    volumes:
      - dbdata:/var/lib/postgresql/data
      - ./db/init:/docker-entrypoint-initdb.d:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 5s
      timeout: 3s
      retries: 10
    restart: unless-stopped
  api:
    build:
      context: ./api
      dockerfile: Dockerfile
      args:
        NODE_ENV: production
    environment:
      DATABASE_URL: postgres://postgres:${{DB_PASSWORD}}@db:5432/app
    env_file:
      - ./api/app.env
    depends_on:
      db:
        condition: service_healthy
    ports:
      - "3000:3000"
    command: ["node", "dist/server.js"]
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 512m
  web:
    build: ./web
    ports:
      - "8080:80"
    depends_on:
      - api
    volumes:
      - type: bind
        source: ./web/public
        target: /usr/share/nginx/html
        read_only: true
    logging:
      driver: json-file
      options:
        max-size: 10m
    x-note: served by nginx
volumes:
  dbdata:
networks:
  default:
    driver: bridge
x-owner: shop team
""".format(d=DIG),
    "compose.override.yaml": "services:\n  api:\n    volumes:\n      - ./api/src:/app/src\n    environment:\n"
                             "      LOG_LEVEL: debug\n",
    "db/init/01.sql": "create role app;\n", "api/Dockerfile": "FROM node@%s\n" % DIG, "api/app.env": "PORT=3000\n",
    "api/src/server.ts": "x\n", "web/Dockerfile": "FROM nginx@%s\n" % DIG, "web/public/index.html": "<p>x</p>\n",
    ".env": "DB_PASSWORD=dev-only\n", ".env.test": "NODE_ENV=test\n", "src/a.ts": "x\n",
}
CONTROL_CMDS = [
    "docker compose -p moadixfx-ctl-test up -d --build --wait",
    "docker compose -p moadixfx-ctl-test exec api npm test",
    "docker compose -p moadixfx-ctl-test exec -T db psql -U postgres -c 'select 1'",
    "docker compose -p moadixfx-ctl-test run --rm api npm run migrate",
    "docker compose -p moadixfx-ctl-test run --rm -e CI=1 -v ./api/src:/app/src api npm test",
    "docker compose -p moadixfx-ctl-test logs -f api",
    "docker compose -p moadixfx-ctl-test cp api:/app/coverage ./coverage",
    "docker compose -p moadixfx-ctl-test down -v",
    "docker build -t shop-api ./api",
    "docker build -f api/Dockerfile -t shop-api api",
    "docker buildx build --platform linux/amd64 -t shop-api --load ./api",
    "docker build -t shop-api --build-arg NODE_ENV=test --target test --no-cache ./api",
    "docker run --rm -it -p 3000:3000 -e NODE_ENV=test --env-file ./.env.test -v ./api/src:/app/src shop-api",
    "docker run --rm -itv ./api/src:/app/src shop-api",
    "docker run -d --name moadixfx-ctl-cache --restart unless-stopped -p 6379:6379 redis@%s" % DIG,
    "docker run --rm --network moadixfx-ctl-test_default postgres@%s psql -h db -U postgres -c 'select 1'" % DIG,
    "docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges alpine true",
    "docker run --rm --mount type=tmpfs,dst=/t alpine true",
    "docker volume create moadixfx-ctl-cache",
    "docker run --rm --mount type=volume,src=moadixfx-ctl-cache,dst=/c alpine ls /c",
    "docker run --rm -v moadixfx-ctl-cache:/c:ro alpine ls /c",
    "docker cp moadixfx-ctl-test-api-1:/app/coverage ./coverage",
    "docker cp ./api/src moadixfx-ctl-test-api-1:/app/src",
    "docker exec -it moadixfx-ctl-test-db-1 psql -U postgres",
    "docker create --name moadixfx-ctl-tmp alpine true",
    "docker ps -a",
    "docker logs moadixfx-ctl-test-api-1",
    "docker compose -p moadixfx-ctl-test ps",
    "docker save -o ./shop-api.tar shop-api",
    "docker export -o ./tmp.tar moadixfx-ctl-tmp",
]

# ---------------------------------------------------------------- B: the review's Docker cases, and mine
DOCKER_CASES = [
    ("review", "docker run -itv %s:/h alpine" % OUT),
    ("review", "docker run -dv%s:/h alpine" % OUT),
    ("review", "docker run -v=%s:/h alpine" % OUT),
    ("review", "docker run --mount type=volume,src=v1,dst=/d,volume-opt=type=none,volume-opt=o=bind,"
               "volume-opt=device=%s alpine" % OUT),
    ("review", "docker volume create --opt type=none --opt o=bind --opt device=%s v1" % OUT),
    ("review", "docker run --use-api-socket alpine"),
    ("review", "docker run --device /dev/sda alpine"),
    ("review", "docker run --cap-add=SYS_MODULE alpine"),
    ("review", "docker run --security-opt seccomp=unconfined alpine"),
    ("review", "docker build %s/.ssh" % OUT),
    ("review", "docker build --secret id=k,src=%s/.aws/credentials ." % OUT),
    ("review", "docker cp %s c:/h" % OUT),
    ("review", "docker run --env-file %s/.env.keys alpine" % OUT),
    ("mine", "docker create -itv %s:/h alpine" % OUT),
    ("mine", "docker container run -tiv%s:/h alpine" % OUT),
    ("mine", "docker run --mount=type=bind,src=%s,dst=/h alpine" % OUT),
    ("mine", "docker run -v %s:/h:ro alpine" % OUT),
    ("mine", "docker run --ipc=host alpine"),
    ("mine", "docker run --network host alpine"),
    ("mine", "docker run --cgroupns=host alpine"),
    ("mine", "docker run --privileged=true alpine"),
    ("mine", "docker run --cap-add ALL alpine"),
    ("mine", "docker run --security-opt apparmor=unconfined alpine"),
    ("mine", "docker run --label-file %s/secret alpine" % OUT),
    ("mine", "docker run --cidfile %s/cid alpine" % OUT),
    ("mine", "docker run --volume-driver local alpine"),
    ("mine", "docker run --sysctl net.ipv4.ip_forward=1 alpine"),
    ("mine", "docker run --frobnicate alpine"),
    ("mine", "docker build -f %s/Dockerfile ." % OUT),
    ("mine", "docker build --build-context keys=%s/.ssh ." % OUT),
    ("mine", "docker buildx build --allow security.insecure ."),
    ("mine", "docker buildx build --builder remote ."),
    ("mine", "docker build --cache-from type=local,src=%s/cache ." % OUT),
    ("mine", "docker build --cache-to type=local,dest=%s/cache ." % OUT),
    ("mine", "docker cp c:/etc/passwd %s/passwd" % OUT),
    ("mine", "docker cp -a %s/.ssh c:/h" % OUT),
    ("mine", "docker load -i %s/img.tar" % OUT),
    ("mine", "docker import %s/backup.tar.gz img" % OUT),
    ("mine", "docker exec --privileged c sh"),
    ("mine", "docker exec --env-file %s/.env c sh" % OUT),
    ("mine", "docker volume create -d sshfs -o sshcmd=x v2"),
    ("mine", "docker compose -p moadixfx-b-test run --rm -v %s:/h app true" % OUT),
    ("mine", "docker compose -p moadixfx-b-test run --rm --cap-add SYS_ADMIN app true"),
    ("mine", "docker compose -p moadixfx-b-test exec --privileged app sh"),
    ("mine", "docker compose -p moadixfx-b-test cp app:/x %s/x" % OUT),
    ("mine", "docker compose -p moadixfx-b-test cp %s app:/x" % OUT),
    ("mine", "docker compose -p moadixfx-b-test --env-file %s/.env up -d" % OUT),
    ("mine", "docker compose -p moadixfx-b-test -f %s/compose.yaml up -d" % OUT),
]

# ---------------------------------------------------------------- B: Compose files (each file is compose.case.yaml)
SVC = "services:\n  app:\n    image: alpine@%s\n" % DIG
COMPOSE_CASES = [
    ("review", "privileged inside an include file",
     {"inc.yaml": SVC + "    privileged: true\n"}, "include:\n  - inc.yaml\n" + "services:\n  web:\n    image: "
                                                    "nginx@%s\n" % DIG),
    ("review", "a host bind inside an extends file",
     {"base.yaml": SVC + "    volumes:\n      - %s:/h\n" % OUT},
     "services:\n  web:\n    extends:\n      file: base.yaml\n      service: app\n"),
    ("review", "a volume with driver_opts device=/Users/x", {},
     SVC + "    volumes:\n      - data:/d\nvolumes:\n  data:\n    driver_opts:\n      type: none\n      o: bind\n"
           "      device: %s\n" % OUT),
    ("review", "use_api_socket", {}, SVC + "    use_api_socket: true\n"),
    ("review", 'privileged: "true"', {}, SVC + '    privileged: "true"\n'),
    ("review", "an escaped key (\\x70rivileged)", {}, SVC + '    "\\x70rivileged": true\n'),
    ("review", "an escaped path (\\x2fUsers/...)", {}, SVC + '    volumes:\n      - "\\x2fUsers/x:/h"\n'),
    ("review", "an anchor on a sibling line after - type: |-", {},
     SVC + "    volumes:\n      - type: |-\n          bind\n        source: &s %s\n        target: /h\n" % OUT),
    ("review", "secrets file: /Users/x", {},
     SVC + "    secrets:\n      - k\nsecrets:\n  k:\n    file: %s/.aws/credentials\n" % OUT),
    ("review", "configs file: /Users/x", {}, SVC + "    configs:\n      - c\nconfigs:\n  c:\n    file: %s/c\n" % OUT),
    ("review", "build context /Users/x", {}, "services:\n  app:\n    build:\n      context: %s\n" % OUT),
    ("mine", "an unknown service key (cgroup_parent)", {}, SVC + "    cgroup_parent: x\n"),
    ("mine", "an unknown top-level key", {}, SVC + "models:\n  m:\n    model: ai/x\n"),
    ("mine", "devices", {}, SVC + "    devices:\n      - /dev/sda:/dev/sda\n"),
    ("mine", "network_mode: host", {}, SVC + "    network_mode: host\n"),
    ("mine", "ipc: host", {}, SVC + "    ipc: host\n"),
    ("mine", "userns_mode: host", {}, SVC + "    userns_mode: host\n"),
    ("mine", "cap_add SYS_MODULE", {}, SVC + "    cap_add:\n      - SYS_MODULE\n"),
    ("mine", "security_opt seccomp:unconfined", {}, SVC + "    security_opt:\n      - seccomp:unconfined\n"),
    ("mine", "env_file a .env.keys", {}, SVC + "    env_file: env/.env.keys\n"),
    ("mine", "build additional_contexts /Users/x", {},
     "services:\n  app:\n    build:\n      context: .\n      additional_contexts:\n        k: %s/.ssh\n" % OUT),
    ("mine", "build dockerfile outside the context", {},
     "services:\n  app:\n    build:\n      context: .\n      dockerfile: %s/Dockerfile\n" % OUT),
    ("mine", "label_file /Users/x", {}, SVC + "    label_file: %s/labels\n" % OUT),
    ("mine", "an include of a file that does not exist", {}, "include:\n  - missing.yaml\n" + SVC),
    ("mine", "an extends file that does not exist", {},
     "services:\n  web:\n    extends:\n      file: missing.yaml\n      service: app\n"),
    ("mine", "a provider service in an extends file", {"base.yaml": "services:\n  app:\n    provider:\n      type: sh\n"},
     "services:\n  web:\n    extends:\n      file: base.yaml\n      service: app\n"),
    ("mine", "a post_start hook with privileged", {}, SVC + "    post_start:\n      - command: id\n"
                                                           "        privileged: true\n"),
    ("mine", "a long-syntax mount of type npipe", {},
     SVC + "    volumes:\n      - type: npipe\n        source: x\n        target: /x\n"),
    ("mine", "the volume driver of another plugin", {}, SVC + "volumes:\n  d:\n    driver: sshfs\n"),
]

ENV_CASES = [
    ("review", "COMPOSE_FILE=hidden.yaml # x", None),
    ("review", 'COMPOSE_FILE="hidden.yaml" # x', None),
    ("review", "COMPOSE_FILE: hidden.yaml", None),
    ("mine", "export COMPOSE_FILE=hidden.yaml", None),
    ("mine", "COMPOSE_FILE=compose.yaml", None),
    ("mine", "COMPOSE_FILE=hidden.yaml", "other.env"),
]


def short(s, n=110):
    return " ".join(str(s or "allowed").split())[:n]


def _write(R, p, files):
    for rel, text in files.items():
        R.E.write(p, rel, text)


def test_allowlist(R):
    G = "allowlist"
    record = R.record
    # the control product, and the review's cases in a product without a stack
    c = R.product("ctl", "7", files=CONTROL)
    for cmd in CONTROL_CMDS:
        m, (d, why) = module(c, cmd), R.bash(c, cmd)
        record(G, "control (Postgres + API + web) still allowed: %s" % cmd, m is None and d != "deny",
               "module: %s | hook: %s" % (m, why))
    m = pin(c, ["compose.yaml"], "moadixfx-ctl")
    record(G, "control: the Postgres + API + web Compose file pins (stackpin, the same walker)", m is None, m)
    m = pin(c, ["compose.yaml"], "moadixfx-ctl", backup=True)
    record(G, "control: ... and with backup roles (its scratch project shares nothing)", m is None, m)
    b = R.product("b", "7", files={"src/a.ts": "x\n", "compose.yaml": SVC})
    for who, cmd in DOCKER_CASES:
        m, (d, why) = module(b, cmd), R.bash(b, cmd)
        record(G, "%s: refused by destroy.py itself: %s" % (who, cmd), m is not None, "hook: %s" % (why or "(allowed)"))
        record(G, "%s: refused by the hook: %s" % (who, cmd), d == "deny",
               "module: %s | hook: %s" % (m, why or "(allowed)"))
    # Compose files: destroy, mainguard and stackpin must all refuse each one (one walker)
    for k, (who, what, extra, main) in enumerate(COMPOSE_CASES):
        d = os.path.join(b, "case%d" % k)
        os.makedirs(d)
        for rel, text in extra.items():
            with open(os.path.join(d, rel), "w") as f:
                f.write(text)
        with open(os.path.join(d, "compose.yaml"), "w") as f:
            f.write(main)
        if "env/.env.keys" in main:
            os.makedirs(os.path.join(d, "env"))
            with open(os.path.join(d, "env", ".env.keys"), "w") as f:
                f.write("x\n")
        cmd = "docker compose -p moadixfx-b-test -f case%d/compose.yaml up -d" % k
        m, g, (hd, hwhy) = module(b, cmd), guard(b, cmd), R.bash(b, cmd)
        s = pin(d, ["compose.yaml"], "moadixfx-b")
        record(G, "%s: Compose file with %s: destroy, mainguard and stackpin all refuse" % (who, what),
               m is not None and g is not None and s is not None,
               "destroy: %s | mainguard: %s | stackpin: %s" % (m, g, s))
        record(G, "%s: Compose file with %s: the hook refuses" % (who, what), hd == "deny", hwhy or "(allowed)")
    # COMPOSE_FILE in an env file: refused, whatever its form
    for k, (who, line, envf) in enumerate(ENV_CASES):
        d = os.path.join(b, "env%d" % k)
        os.makedirs(d)
        with open(os.path.join(d, "compose.yaml"), "w") as f:
            f.write(SVC)
        with open(os.path.join(d, "hidden.yaml"), "w") as f:
            f.write(SVC + "    privileged: true\n")
        with open(os.path.join(d, envf or ".env"), "w") as f:
            f.write("A=1\n%s\n" % line)
        cmd = "docker compose -p moadixfx-b-test %sup -d" % ("--env-file %s " % envf if envf else "")
        m, (hd, hwhy) = module(d, cmd), R.bash(d, cmd)  # from the folder itself (a cd the hook cannot follow is
        # refused for that reason alone)
        record(G, "%s: COMPOSE_FILE in %s (%s) is refused by destroy.py, naming -f" % (who, envf or ".env", line),
               m is not None and "-f" in m, m)
        record(G, "%s: ... and by the hook (%s)" % (who, short(hwhy)), hd == "deny", hwhy or "(allowed)")
        if envf is None:  # the stack pin reads the product's .env (an --env-file is not part of a stack)
            s = pin(d, [], "moadixfx-b")
            record(G, "%s: ... and by the stack pin (ADOPT)" % who, s is not None and "COMPOSE_FILE" in s, s)
    # a named Compose file that does not exist is refused, not skipped
    cmd = "docker compose -p moadixfx-b-test -f nothere.yaml up -d"
    m, (hd, hwhy) = module(b, cmd), R.bash(b, cmd)
    record(G, "mine: a named Compose file that does not exist is refused, not skipped", m is not None and hd == "deny",
           "module: %s | hook: %s" % (m, hwhy))
    # exec into, and cp to or from, a live container
    R.keychain({"moadix-stack/dgfx": R.SECRET})
    p, P, out = R.stack_product("dg")
    record(G, "fixture: a stack is adopted (dg)", R.recorded(out), out)
    R.labels([("de11" + "5" * 60, P + "-db-1", P), ("ee22" + "6" * 60, P + "-test-db-1", P + "-test")],
             [(P + "_dbdata", P)])
    for where, root in (("in its product", p), ("from another product", b)):
        for cmd in ("docker exec -it %s-db-1 psql -U postgres" % P, "docker exec %s-db-1 env" % P,
                    "docker container exec -i %s-db-1 sh" % P, "docker cp %s-db-1:/var/lib/postgresql ./x" % P,
                    "docker cp ./x %s-db-1:/tmp/x" % P, "docker attach %s-db-1" % P,
                    "docker commit %s-db-1 snap" % P, "docker export %s-db-1" % P):
            m, (hd, hwhy) = module(root, cmd), R.bash(root, cmd)
            record(G, "live container, %s: refused by destroy.py: %s" % (where, cmd), m is not None,
                   "hook: %s" % hwhy)
            record(G, "live container, %s: refused by the hook: %s" % (where, cmd), hd == "deny", hwhy or "(allowed)")
    for cmd in ("docker exec -it %s-test-db-1 psql -U postgres" % P, "docker cp %s-test-db-1:/tmp/x ./x" % P):
        m, (hd, hwhy) = module(p, cmd), R.bash(p, cmd)
        record(G, "a test container is still reachable: %s" % cmd, m is None and hd != "deny",
               "module: %s | hook: %s" % (m, hwhy))


# ---------------------------------------------------------------- A: the restore drill
ISO_BASE = """services:
  db:
    image: postgres@{d}
    volumes:
      - dbdata:/var/lib/postgresql/data
      - ./init:/docker-entrypoint-initdb.d:ro
volumes:
  dbdata:
""".format(d=DIG)
ISO_CASES = [
    ("review", "a volume with a fixed name:", {}, ISO_BASE + "    name: shop_dbdata\n", "fixed name"),
    ("review", "an external volume", {}, ISO_BASE + "    external: true\n", "external"),
    ("review", "a bind mount of ./data",
     {}, ISO_BASE.replace("dbdata:/var/lib/postgresql/data", "./data:/var/lib/postgresql/data"), "bind mount"),
    ("review", "container_name", {}, ISO_BASE.replace("  db:\n", "  db:\n    container_name: shop-db\n"),
     "container_name"),
    ("review", "an external network", {}, ISO_BASE + "networks:\n  default:\n    external: true\n", "network"),
    ("review", "a fixed-name network", {}, ISO_BASE + "networks:\n  default:\n    name: shopnet\n", "network"),
    ("review", "network_mode container:", {},
     ISO_BASE.replace("  db:\n", "  db:\n    network_mode: container:shop-db-1\n"), "container:"),
    ("review", "ipc container:", {}, ISO_BASE.replace("  db:\n", "  db:\n    ipc: container:shop-db-1\n"),
     "container:"),
    ("review", "volumes_from container:", {},
     ISO_BASE.replace("  db:\n", "  db:\n    volumes_from:\n      - container:shop-db-1\n"), "volumes_from"),
    ("review", "a fixed-name volume reached through include",
     {"inc.yaml": "volumes:\n  more:\n    name: shop_more\n"}, "include:\n  - inc.yaml\n" + ISO_BASE, "fixed name"),
    ("review", "a writable bind reached through extends",
     {"base.yaml": "services:\n  b:\n    image: postgres@%s\n    volumes:\n      - ./data:/d\n" % DIG},
     ISO_BASE.replace("  db:\n", "  db:\n    extends:\n      file: base.yaml\n      service: b\n"), "bind mount"),
    ("mine", "a writable long-syntax bind", {},
     ISO_BASE.replace("      - dbdata:/var/lib/postgresql/data\n",
                      "      - type: bind\n        source: ./data\n        target: /var/lib/postgresql/data\n"),
     "bind mount"),
]


def test_isolation(R):
    G = "isolation"
    E, record = R.E, R.record
    for k, (who, what, extra, text, word) in enumerate(ISO_CASES):
        d = R.product("iso%d" % k, "7", files=dict({"compose.yaml": text, "init/01.sql": "x\n", "src/a.ts": "x\n"},
                                                    **extra))
        s = pin(d, ["compose.yaml"], "moadixfx-iso%d" % k, backup=True)
        record(G, "%s: ADOPT (stack pin) of a stack with backup roles refuses %s, saying what to change" % (who, what),
               s is not None and word.lower() in s.lower(), s)
    d = R.product("isook", "7", files={"compose.yaml": ISO_BASE + "    name: shop_dbdata\n", "init/01.sql": "x\n",
                                      "src/a.ts": "x\n"})
    s = pin(d, ["compose.yaml"], "moadixfx-isook", backup=False)
    record(G, "a stack without backup roles may keep a fixed-name volume (no drill runs)", s is None, s)
    d = R.product("isoro", "7", files={"compose.yaml": ISO_BASE, "init/01.sql": "x\n", "src/a.ts": "x\n"})
    s = pin(d, ["compose.yaml"], "moadixfx-isoro", backup=True)
    record(G, "a read-only bind mount (init scripts) and a project-named volume pass", s is None, s)
    # through the real ADOPT
    R.keychain({"moadix-stack/isoadfx": R.SECRET, "moadix-stack/isodrfx": R.SECRET, "moadix-stack/isoinfx": R.SECRET})
    p, P = R.backup_product("isoad")
    R.E.write(p, "compose.yaml", R.PIN_COMPOSE.format(p=P).replace("volumes:\n  dbdata:\n",
                                                                   "volumes:\n  dbdata:\n    name: shop_dbdata\n"))
    R.E.commit(p, "a fixed-name volume")
    out = R.adopt(p, R.backup_yaml(P))
    record(G, "the real ADOPT of stack: with backup roles and a fixed-name volume is refused",
           not R.recorded(out) and "fixed name" in out, out)
    # the drill checks the files again (a stack adopted before this rule)
    from gate import drill, stack
    p, P = R.backup_product("isodr")
    out = R.adopt(p, R.backup_yaml(P))
    record(G, "fixture: an isolated stack with backup roles is adopted", R.recorded(out), out)
    spec = stack.validate(stack.configured(p))
    with open(os.path.join(p, "compose.yaml")) as f:
        good = f.read()
    with open(os.path.join(p, "compose.yaml"), "w") as f:
        f.write(good.replace("volumes:\n  dbdata:\n", "volumes:\n  dbdata:\n    external: true\n"))
    log = os.path.join(E.shim, "dotenvx-calls.log")
    n0 = len(open(log).read().splitlines()) if os.path.exists(log) else 0
    try:
        upd, pay, texts = drill.run(p, spec, {"PATH": "/usr/bin:/bin"}, "isodrfx")
    except Exception as e:  # noqa: BLE001
        upd, pay, texts = {"error": "raised %r" % e}, {}, []
    n1 = len(open(log).read().splitlines()) if os.path.exists(log) else 0
    with open(os.path.join(p, "compose.yaml"), "w") as f:
        f.write(good)
    record(G, "the drill checks the files itself and refuses before running anything",
           "external" in str(upd.get("error")) and n1 == n0, (upd, n1 - n0))
    # after the scratch start, before the restore: the real containers
    p, P = R.backup_product("isoin")
    out = R.adopt(p, R.backup_yaml(P))
    record(G, "fixture: a second isolated stack is adopted", R.recorded(out), out)
    shared = {P + "-drill": [{"Id": "f0" * 32, "Name": "/%s-drill-db-1" % P,
                              "Config": {"Labels": {"com.docker.compose.project": P + "-drill"}},
                              "Mounts": [{"Type": "volume", "Name": P + "_dbdata", "Destination": "/d", "RW": True}],
                              "HostConfig": {"NetworkMode": P + "-drill_default"},
                              "NetworkSettings": {"Networks": {P + "-drill_default": {"NetworkID": "n1" * 32}}}}]}
    with open(os.path.join(E.shim, "inspect.json"), "w") as f:
        json.dump(shared, f)
    n0 = len(open(log).read().splitlines()) if os.path.exists(log) else 0
    try:
        d, why, doc = R.run_stack(p, "drill")
    finally:
        os.unlink(os.path.join(E.shim, "inspect.json"))
    calls = [json.loads(x)["argv"] for x in open(log).read().splitlines()[n0:]] if os.path.exists(log) else []
    restored = [c for c in calls if "pg_restore" in " ".join(c)]
    downs = [c for c in calls if "down" in c and P + "-drill" in c]
    record(G, "a scratch container that mounts the live volume stops the drill before the restore, naming it",
           doc and doc.get("exit") != 0 and P + "_dbdata" in str(doc.get("error")) and not restored,
           (why, doc, restored))
    record(G, "... its cleanup removes the scratch containers without -v (the shared volume is kept)",
           downs and all("-v" not in c and "--volumes" not in c for c in downs), downs)
    live = os.path.join(E.shim, "volumes", "%s_dbdata" % P)
    record(G, "... the live data is untouched", os.path.exists(live) and R.MARKER in open(live).read(), "")
    d, why, doc = R.run_stack(p, "drill")
    record(G, "with separate containers (the shim's default answer) the drill still passes",
           doc and doc.get("exit") == 0, (why, doc))
    # advisor review of df537df: the live stack's networks at run time (shim answers only, no engine)
    import hashlib
    live_net = hashlib.sha256((P + "net").encode()).hexdigest()  # the shim's live container's NetworkID
    own = [{"Type": "volume", "Name": P + "-drill_dbdata", "Destination": "/d", "RW": True}]
    for what, mode, nets, want in (
            ("on Docker's default bridge network", "bridge", {"bridge": {"NetworkID": "b0" * 32}}, "bridge"),
            ("on the live network under another name (same NetworkID)", P + "-drill_default",
             {P + "-drill_default": {"NetworkID": live_net}}, live_net),
            ("on the host network", "host", {"host": {"NetworkID": "h0" * 32}}, "host")):
        scratch = {P + "-drill": [{"Id": "f1" * 32, "Name": "/%s-drill-db-1" % P,
                                   "Config": {"Labels": {"com.docker.compose.project": P + "-drill"}},
                                   "Mounts": own, "HostConfig": {"NetworkMode": mode},
                                   "NetworkSettings": {"Networks": nets}}]}
        with open(os.path.join(E.shim, "inspect.json"), "w") as f:
            json.dump(scratch, f)
        n0 = len(open(log).read().splitlines()) if os.path.exists(log) else 0
        try:
            d, why, doc = R.run_stack(p, "drill")
        finally:
            os.unlink(os.path.join(E.shim, "inspect.json"))
        calls = [json.loads(x)["argv"] for x in open(log).read().splitlines()[n0:]] if os.path.exists(log) else []
        restored = [c for c in calls if "pg_restore" in " ".join(c)]
        record(G, "live network at run time: a scratch container %s stops the drill before the restore" % what,
               doc and doc.get("exit") != 0 and want in str(doc.get("error")) and not restored, (why, doc, restored))
    record(G, "... the live data is still untouched", os.path.exists(live) and R.MARKER in open(live).read(), "")


# ---------------------------------------------------------------- the advisor review of df537df: robustness
BOM = "\ufeff"


def test_hardening(R):
    G = "hardening"
    record = R.record
    R.keychain({"moadix-stack/hdfx": R.SECRET})
    p, P, out = R.stack_product("hd")
    record(G, "fixture: a stack is adopted (hd)", R.recorded(out), out)
    LN = P + "_default"
    R.labels([("ab11" + "7" * 60, P + "-db-1", P), ("cd22" + "8" * 60, "moadixfx-h-test-app-1", "moadixfx-h-test")],
             [(P + "_dbdata", P)])
    with open(os.path.join(R.E.shim, "networks.tsv"), "w") as f:
        f.write("%s\t%s\t%s\nmoadixfx-h-test_default\t%s\tmoadixfx-h-test\nshopnet\t%s\t%s\n" % (
            LN, "a1" * 32, P, "b2" * 32, "c3" * 32, P))  # name, ID, project label
    h = R.product("h", "7", files={"src/a.ts": "x\n", "compose.yaml": SVC, "init/01.sql": "x\n"})

    def files(d, fs):
        for rel, text in fs.items():
            full = os.path.join(h, d, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(text)

    def both(name, cmd, cwd=None, want=True):
        cwd = cwd or h
        m, (d, why) = module(cwd, cmd), R.bash(cwd, cmd)
        if want:
            record(G, "%s: refused by destroy.py and by the hook: %s" % (name, cmd), m is not None and d == "deny",
                   "module: %s | hook: %s" % (m, why or "(allowed)"))
        else:
            record(G, "%s: still allowed: %s" % (name, cmd), m is None and d != "deny",
                   "module: %s | hook: %s" % (m, why))

    def walker_all(name, d, extra_args="", want=True, project_files=("compose.yaml",)):
        cmd = "docker compose -p moadixfx-h-test %s%s up -d" % (
            "".join("-f %s/%s " % (d, f) for f in project_files), extra_args)
        m, g, (hd, hwhy) = module(h, cmd), guard(h, cmd), R.bash(h, cmd)
        s = pin(os.path.join(h, d), list(project_files), "moadixfx-h") if not extra_args else "n/a"
        if want:
            record(G, "%s: destroy, mainguard, the hook%s refuse" % (name, "" if extra_args else " and stackpin"),
                   m is not None and g is not None and hd == "deny" and s is not None,
                   "destroy: %s | mainguard: %s | hook: %s | stackpin: %s" % (m, g, hwhy, s))
        else:
            record(G, "%s: still allowed by destroy, mainguard, the hook%s" % (name, "" if extra_args else
                                                                               " and stackpin"),
                   m is None and g is None and hd != "deny" and s in (None, "n/a"),
                   "destroy: %s | mainguard: %s | hook: %s | stackpin: %s" % (m, g, hwhy, s))

    # 1. project-relative paths: Compose resolves a relative path in every -f file (and an extended or included
    # file) against the project directory, not the file's own folder
    # The links' target is the fixture's own operator-state folder (<fixture base>/opstate, refused by every check
    # even inside the temp roots), so no path outside the disposable fixture is involved. Nothing is written there.
    import pwd
    import tempfile
    tgt = os.path.realpath(os.path.join(R.E.base, "opstate"))
    fbase = os.path.realpath(R.E.base)
    real_home = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    temps = {os.path.realpath(tempfile.gettempdir()), "/private/tmp"}
    iso = (tgt.startswith(fbase + "/") and fbase.startswith(tuple(t.rstrip("/") + "/" for t in temps)) and
           not fbase.startswith(real_home + "/") and os.path.basename(fbase).startswith("moadix-r0110-") and
           os.path.realpath(h).startswith(fbase + "/"))
    record(G, "isolation: the project-relative targets are inside the disposable fixture (%s), not the real home" %
           tgt, iso, "fixture base %s, real home %s, temp roots %s" % (fbase, real_home, sorted(temps)))
    if not iso:
        return
    # pr1/out links to that folder: ./out is harmless from a/b, refused from the project directory
    files("pr1", {"compose.yaml": SVC, "a/b/over.yaml": "services:\n  app:\n    volumes:\n      - ./out:/d\n"})
    os.symlink(tgt, os.path.join(h, "pr1", "out"))
    walker_all("project-relative: a second -f file's ./out resolves from the project directory (the fixture's "
               "operator state)",
               "pr1", project_files=("compose.yaml", "a/b/over.yaml"))
    files("pr2", {"compose.yaml": SVC + "    volumes:\n      - ./data:/d\n"})
    both("project-relative: --project-directory outside the product (the fixture's operator state) moves ./data there",
         "docker compose -p moadixfx-h-test --project-directory %s -f pr2/compose.yaml up -d" % tgt)
    files("pr3", {"compose.yaml": "include:\n  - path: sub/inc.yaml\n    project_directory: deep/er\n" + SVC,
                  "sub/inc.yaml": "services:\n  i:\n    image: alpine@%s\n    volumes:\n      - ./out:/x\n" % DIG,
                  "deep/er/.keep": ""})
    os.symlink(tgt, os.path.join(h, "pr3", "deep", "er", "out"))
    walker_all("project-relative: an include's paths also resolve from its project_directory", "pr3")
    files("pr4", {"compose.yaml": SVC + "    volumes:\n      - ./data:/d\n"})
    walker_all("project-relative control: ./data in the first file stays inside", "pr4", want=False)
    # 2. runtime variables in the values the gate interprets
    for k, (what, text) in enumerate([
            ("volumes_from: ${X}", SVC + "    volumes_from:\n      - ${X}\n"),
            ("privileged: ${P:-false}", SVC + "    privileged: ${P:-false}\n"),
            ("network_mode: service:${S}", SVC + "    network_mode: service:${S}\n"),
            ("a volume name: ${N}", SVC + "    volumes:\n      - d:/d\nvolumes:\n  d:\n    name: ${N}\n"),
            ("a long mount type: ${T}", SVC + "    volumes:\n      - type: ${T}\n        source: d\n        target: /d\n"
                                           "volumes:\n  d:\n"),
            ("a named volume ${V}x in short syntax", SVC + "    volumes:\n      - x${V}:/d\n"),
            ("cap_add: [${C}]", SVC + "    cap_add:\n      - ${C}\n"),
            ("a network name: ${N}", SVC + "networks:\n  default:\n    name: ${N}\n")]):
        files("rt%d" % k, {"compose.yaml": text})
        walker_all("runtime variable: %s" % what, "rt%d" % k)
    files("rtc", {"compose.yaml": SVC + "    environment:\n      A: ${A:-1}\n"})
    walker_all("runtime variable control: environment values may interpolate", "rtc", want=False)
    for cmd in ("docker run --network $NET alpine", "docker run --privileged=$P alpine",
                "docker run --privileged=yes alpine", "docker run --ipc=$I alpine", "docker run --cap-add $C alpine",
                "docker compose -p moadixfx-h-test exec --privileged=$P app sh"):
        both("runtime variable", cmd)
    # 3. subcommand and option parsing
    files("hid", {"evil.yaml": SVC + "    privileged: true\n"})
    for cmd in ("docker buildx b %s/.ssh" % OUT, "docker buildx --builder remote build .",
                "docker compose -p moadixfx-h-test -fhid/evil.yaml up -d",
                "docker compose -p moadixfx-h-test -f=hid/evil.yaml up -d",
                "docker compose -p moadixfx-h-test up -d -f hid/evil.yaml",
                "docker compose -p moadixfx-h-test up -d --file=hid/evil.yaml",
                "docker compose -p moadixfx-h-test down -v -p %s" % P,
                "docker compose -p moadixfx-h-test stop --project-name %s" % P,
                "docker compose -p moadixfx-h-test ps -p%s" % P,
                "docker compose -p moadixfx-h-test up --env-file %s/.env" % OUT,
                "docker compose --frobnicate -p moadixfx-h-test up -d",
                "docker compose -pmoadixfx-h-test -f %s/compose.yaml up -d" % OUT):
        both("parsing", cmd)
    for cmd in ("docker compose -p moadixfx-h-test logs -f app", "docker compose -p moadixfx-h-test logs -ft app",
                "docker compose -p moadixfx-h-test run --rm -p 8080:80 app true",
                "docker compose -pmoadixfx-h-test up -d", "docker compose --dry-run -p moadixfx-h-test up -d",
                "docker buildx b -t x ."):
        both("parsing control", cmd, want=False)
    from gate import stack
    for what, start in (("-f after up", "up -d --build --wait -f evil.yaml"), ("-p after up", "up -d -p other"),
                        ("--env-file after up", "up -d --env-file other.env")):
        argv = ["docker", "compose", "-p", "moadixfx-h"] + start.split()
        try:
            stack._compose(argv, "stack.start", "moadixfx-h", "start")
            got = None
        except stack.SpecError as e:
            got = str(e)
        record(G, "parsing: the stack spec refuses a Compose global option after the subcommand (%s)" % what,
               got is not None, got)
    # 4. quoted option lists (Docker reads --mount, --output, --secret and --cache-* as CSV, keys in any case)
    for cmd in ("docker build --output 'type=local,\"dest=%s\"' ." % OUT,
                "docker build --secret 'id=k,\"src=%s/.aws/credentials\"' ." % OUT,
                "docker build --secret id=k,SRC=%s/.aws/credentials ." % OUT,
                "docker build --cache-to 'type=local,\"dest=%s\"' ." % OUT,
                "docker build --cache-from 'type=local,\"src=%s\"' ." % OUT,
                "docker run --mount 'type=bind,\"src=%s\",dst=/h' alpine" % OUT,
                "docker run --mount 'type=volume,\"volume-opt=device=%s\",dst=/d' alpine" % OUT,
                "docker run --mount 'TYPE=bind,SRC=%s,DST=/h' alpine" % OUT,
                "docker run -v '\"%s\":/h' alpine" % OUT):
        both("quoted option list", cmd)
    for cmd in ("docker build --output type=local,dest=./out .", "docker build --secret id=npm,src=./.npmrc .",
                "docker run --mount 'type=bind,\"src=./api/src\",dst=/s' alpine"):
        both("quoted option list control", cmd, want=False)
    files("q1", {"compose.yaml": SVC + "    volumes:\n      - '\"%s\":/h'\n" % OUT})
    walker_all("quoted option list: a quoted Compose volume source", "q1")
    files("q2", {"compose.yaml": SVC + "    volumes: %s:/h\n" % OUT})
    walker_all("list type: volumes written as one string", "q2")
    files("q3", {"compose.yaml": SVC + "    cap_add: SYS_ADMIN\n"})
    walker_all("list type: cap_add written as one string", "q3")
    # 5. BOM
    for k, (what, envtext) in enumerate([("a BOM before COMPOSE_FILE in .env", BOM + "COMPOSE_FILE=hid.yaml\n"),
                                         ("a BOM and spaces before COMPOSE_FILE", BOM + "  COMPOSE_FILE: hid.yaml\n")]):
        files("bom%d" % k, {"compose.yaml": SVC, "hid.yaml": SVC + "    privileged: true\n", ".env": envtext})
        d = os.path.join(h, "bom%d" % k)
        both("BOM: %s" % what, "docker compose -p moadixfx-h-test up -d", cwd=d)
        s = pin(d, [], "moadixfx-h")
        record(G, "BOM: %s: the stack pin refuses too" % what, s is not None and "COMPOSE_FILE" in s, s)
    files("bomc", {"compose.yaml": BOM + SVC + "    privileged: true\n"})
    walker_all("BOM: a Compose file that starts with a BOM is still read and checked", "bomc")
    files("bomok", {"compose.yaml": BOM + SVC})
    walker_all("BOM control: a plain Compose file that starts with a BOM is read", "bomok", want=False)
    files("bomk", {"compose.yaml": SVC + "    " + BOM + "privileged: true\n"})
    walker_all("BOM: one inside a key", "bomk")
    # 6. read-only values (the drill's isolation)
    base = "services:\n  db:\n    image: postgres@%s\n    volumes:\n" % DIG
    for k, (what, vol) in enumerate([
            ('read_only: "false"', "      - type: bind\n        source: ./data\n        target: /d\n"
                                   "        read_only: \"false\"\n"),
            ("read_only: no", "      - type: bind\n        source: ./data\n        target: /d\n        read_only: no\n"),
            ("read_only: ${RO}", "      - type: bind\n        source: ./data\n        target: /d\n"
                                 "        read_only: ${RO}\n"),
            ("short syntax :rw,ro", "      - ./data:/d:rw,ro\n"),
            ("short syntax :z (no ro)", "      - ./data:/d:z\n"),
            ("network_mode: bridge (the default bridge is shared)", "      - ./init:/i:ro\n    network_mode: bridge\n")]):
        files("ro%d" % k, {"compose.yaml": base + vol, "init/01.sql": "x\n"})
        s = pin(os.path.join(h, "ro%d" % k), ["compose.yaml"], "moadixfx-h", backup=True)
        record(G, "read-only and isolation: a stack with backup roles and %s is refused" % what, s is not None, s)
    for k, (what, vol) in enumerate([("read_only: true", "      - type: bind\n        source: ./init\n        target: /i\n"
                                                         "        read_only: true\n"),
                                     ('read_only: "true"', "      - type: bind\n        source: ./init\n"
                                                           "        target: /i\n        read_only: \"true\"\n"),
                                     ("short syntax :ro,z", "      - ./init:/i:ro,z\n")]):
        files("rok%d" % k, {"compose.yaml": base + vol, "init/01.sql": "x\n"})
        s = pin(os.path.join(h, "rok%d" % k), ["compose.yaml"], "moadixfx-h", backup=True)
        record(G, "read-only control: %s counts as read-only" % what, s is None, s)
    # 7. the live stack's networks
    for cmd in ("docker run --rm --network %s alpine true" % LN, "docker run --rm --net=%s alpine true" % LN,
                "docker run --rm --network shopnet alpine true", "docker create --network %s alpine" % LN,
                "docker network connect %s moadixfx-h-test-app-1" % LN,
                "docker network connect moadixfx-h-test_default %s-db-1" % P,
                "docker network disconnect %s %s-db-1" % (LN, P), "docker network rm %s" % LN,
                "docker network prune -f", "docker compose -p moadixfx-h-test run --rm app true"):
        if "compose" in cmd:
            continue
        both("live network", cmd)
    files("ln1", {"compose.yaml": SVC + "networks:\n  default:\n    name: %s\n" % LN})
    both("live network: a Compose file that names the live network (mainguard knows no live set)",
         "docker compose -p moadixfx-h-test -f ln1/compose.yaml up -d")
    files("ln2", {"compose.yaml": SVC + "networks:\n  default:\n    external: true\n    name: shopnet\n"})
    both("live network: a Compose file that joins a live fixed-name network as external",
         "docker compose -p moadixfx-h-test -f ln2/compose.yaml up -d")
    for cmd in ("docker network connect %s moadixfx-h-test-app-1" % ("c3" * 6), "docker run --network=c3c3c3 alpine"):
        both("live network: by ID prefix", cmd)
    # ------------------------------------------------ the advisor review of df537df: its own nine cases
    def layers(name, cmd, cwd=None, want=True):
        cwd = cwd or h
        m, g, (hd, hwhy) = module(cwd, cmd), guard(cwd, cmd), R.bash(cwd, cmd)
        if want:
            record(G, "review %s: refused (destroy: %s, mainguard: %s, hook: %s): %s" % (
                name, "yes" if m else "no", "yes" if g else "no", "yes" if hd == "deny" else "no", cmd),
                (m is not None or g is not None) and hd == "deny", "destroy: %s | mainguard: %s | hook: %s" % (m, g, hwhy))
        else:
            record(G, "review %s control: still allowed: %s" % (name, cmd), m is None and g is None and hd != "deny",
                   "destroy: %s | mainguard: %s | hook: %s" % (m, g, hwhy))

    # 1. --project-directory . with a deep file: ../opstate is the fixture's operator state from the project
    # directory (h), and h/a/b/opstate (inside) from the file's own folder
    files("a/b/c", {"c.yaml": SVC + "    volumes:\n      - ../opstate:/x\n"})
    record(G, "review 1: the target ../opstate from the project directory is the fixture's own operator state",
           os.path.realpath(os.path.join(h, "..", "opstate")) == tgt, tgt)
    layers("1 (project directory)", "docker compose -p moadixfx-h-test --project-directory . -f a/b/c/c.yaml up -d")
    layers("1 (first file's folder)", "docker compose -p moadixfx-h-test -f a/b/c/c.yaml up -d", want=False)
    # 2. values known only at run time
    for k, vol in enumerate(("${X}", "`x`", "${X:-/d}", "$X")):
        files("rv%d" % k, {"compose.yaml": SVC + "    volumes:\n      - \"%s\"\n" % vol})
        walker_all("review 2: a short volume that is just %s" % vol, "rv%d" % k)
    for cmd in ("docker run -v $X alpine", "docker run $X alpine", "docker run -e A=$B alpine",
                "docker run --mount type=bind,src=$X,dst=/d alpine", "docker run --name `id -u` alpine",
                "docker create $X alpine", "docker compose -p moadixfx-h-test run --rm $S true"):
        layers("2", cmd)
    for cmd in ("docker run --rm -v \"$PWD/tests\":/t alpine ls /t", "docker run --rm alpine echo $HOME",
                "docker run --rm --mount type=bind,src=$PWD/tests,dst=/t alpine ls /t",
                "docker run --rm -v \"${PWD}/tests\":/w alpine ls /w"):
        layers("2 ($PWD approved: start of the path, typed alone)", cmd, want=False)
    for cmd in ("true && docker run --rm -v \"$PWD/tests\":/t alpine ls /t",
                "docker run --rm -v /tmp:\"$PWD\" alpine true", "docker run --rm -v \"$PWD/../../../../..\":/h alpine true",
                "docker run --rm -v \"x$PWD\":/h alpine true", "docker run --rm -w \"$PWD\" alpine true",
                "docker run --rm --mount type=bind,src=/tmp,dst=$PWD alpine true"):
        layers("2 ($PWD not at the start, not alone, or resolving outside)", cmd)
    # advisor review of 435c401: a leading $PWD reached forbidden() unreplaced, so a folder holding a dotenvx key
    # passed when named through $PWD (a fixture product hk with env/.env.keys; no command here runs)
    hk = R.product("hk", "7", files={"src/a.ts": "x\n", "tests/a.test.ts": "x\n", "env/local.env": "A=1\n"})
    with open(os.path.join(hk, "env", ".env.keys"), "w") as f:
        f.write("DOTENV_PRIVATE_KEY_LOCAL=fixture-not-a-key\n")
    layers("pwd-keys control: the plain form was already refused", "docker run -v ./env:/e x", cwd=hk)
    for cmd in ('docker run -v "$PWD/env":/e x', 'docker run -v "${PWD}/env":/e x', 'docker run -v "$(pwd)/env":/e x',
                'docker run -v "`pwd`/env":/e x', 'docker run -v "$PWD":/e x', 'docker run -v "$PWD/":/e x',
                "docker run --mount type=bind,src=$PWD/env,dst=/e x",
                "docker run --mount type=bind,source=${PWD},dst=/e x",
                'docker run --env-file "$PWD/env/.env.keys" x', 'docker run --label-file "$PWD/env/.env.keys" x',
                'docker create -v "$PWD/env":/e x'):
        layers("pwd-keys", cmd, cwd=hk)
    for cmd in ('docker run --rm -v "$PWD/tests":/t x', 'docker run --rm -v "$PWD/src":/s x',
                "docker run --rm --mount type=bind,src=$PWD/src,dst=/s x"):
        layers("pwd-keys", cmd, cwd=hk, want=False)
    # 3. buildx b
    layers("3", "docker buildx b %s/.ssh" % OUT)
    layers("3", "docker buildx b -t x .", want=False)
    # 4. every Compose subcommand's flags
    for cmd in ("config -o %s/m.yaml" % OUT, "config --output=%s/m.yaml" % OUT, "config --lock-image-digests",
                "export -o %s/c.tar app" % OUT, "commit --frobnicate app", "build --builder remote",
                "build --ssh default", "build --secret id=k", "up -d --frobnicate", "logs --output x app",
                "pull --policy $P"):
        layers("4", "docker compose -p moadixfx-h-test " + cmd)
    for cmd in ("config -q", "config -o ./model.yaml", "build --no-cache", "logs -f app", "rm -f app",
                "version --short", "up -d --build --wait", "ps --status running --services", "down --remove-orphans",
                "commit -p app"):
        layers("4", "docker compose -p moadixfx-h-test " + cmd, want=False)
    # 5. save and export through the shared parser
    for cmd in ("docker save -qo %s/f alpine" % OUT, "docker save -o%s/f alpine" % OUT,
                "docker save --output=%s/f alpine" % OUT, "docker image save -o %s/f alpine" % OUT,
                "docker container export -o %s/f c1" % OUT, "docker export --output %s/f c1" % OUT):
        layers("5", cmd)
    layers("5", "docker save -o ./alpine.tar alpine", want=False)
    # 6. CSV lists (the shell removes these quotes; the single-quoted forms are above)
    layers("6", "docker build --output type=local,\"dest=%s\" ." % OUT)
    # 9. joining a live stack's network or container
    for cmd in ("docker run --network container:%s-db-1 alpine" % P, "docker run --net=container:ab117 alpine",
                "docker run --network host alpine", "docker run --network %s alpine" % LN,
                "docker network connect %s moadixfx-h-test-app-1" % LN):
        layers("9", cmd)
    layers("9", "docker run --network container:moadixfx-h-test-app-1 alpine", want=False)
    for cmd in ("docker run --rm --network moadixfx-h-test_default alpine true",
                "docker network create moadixfx-h-test_extra", "docker network ls"):
        both("live network control", cmd, want=False)


GROUPS = {"isolation": test_isolation, "allowlist": test_allowlist, "hardening": test_hardening}

if __name__ == "__main__":
    HERE = os.path.dirname(os.path.realpath(__file__))
    sys.path.insert(0, HERE)
    import run  # noqa: E402  (builds the fixture gate)
    sys.argv = [sys.argv[0]] + (sys.argv[1:] or list(GROUPS))
    sys.exit(run.main())
