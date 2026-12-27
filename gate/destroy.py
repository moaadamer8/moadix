"""The hook's refusal of commands that destroy a live stack, or reach past the sandbox through Docker
(docs/DESIGN-0.11-safety.md item 1; findings F1 and F6; decisions D1; the operator's addition 6).

`docker *` runs outside the sandbox, so a Docker command can do what no sandboxed command can. This module refuses:

  against a live stack (every adopted stack on this Mac, gate/livestacks.py, and its `<project>-drill` scratch
  project; a resource is live when its com.docker.compose.project label names one, whatever its name):
    - every Compose subcommand on a live project except ps, ls, images, top, port and version;
    - a destructive Compose subcommand whose project the command does not name literally (-p);
    - rm, kill, stop, restart, update, rename, pause, unpause and start of a live container (by name, full ID or
      any ID prefix), rm of a live volume, and system, volume and container prune;
    - a new container that mounts a live volume, takes --volumes-from a live container, or joins its namespaces;
    - a Compose file of another project that declares a live volume (external, or by `name:`);
    - code the hook cannot see into that names Docker together with a live project or a destructive verb;
  in every session (F1; the advisor review of 8fd2039 made these allowlists):
    - docker run, create, build, cp, exec, volume create, load and import are parsed as Docker parses its flags
      (-itv, -dv/x, -v=/x, --flag=value); a flag not on the gate's list is refused by name, and the listed risky
      ones only take safe values (no --privileged, host namespaces, devices, API socket, capabilities beyond
      Docker's defaults, security options but no-new-privileges, volume options or other volume drivers);
    - every host path Docker reads or writes (binds, build contexts, -f, secrets, build contexts, cache, env and
      label files, cp in both directions, load and import) must be inside the session's product (or working tree)
      or the temp directories, and never the gate's operator state, its ledger backups or a .env.keys file;
    - Compose files go through the shared walker (gate/composewalk.py): only known keys and values, in every file
      included or extended; COMPOSE_FILE in an env file is refused (name the files with -f);
    - exec into, cp to or from, attach to, commit and export of a live container.

The hook asks Docker for the live containers and volumes by label (two `docker ... --format` calls, 5 s). When Docker
cannot answer, every destructive command is refused: the hook cannot tell a live container from a test one.

check(a, cwd, cmd) returns the refusal or None. It never raises (the hook treats an error as a refusal anyway).
"""
import csv
import os
import re
import subprocess
import tempfile
import unicodedata

from . import livestacks

LABEL = "com.docker.compose.project"
COMPOSE_READ = {"ps", "ls", "images", "top", "port", "version"}
COMPOSE_DESTROY = {"down", "rm", "stop", "kill", "up", "create", "run", "restart", "pause", "unpause", "start",
                   "scale", "watch"}
COMPOSE_CREATES = {"up", "create", "run", "start", "restart", "watch", "scale"}
CONTAINER_DESTROY = {"rm", "kill", "stop", "restart", "update", "rename", "pause", "unpause", "start"}
NETWORK_FLAGS = {"connect": {"--alias": "v", "--driver-opt": "v", "--gw-priority": "v", "--ip": "v", "--ip6": "v",
                             "--link": "v", "--link-local-ip": "v", "--help": "b"},
                 "disconnect": {"--force": "b", "--help": "b"}, "rm": {"--force": "b", "--help": "b"}}
NETWORK_SHORT = {"f": "--force"}
PRUNE = {"system", "volume", "container", "network"}
DOCKER_GLOBAL_VALUE = {"-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--tlscacert",
                       "--tlscert", "--tlskey"}
COMPOSE_GLOBAL_VALUE = {"-p", "--project-name", "-f", "--file", "--profile", "--env-file", "--project-directory",
                        "--ansi", "--progress", "--parallel"}
CONTAINER_VALUE_FLAGS = {"-t", "--time", "-s", "--signal", "--cpus", "--cpu-shares", "-c", "--memory", "-m",
                         "--memory-swap", "--restart", "--cpuset-cpus", "--cpuset-mems", "--blkio-weight",
                         "--kernel-memory", "--memory-reservation", "--pids-limit", "--cpu-period", "--cpu-quota",
                         "--cpu-rt-period", "--cpu-rt-runtime", "--detach-keys", "--checkpoint",
                         "--checkpoint-dir"}
SOCKET = re.compile(r"docker\.sock|/var/run/docker|\.docker/run\b|/run/docker\.sock")
TAIL = ("stop or start the live stack with /moadix:stack stop|start; for a test stack, name its own project with "
        "-p <name>-test")


class _Docker(object):
    """The live containers and volumes, asked of Docker once per hook call. down: Docker did not answer."""

    def __init__(self, projects):
        self.projects = projects
        self.asked = False
        self.down = None
        self.containers = []  # (id, [names], project label, [networks])
        self.volumes = []  # (name, project label)
        self.networks = None  # [(name, id, project label)], asked only when a command names a network
        self.cwd = "/"

    def ask(self):
        if self.asked:
            return
        self.asked = True
        exe = _docker_exe()
        if not exe:
            self.down = "no docker in the trusted directories"
            return
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + os.path.dirname(exe), "HOME": os.path.expanduser("~")}
        cwd = livestacks.opstate_dir()
        try:
            os.makedirs(cwd, mode=0o700, exist_ok=True)
        except OSError:
            cwd = "/"
        self.cwd = cwd
        fmt_c = "{{.ID}}\t{{.Names}}\t{{.Label \"%s\"}}\t{{.Networks}}" % LABEL
        fmt_v = "{{.Name}}\t{{.Label \"%s\"}}" % LABEL
        try:
            c = subprocess.run([exe, "ps", "-a", "--no-trunc", "--format", fmt_c], capture_output=True, text=True,
                               timeout=5, env=env, cwd=cwd, stdin=subprocess.DEVNULL)
            v = subprocess.run([exe, "volume", "ls", "--format", fmt_v], capture_output=True, text=True, timeout=5,
                               env=env, cwd=cwd, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            self.down = "%s" % type(e).__name__
            return
        if c.returncode != 0 or v.returncode != 0:
            self.down = (c.stderr or v.stderr or "exit %s" % (c.returncode or v.returncode)).strip()[:160]
            return
        for ln in c.stdout.splitlines():
            parts = ln.split("\t")
            if len(parts) >= 2 and parts[0]:
                self.containers.append((parts[0].strip(), [n.strip().lstrip("/") for n in parts[1].split(",")],
                                        (parts[2] if len(parts) > 2 else "").strip(),
                                        [n.strip() for n in (parts[3] if len(parts) > 3 else "").split(",")
                                         if n.strip()]))
        for ln in v.stdout.splitlines():
            parts = ln.split("\t")
            if parts and parts[0]:
                self.volumes.append((parts[0].strip(), (parts[1] if len(parts) > 1 else "").strip()))

    def live_container(self, op):
        """(live?, why). Docker resolves a full ID, then an exact name, then an ID prefix."""
        self.ask()
        if self.down:
            return True, "Docker did not answer the hook's question (%s), so it cannot tell a live container from " \
                         "a test one" % self.down
        exact = [c for c in self.containers if c[0] == op] or [c for c in self.containers if op in c[1]]
        if exact:
            c = exact[0]
            return (c[2] in self.projects, "%s belongs to the live stack %s (its label)" % (op, c[2]))
        pre = [c for c in self.containers if c[0].startswith(op)] if re.match(r"^[0-9a-f]+$", op) else []
        live = [c for c in pre if c[2] in self.projects]
        if live:
            return True, "%s is a prefix of the ID of the live stack %s's container %s" % (op, live[0][2],
                                                                                         live[0][1][0])
        return False, ""

    def live_network(self, op):
        """(live?, why): a network a live stack's container is on, or one labelled with a live project. Docker
        resolves a full ID, then a name, then an ID prefix (advisor review of df537df: the live network)."""
        self.ask()
        if not self.down and self.networks is None:
            self.networks = []
            exe = _docker_exe()
            env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + os.path.dirname(exe or "/usr/bin/docker"),
                   "HOME": os.path.expanduser("~")}
            try:
                n = subprocess.run([exe, "network", "ls", "--no-trunc", "--format",
                                    "{{.Name}}\t{{.ID}}\t{{.Label \"%s\"}}" % LABEL], capture_output=True, text=True,
                                   timeout=5, env=env, cwd=self.cwd, stdin=subprocess.DEVNULL)
                if n.returncode != 0:
                    self.down = (n.stderr or "exit %s" % n.returncode).strip()[:160]
                else:
                    for ln in n.stdout.splitlines():
                        parts = ln.split("\t")
                        if parts and parts[0]:
                            self.networks.append((parts[0].strip(), (parts[1] if len(parts) > 1 else "").strip(),
                                                  (parts[2] if len(parts) > 2 else "").strip()))
            except (OSError, subprocess.SubprocessError, TypeError) as e:
                self.down = type(e).__name__
        if self.down:
            return True, "Docker did not answer the hook's question (%s), so it cannot tell a live network from a " \
                         "test one" % self.down
        names = {op}
        for name, nid, label in self.networks:
            if op in (name, nid) or (re.match(r"^[0-9a-f]{3,}$", op) and nid.startswith(op)):
                names.add(name)
                if label in self.projects:
                    return True, "%s belongs to the live stack %s (its label)" % (op, label)
        for c in self.containers:
            if c[2] in self.projects and names & set(c[3] if len(c) > 3 else []):
                return True, "the live stack %s's container %s is on %s" % (c[2], c[1][0], op)
        return False, ""

    def live_volume(self, op):
        self.ask()
        if self.down:
            return True, "Docker did not answer the hook's question (%s), so it cannot tell a live volume from a " \
                         "test one" % self.down
        for name, label in self.volumes:
            if name == op and label in self.projects:
                return True, "%s belongs to the live stack %s (its label)" % (op, label)
        return False, ""


def _docker_exe():
    try:
        from . import opcmd
        dirs = opcmd._trusted_dirs()
    except Exception:  # noqa: BLE001
        return None
    for d in dirs:
        exe = os.path.join(d, "docker")
        if os.access(exe, os.X_OK):
            return exe
    return None


# ---------------------------------------------------------------- the live set
class Live(object):
    def __init__(self, session_root):
        from . import stack, state
        entries = list(livestacks.read())
        if session_root:
            raw = stack.configured(session_root)
            if raw and raw.get("project"):
                entries.append({"project": str(raw["project"]), "root": os.path.realpath(session_root)})
        self.roots = {}
        for e in entries:
            if e.get("project"):
                self.roots.setdefault(e["project"], e.get("root") or "")
        self.base = set(self.roots)
        self.projects = self.base | {p + "-drill" for p in self.base}
        self.docker = _Docker(self.projects)
        self.vol_rx, self.ctr_rx = [], []
        for p, r in sorted(self.roots.items()):
            for proj in (p, p + "-drill"):
                self.vol_rx.append(re.compile(r"^%s_[A-Za-z0-9_.-]+$" % re.escape(proj)))
                if r and os.path.isdir(r) and state.find_root(r):
                    with _quiet():
                        self.ctr_rx.append(stack._container_rx(r, proj))

    def __bool__(self):
        return bool(self.base)

    def name_volume(self, op):
        return any(rx.match(op) for rx in self.vol_rx)

    def name_network(self, op):
        """Compose names a project's networks <project>_<name>, as it names volumes."""
        return any(rx.match(op) for rx in self.vol_rx)


class _quiet(object):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return True


# ---------------------------------------------------------------- paths (F1)
def _temp_roots():
    out = {"/tmp", "/private/tmp", "/var/folders", "/private/var/folders"}  # noqa: S108 (allowed bind roots, not files the gate creates)
    for t in (tempfile.gettempdir(), os.environ.get("TMPDIR") or ""):
        if t:
            out.add(os.path.realpath(t))
    return out


def _allowed_roots(root, cwd):
    home = os.path.realpath(os.path.expanduser("~"))
    roots = set(_temp_roots())
    if root:
        roots.add(os.path.realpath(root))
    elif cwd:
        c = os.path.realpath(cwd)
        if c not in ("/", home) and not home.startswith(c.rstrip("/") + "/"):
            try:
                top = subprocess.run(["/usr/bin/git", "-C", c, "rev-parse", "--show-toplevel"], capture_output=True,
                                     text=True, timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                top = ""
            roots.add(os.path.realpath(top) if top and top not in ("/", home) else c)
    return roots


def _host_path_reason(src, ccwd, root, what):
    """The refusal for a host path the Docker command writes or exposes, or None."""
    src = PWD_START.sub(".", src)
    if SOCKET.search(src):
        return "%s gives the container the Docker socket (%s): a container with the socket controls every " \
               "container and volume on this Mac, past the hook" % (what, src)
    if re.search(r"[$`]", src):
        return "%s names a host path only known at run time (%s); Docker runs outside the sandbox, so name it " \
               "literally" % (what, src)
    if ccwd is None and not src.startswith(("/", "~")):
        return "%s names %s relative to a directory only known at run time" % (what, src)
    ab = os.path.realpath(os.path.join(ccwd or "/", os.path.expanduser(src)))
    for r in _allowed_roots(root, ccwd):
        if ab == r or ab.startswith(r.rstrip("/") + "/"):
            return None
    return ("%s reaches %s, outside the product and the temp directories. Docker runs outside the sandbox, so a "
            "container could write there (for example ~/.docker/cli-plugins, which the live stack's start runs); "
            "mount a directory inside the product or under $TMPDIR" % (what, ab))


# ---------------------------------------------------------------- the checks
def _split_docker(verb, args):
    """(sub-argv after docker's global options, is_compose) for docker/podman/docker-compose."""
    if verb == "docker-compose":
        return ["compose"] + list(args), True
    i = 0
    while i < len(args) and args[i].startswith("-"):
        name = args[i].split("=", 1)[0]
        i += 2 if (name in DOCKER_GLOBAL_VALUE and "=" not in args[i]) else 1
    rest = list(args[i:])
    return rest, bool(rest) and rest[0] == "compose"


COMPOSE_GLOBAL_FLAGS = {"--project-name": "v", "--file": "v", "--profile": "v", "--env-file": "v",
                        "--project-directory": "v", "--ansi": "v", "--progress": "v", "--parallel": "v",
                        "--dry-run": "b", "--compatibility": "b", "--all-resources": "b", "--help": "b",
                        "--verbose": "b", "--no-ansi": "b"}
COMPOSE_GLOBAL_SHORT = {"p": "--project-name", "f": "--file"}
# Compose's global options are persistent: they are also read after the subcommand. Only these subcommands define
# a short -f or -p of their own (logs -f is --follow, run -p is --publish).
LATE_LONG = {"--file", "--project-name", "--env-file", "--project-directory", "--profile"}
LATE_LOCAL = {"run": {"p"}}  # and every subcommand whose own flag list has -f or -p (COMPOSE_SUB_SHORT)


def _compose_globals(argv):
    """([(flag, value)], subcommand, its args) of `compose ...`, or ComposeUnknown for an option the gate does not
    know (advisor review of df537df: -fX and -pX were not read, so an attached file or project went unseen)."""
    try:
        got, ops = _parse("docker compose", list(argv[1:]), COMPOSE_GLOBAL_FLAGS, COMPOSE_GLOBAL_SHORT,
                          interspersed=False)
    except DockerRefused as e:
        raise ComposeUnknown(str(e)) from None
    return got, (ops[0] if ops else ""), ops[1:]


def late_compose_globals(sub, args):
    """The reason a Compose global option comes after the subcommand, or None. Compose reads -f, -p, --env-file,
    --project-directory and --profile there too, so `-p test down -p live` acts on the live project."""
    for t in args:
        if t == "--":
            break
        if not t.startswith("-") and sub in ("exec", "run"):
            break  # the service, then the command run in it: Compose stops reading its options there
        if t.startswith("--"):
            if t.split("=", 1)[0] in LATE_LONG:
                return ("docker compose %s %s: put Compose's global options (-f, -p, --env-file, --project-directory, "
                        "--profile) before the subcommand; after it they are read too, and the gate checks only one "
                        "place" % (sub, t))
        elif t.startswith("-") and t != "-":
            for c in t[1:]:
                if c in "pf" and c not in LATE_LOCAL.get(sub, set()) and c not in COMPOSE_SUB_SHORT.get(sub, {}):
                    return ("docker compose %s %s: -%s after the subcommand is Compose's global -%s (%s); put it "
                            "before the subcommand" % (sub, t, c, c, "the project" if c == "p" else "a Compose file"))
                if not c.isalpha():
                    break  # an attached value (-t10)
    return None


def _compose_parts(argv, env):
    """(project or None, computed?, subcommand, sub args, files, project dir) of `compose ...`. ComposeUnknown for
    an unknown global option."""
    got, sub, rest = _compose_globals(argv)
    proj, files, pdir = None, [], None
    for n, v in got:
        if n == "--project-name":
            proj = str(v)
        elif n == "--file":
            files.append(str(v))
        elif n == "--project-directory":
            pdir = str(v)
    if proj is None and env.get("COMPOSE_PROJECT_NAME"):
        proj = env["COMPOSE_PROJECT_NAME"]
    computed = proj is not None and bool(re.search(r"[$`]", proj))
    return proj, computed, sub, rest, files, pdir


DEFAULT_FILES = (("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"),
                 ("compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
                  "docker-compose.override.yml"))


def _compose_env_files(argv):
    """The --env-file values of `compose ...` (they replace the project directory's .env)."""
    try:
        got, _sub, _rest = _compose_globals(argv)
    except ComposeUnknown:
        return []
    return [str(v) for n, v in got if n == "--env-file"]


def _env_vars(p):
    """KEY=VALUE lines of an env file (quotes removed), as Compose reads them for COMPOSE_*."""
    out = {}
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
                if m:
                    v = m.group(2)
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                        v = v[1:-1]
                    out[m.group(1)] = v
    except OSError:
        pass
    return out


COMPOSE_SETTING = re.compile(r"^\s*(?:export\s+)?['\"]?(COMPOSE_FILE|COMPOSE_ENV_FILES|COMPOSE_PATH_SEPARATOR)"
                             r"['\"]?\s*[=:]")


def compose_file_setting(p):
    """(line number, name) of the first COMPOSE_FILE (or COMPOSE_ENV_FILES, COMPOSE_PATH_SEPARATOR) line of an env
    file, in any form Compose's reader accepts (KEY=, KEY:, export, quotes, a comment after it), or None. 0.11 advisor
    review of 8fd2039: these lines were parsed, and `COMPOSE_FILE=x # y`, quoted values with a comment and
    `COMPOSE_FILE: x` were misread, so the file they chose went unchecked. Now any such line is refused."""
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                # advisor review of df537df: a BOM (or another invisible format character) before the name hid it
                line = "".join(c for c in line if unicodedata.category(c) != "Cf")
                m = COMPOSE_SETTING.match(line)
                if m:
                    return n, m.group(1)
    except OSError:
        pass
    return None


def _compose_files(files, pdir, ccwd, env_files=()):
    """The Compose files `docker compose` would read, found as Compose finds them: -f; else COMPOSE_FILE from the
    environment, the --env-file files or the project directory's .env; else compose.yaml and its override in the
    project directory or the nearest parent that has one. 0.11 advisor review, point 2: before, only the -f files or
    the project directory itself were looked at, so COMPOSE_FILE in .env or a parent's compose.yaml went unread.
    Raises ComposeUnknown when the files are only known at run time."""
    ccwd = ccwd or "/"
    base = os.path.join(ccwd, pdir) if pdir else ccwd
    if files:
        if any(re.search(r"[$`]", f) for f in files):
            raise ComposeUnknown("a Compose file named only at run time")
        return [os.path.join(ccwd, f) for f in files]
    envs = {}
    for ef in env_files or [os.path.join(base, ".env")]:
        if re.search(r"[$`]", ef):
            raise ComposeUnknown("an --env-file named only at run time")
        envs.update(_env_vars(os.path.join(ccwd, ef)))
    for ef in env_files or [os.path.join(base, ".env")]:
        hit = compose_file_setting(os.path.join(ccwd, ef))
        if hit:
            raise ComposeUnknown("%s sets %s (line %d), which chooses Compose files the gate would have to guess; "
                                 "remove it and name the files with -f" % (os.path.basename(ef), hit[1], hit[0]))
    for k in ("COMPOSE_FILE", "COMPOSE_ENV_FILES"):
        if os.environ.get(k):
            raise ComposeUnknown("%s is set in the environment; name the Compose files with -f" % k)
    d = os.path.realpath(base)
    while True:
        out = []
        for group in DEFAULT_FILES:
            for n in group:
                if os.path.isfile(os.path.join(d, n)):
                    out.append(os.path.join(d, n))
                    break
        if out:
            return out
        parent = os.path.dirname(d)
        if parent == d:
            return []
        d = parent


def _load(p):
    """The Compose file as a mapping, or None when the gate cannot model it (load_compose says why)."""
    doc, why = load_compose(p)
    return None if why else doc


# 0.11 advisor review, point 2: a Compose file the gate cannot model is refused, never passed unread. Compose
# accepts YAML the gate's parser does not model: tags (!reset, !override), anchors, aliases and `<<:` merge keys,
# flow mappings ({...}). The parser fails on some of them and reads others as plain strings, so a provider service
# or a live volume could sit where no check looks. Flow sequences of plain scalars (["CMD", "pg_isready"]) are the
# common case and are read as lists.
class ComposeUnknown(Exception):
    pass


_BLOCK = re.compile(r"(?:^|:|-)\s*[|>][+-]?[0-9]?\s*$")


def _bare(line):
    """The line without its quoted parts and its comment (YAML quoting: '' inside single, \\ inside double)."""
    out, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        if c in "'\"" and (i == 0 or line[i - 1] in " \t:-[{,"):
            j = i + 1
            while j < n:
                if c == "'" and line[j] == "'" and j + 1 < n and line[j + 1] == "'":
                    j += 2
                    continue
                if c == '"' and line[j] == "\\":
                    j += 2
                    continue
                if line[j] == c:
                    break
                j += 1
            out.append("Q")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


_UNMODELLED = ((re.compile(r"(?:^|[\s\[,])&[A-Za-z0-9_.-]"), "a YAML anchor (&name)"),
               (re.compile(r"(?:^|[\s\[,:])\*[A-Za-z0-9_.-]"), "a YAML alias (*name)"),
               (re.compile(r"(?:^|\s)<<\s*:"), "a YAML merge key (<<:)"),
               (re.compile(r"(?:^|[\s\[,:])![A-Za-z!<]"), "a YAML tag such as !reset or !override"),
               (re.compile(r"(?:^\s*(?:-\s+)?|:\s+)\{(?!\s*\}\s*$)"), "a flow mapping ({...})"))


def _unmodelled(text):
    """(line number, what) of the first construct the gate's parser does not model, or None."""
    block, started = None, False
    for n, line in enumerate(text.split("\n"), 1):
        ind = len(line) - len(line.lstrip(" "))
        if block is not None:
            if not line.strip() or ind > block:
                continue
            block = None
        bare = _bare(line)
        if not bare.strip():
            continue
        if bare.strip() in ("---", "..."):
            if started:
                return n, "a second YAML document"
            continue
        started = True
        if "\t" in line[:ind + 1]:
            return n, "a tab in the indentation"
        for rx, what in _UNMODELLED:
            if rx.search(bare):
                return n, what
        if _BLOCK.search(bare):
            # 0.11 advisor review of 8fd2039: the text of `- type: |-` is indented past `type`, not past the dash;
            # measuring from the dash skipped the sibling keys below it (an anchor there went unseen)
            lead = re.match(r"^(\s*(?:-\s+)*)", bare).group(1)
            block = ind if re.match(r"^\s*(?:-\s+)*-\s*[|>]", bare) else len(lead)
    return None


def _flow_seq(v):
    """[...] of plain scalars as a list, else None."""
    inner = v.strip()[1:-1]
    items, cur, q, i = [], "", None, 0
    while i < len(inner):
        c = inner[i]
        if q:
            if c == q:
                q = None
            elif c == "\\" and q == '"' and i + 1 < len(inner):
                i += 1
                cur += inner[i]
            else:
                cur += c
        elif c in "'\"":
            q = c
        elif c in "[]{}":
            return None
        elif c == ",":
            items.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    if q:
        return None
    if cur.strip() or items:
        items.append(cur.strip())
    return items


def _lists(v):
    """v with every flow sequence string made a list; raises ComposeUnknown for one the gate cannot read."""
    if isinstance(v, dict):
        return {k: _lists(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_lists(x) for x in v]
    if isinstance(v, str) and v.strip() in ("{}", "[]"):  # empty: nothing can hide in it
        return {} if v.strip() == "{}" else []
    if isinstance(v, str) and v.startswith("[") and v.rstrip().endswith("]"):
        got = _flow_seq(v)
        if got is None:
            raise ComposeUnknown("a flow sequence that holds a mapping or a sequence (%s)" % v[:60])
        return got
    if isinstance(v, str) and v.startswith(("[", "{")):
        raise ComposeUnknown("a flow collection the gate cannot read (%s)" % v[:60])
    return v


def load_compose(p):
    """(the Compose file as a mapping, None) or (None, why the gate cannot model it). A missing file is ({}, None)
    only to the callers that check existence first; here it is a refusal like any unreadable file."""
    from .v1 import hlib
    name = os.path.basename(p)
    try:
        with open(p, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        return None, "%s cannot be read (%s)" % (name, e.__class__.__name__)
    if text.startswith("\ufeff"):
        text = text[1:]  # YAML readers skip a leading byte order mark (advisor review of df537df)
    for n, line in enumerate(text.split("\n"), 1):
        hid = [c for c in line if unicodedata.category(c) == "Cf"]
        if hid:
            return None, ("%s line %d holds an invisible character (U+%04X), so what Compose reads is not what the "
                          "file shows" % (name, n, ord(hid[0])))
    bad = _unmodelled(text)
    if bad:
        return None, "%s line %d uses %s, which the gate's Compose reader does not model" % (name, bad[0], bad[1])
    try:
        doc = hlib.parse_yaml(text)
        doc = _lists(doc)
    except ComposeUnknown as e:
        return None, "%s uses %s" % (name, e)
    except Exception as e:  # noqa: BLE001
        return None, "%s is not YAML the gate can read (%s)" % (name, e)
    if not isinstance(doc, dict):
        return None, "%s is not a Compose mapping" % name
    return doc, None


def compose_refusal(why):
    return ("%s. The gate cannot check what Compose would run from it, so it is refused; write it in plain block "
            "YAML (no anchors, merge keys, tags or flow mappings)" % why)


def _compose_file_reason(paths, ccwd, root, live, proj, services=True, pdir=None):
    """Refusal for the Compose files a command of a project that is not live would use, or None. 0.11 advisor review
    of 8fd2039: the shared walker (gate/composewalk.py) checks every file, included and extended ones too, against
    the allowlist; then the live set: a volume that is a live stack's (by name, or external)."""
    from . import composewalk
    try:
        m = composewalk.walk(paths, _allowed_roots(root, ccwd), project_dir=pdir)
    except composewalk.Refused as e:
        return str(e)
    for path, key, spec in m.top("networks"):
        name = str(spec.get("name") or (key if spec.get("external") else ""))
        ext = spec.get("external")
        if isinstance(ext, dict) and ext.get("name"):
            name = str(ext["name"])
        if name and live and name not in ("bridge", "none", "default") and (
                live.name_network(name) or live.docker.live_network(name)[0]):
            return ("%s declares the live network %s (network %s); project %s's containers would reach the live "
                    "stack's database there" % (os.path.relpath(path, ccwd or "/"), name, key, proj or "(unnamed)"))
    for path, key, spec in m.top("volumes"):
        name = str(spec.get("name") or (key if spec.get("external") else ""))
        ext = spec.get("external")
        if isinstance(ext, dict) and ext.get("name"):
            name = str(ext["name"])
        if name and live and (live.name_volume(name) or live.docker.live_volume(name)[0]):
            return ("%s declares the live volume %s (volume %s); project %s would share it with the live stack"
                    % (os.path.relpath(path, ccwd or "/"), name, key, proj or "(unnamed)"))
    return None


# ---------------------------------------------------------------- the Docker allowlist (advisor review of 8fd2039, B)
# docker run, create, build, cp, exec, volume create, load and import are parsed as Docker's flag parser does
# (combined short flags such as -itv, attached values such as -dv/x or -v=/x, --flag=value) and checked against the
# flags below. A flag that is not listed is refused by name. b: takes no value; v: takes one.
class DockerRefused(Exception):
    pass


RUN_FLAGS = {
    "--rm": "b", "--detach": "b", "--interactive": "b", "--tty": "b", "--publish-all": "b", "--init": "b",
    "--read-only": "b", "--no-healthcheck": "b", "--oom-kill-disable": "b", "--sig-proxy": "b", "--quiet": "b",
    "--disable-content-trust": "b", "--help": "b", "--privileged": "b",
    "--attach": "v", "--add-host": "v", "--annotation": "v", "--blkio-weight": "v", "--cap-drop": "v",
    "--cap-add": "v", "--cpu-period": "v", "--cpu-quota": "v", "--cpu-rt-period": "v", "--cpu-rt-runtime": "v",
    "--cpu-shares": "v", "--cpus": "v", "--cpuset-cpus": "v", "--cpuset-mems": "v", "--detach-keys": "v",
    "--dns": "v", "--dns-option": "v", "--dns-opt": "v", "--dns-search": "v", "--domainname": "v",
    "--entrypoint": "v", "--env": "v", "--env-file": "v", "--expose": "v", "--group-add": "v", "--health-cmd": "v",
    "--health-interval": "v", "--health-retries": "v", "--health-start-period": "v", "--health-start-interval": "v",
    "--health-timeout": "v", "--hostname": "v", "--ip": "v", "--ip6": "v", "--label": "v", "--label-file": "v",
    "--link": "v", "--log-driver": "v", "--log-opt": "v", "--mac-address": "v", "--memory": "v",
    "--memory-reservation": "v", "--memory-swap": "v", "--memory-swappiness": "v", "--kernel-memory": "v",
    "--mount": "v", "--name": "v", "--network": "v", "--net": "v", "--network-alias": "v", "--net-alias": "v",
    "--oom-score-adj": "v", "--pids-limit": "v", "--platform": "v", "--publish": "v", "--pull": "v",
    "--restart": "v", "--shm-size": "v", "--stop-signal": "v", "--stop-timeout": "v", "--tmpfs": "v",
    "--ulimit": "v", "--user": "v", "--volume": "v", "--volumes-from": "v", "--workdir": "v", "--security-opt": "v",
    "--ipc": "v", "--pid": "v", "--uts": "v", "--userns": "v", "--cgroupns": "v", "--cidfile": "v",
    "--isolation": "v"}
RUN_SHORT = {"d": "--detach", "i": "--interactive", "t": "--tty", "P": "--publish-all", "q": "--quiet",
             "a": "--attach", "c": "--cpu-shares", "e": "--env", "h": "--hostname", "l": "--label", "m": "--memory",
             "p": "--publish", "u": "--user", "v": "--volume", "w": "--workdir"}
BUILD_FLAGS = {
    "--no-cache": "b", "--pull": "b", "--quiet": "b", "--load": "b", "--push": "b", "--rm": "b", "--force-rm": "b",
    "--compress": "b", "--squash": "b", "--disable-content-trust": "b", "--help": "b", "--check": "b",
    "--tag": "v", "--target": "v", "--build-arg": "v", "--label": "v", "--platform": "v", "--progress": "v",
    "--add-host": "v", "--no-cache-filter": "v", "--shm-size": "v", "--ulimit": "v", "--memory": "v",
    "--memory-swap": "v", "--cpu-shares": "v", "--cpu-period": "v", "--cpu-quota": "v", "--cpuset-cpus": "v",
    "--cpuset-mems": "v", "--isolation": "v", "--provenance": "v", "--sbom": "v", "--attest": "v",
    "--annotation": "v", "--call": "v", "--network": "v", "--metadata-file": "v", "--iidfile": "v", "--output": "v",
    "--cache-from": "v", "--cache-to": "v", "--secret": "v", "--file": "v", "--build-context": "v"}
BUILD_SHORT = {"q": "--quiet", "t": "--tag", "m": "--memory", "c": "--cpu-shares", "o": "--output", "f": "--file"}
CP_FLAGS = {"--archive": "b", "--follow-link": "b", "--quiet": "b", "--help": "b"}
CP_SHORT = {"a": "--archive", "L": "--follow-link", "q": "--quiet"}
EXEC_FLAGS = {"--detach": "b", "--interactive": "b", "--tty": "b", "--privileged": "b", "--help": "b", "--env": "v",
              "--env-file": "v", "--user": "v", "--workdir": "v", "--detach-keys": "v"}
EXEC_SHORT = {"d": "--detach", "i": "--interactive", "t": "--tty", "e": "--env", "u": "--user", "w": "--workdir"}
VOLUME_CREATE_FLAGS = {"--driver": "v", "--label": "v", "--name": "v", "--opt": "v", "--help": "b"}
VOLUME_CREATE_SHORT = {"d": "--driver", "o": "--opt"}
LOAD_FLAGS = {"--input": "v", "--quiet": "b", "--platform": "v", "--help": "b"}
LOAD_SHORT = {"i": "--input", "q": "--quiet"}
IMPORT_FLAGS = {"--change": "v", "--message": "v", "--platform": "v", "--help": "b"}
IMPORT_SHORT = {"c": "--change", "m": "--message"}
SAVE_FLAGS = {"--output": "v", "--platform": "v", "--help": "b"}
EXPORT_FLAGS = {"--output": "v", "--help": "b"}
COMPOSE_RUN_FLAGS = {
    "--build": "b", "--detach": "b", "--interactive": "b", "--tty": "b", "--no-TTY": "b", "--no-deps": "b",
    "--rm": "b", "--service-ports": "b", "--use-aliases": "b", "--quiet": "b", "--quiet-pull": "b",
    "--remove-orphans": "b", "--quiet-build": "b", "--help": "b", "--cap-add": "v", "--cap-drop": "v",
    "--entrypoint": "v", "--env": "v", "--env-from-file": "v", "--label": "v", "--name": "v", "--publish": "v",
    "--pull": "v", "--user": "v", "--volume": "v", "--workdir": "v"}
COMPOSE_RUN_SHORT = {"d": "--detach", "i": "--interactive", "t": "--tty", "T": "--no-TTY", "P": "--service-ports",
                     "q": "--quiet", "e": "--env", "l": "--label", "p": "--publish", "u": "--user", "v": "--volume",
                     "w": "--workdir"}
COMPOSE_EXEC_FLAGS = {"--detach": "b", "--interactive": "b", "--tty": "b", "--no-TTY": "b", "--help": "b",
                      "--privileged": "b", "--env": "v", "--user": "v", "--workdir": "v", "--index": "v"}
COMPOSE_EXEC_SHORT = {"d": "--detach", "i": "--interactive", "t": "--tty", "T": "--no-TTY", "e": "--env",
                      "u": "--user", "w": "--workdir"}
COMPOSE_CP_FLAGS = {"--archive": "b", "--follow-link": "b", "--all": "b", "--help": "b", "--index": "v"}
COMPOSE_CP_SHORT = {"a": "--archive", "L": "--follow-link"}
# advisor review of df537df (point 4): every Compose subcommand the guard allows has a flag list; a flag that is not
# listed is refused. R: refused with the reason given.
_H = {"--help": "b"}
COMPOSE_SUB_FLAGS = {
    "up": dict(_H, **{"--detach": "b", "--build": "b", "--no-build": "b", "--wait": "b", "--wait-timeout": "v",
                      "--force-recreate": "b", "--no-recreate": "b", "--no-deps": "b", "--remove-orphans": "b",
                      "--abort-on-container-exit": "b", "--abort-on-container-failure": "b", "--exit-code-from": "v",
                      "--attach": "v", "--attach-dependencies": "b", "--no-attach": "v", "--no-color": "b",
                      "--no-log-prefix": "b", "--no-start": "b", "--pull": "v", "--quiet-pull": "b",
                      "--quiet-build": "b", "--renew-anon-volumes": "b", "--scale": "v", "--timeout": "v",
                      "--timestamps": "b", "--always-recreate-deps": "b", "--menu": "b", "--watch": "b", "--yes": "b"}),
    "down": dict(_H, **{"--remove-orphans": "b", "--rmi": "v", "--timeout": "v", "--volumes": "b"}),
    "ps": dict(_H, **{"--all": "b", "--filter": "v", "--format": "v", "--no-trunc": "b", "--orphans": "b",
                      "--quiet": "b", "--services": "b", "--status": "v"}),
    "logs": dict(_H, **{"--follow": "b", "--index": "v", "--no-color": "b", "--no-log-prefix": "b", "--since": "v",
                        "--tail": "v", "--timestamps": "b", "--until": "v"}),
    "build": dict(_H, **{"--build-arg": "v", "--check": "b", "--memory": "v", "--no-cache": "b", "--print": "b",
                         "--provenance": "v", "--pull": "b", "--push": "b", "--quiet": "b", "--sbom": "v",
                         "--with-dependencies": "b", "--builder": "R", "--ssh": "R", "--secret": "R"}),
    "config": dict(_H, **{"--environment": "b", "--format": "v", "--hash": "v", "--images": "b", "--models": "b",
                          "--networks": "b", "--no-consistency": "b", "--no-env-resolution": "b",
                          "--no-interpolate": "b", "--no-normalize": "b", "--no-path-resolution": "b",
                          "--output": "v", "--profiles": "b", "--quiet": "b", "--resolve-image-digests": "b",
                          "--services": "b", "--variables": "b", "--volumes": "b", "--lock-image-digests": "R"}),
    "pull": dict(_H, **{"--ignore-buildable": "b", "--ignore-pull-failures": "b", "--include-deps": "b",
                        "--policy": "v", "--quiet": "b"}),
    "push": dict(_H, **{"--ignore-push-failures": "b", "--include-deps": "b", "--quiet": "b"}),
    "stop": dict(_H, **{"--timeout": "v"}),
    "start": dict(_H, **{"--wait": "b", "--wait-timeout": "v"}),
    "restart": dict(_H, **{"--no-deps": "b", "--timeout": "v"}),
    "images": dict(_H, **{"--format": "v", "--quiet": "b"}),
    "top": dict(_H),
    "port": dict(_H, **{"--index": "v", "--protocol": "v"}),
    "ls": dict(_H, **{"--all": "b", "--filter": "v", "--format": "v", "--quiet": "b"}),
    "version": dict(_H, **{"--format": "v", "--short": "b"}),
    "create": dict(_H, **{"--build": "b", "--force-recreate": "b", "--no-build": "b", "--no-recreate": "b",
                          "--pull": "v", "--quiet-pull": "b", "--remove-orphans": "b", "--scale": "v", "--yes": "b"}),
    "rm": dict(_H, **{"--force": "b", "--stop": "b", "--volumes": "b"}),
    "kill": dict(_H, **{"--remove-orphans": "b", "--signal": "v"}),
    "pause": dict(_H), "unpause": dict(_H),
    "wait": dict(_H, **{"--down-project": "b"}),
    "events": dict(_H, **{"--json": "b", "--since": "v", "--until": "v"}),
    "attach": dict(_H, **{"--detach-keys": "v", "--index": "v", "--no-stdin": "b", "--sig-proxy": "b"}),
    "scale": dict(_H, **{"--no-deps": "b"}),
    "stats": dict(_H, **{"--all": "b", "--format": "v", "--no-stream": "b", "--no-trunc": "b"}),
    "watch": dict(_H, **{"--no-up": "b", "--prune": "b", "--quiet": "b"}),
    "volumes": dict(_H, **{"--format": "v", "--quiet": "b"}),
    "commit": dict(_H, **{"--author": "v", "--change": "v", "--index": "v", "--message": "v", "--pause": "b"}),
    "export": dict(_H, **{"--index": "v", "--output": "v"}),
}
COMPOSE_SUB_SHORT = {
    "up": {"d": "--detach", "t": "--timeout", "V": "--renew-anon-volumes", "w": "--watch", "y": "--yes"},
    "down": {"t": "--timeout", "v": "--volumes"}, "ps": {"a": "--all", "q": "--quiet"},
    "logs": {"f": "--follow", "n": "--tail", "t": "--timestamps"}, "build": {"m": "--memory", "q": "--quiet"},
    "config": {"o": "--output", "q": "--quiet"}, "pull": {"q": "--quiet"}, "push": {"q": "--quiet"},
    "stop": {"t": "--timeout"}, "restart": {"t": "--timeout"}, "images": {"q": "--quiet"},
    "ls": {"a": "--all", "q": "--quiet"}, "version": {"f": "--format"}, "create": {"y": "--yes"},
    "rm": {"f": "--force", "s": "--stop", "v": "--volumes"}, "kill": {"s": "--signal"}, "stats": {"a": "--all"},
    "volumes": {"q": "--quiet"}, "commit": {"a": "--author", "c": "--change", "m": "--message", "p": "--pause"},
    "export": {"o": "--output"},
}
COMPOSE_REFUSED_FLAG = {
    "--builder": "selects a builder the gate does not know (a remote one builds elsewhere, with your files)",
    "--ssh": "forwards your SSH agent into the build",
    "--secret": "gives the build a host file the gate does not check",
    "--lock-image-digests": "asks the registries for every image and writes the digests into the model",
}
MOUNT_KEYS = {"type", "source", "src", "target", "destination", "dst", "readonly", "ro", "consistency",
              "bind-propagation", "bind-recursive", "bind-nonrecursive", "volume-nocopy", "volume-subpath",
              "tmpfs-size", "tmpfs-mode"}
DEFAULT_CAPS = {"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID", "SETFCAP",
                "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE"}
VOLUME_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
URL_CONTEXT = re.compile(r"^(?:https?://|git@|git://|github\.com/|docker-image://|oci-layout://|target:)")


def _parse(what, args, flags, short, interspersed=True):
    """([(long flag, value or True)], operands) as Docker parses them, or DockerRefused for a flag not listed."""
    got, ops, i = [], [], 0
    while i < len(args):
        t = args[i]
        if t == "--":
            ops += args[i + 1:]
            break
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            kind = flags.get(name)
            if kind is None:
                raise DockerRefused("%s %s is not on the gate's list of the flags it checks, so it is refused" % (
                    what, name))
            if kind == "b":
                got.append((name, val if eq else True))
            elif eq:
                got.append((name, val))
            elif i + 1 < len(args):
                got.append((name, args[i + 1]))
                i += 1
            else:
                raise DockerRefused("%s %s has no value" % (what, name))
        elif t.startswith("-") and t != "-":
            j = 1
            while j < len(t):
                c = t[j]
                name = short.get(c)
                if name is None:
                    raise DockerRefused("%s -%s is not on the gate's list of the flags it checks, so it is refused"
                                        % (what, c))
                if flags[name] == "b":
                    got.append((name, True))
                    j += 1
                    continue
                rest = t[j + 1:]
                if rest.startswith("="):
                    rest = rest[1:]
                if rest:
                    got.append((name, rest))
                elif i + 1 < len(args):
                    got.append((name, args[i + 1]))
                    i += 1
                else:
                    raise DockerRefused("%s -%s has no value" % (what, c))
                break
        else:
            ops.append(t)
            if not interspersed:
                ops += args[i + 1:]
                break
        i += 1
    return got, ops


def _vals(got, *names):
    return [str(v) for n, v in got if n in names]


FALSE_LITERALS = {"0", "f", "F", "false", "FALSE", "False"}  # Go's strconv.ParseBool


def _true(v):
    """A boolean flag's value counts as true unless it is literally false (advisor review of df537df:
    --privileged=$P or =yes passed as false)."""
    return not (v is False or str(v) in FALSE_LITERALS)


PWD_FLAGS = {"--volume", "--env-file", "--label-file", "--env-from-file"}
PWD_START = re.compile(r"^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)(?=/|:|$)")
_alone = [False]  # set by check(): the command line is this one docker command, run in the hook's folder


def _pwd_start(flag, v):
    """v with a leading $PWD read as ".", when the operator approved it (advisor review of df537df): only at the
    start of a host path (-v's source, --mount's src, an env or label file), only when the command is typed alone,
    and the path is then checked like any other. Otherwise v unchanged (and refused for its $)."""
    if not _alone[0]:
        return v
    if flag in PWD_FLAGS:
        return PWD_START.sub(".", v)
    if flag == "--mount":
        out = []
        for f in v.split(","):
            key, eq, val = f.partition("=")
            out.append(key + eq + PWD_START.sub(".", val) if eq and key.strip().lower() in ("src", "source") else f)
        return ",".join(out)
    return v


def _no_runtime(got, what, ops=None):
    """Advisor review of df537df (point 2): a variable or a command substitution among Docker's flags, or in the
    first operand (the image, or the service), is refused: unquoted, one word can become several flags at run time
    (`docker run $X alpine`, `-v $X`)."""
    for n, v in got:
        if isinstance(v, str) and re.search(r"[$`]", _pwd_start(n, v)):
            raise DockerRefused("%s %s %s is only known at run time; Docker runs outside the sandbox, so write the "
                                "value literally" % (what, n, v))
    if ops and re.search(r"[$`]", ops[0]):
        raise DockerRefused("%s %s: the image (or service) is only known at run time, and a variable before it can "
                            "become flags; write it literally" % (what, ops[0]))


def _csv_kv(v, what):
    """Docker reads --mount, --output, --secret and --cache-* as CSV (a field may be quoted) with keys in any case:
    {key: value}, or DockerRefused when it is not CSV Docker would read (advisor review of df537df)."""
    try:
        rows = list(csv.reader([v], strict=True))
    except csv.Error as e:
        raise DockerRefused("%s %r is not a list Docker reads the same way (%s)" % (what, v, e)) from None
    out = {}
    for field in (rows[0] if rows else []):
        k, eq, val = field.partition("=")
        k = k.strip().lower()
        if k in out:
            raise DockerRefused("%s %r names %s twice" % (what, v, k))
        out[k] = val if eq else ""
    return out


def _host(src, ccwd, root, what):
    """DockerRefused for a host path Docker reads or writes outside the product and temp, or the gate's own
    folders and key files. A leading $PWD, ${PWD}, $(pwd) or `pwd` is replaced once, here, so the root check and
    forbidden() see the same path (advisor review of 435c401: forbidden() was given the raw "$PWD/env")."""
    src = PWD_START.sub(".", src)
    why = _host_path_reason(src, ccwd, root, what)
    if why:
        raise DockerRefused(why)
    if ccwd is not None or src.startswith(("/", "~")):
        from . import composewalk
        ab = os.path.realpath(os.path.join(ccwd or "/", os.path.expanduser(src)))
        bad = composewalk.forbidden(ab)
        if bad:
            raise DockerRefused("%s reaches %s, which is never given to Docker" % (what, bad))


def _live_ctr(op, live, what):
    if not live:
        return
    if re.search(r"[$`]", op):
        raise DockerRefused("%s a container named only at run time (%s). %s" % (what, op, TAIL))
    for rx in live.ctr_rx:
        if rx.match(op):
            raise DockerRefused("%s the live stack's container %s. %s" % (what, op, TAIL))
    hit, why = live.docker.live_container(op)
    if hit:
        raise DockerRefused("%s %s: %s. %s" % (what, op, why, TAIL))


def _live_net(op, live, what):
    if not live or op in ("bridge", "none", "default", ""):
        return
    if re.search(r"[$`]", op):
        raise DockerRefused("%s a network named only at run time (%s). %s" % (what, op, TAIL))
    if live.name_network(op):
        raise DockerRefused("%s the live stack's network %s: a container there reaches the live database. %s" % (
            what, op, TAIL))
    hit, why = live.docker.live_network(op)
    if hit:
        raise DockerRefused("%s %s: %s. %s" % (what, op, why, TAIL))


def _caps(vals, what):
    for v in vals:
        for cap in v.split(","):
            c = cap.strip().upper()
            c = c[4:] if c.startswith("CAP_") else c
            if c not in DEFAULT_CAPS:
                raise DockerRefused("%s --cap-add %s: only Docker's default capabilities may be added (the others "
                                    "reach the Docker VM's kernel)" % (what, cap))


def _secopts(vals, what):
    for v in vals:
        if not re.fullmatch(r"no-new-privileges(?:[:=]true)?", v):
            raise DockerRefused("%s --security-opt %s: only no-new-privileges is allowed" % (what, v))


def _bind(spec, ccwd, root, live, what):
    """-v src:dst[:opts]: a bind is a host path check; a named volume must not be live."""
    if "\\" in spec:
        raise DockerRefused("%s -v %s has a backslash; write the path plainly" % (what, spec))
    parts = spec.split(":")
    if len(parts) == 1:
        return  # an anonymous volume
    src = parts[0]
    if src.startswith(("/", ".", "~", "$")):
        _host(src, ccwd, root, "the bind mount %s" % spec)
        return
    if not VOLUME_NAME.fullmatch(src):
        raise DockerRefused("%s: %r is neither a host path nor a volume name Docker accepts (%s)" % (
            what, src, VOLUME_NAME.pattern))
    if live:
        if live.name_volume(src):
            raise DockerRefused("the container would mount the live stack's volume %s" % src)
        hit, why = live.docker.live_volume(src)
        if hit:
            raise DockerRefused("the container would mount a volume the hook cannot clear: %s" % why)


def _mount(spec, ccwd, root, live, what):
    kv = {}
    for k, v in _csv_kv(spec, "%s --mount" % what).items():
        if k not in MOUNT_KEYS:
            raise DockerRefused("%s --mount %s: the key %s is not on the gate's list (volume-opt and volume-driver "
                                "can bind any host path), so it is refused" % (what, spec, k))
        kv[k] = v
    typ = kv.get("type") or "volume"
    src = kv.get("source") or kv.get("src") or ""
    if typ == "bind":
        if not src:
            raise DockerRefused("%s --mount %s: a bind mount without a source" % (what, spec))
        _host(src, ccwd, root, "the bind mount %s" % spec)
    elif typ == "volume":
        if src:
            _bind("%s:/x" % src, ccwd, root, live, what)
    elif typ != "tmpfs":
        raise DockerRefused("%s --mount type=%s: only bind, volume and tmpfs are allowed" % (what, typ))


def _ns(got, live, what):
    for flag in ("--network", "--net", "--ipc", "--pid", "--uts", "--userns", "--cgroupns"):
        for v in _vals(got, flag):
            if v == "host":
                raise DockerRefused("%s %s=host shares the Docker VM's %s with the container, past the hook" % (
                    what, flag, flag.lstrip("-")))
            if v.startswith("container:"):
                _live_ctr(v.split(":", 1)[1], live, "%s %s joins" % (what, flag))


def _run_reason(sargs, ccwd, root, live, what="docker run"):
    """Refusal for docker run/create (or container run/create), or None."""
    try:
        got, ops = _parse(what, sargs, RUN_FLAGS, RUN_SHORT, interspersed=False)
        _no_runtime(got, what, ops)
        _ns(got, live, what)  # host and container:<live> first (advisor review of df537df, point 9)
        for v in _vals(got, "--network", "--net"):
            name = _csv_kv(v, "%s --network" % what).get("name", "") if "=" in v else v
            if not name.startswith("container:"):
                _live_net(name, live, "%s --network" % what)
        for v in _vals(got, "--privileged"):
            if _true(v):
                raise DockerRefused("%s --privileged gives a container the Docker VM's root, past the hook" % what)
        _caps(_vals(got, "--cap-add"), what)
        _secopts(_vals(got, "--security-opt"), what)
        _ns(got, live, what)
        for v in _vals(got, "--volume"):
            _bind(v, ccwd, root, live, what)
        for v in _vals(got, "--mount"):
            _mount(v, ccwd, root, live, what)
        for flag in ("--env-file", "--label-file", "--cidfile"):
            for v in _vals(got, flag):
                _host(v, ccwd, root, "%s %s %s" % (what, flag, v))
        for v in _vals(got, "--volumes-from"):
            _live_ctr(v.split(":", 1)[0], live, "%s --volumes-from" % what)
    except DockerRefused as e:
        return str(e)
    return None


def _build_reason(sargs, ccwd, root, what="docker build"):
    try:
        got, ops = _parse(what, sargs, BUILD_FLAGS, BUILD_SHORT)
        _no_runtime(got, what)
        for v in _vals(got, "--network"):
            if v not in ("default", "none"):
                raise DockerRefused("%s --network %s: only default or none" % (what, v))
        for v in _vals(got, "--file"):
            if v != "-":
                _host(v, ccwd, root, "%s -f %s" % (what, v))
        for v in _vals(got, "--metadata-file", "--iidfile"):
            _host(v, ccwd, root, "%s output to %s" % (what, v))
        for v in _vals(got, "--output"):
            if "=" not in v and "," not in v:
                dest = v
            else:
                dest = _csv_kv(v, "%s --output" % what).get("dest")
            if dest and dest != "-":
                _host(dest, ccwd, root, "%s output to %s" % (what, dest))
        for flag in ("--cache-from", "--cache-to"):
            for v in _vals(got, flag):
                if "=" not in v:
                    continue  # an image reference
                kv = _csv_kv(v, "%s %s" % (what, flag))
                for key in ("src", "dest"):
                    if kv.get(key):
                        _host(kv[key], ccwd, root, "%s %s" % (what, flag))
        for v in _vals(got, "--secret"):
            kv = _csv_kv(v, "%s --secret" % what)
            for key in ("src", "source"):
                if kv.get(key):
                    _host(kv[key], ccwd, root, "%s --secret %s" % (what, v))
        for v in _vals(got, "--build-context"):
            _n, _eq, src = v.partition("=")
            if src and not URL_CONTEXT.match(src):
                _host(src, ccwd, root, "%s --build-context %s" % (what, v))
        for ctx in ops[:1]:
            if ctx != "-" and not URL_CONTEXT.match(ctx):
                _host(ctx, ccwd, root, "%s context %s" % (what, ctx))
    except DockerRefused as e:
        return str(e)
    return None


def _ctr_side(op):
    """(container, path) when a cp operand names a container (name:path, no / before the colon), else None."""
    head, sep, tail = op.partition(":")
    if sep and head and "/" not in head and not op.startswith((".", "/", "~")):
        return head, tail
    return None


def _cp_reason(sargs, ccwd, root, live, what="docker cp", short=CP_SHORT, flags=CP_FLAGS, compose=False):
    try:
        _got, ops = _parse(what, sargs, flags, short)
        if len(ops) != 2:
            raise DockerRefused("%s takes a source and a destination" % what)
        for op in ops:
            side = _ctr_side(op)
            if side and re.search(r"[$`]", side[0]):
                raise DockerRefused("%s %s names a container only known at run time" % (what, op))
            if side:
                if not compose:
                    _live_ctr(side[0], live, "%s to or from" % what)
            elif op != "-":
                _host(op, ccwd, root, "%s %s" % (what, op))
    except DockerRefused as e:
        return str(e)
    return None


def _exec_reason(sargs, ccwd, root, live, what="docker exec"):
    try:
        got, ops = _parse(what, sargs, EXEC_FLAGS, EXEC_SHORT, interspersed=False)
        _no_runtime(got, what, ops)
        for v in _vals(got, "--privileged"):
            if _true(v):
                raise DockerRefused("%s --privileged gives the process the Docker VM's root" % what)
        for v in _vals(got, "--env-file"):
            _host(v, ccwd, root, "%s --env-file %s" % (what, v))
        if ops:
            _live_ctr(ops[0], live, "%s into" % what)
    except DockerRefused as e:
        return str(e)
    return None


def _volume_create_reason(sargs, what="docker volume create"):
    try:
        got, _ops = _parse(what, sargs, VOLUME_CREATE_FLAGS, VOLUME_CREATE_SHORT)
        _no_runtime(got, what)
        for v in _vals(got, "--driver"):
            if v != "local":
                raise DockerRefused("%s --driver %s: only the local driver is allowed" % (what, v))
        if _vals(got, "--opt"):
            raise DockerRefused("%s --opt is refused: the local driver's options (type, o, device) bind any host "
                                "path into the volume" % what)
    except DockerRefused as e:
        return str(e)
    return None


def _load_import_reason(sub, sargs, ccwd, root):
    try:
        if sub == "load":
            got, _ops = _parse("docker load", sargs, LOAD_FLAGS, LOAD_SHORT)
            for v in _vals(got, "--input"):
                _host(v, ccwd, root, "docker load -i %s" % v)
        else:
            _got, ops = _parse("docker import", sargs, IMPORT_FLAGS, IMPORT_SHORT)
            if ops and ops[0] != "-" and not re.match(r"^https?://", ops[0]):
                _host(ops[0], ccwd, root, "docker import %s" % ops[0])
    except DockerRefused as e:
        return str(e)
    return None


def _compose_sub_reason(sub, sargs, ccwd, root):
    """compose run, exec and cp: their flags, as for docker run, exec and cp; every other subcommand: its flag list
    (advisor review of df537df, point 4), with -o/--output an allowed host path."""
    try:
        if sub in COMPOSE_SUB_FLAGS:
            what = "docker compose %s" % sub
            got, _ops = _parse(what, sargs, COMPOSE_SUB_FLAGS[sub], COMPOSE_SUB_SHORT.get(sub, {}))
            for n, v in got:
                if COMPOSE_SUB_FLAGS[sub].get(n) == "R":
                    raise DockerRefused("%s %s %s, so it is refused" % (what, n, COMPOSE_REFUSED_FLAG[n]))
                if isinstance(v, str) and re.search(r"[$`]", v):
                    raise DockerRefused("%s %s %s is only known at run time; write it literally" % (what, n, v))
            for v in _vals(got, "--output"):
                if v != "-":
                    _host(v, ccwd, root, "%s output to %s" % (what, v))
        elif sub == "run":
            got, ops = _parse("docker compose run", sargs, COMPOSE_RUN_FLAGS, COMPOSE_RUN_SHORT,
                               interspersed=False)
            _no_runtime(got, "docker compose run", ops)
            _caps(_vals(got, "--cap-add"), "docker compose run")
            for v in _vals(got, "--volume"):
                _bind(v, ccwd, root, None, "docker compose run")
            for v in _vals(got, "--env-from-file"):
                _host(v, ccwd, root, "docker compose run --env-from-file %s" % v)
        elif sub == "exec":
            got, ops = _parse("docker compose exec", sargs, COMPOSE_EXEC_FLAGS, COMPOSE_EXEC_SHORT,
                               interspersed=False)
            _no_runtime(got, "docker compose exec", ops)
            for v in _vals(got, "--privileged"):
                if _true(v):
                    raise DockerRefused("docker compose exec --privileged gives the process the Docker VM's root")
        elif sub == "cp":
            why = _cp_reason(sargs, ccwd, root, None, "docker compose cp", COMPOSE_CP_SHORT, COMPOSE_CP_FLAGS,
                             compose=True)
            if why:
                raise DockerRefused(why)
    except DockerRefused as e:
        return str(e)
    return None


def _operands(sargs, value_flags):
    out, skip = [], False
    for t in sargs:
        if skip:
            skip = False
            continue
        if t.startswith("-"):
            if t.split("=", 1)[0] in value_flags and "=" not in t:
                skip = True
            continue
        out.append(t)
    return out


def _docker_reason(rest, ccwd, root, live):
    """Refusal for a plain docker command (rest starts at the subcommand), or None."""
    if not rest:
        return None
    sub, sargs = rest[0], rest[1:]
    if sub in ("container", "volume", "system", "image", "builder", "network", "buildx") and sargs:
        if sargs[0].startswith("-") and sargs[0] not in ("--help", "-h"):
            return ("docker %s %s: an option before the %s subcommand is refused (the gate reads the subcommand "
                    "right after docker %s)" % (sub, sargs[0], sub, sub))
        group, sub, sargs = sub, sargs[0], sargs[1:]
        if group == "buildx" and sub == "b":
            sub = "build"
    else:
        group = "container" if sub in CONTAINER_DESTROY | {"run", "create", "cp", "export", "exec", "attach",
                                                          "commit"} else ""
    if sub == "prune":
        if group in PRUNE and live:
            return ("docker %s prune removes stopped containers or unused volumes of any project, a stopped live stack's "
                    "included; it is refused while a stack is adopted (%s). %s" % (
                        group, ", ".join(sorted(live.base)), TAIL))
        return None
    if group == "container" and sub in ("run", "create"):
        return _run_reason(sargs, ccwd, root, live, "docker %s" % sub)
    if group == "container" and sub == "cp":
        return _cp_reason(sargs, ccwd, root, live)
    if group == "container" and sub == "exec":
        return _exec_reason(sargs, ccwd, root, live)
    if group == "container" and sub in ("attach", "commit", "export"):
        ops = _operands(sargs, {"-o", "--output", "-a", "--author", "-c", "--change", "-m", "--message",
                                "--detach-keys"})
        try:
            if ops:
                _live_ctr(ops[0], live, "docker %s of" % sub)
        except DockerRefused as e:
            return str(e)
    if sub == "build" and group in ("", "image", "buildx", "builder"):
        return _build_reason(sargs, ccwd, root, "docker %sbuild" % (group + " " if group else ""))
    if group == "volume" and sub == "create":
        return _volume_create_reason(sargs)
    if group in ("", "image") and sub in ("load", "import"):
        return _load_import_reason(sub, sargs, ccwd, root)
    if group in ("container", "image", "") and sub in ("export", "save"):
        # advisor review of df537df (point 5): the shared parser, so `save -qo /x` cannot slip past
        try:
            got, _ops = _parse("docker %s" % sub, sargs, SAVE_FLAGS if sub == "save" else EXPORT_FLAGS,
                               {"o": "--output"})
            for v in _vals(got, "--output", "--platform"):
                if re.search(r"[$`]", v):
                    raise DockerRefused("docker %s %s is only known at run time" % (sub, v))
            for v in _vals(got, "--output"):
                if v != "-":
                    _host(v, ccwd, root, "docker %s output to %s" % (sub, v))
        except DockerRefused as e:
            return str(e)
        return None
    if not live:
        return None
    if group == "container" and sub in CONTAINER_DESTROY:
        for op in _operands(sargs, CONTAINER_VALUE_FLAGS):
            if re.search(r"[$`]", op):
                return "docker %s on a container named only at run time (%s). %s" % (sub, op, TAIL)
            for rx in live.ctr_rx:
                if rx.match(op):
                    return "docker %s on the live stack's container %s. %s" % (sub, op, TAIL)
            hit, why = live.docker.live_container(op)
            if hit:
                return "docker %s %s: %s. %s" % (sub, op, why, TAIL)
        return None
    if group == "network" and sub in ("connect", "disconnect", "rm", "remove"):
        try:
            ops = _parse("docker network %s" % sub, sargs, NETWORK_FLAGS[sub if sub != "remove" else "rm"],
                         NETWORK_SHORT, interspersed=True)[1]
        except DockerRefused as e:
            return str(e)
        nets, ctrs = (ops[:1], ops[1:]) if sub in ("connect", "disconnect") else (ops, [])
        try:
            for op in nets:
                _live_net(op, live, "docker network %s on" % sub)
            for op in ctrs:
                _live_ctr(op, live, "docker network %s of" % sub)
        except DockerRefused as e:
            return str(e)
        return None
    if group == "volume" and sub in ("rm", "remove"):
        for op in _operands(sargs, set()):
            if re.search(r"[$`]", op):
                return "docker volume %s on a volume named only at run time (%s). %s" % (sub, op, TAIL)
            if live.name_volume(op):
                return "docker volume %s on the live stack's volume %s (the operator's data). %s" % (sub, op, TAIL)
            hit, why = live.docker.live_volume(op)
            if hit:
                return "docker volume %s %s: %s. %s" % (sub, op, why, TAIL)
    return None


def _compose_reason(argv, env, ccwd, root, live):
    try:
        proj, computed, sub, sargs, files, pdir = _compose_parts(argv, env)
    except ComposeUnknown as e:
        return "%s; the gate reads only the Compose options it knows" % e
    late = late_compose_globals(sub, sargs)
    if late:
        return late
    if pdir is not None:
        if re.search(r"[$`]", pdir):
            return "docker compose --project-directory %s is only known at run time. %s" % (pdir, TAIL)
        try:
            _host(pdir, ccwd, root, "docker compose --project-directory %s" % pdir)
        except DockerRefused as e:
            return str(e)
    for ef in _compose_env_files(argv):  # Compose reads them for interpolation: values reach the containers
        try:
            _host(ef, ccwd, root, "docker compose --env-file %s" % ef)
        except DockerRefused as e:
            return str(e)
    if sub in COMPOSE_DESTROY | {"build", "exec", "cp", "config", "pull", "push"}:
        try:
            paths = _compose_files(files, pdir, ccwd, _compose_env_files(argv))
        except ComposeUnknown as e:
            return "docker compose %s: %s; the gate cannot tell which Compose files it would read. %s" % (sub, e, TAIL)
        why = _compose_file_reason(paths, ccwd, root, live, proj, services=sub in COMPOSE_CREATES,
                                   pdir=os.path.join(ccwd or "/", pdir) if pdir else None)
        if why:
            return why
    why = _compose_sub_reason(sub, sargs, ccwd, root)
    if why:
        return why
    if not live:
        return None
    if computed:
        if sub not in COMPOSE_READ:
            return "docker compose %s on a project named only at run time (%s). %s" % (sub, proj, TAIL)
        return None
    if proj is not None and proj in live.projects:
        if sub not in COMPOSE_READ:
            return "docker compose %s on the live stack %s; against a live project only %s run. %s" % (
                sub or "(no subcommand)", proj, ", ".join(sorted(COMPOSE_READ)), TAIL)
        return None
    if proj is None and sub in COMPOSE_DESTROY:
        return ("docker compose %s without naming its project (-p): the project would come from "
                "COMPOSE_PROJECT_NAME, the Compose file's name: or the directory, and can be the live stack (%s). %s"
                % (sub, ", ".join(sorted(live.base)), TAIL))
    return None


def _opstate_reason(cmd):
    """0.11 (item 3): a command naming the gate's own state directory (drill dumps, the registry) is refused."""
    from . import livestacks
    ops = os.path.realpath(livestacks.opstate_dir())
    home = os.path.realpath(os.path.expanduser("~"))
    forms = {ops, ops.replace(home, "~", 1), ops.replace(home, "$HOME", 1), "~/.config/moadix", "$HOME/.config/moadix",
             os.path.join(home, ".config", "moadix")}
    if any(f in (cmd or "") for f in forms):
        return "the command names the gate's own state directory (%s: drill dumps, the live-stack registry)" % ops
    from . import ledgerbackup  # 0.11 (item 4): the ledger backups, written by the gate only (operator addition 1)
    bd = os.path.realpath(ledgerbackup.backup_dir())
    forms = {bd, bd.replace(home, "~", 1), bd.replace(home, "$HOME", 1), "com~apple~CloudDocs/MOADIX",
             "CloudDocs/MOADIX"}
    if any(f in (cmd or "") for f in forms):
        return ("the command names the gate's ledger backup folder (%s): only the gate writes there, and bundles are "
                "never changed or removed by hand from a session" % bd)
    return None


def check(a, cwd, cmd=""):
    """The refusal for a Bash command (bashcls.analyse result), or None."""
    from . import state
    why = _opstate_reason(cmd)
    if why:
        return why
    verbs = {c[0] for c in a.get("commands") or []}
    if not ({"docker", "podman", "docker-compose"} & verbs) and not re.search(r"\b(?:docker|podman)\b", cmd or ""):
        return None
    root = state.find_root(cwd) if cwd else None
    live = Live(root)
    if a.get("opaque") and live and re.search(r"\b(?:docker|podman|docker-compose)\b", cmd or ""):
        names = sorted(live.projects, key=len, reverse=True)
        if any(re.search(r"(?<![A-Za-z0-9_-])%s(?![A-Za-z0-9])" % re.escape(n), cmd) for n in names) or re.search(
                r"\b(?:prune|rm|kill|stop|down|remove|volume)\b", cmd):
            return ("this command runs code the hook cannot see into (%s) and names Docker with a live stack or a "
                    "destructive verb; write it as plain commands. %s" % (a.get("opaque_why"), TAIL))
    envs = a.get("cmd_env") or []
    cmds = a.get("commands") or []
    _alone[0] = (len(cmds) == 1 and not a.get("opaque") and bool(cwd) and
                 os.path.realpath(cmds[0][2] or "") == os.path.realpath(cwd))
    for k, (verb, args, ccwd) in enumerate(cmds):
        if verb not in ("docker", "podman", "docker-compose"):
            continue
        env = envs[k] if k < len(envs) else {}
        rest, is_compose = _split_docker(verb, args)
        why = _compose_reason(rest, env, ccwd, root, live) if is_compose else _docker_reason(rest, ccwd, root, live)
        if why:
            return why
    return None
