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
  in every session (F1):
    - a container that gets the Docker socket, --privileged, --pid=host or SYS_ADMIN, in a run, a create or the
      Compose files of a run/up/create;
    - a bind mount, `docker cp` to the host, `save`/`export -o` or a build output whose host path is outside the
      session's product (or working tree) and the system temp directories.

The hook asks Docker for the live containers and volumes by label (two `docker ... --format` calls, 5 s). When Docker
cannot answer, every destructive command is refused: the hook cannot tell a live container from a test one.

check(a, cwd, cmd) returns the refusal or None. It never raises (the hook treats an error as a refusal anyway).
"""
import os
import re
import subprocess
import tempfile

from . import livestacks

LABEL = "com.docker.compose.project"
COMPOSE_READ = {"ps", "ls", "images", "top", "port", "version"}
COMPOSE_DESTROY = {"down", "rm", "stop", "kill", "up", "create", "run", "restart", "pause", "unpause", "start",
                   "scale", "watch"}
COMPOSE_CREATES = {"up", "create", "run", "start", "restart", "watch", "scale"}
CONTAINER_DESTROY = {"rm", "kill", "stop", "restart", "update", "rename", "pause", "unpause", "start"}
PRUNE = {"system", "volume", "container"}
DOCKER_GLOBAL_VALUE = {"-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--tlscacert",
                       "--tlscert", "--tlskey"}
COMPOSE_GLOBAL_VALUE = {"-p", "--project-name", "-f", "--file", "--profile", "--env-file", "--project-directory",
                        "--ansi", "--progress", "--parallel"}
CONTAINER_VALUE_FLAGS = {"-t", "--time", "-s", "--signal", "--cpus", "--cpu-shares", "-c", "--memory", "-m",
                         "--memory-swap", "--restart", "--cpuset-cpus", "--cpuset-mems", "--blkio-weight",
                         "--kernel-memory", "--memory-reservation", "--pids-limit", "--cpu-period", "--cpu-quota",
                         "--cpu-rt-period", "--cpu-rt-runtime", "--detach-keys", "--checkpoint",
                         "--checkpoint-dir"}
RUN_VALUE_FLAGS = {"-v", "--volume", "--mount", "--volumes-from", "--network", "--net", "--pid", "--ipc", "--cap-add",
                   "-e", "--env", "--env-file", "-w", "--workdir", "--name", "-p", "--publish", "-u", "--user",
                   "--entrypoint", "-l", "--label", "--platform", "--hostname", "-h", "--add-host", "--device",
                   "--tmpfs", "--userns", "--uts", "--cgroupns", "--security-opt", "--memory", "-m", "--cpus",
                   "--restart", "--log-driver", "--log-opt", "--pull", "--runtime", "--shm-size", "--stop-signal",
                   "--ulimit", "--dns", "--expose", "--label-file", "--cidfile", "--gpus", "--init-path"}
SOCKET = re.compile(r"docker\.sock|/var/run/docker|\.docker/run\b|/run/docker\.sock")
TAIL = ("stop or start the live stack with /moadix:stack stop|start; for a test stack, name its own project with "
        "-p <name>-test")


class _Docker(object):
    """The live containers and volumes, asked of Docker once per hook call. down: Docker did not answer."""

    def __init__(self, projects):
        self.projects = projects
        self.asked = False
        self.down = None
        self.containers = []  # (id, [names], project label)
        self.volumes = []  # (name, project label)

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
        fmt_c = "{{.ID}}\t{{.Names}}\t{{.Label \"%s\"}}" % LABEL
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
                                        (parts[2] if len(parts) > 2 else "").strip()))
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
    src = re.sub(r"^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)", ".", src)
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


def _mounts(args):
    """[(kind, source, raw)] for -v/--volume/--mount of a run/create: kind 'bind' or 'volume'."""
    out = []
    for j, t in enumerate(args):
        val, mount = None, False
        if t in ("-v", "--volume") and j + 1 < len(args):
            val = args[j + 1]
        elif t == "--mount" and j + 1 < len(args):
            val, mount = args[j + 1], True
        elif t.startswith("--volume="):
            val = t.split("=", 1)[1]
        elif t.startswith("--mount="):
            val, mount = t.split("=", 1)[1], True
        elif t.startswith("-v") and len(t) > 2 and not t.startswith("--"):
            val = t[2:]
        if val is None:
            continue
        if mount:
            kv = dict(x.split("=", 1) if "=" in x else (x, "") for x in val.split(","))
            src = kv.get("source") or kv.get("src") or ""
            typ = kv.get("type") or ("bind" if src.startswith(("/", ".", "~", "$")) else "volume")
            if typ in ("bind", "volume") and src:
                out.append((typ, src, val))
        else:
            src = val.split(":", 1)[0]
            if not src or ":" not in val:
                continue  # an anonymous volume
            out.append(("bind" if src.startswith(("/", ".", "~", "$")) else "volume", src, val))
    return out


def _flag_values(args, names):
    out = []
    for j, t in enumerate(args):
        for n in names:
            if t == n and j + 1 < len(args):
                out.append(args[j + 1])
            elif t.startswith(n + "="):
                out.append(t.split("=", 1)[1])
    return out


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


def _compose_parts(argv, env):
    """(project or None, computed?, subcommand, sub args, files, project dir) of `compose ...`."""
    i, proj, files, pdir = 1, None, [], None
    while i < len(argv) and argv[i].startswith("-"):
        name, eq, val = argv[i].partition("=")
        if name in COMPOSE_GLOBAL_VALUE:
            if not eq and i + 1 < len(argv):
                val = argv[i + 1]
                i += 1
            if name in ("-p", "--project-name"):
                proj = val
            elif name in ("-f", "--file"):
                files.append(val)
            elif name == "--project-directory":
                pdir = val
        i += 1
    sub = argv[i] if i < len(argv) else ""
    if proj is None and env.get("COMPOSE_PROJECT_NAME"):
        proj = env["COMPOSE_PROJECT_NAME"]
    computed = proj is not None and bool(re.search(r"[$`]", proj))
    return proj, computed, sub, argv[i + 1:], files, pdir


DEFAULT_FILES = (("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"),
                 ("compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
                  "docker-compose.override.yml"))


def _compose_env_files(argv):
    """The --env-file values of `compose ...` (they replace the project directory's .env)."""
    out, i = [], 1
    while i < len(argv) and argv[i].startswith("-"):
        name, eq, val = argv[i].partition("=")
        if name in COMPOSE_GLOBAL_VALUE and not eq and i + 1 < len(argv):
            val = argv[i + 1]
            i += 1
        if name == "--env-file":
            out.append(val)
        i += 1
    return out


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
    cf = os.environ.get("COMPOSE_FILE") or envs.get("COMPOSE_FILE")
    if cf:
        if re.search(r"[$`]", cf) or cf.startswith("encrypted:"):
            raise ComposeUnknown("COMPOSE_FILE is only known at run time (%s)" % cf[:60])
        sep = os.environ.get("COMPOSE_PATH_SEPARATOR") or envs.get("COMPOSE_PATH_SEPARATOR") or ":"
        return [os.path.join(base, f) for f in cf.split(sep) if f]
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
            block = ind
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


def _compose_file_reason(paths, ccwd, root, live, proj, services=True):
    """Refusal for Compose files a run/up/create of a project that is not live would use, or None."""
    for p in paths:
        if not os.path.exists(p):
            continue  # Compose itself fails on a missing file
        doc, why = load_compose(p)
        if why:
            return compose_refusal(why)
        fdir = os.path.dirname(p)
        vols = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
        for key, spec in vols.items():
            spec = spec if isinstance(spec, dict) else {}
            name = str(spec.get("name") or (key if spec.get("external") else ""))
            ext = spec.get("external")
            if isinstance(ext, dict) and ext.get("name"):
                name = str(ext["name"])
            if name and live and (live.name_volume(name) or live.docker.live_volume(name)[0]):
                return ("%s declares the live volume %s (volume %s); project %s would share it with the live stack"
                        % (os.path.relpath(p, ccwd or "/"), name, key, proj or "(unnamed)"))
        svcs = doc.get("services") if isinstance(doc.get("services"), dict) and services else {}
        for sname, svc in svcs.items():
            if not isinstance(svc, dict):
                continue
            if svc.get("privileged") is True or str(svc.get("pid") or "") == "host":
                return "%s: service %s asks for %s, which gives a container the Docker VM's root" % (
                    os.path.relpath(p, ccwd or "/"), sname, "privileged" if svc.get("privileged") is True else
                    "pid: host")
            caps = [str(c).upper() for c in svc.get("cap_add") or []]
            if "SYS_ADMIN" in caps or "ALL" in caps:
                return "%s: service %s adds %s" % (os.path.relpath(p, ccwd or "/"), sname,
                                                  "SYS_ADMIN" if "SYS_ADMIN" in caps else "ALL")
            for v in svc.get("volumes") or []:
                if isinstance(v, dict):
                    typ, src = str(v.get("type") or ""), str(v.get("source") or "")
                else:
                    src = str(v).split(":", 1)[0] if ":" in str(v) else ""
                    typ = "bind" if src.startswith(("/", ".", "~", "$")) else "volume"
                if not src:
                    continue
                if typ == "bind":
                    why = _host_path_reason(src, fdir, root, "%s service %s's bind mount" % (
                        os.path.relpath(p, ccwd or "/"), sname))
                    if why:
                        return why
            for vf in svc.get("volumes_from") or []:
                ref = str(vf).split(":", 1)
                cname = ref[1] if ref[0] == "container" and len(ref) > 1 else None
                if cname and live and live.docker.live_container(cname)[0]:
                    return "%s: service %s takes volumes_from the live container %s" % (
                        os.path.relpath(p, ccwd or "/"), sname, cname)
    return None


def _run_reason(sargs, ccwd, root, live):
    """Refusal for docker run/create (or container run/create), or None."""
    for t in sargs:
        if t == "--privileged" or t.startswith("--privileged="):
            return "docker run --privileged gives a container the Docker VM's root, past the hook"
    for v in _flag_values(sargs, ("--pid", "--userns", "--uts")):
        if v == "host":
            return "docker run --pid/--userns/--uts=host gives a container the Docker VM's root, past the hook"
    for v in _flag_values(sargs, ("--cap-add",)):
        if v.upper() in ("SYS_ADMIN", "ALL", "CAP_SYS_ADMIN"):
            return "docker run --cap-add %s gives a container the Docker VM's root, past the hook" % v
    for typ, src, raw in _mounts(sargs):
        if typ == "bind":
            why = _host_path_reason(src, ccwd, root, "the bind mount %s" % raw)
            if why:
                return why
        elif live:
            if live.name_volume(src):
                return "the container would mount the live stack's volume %s" % src
            hit, why = live.docker.live_volume(src)
            if hit:
                return "the container would mount a volume the hook cannot clear: %s" % why
    if live:
        for v in _flag_values(sargs, ("--volumes-from",)):
            hit, why = live.docker.live_container(v.split(":", 1)[0])
            if hit:
                return "--volumes-from %s: %s" % (v, why)
        for v in _flag_values(sargs, ("--network", "--net", "--pid", "--ipc")):
            if v.startswith("container:"):
                hit, why = live.docker.live_container(v.split(":", 1)[1])
                if hit:
                    return "joining %s: %s" % (v, why)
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
        group, sub, sargs = sub, sargs[0], sargs[1:]
    else:
        group = "container" if sub in CONTAINER_DESTROY | {"run", "create", "cp", "export"} else ""
    if sub == "prune":
        if group in PRUNE and live:
            return ("docker %s prune removes stopped containers or unused volumes of any project, a stopped live stack's "
                    "included; it is refused while a stack is adopted (%s). %s" % (
                        group, ", ".join(sorted(live.base)), TAIL))
        return None
    if group == "container" and sub in ("run", "create"):
        return _run_reason(sargs, ccwd, root, live)
    if group == "container" and sub == "cp":
        ops = _operands(sargs, set())
        if len(ops) >= 2 and ":" in ops[0] and ":" not in ops[-1].split("/", 1)[0] and ops[-1] != "-":
            return _host_path_reason(ops[-1], ccwd, root, "docker cp to %s" % ops[-1])
        return None
    if (group in ("container", "image", "") and sub in ("export", "save")) or (sub == "build" and group in (
            "", "image", "buildx")):
        for v in _flag_values(sargs, ("-o", "--output", "--iidfile", "--metadata-file")):
            m = re.search(r"(?:^|,)dest=([^,]+)", v)
            dest = m.group(1) if m else (v if "=" not in v else None)
            if dest and dest != "-":
                why = _host_path_reason(dest, ccwd, root, "docker %s output to %s" % (sub, dest))
                if why:
                    return why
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
    proj, computed, sub, sargs, files, pdir = _compose_parts(argv, env)
    if sub in COMPOSE_DESTROY:
        try:
            paths = _compose_files(files, pdir, ccwd, _compose_env_files(argv))
        except ComposeUnknown as e:
            return "docker compose %s: %s; the gate cannot tell which Compose files it would read. %s" % (sub, e, TAIL)
        why = _compose_file_reason(paths, ccwd, root, live, proj, services=sub in COMPOSE_CREATES)
        if why:
            return why
    if sub == "run":
        for typ, src, raw in _mounts(sargs):
            if typ == "bind":
                why = _host_path_reason(src, ccwd, root, "the bind mount %s" % raw)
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
    for k, (verb, args, ccwd) in enumerate(a.get("commands") or []):
        if verb not in ("docker", "podman", "docker-compose"):
            continue
        env = envs[k] if k < len(envs) else {}
        rest, is_compose = _split_docker(verb, args)
        why = _compose_reason(rest, env, ccwd, root, live) if is_compose else _docker_reason(rest, ccwd, root, live)
        if why:
            return why
    return None
