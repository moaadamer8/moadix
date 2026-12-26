"""The one Compose walker (0.11 advisor review of 8fd2039, point B): destroy.py, mainguard.py and stackpin.py read
Compose files only through it, so the three cannot disagree.

It reads every Compose file the command names, then every file they include or extend, with the strict reader
(destroy.load_compose: no anchors, aliases, merge keys, tags or flow mappings), and checks each one against an
allowlist:

  - top-level keys: name, version, services, volumes, networks, secrets, configs, include, and x-* extensions;
  - service keys: the ones listed in SERVICE_KEYS, with the values the gate allows for the risky ones (privileged
    only false; cap_add only Docker's default capabilities; security_opt only no-new-privileges; no host or
    container: namespaces; no devices, API socket, provider, runtime or userns);
  - the keys of volumes, networks, secrets, configs, build, long-syntax mounts and include entries;
  - no backslash in any key or path (Compose decodes "\\x2f" in a double-quoted string; the gate's reader does not).

An unknown key is refused by name. Every host path Docker reads or writes through the files (bind sources, build
contexts and Dockerfiles, additional contexts, env files, label files, secrets and configs files, include and
extends files, develop.watch paths) must be inside the given roots, and is never the gate's operator state, its
ledger backups, or a .env.keys file or a directory that holds one. A named file that does not exist is refused.

walk(paths, roots) returns a Model, or raises Refused with the refusal text.
"""
import os
import re

TOP_KEYS = {"name", "version", "services", "volumes", "networks", "secrets", "configs", "include"}
SERVICE_KEYS = {
    "image", "build", "command", "entrypoint", "environment", "env_file", "ports", "expose", "depends_on",
    "healthcheck", "restart", "volumes", "networks", "working_dir", "user", "labels", "label_file", "container_name",
    "hostname", "domainname", "deploy", "develop", "profiles", "stop_signal", "stop_grace_period", "tty", "stdin_open",
    "init", "read_only", "tmpfs", "shm_size", "ulimits", "logging", "extra_hosts", "dns", "dns_search", "dns_opt",
    "mem_limit", "mem_reservation", "memswap_limit", "mem_swappiness", "cpus", "cpu_shares", "cpu_count",
    "cpu_percent", "cpu_period", "cpu_quota", "cpuset", "pids_limit", "platform", "pull_policy", "scale", "cap_drop",
    "cap_add", "security_opt", "extends", "secrets", "configs", "network_mode", "ipc", "volumes_from", "privileged",
    "attach", "annotations", "oom_score_adj", "oom_kill_disable", "group_add", "mac_address", "post_start",
    "pre_stop", "blkio_config", "links", "isolation"}
# Docker's default capabilities: adding one changes nothing a container can do to the VM
DEFAULT_CAPS = {"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID", "SETFCAP",
                "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE"}
VOLUME_KEYS = {"name", "external", "driver", "labels"}
NETWORK_KEYS = {"name", "external", "driver", "internal", "attachable", "labels", "ipam", "enable_ipv6",
                "enable_ipv4"}
SECRET_KEYS = {"file", "environment", "external", "name", "labels"}
CONFIG_KEYS = SECRET_KEYS | {"content"}
BUILD_KEYS = {"context", "dockerfile", "dockerfile_inline", "args", "secrets", "additional_contexts", "target",
              "network", "cache_from", "cache_to", "labels", "shm_size", "extra_hosts", "isolation", "tags",
              "platforms", "no_cache", "pull", "ulimits", "provenance", "sbom"}
MOUNT_KEYS = {"type", "source", "target", "read_only", "bind", "volume", "tmpfs", "consistency"}
MOUNT_SUB = {"bind": {"propagation", "create_host_path", "selinux"}, "volume": {"nocopy", "subpath"},
             "tmpfs": {"size", "mode"}}
INCLUDE_KEYS = {"path", "env_file", "project_directory"}
EXTENDS_KEYS = {"file", "service"}
REMOTE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|git@|oci:)", re.I)
URL_CONTEXT = re.compile(r"^(?:https?://|git@|git://|github\.com/|docker-image://|service:|target:|oci-layout://)")
SOCKET = re.compile(r"docker\.sock|/var/run/docker|\.docker/run\b|/run/docker\.sock")
# what the advice in a refusal tells the author to do
FIX = ("write the Compose files with only the keys and values the gate checks (docs/INSTALL.md, the stack "
       "rules), and keep every host path inside the product")


class Refused(Exception):
    pass


class Model(object):
    """Every file read, in order, as (path, doc, why); every host path referenced, as Ref."""

    def __init__(self):
        self.files = []
        self.refs = []  # (abs path, why, kind, writable, file)

    def services(self):
        for path, doc, _why in self.files:
            svcs = doc.get("services") if isinstance(doc.get("services"), dict) else {}
            for name, svc in svcs.items():
                yield path, str(name), svc if isinstance(svc, dict) else {}

    def top(self, key):
        for path, doc, _why in self.files:
            v = doc.get(key)
            for name, spec in (v.items() if isinstance(v, dict) else []):
                yield path, str(name), spec if isinstance(spec, dict) else {}


def forbidden(ab, keys=True):
    """Why a host path is never given to Docker, or None: the gate's operator state, its ledger backups, a .env.keys
    file or a directory that holds one."""
    from . import ledgerbackup, livestacks
    for d, what in ((livestacks.opstate_dir(), "the gate's operator state"),
                    (ledgerbackup.backup_dir(), "the gate's ledger backups")):
        d = os.path.realpath(d)
        if ab == d or ab.startswith(d.rstrip("/") + "/") or d.startswith(ab.rstrip("/") + "/"):
            return "%s (%s)" % (what, d)
    if os.path.basename(ab) == ".env.keys":
        return "a dotenvx private key file"
    if keys and os.path.isdir(ab):
        hit = _holds_keys(ab)
        if hit:
            return "a directory that holds a dotenvx private key file (%s)" % hit
    return None


_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "target", "vendor"}


def _holds_keys(d, limit=200000):
    n = 0
    for dp, dns, fns in os.walk(d):
        dns[:] = [x for x in dns if x not in _SKIP]
        n += len(fns) + len(dns)
        if ".env.keys" in fns:
            return os.path.join(dp, ".env.keys")
        if n > limit:
            return "more than %d entries under %s, so the gate cannot rule one out" % (limit, d)
    return None


def host_path(src, base, roots, what, inside="the product or the temp directories", keys=True):
    """The absolute host path, or Refused."""
    if "\\" in src:
        raise Refused("%s %r has a backslash: Compose decodes escapes the gate's reader keeps as text, so the path it "
                      "would use is not the one checked; write the path plainly" % (what, src))
    if SOCKET.search(src):
        raise Refused("%s %r gives a container the Docker socket, which controls every container and volume on "
                      "this Mac" % (what, src))
    s = re.sub(r"^(?:\$PWD|\$\{PWD\})(?=/|$)", ".", src)
    if re.search(r"[$`]", s):
        raise Refused("%s %r is only known at run time; Docker runs outside the sandbox, so name it literally" % (
            what, src))
    ab = os.path.realpath(os.path.join(base, os.path.expanduser(s)))
    if not any(ab == r or ab.startswith(r.rstrip("/") + "/") for r in roots):
        raise Refused("%s %r reaches %s, outside %s. Docker runs outside the sandbox and would read or write it "
                      "there; use a path inside %s" % (what, src, ab, inside, inside))
    why = forbidden(ab, keys)
    if why:
        raise Refused("%s %r reaches %s, which is never given to Docker" % (what, src, why))
    return ab


def _no_backslash_keys(v, where):
    if isinstance(v, dict):
        for k, x in v.items():
            if "\\" in str(k):
                raise Refused("%s has the key %r with a backslash: Compose decodes it (\\x70 is p), the gate's "
                              "reader does not; write the key plainly" % (where, k))
            _no_backslash_keys(x, where)
    elif isinstance(v, list):
        for x in v:
            _no_backslash_keys(x, where)


def _keys(d, allowed, where):
    if not isinstance(d, dict):
        return
    for k in d:
        k = str(k)
        if k not in allowed and not k.startswith("x-"):
            raise Refused("%s has the key %r, which the gate does not check, so it is refused; %s" % (where, k, FIX))


def _strs(v, key="path"):
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return _strs(v.get(key)) if key in v else []
    if isinstance(v, list):
        out = []
        for x in v:
            out += _strs(x, key)
        return out
    return [str(v)]


def _false(v):
    return v is False or v is None


def walk(paths, roots, inside="the product or the temp directories", why="a Compose file", keys=True):
    """The Model of the Compose files `paths` (absolute), or Refused. roots: the real directories host paths may
    reach."""
    from .destroy import compose_refusal, load_compose
    roots = [os.path.realpath(r) for r in roots]
    m = Model()
    queue = [(p, why) for p in paths]
    seen = set()
    while queue:
        path, how = queue.pop(0)
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        rel = os.path.basename(path)
        host_path(path, "/", roots, "the Compose file", inside)
        if not os.path.isfile(real):
            raise Refused("the Compose file %s (%s) does not exist; a named Compose file that does not exist is "
                          "refused, not skipped" % (path, how))
        doc, bad = load_compose(path)
        if bad:
            raise Refused(compose_refusal(bad))
        base = os.path.dirname(real)
        _no_backslash_keys(doc, rel)
        _keys(doc, TOP_KEYS, rel)
        m.files.append((real, doc, how))

        def ref(p, what, kind, writable=False, b=base, rel=rel, real=real):
            ab = host_path(str(p), b, roots, "%s: %s" % (rel, what), inside, keys)
            m.refs.append((ab, what, kind, writable, real))
            return ab

        inc = doc.get("include")
        for item in (inc if isinstance(inc, list) else ([] if inc is None else [inc])):
            if isinstance(item, dict):
                _keys(item, INCLUDE_KEYS, "%s include" % rel)
                pd = item.get("project_directory")
                if pd is not None:
                    ref(pd, "include project_directory", "dir")
                for ef in _strs(item.get("env_file")):
                    ref(ef, "include env_file %s" % ef, "env_file")
                incs = _strs(item.get("path"))
            else:
                incs = _strs(item)
            for p in incs:
                if REMOTE.match(p):
                    raise Refused("%s includes %s, which is remote; the gate checks only files on this Mac" % (rel, p))
                queue.append((ref(p, "include %s" % p, "compose"), "included by %s" % rel))
        for top, allowed in (("volumes", VOLUME_KEYS), ("networks", NETWORK_KEYS), ("secrets", SECRET_KEYS),
                             ("configs", CONFIG_KEYS)):
            v = doc.get(top)
            if v is None:
                continue
            if not isinstance(v, dict):
                raise Refused("%s: top-level %s is not a mapping" % (rel, top))
            for name, spec in v.items():
                if spec is None:
                    continue
                if not isinstance(spec, dict):
                    raise Refused("%s: %s %s is not a mapping" % (rel, top, name))
                _keys(spec, allowed, "%s %s %s" % (rel, top, name))
                if top == "volumes" and spec.get("driver") not in (None, "local"):
                    raise Refused("%s: volume %s uses the driver %r; only the local driver without options is "
                                  "allowed" % (rel, name, spec.get("driver")))
                if top == "networks" and spec.get("driver") not in (None, "bridge"):
                    raise Refused("%s: network %s uses the driver %r; only bridge is allowed" % (
                        rel, name, spec.get("driver")))
                if top in ("secrets", "configs") and spec.get("file") is not None:
                    ref(spec["file"], "%s %s file" % (top, name), "file")
        svcs = doc.get("services")
        if svcs is not None and not isinstance(svcs, dict):
            raise Refused("%s: services is not a mapping" % rel)
        for name, svc in (svcs or {}).items():
            where = "%s service %s" % (rel, name)
            if svc is None:
                continue
            if not isinstance(svc, dict):
                raise Refused("%s is not a mapping" % where)
            if "provider" in svc:
                raise Refused("%s is a provider service; Compose runs its type as a program on this Mac outside the "
                              "sandbox" % where)
            _keys(svc, SERVICE_KEYS, where)
            _service(svc, where, ref, queue, rel)
    return m


def _service(svc, where, ref, queue, rel):
    if not _false(svc.get("privileged")):
        raise Refused("%s asks for privileged: %r; only privileged: false is allowed (a privileged container owns "
                      "the Docker VM)" % (where, svc.get("privileged")))
    for c in svc.get("cap_add") or []:
        cap = str(c).upper()
        cap = cap[4:] if cap.startswith("CAP_") else cap
        if cap not in DEFAULT_CAPS:
            raise Refused("%s adds the capability %s; only Docker's default capabilities may be added" % (where, c))
    for o in svc.get("security_opt") or []:
        if not re.match(r"^no-new-privileges(?:[:=]true)?$", str(o)):
            raise Refused("%s sets security_opt %r; only no-new-privileges is allowed" % (where, o))
    nm = str(svc.get("network_mode") or "")
    if nm and nm not in ("none", "bridge") and not nm.startswith("service:"):
        raise Refused("%s sets network_mode: %s; only none, bridge or service:<name> are allowed (host and "
                      "container: share another network namespace)" % (where, nm))
    ipc = str(svc.get("ipc") or "")
    if ipc and ipc not in ("private", "shareable") and not ipc.startswith("service:"):
        raise Refused("%s sets ipc: %s; only private, shareable or service:<name> are allowed" % (where, ipc))
    for vf in svc.get("volumes_from") or []:
        if str(vf).startswith("container:"):
            raise Refused("%s takes volumes_from %s, a container outside the project" % (where, vf))
    for hook in list(svc.get("post_start") or []) + list(svc.get("pre_stop") or []):
        if isinstance(hook, dict) and not _false(hook.get("privileged")):
            raise Refused("%s has a lifecycle hook with privileged: %r" % (where, hook.get("privileged")))
    ext = svc.get("extends")
    if isinstance(ext, dict):
        _keys(ext, EXTENDS_KEYS, "%s extends" % where)
        if ext.get("file") is not None:
            f = str(ext["file"])
            if REMOTE.match(f):
                raise Refused("%s extends %s, which is remote" % (where, f))
            queue.append((ref(f, "extends file %s" % f, "compose"), "extended by %s" % where))
    for ef in _strs(svc.get("env_file")):
        ref(ef, "%s env_file %s" % (where.split(" ", 1)[1], ef), "env_file")
    for lf in _strs(svc.get("label_file")):
        ref(lf, "%s label_file %s" % (where.split(" ", 1)[1], lf), "file")
    w = svc.get("develop")
    if isinstance(w, dict):
        for item in w.get("watch") or []:
            if isinstance(item, dict) and item.get("path") is not None:
                ref(item["path"], "%s develop.watch path" % where.split(" ", 1)[1], "dir")
    b = svc.get("build")
    if b is not None:
        _build(b, where, ref)
    for v in svc.get("volumes") or []:
        _mount(v, where, ref)


def _build(b, where, ref):
    sv = where.split(" ", 1)[1]
    if isinstance(b, str):
        b = {"context": b}
    if not isinstance(b, dict):
        raise Refused("%s: build is neither a path nor a mapping" % where)
    if b.get("ssh"):
        raise Refused("%s's build forwards your SSH agent (build.ssh); a build the agent wrote must not reach it" % where)
    _keys(b, BUILD_KEYS, "%s build" % where)
    ctx = str(b.get("context") or ".")
    cab = None
    if not URL_CONTEXT.match(ctx):
        cab = ref(ctx, "%s build context" % sv, "context")
    if b.get("dockerfile") is not None and cab:
        ref(os.path.join(cab, str(b["dockerfile"])) if not str(b["dockerfile"]).startswith("/") else b["dockerfile"],
            "%s build dockerfile" % sv, "dockerfile")
    if str(b.get("network") or "default") not in ("default", "none"):
        raise Refused("%s: build network %r; only default or none" % (where, b.get("network")))
    ac = b.get("additional_contexts")
    items = ac.items() if isinstance(ac, dict) else [tuple(str(x).split("=", 1)) for x in ac or []]
    for k, v in items:
        v = str(v)
        if not URL_CONTEXT.match(v):
            ref(v, "%s build additional context %s" % (sv, k), "context")
    for key, field in (("cache_from", "src"), ("cache_to", "dest")):
        for c in b.get(key) or []:
            c = str(c)
            if "type=local" in c:
                mm = re.search(r"(?:^|,)%s=([^,]+)" % field, c)
                if mm:
                    ref(mm.group(1), "%s build %s" % (sv, key), "dir", writable=key == "cache_to")


def _mount(v, where, ref):
    sv = where.split(" ", 1)[1]
    if isinstance(v, dict):
        _keys(v, MOUNT_KEYS, "%s volume" % where)
        typ = str(v.get("type") or "")
        if typ not in ("bind", "volume", "tmpfs"):
            raise Refused("%s: a mount of type %r; only bind, volume and tmpfs are allowed" % (where, typ))
        for sub, allowed in MOUNT_SUB.items():
            if isinstance(v.get(sub), dict):
                _keys(v[sub], allowed, "%s volume %s" % (where, sub))
        src = v.get("source")
        if typ == "bind":
            if not src:
                raise Refused("%s: a bind mount without a source" % where)
            ref(src, "%s bind mount %s" % (sv, src), "bind", writable=not v.get("read_only"))
        return
    s = str(v)
    if "\\" in s:
        raise Refused("%s: the volume %r has a backslash; write the path plainly" % (where, s))
    parts = s.split(":")
    if len(parts) == 1:
        return  # an anonymous volume
    src = parts[0]
    if src.startswith(("/", ".", "~", "$")):
        mode = parts[2] if len(parts) > 2 else ""
        ref(src, "%s bind mount %s" % (sv, src), "bind", writable="ro" not in mode.split(","))


# ---------------------------------------------------------------- what the restore drill needs (point A)
def shared_storage(m):
    """[reason] the scratch project <project>-drill, started from these files, would share with the live project:
    fixed-name or external volumes and networks, writable bind mounts, container_name, and namespaces or volumes
    taken from another container. Empty when the scratch project is isolated."""
    out = []
    for path, name, spec in m.top("volumes"):
        f = os.path.basename(path)
        if spec.get("external"):
            out.append("%s: volume %s is external: true, so the scratch project would use the live volume itself; "
                       "drop external and let Compose name the volume after the project" % (f, name))
        elif spec.get("name"):
            out.append("%s: volume %s has the fixed name %s, so the scratch project would use the live volume; "
                       "remove `name:` so Compose prefixes the volume with the project" % (f, name, spec["name"]))
    for path, name, spec in m.top("networks"):
        f = os.path.basename(path)
        if spec.get("external") or spec.get("name"):
            out.append("%s: network %s is %s, so the scratch containers would join the live network; remove it" % (
                f, name, "external" if spec.get("external") else "fixed-name (%s)" % spec["name"]))
    for path, name, svc in m.services():
        f = os.path.basename(path)
        if svc.get("container_name"):
            out.append("%s: service %s has container_name %s, so the scratch container would take the live "
                       "container's name; remove container_name" % (f, name, svc["container_name"]))
        for key in ("network_mode", "pid", "ipc"):
            val = str(svc.get(key) or "")
            if val.startswith("container:") or val == "host":
                out.append("%s: service %s sets %s: %s, which joins a container outside the scratch project" % (
                    f, name, key, val))
        for vf in svc.get("volumes_from") or []:
            if str(vf).startswith("container:"):
                out.append("%s: service %s takes volumes_from %s" % (f, name, vf))
    for ab, what, kind, writable, path in m.refs:
        if kind == "bind" and writable:
            out.append("%s: %s is a writable bind mount of %s, which the scratch project would write into (the "
                       "restore would overwrite it); keep the data in a named volume, or mount it read-only (:ro)"
                       % (os.path.basename(path), what, ab))
    return out
