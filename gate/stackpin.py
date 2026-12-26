"""The stack pin (docs/DESIGN-0.11-safety.md item 2; MF-97; findings F1, F2, F5; decision D2).

ADOPT of `stack:` records, in its signed payload, the sha256 of every file Compose reads when the stack's commands
run, ignored files included:

  1. the Compose files: the commands' -f files, else Compose's own lookup in the product root (the first of
     compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml, and the first override file);
  2. the product root's .env (interpolation values and COMPOSE_* settings, F5), and any file a plain COMPOSE_FILE
     line in it or in an env file names;
  3. the dotenvx -f env files;
  4. every file a pinned Compose file references: include, extends, env_file, configs/secrets `file:`,
     labels_file, followed until the set closes;
  5. bind-mount sources inside the product (a file by its sha256, a directory by a digest of its files);
  6. (D2) no Dockerfile: a build that receives values from the environment is refused at ADOPT, so no build can
     reach the key or the passwords. A build that receives nothing is rebuilt from the committed tree on each
     start (`up --build` is required), so its Dockerfile needs no pin.

ADOPT also refuses: `up` without --build when a service builds; an `image:` that does not build and is not pinned by
digest (F2); a remote include; a referenced file or bind source outside the product; the Docker socket; `down` as the
stop command when a stateful service (a database image) keeps its data in no named volume.

/moadix:stack start and restart recompute the set and refuse when a pinned file changed, went missing, or a new file
joined the set. stop and status never check it: stopping the stack must always work.
"""
import hashlib
import os
import re

from . import state

LOOKUP = (("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"),
          ("compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
           "docker-compose.override.yml"))
REMOTE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|git@|oci:)", re.I)
SOCKET = re.compile(r"docker\.sock|/var/run/docker|\.docker/run\b")
STATEFUL = re.compile(r"(?:^|/)(?:postgres|postgis|mysql|mariadb|mongo|redis|valkey|elasticsearch|opensearch|minio|"
                      r"rabbitmq|cassandra|couchdb|clickhouse|timescale)", re.I)
INTERP = re.compile(r"\$\{?[A-Za-z_]")


class PinError(Exception):
    pass


def _sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha_dir(p):
    h = hashlib.sha256()
    for dp, dns, fns in sorted(os.walk(p)):
        dns.sort()
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            rel = os.path.relpath(fp, p)
            h.update(rel.encode() + b"\0")
            if os.path.islink(fp):
                h.update(b"link:" + os.readlink(fp).encode() + b"\0")
            elif os.path.isfile(fp):
                h.update(_sha_file(fp).encode() + b"\0")
    return "dir:" + h.hexdigest()


def digest(root, rel):
    """sha256 of the file (dir: digest for a directory), or None when it is missing."""
    p = os.path.join(root, rel)
    if os.path.isdir(p) and not os.path.islink(p):
        return _sha_dir(p)
    if os.path.isfile(p):
        return _sha_file(p)
    return None


def _inside(root, base, path, what):
    """The product-relative path, or PinError when it leaves the product."""
    if REMOTE.match(path):
        raise PinError("%s %r is remote; the stack reads only files inside the product, which the pin covers" % (
            what, path))
    if SOCKET.search(path):
        raise PinError("%s %r gives a container the Docker socket, which controls every container on this Mac" % (
            what, path))
    if re.search(r"[$`]", path):
        raise PinError("%s %r is only known at run time; name the file literally" % (what, path))
    ab = os.path.realpath(os.path.join(base, os.path.expanduser(path)))
    rr = os.path.realpath(root)
    if not (ab == rr or ab.startswith(rr + os.sep)):
        raise PinError("%s %r is outside the product; the stack reads only files the pin can cover" % (what, path))
    return os.path.relpath(ab, rr)


def _compose_args(argv):
    """(compose -f files, dotenvx -f files, compose subcommand, its args) of one stack command."""
    env_files, i = [], 0
    if argv and argv[0] == "dotenvx":
        j = argv.index("--") if "--" in argv else len(argv)
        k = 2
        while k < j:
            a = argv[k]
            name, eq, val = a.partition("=")
            if name in ("-f", "--env-file"):
                if not eq and k + 1 < j:
                    val = argv[k + 1]
                    k += 1
                env_files.append(val)
            k += 1
        argv = argv[j + 1:]
    files = []
    i = 2  # docker compose
    while i < len(argv) and argv[i].startswith("-"):
        name, eq, val = argv[i].partition("=")
        if name in ("-p", "--project-name", "-f", "--file", "--profile"):
            if not eq and i + 1 < len(argv):
                val = argv[i + 1]
                i += 1
            if name in ("-f", "--file"):
                files.append(val)
        i += 1
    sub = argv[i] if i < len(argv) else ""
    return files, env_files, sub, argv[i + 1:]


def _plain_compose_file(p):
    """Files a plain (unencrypted) COMPOSE_FILE line in an env file names."""
    out = []
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = re.match(r"^\s*(?:export\s+)?COMPOSE_FILE\s*=\s*['\"]?([^'\"#\n]+)", ln)
                if m and not m.group(1).startswith("encrypted:"):
                    out += [x.strip() for x in re.split(r"[:;,]", m.group(1)) if x.strip()]
    except OSError:
        pass
    return out


def _load(root, rel):
    """0.11 advisor review, point 2: the same strict reader as the guards (destroy.load_compose): a Compose file
    whose anchors, merge keys, tags or flow mappings the gate does not model cannot be pinned, because the files it
    references would go unread."""
    from . import destroy
    doc, why = destroy.load_compose(os.path.join(root, rel))
    if why:
        raise PinError(destroy.compose_refusal(why))
    return doc


def _paths(v, key="path"):
    """Strings of a value that is a string, a list of strings, or mappings with `key`."""
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        x = v.get(key)
        return _paths(x) if x is not None else []
    if isinstance(v, list):
        out = []
        for x in v:
            out += _paths(x, key)
        return out
    return []


def _build_reaches_env(build, top_secrets):
    """The reason a service's build receives values from the environment, or None."""
    if not isinstance(build, dict):
        return None
    args = build.get("args")
    if isinstance(args, dict):
        for k, v in args.items():
            if v is None or (isinstance(v, str) and INTERP.search(v)):
                return "build arg %s takes its value from the environment" % k
    elif isinstance(args, list):
        for a in args:
            a = str(a)
            if "=" not in a or INTERP.search(a.split("=", 1)[1]):
                return "build arg %s takes its value from the environment" % a.split("=", 1)[0]
    for s in build.get("secrets") or []:
        name = s.get("source") if isinstance(s, dict) else str(s)
        spec = (top_secrets or {}).get(name) if isinstance(top_secrets, dict) else None
        if isinstance(spec, dict) and spec.get("environment"):
            return "build secret %s comes from the environment variable %s" % (name, spec["environment"])
    if build.get("ssh"):
        return "the build forwards an SSH agent"
    return None


def compute(root, spec, strict=True):
    """{"files": [{path, sha256, why, tracked}], "commit": HEAD}, or PinError for what ADOPT refuses."""
    root = os.path.realpath(root)
    roles = [spec[r] for r in ("start", "stop", "status", "backup", "restore", "verify", "offsite") if spec.get(r)]
    found = {}  # rel -> why

    def add(rel, why):
        found.setdefault(rel, why)

    compose_files, env_files = [], []
    for argv in roles:
        files, envf, _sub, _a = _compose_args(argv)
        for f in files:
            rel = _inside(root, root, f, "the Compose file")
            if rel not in compose_files:
                compose_files.append(rel)
        for f in envf:
            rel = _inside(root, root, f, "the env file")
            if rel not in env_files:
                env_files.append(rel)
    if not compose_files:
        for group in LOOKUP:
            for n in group:
                if os.path.isfile(os.path.join(root, n)):
                    compose_files.append(n)
                    break
    if os.path.isfile(os.path.join(root, ".env")):
        add(".env", "the project directory's .env (interpolation, COMPOSE_*)")
        for f in _plain_compose_file(os.path.join(root, ".env")):
            rel = _inside(root, root, f, "COMPOSE_FILE in .env")
            if rel not in compose_files:
                compose_files.append(rel)
    for rel in env_files:
        add(rel, "a dotenvx env file")
        for f in _plain_compose_file(os.path.join(root, rel)):
            r2 = _inside(root, root, f, "COMPOSE_FILE in %s" % rel)
            if r2 not in compose_files:
                compose_files.append(r2)
    if not compose_files:
        raise PinError("no Compose file found for the stack (compose.yaml or docker-compose.yml in the product root)")
    queue = list(compose_files)
    for rel in compose_files:
        add(rel, "a Compose file")
    builds, services_all = [], {}
    seen = set()
    while queue:
        rel = queue.pop(0)
        if rel in seen:
            continue
        seen.add(rel)
        if not os.path.isfile(os.path.join(root, rel)):
            continue
        doc = _load(root, rel)
        base = os.path.dirname(os.path.join(root, rel))
        for inc in _paths(doc.get("include")):
            r2 = _inside(root, base, inc, "%s include" % rel)
            add(r2, "included by %s" % rel)
            queue.append(r2)
        for inc in doc.get("include") or [] if isinstance(doc.get("include"), list) else []:
            if isinstance(inc, dict):
                for ef in _paths(inc.get("env_file")):
                    add(_inside(root, base, ef, "%s include env_file" % rel), "an env_file of %s" % rel)
        for top in ("configs", "secrets"):
            for name, s in (doc.get(top) or {}).items() if isinstance(doc.get(top), dict) else []:
                if isinstance(s, dict) and s.get("file"):
                    add(_inside(root, base, str(s["file"]), "%s %s %s" % (rel, top, name)),
                        "%s %s of %s" % (top[:-1], name, rel))
        svcs = doc.get("services") if isinstance(doc.get("services"), dict) else {}
        for name, svc in svcs.items():
            if not isinstance(svc, dict):
                continue
            services_all.setdefault(name, {}).update(svc)
            ext = svc.get("extends")
            if isinstance(ext, dict) and ext.get("file"):
                r2 = _inside(root, base, str(ext["file"]), "service %s extends" % name)
                add(r2, "extended by service %s" % name)
                queue.append(r2)
            for ef in _paths(svc.get("env_file")):
                add(_inside(root, base, ef, "service %s env_file" % name), "env_file of service %s" % name)
            for lf in _paths(svc.get("labels_file")):
                add(_inside(root, base, lf, "service %s labels_file" % name), "labels_file of service %s" % name)
            for v in svc.get("volumes") or []:
                if isinstance(v, dict):
                    typ, src = str(v.get("type") or ""), str(v.get("source") or "")
                else:
                    sv = str(v)
                    src = sv.split(":", 1)[0] if ":" in sv else ""
                    typ = "bind" if src.startswith(("/", ".", "~", "$")) else "volume"
                if typ == "bind" and src:
                    r2 = _inside(root, base, src, "service %s bind mount" % name)
                    add(r2, "bind-mounted into service %s" % name)
            if svc.get("build") is not None:
                why = _build_reaches_env(svc["build"], doc.get("secrets"))
                if why:
                    raise PinError("service %s: %s. A build that receives the environment could hand the key or a "
                                   "password to any file of its context (a RUN step runs it), so the stack never "
                                   "builds with environment values (decision D2); pass runtime secrets as service "
                                   "environment instead" % (name, why))
                builds.append(name)
    # what start, stop and image references must look like
    start_files, _e, start_sub, start_args = _compose_args(spec["start"])
    if builds and start_sub == "up" and "--build" not in start_args:
        raise PinError("stack.start runs `up` without --build while service(s) %s build: Compose would reuse a local "
                       "image, which the agent can build from any tree; add --build so each start builds the "
                       "committed tree" % ", ".join(sorted(builds)))
    named = set()
    for name, svc in services_all.items():
        img = str(svc.get("image") or "")
        if svc.get("build") is None and img and "@sha256:" not in img:
            raise PinError("service %s uses image %s by tag: a local image of that name (which the agent can build) "
                           "would receive the stack's secrets; pin it by digest (%s@sha256:...)" % (name, img, img))
        for v in svc.get("volumes") or []:
            src = str(v.get("source") or "") if isinstance(v, dict) else (str(v).split(":", 1)[0] if ":" in str(v)
                                                                          else "")
            if src and not src.startswith(("/", ".", "~", "$")):
                named.add(name)
    _f, _e2, stop_sub, _sa = _compose_args(spec["stop"])
    if stop_sub == "down":
        for name, svc in services_all.items():
            img = str(svc.get("image") or "")
            df = ""
            b = svc.get("build")
            if isinstance(b, dict) and b.get("dockerfile"):
                df = str(b["dockerfile"])
            text = img
            if df and os.path.isfile(os.path.join(root, str((b or {}).get("context") or "."), df)):
                with open(os.path.join(root, str(b.get("context") or "."), df), errors="replace") as f:
                    text += " " + " ".join(ln for ln in f.read().splitlines() if ln.strip().upper().startswith("FROM"))
            if STATEFUL.search(text) and name not in named:
                raise PinError("stack.stop is `down` and service %s (a database) keeps its data in no named volume: "
                               "down would orphan it and the next start would begin empty; give it a named volume "
                               "or use `stop`" % name)
    files = []
    for rel, why in sorted(found.items()):
        d = digest(root, rel)
        if d is None and why == "a Compose file" and strict:
            raise PinError("%s is missing" % rel)
        files.append({"path": rel, "sha256": d, "why": why, "tracked": _tracked(root, rel)})
    import subprocess
    head = subprocess.run([state.GIT, "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True,
                          timeout=20).stdout.strip() or None
    return {"files": files, "commit": head}


def _tracked(root, rel):
    import subprocess
    p = subprocess.run([state.GIT, "-C", root, "ls-files", "--error-unmatch", "--", rel], capture_output=True,
                       text=True, timeout=20)
    return p.returncode == 0


def pinned(root):
    """(pin or None, seq): the stack_pin of the last ADOPT that wrote .sdlc/product.yaml, from a verified ledger."""
    from . import adopt
    try:
        prod = state.load_product(root)
        ok, _problems, entries = state.verify_ledger(root, prod["product"])
    except Exception:  # noqa: BLE001
        return None, None
    if not ok:
        return None, None
    pin, seq = None, None
    for e in entries:
        if e["action"].split(" ", 1)[0] in adopt.ADOPTING:
            for f in state.decode_payload(e).get("files") or []:
                if f.get("target") == os.path.join(".sdlc", "product.yaml") and (
                        "stack" in (f.get("keys") or []) or f.get("stack_pin")):
                    pin, seq = f.get("stack_pin"), e["seq"]  # an ADOPT of other keys leaves the stack as it was
    return pin, seq


def changes(root, spec):
    """[(path, pinned sha, current sha, tracked, why)] of what differs from the pin, or a string reason (no pin)."""
    pin, seq = pinned(root)
    if not pin:
        return ("the adopted stack: has no pin of the files Compose reads (it was adopted before MOADIX 0.11): the "
                "agent proposes stack: again (unchanged text is enough) and the operator sends ADOPT <code>, once")
    try:
        now = compute(root, spec, strict=False)
    except PinError as e:
        return "the stack's files no longer pass the pin's rules: %s" % e
    old = {f["path"]: f for f in pin.get("files") or []}
    new = {f["path"]: f for f in now["files"]}
    out = []
    for path in sorted(set(old) | set(new)):
        o, n = old.get(path), new.get(path)
        if o and n and o.get("sha256") == n.get("sha256"):
            continue
        out.append((path, (o or {}).get("sha256"), (n or {}).get("sha256"), (n or o).get("tracked"),
                    "new: Compose would now read it" if not o else ("missing" if n is None or n.get("sha256") is None
                                                                     else "changed")))
    return out, seq


def refusal(root, spec):
    """The start's refusal when the pin does not match, or None."""
    r = changes(root, spec)
    if isinstance(r, str):
        return r
    diffs, seq = r
    if not diffs:
        return None
    lines = "; ".join("%s (%s, %s; pinned %s, now %s)" % (
        p, why, "tracked" if tr else "ignored by git", (a or "none")[:12], (b or "missing")[:12])
        for p, a, b, tr, why in diffs[:8])
    return ("the stack's files changed since ADOPT at ledger seq %s: %s. The agent proposes stack: again (unchanged "
            "text is enough) and the operator sends ADOPT <code>; one ADOPT covers every change since the last" % (
                seq, lines))


def status_lines(root):
    """[text] for REVIEW, STATUS and the doctor: each pinned file and whether it still matches."""
    pin, seq = pinned(root)
    if not pin:
        return ["stack pin: none (adopted before 0.11; ADOPT stack: again)"]
    out = []
    for f in pin.get("files") or []:
        now = digest(root, f["path"])
        out.append("%s %s" % (f["path"], "matches" if now == f.get("sha256") else ("missing" if now is None else
                                                                                    "changed")))
    return ["stack pin (ADOPT seq %s): %s" % (seq, ", ".join(out))]
