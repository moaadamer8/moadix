"""The restore drill and the off-machine listing (docs/DESIGN-0.11-safety.md item 3; operator addition 3). Run by the
stack worker (gate/stack.py work), outside the sandbox, with the Keychain key in the child's environment only.

drill:
  1. the live stack is up (status lists services);
  2. backup runs against the live project; its stdout goes to a gate-owned file (mode 0600) under
     ~/.config/moadix/drill/<product>/, which the agent can neither read nor write; it is timed;
  3. a scratch project <project>-drill starts the services the restore targets, through the pinned files. 0.11
     advisor review of 8fd2039: before anything starts, the files are checked again (stackpin.isolation: no
     fixed-name or external volume or network, no writable bind mount, no container_name, no namespace or volume
     taken from another container); after the scratch start and before the restore, the real scratch containers are
     inspected, and the drill stops if one shares a mount or a network with a live container. Then the cleanup
     removes the scratch containers without -v, so a shared volume is never deleted;
  4. restore runs against the scratch project with the dump on stdin; it is timed;
  5. verify runs on both projects; only whether the outputs are equal, and their sha256, are kept;
  6. finally, whatever happened: the scratch project is removed with its volumes (down -v, the gate's own command)
     and the dump is deleted. A cleanup that fails is recorded and retried before every later drill and start.

offsite: runs the adopted list command; its stdout is JSON lines {"name", "size", "time"}. Only the newest copy's
name, size and time and the count are kept.
"""
import contextlib
import hashlib
import json
import os
import subprocess
import time

STATE = "cleanup.json"


def _dir(pid):
    from . import livestacks
    d = os.path.join(livestacks.opstate_dir(), "drill", pid or "product")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _split(argv):
    """(prefix up to the Compose subcommand, index of `-p`'s value or None, subcommand, the rest)."""
    j = argv.index("--") + 1 if argv and argv[0] == "dotenvx" and "--" in argv else 0
    i, pidx = j + 2, None
    while i < len(argv) and argv[i].startswith("-"):
        name, eq, _v = argv[i].partition("=")
        if name in ("-p", "--project-name", "-f", "--file", "--profile") and not eq:
            if name in ("-p", "--project-name"):
                pidx = i + 1
            i += 1
        elif name in ("-p", "--project-name"):
            pidx = i
        i += 1
    return argv[:i], pidx, (argv[i] if i < len(argv) else ""), argv[i + 1:]


def _with_project(argv, project):
    argv = list(argv)
    _pre, pidx, _s, _r = _split(argv)
    if pidx is None:
        raise ValueError("the command names no -p")
    if argv[pidx].startswith("--project-name="):
        argv[pidx] = "--project-name=" + project
    elif argv[pidx].startswith("-p="):
        argv[pidx] = "-p=" + project
    else:
        argv[pidx] = project
    return argv


def _target(argv):
    """The service an exec/run command targets."""
    _pre, _p, sub, rest = _split(argv)
    for a in rest:
        if not a.startswith("-"):
            return a
    return None


def _timeout(name, default):
    """A fixture gate copy may shorten a step's timeout (opstate/timeouts.json); an installed gate never reads it."""
    from . import livestacks, stack
    if not stack.FIXTURE:
        return default
    try:
        with open(os.path.join(livestacks.opstate_dir(), "timeouts.json")) as f:
            return int(json.load(f).get(name, default))
    except (OSError, ValueError, TypeError):
        return default


def _fault(step):
    """A fixture gate copy can make a step raise (opstate/drill-raise-at), to test that cleanup still runs."""
    from . import livestacks, stack
    if stack.FIXTURE and os.path.exists(os.path.join(livestacks.opstate_dir(), "drill-raise-at")):
        with open(os.path.join(livestacks.opstate_dir(), "drill-raise-at")) as f:
            if f.read().strip() == step:
                raise RuntimeError("fixture fault at %s" % step)


def _proc(argv, root, env, timeout, stdin=None, stdout=None):
    """(exit, stderr text, seconds, stdout bytes). stdout: a file object, or None to capture it."""
    from . import stack
    via = argv and argv[0] == "dotenvx" and stack.SIGNER_CTX
    argv = stack.signer_argv(argv, "stdio")  # 0.11 review, point 7: the signer starts dotenvx with the key
    if not via:
        argv[0] = stack._resolve(argv[0], stack._trusted_dirs()) or argv[0]
    t0 = time.monotonic()
    try:
        p = subprocess.Popen(argv, cwd=root, env=env, stdin=stdin or subprocess.DEVNULL,
                             stdout=stdout or subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError as e:
        return 127, str(e), 0.0, b""
    try:
        out, err = p.communicate(timeout=timeout)
        text = (err or b"").decode("utf-8", "replace")
        if via:
            text, ran, _w = stack.signer_result(text)  # withheld: the signer replaced the text already
            if not ran:
                return 126, "the signer refused: %s" % ((out or b"").decode("utf-8", "replace").strip()[:300] or text),\
                    time.monotonic() - t0, b""
        return p.returncode, text, time.monotonic() - t0, (out or b"")
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(p.pid, 9)
        p.communicate()
        return 124, "[timed out after %ds]" % timeout, time.monotonic() - t0, b""


def _down(spec, project):
    pre, _p, _s, _r = _split(spec["start"])
    return _with_project(pre, project) + ["down", "-v", "--remove-orphans"]


def retry_cleanup(root, spec, env, pid):
    """(ok, text): remove what an earlier drill left behind. Called before every drill and start."""
    path = os.path.join(_dir(pid), STATE)
    try:
        with open(path) as f:
            left = json.load(f)
    except (OSError, ValueError):
        return True, ""
    ok, texts = _cleanup(root, spec, env, left.get("project"), left.get("dump"),
                         volumes=not left.get("keep_volumes"))
    if ok:
        with contextlib.suppress(OSError):
            os.unlink(path)
    return ok, "an earlier drill's leftovers: %s" % ("removed" if ok else "still there (%s)" % "; ".join(texts))


def _cleanup(root, spec, env, project, dump, volumes=True):
    from . import stack
    texts, ok = [], True
    if project:
        argv = _down(spec, project)
        if not volumes:  # the scratch project shared storage with the live one: never delete a volume
            argv = [a for a in argv if a not in ("-v", "--volumes")]
        r = _proc(argv, root, env, stack.TIMEOUTS["stop"])
        if r[0] != 0:
            ok = False
            texts.append("down -v of %s exited %s: %s" % (project, r[0], r[1][-300:]))
    if dump and os.path.lexists(dump):
        try:
            os.unlink(dump)
        except OSError as e:
            ok = False
            texts.append("the dump %s could not be deleted (%s)" % (dump, e))
    return ok, texts


def _with_steps(pay, steps):
    """The payload itself (not a copy): the finally below still writes the cleanup's result into it."""
    pay["steps"] = steps
    return pay


def _docker_json(argv, env, root, timeout=20):
    from . import stack
    exe = stack._resolve("docker", stack._trusted_dirs())
    if not exe:
        raise RuntimeError("no docker in the trusted directories")
    denv = {k: env[k] for k in ("PATH", "HOME", "DOCKER_CONFIG") if env.get(k)}  # never the stack's key
    p = subprocess.run([exe] + argv, cwd=root, env=denv, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        raise RuntimeError("docker %s exited %s: %s" % (argv[0], p.returncode, (p.stderr or "").strip()[:200]))
    return p.stdout


def _containers(project, env, root):
    ids = _docker_json(["ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project=%s" % project], env,
                       root).split()
    if not ids:
        return []
    return json.loads(_docker_json(["inspect"] + ids, env, root) or "[]")


def _uses(c):
    """(mounts, networks, joined containers) of one inspected container: volume names, bind sources, network
    names and IDs, and the containers it takes a namespace or volumes from."""
    mounts = set()
    for m in c.get("Mounts") or []:
        if m.get("Type") == "volume" and m.get("Name"):
            mounts.add("volume %s" % m["Name"])
        elif m.get("Type") == "bind" and m.get("Source"):
            mounts.add("bind %s" % os.path.realpath(m["Source"]))
    nets = set()
    for name, n in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
        if name not in ("none",):
            nets.add("network %s" % name)
            if n and n.get("NetworkID"):
                nets.add("network id %s" % n["NetworkID"])
    hc = c.get("HostConfig") or {}
    joined = set()
    for key in ("NetworkMode", "PidMode", "IpcMode"):
        v = str(hc.get(key) or "")
        if v.startswith("container:"):
            joined.add(v.split(":", 1)[1])
        elif v == "host":
            joined.add("host")
    for vf in hc.get("VolumesFrom") or []:
        joined.add(str(vf).split(":", 1)[0])
    return mounts, nets, joined


def scratch_shares(root, spec, env, project):
    """[reason] a scratch container shares a mount, a network or a namespace with a container of a live stack
    (every adopted stack on this Mac), or a reason the gate could not tell; empty when isolated."""
    from . import livestacks
    try:
        scratch = _containers(project, env, root)
        if not scratch:
            return ["the scratch project %s has no container to inspect after its start" % project]
        live_projects = {e.get("project") for e in livestacks.read() if e.get("project")} | {spec["project"]}
        live = [c for p in sorted(live_projects) for c in _containers(p, env, root)]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
        return ["the gate could not inspect the containers (%s), so it cannot rule out shared storage" % e]
    used, ids = {}, {}
    for c in live:
        name = str(c.get("Name") or "").lstrip("/")
        ids[c.get("Id")] = name
        ids[name] = name
        mounts, nets, _j = _uses(c)
        for u in mounts | nets:
            used.setdefault(u, name)
    out = []
    for c in scratch:
        name = str(c.get("Name") or "").lstrip("/")
        if c.get("Id") in ids:
            out.append("%s is the live container %s itself" % (name, ids[c["Id"]]))
        mounts, nets, joined = _uses(c)
        for u in sorted(mounts | nets):
            if u in used:
                out.append("%s uses %s, which the live container %s also uses" % (name, u, used[u]))
            elif u.startswith("bind "):
                src = u[5:]
                for lu, lname in used.items():
                    if lu.startswith("bind ") and (src.startswith(lu[5:].rstrip("/") + "/") or
                                                   lu[5:].startswith(src.rstrip("/") + "/")):
                        out.append("%s binds %s, which overlaps the live container %s's %s" % (
                            name, src, lname, lu[5:]))
        # advisor review of df537df: Docker's shared default networks are never the scratch project's own; any
        # container on this Mac, a live one included (now or after a restart), can be on them
        hc_mode = str((c.get("HostConfig") or {}).get("NetworkMode") or "")
        shared_net = sorted({n for n in ((c.get("NetworkSettings") or {}).get("Networks") or {}) if n in
                             ("bridge", "host")} | ({hc_mode} if hc_mode in ("bridge", "default", "host") else set()))
        for n in shared_net:
            out.append("%s is on Docker's shared %s network, which is not the scratch project's own; a live "
                       "container can reach it there" % (name, n))
        for j in sorted(joined):
            if j == "host" or j in ids or any(i.startswith(j) for i in ids if i):
                out.append("%s joins %s's namespace or volumes" % (name, ids.get(j, j)))
    return out


def run(root, spec, env, pid):
    """(stack.json updates, journal payload updates, output texts for the agent: stderr only, never data)."""
    from . import backup, stack, stackpin
    d = _dir(pid)
    project = spec["project"] + "-drill"
    texts, steps = [], []
    pin, _seq = stackpin.pinned(root)
    plan = backup.parse(backup.plan_text(root)[0] or "")
    pay = {"pin": backup.pin_digest(pin), "rto_s": backup._secs(plan.get("RTO")), "project": project,
           "verify_match": None, "started": stack._now()}
    why = stackpin.isolation(root, spec)  # 0.11 advisor review of 8fd2039: again here, before anything runs
    if why:
        pay["error"] = "isolation"
        return {"exit": None, "error": "the drill did not start: %s" % why}, pay, texts
    ok0, t0 = retry_cleanup(root, spec, env, pid)
    if t0:
        texts.append(t0)
    if not ok0:
        pay["cleanup"] = "failed: an earlier drill's leftovers could not be removed"
        return {"exit": None, "error": t0}, pay, texts
    dump = os.path.join(d, "%s.dump" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    with open(os.path.join(d, STATE), "w") as f:  # until the finally below succeeds
        json.dump({"project": project, "dump": dump}, f)
    rc, err, shared = None, None, False
    try:
        r = _proc(spec["status"], root, env, stack.TIMEOUTS["status"])
        steps.append({"verb": "status", "exit": r[0]})
        services = [ln.strip() for ln in r[3].decode("utf-8", "replace").splitlines() if ln.strip()]
        if r[0] != 0 or not services:
            err = "the live stack is not up (status exit %s, %d service(s)): /moadix:stack start first" % (
                r[0], len(services))
            return {"exit": None, "error": err, "steps": steps}, _with_steps(pay, steps), texts
        fd = os.open(dump, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            r = _proc(spec["backup"], root, env, stack.TIMEOUTS["backup"], stdout=out)
        steps.append({"verb": "backup", "exit": r[0]})
        texts.append(r[1])
        pay["backup_s"] = round(r[2], 2)
        h = hashlib.sha256()
        with open(dump, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        pay.update(dump_sha256=h.hexdigest(), dump_bytes=os.path.getsize(dump))
        if r[0] != 0 or not pay["dump_bytes"]:
            rc, err = r[0] or 1, "backup exited %s with %d bytes" % (r[0], pay["dump_bytes"])
            return {"exit": rc, "error": err, "steps": steps}, _with_steps(pay, steps), texts
        svc = sorted({s for s in (_target(spec["restore"]), _target(spec["verify"])) if s})
        r = _proc(_with_project(spec["start"], project) + svc, root, env, stack.TIMEOUTS["start"])
        steps.append({"verb": "drill-start", "exit": r[0]})
        texts.append(r[1])
        if r[0] != 0:
            rc, err = r[0], "the scratch project %s did not start" % project
            return {"exit": rc, "error": err, "steps": steps}, _with_steps(pay, steps), texts
        bad = scratch_shares(root, spec, env, project)
        steps.append({"verb": "drill-isolation", "exit": 1 if bad else 0})
        if bad:
            shared = True
            with open(os.path.join(d, STATE), "w") as f:  # a retried cleanup must not delete a volume either
                json.dump({"project": project, "dump": dump, "keep_volumes": True}, f)
            rc, err = 1, ("the drill stopped before the restore: the scratch project %s shares storage with the live "
                          "stack (%s). Nothing was restored; the scratch containers are removed without their "
                          "volumes. Give the database a named volume without `name:` or `external:`, and no "
                          "container_name or fixed-name network" % (project, "; ".join(bad[:6])))
            return {"exit": rc, "error": err, "steps": steps}, _with_steps(pay, steps), texts
        with open(dump, "rb") as inp:
            r = _proc(_with_project(spec["restore"], project), root, env, _timeout("restore", stack.TIMEOUTS["restore"]),
                      stdin=inp)
        steps.append({"verb": "restore", "exit": r[0]})
        texts.append(r[1])
        pay["restore_s"] = round(r[2], 2)
        if r[0] != 0:
            rc, err = r[0], "restore into %s exited %s" % (project, r[0])
            return {"exit": rc, "error": err, "steps": steps}, _with_steps(pay, steps), texts
        _fault("verify")
        a = _proc(spec["verify"], root, env, stack.TIMEOUTS["verify"])
        b = _proc(_with_project(spec["verify"], project), root, env, stack.TIMEOUTS["verify"])
        steps += [{"verb": "verify-live", "exit": a[0]}, {"verb": "verify-drill", "exit": b[0]}]
        ha, hb = hashlib.sha256(a[3]).hexdigest(), hashlib.sha256(b[3]).hexdigest()
        del a, b  # the outputs may hold user data: only their digests are kept
        pay["verify_sha256"] = {"live": ha, "drill": hb}
        pay["verify_match"] = bool(steps[-1]["exit"] == 0 and steps[-2]["exit"] == 0 and ha == hb)
        rc = 0 if pay["verify_match"] else 1
        if not pay["verify_match"]:
            err = "the restored data does not match the live data (verify)"
        took = pay["backup_s"] + pay["restore_s"]
        if rc == 0 and pay["rto_s"] is not None and took > pay["rto_s"]:
            rc, err = 1, "backup + restore took %.0fs, more than the RTO %ss" % (took, pay["rto_s"])
        return ({"exit": rc, "steps": steps, **({"error": err} if err else {})}, _with_steps(pay, steps), texts)
    except Exception as e:  # noqa: BLE001 - recorded; the finally still cleans up
        err = "the drill failed: %s: %s" % (type(e).__name__, e)
        return {"exit": None, "error": err, "steps": steps}, _with_steps(pay, steps), texts
    finally:
        ok, ct = _cleanup(root, spec, env, project, dump, volumes=not shared)
        pay["cleanup"] = ("ok" if ok else "failed: %s" % "; ".join(ct)) + (" (without -v: shared storage)" if shared
                                                                           else "")
        pay["finished"] = stack._now()
        if ok:
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(d, STATE))
        else:
            texts.append("cleanup failed: %s; every later drill and start retries it" % "; ".join(ct))


def offsite(root, spec, env, pid):
    from . import stack
    r = _proc(spec["offsite"], root, env, stack.TIMEOUTS["offsite"])
    rows, bad = [], 0
    for ln in r[3].decode("utf-8", "replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            o = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        if isinstance(o, dict) and isinstance(o.get("name"), str) and isinstance(o.get("size"), int) and \
                isinstance(o.get("time"), str):
            rows.append({"name": o["name"][:200], "size": o["size"], "time": o["time"][:40]})
        else:
            bad += 1
    newest = max(rows, key=lambda x: x["time"]) if rows else None
    pay = {"exit": r[0], "count": len(rows), "newest": newest, "unreadable_lines": bad}
    upd = {"exit": r[0], "offsite": {"count": len(rows), "newest": newest}}
    if r[0] != 0:
        upd["error"] = pay["error"] = "the list command exited %s" % r[0]
    elif not rows:
        upd["error"] = pay["error"] = "the list command printed no copy as JSON lines {name, size, time}"
    return upd, pay, [r[1]]
