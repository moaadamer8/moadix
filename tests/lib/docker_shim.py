#!/usr/bin/python3
"""TEST DOUBLE for docker/podman, installed in a fixture's trusted bin directory.

It never runs a container engine. It records every call and, for compose
projects that are not fixtures, records a guard violation (the suite fails):
  * the working directory must be inside the fixture base;
  * `-p/--project-name` (or COMPOSE_PROJECT_NAME) must start with "moadixfx";
  * every `-f/--file` must be inside the fixture base.
Behaviour for fixture projects, driven by files next to this shim:
  ps/volume ls/network ls --format   print ps.tsv / volumes.tsv / networks.tsv (exit 1 when docker-down exists)
  stop          exit 0, or exit 1 when fail-stop exists
  anything else print counts.json[last argv] (an integer), or exit 1
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
GUARD = os.path.dirname(HERE)  # the shim lives in <fixture base>/shim-bin


def violation(detail):
    with open(os.path.join(GUARD, "guard-violations.log"), "a") as f:
        f.write(json.dumps({"pid": os.getpid(), "argv0": sys.argv[0], "kind": "docker-real-project",
                            "detail": detail}) + "\n")


def _inspect_doc():
    try:
        with open(os.path.join(HERE, "inspect.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _projects():
    vols = os.path.join(HERE, "volumes")
    found = {n[:-len("_dbdata")] for n in (os.listdir(vols) if os.path.isdir(vols) else []) if n.endswith("_dbdata")}
    return sorted(found | set(_inspect_doc()))


def _containers(proj):
    doc = _inspect_doc()
    if proj in doc:
        return doc[proj]
    if not os.path.exists(os.path.join(HERE, "volumes", "%s_dbdata" % proj)):
        return []
    import hashlib
    cid = hashlib.sha256(proj.encode()).hexdigest()
    return [{"Id": cid, "Name": "/%s-db-1" % proj, "Config": {"Labels": {"com.docker.compose.project": proj}},
             "Mounts": [{"Type": "volume", "Name": "%s_dbdata" % proj, "Destination": "/var/lib/postgresql",
                         "RW": True}],
             "HostConfig": {"NetworkMode": "%s_default" % proj, "PidMode": "", "IpcMode": "private"},
             "NetworkSettings": {"Networks": {"%s_default" % proj: {"NetworkID": hashlib.sha256(
                 (proj + "net").encode()).hexdigest()}}}}]


def main():
    argv = sys.argv[1:]
    cwd = os.path.realpath(os.getcwd())
    with open(os.path.join(HERE, "calls.log"), "a") as f:
        f.write(json.dumps({"argv": [os.path.basename(sys.argv[0])] + argv, "cwd": cwd}) + "\n")
    bad = []
    if not (cwd == GUARD or cwd.startswith(GUARD + "/")):
        bad.append("cwd %s is outside the fixture" % cwd)
    proj = os.environ.get("COMPOSE_PROJECT_NAME")
    for i, a in enumerate(argv):
        if a in ("-p", "--project-name") and i + 1 < len(argv):
            proj = argv[i + 1]
        if a in ("-f", "--file") and i + 1 < len(argv):
            p = os.path.realpath(os.path.join(cwd, argv[i + 1]))
            if not p.startswith(GUARD + "/"):
                bad.append("compose file %s is outside the fixture" % p)
    if "compose" in argv and not (proj or "").startswith("moadixfx"):
        bad.append("compose project %r is not a fixture project" % proj)
    if bad:
        violation("; ".join(bad) + " :: " + " ".join(argv))
        print("docker shim: refused: " + "; ".join(bad), file=sys.stderr)
        return 1
    # 0.11 (item 1): the hook asks which containers and volumes are live, by label. ps.tsv and volumes.tsv hold the
    # answers (tab-separated, as the --format asks); docker-down makes the engine not answer.
    # 0.11 advisor review of 8fd2039 (A): the drill inspects the scratch and live containers before the restore.
    # `ps -aq --no-trunc --filter label=com.docker.compose.project=<p>` and `inspect <id>...` answer from
    # inspect.json ({project: [container]}) when it names the project, else one container per project whose fake
    # database exists (volumes/<p>_dbdata, made by fake_dotenvx), mounting that project's own volume and network.
    if argv[:1] == ["ps"] and "--format" not in argv and any(a.startswith("label=") for a in argv):
        proj = [a.split("=", 2)[2] for a in argv if a.startswith("label=com.docker.compose.project=")]
        for c in _containers(proj[0] if proj else ""):
            print(c["Id"])
        return 0
    if argv[:1] == ["inspect"]:
        ids = [a for a in argv[1:] if not a.startswith("-")]
        every = [c for p in _projects() for c in _containers(p)]
        print(json.dumps([c for c in every if c["Id"] in ids]))
        return 0
    if (argv[:1] == ["ps"] or argv[:2] in (["volume", "ls"], ["network", "ls"])) and "--format" in argv:
        if os.path.exists(os.path.join(HERE, "docker-down")):
            print("Cannot connect to the Docker daemon (shim: docker-down)", file=sys.stderr)
            return 1
        name = "ps.tsv" if argv[0] == "ps" else ("volumes.tsv" if argv[0] == "volume" else "networks.tsv")
        try:
            with open(os.path.join(HERE, name)) as f:
                sys.stdout.write(f.read())
        except OSError:
            pass
        return 0
    if "stop" in argv or "down" in argv:
        return 1 if os.path.exists(os.path.join(HERE, "fail-stop")) else 0
    try:
        with open(os.path.join(HERE, "counts.json")) as f:
            counts = json.load(f)
        print(int(counts[argv[-1]]))
        return 0
    except (OSError, ValueError, KeyError):
        print("docker shim: no count for %r" % (argv[-1] if argv else ""), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
