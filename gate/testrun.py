"""0.9.9 (round 0.9 row 9, ruled 2026-12-05; task-tracker MF-38, MF-39, MF-40): the supported way to run the
product's tests while building it.

The agent's session cannot reach a database (the sandbox refuses loopback, MF-39) and may not drive Docker (ruling 3
of increment 7c), so the gate runs the tests itself. `/moadix:run-tests` (PreToolUse sees the call) starts this
worker in the background. It runs the committed tree (HEAD) in the same confined run as the phase 8 tests gate:

  - what runs: product-tests.yaml's unit-level targets, else product-tools.yaml tests.command (check_exec.dev_targets);
  - where: tests.runner's image built from the product at HEAD, else the gate's node image (gate/v1/testimages.py);
  - with: the gate's service containers of tests.services (postgres), on the gate's or the product's image;
  - no network but the install step's proxy, no host path, no secret.

The result is .sdlc/cache/testrun.json (the agent reads it): status, commit, each target's counts, the failures, the
images used, and the run log's path under .sdlc/evidence/dev/. 0.9.15 (task-tracker MF-84): `kept` names each target's
JUnit file and each service container's log (the test database's), copied to .sdlc/cache/testrun/<run>/ before the
run is removed; the last KEEP_RUNS runs are kept. It changes no gate state and is never evidence for
APPROVE: the phase's own validators run the tests again.

    python3 -I gate/testrun.py <root>          the worker (started by start())
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
# where code exists: implementation, the fix lane's phases after it, and onboarding's baseline (an adopted
# product's own code); computed from gate/pathmap.py, never written out (check-hardcoded-state)
def _phases():
    from . import pathmap
    return (pathmap.IMPL,) + tuple(pathmap.LANE) + tuple(lab for _i, lab, _n, _p in pathmap.BASELINE)
RUN_TESTS = r"^/?(?:moadix:)?run-tests\b"


def cache_path(root):
    return os.path.join(root, ".sdlc", "cache", "testrun.json")


KEEP_RUNS = 5  # 0.9.15 (MF-84): the runs whose JUnit files and service logs are kept


def runs_dir(root):
    """0.9.15 (task-tracker MF-84): .sdlc/cache/testrun/<run>/ holds each run's JUnit files and service logs."""
    return os.path.join(root, ".sdlc", "cache", "testrun")


def prune(root, keep=KEEP_RUNS):
    """Remove all but the newest `keep` run folders (their names start with the run's UTC time)."""
    import shutil
    d = runs_dir(root)
    try:
        runs = sorted(x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)) and not os.path.islink(
            os.path.join(d, x)))
    except OSError:
        return
    for x in runs[:-keep] if keep else runs:
        shutil.rmtree(os.path.join(d, x), ignore_errors=True)


def _write(root, doc):
    p = cache_path(root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
    os.replace(p + ".tmp", p)


def read(root):
    try:
        with open(cache_path(root)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def is_run_tests(tool, tool_input):
    import re
    rx = re.compile(RUN_TESTS)
    if tool == "Skill":
        return bool(rx.match(str((tool_input or {}).get("skill") or "")))
    if tool == "SlashCommand":
        return bool(rx.match(str((tool_input or {}).get("command") or "")))
    return False


def start(cwd):
    """The deny reason, or None when the run was started (or one is running). Never raises."""
    try:
        from . import state
        root = state.find_root(cwd)
        if not root:
            return "/moadix:run-tests runs in a MOADIX product"
        st, problems = state.current_state(root)
        if problems:
            return "/moadix:run-tests: the gate state failed its integrity check"
        cur = str(st.get("current_phase") or "")
        if cur not in _phases():
            return ("/moadix:run-tests runs the product's tests from phase 7 on (and in onboarding phase B); the "
                    "current phase is %s" % (cur or "none"))
        p = subprocess.run([state.GIT, "-C", root, "rev-parse", "--verify", "HEAD"], capture_output=True, text=True)
        if p.returncode != 0:
            return "/moadix:run-tests runs the committed tree, and there is no commit yet"
        head = p.stdout.strip()
        old = read(root) or {}
        if old.get("status") == "running" and _alive(old.get("pid")):
            return None  # the agent reads the running result; one run at a time
        _write(root, {"status": "running", "commit": head, "phase": cur, "started": _now(), "pid": None})
        log = open(os.path.join(root, ".sdlc", "cache", "testrun.log"), "w")  # noqa: SIM115 (the worker's)
        w = subprocess.Popen([sys.executable, "-I", os.path.realpath(__file__), root], cwd=root,
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True)
        log.close()
        _write(root, {"status": "running", "commit": head, "phase": cur, "started": _now(), "pid": w.pid})
        return None
    except Exception as e:  # noqa: BLE001
        return "/moadix:run-tests could not start: %r" % (e,)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def work(root):
    sys.path.insert(0, os.path.join(HERE, "v1"))
    sys.path.insert(0, os.path.dirname(HERE))
    os.environ["MOADIX_PRODUCT_ROOT"] = root
    import contextlib
    import importlib
    with contextlib.suppress(ImportError):
        importlib.import_module("gate._testguard")  # exists only in test fixtures (as gate/v1/_launch.py)
    import check_exec
    from gate import confined, state
    st, _p = state.current_state(root)
    head = subprocess.run([state.GIT, "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    doc = {"commit": head, "phase": str(st.get("current_phase")), "started": _now(), "pid": os.getpid(),
           "status": "running"}
    _write(root, doc)
    try:
        pt = check_exec._pt(root)
        ui, _un = check_exec.dev_targets(root, pt, "ui")  # 0.11 (F9): the live run's ui targets
        try:
            targets, tnotes = check_exec.dev_targets(root, pt)
        except confined.Refused:
            if not ui:
                raise
            targets, tnotes = [], []
        keep = os.path.join(runs_dir(root), "%s-%s-%d" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), head[:7],
                                                          os.getpid()))
        fails, notes, tdata, kept = [], list(tnotes), [], []
        for gate, todo in (("dev-tests", targets), ("dev-ui", ui)):
            if not todo:
                continue
            f, n, data, _dest = check_exec.run_gate(root, st, gate, "dev", keep=keep + ("-ui" if gate == "dev-ui" else ""))
            fails += list(f)
            notes += list(n)
            tdata += (data or {}).get("targets") or []
            kept += (data or {}).get("kept") or []
        doc.update(status="fail" if fails else "pass", failures=fails, notes=notes, targets=tdata,
                   declared=[t[0] for t in targets] + [t[0] for t in ui],
                   kept=[os.path.relpath(x, root) for x in kept])
    except confined.Unavailable as e:
        doc.update(status="unknown", failures=["the tests could not run confined: %s" % e])
    except confined.Refused as e:
        doc.update(status="fail", failures=[str(e)])
    except Exception as e:  # noqa: BLE001 (never a pass)
        doc.update(status="unknown", failures=["%s: %s" % (type(e).__name__, e)])
    prune(root)
    doc.update(finished=_now(), pid=None)
    doc["images"] = [x for x in doc.get("notes") or [] if " ran on " in x]
    log = next((x[len("run log "):] for x in doc.get("notes") or [] if x.startswith("run log ")), None)
    if log:
        doc["log"] = log
    _write(root, doc)
    return 0 if doc["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(work(os.path.realpath(sys.argv[1])))
