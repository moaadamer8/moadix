#!/usr/bin/python3
"""Validator worker: `validate.py <product-root> <phase-label>`.

Started detached by the gate (REVIEW), never by the agent: it writes
.sdlc/cache/, which the agent cannot write. Runs every validator registered
for the phase (gate/config/registry.yaml, ported from v1) exactly as v1's
gate.py run_validators did, and writes one cache file keyed per commit
(gate/validation.py).

The validators are the ported v1 modules in gate/v1/. They read files only;
the one that can execute product code (check-surface-coverage's enumerator)
does so under sandbox-exec with a deny-all-writes profile and fails closed when
that is unavailable. The live probe is off in gate runs (MOADIX_GATE_RUN).
"""
import contextlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.dirname(GATE_DIR))
sys.path.insert(0, os.path.join(GATE_DIR, "v1"))

with contextlib.suppress(ImportError):  # only in test fixtures' gate copies; never installed
    importlib.import_module("gate._testguard")  # exists only in test fixtures
from gate import state, validation  # noqa: E402
import hlib  # noqa: E402

V1 = os.path.join(GATE_DIR, "v1")
LAUNCH = os.path.join(V1, "_launch.py")
GUARD_KEYS = ("MOADIX_GUARD_ROOT", "MOADIX_GUARD_REPO", "MOADIX_GUARD_SHIM")
TRUSTED_BIN = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
TIMEOUT = 180
# check-lld needs PyYAML + openapi-spec-validator; v1's check-lld.sh provisioned
# them with `uv run --with`, and refused (exit 127, a failure) without uv.
UV_PACKAGES = {"check_lld": ["pyyaml", "openapi-spec-validator"]}



def phase_doc(st):
    """v1's phase doc plus, since 0.7.0 (Addition 2), each phase closed by PROCEED-PAST with its reason
    and the findings it passed that are still open, and the carried items whose target phase is
    closed (release blockers, ruling Q5). Read by build-scorecard."""
    from gate import critic, opcmd, verify
    doc = hlib.v1_phase_doc(st)
    pp = {lab: (why, still) for lab, why, still in opcmd.proceeded_phases(st)}
    for p in doc.get("phases") or []:
        if str(p.get("label")) in pp:
            why, still = pp[str(p["label"])]
            p["proceeded_reason"] = why
            p["proceeded_open_findings"] = still
    doc["open_carries"] = [dict(c, id=cid) for cid, c in critic.overdue_carries(st, verify.active_waivers(st))]
    return doc

def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def trusted(name):
    for d in TRUSTED_BIN:
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    return None


def scope_of(st):
    """product, feature or hotfix (0.9.11): the validator scope of the active cycle."""
    from gate import pathmap
    f = st.get("feature")
    return "hotfix" if pathmap.is_hotfix(f) else "feature" if f else "product"


def validators_for(label, scope="product"):
    """Validators registered for the phase label in this scope (increment 6). A component's
    `scope` is product (the default: it reads the product's own sdlc/ documents), feature
    (it checks a feature's additions) or both (it judges code, tools or verifier evidence,
    which a feature cycle needs exactly as the product did)."""
    reg = hlib.load_yaml(os.path.join(GATE_DIR, "config", "registry.yaml")) or {}
    # 0.9.11: a hotfix runs only the validators registered for it (scope hotfix)
    want = ("hotfix",) if scope == "hotfix" else ("feature", "both") if scope == "feature" else ("product", "both")
    return [c for c in (reg.get("components") or [])
            if str(c.get("kind")) == "validator" and str(c.get("phase")) == str(label)
            and str(c.get("scope") or "product") in want]


def profile_na(root):
    """{validator_id: (reason, phase)} the Target Platform Ruling makes N/A (v1
    gate.profile_na_validators). Fails OPEN to "nothing is N/A" on any error:
    over-verifying is the safe direction."""
    try:
        import check_profile
        ruling, _err = check_profile.read_ruling(os.path.join(root, "sdlc"))
        if not ruling:
            return None, {}
        prof = hlib.load_yaml(hlib.config_path(root, "profiles.yaml"))
        entry = ((prof.get("profiles") or {}).get(ruling) or {})
        out = {}
        for na in (entry.get("not_applicable") or []):
            if na.get("validator"):
                out[str(na["validator"])] = (str(na.get("reason") or "").strip(), str(na.get("phase")))
        return ruling, out
    except Exception:
        return None, {}


def argv_for(c):
    mod = str(c.get("module"))
    path = os.path.join(V1, mod + ".py")
    args = [str(a) for a in (c.get("args") or [])]
    if mod in UV_PACKAGES:
        uv = trusted("uv")
        if not uv:
            return None, "uv is required (it provisions %s); refusing to pass an unvalidated contract" % (
                ", ".join(UV_PACKAGES[mod]))
        argv = [uv, "run", "--quiet", "--no-project"]
        for pkg in UV_PACKAGES[mod]:
            argv += ["--with", pkg]
        return argv + ["python3", "-I", LAUNCH, path] + args, None
    return [sys.executable, "-I", LAUNCH, path] + args, None


def run_one(root, c, env):
    argv, why = argv_for(c)
    if argv is None:
        return 127, why
    try:
        limit = int(c.get("timeout") or TIMEOUT)  # increment 5: gate-run tools take longer
    except (TypeError, ValueError):
        limit = TIMEOUT
    try:
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True, timeout=limit,
                           stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "validator timed out after %ds" % limit
    except OSError as exc:
        return 127, "validator could not be executed: %r" % (exc,)


def result_of(rc):
    return "pass" if rc == 0 else "unknown" if rc == 2 else "fail"


VERIFIER_WAIT = 1200  # 0.8.1 (MF-62): seconds the worker waits, at its end, for verifiers still running
VERIFIER_POLL = 2


def verifier_wait():
    """VERIFIER_WAIT; a test fixture's gate copy (only) may shorten it."""
    if os.path.exists(os.path.join(GATE_DIR, "_testguard.py")) and os.environ.get("MOADIX_TEST_VERIFIER_WAIT"):
        return float(os.environ["MOADIX_TEST_VERIFIER_WAIT"])
    return VERIFIER_WAIT


def pending_verifiers(root, st, label):
    """The verifiers launched at this commit that have not written their evidence yet (gate/verify.py "pending")."""
    from gate import verify
    out = []
    try:  # files only (polled while waiting): a schedule and brief at this commit, and no evidence file yet
        for name, (role, _base, _hd, _req) in sorted(verify.scheduled(root, st, label).items()):
            d = verify._dir(root, str(role["phase"]), name)
            if role.get("triage") or not os.path.exists(os.path.join(d, "schedule.json")):
                continue
            if not os.path.exists(verify.evidence_file(root, str(role["phase"]), name)):
                out.append(name)
    except Exception:  # noqa: BLE001 (check-verifiers itself reports what it cannot read)
        return []
    return out


def wait_for_verifiers(root, st, label):
    deadline = time.time() + verifier_wait()
    while pending_verifiers(root, st, label) and time.time() < deadline:
        time.sleep(VERIFIER_POLL)


def verify_digest(root, label):
    from gate import verify
    return verify.evidence_digest(root, label)


def builds(c):
    """0.9.4: the validators that build the product's images (the executing gates, check-trivy)."""
    return str(c.get("module")) == "check_exec" or (str(c.get("module")) == "check_scanners" and
                                                     "trivy" in [str(a) for a in c.get("args") or []])


def pin_preflight(root, comps):
    """0.9.4 (MF-81): a failing row when a Dockerfile pin is gone from its branch's index, or the pin proposal is
    not applied as written; None otherwise (nothing builds, or every pin resolves). Notes go to the run's log."""
    if not any(builds(c) for c in comps):
        return None
    from gate import pins
    try:
        probs, notes = pins.preflight(root)
    except Exception as e:  # the preflight never stops a run by failing itself: the build is the final check
        sys.stderr.write("pin preflight could not run: %s: %s\n" % (type(e).__name__, e))
        return None
    for n in notes:
        sys.stderr.write("pin preflight: %s\n" % n)
    if not probs:
        return None
    out = "\n".join("FAIL %s" % p for p in probs)
    return {"validator": "preflight-pins", "command": "gate/pins.py check", "exit_code": 1, "result": "fail",
            "first_line": ("FAIL %s" % probs[0])[:200], "output": out + "\nThe run stopped before anything built: "
            "fix the pins, then end the turn to run the validators."}


def row_of(vid, cmd, c, rc, out):
    lines = [ln for ln in out.splitlines() if ln.strip() and not ln.strip().startswith(
        ("MINOR ", "FROZEN-BLOCKER ", "DROPPED ", "ALLOWLISTED ", "UNFIXED", "CARRIED "))]
    first = lines[0] if lines else ""
    verifiers = str(c.get("module")) == "check_verifiers"
    if verifiers and rc != 0:  # 0.8.1: the line that says why, not an OK line of another verifier
        first = next((ln for ln in lines if not ln.strip().startswith("OK ")), first)
    # 0.8.1 (MF-62): check-verifiers exits 3 when its only problem is a verifier still writing: STALE, not a failure
    res = "stale" if rc == 3 and verifiers else result_of(rc)
    return {"validator": vid, "command": cmd, "exit_code": rc, "result": res, "first_line": first[:200],
            "output": out[-6000:]}


def main():
    if len(sys.argv) not in (3, 4):
        sys.stderr.write("usage: validate.py <product-root> <phase-label> [<hotfix scope HF-id>]\n")
        return 2
    root, label = os.path.realpath(sys.argv[1]), sys.argv[2]
    scope = sys.argv[3] if len(sys.argv) == 4 else None  # 0.9.12: a hotfix's follow-up while its feature runs
    if not re.match(r"^(?:\d{1,2}[a-z]?|B|HF)$", label):  # 0.9.11: HF, a hotfix's first phase
        return 2
    if scope is not None and not re.match(r"^HF-[A-Za-z0-9_.-]{1,61}$", scope):
        return 2
    sl = "%s.%s" % (label, scope) if scope else label
    os.makedirs(validation.cache_dir(root), exist_ok=True)
    lf = validation.lock_file(root, sl)
    if validation.running(root, sl) is not None:
        return 0
    with open(lf, "w") as f:
        f.write("%d %f" % (os.getpid(), time.time()))
    finished = False
    try:
        st, problems = state.current_state(root)
        if problems:
            sys.stderr.write("gate state failed its integrity check; not validating: %s\n" % "; ".join(problems))
            return 1
        if scope:
            if scope not in (st.get("_follow_ups") or []):
                sys.stderr.write("%s is not a hotfix awaiting its follow-up\n" % scope)
                return 1
            st = state.view(st, scope)
        k = validation.key(root, st, label)
        started = now()
        with tempfile.TemporaryDirectory(prefix="moadix-validate-") as tmp:
            doc_path = os.path.join(tmp, "phase-doc.json")
            with open(doc_path, "w") as f:
                json.dump(phase_doc(st), f)
            env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/var/empty"),
                   "LANG": "en_US.UTF-8", "TMPDIR": tmp, "MOADIX_PRODUCT_ROOT": root,
                   "MOADIX_PHASE_DOC": doc_path, "MOADIX_GATE_RUN": "yes", "MOADIX_FEATURE": st.get("feature") or ""}
            if os.path.exists(os.path.join(GATE_DIR, "_testguard.py")):  # test fixtures only
                env.update({k: os.environ[k] for k in GUARD_KEYS + ("MOADIX_TEST_GITHUB_TOKEN", "MOADIX_TEST_ENGINE", "MOADIX_DOUBLE_DIR", "MOADIX_DOUBLE_OUTPUTS", "MOADIX_FIXTURE_CACHE") if k in os.environ})
            ruling, na = profile_na(root)
            results = []
            minor = []  # increment 7 (Amendment 3 section 5): MINOR findings go to a file, not the summary
            frozen_blockers = []  # 0.7.2 (ruling A1): shown in full in REVIEW and APPROVE, never blocking
            dropped = []  # 0.9.3 (MF-79): malformed critic findings, dropped and named
            allowed = []  # 0.8.0 (task-tracker MF-59): allowlisted test-fixture findings, shown in REVIEW
            unfixed, unfixed_only = [], []  # 0.8.2
            rows = {}  # 0.8.1: validator id -> (component, full output), for the end-of-run verifier re-check
            comps = validators_for(label, scope_of(st))
            pre = pin_preflight(root, comps)  # 0.9.4 (MF-81): a stale pin stops the run before anything builds
            if pre:
                results.append(pre)
                comps = []
            for c in comps:
                vid = str(c.get("id"))
                cmd = " ".join([str(c.get("module"))] + [str(a) for a in (c.get("args") or [])])
                if vid in na and na[vid][1] == str(label):
                    results.append({"validator": vid, "command": cmd, "exit_code": None, "result": "n/a-by-profile",
                                    "first_line": ("ruling %s: %s" % (ruling, na[vid][0]))[:200], "output": ""})
                    continue
                rc, out = run_one(root, c, env)
                rows[vid] = (c, out)
                results.append(row_of(vid, cmd, c, rc, out))
            # 0.8.1 (task-tracker MF-62): check-verifiers ran when the run started, perhaps before a verifier launched
            # just before it had written its evidence (the critics wrote theirs a minute later, and the result said
            # MISSING for good). At the end of the run it runs again, after waiting for every verifier still running
            # (launched at this commit, no evidence yet); one that has not written by then is STALE, never MISSING.
            for i, r in enumerate(results):
                c = (rows.get(r["validator"]) or (None, ""))[0]
                if c is None or str(c.get("module")) != "check_verifiers":
                    continue
                if r["exit_code"] == 0 and not pending_verifiers(root, st, label) and \
                        verify_digest(root, label) == k.get("verifiers"):
                    continue  # it passed, and no verifier has written or been launched since
                wait_for_verifiers(root, st, label)
                rc, out = run_one(root, c, env)
                rows[r["validator"]] = (c, out)
                results[i] = row_of(r["validator"], r["command"], c, rc, out)
                k["verifiers"] = verify_digest(root, label)  # the evidence this result read
            for vid, (_c, out) in rows.items():
                minor += ["%s: %s" % (vid, ln.strip()[len("MINOR "):]) for ln in out.splitlines()
                          if ln.strip().startswith("MINOR ")]
                frozen_blockers += [ln.strip()[len("FROZEN-BLOCKER "):] for ln in out.splitlines()
                                    if ln.strip().startswith("FROZEN-BLOCKER ")]
                dropped += [ln.strip()[len("DROPPED "):] for ln in out.splitlines()
                            if ln.strip().startswith("DROPPED ")]  # 0.9.3 (MF-79)
                # 0.8.0 (MF-59): from the whole output (the stored output keeps only its tail)
                allowed += validation.allowlisted([{"validator": vid, "output": out}])
                # 0.8.2: the unfixed image findings (REVIEW lists them; APPROVE records the set) and whether they are the
                # validator's only failures
                got, only = validation.unfixed_of(out)
                unfixed += got
                if only:
                    unfixed_only.append(vid)
        verdict = "pass" if all(r["result"] in ("pass", "n/a-by-profile") for r in results) else (
            "unknown" if any(r["result"] == "unknown" for r in results) and
            not any(r["result"] == "fail" for r in results) else "fail")
        mf = validation.minor_file(root, label, st)
        os.makedirs(os.path.dirname(mf), exist_ok=True)
        with open(mf + ".tmp", "w") as f:
            f.write("# MINOR findings, phase %s (%s), commit %s. Never blocking; not shown in APPROVE or REVIEW.\n" % (
                label, validation.scope_of(st), k.get("commit") if isinstance(k, dict) else ""))
            f.write("".join("- %s\n" % m for m in minor) or "(none)\n")
        os.replace(mf + ".tmp", mf)
        data = {"version": 1, "phase": label, "scope": validation.scope_of(st), "key": k, "started_at": started,
                "finished_at": now(), "minor": len(minor), "minor_file": os.path.relpath(mf, root),
                "frozen_blockers": frozen_blockers,
                "dropped": dropped,
                "allowlisted": allowed,  # 0.8.0 (MF-59): shown in REVIEW
                "unfixed": unfixed, "unfixed_sha256": validation.unfixed_digest(unfixed) if unfixed else None,
                "unfixed_only": unfixed_only,  # 0.8.2: listed in REVIEW; APPROVE records the set
                "verdict": verdict, "results": results}
        tmpf = validation.cache_file(root, sl) + ".tmp"
        with open(tmpf, "w") as f:
            json.dump(data, f, indent=1, sort_keys=True)
        os.replace(tmpf, validation.cache_file(root, sl))
        with contextlib.suppress(Exception):  # 0.9.2: the fix lane's check history (gate/lane.py)
            from gate import lane
            if isinstance(k, dict) and k.get("commit") and k.get("clean"):
                lane.record_history(root, k["commit"], results)
        finished = True
        return 0
    finally:
        with contextlib.suppress(OSError):
            os.unlink(lf)
        if finished:
            # 0.9.0 (Amendment 5 section 2.2): the gate's worker closes a clean phase; the agent cannot request it.
            # After the lock is gone: until then the result reads as still running.
            from gate import auto
            auto.advance(root)


if __name__ == "__main__":
    sys.exit(main())
