#!/usr/bin/python3
"""0.8.4 suite: claude-security pinned in MOADIX's own marketplace, its installed version, and the scan gate.
Written before the fix; on 0.8.3 (ae79f2e) its fix checks fail.

    /usr/bin/python3 tests/rel084/run.py

  market   .claude-plugin/marketplace.json lists claude-security as a git-subdir source pinned to sha 3de591b
           (no ref, no version); the managed template enables claude-security@moadix and sets
           claude-security@claude-plugins-official to false; managed/render_policy.py renders exactly that and
           refuses an entry that could move (a ref, another sha, a relative path), in process. The pin is the
           same in render_policy.py and gate/secscan.py. The SessionStart drift check allows claude-security@moadix.
  version  gate/secscan.plugin_version reads claude-security@moadix from installed_plugins.json (managed scope
           first), never the newest folder in the plugin cache; none, two, malformed: unknown.
  gate     request-review in phase 9 with an untested version (0.13.1) or none installed starts no scan and
           records why; check-claude-security fails with that reason, and fails a hand-written result from an
           untested version. 0.12.0 scans and passes.
  sarif    a report with no SARIF, a SARIF that is not JSON, one with no runs, and a run with no results list
           each fail with a clear reason, never as a clean scan; a result with no SARIF recorded fails.
  docs     INSTALL's update section, the report, the README line, the version.

Fixtures only: throwaway repos under $TMPDIR, the stub checker, the claude stub (no account, no tokens).
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r84").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import pathmap, secscan, session, state  # noqa: E402  (the fixture gate's copy of this checkout)

RESULTS = []
T0 = time.time()
OLD = "ae79f2e"  # 0.8.3 (after the revert of the marketplace ref pin)
SHA = "3de591b90821c4739a5ce0971986ecd1ca0347a6"
PINNED = {"source": "git-subdir", "url": "https://github.com/anthropics/claude-plugins-official.git",
          "path": "plugins/claude-security", "sha": SHA}
OFFICIAL = "claude-security@claude-plugins-official"
TPL = os.path.join(REPO, "managed", "managed-settings.json")
RENDER = os.path.join(REPO, "managed", "render_policy.py")
PIN = "0123456789abcdef0123456789abcdef"
REPORT9 = "# Security report\n\n| ID | Severity | Description | Status |\n|---|---|---|---|\n%s\n"
CLEAN_JS = "export function add(a, b) { return a + b; }\n"


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def render(tpl=TPL, script=RENDER):
    r = subprocess.run(["/usr/bin/python3", "-I", script, tpl, "/cc", "/cc/moadix", PIN, "someone/moadix"],
                       capture_output=True, text=True)
    return r.returncode, (json.loads(r.stdout) if r.returncode == 0 else {}), r.stderr.strip()


# ------------------------------------------------------------------ market
def test_market():
    G = "market"
    mk = json.load(open(os.path.join(REPO, ".claude-plugin", "marketplace.json")))
    plugins = {p["name"]: p for p in mk.get("plugins") or []}
    cs = plugins.get("claude-security") or {}
    record(G, "MOADIX's marketplace lists claude-security as git-subdir, pinned to sha 3de591b, no ref, no version",
           cs.get("source") == PINNED and "version" not in cs and sorted(plugins) == ["claude-security", "moadix"],
           json.dumps(cs))
    old = json.loads(subprocess.run([fixtures.GIT, "-C", REPO, "show", OLD + ":.claude-plugin/marketplace.json"],
                                    capture_output=True, text=True).stdout or "{}")
    record(G, "control (0.8.3): its marketplace listed only moadix",
           [p.get("name") for p in old.get("plugins") or []] == ["moadix"], json.dumps(old)[:200])
    tpl = json.load(open(TPL))
    record(G, "the managed template enables claude-security@moadix and sets the official copy to false",
           tpl.get("enabledPlugins") == {"moadix@moadix": True, "claude-security@moadix": True, OFFICIAL: False},
           json.dumps(tpl.get("enabledPlugins")))
    rc, pol, err = render()
    ep = pol.get("enabledPlugins") or {}
    on = sorted(k for k, v in ep.items() if v is True)
    record(G, "the rendered policy enables exactly moadix@moadix and claude-security@moadix; the official copy is off",
           rc == 0 and on == ["claude-security@moadix", "moadix@moadix"] and ep.get(OFFICIAL) is False, err or on)
    import importlib.util
    spec = importlib.util.spec_from_file_location("render_policy", RENDER)
    rp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rp)
    record(G, "the pin is the same in render_policy.py, gate/secscan.py and the marketplace entry",
           rp.CLAUDE_SECURITY_SHA == secscan.PINNED_SHA == cs.get("source", {}).get("sha") == SHA and
           rp.CLAUDE_SECURITY_SOURCE == PINNED, "%s %s" % (rp.CLAUDE_SECURITY_SHA, secscan.PINNED_SHA))
    d = tempfile.mkdtemp(dir=E.base)
    cases = (("a ref instead of the sha", dict(PINNED, ref="main", sha=None)),
             ("a ref beside the sha", dict(PINNED, ref="main")),
             ("another sha", dict(PINNED, sha="0" * 40)),
             ("a short sha", dict(PINNED, sha=SHA[:12])),
             ("the official relative path", "./plugins/claude-security"),
             ("a github source following the default branch",
              {"source": "github", "repo": "anthropics/claude-plugins-official"}))
    for label, src in cases:
        if isinstance(src, dict):
            src = {k: v for k, v in src.items() if v is not None}
        bad = json.loads(json.dumps(mk))
        for p in bad["plugins"]:
            if p["name"] == "claude-security":
                p["source"] = src
        f = os.path.join(d, "m.json")
        with open(f, "w") as fh:
            json.dump(bad, fh)
        try:
            rp.claude_security_entry(f)
            got = "accepted"
        except SystemExit as e:
            got = str(e)
        record(G, "render_policy refuses a claude-security entry with %s" % label, "pinned" in got, got[:200])
    bad = json.loads(json.dumps(mk))
    bad["plugins"][1]["version"] = "0.12.0"
    with open(f, "w") as fh:
        json.dump(bad, fh)
    try:
        rp.claude_security_entry(f)
        got = "accepted"
    except SystemExit as e:
        got = str(e)
    record(G, "and one that adds a version field", "pinned" in got, got[:200])
    t = json.load(open(TPL))
    t["enabledPlugins"][OFFICIAL] = True
    tf = os.path.join(d, "tpl.json")
    with open(tf, "w") as fh:
        json.dump(t, fh)
    rc, _p, err = render(tf)
    record(G, "a template that enables the official claude-security again is refused", rc != 0 and "exactly" in err, err)
    t = json.load(open(TPL))
    t["enabledPlugins"].pop(OFFICIAL)
    with open(tf, "w") as fh:
        json.dump(t, fh)
    rc, _p, err = render(tf)
    record(G, "a template that leaves the official copy's false out is refused", rc != 0 and "disable" in err, err)
    record(G, "SessionStart drift: claude-security@moadix is allowed, the official copy is not",
           "claude-security@moadix" in session.ALLOWED and OFFICIAL not in session.ALLOWED, str(session.ALLOWED))


# ------------------------------------------------------------------ version
def test_version():
    G = "version"
    cache = os.path.join(E.base, "fakehome", ".claude", "plugins", "cache", "moadix", "claude-security")
    for v in ("0.12.0", "0.13.1"):
        os.makedirs(os.path.join(cache, v), exist_ok=True)
    E.installed_plugins({"version": "0.12.0", "gitCommitSha": SHA})
    record(G, "plugin_version reads claude-security@moadix from installed_plugins.json (0.12.0), though the cache "
              "also holds a newer folder (0.13.1)", secscan.plugin_version() == "0.12.0", secscan.plugin_version())
    src = subprocess.run([fixtures.GIT, "-C", REPO, "show", OLD + ":gate/secscan.py"], capture_output=True,
                         text=True).stdout
    record(G, "control (0.8.3): plugin_version took the last cache folder name (0.13.1 here)",
           "sorted(os.listdir(base))[-1]" in src and sorted(os.listdir(cache))[-1] == "0.13.1", "")
    E.installed_plugins({"version": "0.13.1", "scope": "user"}, {"version": "0.12.0", "scope": "managed"})
    record(G, "the managed-scope record wins over a user-scope one", secscan.plugin_version() == "0.12.0",
           secscan.plugin_version())
    E.installed_plugins({"version": "0.13.1", "gitCommitSha": "0fbfda5a91f4adc311daca25acc99132f40f0b6e"},
                        key=OFFICIAL)
    record(G, "only the official copy installed: unknown (it is not the plugin the policy enables)",
           secscan.plugin_version() == "unknown", secscan.plugin_version())
    E.installed_plugins({"version": "0.12.0"}, {"version": "0.13.1"})
    record(G, "two managed records: unknown (the gate does not guess)", secscan.plugin_version() == "unknown",
           secscan.plugin_version())
    with open(secscan.installed_plugins_file(), "w") as f:
        f.write("{not json")
    record(G, "a malformed installed_plugins.json: unknown", secscan.plugin_version() == "unknown",
           secscan.plugin_version())
    os.unlink(secscan.installed_plugins_file())
    record(G, "no installed_plugins.json: unknown", secscan.plugin_version() == "unknown", secscan.plugin_version())
    record(G, "the tested-versions list is exactly 0.12.0, and version_problem names the version and the list",
           secscan.TESTED_VERSIONS == ("0.12.0",) and secscan.version_problem("0.12.0") is None and
           "0.13.1" in (secscan.version_problem("0.13.1") or "") and "0.12.0" in (secscan.version_problem("0.13.1") or "")
           and "not installed" in (secscan.version_problem("unknown") or ""), secscan.version_problem("0.13.1"))
    E.installed_plugins({"version": "0.12.0", "gitCommitSha": SHA})


# ------------------------------------------------------------------ gate helpers
def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        pl = {"phase": label, "source_commit": head(p),
              "validation": {"verdict": "pass", "results": [], "digest": "sha256:fixture"}}
        r = E.checker("record", "--product", pid, "--action", "APPROVE %s" % label, "--code", E.fresh(),
                      "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
        assert r.returncode == 0, r.stdout + r.stderr
        state.append_line(p, r.stdout.strip())
    entries = [json.loads(l["body"]) for l in E.ledger(p)]
    state.write_phase(p, state.replay(pid, entries))


def gated(name, pid):
    p = E.repo(name, docs=("00-brd.md",))
    E.write(p, ".gitignore", "node_modules/\n")
    E.commit(p, "docs")
    E.init(p, pid)
    E.write(p, "src/a.js", CLEAN_JS)
    E.write(p, "sdlc/09-security-report.md", REPORT9 % "")
    E.commit(p, "init, then code")
    approve_until(p, pid, "9")
    return p


def scan_spec(spec):
    with open(os.path.join(E.shim, "claude-scan.json"), "w") as f:
        json.dump(spec, f)


def calls():
    f = os.path.join(E.shim, "claude-calls.log")
    return len(open(f).read().splitlines()) if os.path.exists(f) else 0


def request_review(p):
    payload = {"hook_event_name": "PreToolUse", "session_id": "r84", "cwd": p, "tool_name": "Skill",
               "tool_input": {"skill": "moadix:request-review",  # 0.9.8 (MF-72): the current phase
                              "args": state.current_state(p)[0]["current_phase"]}}
    E.hook("pretool", payload)


def wait_scan(p, budget=60):
    res = os.path.join(p, ".sdlc", "cache", "verify", "9", "claude-security", "result.json")
    lock = os.path.join(os.path.dirname(res), "scan.lock")
    hd = head(p)
    t0 = time.time()
    while time.time() - t0 < budget:
        if os.path.exists(res) and not os.path.exists(lock):
            try:
                r = json.load(open(res))
            except ValueError:
                r = {}
            if r.get("head") == hd:
                return r
        time.sleep(0.25)
    return None


def check(p):
    e = E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes")
    e.pop("MOADIX_PHASE_DOC", None)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_claude_security.py")], cwd=p, env=e, timeout=600)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def next_commit(p, n):
    E.write(p, "README.md", "rev %d\n" % n)
    E.commit(p, "rev %d" % n)


# ------------------------------------------------------------------ gate
def test_gate():
    G = "gate"
    stub = os.path.join(E.shim, "claude")
    shutil.copy(os.path.join(REPO, "tests", "lib", "claude_stub.py"), stub)
    os.chmod(stub, 0o755)
    p = gated("cs84", "cs84prod")
    scan_spec({"findings": [], "stamp": "head"})
    E.installed_plugins({"version": "0.13.1", "gitCommitSha": "0fbfda5a91f4adc311daca25acc99132f40f0b6e"})
    n0 = calls()
    request_review(p)
    res = wait_scan(p) or {}
    record(G, "an untested version (0.13.1) installed: request-review starts no claude session and records why",
           calls() == n0 and "0.13.1" in str(res.get("error")) and "tested" in str(res.get("error")) and
           res.get("plugin_version") == "0.13.1", json.dumps(res)[:400])
    rc, out = check(p)
    record(G, "check-claude-security fails, naming the version and the tested list",
           rc == 1 and "0.13.1" in out and "0.12.0" in out, out[-500:])
    next_commit(p, 1)
    E.installed_plugins()
    request_review(p)
    res = wait_scan(p) or {}
    rc, out = check(p)
    record(G, "none installed as claude-security@moadix: no scan, and the check says it is not installed",
           calls() == n0 and rc == 1 and "not installed" in out, out[-400:])
    next_commit(p, 2)
    E.installed_plugins({"version": "0.12.0", "gitCommitSha": SHA})
    request_review(p)
    res = wait_scan(p) or {}
    rc, out = check(p)
    record(G, "0.12.0 installed: one scan runs, its result records the version and the commit, and the clean scan "
              "passes", calls() == n0 + 1 and res.get("plugin_version") == "0.12.0" and res.get("plugin_sha") == SHA
           and rc == 0 and "claude-security 0.12.0" in out, out[-400:])
    rf = secscan.result_file(p)
    good = json.load(open(rf))
    forged = dict(good, plugin_version="0.13.1")
    with open(rf, "w") as f:
        json.dump(forged, f)
    rc, out = check(p)
    record(G, "a finished result from an untested version is not accepted by the check",
           rc == 1 and "not accepted" in out and "0.13.1" in out, out[-400:])
    nosarif = {k: v for k, v in good.items() if k not in ("sarif", "sarif_sha256")}
    with open(rf, "w") as f:
        json.dump(nosarif, f)
    rc, out = check(p)
    record(G, "a result with no SARIF recorded fails (not read as a clean scan)",
           rc == 1 and "no SARIF recorded" in out, out[-400:])
    return p


# ------------------------------------------------------------------ sarif
def test_sarif(p):
    G = "sarif"
    n = 10
    for mode, want, label in (
            ("omit", "has no CLAUDE-SECURITY-RESULTS.sarif", "a report with no SARIF"),
            ("garbage", "is not JSON", "a SARIF that is not JSON"),
            ("no-runs", "has no runs", "a SARIF with no runs"),
            ("no-results", "run 0 has no results list", "a run with no results list")):
        n += 1
        next_commit(p, n)
        scan_spec({"findings": [], "stamp": "head", "sarif": mode})
        request_review(p)
        res = wait_scan(p) or {}
        rc, out = check(p)
        record(G, "%s fails with a clear reason, never as a clean scan" % label,
               rc == 1 and ("no SARIF" in out or "no usable SARIF" in out) and want in out, out[-400:])
        record(G, "  ... and the reason names the problem (%s)" % want, want in str(res.get("error")),
               str(res.get("error"))[:300])
    n += 1
    next_commit(p, n)
    scan_spec({"findings": [], "stamp": "head", "write_report": False})
    request_review(p)
    res = wait_scan(p) or {}
    rc, out = check(p)
    record(G, "a scan that wrote no report at all fails, saying there is no SARIF to read",
           rc == 1 and "no SARIF" in out and "wrote no CLAUDE-SECURITY-* report" in out, out[-400:])
    src = subprocess.run([fixtures.GIT, "-C", REPO, "show", OLD + ":gate/secscan.py"], capture_output=True,
                         text=True).stdout
    record(G, "control (0.8.3): a SARIF with no runs was read as zero findings",
           'for run in doc.get("runs") or []' in src and "sarif_problem" not in src, "")


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    key = "## Updating from 0.8.3 to 0.8.4"
    sec = inst.split(key, 1)[1].split("\n## ", 1)[0] if key in inst else ""
    record(G, "INSTALL has the 0.8.3 to 0.8.4 update section: the suite, the render check, the marketplace update "
              "and the version to see", "tests/rel084/run.py" in sec and "tests/install/render.py" in sec and
           "claude-security@moadix" in sec and "0.12.0" in sec, sec[:300])
    rep = os.path.join(REPO, "docs", "release-0.8.4-report.md")
    record(G, "the report exists", os.path.exists(rep) and "0.8.4" in open(rep).read())
    readme = open(os.path.join(REPO, "README.md")).read()
    record(G, "the README lists the suite", "tests/rel084/run.py" in readme)
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.8.4 or later", tuple(int(x) for x in v.split(".")) >= (0, 8, 4), v)


def main():
    try:
        p = None
        for t in (test_market, test_version, test_gate, test_sarif, test_docs):
            try:
                if t is test_sarif:
                    if p:
                        t(p)
                    else:
                        record("sarif", "group ran (needs the gate group's product)", False, "no product")
                elif t is test_gate:
                    p = t()
                else:
                    t()
            except Exception as e:  # a crashing group is a failure, never a skip
                import traceback
                record(t.__name__, "group ran to the end", False, "%s: %s\n%s" % (type(e).__name__, e,
                                                                                 traceback.format_exc()[-1500:]))
        viol = E.violations()
        record("guard", "no test read, wrote or started a real product, keychain or ~/.claude", not viol, viol)
    finally:
        E.remove()
    n = len(RESULTS)
    bad = [r for r in RESULTS if not r[2]]
    for g, name, _ok in bad:
        print("FAILED [%s] %s" % (g, name))
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - len(bad), len(bad), time.time() - T0))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
