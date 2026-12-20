#!/usr/bin/python3
"""0.9.4 suite: pins (increment 4 of docs/ROUND-0.9-PLAN.md, ruled 2026-12-04). Written before the fix; on 0.9.3
its fix checks fail.

    /usr/bin/python3 tests/rel094/run.py

  age      the vulnerability database age limit: 3 days in phase 9 and at release, 7 days elsewhere; at the boundary
           a database just inside the limit passes and one just past it fails; a missing or unreadable date is
           UNKNOWN; check-trivy fails on a stale database and records the database date with its evidence;
           check-osv records that osv.dev was queried live
  docs     the report, INSTALL, README, the version

Fixtures only: throwaway repos under $TMPDIR, a fake trivy with its own cache, the stub checker.
"""
import datetime
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r94").build()
os.environ["MOADIX_FIXTURE_CACHE"] = os.path.join(E.base, "tool-cache")  # the fake trivy's own DB cache
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
import toolrun  # noqa: E402
from gate import pathmap  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "c9e4672"  # 0.9.3
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 4, 12, 0, tzinfo=UTC)

FAKE_TRIVY = """#!/usr/bin/python3
# Fixture trivy (tests/rel094): no network. `--download-db-only` writes the DB's metadata with the date in
# db-updated-at (empty: no date); every scan reports nothing.
import json, os, sys
a = sys.argv[1:]
d = os.path.dirname(os.path.realpath(__file__))
if "--download-db-only" in a:
    c = a[a.index("--cache-dir") + 1]
    os.makedirs(os.path.join(c, "db"), exist_ok=True)
    when = open(os.path.join(d, "db-updated-at")).read().strip()
    meta = {"Version": 2}
    if when:
        meta["UpdatedAt"] = when
    json.dump(meta, open(os.path.join(c, "db", "metadata.json"), "w"))
    sys.exit(0)
out = a[a.index("--output") + 1] if "--output" in a else None
if out:
    json.dump({"SchemaVersion": 2, "Results": []}, open(out, "w"))
sys.exit(0)
"""


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def fake_trivy(updated):
    ver = str(toolrun.pins()["trivy"]["version"])
    d = os.path.join(E.home, "tools", "trivy-%s" % ver)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "trivy"), "w") as f:
        f.write(FAKE_TRIVY)
    os.chmod(os.path.join(d, "trivy"), 0o755)
    with open(os.path.join(d, ".moadix-tool.json"), "w") as f:
        json.dump({"version": ver}, f)
    with open(os.path.join(d, "db-updated-at"), "w") as f:
        f.write(updated)


def product(name):
    p = E.repo(name, docs=())
    E.write(p, "package-lock.json", json.dumps({"name": name, "lockfileVersion": 3, "packages": {}}) + "\n")
    E.commit(p, "fixture")
    E.init(p, name + "fx")
    E.commit(p, "init")
    return p


def trivy(p):
    e = E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes")
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_scanners.py"), "--tool", "trivy"], cwd=p, env=e,
                    timeout=300)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


# ------------------------------------------------------------------ age
def test_age():
    G = "age"
    lim = toolrun.db_age_limit
    record(G, "the limit is 3 days in phase 9 and at release, 7 days elsewhere",
           (lim(pathmap.SECURITY), lim(pathmap.RELEASE), lim("8"), lim("10a")) == (3, 3, 7, 7),
           (lim(pathmap.SECURITY), lim(pathmap.RELEASE), lim("8"), lim("10a")))
    for days, label, ok in ((2.99, "9", True), (3.01, "9", False), (6.99, "8", True), (7.01, "8", False)):
        _age, _l, prob = toolrun.db_age(iso(NOW - datetime.timedelta(days=days)), label, now=NOW)
        record(G, "phase %s: a database %.2f days old %s" % (label, days, "passes" if ok else "fails"),
               (prob is None) == ok, prob)
    for bad in (None, "", "yesterday"):
        try:
            toolrun.db_age(bad, "9", now=NOW)
            got = "no error"
        except toolrun.ToolUnavailable as e:
            got = str(e)
        record(G, "a database date of %r is UNKNOWN, never fresh" % (bad,), "UNKNOWN" in got, got)
    now = datetime.datetime.now(UTC)
    p = product("tv")
    fake_trivy(iso(now - datetime.timedelta(days=1)))
    rc, out = trivy(p)
    record(G, "check-trivy: a 1-day-old database passes and is named in the notes",
           rc == 0 and "vulnerability database: %s" % iso(now - datetime.timedelta(days=1))[:10] in out, out[-800:])
    idx = [json.loads(ln) for ln in open(os.path.join(p, ".sdlc", "evidence", "index.jsonl"))]
    record(G, "the evidence records the database date", any("vulnerability_db" in i and "limit 3" in
                                                             i["vulnerability_db"] for i in idx), idx[-1:])
    fake_trivy(iso(now - datetime.timedelta(days=4)))
    rc, out = trivy(p)
    record(G, "check-trivy: a 4-day-old database fails in phase 9", rc == 1 and "days old" in out and
           "at most 3 days" in out, out[-800:])
    fake_trivy("")
    rc, out = trivy(p)
    record(G, "check-trivy: a database with no date is UNKNOWN", rc == 2 and "UNKNOWN" in out, out[-800:])
    src = open(os.path.join(REPO, "gate", "v1", "check_scanners.py")).read()
    record(G, "check-osv records that osv.dev was queried live", "osv.dev queried live at" in src)
    old = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:gate/v1/toolrun.py" % OLD], capture_output=True,
                         text=True).stdout
    record(G, "control (0.9.3): no database age limit", "DB_MAX_AGE_DAYS" not in old)


# ------------------------------------------------------------------ preflight and helper
INDEX = os.path.join(E.base, "index")
os.makedirs(INDEX, exist_ok=True)
os.environ["MOADIX_FIXTURE_INDEX"] = INDEX


def put_index(url, data):
    import re as _re
    with open(os.path.join(INDEX, _re.sub(r"[^A-Za-z0-9.-]", "_", url)), "wb") as f:
        f.write(data)


def apkindex(pkgs):
    import io
    import tarfile
    text = "".join("C:Q1x=\nP:%s\nV:%s\nA:aarch64\n\n" % (n, v) for n, v in pkgs).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("APKINDEX")
        ti.size = len(text)
        tf.addfile(ti, io.BytesIO(text))
    return buf.getvalue()


def packages_xz(pkgs):
    import lzma
    return lzma.compress("".join("Package: %s\nVersion: %s\nArchitecture: arm64\n\n" % (n, v)
                                 for n, v in pkgs).encode())


DIG = "sha256:" + "ab" * 32
ALPINE_DF = "FROM alpine:3.20@%s\nRUN apk add --no-cache curl=8.14.1-r1 && apk add --no-cache tini=0.19.0-r3\n" % DIG
DEBIAN_DF = ("FROM debian:bookworm-slim@%s\nRUN apt-get update && apt-get install -y --no-install-recommends "
             "ca-certificates=20230311 libssl3=3.0.15-1~deb12u1\n" % DIG)


def pins_product(name, files, phase=None):
    p = E.repo(name, docs=())
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(".sdlc/\n")
    E.init(p, name + "fx")  # before the code: a product with code starts in onboarding mode
    for rel, text in files.items():
        E.write(p, rel, text)
    E.commit(p, "fixture")
    if phase:
        import base64
        from gate import state as gstate
        for label in pathmap.LABELS[:pathmap.LABELS.index(phase)]:
            pl = {"phase": label, "source_commit": subprocess.run(["/usr/bin/git", "-C", p, "rev-parse", "HEAD"],
                                                                  capture_output=True, text=True).stdout.strip(),
                  "validation": {"verdict": "pass", "results": [], "digest": "sha256:fixture"}}
            r = E.checker("record", "--product", name + "fx", "--action", "APPROVE %s" % label, "--code", E.fresh(),
                          "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
            assert r.returncode == 0, r.stdout + r.stderr
            gstate.append_line(p, r.stdout.strip())
        gstate.write_phase(p, gstate.replay(name + "fx", [json.loads(ln["body"]) for ln in E.ledger(p)]))
    return p


def test_preflight():
    G = "preflight"
    from gate import pins
    a_urls, d_urls = pins.index_urls("alpine", "v3.20"), pins.index_urls("debian", "bookworm")
    put_index(a_urls[0], apkindex([("curl", "8.14.1-r2"), ("tini", "0.19.0-r3")]))
    put_index(a_urls[1], apkindex([("htop", "3.3.0-r0")]))
    put_index(d_urls[0], packages_xz([("ca-certificates", "20230311"), ("libssl3", "3.0.11-1~deb12u2")]))
    put_index(d_urls[2], packages_xz([("libssl3", "3.0.15-1~deb12u1")]))
    p = pins_product("pa", {"Dockerfile": ALPINE_DF})
    probs, notes = pins.preflight(p)
    record(G, "superseded: an apk pin the index no longer has is named with the version the index has",
           len(probs) == 1 and "curl=8.14.1-r1" in probs[0] and "8.14.1-r2" in probs[0] and "Dockerfile:2" in
           probs[0], (probs, notes))
    record(G, "present: a pin the index has passes (tini)", not any("tini" in x for x in probs), probs)
    q = pins_product("pd", {"Dockerfile": DEBIAN_DF})
    probs, notes = pins.preflight(q)
    record(G, "Debian: a pin in the security index resolves; one in no index fails", not probs, (probs, notes))
    E.write(q, "Dockerfile", DEBIAN_DF.replace("ca-certificates=20230311", "ca-certificates=20230311 "
                                                                         "gone-pkg=1.0-1"))
    E.commit(q, "a withdrawn package")
    probs, _n = pins.preflight(q)
    record(G, "withdrawn: a package the index does not have at all is named so", len(probs) == 1 and
           "gone-pkg=1.0-1" in probs[0] and "no such package" in probs[0], probs)
    r = pins_product("pu", {"Dockerfile": "FROM node:24-slim@%s\nRUN apt-get update && apt-get install -y "
                                          "curl=7.88.1-10+deb12u12\n" % DIG})
    probs, notes = pins.preflight(r)
    record(G, "a stage whose branch the tag does not tell is noted, never failed", not probs and
           any("moadix-os" in n for n in notes), (probs, notes))
    E.write(r, "Dockerfile", "FROM node:24-slim@%s\n# moadix-os: debian bookworm\nRUN apt-get update && apt-get "
                             "install -y curl=7.88.1-10+deb12u12\n" % DIG)
    E.commit(r, "name the branch")
    probs, notes = pins.preflight(r)
    record(G, "... and with a moadix-os line it is checked", len(probs) == 1 and "curl=7.88.1-10+deb12u12" in probs[0],
           (probs, notes))
    s = pins_product("pn", {"Dockerfile": "FROM alpine:3.19@%s\nRUN apk add curl=8.0-r0\n" % DIG})
    probs, notes = pins.preflight(s)
    record(G, "an index that cannot be read is noted and never stops the run", not probs and
           any("could not be read" in n for n in notes), (probs, notes))
    t = pins_product("pw", {"Dockerfile": ALPINE_DF}, phase="9")
    E.stop(t)
    rv = E.review_until_fresh(t, "9", contract=False)
    record(G, "the worker stops a run that builds before anything runs: REVIEW names preflight-pins",
           "preflight-pins: FAIL" in rv and "curl=8.14.1-r1" in rv and "check-trivy" not in rv, rv[-1200:])

    G = "helper"
    npm_url = "https://registry.npmjs.org/left-pad"
    today = datetime.datetime.now(UTC)  # relative to the run's date: 1.4.0 is 33 days old, 1.5.0 only 3
    put_index(npm_url, json.dumps({"time": {"1.3.0": "2018-04-09T00:00:00Z",
                                            "1.4.0": iso(today - datetime.timedelta(days=33)),
                                            "1.5.0": iso(today - datetime.timedelta(days=3))}}).encode())
    h = pins_product("hp", {"Dockerfile": ALPINE_DF, "package.json": json.dumps(
        {"name": "hp", "dependencies": {"left-pad": "1.3.0"}}) + "\n"})
    before = subprocess.run(["/usr/bin/git", "-C", h, "status", "--porcelain"], capture_output=True, text=True).stdout
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "pins.py"), "propose", h], cwd=h, env=E.env())
    after = subprocess.run(["/usr/bin/git", "-C", h, "status", "--porcelain", "--untracked-files=all"],
                           capture_output=True, text=True).stdout
    path = os.path.join(h, ".sdlc-proposals", "pins.yaml")
    doc = json.loads("".join(ln for ln in open(path) if not ln.startswith("#"))) if os.path.exists(path) else {}
    byname = {e["name"]: e for e in doc.get("pins") or []}
    record(G, "the helper proposes the apk pin the index has now, with its basis",
           byname.get("curl", {}).get("proposed") == "8.14.1-r2" and "APKINDEX" in byname["curl"]["basis"],
           (r.stdout, doc))
    record(G, "... and an npm pin only at a release at least 14 days old (1.4.0, not 1.5.0)",
           byname.get("left-pad", {}).get("proposed") == "1.4.0", doc)
    record(G, "it changes nothing but its own proposal file", not before.strip() and
           after.strip() == "?? .sdlc-proposals/pins.yaml", after)
    ctx = E.prompt(h, "ADOPT %s" % E.fresh())
    record(G, "ADOPT never takes the pin proposal", "nothing to adopt" in ctx, ctx[-300:])
    probs, _n = pins.preflight(h)
    record(G, "the proposal not yet applied: no problem (the pin is at its current version)",
           not [x for x in probs if "proposal" in x], probs)
    E.write(h, "Dockerfile", ALPINE_DF.replace("8.14.1-r1", "8.14.1-r2"))
    E.commit(h, "apply the pin proposal")
    probs, _n = pins.preflight(h)
    record(G, "applied as written: no problem", not probs, probs)
    E.write(h, "Dockerfile", ALPINE_DF.replace("8.14.1-r1", "8.14.0-r9"))
    E.commit(h, "a pin the proposal does not name")
    probs, _n = pins.preflight(h)
    record(G, "a pin changed to a version the proposal does not name fails", any(
        "does not name" in x and "8.14.0-r9" in x for x in probs), probs)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.3 to 0.9.4 update section with this suite",
           "## Updating from 0.9.3 to 0.9.4" in inst and "tests/rel094/run.py" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.4-report.md")))
    record(G, "the README lists the suite", "rel094" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.4 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 4), v)


def main():
    try:
        test_age()
        test_preflight()
        test_docs()
    finally:
        bad = list(E.violations())
        record("guard", "no test read, wrote or started a real product, keychain or ~/.claude", not bad, bad[:3])
        E.remove() if not os.environ.get("KEEP") else print("kept", E.base)
    n = len(RESULTS)
    f = sum(1 for r in RESULTS if not r[2])
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (n, n - f, f, time.time() - T0))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
