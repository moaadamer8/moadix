#!/usr/bin/python3
"""0.9.8 suite: small gate defects (round 0.9 row 8, ruled 2026-12-05; task-tracker MF-29, MF-31, MF-34, MF-35,
MF-37, MF-61, MF-72; GF-1, GF-2). Written before the fix; on 0.9.7 its fix checks fail.

    /usr/bin/python3 tests/rel098/run.py

  csv     MF-29: an accepted-risk row's asvs_id is checked (a malformed or empty one fails; `none` passes)
  lld     MF-31: a SEC-ID's section ends at the next heading of its level, so a CON-n owned by phase 5 does not lend
          the SEC-ID before it phase 5
  prov    MF-34: an env.files file dotenvx has fully encrypted is not a secret file, and its keys are present; an
          unencrypted one still fails
  path    MF-37: phase 7 writes compose.yaml, compose.yml, docker-compose.yaml, knip.json, tsconfig.*.json
  rr      MF-72, MF-35: /moadix:request-review with no argument or another phase is refused, naming the phase and the
          critic; with the current phase it goes on; the command's text says so
  fuzz    MF-61: Schemathesis runs at the L-fuzz tier (4096 MiB), which a product may raise to 2x
  park    GF-1: PARK with no park: section stops the root compose file's stack and counts its running containers
          before and after; with no stack it records and tags, saying nothing was stopped; a park: section still
          wins
  pins    GF-2: the OS branch of FROM postgres:18-alpine@sha256:... and node:22-slim@sha256:... comes from the
          pinned image's os-release; a moadix-os line that disagrees is a problem; an unreadable image keeps the note
  docs    the report, INSTALL, README, the guide, the version

Fixtures only: throwaway repos under $TMPDIR, the docker shim, the stub checker, fixture os-release files.
"""
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r98").build()
OSREL = os.path.join(E.base, "os-release")
os.makedirs(OSREL)
os.environ["MOADIX_FIXTURE_OSRELEASE"] = OSREL
os.environ["MOADIX_FIXTURE_CACHE"] = os.path.join(E.base, "tool-cache")
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import pathmap  # noqa: E402

RESULTS = []
T0 = time.time()
OLD = "d09b07f"  # 0.9.7


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def product(name, files=None, config=None, docs=("00-brd.md",)):
    p = E.repo(name, docs=docs)
    for rel, text in (files or {}).items():
        E.write(p, rel, text)
    E.commit(p, "product")
    E.init(p, re.sub(r"[^a-z0-9]", "", name) + "fx")
    if config is not None:
        E.write(p, ".sdlc/config/product-tools.yaml", config)
    return p


def check(p, module, *args):
    e = E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes")
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", module + ".py")] + list(args), cwd=p, env=e, timeout=300)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


# ------------------------------------------------------------------ csv (MF-29)
TM = ("# Threat model\n\n### TH-1 Note tampering\n\nAgainst US-001.\n\n### TH-2 Flooding\n\nAgainst US-001.\n\n"
      "### SEC-001 - Stored XSS in a note\n\n- **Trust boundary:** TB-1\n- **Threat:** TH-1\n")


def controls(aid):
    return ("sec_id,th_id,asvs_id,verification\nSEC-001,TH-1,V1.2.1,unit test of the output encoder\n"
            "accepted-risk,TH-2,%s,operator acceptance recorded in sdlc/04-threat-model.md Residual risk\n" % aid)


def test_csv():
    G = "csv"
    for aid, ok, what in (("not-an-asvs-id", False, "a malformed asvs_id"), ("", False, "an empty asvs_id"),
                          ("none", True, "`none`"), ("V12.2.1", True, "a well-formed asvs_id")):
        p = product("csv%d" % len(RESULTS), {"sdlc/04-threat-model.md": TM, "sdlc/4/SEC-CONTROLS.csv": controls(aid)})
        rc, out = check(p, "check_sec_csv", "--phase", "4")
        if ok:
            record(G, "MF-29: an accepted-risk row with %s passes" % what, rc == 0, out[-500:])
        else:
            record(G, "MF-29: an accepted-risk row with %s fails, naming the rule and `none`" % what,
                   rc == 1 and "of an accepted-risk row is not an ASVS 5.0.0 requirement ID" in out and "`none`" in out,
                   out[-500:])


# ------------------------------------------------------------------ lld (MF-31)
def test_lld():
    G = "lld"
    import check_lld
    text = ("# Threat model\n\n## Controls\n\n### SEC-018 - Rate limit\n\n- **Owner phase:** 5\n\n"
            "### SEC-019 - Host check\n\n- **Owner phase:** 7\n\n## Shared resources\n\n### CON-001 DB\n\n"
            "- **Owner phase:** 7\n\n### CON-002 Cache\n\n- **Owner phase:** 5\n")
    path = os.path.join(E.base, "tm-mf31.md")
    with open(path, "w") as f:
        f.write(text)
    got = check_lld.phase5_sec_ids(path)
    record(G, "MF-31: CON-002 (owner phase 5) after SEC-019 (owner 7) does not make SEC-019 phase 5's; SEC-018 stays",
           got == ["SEC-018"], got)
    with open(path, "w") as f:
        f.write("### SEC-020 - X\n\n#### Notes\n\n- **Owner phase:** 5\n")
    record(G, "a sub-heading inside the SEC-ID's section keeps it", check_lld.phase5_sec_ids(path) == ["SEC-020"],
           check_lld.phase5_sec_ids(path))


# ------------------------------------------------------------------ prov (MF-34)
PROV = ("# Provisioning\n\n| Variable | Purpose | Source of truth | Required | Owner |\n|---|---|---|---|---|\n"
        "| DATABASE_URL | the database | 1Password vault app/prod | yes | the operator |\n")
ENC = ("#/---BEGIN DOTENV PUBLIC KEY---/\nDOTENV_PUBLIC_KEY_LOCAL=\"03ab\"\n"
       "DATABASE_URL=\"encrypted:BDb7t0n9\"\n")
PLAIN = "DOTENV_PUBLIC_KEY_LOCAL=\"03ab\"\nDATABASE_URL=\"postgres://u@h/db\"\n"


def test_prov():
    G = "prov"
    os.environ.pop("DATABASE_URL", None)
    files = {"sdlc/06b-provisioning.md": PROV, ".env.example": "DATABASE_URL=\n"}
    p = product("prov1", dict(files, **{"env/local.env": ENC}), "env:\n  files: [env/local.env]\n")
    rc, out = check(p, "check_provisioning")
    record(G, "MF-34: a required variable dotenvx encrypted in env.files counts as present (not exported in the "
              "gate's shell)", rc == 0 and "DATABASE_URL: present, encrypted in env/local.env" in out, out[-600:])
    q = product("prov2", dict(files, **{".env.production": ENC}), "build: {}\n")
    rc, out = check(q, "check_provisioning")
    record(G, "MF-34: check-env's default file (.env.production), committed fully encrypted, is not a secret file",
           rc == 0 and "SECRET FILE TRACKED" not in out and ".env.production is committed fully encrypted" in out,
           out[-600:])
    r = product("prov3", dict(files, **{".env.production": PLAIN}), "build: {}\n")
    rc, out = check(r, "check_provisioning")
    record(G, "an env file with a plain value is still a tracked secret file, and its key is not present",
           rc == 1 and "SECRET FILE TRACKED BY GIT: .env.production" in out and
           "required variable DATABASE_URL is not set" in out, out[-600:])


# ------------------------------------------------------------------ path (MF-37)
def test_path():
    G = "path"
    p7 = next(pid for pid, label, _n, _p in pathmap.PHASES if label == "7")
    want = ["compose.yaml", "compose.yml", "docker-compose.yaml", "knip.json", "tsconfig.build.json",
            "tsconfig.test.json"]
    got = {w: pathmap.phase_owners(w) for w in want}
    record(G, "MF-37: phase 7 owns compose.yaml, compose.yml, docker-compose.yaml, knip.json and tsconfig.*.json",
           all(p7 in o for o in got.values()), got)
    record(G, "docker-compose.yml and tsconfig.json are still phase 7's",
           p7 in pathmap.phase_owners("docker-compose.yml") and p7 in pathmap.phase_owners("tsconfig.json"))


# ------------------------------------------------------------------ rr (MF-72, MF-35)
def test_rr():
    G = "rr"
    p = product("rr", {"README.md": "x\n"})
    from gate import state
    cur = state.current_state(p)[0]["current_phase"]
    for args, what in (("", "no argument"), ("phase %s is done" % cur, "a descriptive argument"),
                       ("9" if cur != "9" else "8", "another phase")):
        d, why = E.pretool(p, "Skill", {"skill": "moadix:request-review", "args": args})
        record(G, "MF-72: request-review with %s is refused, naming the current phase" % what,
               d == "deny" and "Call /moadix:request-review %s" % cur in why and "moadix:gap-critic" in why,
               (d, why[:400]))
    d, why = E.pretool(p, "SlashCommand", {"command": "/moadix:request-review"})
    record(G, "the slash-command form with no argument is refused too", d == "deny" and "no argument" in why, why[:300])
    d, why = E.pretool(p, "Skill", {"skill": "moadix:request-review", "args": cur})
    record(G, "with the current phase it is not refused for its argument", "takes the gate's current phase" not in why,
           (d, why[:300]))
    text = open(os.path.join(REPO, "commands", "request-review.md")).read()
    record(G, "MF-35: the command says it starts the validators, not the verifier agents, and to relaunch the critic",
           "does not run the verifier agents" in text and "launch that agent again" in text)


# ------------------------------------------------------------------ fuzz (MF-61)
def test_fuzz():
    G = "fuzz"
    from gate import confined
    import check_exec
    record(G, "MF-61: Schemathesis runs at the L-fuzz tier", check_exec.GATES["schemathesis"]["tier"] == "L-fuzz"
           if hasattr(check_exec, "GATES") else '"schemathesis": {"phases": {"8": "TS8", "10b": "RG3"}, "image": '
           '"python", "tier": "L-fuzz"' in open(os.path.join(E.home, "gate", "v1", "check_exec.py")).read())
    lf, lim = confined.limits("L-fuzz", {}), confined.limits("L", {})
    record(G, "L-fuzz is L with 4096 MiB", lf["memory_mb"] == 4096 and lim["memory_mb"] == 2048 and
           {k: v for k, v in lf.items() if k != "memory_mb"} == {k: v for k, v in lim.items() if k != "memory_mb"},
           (lf, lim))
    record(G, "a product may raise it to 2x (8192 MiB), not beyond",
           confined.limits("L-fuzz", {"limits": {"L-fuzz": {"memory_mb": 8192}}})["memory_mb"] == 8192)
    try:
        confined.limits("L-fuzz", {"limits": {"L-fuzz": {"memory_mb": 9000}}})
        over = ""
    except confined.Refused as e:
        over = str(e)
    record(G, "... and 9000 is refused", "above" in over, over)


# ------------------------------------------------------------------ park (GF-1)
def ledger_n(p):
    return len(open(os.path.join(p, ".sdlc", "ledger.jsonl")).read().splitlines())


def test_park():
    G = "park"
    p = product("pk", {"compose.yaml": "name: moadixfx-pk\nservices:\n  app:\n    image: x\n"})
    E.set_counts({"-q": 3})
    n0, c0 = ledger_n(p), len(E.shim_calls())
    ctx = E.prompt(p, "PARK %s" % E.fresh())
    calls = [c["argv"] for c in E.shim_calls()[c0:]]
    record(G, "GF-1: PARK with no park: section is recorded with one code", "tagged moadix-parked-" in ctx and
           ledger_n(p) == n0 + 1, ctx[:400])
    f = os.path.join(p, "compose.yaml")
    record(G, "it stopped the root compose file's stack (docker compose -f compose.yaml -p <its name> stop)",
           ["docker", "compose", "-f", f, "-p", "moadixfx-pk", "stop"] in calls, calls)
    ps = ["docker", "compose", "-f", f, "-p", "moadixfx-pk", "ps", "-q"]
    record(G, "it counted the running containers before and after the stop",
           calls.count(ps) == 2 and calls.index(ps) < calls.index(ps[:-2] + ["stop"]) and
           "running_after" in ctx and "running_before" in ctx, (calls, ctx[:300]))
    record(G, "the reply says it used the default", "no `park:` section" in ctx, ctx[:400])
    q = product("pk2", {"README.md": "x\n"})
    c0 = len(E.shim_calls())
    ctx = E.prompt(q, "PARK %s" % E.fresh())
    record(G, "with no stack: recorded and tagged, nothing run, and it says nothing was stopped",
           "Nothing was stopped" in ctx and "tagged moadix-parked-" in ctx and len(E.shim_calls()) == c0, ctx[:400])
    r = product("pk3", {"compose.yaml": "name: moadixfx-pk3\nservices: {}\n"})
    pyml = os.path.join(r, ".sdlc", "product.yaml")
    base = open(pyml).read().replace("park: null\n", "")
    with open(pyml, "w") as fh:
        fh.write(base + "park:\n  stop: [docker, compose, -p, moadixfx-pk3, down]\n  counts:\n"
                        "    orders: [docker, compose, -p, moadixfx-pk3, run, --rm, db, orders]\n")
    E.set_counts({"orders": 4})
    c0 = len(E.shim_calls())
    ctx = E.prompt(r, "PARK %s" % E.fresh())
    calls = [c["argv"] for c in E.shim_calls()[c0:]]
    record(G, "a declared park: section still wins (its own stop and counts)",
           "\"orders\": 4" in ctx and ["docker", "compose", "-p", "moadixfx-pk3", "down"] in calls and
           not any("ps" in c for c in calls), (ctx[:300], calls))


# ------------------------------------------------------------------ pins (GF-2)
HEX_PG, HEX_NODE, HEX_X = "a1" * 32, "b2" * 32, "c3" * 32
ALPINE_REL = 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.22.2\nPRETTY_NAME="Alpine Linux v3.22"\n'
DEBIAN_REL = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n'


def test_pins():
    G = "pins"
    from gate import pins
    with open(os.path.join(OSREL, HEX_PG), "w") as f:
        f.write(ALPINE_REL)
    with open(os.path.join(OSREL, HEX_NODE), "w") as f:
        f.write(DEBIAN_REL)
    df = ("FROM postgres:18-alpine@sha256:%s\nRUN apk add --no-cache curl=8.14.1-r0\n\n"
          "FROM node:22-slim@sha256:%s\nRUN apt-get install -y --no-install-recommends curl=7.88.1-10+deb12u12\n"
          "FROM registry.example/distroless@sha256:%s\nRUN apk add --no-cache jq=1.7.1-r0\n") % (HEX_PG, HEX_NODE, HEX_X)
    p = product("pn", {"Dockerfile": df})
    got = {x["name"] + "/" + x["family"]: x["os"] for x in pins.os_pins(p)}
    record(G, "GF-2: postgres:18-alpine@sha256 is read as alpine v3.22 from its os-release, with no marker",
           got.get("curl/apk") == ("alpine", "v3.22"), got)
    record(G, "node:22-slim@sha256 is read as debian bookworm", got.get("curl/apt") == ("debian", "bookworm"), got)
    record(G, "an image with no os-release stays unknown", got.get("jq/apk") is None, got)
    probs, notes = pins.preflight(p)
    record(G, "... and the preflight keeps its note for it, saying the image's os-release could not be read",
           any("jq=1.7.1-r0" in n and "os-release could not be read" in n for n in notes), notes)
    record(G, "the two read stages are looked up in their index (not noted as unknown)",
           not any("curl=8.14.1-r0" in n and "cannot be told" in n for n in notes), notes)
    q = product("pn2", {"Dockerfile": "FROM postgres:18-alpine@sha256:%s\n# moadix-os: alpine v3.20\n"
                                      "RUN apk add --no-cache curl=8.14.1-r0\n" % HEX_PG})
    probs, notes = pins.preflight(q)
    record(G, "a moadix-os line that disagrees with the pinned image is a problem, naming both",
           any("moadix-os: alpine v3.20" in x and "os-release says alpine v3.22" in x for x in probs), probs)
    r = product("pn3", {"Dockerfile": "FROM postgres:18-alpine@sha256:%s\n# moadix-os: alpine v3.22\n"
                                      "RUN apk add --no-cache curl=8.14.1-r0\n" % HEX_PG})
    probs, _n = pins.preflight(r)
    record(G, "a moadix-os line that agrees is no problem", not any("moadix-os" in x for x in probs), probs)
    s = product("pn4", {"Dockerfile": "FROM postgres:18-alpine\nRUN apk add --no-cache curl=8.14.1-r0\n"})
    _p, notes = pins.preflight(s)
    record(G, "an unpinned FROM with such a tag keeps the note, which says to pin it by digest",
           any("not pinned by digest" in n for n in notes), notes)
    record(G, "parse_os_release: alpine-release's bare version, and a non-Debian ID_LIKE=debian is not Debian",
           pins.parse_os_release("3.21.4\n") == ("alpine", "v3.21") and
           pins.parse_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=noble\n") is None)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.7 to 0.9.8 update section", "## Updating from 0.9.7 to 0.9.8" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.8-report.md")))
    record(G, "the README lists the suite", "rel098" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.8 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 8), v)
    cov = open(os.path.join(REPO, "commands", "coverage.md")).read()
    # 0.10 (item 12): the guide's paragraphs carry no release tags; the fixes are checked by their text
    record(G, "the guide has the small fixes and the os-release rule",
           "takes the gate's current phase as its only argument" in cov and "own os-release" in cov)
    record(G, "run-all.sh lists the suite", "rel098|fixture|tests/rel098/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())


def main():
    try:
        test_csv()
        test_lld()
        test_prov()
        test_path()
        test_rr()
        test_fuzz()
        test_park()
        test_pins()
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
