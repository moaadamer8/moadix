#!/usr/bin/python3
"""0.9.7 suite: scanner accuracy (round 0.9 row 6, ruled 2026-12-05; task-tracker MF-76, MF-77, MF-67, MF-70,
MF-68). Written before the fix; on 0.9.6 its fix checks fail.

    /usr/bin/python3 tests/rel097/run.py

  osv      check-trivy asks osv.dev about every package it lists: a distribution package by its source package
           (libssl3 -> openssl, MF-77), a language package by purl; it joins OSV's rating with Trivy's by CVE and
           package and takes the higher one, saying so (MF-76); what only OSV knows is a finding; OSV's fixed version
           counts; a distribution package OSV cannot be asked about fails; osv.dev unreadable is UNKNOWN
  sbom     check-osv's committed CycloneDX SBOMs: the same source-package query (MF-77)
  unknown  an Unknown-severity vulnerability with no fixed version is in the unfixed set APPROVE 9 accepts (MF-68)
  compose  the root compose file's builds are built and scanned (MF-67); a build.target is passed as --target in
           check-trivy and accepted by the live checks (MF-70); a target that is no stage fails; the acceptance key
           of a target-built image names the target, and keys without one are unchanged
  cvss     the CVSS v3 base score and the ecosystems
  docs     the report, INSTALL, README, the version

Fixtures only: throwaway repos under $TMPDIR, a fake trivy, fixture OSV records, the engine double, the stub checker.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r97").build()
os.environ["MOADIX_FIXTURE_CACHE"] = os.path.join(E.base, "tool-cache")
OSVDB = os.path.join(E.base, "osv-records.json")
os.environ["MOADIX_FIXTURE_OSV"] = OSVDB
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401

RESULTS = []
T0 = time.time()
OLD = "b47df13"  # 0.9.6
SD = "." + "sdlc"
IMG = "registry.example/fixture-app:1.0"
DIGEST = "registry.example/fixture-app@sha256:" + "ab" * 32
BASE = "registry.example/fixture-base@sha256:" + "ef" * 32
ALPINE = {"Family": "alpine", "Name": "3.24.1"}


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run(["/usr/bin/git", "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def old_home(files):
    h = os.path.join(E.base, "home096")
    if not os.path.isdir(h):
        os.makedirs(h)
        for n in os.listdir(E.home):
            if n == "gate":
                shutil.copytree(os.path.join(E.home, n), os.path.join(h, n), symlinks=True)
            else:
                os.symlink(os.path.join(E.home, n), os.path.join(h, n))
        for rel in files:
            p = subprocess.run(["/usr/bin/git", "-C", REPO, "show", "%s:%s" % (OLD, rel)], capture_output=True,
                               text=True)
            with open(os.path.join(h, rel), "w") as f:
                f.write(p.stdout)
    return h


# ------------------------------------------------------------------ the fake trivy
FAKE_TRIVY = """#!/usr/bin/python3
# Fixture trivy (tests/rel097). `image --download-db-only` dates its DB now; `fs` reports canned-fs.json (or nothing);
# `image ... <ref>` copies canned-image.json; `image ... --input <tar>` reads the engine double's saved record and
# reports canned-built.json: {"os": {...}, "pkgs": [...], "rules": [[marker, vuln], ...]}, each vuln whose marker its
# Dockerfile (as built: up to its target stage) contains.
import json, os, sys, tarfile, datetime
d = os.path.dirname(os.path.realpath(__file__))
a = sys.argv[1:]
def opt(f):
    return a[a.index(f) + 1] if f in a and a.index(f) + 1 < len(a) else None
out = opt("--output")
if "--download-db-only" in a:
    c = opt("--cache-dir")
    os.makedirs(os.path.join(c, "db"), exist_ok=True)
    json.dump({"Version": 2, "UpdatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
              open(os.path.join(c, "db", "metadata.json"), "w"))
    sys.exit(0)
# what this double was handed goes in its own report: under sandbox-exec it may write only --output (as rel082's)
def report(doc):
    doc["FixtureArgs"] = a
    json.dump(doc, open(out, "w"))
if a[0] == "fs":
    p = os.path.join(d, "canned-fs.json")
    report(json.load(open(p)) if os.path.exists(p) else {"Results": []})
elif a[0] == "image" and out and opt("--input"):
    with tarfile.open(opt("--input")) as tf:
        rec = json.load(tf.extractfile("moadix-double-image.json"))
    c = json.load(open(os.path.join(d, "canned-built.json")))
    vulns = [v for marker, v in c.get("rules") or [] if marker in rec["dockerfile"]]
    report({"SchemaVersion": 2, "CreatedAt": "2026-12-05T10:00:00Z", "ArtifactName": opt("--input"),
               "ArtifactType": "container_image", "Metadata": {"ImageID": rec["id"], "RepoDigests": [],
                                                              "OS": c.get("os")},
               "Results": [{"Target": "built (alpine 3.24.1)", "Class": "os-pkgs", "Type": "alpine",
                            "Vulnerabilities": vulns, "Packages": c.get("pkgs") or []}],
               "FixtureDockerfile": rec["dockerfile"]})
elif a[0] == "image" and out:
    report(json.load(open(os.path.join(d, "canned-image.json"))))
sys.exit(0)
"""


def fake_trivy():
    import toolrun
    ver = str(toolrun.pins()["trivy"]["version"])
    d = os.path.join(E.home, "tools", "trivy-%s" % ver)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "trivy"), "w") as f:
        f.write(FAKE_TRIVY)
    os.chmod(os.path.join(d, "trivy"), 0o755)
    with open(os.path.join(d, ".moadix-tool.json"), "w") as f:
        json.dump({"version": ver}, f)
    built(d, [], [])
    return d


def pkg(name, ver, src=None, srcver=None, rel=None):
    p = {"Name": name, "Version": ver, "Identifier": {"PURL": "pkg:apk/alpine/%s@%s?distro=3.24.1" % (name, ver)}}
    if src:
        p["SrcName"] = src
    if srcver:
        p["SrcVersion"] = srcver
    if rel:
        p["SrcRelease"] = rel
    return p


def vuln(cve, name, sev, ver="1.0-r0", fixed=None):
    v = {"VulnerabilityID": cve, "PkgName": name, "PkgID": "%s@%s" % (name, ver), "InstalledVersion": ver,
         "Severity": sev}
    if fixed:
        v["FixedVersion"] = fixed
    return v


def canned(tdir, vulns, pkgs, os_md=None):
    doc = {"SchemaVersion": 2, "CreatedAt": "2026-12-05T09:00:00Z", "ArtifactName": IMG, "ArtifactType": "container_image",
           "Metadata": {"ImageID": "sha256:" + "cd" * 32, "RepoDigests": [DIGEST], "OS": os_md or ALPINE},
           "Results": [{"Target": "%s (alpine 3.24.1)" % IMG, "Class": "os-pkgs", "Type": "alpine",
                        "Vulnerabilities": vulns, "Packages": pkgs}]}
    with open(os.path.join(tdir, "canned-image.json"), "w") as f:
        json.dump(doc, f)


def built(tdir, rules, pkgs, os_md=None):
    with open(os.path.join(tdir, "canned-built.json"), "w") as f:
        json.dump({"os": os_md or ALPINE, "pkgs": pkgs, "rules": rules}, f)


def osv_records(*recs):
    with open(OSVDB, "w") as f:
        json.dump(list(recs), f)


def osv(oid, eco, name, versions, vector=None, fixed=None, aliases=(), qual=None):
    rec = {"id": oid, "aliases": list(aliases), "affected": [{"package": {"ecosystem": eco, "name": name},
                                                               "versions": list(versions)}]}
    if vector:
        rec["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if qual:
        rec["database_specific"] = {"severity": qual}
    if fixed:
        rec["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
    return rec


V94 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"   # 9.4
V75 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"   # 7.5
V53 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"   # 5.3


def product(name, files, tools):
    p = E.repo(name, docs=())
    for rel, text in files.items():
        E.write(p, rel, text)
    E.commit(p, "fixture")
    E.init(p, re.sub(r"[^a-z0-9]", "", name) + "fx")
    E.commit(p, "init")
    E.write(p, ".sdlc-proposals/config/product-tools.yaml", tools)
    ctx = E.prompt(p, "ADOPT %s" % E.fresh())
    assert "product-tools.yaml" in ctx and "NOT" not in ctx, ctx
    return p


def check(p, module, *args, home=None, **env):
    home = home or E.home
    e = E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes", **env)
    e.pop("MOADIX_PHASE_DOC", None)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(home, "gate", "v1", "_launch.py"),
                     os.path.join(home, "gate", "v1", module + ".py")] + list(args), cwd=p, env=e, timeout=300)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def trivy(p, home=None, **env):
    return check(p, "check_scanners", "--tool", "trivy", home=home, **env)


def unfixed_lines(out):
    return [json.loads(ln.strip()[len("UNFIXED "):]) for ln in out.splitlines() if ln.strip().startswith("UNFIXED {")]


def scan_args(p):
    """The arguments fixture trivy was handed in this commit's last scan, from its reports in the evidence (it may
    write only its --output under sandbox-exec, so it keeps no log of its own)."""
    d, hd, out = os.path.join(p, SD, "evidence", "9"), git(p, "rev-parse", "HEAD")[:12], []
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.startswith("trivy-") and name.endswith("-%s.json" % hd):
            try:
                a = json.load(open(os.path.join(d, name))).get("FixtureArgs")
            except (OSError, ValueError, AttributeError):
                a = None
            if a:
                out.append(a)
    return out


def built_evidence(p):
    f = os.path.join(p, SD, "evidence", "9", "trivy-built-%s.json" % git(p, "rev-parse", "HEAD")[:12])
    return json.load(open(f)) if os.path.exists(f) else None


def double_calls():
    try:
        return [json.loads(ln) for ln in open(os.path.join(E.base, "engine-double", "calls.log"))]
    except OSError:
        return []


IMAGES = "images:\n  - %s\n" % IMG


# ------------------------------------------------------------------ osv (MF-76, MF-77)
def test_osv():
    G = "osv"
    tdir = fake_trivy()
    zlib = pkg("zlib", "1.3.2-r1", "zlib", "1.3.2", "r1")
    ssl = [pkg("libssl3", "3.5.9-r0", "openssl", "3.5.9", "r0"), pkg("libcrypto3", "3.5.9-r0", "openssl", "3.5.9", "r0")]
    p = product("osvimg", {"README.md": "x\n"}, IMAGES)

    # 1. MF-76: Trivy Medium, OSV Critical -> Critical, and it says so
    canned(tdir, [vuln("CVE-2026-4738", "zlib", "MEDIUM", "1.3.2-r1", fixed="1.3.2-r2")], [zlib])
    osv_records(osv("ALPINE-CVE-2026-4738", "Alpine:v3.24", "zlib", ["1.3.2-r1"], V94, fixed="1.3.2-r2",
                    aliases=["CVE-2026-4738"]))
    rc, out = trivy(p)
    record(G, "MF-76: Trivy rates it Medium, OSV Critical (CVSS 9.4): the finding is Critical and fails",
           rc == 1 and re.search(r"FAIL  \[critical\] CVE-2026-4738 .*zlib@1\.3\.2-r1", out), out[-900:])
    record(G, "the finding says both ratings and which was taken",
           "Trivy Medium, OSV Critical (ALPINE-CVE-2026-4738 CVSS 9.4); taken as Critical" in out, out[-900:])
    rc0, out0 = trivy(p, home=old_home(["gate/v1/check_scanners.py"]))
    record(G, "control (0.9.6): the same image passes on Trivy's Medium", rc0 == 0 and "[medium] CVE-2026-4738" in out0,
           out0[-500:])
    canned(tdir, [vuln("CVE-2026-4738", "zlib", "HIGH", "1.3.2-r1", fixed="1.3.2-r2")], [zlib])
    osv_records(osv("ALPINE-CVE-2026-4738", "Alpine:v3.24", "zlib", ["1.3.2-r1"], V53, aliases=["CVE-2026-4738"]))
    rc, out = trivy(p)
    record(G, "the higher one is taken either way: Trivy High over OSV Medium stays High",
           rc == 1 and "FAIL  [high] CVE-2026-4738" in out and "taken as High" in out, out[-700:])

    # 2. MF-77: libssl3 asked as openssl; OSV only; with a fix -> fails as fixable
    canned(tdir, [], [zlib] + ssl)
    osv_records(osv("ALPINE-CVE-2026-88822", "Alpine:v3.24", "openssl", ["3.5.9-r0"], V75, fixed="3.5.9-r1",
                    aliases=["CVE-2026-88822"]),
                osv("ALPINE-CVE-2026-99999", "Alpine:v3.24", "libssl3", ["3.5.9-r0"], V94, aliases=["CVE-2026-99999"]))
    rc, out = trivy(p)
    record(G, "MF-77: libssl3 and libcrypto3 are asked about as their source package openssl, and OSV's CVE is found",
           rc == 1 and re.search(r"FAIL  \[high\] CVE-2026-88822 .*libssl3@", out) and
           re.search(r"FAIL  \[high\] CVE-2026-88822 .*libcrypto3@", out), out[-900:])
    record(G, "a finding only OSV reports says so, and its fixed version comes from OSV",
           "reported by OSV only" in out and "(fixed in 3.5.9-r1)" in out, out[-900:])
    record(G, "a record filed under the binary name (libssl3) is not what the gate asks for", "CVE-2026-99999" not in out,
           out[-600:])
    record(G, "the evidence notes how many packages osv.dev was asked about",
           "osv.dev asked about 2 package(s) of %s by source package and purl" % IMG in out, out[-900:])

    # 3. OSV-only with no fix: an unfixed High, in the unfixed set
    osv_records(osv("ALPINE-CVE-2026-88823", "Alpine:v3.24", "openssl", ["3.5.9-r0"], V75,
                    aliases=["CVE-2026-88823"]))
    rc, out = trivy(p)
    un = unfixed_lines(out)
    record(G, "an OSV-only High with no fix goes to the unfixed set (UNFIXED-ONLY), like Trivy's",
           rc == 1 and {u["package"] for u in un} == {"libssl3", "libcrypto3"} and out.rstrip().endswith("UNFIXED-ONLY"),
           (un, out[-500:]))

    # 4. OSV's fix makes a Trivy "no fix" fixable
    canned(tdir, [vuln("CVE-2026-88823", "libssl3", "HIGH", "3.5.9-r0")], [zlib] + ssl)
    osv_records(osv("ALPINE-CVE-2026-88823", "Alpine:v3.24", "openssl", ["3.5.9-r0"], V75, fixed="3.5.9-r1",
                    aliases=["CVE-2026-88823"]))
    rc, out = trivy(p)
    record(G, "a fixed version OSV knows makes the finding fixable (it fails, it is not residual risk)",
           rc == 1 and re.search(r"FAIL  \[high\] CVE-2026-88823 .*libssl3.*\(fixed in 3\.5\.9-r1\)", out) and
           not any(u["package"] == "libssl3" for u in unfixed_lines(out)), out[-700:])

    # 5. unmatched packages fail
    canned(tdir, [], [zlib, pkg("busybox-binsh", "1.37.0-r5")])
    osv_records()
    rc, out = trivy(p)
    record(G, "a distribution package with no source package and version fails (osv:unmatched), not clean",
           rc == 1 and re.search(r"FAIL  \[high\] osv:unmatched .*busybox-binsh@1\.37\.0-r5", out) and
           "not counted as clean" in out, out[-700:])
    canned(tdir, [], [pkg("glibc", "2.40-r1", "glibc", "2.40", "r1")], {"Family": "wolfi", "Name": "20230201"})
    rc, out = trivy(p)
    record(G, "an OS with no OSV ecosystem fails its packages, naming the OS", rc == 1 and "osv:unmatched" in out and
           "no OSV ecosystem for wolfi" in out, out[-600:])

    # 6. clean, and osv.dev unreadable
    canned(tdir, [], [zlib] + ssl)
    osv_records()
    rc, out = trivy(p)
    record(G, "every package asked and none vulnerable: it passes", rc == 0, out[-600:])
    rc, out = trivy(p, MOADIX_FIXTURE_OSV=os.path.join(E.base, "no-such-file"))
    record(G, "osv.dev unreadable: UNKNOWN (exit 2), never a pass", rc == 2 and "osv.dev could not be read" in out,
           out[-600:])
    canned(tdir, [], [])
    rc, out = trivy(p, MOADIX_FIXTURE_OSV=os.path.join(E.base, "no-such-file"))
    record(G, "nothing to ask about: osv.dev is not needed", rc == 0, out[-400:])
    args = scan_args(p)
    record(G, "trivy lists every package (--list-all-pkgs) in its fs and image scans",
           len(args) >= 2 and all("--list-all-pkgs" in a for a in args) and {a[0] for a in args} == {"fs", "image"},
           args)

    # 7. language packages by purl (fs)
    fs = {"Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [],
                       "Packages": [{"Name": "left-pad", "Version": "1.0.0",
                                     "Identifier": {"PURL": "pkg:npm/left-pad@1.0.0"}}]}]}
    with open(os.path.join(tdir, "canned-fs.json"), "w") as f:
        json.dump(fs, f)
    rec = {"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-2026-1111"], "severity": [{"type": "CVSS_V3", "score": V75}],
           "affected": [{"package": {"purl": "pkg:npm/left-pad"}, "versions": ["1.0.0"]}]}
    osv_records(rec)
    q = product("osvfs", {"README.md": "x\n"}, "build: {}\n")
    rc, out = trivy(q)
    record(G, "a language package is asked about by purl, and OSV's High fails the fs scan",
           rc == 1 and re.search(r"FAIL  \[high\] CVE-2026-1111 fs left-pad@1\.0\.0", out), out[-600:])
    os.unlink(os.path.join(tdir, "canned-fs.json"))


# ------------------------------------------------------------------ sbom (check-osv)
def test_sbom():
    G = "sbom"
    import osvq
    bom = {"bomFormat": "CycloneDX", "components": [
        {"name": "libssl3", "purl": "pkg:apk/alpine/libssl3@3.5.9-r0?arch=aarch64&distro=3.24.1",
         "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "openssl"},
                        {"name": "aquasecurity:trivy:SrcVersion", "value": "3.5.9"},
                        {"name": "aquasecurity:trivy:SrcRelease", "value": "r0"}]},
        {"name": "musl-utils", "purl": "pkg:apk/alpine/musl-utils@1.2.5-r9?distro=3.24.1"},
        {"name": "express", "purl": "pkg:npm/express@4.21.2"}]}
    osv_records(osv("ALPINE-CVE-2026-88822", "Alpine:v3.24", "openssl", ["3.5.9-r0"], V75, fixed="3.5.9-r1",
                    aliases=["CVE-2026-88822"]))
    found, notes = osvq.sbom_findings(bom, "security/sbom.cdx.json")
    record(G, "a committed SBOM's libssl3 is asked about as openssl, and its CVE is found with its fix",
           any(f[0] == "high" and f[1] == "ALPINE-CVE-2026-88822" and "libssl3@3.5.9-r0" in f[2] and
               "source package openssl Alpine:v3.24" in f[2] and "fixed in 3.5.9-r1" in f[2] for f in found), found)
    record(G, "a distribution component with no source package is unmatched (high), not clean",
           any(f[1] == "osv:unmatched" and "musl-utils" in f[2] for f in found), found)
    record(G, "a language component is left to osv-scanner", not any("express" in f[2] for f in found), found)
    src = open(os.path.join(E.home, "gate", "v1", "check_scanners.py")).read()
    record(G, "check-osv runs the SBOM query on every committed CycloneDX file", "osvq.sbom_findings" in src and
           "CycloneDX" in src)


# ------------------------------------------------------------------ unknown (MF-68)
def test_unknown():
    G = "unknown"
    tdir = fake_trivy()
    osv_records()
    z = pkg("libc6", "2.36-9", "glibc", "2.36", "9")
    canned(tdir, [vuln("TEMP-0841856-B18BAF", "libc6", "UNKNOWN", "2.36-9")], [z], {"Family": "debian", "Name": "12.9"})
    p = product("unk", {"README.md": "x\n"}, IMAGES)
    rc, out = trivy(p)
    un = unfixed_lines(out)
    record(G, "MF-68: an Unknown with no fixed version is in the unfixed set (UNFIXED line, UNFIXED-ONLY)",
           rc == 1 and len(un) == 1 and un[0]["severity"] == "unknown" and un[0]["cve"] == "TEMP-0841856-B18BAF" and
           out.rstrip().endswith("UNFIXED-ONLY"), out[-700:])
    rc0, out0 = trivy(p, home=old_home(["gate/v1/check_scanners.py"]))
    record(G, "control (0.9.6): it was an ordinary failing finding APPROVE 9 could not accept",
           rc0 == 1 and not unfixed_lines(out0) and not out0.rstrip().endswith("UNFIXED-ONLY"), out0[-500:])
    canned(tdir, [vuln("TEMP-0841856-B18BAF", "libc6", "UNKNOWN", "2.36-9", fixed="2.36-10")], [z],
           {"Family": "debian", "Name": "12.9"})
    rc, out = trivy(p)
    record(G, "an Unknown with a fixed version still fails as fixable", rc == 1 and not unfixed_lines(out) and
           "FAIL  [unknown] TEMP-0841856-B18BAF" in out, out[-500:])


# ------------------------------------------------------------------ compose (MF-67, MF-70)
DF2 = ("FROM %s AS app\nRUN true\nUSER 65534\nCMD [\"app\"]\n\nFROM %s AS debug\nRUN install-libvuln\nUSER 65534\n"
       "CMD [\"app\"]\n") % (BASE, BASE)
DFC = "FROM %s\nRUN true\nUSER 65534\nCMD [\"app\"]\n" % BASE


def test_compose():
    G = "compose"
    tdir = fake_trivy()
    osv_records()
    built(tdir, [["install-libvuln", vuln("CVE-2099-0201", "libvuln", "HIGH", fixed="2.0.1-r1")]], [])
    tools = "images:\n  - %s\n" % BASE
    canned(tdir, [], [])

    # 1. the root compose file's builds are scanned (MF-67)
    p = product("croot", {"Dockerfile": DFC, "compose/db.Dockerfile": DFC.replace("RUN true", "RUN install-libvuln"),
                          "docker-compose.yml": "services:\n  db:\n    build:\n      context: .\n"
                                                "      dockerfile: compose/db.Dockerfile\n"}, tools)
    rc, out = trivy(p)
    ev = built_evidence(p) or {}
    record(G, "MF-67: a build: in the root docker-compose.yml is built and scanned, and its High fails",
           rc == 1 and any(b["dockerfile"] == "compose/db.Dockerfile" for b in ev.get("built") or []) and
           re.search(r"FAIL  \[high\] CVE-2099-0201 image built compose build db \(compose/db\.Dockerfile, "
                     r"docker-compose\.yml\)", out), (ev, out[-700:]))
    rc0, out0 = trivy(p, home=old_home(["gate/v1/check_scanners.py"]))
    record(G, "control (0.9.6): the root compose build was never built, so it passed", rc0 == 0 and
           "CVE-2099-0201" not in out0, out0[-400:])
    q = product("croot2", {"Dockerfile": DFC, "compose.yaml": "services:\n  app:\n    build: .\n"}, tools)
    rc, out = trivy(q)
    record(G, "a root compose build of the root Dockerfile is the shipped image, built once",
           rc == 0 and len((built_evidence(q) or {}).get("built") or []) == 1, built_evidence(q))

    # 2. build.target (MF-70)
    n0 = len(double_calls())
    r = product("ctarget", {"Dockerfile": DFC, "svc/Dockerfile": DF2,
                            "compose.yaml": "services:\n  web:\n    build:\n      context: svc\n      target: app\n"},
                tools)
    rc, out = trivy(r)
    builds = [c for c in double_calls()[n0:] if c and c[0] == "build"]
    record(G, "MF-70: a compose build.target is passed as --target, so the stage Compose builds is the one scanned",
           rc == 0 and any("--target" in b and b[b.index("--target") + 1] == "app" for b in builds) and
           "CVE-2099-0201" not in out, (builds, out[-500:]))
    ev = built_evidence(r) or {}
    record(G, "the evidence records the target", any(b.get("target") == "app" for b in ev.get("built") or []), ev)
    s = product("ctarget2", {"Dockerfile": DFC, "svc/Dockerfile": DF2,
                             "compose.yaml": "services:\n  web:\n    build:\n      context: svc\n      target: debug\n"},
                tools)
    rc, out = trivy(s)
    un = [f for f in out.splitlines() if "CVE-2099-0201" in f]
    record(G, "the same Dockerfile at the other target is the other image (its High is found)",
           rc == 1 and un and "target debug" in un[0], out[-500:])
    t = product("ctarget3", {"Dockerfile": DFC, "svc/Dockerfile": DF2,
                             "compose.yaml": "services:\n  web:\n    build:\n      context: svc\n      target: nosuch\n"},
                tools)
    rc, out = trivy(t)
    record(G, "a target that is no stage of the Dockerfile fails, naming the stages",
           rc == 1 and "build target nosuch is not a stage of svc/Dockerfile (its stages: app, debug)" in out, out[-600:])

    # 3. the live checks accept build.target
    from gate import confined
    lim = confined.limits("L", {})
    probs = []
    try:
        confined.compose_project({"services": {"web": {"build": {"context": "svc", "target": "app"}}}}, "x0123456789",
                                 lim)
    except confined.Refused as e:
        probs.append(str(e))
    record(G, "MF-70: the live checks accept a compose build.target", not probs, probs)
    try:
        confined.compose_project({"services": {"web": {"build": {"context": "svc", "target": "a b;rm"}}}},
                                 "x0123456789", lim)
        bad = ""
    except confined.Refused as e:
        bad = str(e)
    record(G, "a build.target that is not a stage name is refused", "is not a stage name" in bad, bad)
    import check_exec
    record(G, "compose_build keeps the target, and build_argv passes it",
           check_exec.compose_build({"context": "svc", "target": "app"}) == ("svc", "Dockerfile", "app") and
           "--target app" in " ".join(confined.build_argv("x0123456789", "t:1", "Dockerfile", lim, {}, target="app")[0])
           and "--target" not in confined.build_argv("x0123456789", "t:1", "Dockerfile", lim, {})[0])
    src = open(os.path.join(E.home, "gate", "v1", "check_exec.py")).read()
    record(G, "start_live builds each service at its target", "build_image(r, pt, export_tar, tmp, name, ctx, dockerfile, "
           "svc[\"image\"], target=stage)" in src)

    # 4. the acceptance key
    from gate import validation
    base = {"cve": "CVE-1", "package": "p", "installed": "1", "dockerfile": "svc/Dockerfile"}
    record(G, "a target-built image's acceptance names its target; without one the key is 0.8.2's",
           validation.unfixed_key(dict(base, stage="app")) != validation.unfixed_key(dict(base, stage="debug")) and
           validation.unfixed_key(base) == ("built", "CVE-1", "p", "1", "svc/Dockerfile"))
    from gate import opcmd
    pl = opcmd.unfixed_payload({"unfixed": [dict(base, stage="app", severity="high", image="i", digest="d")]})
    record(G, "APPROVE 9 records the stage with the finding", pl["findings"][0].get("stage") == "app", pl)


# ------------------------------------------------------------------ cvss
def test_cvss():
    G = "cvss"
    import osvq
    cases = [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
             (V75, 7.5), ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9), (V94, 9.4),
             ("CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8)]
    got = [(v, osvq.cvss3_score(v)) for v, _ in cases]
    record(G, "CVSS v3 base scores match the specification's examples", all(g == e for (_, g), (_, e) in zip(got, cases)),
           got)
    record(G, "a v4-only record falls back to its own rating, else unknown",
           osvq.severity({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}],
                          "database_specific": {"severity": "HIGH"}})[0] == "high" and
           osvq.severity({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]})[0] == "unknown")
    record(G, "ecosystems: Alpine:v3.24, Debian:12, Ubuntu:24.04:LTS, none for an unknown OS",
           (osvq.ecosystem("alpine", "3.24.1"), osvq.ecosystem("debian", "12.9"), osvq.ecosystem("ubuntu", "24.04"),
            osvq.ecosystem("wolfi", "x")) == ("Alpine:v3.24", "Debian:12", "Ubuntu:24.04:LTS", None))
    src = open(os.path.join(E.home, "gate", "v1", "osvq.py")).read()
    record(G, "the client asks only https://api.osv.dev", 'HOST = "api.osv.dev"' in src and
           set(re.findall(r'https://([^/\s"%]*)', src)) <= {"api.osv.dev", ""}, re.findall(r"https://\S+", src))


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    inst = open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    record(G, "INSTALL has the 0.9.6 to 0.9.7 update section", "## Updating from 0.9.6 to 0.9.7" in inst)
    record(G, "the report exists", os.path.exists(os.path.join(REPO, "docs", "release-0.9.7-report.md")))
    record(G, "the README lists the suite", "rel097" in open(os.path.join(REPO, "README.md")).read())
    v = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))["version"]
    record(G, "the plugin's version is 0.9.7 or later", tuple(int(x) for x in v.split(".")) >= (0, 9, 7), v)
    record(G, "run-all.sh lists the suite", "rel097|fixture|tests/rel097/run.py" in
           open(os.path.join(REPO, "tests", "run-all.sh")).read())


def main():
    try:
        test_cvss()
        test_osv()
        test_sbom()
        test_unknown()
        test_compose()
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
