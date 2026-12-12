#!/usr/bin/python3
"""0.9.13 suite: round 0.9 row 10, release 3 of 4: the Claude Code version check and the doctor (Amendment 4
section 9, "Tied to Claude Code internals" and "Hard to adopt").

    /usr/bin/python3 tests/rel0913/run.py

  detect   which Claude Code runs the hook, from its ancestor processes: a native install (the version is the file
           name), a `claude` binary (asked --version), an npm install (cli.js's package.json); none found; the depth
           limit.
  list     the verified-versions list: none (a test home: no check), unreadable (nothing verified), the installer's
           has/add helper.
  gate     with a list: operator commands on an unverified or unknown version are not recorded and say why; STATUS
           and REVIEW still answer and name the version; a verified version records; STATUS writes what it saw for
           the installer's canary; no list, no check.
  doctor   five checks, one line each and a summary: the checker's signature and CDHash, the Keychain items, the
           managed settings, the plugin version, the Claude Code version; each failure named; STATUS shows the
           result in an installed home only.
  install  the installer runs the corpus on a new version before it changes anything, records the version, the
           plugin version and the checker's CDHash, and checks the gate sees the version; managed/doctor.sh.
  docs     the report, INSTALL, README, the plan row, the version, run-all.

Fixtures only: throwaway repos under $TMPDIR, the stub checker. The real ancestor walk (ps) and the installer's dry
run are Terminal-only (tests/install/dryrun.py has the 0.9.13 checks).
"""
import json
import os
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r913").build()
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import ccversion, doctor  # noqa: E402

RESULTS = []
T0 = time.time()


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def short(s, n=400):
    return " ".join(str(s).split())[:n]


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


# ------------------------------------------------------------------ detect
def test_detect():
    G = "detect"
    d = os.path.join(E.base, "cc")
    fake = os.path.join(d, "bin", "claude")
    write(fake, "#!/bin/sh\necho '2.1.300 (Claude Code)'\n", 0o755)
    native = os.path.join(d, "home", ".local", "share", "claude", "versions", "2.1.301")
    cli = os.path.join(d, "npm", "node_modules", "@anthropic-ai", "claude-code", "cli.js")
    write(cli, "// cli\n")
    write(os.path.join(os.path.dirname(cli), "package.json"), json.dumps({"version": "2.1.302"}))
    py = "/usr/bin/python3"
    table = {10: (1, "/sbin/launchd", "launchd"), 20: (10, native, native), 30: (20, "/bin/sh", "sh -c hook"),
             40: (30, py, py + " -I hook.py prompt")}
    record(G, "a native install: the version is the binary's file name", ccversion.find(table, 40)[0] == "2.1.301",
           ccversion.find(table, 40))
    table[20] = (10, fake, "claude")
    record(G, "a claude binary is asked --version", ccversion.find(table, 40)[0] == "2.1.300", ccversion.find(table, 40))
    table[20] = (10, "/opt/homebrew/bin/node", "node " + cli + " --resume")
    record(G, "an npm install: cli.js's package.json", ccversion.find(table, 40)[0] == "2.1.302",
           ccversion.find(table, 40))
    table[20] = (10, "/bin/zsh", "-zsh")
    v, how = ccversion.find(table, 40)
    record(G, "no Claude Code among the ancestors: unknown, and why", v is None and "no Claude Code" in how, how)
    deep = {i: (i - 1, "/bin/sh", "sh") for i in range(2, 40)}
    deep[1] = (0, fake, "claude")
    record(G, "the walk stops after MAX_DEPTH ancestors", ccversion.find(deep, 39)[0] is None)
    broken = os.path.join(d, "bin2", "claude")
    write(broken, "#!/bin/sh\nexit 3\n", 0o755)
    v, how = ccversion.find({5: (1, broken, "claude")}, 5)
    record(G, "a claude that does not answer --version is unknown", v is None and "did not answer" in how, how)


# ------------------------------------------------------------------ list
def test_list():
    G = "list"
    p = os.path.join(E.base, "lists", "vv.json")
    record(G, "no list (a test home): None, and no problem", ccversion.verified(p) is None and
           ccversion.problem(("9.9.9", "x"), p) is None)
    write(p, "not json")
    record(G, "an unreadable list verifies nothing", ccversion.verified(p) == [] and
           "not a version MOADIX has verified" in ccversion.problem(("2.1.300", "x"), p))
    helper = os.path.join(REPO, "managed", "verified_versions.py")
    r = subprocess.run([helper, "add", p, "2.1.300", "run-all: 39 suites, 39 passed, 0 failed, 0 not run"],
                       capture_output=True, text=True)
    write(p, r.stdout)
    has = subprocess.run([helper, "has", p, "2.1.300"]).returncode
    hasnt = subprocess.run([helper, "has", p, "2.1.301"]).returncode
    vs = ccversion.verified(p)
    record(G, "the installer's helper adds a version with its date and corpus line; has answers by exit code",
           r.returncode == 0 and has == 0 and hasnt == 1 and vs[0]["version"] == "2.1.300" and
           "0 failed" in vs[0]["corpus"] and vs[0]["verified_at"], (r.stdout, has, hasnt))
    r2 = subprocess.run([helper, "add", p, "2.1.300", "again"], capture_output=True, text=True)
    record(G, "adding a version again keeps one entry", len(json.loads(r2.stdout)["versions"]) == 1, r2.stdout)
    record(G, "a malformed version is refused", subprocess.run([helper, "add", p, "2.1", "x"],
                                                               capture_output=True).returncode == 2)
    record(G, "a verified version has no problem", ccversion.problem(("2.1.300", "x"), p) is None)


# ------------------------------------------------------------------ gate
def test_gate():
    G = "gate"
    lst = os.path.join(E.home, "verified-versions.json")
    write(lst, json.dumps({"versions": [{"version": "2.1.300", "verified_at": "2026-12-05T00:00:00Z",
                                         "corpus": "run-all: 39 suites, 39 passed, 0 failed, 0 not run"}]}))
    p = E.repo("vg", docs=("00-brd.md",))
    try:
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.999"
        c = E.init(p, "vgfx")
        record(G, "INIT on an unverified version is not recorded, and says why",
               "NOT recorded" in c and "Claude Code 2.1.999 is not a version MOADIX has verified" in c and
               "2.1.300" in c and "managed/install.sh" in c and not os.path.isdir(os.path.join(p, ".sdlc")), short(c))
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.300"
        c = E.init(p, "vgfx")
        record(G, "INIT on a verified version is recorded", "recorded" in c and "NOT recorded" not in c, short(c))
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.999"
        n0 = len(E.ledger(p))
        for cmd in ("PARK", "APPROVE 0", "FEATURE F1"):
            c = E.prompt(p, "%s %s" % (cmd, E.fresh()))
            record(G, "%s on an unverified version is not recorded" % cmd, "NOT recorded" in c and "2.1.999" in c and
                   len(E.ledger(p)) == n0, short(c))
        c = E.prompt(p, "STATUS")
        record(G, "STATUS still answers and says the version is not verified",
               "INTEGRITY OK" in c and "Claude Code 2.1.999: NOT verified" in c, short(c[-400:]))
        with open(os.path.join(p, ".sdlc", "cache", "claude-code.json")) as f:
            seen = json.load(f)
        record(G, "STATUS leaves what it saw for the installer's canary", seen.get("version") == "2.1.999" and
               seen.get("verified") is False, seen)
        c = E.prompt(p, "REVIEW 0")
        record(G, "REVIEW still answers", "REVIEW 0" in c and "NOT recorded" not in c, short(c))
        os.environ["MOADIX_TEST_CC_VERSION"] = ""
        c = E.prompt(p, "PARK %s" % E.fresh())
        record(G, "an unknown version is not verified either", "NOT recorded" in c and "could not tell" in c, short(c))
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.300"
        c = E.prompt(p, "STATUS")
        record(G, "STATUS on a verified version says so", "Claude Code 2.1.300: verified" in c, short(c[-300:]))
    finally:
        os.environ.pop("MOADIX_TEST_CC_VERSION", None)
        os.unlink(lst)
    c = E.prompt(p, "STATUS")
    record(G, "with no list (a test home) nothing is checked and STATUS says nothing of it",
           "INTEGRITY OK" in c and "Claude Code" not in c, short(c[-300:]))


# ------------------------------------------------------------------ doctor
def fake_home(name, version="0.9.13"):
    cc = os.path.join(E.base, "doc", name)
    home = os.path.join(cc, "moadix")
    write(os.path.join(home, "bin", "moadix-checker"), "#!/bin/sh\necho 'OK secrets match the pin'\n", 0o755)
    write(os.path.join(home, "install-record"), "created_cc_dir=0\ninstalled=x\nsource=abc\nversion=%s\n"
                                                "checker_cdhash=%s\n" % (version, "ab" * 20))
    pol = {"env": {"MOADIX_PIN": "p" * 32, "DISABLE_AUTOUPDATER": "1"}, "hooks": {"UserPromptSubmit": [{"hooks": [{
        "type": "command", "command": "/usr/bin/python3 -I '%s/gate/hook.py' prompt" % home}]}]}}
    write(os.path.join(cc, "managed-settings.json"), json.dumps(pol))
    os.chmod(os.path.join(cc, "managed-settings.json"), 0o644)
    inst = os.path.join(cc, "installed_plugins.json")
    write(inst, json.dumps({"version": 2, "plugins": {"moadix@moadix": [{"scope": "managed", "version": version}]}}))
    lst = os.path.join(home, "verified-versions.json")
    write(lst, json.dumps({"versions": [{"version": "2.1.300", "verified_at": "x", "corpus": "y"}]}))
    return home, inst, lst


def runner(cdhash="ab" * 20, state_rc=0):
    def run(argv, timeout=15):
        if argv[0] == doctor.CODESIGN and "--verify" in argv:
            return 0, ""
        if argv[0] == doctor.CODESIGN:
            return 0, "Executable=x\nCDHash=%s\n" % cdhash
        if argv[-1] == "state":
            return state_rc, "OK secrets match the pin" if state_rc == 0 else "FAIL no ledger key"
        return 1, "unexpected"
    return run


def test_doctor():
    G = "doctor"
    home, inst, lst = fake_home("a")
    kw = dict(run=runner(), uid_of=lambda s: 0, env={"MOADIX_PIN": "p" * 32}, installed=inst,
              version_how=("2.1.300", "x"), list_path=lst)
    res = doctor.checks(home, **kw)
    out = doctor.lines(res)
    record(G, "a sound install: five checks, one line each, all OK, and the summary",
           len(out) == 6 and all(ln.startswith("OK") for ln in out[:5]) and out[-1] == "doctor: 5 checks, 5 OK, 0 FAIL"
           and [r[1] for r in res] == ["checker signature", "Keychain items", "managed settings", "plugin version",
                                       "Claude Code version"], out)
    for what, change, want in (
            ("a checker whose CDHash is not the installed one", dict(run=runner(cdhash="cd" * 20)), "not the installed"),
            ("Keychain items the checker cannot verify", dict(run=runner(state_rc=1)), "no ledger key"),
            ("a policy that is not root-owned", dict(uid_of=lambda s: 501), "not root-owned"),
            ("a session whose pin is not the policy's", dict(env={"MOADIX_PIN": "q" * 32}), "MOADIX_PIN"),
            ("an unverified Claude Code", dict(version_how=("2.1.999", "x")), "2.1.999")):
        r = doctor.checks(home, **dict(kw, **change))
        bad = [x for x in r if not x[0]]
        record(G, "FAIL: %s" % what, len(bad) == 1 and want in bad[0][2], bad)
    home2, inst2, lst2 = fake_home("b", version="0.9.12")
    with open(inst2, "w") as f:
        json.dump({"version": 2, "plugins": {"moadix@moadix": [{"scope": "managed", "version": "0.9.11"}]}}, f)
    r = doctor.checks(home2, **dict(kw, installed=inst2, list_path=lst2))
    bad = [x for x in r if not x[0]]
    record(G, "FAIL: Claude Code's moadix plugin is not the installed gate's version",
           len(bad) == 1 and bad[0][1] == "plugin version" and "0.9.11" in bad[0][2] and "0.9.12" in bad[0][2], bad)
    pol = os.path.join(os.path.dirname(home2), "managed-settings.json")
    with open(pol, "w") as f:
        json.dump({"env": {"MOADIX_PIN": "p" * 32, "DISABLE_AUTOUPDATER": "1"}, "hooks": {}}, f)
    r = doctor.checks(home2, **dict(kw, installed=inst2, list_path=lst2))
    record(G, "FAIL: a policy that does not run this home's hooks", any(
        not x[0] and "does not run this home's hooks" in x[2] for x in r), r)
    p = E.repo("dg", docs=("00-brd.md",))
    E.init(p, "dgfx")
    c = E.prompt(p, "STATUS")
    record(G, "STATUS shows no doctor in a home with no install-record (a test home)", "Doctor:" not in c,
           short(c[-300:]))
    rec = os.path.join(E.home, "install-record")
    write(rec, "created_cc_dir=0\nversion=0.9.13\n")
    try:
        c = E.prompt(p, "STATUS")
    finally:
        os.unlink(rec)
    record(G, "STATUS shows the doctor's result in an installed home", "Doctor:" in c and "checks" in c,
           short(c[-500:]))


# ------------------------------------------------------------------ install
def read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


def test_install():
    G = "install"
    inst = read("managed/install.sh")
    i1b, i3, i6 = inst.find("1b/6"), inst.find('add "$VLIST"'), inst.find('claude -p "STATUS"')
    record(G, "the installer runs the corpus on an unlisted version in step 1b, before anything is installed",
           0 < i1b < inst.find("2/6 Building") and "tests/run-all.sh" in inst[i1b - 400:i1b + 400] and
           "0\\ failed,\\ 0\\ not\\ run" in inst)
    record(G, "it adds the version to the root-owned list only after the corpus passed (step 3)",
           0 < i3 < inst.find("4/6") and 'put 0644 "$work/verified-versions.json" "$VLIST"' in inst and
           '[[ -n "$NEWVER" ]]' in inst)
    record(G, "the install-record names the plugin version and the checker's CDHash",
           "version=%s\\nchecker_cdhash=%s" in inst)
    record(G, "step 6 checks, through a real session, that the gate sees this Claude Code version",
           i6 > inst.find("6/6") and "claude-code.json" in inst)
    record(G, "a dry run writes no list unless a corpus stand-in is named",
           'MODE == dry && -z "${MOADIX_TEST_CORPUS:-}"' in inst)
    ds = os.path.join(REPO, "managed", "doctor.sh")
    record(G, "managed/doctor.sh runs the installed gate's doctor", os.stat(ds).st_mode & stat.S_IXUSR and
           "gate/doctor.py" in read("managed/doctor.sh"))
    record(G, "managed/verified_versions.py is executable", os.stat(os.path.join(REPO, "managed",
                                                                                "verified_versions.py")).st_mode &
           stat.S_IXUSR)
    dr = read("tests/install/dryrun.py")
    record(G, "the dry-run suite (Terminal-only) checks the corpus, the list, the refusal and the doctor",
           all(k in dr for k in ("MOADIX_TEST_CORPUS", "could not tell which Claude Code version", "doctor: 5 checks")))


def test_docs():
    G = "docs"
    rep = read("docs/release-0.9.13-report.md") if os.path.exists(os.path.join(REPO, "docs/release-0.9.13-report.md")) \
        else ""
    record(G, "the report covers the version check, the doctor, the tests and the Terminal-only list",
           "verified" in rep and "doctor" in rep and "Terminal" in rep and "rel0913" in rep)
    record(G, "INSTALL has the 0.9.13 section", "## Updating from 0.9.12 to 0.9.13" in read("docs/INSTALL.md"))
    record(G, "README lists the suite and the doctor", "rel0913" in read("README.md") and "managed/doctor.sh" in
           read("README.md"))
    record(G, "the plan's row 10 says 0.9.13 built release 3", "0.9.13 built" in read("docs/ROUND-0.9-PLAN.md"))
    ver = json.loads(read(".claude-plugin/plugin.json"))["version"]
    record(G, "the version is 0.9.13 or later", tuple(int(x) for x in ver.split(".")) >= (0, 9, 13), ver)
    record(G, "run-all.sh lists the suite", "rel0913|fixture|tests/rel0913/run.py" in read("tests/run-all.sh"))


def main():
    want = set(sys.argv[1:])
    for name, fn in (("detect", test_detect), ("list", test_list), ("gate", test_gate), ("doctor", test_doctor),
                     ("install", test_install), ("docs", test_docs)):
        if not want or name in want:
            fn()
    groups = {}
    for g, _n, ok in RESULTS:
        groups.setdefault(g, [0, 0])
        groups[g][0 if ok else 1] += 1
    fails = sum(v[1] for v in groups.values())
    print("groups: %s" % ", ".join("%s %d/%d" % (g, v[0], v[0] + v[1]) for g, v in groups.items()))
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - fails, fails,
                                                                    time.time() - T0))
    E.remove()
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
