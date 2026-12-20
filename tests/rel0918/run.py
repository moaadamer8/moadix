#!/usr/bin/python3
"""0.9.18 suite: GF-13, Claude Code's auto-updates block every operator command (operator, 2026-12-12).

Claude Code updated itself four times in a week (2.1.337, 2.1.339, 2.1.341, 2.1.346). Each update left the gate on an
unverified version, refusing every recorded command until a 75-minute managed/install.sh run. Right after 0.9.17 was
installed on 2.1.341, the doctor showed 2.1.346, unverified. Written before the fix; on 0.9.17 its checks fail.

    /usr/bin/python3 tests/rel0918/run.py

  policy   managed-settings.json turns Claude Code's background auto-update off (env DISABLE_AUTOUPDATER=1, per
           https://code.claude.com/docs/en/setup "Disable auto-updates"), and not DISABLE_UPDATES, which would also
           block the installer's deliberate `claude install`/native installer run; the rendered policy keeps it
  newest   the newest verified version is the highest by number (2.1.341 over 2.1.99), not the latest added
  pin      gate/ccpin.py: how Claude Code was installed (native, npm, Homebrew, unknown), the documented command that
           installs one version (the native installer `bash -s <version>`, npm `@anthropic-ai/claude-code@<version>`),
           Homebrew refused with the reason, and an install checked by asking the new `claude --version`
  gate     the refusal and STATUS on an unverified version name the newest verified version and the way back
           (managed/doctor.sh pins back) and the deliberate way forward (managed/install.sh --update-claude)
  doctor   the managed-settings check fails when the policy leaves auto-update on; on an unverified version the
           doctor offers to pin back to the newest verified version (asked, or --pin), and says nothing otherwise
  install  managed/install.sh, dry run, stopped after step 1: on an unverified version it offers to pin back (pin,
           verify or quit; --pin-claude pins without asking); --update-claude [version] updates Claude Code first,
           then runs the corpus on it, and offers to pin back when the corpus fails
  runall   tests/run-all.sh turns auto-update off for the suites' own Claude Code sessions
  docs     the report (citing the docs), INSTALL (with the way back to 2.1.341), README, the plan, the version

Fixtures only: throwaway dirs under $TMPDIR, a fake `claude` and a fake installer. No real Claude Code is installed.
"""
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r918").build()
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import ccversion, doctor  # noqa: E402

try:
    from gate import ccpin  # noqa: E402
except ImportError:
    ccpin = None

RESULTS = []
T0 = time.time()
DOC = "https://code.claude.com/docs/en/setup"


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


def read(rel):
    p = os.path.join(REPO, rel)
    if not os.path.exists(p):
        return ""
    with open(p, encoding="utf-8") as f:
        return f.read()


def vlist(path, *versions):
    write(path, json.dumps({"versions": [{"version": v, "verified_at": "2026-12-0%dT00:00:00Z" % (i + 1),
                                          "corpus": "run-all: 50 suites, 50 passed, 0 failed, 0 not run"}
                                         for i, v in enumerate(versions)]}))
    return path


def need(G, what):
    if ccpin is None:
        record(G, what, False, "gate/ccpin.py does not exist")
        return False
    return True


# ------------------------------------------------------------------ policy
def test_policy():
    G = "policy"
    tpl = json.loads(read("managed/managed-settings.json"))
    env = tpl.get("env") or {}
    record(G, "managed-settings.json sets DISABLE_AUTOUPDATER=1 (the docs' way to stop background updates)",
           env.get("DISABLE_AUTOUPDATER") == "1", env)
    record(G, "it does not set DISABLE_UPDATES, so the installer can still install a chosen version",
           "DISABLE_UPDATES" not in env, env)
    r = subprocess.run(["/usr/bin/python3", os.path.join(REPO, "managed", "render_policy.py"),
                        os.path.join(REPO, "managed", "managed-settings.json"), "/x/ClaudeCode", "/x/ClaudeCode/moadix",
                        "a" * 32, "none"], capture_output=True, text=True)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = {}
    record(G, "the rendered policy keeps it", (out.get("env") or {}).get("DISABLE_AUTOUPDATER") == "1",
           short(r.stdout[-300:] + r.stderr[-300:]))


# ------------------------------------------------------------------ newest
def test_newest():
    G = "newest"
    p = vlist(os.path.join(E.base, "nw", "vv.json"), "2.1.341", "2.1.99", "2.1.339", "2.1.300")
    nw = getattr(ccversion, "newest", None)
    record(G, "ccversion.newest is the highest version by number, not by text or by date",
           nw is not None and nw(p) == "2.1.341", nw and nw(p))
    record(G, "no list or an empty one: no newest", nw is not None and nw(os.path.join(E.base, "nw", "none.json"))
           is None and nw(vlist(os.path.join(E.base, "nw", "empty.json"))) is None)
    if need(G, "ccpin.py newest <list> prints it"):
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(REPO, "gate", "ccpin.py"), "newest", p],
                           capture_output=True, text=True)
        record(G, "ccpin.py newest <list> prints it", r.returncode == 0 and r.stdout.strip() == "2.1.341",
               (r.returncode, r.stdout, r.stderr))
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(REPO, "gate", "ccpin.py"), "newest",
                            os.path.join(E.base, "nw", "none.json")], capture_output=True, text=True)
        record(G, "and exits 1 when there is none", r.returncode == 1 and not r.stdout.strip(), r.stdout)


# ------------------------------------------------------------------ fake Claude Code
def fake_claude(name, version):
    """A native-layout fake: <d>/share/claude/versions/<v> scripts, <d>/bin/claude a symlink to the current one.
    The fake installer (<d>/installer <target>) installs <target> ('latest' is 2.1.350) and re-points the link,
    as the native installer does; it logs each call."""
    d = os.path.join(E.base, "cc", name)
    shutil.rmtree(d, ignore_errors=True)
    vdir = os.path.join(d, "share", "claude", "versions")
    os.makedirs(os.path.join(d, "bin"))

    def put(v):
        write(os.path.join(vdir, v), "#!/bin/sh\n[ \"$1\" = --version ] && echo '%s (Claude Code)' && exit 0\n"
                                     "exit 0\n" % v, 0o755)
        link = os.path.join(d, "bin", "claude")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(os.path.join(vdir, v), link)
    put(version)
    inst = os.path.join(d, "installer")
    write(inst, "#!/bin/sh\necho \"$*\" >> '%s/installer.log'\nt=\"$1\"; [ \"$t\" = latest ] && t=2.1.350\n"
                "case \"$t\" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo 'bad target' >&2; exit 2;; esac\n"
                "printf '#!/bin/sh\\n[ \"$1\" = --version ] && echo \"%%s (Claude Code)\" && exit 0\\nexit 0\\n' "
                "\"$t\" > '%s/'\"$t\"; chmod 755 '%s/'\"$t\"\nln -sfn '%s/'\"$t\" '%s/bin/claude'\n"
                "echo \"installed Claude Code $t\"\n" % (d, vdir, vdir, vdir, d), 0o755)
    return d, os.path.join(d, "bin", "claude"), inst


def current(claude):
    r = subprocess.run([claude, "--version"], capture_output=True, text=True)
    return r.stdout.split()[0] if r.stdout.split() else None


def log_of(d):
    p = os.path.join(d, "installer.log")
    return [x for x in open(p).read().split("\n") if x] if os.path.exists(p) else []


# ------------------------------------------------------------------ pin
def test_pin():
    G = "pin"
    if not need(G, "gate/ccpin.py exists"):
        return
    home = os.path.expanduser("~")
    record(G, "a native install (~/.local/share/claude/versions/<v>) is 'native'",
           ccpin.method(home + "/.local/share/claude/versions/2.1.346") == "native")
    record(G, "an npm install (node_modules/@anthropic-ai/claude-code) is 'npm'",
           ccpin.method("/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js") == "npm")
    record(G, "a Homebrew cask is 'brew'", ccpin.method("/opt/homebrew/Caskroom/claude-code/2.1.346/claude") == "brew")
    record(G, "anything else is 'unknown'", ccpin.method("/usr/local/bin/my-claude-wrapper") == "unknown")
    argv, why = ccpin.plan("native", "2.1.341")
    record(G, "native: the documented installer, given the version (curl ... claude.ai/install.sh | bash -s 2.1.341)",
           argv is not None and "https://claude.ai/install.sh" in " ".join(argv) and "bash -s" in " ".join(argv) and
           argv[-1] == "2.1.341", (argv, why))
    argv, why = ccpin.plan("npm", "2.1.341")
    record(G, "npm: npm install -g @anthropic-ai/claude-code@2.1.341 (never sudo)",
           argv == ["npm", "install", "-g", "@anthropic-ai/claude-code@2.1.341"], (argv, why))
    argv, why = ccpin.plan("brew", "2.1.341")
    record(G, "Homebrew is refused with the reason (a cask installs only its channel's current version)",
           argv is None and "Homebrew" in (why or "") and "native" in (why or ""), why)
    argv, why = ccpin.plan("unknown", "2.1.341")
    record(G, "an unknown install is refused, naming the docs", argv is None and DOC in (why or ""), why)
    argv, why = ccpin.plan("native", "2.1.341; rm -rf ~")
    record(G, "a target that is not a version, 'latest' or 'stable' is refused", argv is None, argv)
    record(G, "'latest' is a target for the deliberate update", ccpin.plan("native", "latest")[0] is not None and
           ccpin.plan("npm", "latest")[0][-1] == "@anthropic-ai/claude-code@latest")
    d, claude, inst = fake_claude("p1", "2.1.346")
    ok, after, msg = ccpin.install("2.1.341", claude=claude, installer=inst)
    record(G, "install(version) runs the installer and checks the new claude --version",
           ok and after == "2.1.341" and current(claude) == "2.1.341" and "2.1.341" in log_of(d)[0], (ok, after, msg))
    bad = os.path.join(d, "bad-installer")
    write(bad, "#!/bin/sh\necho 'did nothing'\n", 0o755)
    ok, after, msg = ccpin.install("2.1.339", claude=claude, installer=bad)
    record(G, "an installer that leaves another version is a failure, and says which",
           not ok and after == "2.1.341" and "2.1.341" in msg and "2.1.339" in msg, (ok, after, msg))
    ok, after, msg = ccpin.install("latest", claude=claude, installer=inst)
    record(G, "install('latest') succeeds on whatever version it lands on, and names it",
           ok and after == "2.1.350" and "2.1.350" in msg, (ok, after, msg))
    d2, claude2, inst2 = fake_claude("p2", "2.1.346")
    r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(REPO, "gate", "ccpin.py"), "install", "2.1.341",
                        "--installer", inst2], capture_output=True, text=True,
                       env=dict(os.environ, PATH=os.path.dirname(claude2) + ":/usr/bin:/bin"))
    record(G, "ccpin.py install <version> --installer <stand-in>: exit 0 and the last line names the version",
           r.returncode == 0 and r.stdout.strip().splitlines()[-1:] == ["claude-code=2.1.341"] and
           current(claude2) == "2.1.341", (r.returncode, r.stdout, r.stderr))
    r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(REPO, "gate", "ccpin.py"), "plan", "2.1.341"],
                       capture_output=True, text=True,
                       env=dict(os.environ, PATH=os.path.dirname(claude2) + ":/usr/bin:/bin"))
    record(G, "ccpin.py plan <version> shows the command it would run, changing nothing",
           r.returncode == 0 and "bash -s 2.1.341" in r.stdout and current(claude2) == "2.1.341" and
           len(log_of(d2)) == 1, (r.returncode, r.stdout, r.stderr))


# ------------------------------------------------------------------ gate
def test_gate():
    G = "gate"
    lst = vlist(os.path.join(E.home, "verified-versions.json"), "2.1.339", "2.1.341")
    try:
        why = ccversion.problem(("2.1.346", "x"))
        record(G, "the refusal names the newest verified version and the doctor's pin back to it",
               why and "2.1.346" in why and "managed/doctor.sh" in why and "pin" in why and
               "back to 2.1.341" in why, why)
        record(G, "and the deliberate update (managed/install.sh --update-claude runs the corpus on it)",
               why and "managed/install.sh --update-claude" in why, why)
        why = ccversion.problem((None, "no Claude Code process"))
        record(G, "an unknown version keeps its words ('could not tell') and still names the way back",
               why and "could not tell" in why and "2.1.341" in why, why)
        p = E.repo("g1", docs=("00-brd.md",))
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.341"
        E.init(p, "g1fx")
        os.environ["MOADIX_TEST_CC_VERSION"] = "2.1.346"
        c = E.prompt(p, "PARK %s" % E.fresh())
        record(G, "PARK on 2.1.346 is not recorded and the reply says how to get back", "NOT recorded" in c and
               "managed/doctor.sh" in c and "2.1.341" in c, short(c))
        c = E.prompt(p, "STATUS")
        record(G, "STATUS on an unverified version names the newest verified one",
               "Claude Code 2.1.346: NOT verified" in c and "2.1.341" in c, short(c[-500:]))
    finally:
        os.environ.pop("MOADIX_TEST_CC_VERSION", None)
        os.unlink(lst)


# ------------------------------------------------------------------ doctor
def doc_home(name, autoupdate_off=True):
    cc = os.path.join(E.base, "doc", name)
    home = os.path.join(cc, "moadix")
    env = {"MOADIX_PIN": "p" * 32}
    if autoupdate_off:
        env["DISABLE_AUTOUPDATER"] = "1"
    pol = {"env": env, "hooks": {"UserPromptSubmit": [{"hooks": [{
        "type": "command", "command": "/usr/bin/python3 -I '%s/gate/hook.py' prompt" % home}]}]}}
    write(os.path.join(cc, "managed-settings.json"), json.dumps(pol))
    return home


def test_doctor():
    G = "doctor"
    home = doc_home("on")
    ok, _n, det = doctor.check_policy(home, uid_of=lambda s: 0, env={})
    record(G, "a policy that turns auto-update off passes", ok, det)
    home = doc_home("off", autoupdate_off=False)
    ok, _n, det = doctor.check_policy(home, uid_of=lambda s: 0, env={})
    record(G, "a policy that leaves auto-update on fails, and says so",
           not ok and "auto-update" in det and "DISABLE_AUTOUPDATER" in det, det)
    offer = getattr(doctor, "offer_pin", None)
    if offer is None:
        record(G, "doctor.offer_pin exists", False, "no doctor.offer_pin")
        return
    lst = vlist(os.path.join(E.base, "doc", "vv.json"), "2.1.339", "2.1.341")
    bad = [(True, "checker signature", "x"), (False, "Claude Code version", "Claude Code 2.1.346 is not ...")]
    good = [(True, "checker signature", "x"), (True, "Claude Code version", "2.1.341, verified")]
    calls, asked = [], []

    def inst(target, **kw):
        calls.append(target)
        return True, target, "installed Claude Code %s" % target

    def ask(q):
        asked.append(q)
        return "y"
    out = offer(bad, list_path=lst, ask=ask, install=inst, tty=True)
    record(G, "on an unverified version it asks to pin back to the newest verified version, and pins on yes",
           calls == ["2.1.341"] and asked and "2.1.341" in asked[0] and any("2.1.341" in ln for ln in out),
           (calls, asked, out))
    calls[:] = []
    out = offer(bad, list_path=lst, ask=lambda q: "n", install=inst, tty=True)
    record(G, "on no it changes nothing and prints the command to run later",
           calls == [] and any("managed/doctor.sh --pin" in ln for ln in out), out)
    out = offer(bad, list_path=lst, ask=lambda q: 1 / 0, install=inst, tty=False, yes=True)
    record(G, "--pin pins without asking", calls == ["2.1.341"], (calls, out))
    calls[:] = []
    out = offer(bad, list_path=lst, ask=lambda q: 1 / 0, install=inst, tty=False)
    record(G, "with no terminal and no --pin it only says how", calls == [] and
           any("managed/doctor.sh --pin" in ln for ln in out), out)
    out = offer(good, list_path=lst, ask=lambda q: 1 / 0, install=inst, tty=True)
    record(G, "on a verified version it offers nothing", calls == [] and out == [], out)
    out = offer(bad, list_path=vlist(os.path.join(E.base, "doc", "vv0.json")), ask=lambda q: 1 / 0, install=inst,
                tty=True)
    record(G, "with no verified version to go back to it offers nothing to pin", calls == [] and
           not any("--pin" in ln for ln in out), out)

    def fails(target, **kw):
        return False, "2.1.346", "the installer left Claude Code 2.1.346, not %s" % target
    out = offer(bad, list_path=lst, ask=lambda q: "y", install=fails, tty=True)
    record(G, "a failed pin is reported as failed", any("FAIL" in ln and "2.1.346" in ln for ln in out), out)
    sh = read("managed/doctor.sh")
    record(G, "managed/doctor.sh documents --pin", "--pin" in sh, sh[:300])


# ------------------------------------------------------------------ install (dry run, stopped after step 1)
def dry(name, args, start, versions=("2.1.339", "2.1.341"), stdin="", corpus=None):
    d, claude, inst = fake_claude("i-" + name, start)
    cc = os.path.join(E.base, "dry", name, "ClaudeCode")
    shutil.rmtree(os.path.dirname(cc), ignore_errors=True)
    write(os.path.join(cc, "managed-settings.json"), json.dumps({"env": {"MOADIX_PIN": "p" * 32}}))
    lst = vlist(os.path.join(cc, "moadix", "verified-versions.json"), *versions)
    before = open(lst).read()
    env = dict(os.environ, PATH=os.path.dirname(claude) + ":/usr/bin:/bin:/usr/sbin:/sbin",
               MOADIX_TEST_STOP_AFTER_STEP1="1", MOADIX_TEST_CLAUDE_INSTALLER=inst)
    env.pop("CLAUDECODE", None)
    if corpus:
        env["MOADIX_TEST_CORPUS"] = corpus
    r = subprocess.run(["/bin/bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", cc,
                        os.path.join(E.base, "dry", name, "kc")] + list(args), input=stdin, capture_output=True,
                       text=True, env=env, timeout=120)
    return r, current(claude), log_of(d), open(lst).read() == before


def test_install():
    G = "install"
    inst = read("managed/install.sh")
    record(G, "the usage names --update-claude [version] and --pin-claude",
           "--update-claude" in inst and "--pin-claude" in inst)
    record(G, "the corpus's time is given as it is now (about 75 minutes), not 30", "about 75 minutes" in inst and
           "about 30 minutes" not in inst)
    record(G, "the installer pins and updates through the gate's own ccpin.py", "gate/ccpin.py" in inst)
    r, now, log, same = dry("pin", ["--pin-claude"], "2.1.346")
    record(G, "--pin-claude on unverified 2.1.346 pins back to 2.1.341, the newest verified, then goes on",
           r.returncode == 0 and now == "2.1.341" and log[:1] == ["2.1.341"] and same and
           "stopped after step 1" in r.stdout, short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("ask-p", [], "2.1.346", stdin="p\n")
    record(G, "asked, 'p' pins back", r.returncode == 0 and now == "2.1.341" and log[:1] == ["2.1.341"],
           short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("ask-default", [], "2.1.346", stdin="\n")
    record(G, "asked, Enter (the default) pins back", r.returncode == 0 and now == "2.1.341",
           short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("ask-q", [], "2.1.346", stdin="q\n")
    record(G, "asked, 'q' stops with nothing changed", r.returncode != 0 and now == "2.1.346" and log == [] and same,
           short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("ask-v", [], "2.1.346", stdin="v\n", corpus="/usr/bin/true")
    record(G, "asked, 'v' runs the corpus on 2.1.346 instead (no pin)", r.returncode == 0 and now == "2.1.346" and
           log == [] and "corpus passed on Claude Code 2.1.346" in r.stdout, short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("ok", [], "2.1.341")
    record(G, "on a verified version nothing is offered and nothing is installed",
           r.returncode == 0 and now == "2.1.341" and log == [] and "verified" in r.stdout and
           "Pin" not in r.stdout, short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("upd", ["--update-claude"], "2.1.341", corpus="/usr/bin/true")
    i_upd, i_cor = r.stdout.find("1a/6"), r.stdout.find("1b/6")
    record(G, "--update-claude installs the latest Claude Code first (1a), then runs the corpus on it (1b)",
           r.returncode == 0 and now == "2.1.350" and log[:1] == ["latest"] and 0 <= i_upd < i_cor and
           "corpus passed on Claude Code 2.1.350" in r.stdout, short(r.stdout[-800:] + r.stderr[-400:]))
    r, now, log, same = dry("updv", ["--update-claude", "2.1.348"], "2.1.341", corpus="/usr/bin/true")
    record(G, "--update-claude 2.1.348 installs exactly that version, then runs the corpus",
           r.returncode == 0 and now == "2.1.348" and log[:1] == ["2.1.348"] and
           "corpus passed on Claude Code 2.1.348" in r.stdout, short(r.stdout[-600:] + r.stderr[-400:]))
    r, now, log, same = dry("updfail", ["--update-claude"], "2.1.341", corpus="/usr/bin/false", stdin="y\n")
    record(G, "a corpus that fails after --update-claude offers the pin back, pins on yes, and still fails the install",
           r.returncode != 0 and now == "2.1.341" and log[:2] == ["latest", "2.1.341"] and same and
           "did not pass" in r.stderr, short(r.stdout[-600:] + r.stderr[-600:]))
    r, now, log, same = dry("updfail-n", ["--update-claude"], "2.1.341", corpus="/usr/bin/false", stdin="n\n")
    record(G, "on no it stays on the new version and names the way back",
           r.returncode != 0 and now == "2.1.350" and "--pin-claude" in r.stdout + r.stderr,
           short(r.stdout[-600:] + r.stderr[-600:]))
    r, now, log, same = dry("first", [], "2.1.346", versions=(), corpus="/usr/bin/true")
    record(G, "with no verified version yet (first install) the corpus runs as before, nothing is offered",
           r.returncode == 0 and now == "2.1.346" and log == [] and "corpus passed on Claude Code 2.1.346" in r.stdout,
           short(r.stdout[-600:] + r.stderr[-400:]))
    record(G, "the stop-after-step-1 switch works only in a dry run",
           'MODE == dry && -n "${MOADIX_TEST_STOP_AFTER_STEP1:-}"' in inst and
           'MODE == dry && -n "${MOADIX_TEST_CLAUDE_INSTALLER:-}"' in inst)


# ------------------------------------------------------------------ run-all
def test_runall():
    G = "runall"
    ra = read("tests/run-all.sh")
    record(G, "run-all.sh exports DISABLE_AUTOUPDATER=1, so no suite's Claude Code session updates mid-run",
           "export DISABLE_AUTOUPDATER=1" in ra)
    record(G, "run-all.sh lists the suite", "rel0918|fixture|tests/rel0918/run.py" in ra)


# ------------------------------------------------------------------ docs
def test_docs():
    G = "docs"
    rep = read("docs/release-0.9.18-report.md")
    record(G, "the report cites the official docs (setup: disable auto-updates, install a specific version)",
           DOC in rep and "DISABLE_AUTOUPDATER" in rep and "bash -s" in rep and "DISABLE_UPDATES" in rep)
    record(G, "the report covers the tests and the red count", "rel0918" in rep and "red" in rep)
    ins = read("docs/INSTALL.md")
    sec = ins[ins.find("## Updating from 0.9.17 to 0.9.18"):]
    record(G, "INSTALL has the 0.9.18 section, with the way back to 2.1.341 first",
           "## Updating from 0.9.17 to 0.9.18" in ins and "bash -s 2.1.341" in sec and "--update-claude" in sec)
    record(G, "README lists the suite", "rel0918" in read("README.md"))
    record(G, "the plan records GF-13", "GF-13" in read("docs/ROUND-0.9-PLAN.md"))
    ver = json.loads(read(".claude-plugin/plugin.json"))["version"]
    record(G, "the version is 0.9.18 or later", tuple(int(x) for x in ver.split(".")) >= (0, 9, 18), ver)


def main():
    want = set(sys.argv[1:])
    for name, fn in (("policy", test_policy), ("newest", test_newest), ("pin", test_pin), ("gate", test_gate),
                     ("doctor", test_doctor), ("install", test_install), ("runall", test_runall),
                     ("docs", test_docs)):
        if not want or name in want:
            try:
                fn()
            except Exception as e:  # a missing piece fails its group, not the suite
                record(name, "the group ran to the end", False, "%s: %s" % (type(e).__name__, e))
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
