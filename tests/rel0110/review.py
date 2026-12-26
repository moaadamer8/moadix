"""0.11 review (the operator's seven points of 2026-12-26): the fixture half. The Terminal half (the real signer,
its copies, the checker it runs, the stack it starts) is tests/corpus/run.py group `signer-review`.

Each group is a function f(record, E) registered in run.py's GROUPS.
"""
import datetime
import importlib.util
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------------------------ point 5: the 14-day cutoff, whole tree
def pins_age(record, E):
    G = "pins-age"
    # under the fixture's base when there is one: the fixture guard flags any command run outside it
    work = tempfile.mkdtemp(prefix="moadix-pins-", dir=E.base if E is not None else os.environ.get("TMPDIR"))
    repo = os.path.join(work, "repo")
    os.makedirs(os.path.join(repo, "gate", "config"))
    os.makedirs(os.path.join(repo, "tools", "npm", "nt"))
    os.makedirs(os.path.join(repo, "tools", "py", "pt"))
    with open(os.path.join(repo, "gate", "config", "tools.yaml"), "w") as f:
        f.write("reviewed: 2026-11-14\ntools:\n"
                "  - name: nt\n    version: 1.0.0\n    kind: npm\n    package: nt-pkg\n"
                "    lock: tools/npm/nt/package-lock.json\n"
                "  - name: pt\n    version: 2.0.0\n    kind: pypi\n    package: pt-pkg\n"
                "    lock: tools/py/pt/requirements.txt\n    python: '3.12'\n")
    with open(os.path.join(repo, "tools", "npm", "nt", "package.json"), "w") as f:
        f.write('{"dependencies": {"nt-pkg": "1.0.0"}}\n')
    log = os.path.join(work, "argv.log")
    bins = os.path.join(work, "bin")
    os.makedirs(bins)
    for name, make in (("npm", "open('package-lock.json','w').write('{}')"),
                       ("uv", "o=sys.argv[sys.argv.index('-o')+1]; open(o,'w').write('x==1 --hash=sha256:00\\n')")):
        p = os.path.join(bins, name)
        with open(p, "w") as f:
            f.write("#!/usr/bin/python3\nimport json, sys\nopen(%r, 'a').write(json.dumps(sys.argv) + '\\n')\n%s\n"
                    % (log, make))
        os.chmod(p, 0o755)
    ap = _load(os.path.join(REPO, "managed", "accept_pins.py"), "accept_pins_t")
    ap.REPO = repo
    ap.TOOLS_YAML = os.path.join(repo, "gate", "config", "tools.yaml")
    ap.which = lambda n: os.path.join(bins, n)
    out = ""
    try:
        import contextlib
        import io
        buf = io.StringIO()
        old_tmp = tempfile.tempdir
        tempfile.tempdir = work  # accept_pins' own work folder, inside the fixture too
        try:
            with contextlib.redirect_stdout(buf):
                ap.main(["nt=1.1.0", "pt=2.1.0", "--today", "2026-12-26"])
        finally:
            tempfile.tempdir = old_tmp
        out = buf.getvalue()
    except SystemExit as e:
        out = str(e)
    calls = [__import__("json").loads(ln) for ln in open(log)] if os.path.exists(log) else []
    npm = next((c for c in calls if c[0].endswith("/npm")), [])
    uv = next((c for c in calls if c[0].endswith("/uv")), [])
    cutoff = (datetime.date(2026, 12, 26) - datetime.timedelta(days=14)).isoformat()
    record(G, "npm resolves the whole tree with --before the 14-day cutoff (%s)" % cutoff,
           any(a.startswith("--before=%s" % cutoff) for a in npm), (npm, out[-300:]))
    record(G, "uv resolves the whole tree with --exclude-newer the cutoff",
           "--exclude-newer" in uv and uv[uv.index("--exclude-newer") + 1].startswith(cutoff), (uv, out[-300:]))
    record(G, "the cutoff is propose_pins' minimum age, not a second copy of the number",
           "MIN_AGE_DAYS" in open(os.path.join(REPO, "managed", "accept_pins.py")).read() and
           re.search(r"^MIN_AGE_DAYS = 14$", open(os.path.join(REPO, "managed", "propose_pins.py")).read(), re.M))
    record(G, "it still never runs package code (--ignore-scripts, --only-binary :all:)",
           "--ignore-scripts" in npm and ":all:" in uv, (npm, uv))
    # advisor review, point 6: binary and archive releases are held to the same cutoff (published_at), and so are the
    # assets used (an asset uploaded or replaced after the release was published)
    t = {"name": "bt", "version": "1.0.0", "kind": "archive",
         "assets": {"darwin-arm64": {"url": "https://github.com/o/bt/releases/download/v1.0.0/bt_1.0.0_darwin.tar.gz",
                                     "sha256": "a" * 64}}}
    blk = ("  - name: bt\n    version: 1.0.0\n    kind: archive\n    assets:\n      darwin-arm64:\n"
           "        url: https://github.com/o/bt/releases/download/v1.0.0/bt_1.0.0_darwin.tar.gz\n"
           "        sha256: %s\n" % ("a" * 64))

    def fake_get(published, asset_updated):
        def get(url, as_json=False):
            if as_json:
                return {"tag_name": "v1.1.0", "published_at": published, "prerelease": False, "draft": False,
                        "assets": [{"name": "checksums.txt", "browser_download_url": "https://x/checksums.txt",
                                    "created_at": published, "updated_at": published},
                                   {"name": "bt_1.1.0_darwin.tar.gz", "browser_download_url": "https://x/bt.tgz",
                                    "created_at": published, "updated_at": asset_updated}]}
            return "%s  bt_1.1.0_darwin.tar.gz\n" % ("b" * 64)
        return get
    for name, pub, upd, ok in (("published 20 days before", "2026-12-06T10:00:00Z", "2026-12-06T10:00:00Z", True),
                               ("published 3 days before", "2026-12-23T10:00:00Z", "2026-12-23T10:00:00Z", False),
                               ("an asset replaced 2 days before", "2026-12-01T10:00:00Z", "2026-12-24T09:00:00Z",
                                False)):
        ap.get = fake_get(pub, upd)
        try:
            got, why = ap.accept_asset(t, "1.1.0", blk, cutoff), ""
        except SystemExit as e:
            got, why = None, str(e)
        except TypeError as e:
            got, why = None, "TypeError %s" % e
        record(G, "advisor point 6: an archive release %s the run: %s" % (name, "accepted" if ok else
                                                                          "REFUSED by the 14-day cutoff"),
               (got is not None and ("b" * 64) in got[0]) if ok else ("REFUSED" in why and "14" in why and cutoff in why),
               why or (got[0][-120:] if got else ""))


# ------------------------------------------------------------------ point 6: INSTALL's command blocks and steps
def shell_comments(text):
    """Lines of fenced blocks that hold a shell comment (interactive zsh does not strip them)."""
    out, inb = [], False
    for ln in text.split("\n"):
        if ln.lstrip().startswith("```"):
            inb = not inb
            continue
        if inb and re.search(r"(^|[ \t])#", ln.split("'")[0].split('"')[0]):
            out.append(ln)
    return out


def install_doc(record, E, text=None):
    G = "install-doc"
    text = text if text is not None else open(os.path.join(REPO, "docs", "INSTALL.md")).read()
    bad = shell_comments(text)
    record(G, "no command block in INSTALL holds a # comment (zsh would run it as words)", not bad, bad[:5])
    sec = text.split("## Updating from 0.10.1 to 0.11.0", 1)[-1].split("\n## ", 1)[0]
    record(G, "0.11: task-tracker's Keychain item is checked (doctor: held by the signer)",
           "managed/doctor.sh ~/task-tracker" in sec and "held by the signer" in sec)
    record(G, "0.11: the key is copied to the password manager before env/.env.keys leaves the disk",
           "password manager" in sec and sec.find("password manager") < sec.find("mv ~/task-tracker/env/.env.keys"))
    record(G, "0.11: env/.env.keys is moved out of the product", "mv ~/task-tracker/env/.env.keys" in sec)
    record(G, "0.11: stack: is adopted again (no file pin before 0.11), then the stack starts",
           "has no pin of the files Compose reads" in sec and "/moadix:stack start" in sec and
           "has no pin of the files Compose reads" in open(os.path.join(REPO, "gate", "stackpin.py")).read())


# ------------------------------------------------------------------ point 3: the stub behaves as the real signer
def _line_for(E):
    import hashlib
    import hmac
    import json
    key = bytes.fromhex(json.load(open(os.path.join(E.home, "bin", "stub", "secrets.json")))["key"])
    return lambda body: "%s %s" % (body.hex(), hmac.new(key, body, hashlib.sha256).hexdigest())


def signer_parity(record, E):
    sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
    import signer_behaviour
    lf = _line_for(E)
    signer_behaviour.run(record, "signer-parity", os.path.join(E.home, "bin", "moadix-signer"),
                         [lf(b"parity line one"), lf(b"parity line two")], env=E.env(), line_for=lf,
                         workdir=E.base)


# ------------------------------------------------------------------ points 1 and 2: whose checker, which lines
FAKE_OK = "#!/bin/sh\nwhile read l; do echo ok; done\n"


def signer_checker(record, E):
    G = "signer-checker"
    sig = os.path.join(E.home, "bin", "moadix-signer")
    forged = "%s %s\n" % (b"forged ledger line".hex(), "0" * 64)
    r = subprocess.run([sig, "countersign"], input=forged, capture_output=True, text=True, env=E.env())
    record(G, "the installed signer refuses a forged line (its checker says bad)", r.stdout.strip() == "bad", r.stdout)
    d = tempfile.mkdtemp(prefix="moadix-sigcopy-", dir=os.environ.get("TMPDIR"))
    fake = os.path.join(d, "moadix-checker")
    with open(fake, "w") as f:
        f.write(FAKE_OK)
    os.chmod(fake, 0o755)
    for how in ("copy", "symlink", "hard link"):
        p = os.path.join(d, "moadix-signer")
        if os.path.lexists(p):
            os.unlink(p)
        if how == "copy":
            import shutil
            shutil.copy(sig, p)
        elif how == "symlink":
            os.symlink(sig, p)
        else:
            try:
                os.link(sig, p)
            except OSError as e:
                record(G, "a hard link of the signer beside a checker that says ok signs nothing", False, e)
                continue
        r = subprocess.run([p, "countersign"], input=forged, capture_output=True, text=True, env=E.env())
        record(G, "a %s of the signer beside a checker that says ok signs nothing (it runs the fixed checker)" % how,
               r.stdout.strip() == "bad", r.stdout)
    chk = os.path.join(E.home, "bin", "moadix-checker")
    orig = open(chk).read()
    try:
        with open(chk, "w") as f:
            f.write(FAKE_OK)
        r = subprocess.run([sig, "countersign"], input=forged, capture_output=True, text=True, env=E.env())
        record(G, "a checker replaced at the fixed path: its cdhash is not the pinned one, nothing signed (exit 42)",
               r.returncode == 42 and r.stdout.strip() == "ERR checker-pin-mismatch", r.stdout)
        with open(chk, "w") as f:
            f.write(orig)
        os.chmod(chk, 0o775)
        r = subprocess.run([sig, "countersign"], input=forged, capture_output=True, text=True, env=E.env())
        record(G, "a group-writable checker is not trusted (exit 42)", r.returncode == 42 and
               r.stdout.startswith("ERR checker-not-trusted"), r.stdout)
        os.chmod(chk, 0o755)
        E.policy_env(MOADIX_CHECKER_CDHASH=None)
        r = subprocess.run([sig, "countersign"], input=forged, capture_output=True, text=True, env=E.env())
        record(G, "no checker pin in the policy: nothing signed (exit 42)", r.returncode == 42 and
               r.stdout.strip() == "ERR checker-pin-missing", r.stdout)
    finally:
        with open(chk, "w") as f:
            f.write(orig)
        os.chmod(chk, 0o755)
        E.policy_env(MOADIX_CHECKER_CDHASH=E.checker_pin())
    src = open(os.path.join(REPO, "checker", "moadix-signer.c")).read()
    body = src.split("static void checker_path", 1)[1].split("\n}\n", 1)[0]
    record(G, "C: checker_path uses the fixed MOADIX_CHECKER, trusted_file and the pinned cdhash, not its own folder",
           "MOADIX_CHECKER" in body and "trusted_file" in body and "MOADIX_CHECKER_CDHASH" in body and
           "_NSGetExecutablePath" not in body and "dirname" not in body, body[:300])
    record(G, "C: one checker process per line, exactly one verdict and exit 0, short writes handled",
           "checker_says_ok" in src and 'got == 3 && !memcmp(buf, "ok\\n", 3)' in src and "WEXITSTATUS(st) == 0" in src
           and "static int write_all" in src and "SIG_IGN" in src, "")
    record(G, "C: lines are checked against the checker's own limit (69932 body hex digits, 70000-byte line)",
           "#define MAX_BODY_HEX 69932" in src and "static int line_ok" in src, "")


# ------------------------------------------------------------------ point 4: hardened runtime, key bytes wiped
def signer_hardening(record, E):
    G = "signer-hardening"
    bs = open(os.path.join(REPO, "checker", "build.sh")).read()
    record(G, "both programs are signed with the hardened runtime (codesign -o runtime)",
           re.search(r"codesign [^\n]*-o runtime", bs) is not None, "")
    src = open(os.path.join(REPO, "checker", "moadix-signer.c")).read()
    init = src.split("static int cmd_init", 1)[1].split("\n}\n", 1)[0]
    load = src.split("static SecKeyRef load_key", 1)[1].split("\n}\n", 1)[0]
    keyf = src.split("static SecKeyRef key_from", 1)[1].split("\n}\n", 1)[0]
    record(G, "init wipes the private key's external representation, on failure too",
           "memset_s((void *)CFDataGetBytePtr(d), 97" in init and
           init.find("memset_s((void *)CFDataGetBytePtr(d)") < init.find('die(22'), init[-400:])
    record(G, "load_key wipes its copy (memset_s, which the compiler keeps)", "memset_s(rep" in load and
           "memset(rep" not in load, load)
    record(G, "the copy CFDataCreate makes of the private bytes is wiped before it is freed",
           "memset_s((void *)CFDataGetBytePtr(data)" in keyf, keyf)
    record(G, "secrets read from the Keychain are wiped (kc_get, secret_put, stack-run's key)",
           src.count("memset_s(") >= 8, src.count("memset_s("))


# ------------------------------------------------------------------ point 7: the routes to a secret
def stack_route(record, E):
    G = "stack-route"
    import json
    sig = os.path.join(E.home, "bin", "moadix-signer")
    kc = os.path.join(E.shim, "keychain.json")
    val = "routekey-" + os.urandom(8).hex()
    items = json.load(open(kc)) if os.path.exists(kc) else {}
    items["moadix-stack/routefx"] = val
    with open(kc, "w") as f:
        json.dump(items, f)

    def run(args, data=None):
        return subprocess.run([sig] + args, input=data, capture_output=True, text=True, env=E.env())
    base = ["stack-run", "moadix-stack", "routefx", "DOTENV_PRIVATE_KEY_LOCAL", "merge", "--"]
    dx = ["dotenvx", "run", "-f", "env/local.env", "--"]
    refused = [
        ("a command that is not dotenvx", ["sh", "-c", "env"]),
        ("dotenvx get (would print values)", ["dotenvx", "get", "-f", "env/local.env"]),
        ("dotenvx run of something other than docker compose", dx + ["env"]),
        ("dotenvx run with an absolute env file", ["dotenvx", "run", "-f", "/etc/passwd", "--", "docker", "compose",
                                                   "-p", "app", "ps"]),
        ("dotenvx run with -fk (a keys file)", ["dotenvx", "run", "-fk", "env/.env.keys", "-f", "env/local.env", "--",
                                                "docker", "compose", "-p", "app", "ps"]),
        ("an env file with ..", ["dotenvx", "run", "-f", "../x.env", "--", "docker", "compose", "-p", "app", "ps"]),
        ("no project", dx + ["docker", "compose", "ps"]),
        ("a moadix project", dx + ["docker", "compose", "-p", "moadix-x", "ps"]),
        ("a -test project", dx + ["docker", "compose", "-p", "app-test", "ps"]),
        ("compose config (prints the environment)", dx + ["docker", "compose", "-p", "app", "config"]),
        ("compose cp", dx + ["docker", "compose", "-p", "app", "cp", "db:/x", "."]),
        ("compose exec without -T", dx + ["docker", "compose", "-p", "app", "exec", "db", "sh"]),
        ("compose run without --rm", dx + ["docker", "compose", "-p", "app", "run", "db", "sh"]),
        ("compose exec with -e", dx + ["docker", "compose", "-p", "app", "exec", "-T", "-e", "X=1", "db", "sh"]),
        ("down -v outside a drill project", dx + ["docker", "compose", "-p", "app", "down", "-v"]),
        ("down --volumes outside a drill project", dx + ["docker", "compose", "-p", "app", "down", "--volumes"]),
        ("shell syntax in an argument", dx + ["docker", "compose", "-p", "app", "up", "-d", "$(id)"]),
        ("a Compose file outside the product", dx + ["docker", "compose", "-p", "app", "-f", "/tmp/c.yml", "up"]),
        ("a compose option other than -p -f --profile", dx + ["docker", "compose", "-p", "app", "--env-file", "x",
                                                             "up"]),
    ]
    for name, cmd in refused:
        r = run(base + cmd)
        record(G, "stack-run refuses %s (exit 61, nothing run)" % name, r.returncode == 61 and
               r.stdout.startswith("ERR shape") and "moadix-signer: ran" not in r.stderr and val not in r.stdout,
               (r.returncode, r.stdout[:120]))
    r = run(["stack-run", "moadix-stack", "routefx", "PATH", "merge", "--"] + dx + ["docker", "compose", "-p", "app",
                                                                                    "ps"])
    record(G, "stack-run puts the key only in a DOTENV_PRIVATE_KEY name (not PATH)", r.returncode == 2, r.stdout[:100])
    r = run(["stack-run", "moadix-github-readonly", "moadix", "DOTENV_PRIVATE_KEY", "merge", "--"] + dx +
            ["docker", "compose", "-p", "app", "ps"])
    record(G, "stack-run never uses the GitHub token", r.returncode == 2, r.stdout[:100])
    sbx = os.path.join(E.home, "bin", "sandboxed")
    open(sbx, "w").close()
    try:
        for args in (base + dx + ["docker", "compose", "-p", "app", "ps"],
                     ["stack-check", "moadix-stack", "routefx", "DOTENV_PRIVATE_KEY_LOCAL", "env/local.env"],
                     ["secret-match", "moadix-stack", "routefx"], ["secret-get", "moadix-github-readonly", "moadix"]):
            r = run(args, "x\n")
            record(G, "inside a sandbox %s is refused (ERR sandboxed)" % args[0], r.returncode == 60 and
                   r.stdout.strip() == "ERR sandboxed", r.stdout)
    finally:
        os.unlink(sbx)
    src = open(os.path.join(REPO, "checker", "moadix-signer.c")).read()
    sr = src.split("static int cmd_stack_run", 1)[1].split("\nint main", 1)[0]
    record(G, "C: stack-run's child environment is built, not inherited (PATH, HOME, DOCKER_CONFIG, the key)",
           'env_kv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"' in sr and "environ" not in sr and
           'env_kv("DOCKER_CONFIG"' in sr, "")
    record(G, "C: node and dotenvx from the pinned root-owned paths, docker Docker-signed or root-owned",
           'policy_str("MOADIX_STACK_NODE"' in src and 'policy_str("MOADIX_STACK_DOTENVX"' in src and
           "code_check(real, DOCKER_REQ" in src and '\\"9BNSXJN65R\\"' in src, "")
    st = open(os.path.join(REPO, "gate", "stack.py")).read()
    record(G, "the gate starts dotenvx only through the signer, and has no way to read the key",
           "def read_secret" not in st and '"stack-run"' in st and '"stack-check"' in st and
           '"secret-get"' not in st, "")
    dr = open(os.path.join(REPO, "gate", "drill.py")).read()
    record(G, "the drill's dotenvx commands go through the signer too (stdio mode)", 'signer_argv(argv, "stdio")' in dr,
           "")
    rep = open(os.path.join(REPO, "docs", "release-0.11-report.md")).read()
    record(G, "the report lists every route to a secret and what remains outside the sandbox",
           "### Point 7" in rep and all(w in rep.split("### Point 7", 1)[1][:6000] for w in (
               "a copy", "symlink", "user's own shell", "excludedCommands", "remains")), "")


GROUPS = {"pins-age": pins_age, "install-doc": install_doc, "signer-parity": signer_parity,
          "signer-checker": signer_checker, "signer-hardening": signer_hardening, "stack-route": stack_route}


def _main(argv):
    """Standalone, for the groups that need no fixture gate: python3 tests/rel0110/review.py <group>..."""
    results = []

    def record(g, n, ok, ev=""):
        results.append(bool(ok))
        print("%s  [%s] %s%s" % ("PASS" if ok else "FAIL", g, n, "" if ok else "\n      %s" % str(ev)[:600]))
    for g in argv or [g for g in GROUPS if g not in NEEDS_FIXTURE]:
        GROUPS[g](record, None)
    print("\n%d checks, %d passed, %d failed" % (len(results), sum(results), len(results) - sum(results)))
    return 0 if all(results) else 1


NEEDS_FIXTURE = {"signer-parity", "signer-checker", "stack-route"}

if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
