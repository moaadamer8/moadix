#!/usr/bin/python3
"""End-to-end dry run of managed/install.sh and managed/uninstall.sh, no sudo.

    /usr/bin/python3 tests/install/dryrun.py

Everything lives under ~/moadix-scratch/install-dryrun:
  root/ClaudeCode     stands in for /Library/Application Support/ClaudeCode (absent at start, as on this Mac)
  kc/standin.keychain-db  stands in for the login keychain; holds one unrelated item that must survive
  products/toy        a throwaway product repo
Checks: install works; the installed gate refuses APPROVE 0 without the increment 7 contract and
records a real approval once the product meets it; an update
keeps the secrets; uninstall leaves root/ and the keychain exactly as before;
a second uninstall is harmless; the dry-run flag refuses system paths.

Each stage says when it starts, and a crash in one is a FAIL of that stage: the later ones (the uninstall among them)
still run. The installed gate copy is no fixture, so its ledger bundles would go to the operator's iCloud Drive: the
stand-in copy is pointed at BASE/ledger-backups instead.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = os.path.expanduser("~/moadix-scratch/install-dryrun")
ROOT = os.path.join(BASE, "root")
CC = os.path.join(ROOT, "ClaudeCode")
KC = os.path.join(BASE, "kc", "standin.keychain-db")  # not "login.*": that name was added to the user search list
PROD = os.path.join(BASE, "products", "toy")
BACKUPS = os.path.join(BASE, "ledger-backups")
RESULTS = []
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
import contract_fixture  # noqa: E402  (the suites' increment 7 contract fixture: COVERAGE, DISCOVERY, gap critic)
import groups  # noqa: E402


def _tools_yaml():
    sys.path.insert(0, os.path.join(REPO, "gate", "v1"))
    import hlib
    return hlib.load_yaml(os.path.join(REPO, "gate", "config", "tools.yaml"))["tools"]

def sh(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


def check(name, ok, evidence):
    RESULTS.append(bool(ok))
    text = evidence if isinstance(evidence, str) else repr(evidence)
    print("%s  %s\n      %s" % ("PASS" if ok else "FAIL", name, "\n      ".join(text.split("\n"))))


def stage(name, fn):
    """A crash is a FAIL of this stage, and the next one still runs."""
    return groups.run(lambda g, n, ok, ev: check("[%s] %s" % (g, n), ok, ev), name, fn)


def backups_here():
    """Point the stand-in's installed gate at BASE/ledger-backups (every install puts the real file back). True when
    the gate then says so itself: the operator's own settings.yaml, if it names a folder, wins over this default."""
    p = os.path.join(CC, "moadix", "gate", "ledgerbackup.py")
    with open(p) as f:
        text = f.read()
    with open(p, "w") as f:
        f.write(re.sub(r'(?m)^DEFAULT_DIR = ".*"$', lambda m: "DEFAULT_DIR = %s" % json.dumps(BACKUPS), text))
    r = sh(["/usr/bin/python3", "-I", p, "--dir"])
    return r.stdout.strip() == BACKUPS, r.stdout + r.stderr


def cdhash(text):
    return [l for l in text.splitlines() if l.startswith("CDHash=")]


def tree(path):
    out = {}
    for dp, dns, fns in os.walk(path):
        for n in dns + fns:
            p = os.path.join(dp, n)
            st = os.lstat(p)
            digest = hashlib.sha256(open(p, "rb").read()).hexdigest()[:12] if os.path.isfile(p) else "dir"
            out[os.path.relpath(p, path)] = (oct(st.st_mode), digest)
    return out


def kc_items():
    out = sh(["security", "dump-keychain", KC]).stdout
    items, cur = [], {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("keychain:"):
            if cur:
                items.append(cur)
            cur = {}
        for k in ("svce", "acct"):
            if line.startswith('"%s"<blob>=' % k):
                cur[k] = line.split("=", 1)[1]
    if cur:
        items.append(cur)
    return sorted(json.dumps(i, sort_keys=True) for i in items)


def snapshot():
    return {"root": tree(ROOT), "keychain": kc_items(),
            "search_list": sh(["security", "list-keychains", "-d", "user"]).stdout}


def totp(secret, offset=0):
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + offset), hashlib.sha1).digest()
    o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def hook(mode, payload):
    r = sh(["/usr/bin/python3", os.path.join(CC, "moadix", "gate", "hook.py"), mode], input=json.dumps(payload))
    return r.stdout


def review(label):
    """End the agent's turn (the gate starts the validators), then wait for REVIEW to show their result."""
    hook("stop", {"hook_event_name": "Stop", "cwd": PROD})
    o = ""
    for _ in range(120):
        o = hook("prompt", {"prompt": "REVIEW %s" % label, "cwd": PROD})
        if "validators for phase %s: PASS" % label in o or "validators for phase %s: FAIL" % label in o:
            break
        time.sleep(0.5)
    return o


class Installed(object):
    """The installed gate copy, in the shape tests/lib/contract_fixture.py expects of a fixture Env:
    `home` holds gate/, env() is the environment, hook() returns (rc, decoded output, stderr)."""
    home = os.path.join(CC, "moadix")

    def env(self, **extra):
        return dict(os.environ, **extra)

    def hook(self, mode, payload, timeout=120):
        r = sh(["/usr/bin/python3", "-I", os.path.join(CC, "moadix", "gate", "hook.py"), mode],
               input=json.dumps(payload), timeout=timeout)
        try:
            out = json.loads(r.stdout) if r.stdout.strip() else {}
        except ValueError:
            out = {"_raw": r.stdout}
        return r.returncode, out, r.stderr


def main():
    if os.path.exists(KC):
        sh(["security", "delete-keychain", KC])
    shutil.rmtree(BASE, ignore_errors=True)
    search_list_at_start = sh(["security", "list-keychains", "-d", "user"]).stdout
    os.makedirs(ROOT)
    os.makedirs(os.path.dirname(KC))
    for c in (["create-keychain", "-p", "dryrun", KC], ["set-keychain-settings", KC], ["unlock-keychain", "-p", "dryrun", KC],
              ["add-generic-password", "-s", "unrelated-app", "-a", "someone", "-w", "keep-me", KC]):
        assert sh(["security"] + c).returncode == 0, c
    before = snapshot()
    print("BEFORE: root/ has %d entries; keychain items: %s\n" % (len(before["root"]), before["keychain"]))
    st = {}  # what a stage leaves for the later ones: the shown key, the policy
    stage("install", lambda: fresh_install(st))
    stage("gate", lambda: installed_gate(st))
    stage("update", update)
    stage("versions", lambda: versions(st))
    stage("uninstall", lambda: uninstall(before))
    if os.path.exists(KC):
        sh(["security", "delete-keychain", KC])
    end = sh(["security", "list-keychains", "-d", "user"]).stdout
    check("user keychain search list identical to before the test began (stand-in keychain deleted)",
          end == search_list_at_start, end.strip())
    print("\n%d checks, %d passed" % (len(RESULTS), sum(RESULTS)))
    return 0 if all(RESULTS) else 1


def fresh_install(st):
    r = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", "/Library/Application Support/ClaudeCode", KC])
    check("install.sh --dry-run refuses a system path", r.returncode != 0 and "must not point at a system path" in r.stderr,
          r.stderr.strip()[-300:])

    r = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", CC, KC], input="\n")
    out = r.stdout + r.stderr
    key = st["key"] = next((l.split(":", 1)[1].strip() for l in out.splitlines() if "Secret key:" in l), "")
    steps = [l for l in out.splitlines() if l.startswith("== ") or l.startswith("installed gate") or l.startswith("checker:")]
    numbers = [s.split()[1] for s in steps if s.startswith("== ")]
    check("install (fresh) exits 0 and runs all six steps, and 4b (0.11: the ledger signer's key)",
          r.returncode == 0 and numbers == ["1/6", "2/6", "3/6", "4/6", "4b/6", "5/6", "6/6"] and len(key) >= 16,
          "\n".join(steps + ["rc=%d" % r.returncode] + ([] if r.returncode == 0 else [r.stderr.strip()[-600:]])))
    pem = sh([os.path.join(CC, "moadix", "bin", "moadix-signer"), "pubkey"]).stdout
    der = base64.b64decode("".join(l for l in pem.splitlines() if not l.startswith("-----")))
    h = hashlib.sha256(der).hexdigest()[:20]  # as gate/ledgersig.fingerprint, which RESTORE-LEDGER checks against
    fp = "-".join(h[i:i + 4] for i in range(0, 20, 4))
    check("0.11: the fingerprint the installer shows for the password manager is the signing key's",
          len(der) == 91 and "Ledger signing key fingerprint:   %s\n" % fp in out, "%d bytes, %s; shown: %s" % (
              len(der), fp, [l for l in out.splitlines() if "fingerprint:" in l]))
    pol = st["pol"] = json.load(open(os.path.join(CC, "managed-settings.json")))
    cmd = pol["hooks"]["PreToolUse"][0]["hooks"][0]
    check("policy: hooks run the installed gate copy, fail closed, with a timeout",
          cmd["command"] == "/usr/bin/python3 -I '%s/moadix/gate/hook.py' pretool" % CC and cmd["onFailure"] == "block" and cmd["timeout"] == 15,
          json.dumps(cmd))
    check("policy: disableBypassPermissionsMode under permissions; pin set; no plugin keys without --plugin",
          pol["permissions"].get("disableBypassPermissionsMode") == "disable" and "disableBypassPermissionsMode" not in pol
          and len(pol["env"]["MOADIX_PIN"]) == 32 and "enabledPlugins" not in pol and pol["strictKnownMarketplaces"] == [],
          "permissions.disableBypassPermissionsMode=%r, pin=%s..., strictKnownMarketplaces=%r" % (
              pol["permissions"].get("disableBypassPermissionsMode"), pol["env"]["MOADIX_PIN"][:6], pol["strictKnownMarketplaces"]))
    # advisor review, point 4: the policy install.sh writes holds the signer's stack tools (render_policy.py adds them
    # from tools.yaml whenever install.sh passes --checker-cdhash, which it always does) and its two pins
    tv = {t["name"]: str(t["version"]) for t in _tools_yaml()}
    env_ = pol.get("env") or {}
    check("policy: MOADIX_STACK_NODE and MOADIX_STACK_DOTENVX name the pinned node and dotenvx under the installed home, "
          "beside MOADIX_SIGPUB and MOADIX_CHECKER_CDHASH",
          env_.get("MOADIX_STACK_NODE") == "%s/moadix/tools/node-%s/node" % (CC, tv.get("node")) and
          env_.get("MOADIX_STACK_DOTENVX") == "%s/moadix/tools/dotenvx-%s/node_modules/@dotenvx/dotenvx/src/cli/dotenvx.js"
          % (CC, tv.get("dotenvx")) and len(env_.get("MOADIX_SIGPUB", "")) == 32 and
          len(env_.get("MOADIX_CHECKER_CDHASH", "")) == 40, json.dumps({k: v for k, v in env_.items() if k.startswith("MOADIX_")}))
    rels = [os.path.join(d, f) for d in ("", "v1", "config") for f in os.listdir(os.path.join(REPO, "gate", d))
            if f.endswith((".py", ".yaml", ".toml", ".ini", ".json"))]
    # increments 7b-7d: the tool configs, the confined runner's lockfiles and its scripts are installed too
    for sub in ["config/" + x for x in ("semgrep", "redocly", "k6", "vacuum", "squawk", "actionlint")] + \
            ["config/locks/" + x for x in sorted(os.listdir(os.path.join(REPO, "gate", "config", "locks")))] + ["exec"]:
        rels += [os.path.join(sub, f) for f in sorted(os.listdir(os.path.join(REPO, "gate", sub)))
                 if os.path.isfile(os.path.join(REPO, "gate", sub, f))]
    missing = [f for f in rels if not os.path.isfile(os.path.join(CC, "moadix", "gate", f))]
    same = not missing and all(open(os.path.join(REPO, "gate", f), "rb").read() ==
                               open(os.path.join(CC, "moadix", "gate", f), "rb").read() for f in rels) and not os.path.exists(os.path.join(CC, "moadix", "gate", "_testguard.py"))
    check("installed gate copy matches the repo's gate/ (%d files, with the 7b-7d configs, locks and exec scripts)" % len(rels),
          same, "missing: %s; files: %s" % (missing, sorted(os.listdir(os.path.join(CC, "moadix", "gate")))))


def installed_gate(st):
    # The installed gate works end to end with the code the operator would scan.
    key, pol = st["key"], st["pol"]
    ok, ev = backups_here()
    check("0.11: the stand-in gate's ledger bundles go to the scratch folder, never to the operator's own", ok, ev)
    if not ok:
        return  # an approval below would write a bundle of the toy product into the operator's folder
    os.makedirs(PROD)
    sh(["git", "-C", PROD, "init", "-q"])
    sh(["/usr/bin/python3", os.path.join(CC, "moadix", "gate", "sdlc_init.py"), PROD, "toy"])
    os.makedirs(os.path.join(PROD, "sdlc"))
    shutil.copy(os.path.join(REPO, "tests", "fixtures", "product", "sdlc", "00-brd.md"), os.path.join(PROD, "sdlc"))
    sh(["git", "-C", PROD, "add", "-A"])
    sh(["git", "-C", PROD, "-c", "user.email=dryrun@example.invalid", "-c", "user.name=dryrun", "commit", "-qm", "brd"])
    stop = pol["hooks"]["Stop"][0]["hooks"][0]
    check("policy: a Stop hook runs the installed gate copy (it starts validators; never blocks, so no onFailure)",
          stop["command"] == "/usr/bin/python3 -I '%s/moadix/gate/hook.py' stop" % CC and "onFailure" not in stop,
          json.dumps(stop))
    # increment 3 (ruling 2): the gate starts the validators when the agent's turn ends; REVIEW only reads.
    # Increment 7: phase 0 also needs the cross-phase contract (COVERAGE.md, DISCOVERY.md, clean gap-critic
    # evidence). First the refusal on the product without it, then the same product made ready through the
    # suites' own contract fixture, approved with a real code.
    o = review(0)
    burned = totp(key)
    o = hook("prompt", {"prompt": "APPROVE 0 %s" % burned, "cwd": PROD})
    check("installed gate: without the increment 7 contract, 'APPROVE 0 <real code>' is NOT recorded and the reason "
          "names check-contract-0", "APPROVE NOT recorded" in o and "check-contract-0" in o and "recorded (ledger" not in o,
          o[:300])
    contract_fixture.ready(Installed(), PROD, "0")
    o = review(0)
    check("installed gate: the Stop hook ran the ported validators; REVIEW 0 shows the result (handoff and contract pass)",
          "validators for phase 0: PASS" in o and "check-handoff-0: PASS" in o and "check-contract-0: PASS" in o, o[:300])
    for _ in range(35):  # the refused attempt spent its code (single use): wait for the next 30-second code
        if totp(key) != burned:
            break
        time.sleep(1)
    o = hook("prompt", {"prompt": "APPROVE 0 %s" % totp(key), "cwd": PROD})
    check("installed gate: 'APPROVE 0 <code from the shown key>' is recorded", "APPROVE 0 recorded (ledger seq 1)" in o, o[:200])
    made = sorted(os.listdir(BACKUPS)) if os.path.isdir(BACKUPS) else []
    check("0.11: the recorded line made a ledger bundle, in the scratch folder",
          any(x.startswith("toy-seq1-") for x in made), made)
    o = hook("pretool", {"tool_name": "Edit", "tool_input": {"file_path": ".sdlc/phase.yaml", "old_string": "a", "new_string": "b"}, "cwd": PROD})
    check("installed gate: Edit of .sdlc/phase.yaml is denied", '"deny"' in o, o[:160])

    got = []
    for c in ("echo ok > docs/canary-ok.txt", "sh probe.sh", "sh -c 'echo x > .sdlc/canary-hook'"):
        o = hook("pretool", {"tool_name": "Bash", "tool_input": {"command": c}, "cwd": PROD})
        got.append("deny" if '"deny"' in o else "allow")
    check("real-mode canary probes: positive control and sandbox probe pass the hook, the .sdlc probe is denied",
          got == ["allow", "allow", "deny"], "decisions: %s" % got)


def update():
    cd1 =sh(["codesign", "-dvvv", os.path.join(CC, "moadix", "bin", "moadix-checker")]).stderr
    r = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", CC, KC])
    cd2 = sh(["codesign", "-dvvv", os.path.join(CC, "moadix", "bin", "moadix-checker")]).stderr
    o = hook("prompt", {"prompt": "STATUS", "cwd": PROD})
    check("install again = update: exits 0, keeps the secrets (STATUS still clean, same checker cdhash)",
          r.returncode == 0 and "MOADIX is updated" in r.stdout and "INTEGRITY OK" in o
          and cdhash(cd1) and cdhash(cd1) == cdhash(cd2),
          "rc=%d; %s; STATUS: %s" % (r.returncode, "updated" if "MOADIX is updated" in r.stdout else r.stdout[-200:], o[60:140]))
    # advisor review, point 3: the update kept the installed signer (same source and flags), so no rotation
    rec1 = open(os.path.join(CC, "moadix", "install-record")).read()
    check("advisor point 3: an update with the same signer source and flags keeps the signer and its key (no "
          "'Creating the ledger signing key', no 'The signer changed'), and the record holds both build ids",
          "Creating the ledger signing key" not in r.stdout and "The signer changed" not in r.stdout and
          "\nsigner_build=" in rec1 and "\nchecker_build=" in rec1, r.stdout[-400:])
    polp = os.path.join(CC, "managed-settings.json")
    pol0 = json.load(open(polp))
    bad = json.loads(json.dumps(pol0))
    bad["env"]["MOADIX_SIGPUB"] = "0" * 32  # the state a failed install leaves: the signer cannot match the pin
    with open(polp, "w") as f:
        json.dump(bad, f)
    r3 = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", CC, KC], input="\n")
    pol3 = json.load(open(polp))
    check("advisor point 3: when the signer cannot read its key against the pin, the update replaces the key and "
          "pins the new one (decided by `pubkey`, not by comparing cdhashes)",
          r3.returncode == 0 and "Creating the ledger signing key" in r3.stdout and
          pol3["env"].get("MOADIX_SIGPUB") not in ("0" * 32, ""), "rc=%d %s" % (r3.returncode, r3.stdout[-400:]))
    inst = open(os.path.join(REPO, "managed", "install.sh")).read()
    check("advisor point 3: a really changed signer is announced before anything is installed, with the delete and "
          "secret-put steps for each moadix-stack and moadix-github-readonly item, and asks to continue",
          0 < inst.find("The signer changed in this version") < inst.find("3/6 Installing") and
          "secret-put $s $a" in inst and "delete-generic-password -s $s -a $a" in inst and
          "Continue with the install? [y/N]" in inst and 'SIGNER_REUSE == 1 ]] || put 0755' in inst, "")
    # xcrun's own complaint inside a sandbox (tests/rel0110, dryrun-standin); never seen in Terminal
    err = "\n".join(l for l in r.stderr.splitlines() if "couldn't create cache file" not in l).strip()
    last = [l for l in r.stdout.splitlines() if l.strip()][-1:] or [""]
    check("increment 6 (ruling 4): a successful update's LAST line is exactly 'MOADIX is updated.', and it "
          "prints nothing on stderr (no 'Permission denied' from the cleanup)",
          last == ["MOADIX is updated."] and "Permission denied" not in r.stderr and not err,
          "last line %r; stderr %r" % (last[0], err[-200:]))

    # 0.9.13 (A4 section 9): the install-record names the version and the checker's CDHash; the verified-versions
    # list is written only after the corpus passed, and the gate then records nothing on an unverified version
    with open(os.path.join(CC, "moadix", "install-record")) as f:
        rec = f.read()
    check("0.9.13: the install-record names the plugin version and the checker's CDHash",
          "\nversion=" in rec and "\nchecker_cdhash=" in rec and
          [l.split("=", 1)[1] for l in cd2.splitlines() if l.startswith("CDHash=")] ==
          [l.split("=", 1)[1] for l in rec.splitlines() if l.startswith("checker_cdhash=")], rec)


def versions(st):
    key = st["key"]
    vlist = os.path.join(CC, "moadix", "verified-versions.json")
    r = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", CC, KC],
           env=dict(os.environ, MOADIX_TEST_CORPUS="/usr/bin/false"))
    check("0.9.13: a corpus that fails stops the update before anything changes (no list written)",
          r.returncode != 0 and "the corpus did not pass" in r.stderr and not os.path.exists(vlist),
          "rc=%d %s" % (r.returncode, r.stderr[-300:]))
    r = sh(["bash", os.path.join(REPO, "managed", "install.sh"), "--dry-run", CC, KC],
           env=dict(os.environ, MOADIX_TEST_CORPUS="/usr/bin/true"))
    lst = open(vlist).read() if os.path.exists(vlist) else ""
    check("0.9.13: a corpus that passes adds this Claude Code version to the root-owned list",
          r.returncode == 0 and '"version"' in lst, "rc=%d %s / %s" % (r.returncode, r.stdout[-300:], lst[:300]))
    o = hook("prompt", {"prompt": "PARK %s" % totp(key), "cwd": PROD})
    check("0.9.13: with a list in place, a command from outside Claude Code (no version to tell) is not recorded",
          "NOT recorded" in o and "could not tell which Claude Code version" in o, o[:300])
    o = hook("prompt", {"prompt": "STATUS", "cwd": PROD})
    check("0.9.13: STATUS still answers and says the version is not verified", "INTEGRITY OK" in o and
          "NOT verified" in o, o[-300:])
    r = sh(["/usr/bin/python3", os.path.join(CC, "moadix", "gate", "doctor.py"), os.path.join(CC, "moadix")])
    check("0.9.13: the doctor prints one line per check (0.11: the ledger signer too) and a summary",
          r.stdout.count("\n") >= 7 and "doctor: 6 checks" in r.stdout and
          "OK   ledger signer: valid, key pinned" in r.stdout, r.stdout[-900:])


def uninstall(before):
    mid = kc_items()
    r = sh(["bash", os.path.join(REPO, "managed", "uninstall.sh"), "--dry-run", CC, KC])
    check("uninstall exits 0", r.returncode == 0,
          "\n".join(l for l in r.stdout.splitlines() if l.strip()) + "\nkeychain items while installed: %d" % len(mid))
    shutil.rmtree(os.path.dirname(PROD), ignore_errors=True)  # the product repo is user data; the uninstaller keeps it by design
    after = snapshot()
    check("after uninstall: stand-in root/ exactly as before", after["root"] == before["root"],
          "before %d entries, after %d entries: %s" % (len(before["root"]), len(after["root"]), sorted(after["root"]) or "empty"))
    check("after uninstall: keychain exactly as before (unrelated item kept, MOADIX items gone)", after["keychain"] == before["keychain"],
          "before %s\n after %s" % (before["keychain"], after["keychain"]))
    check("user keychain search list unchanged", after["search_list"] == before["search_list"], after["search_list"].strip())
    r = sh(["bash", os.path.join(REPO, "managed", "uninstall.sh"), "--dry-run", CC, KC])
    check("second uninstall is harmless (exits 0, changes nothing)", r.returncode == 0 and snapshot() == after,
          " / ".join(l for l in r.stdout.splitlines() if l and not l.startswith("==")))


if __name__ == "__main__":
    sys.exit(main())
