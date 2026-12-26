"""Fixtures for the increment-2 suite. Everything lives under one base directory
in $TMPDIR; nothing here touches a real product, keychain or container engine.

  base/home/gate/            a copy of this repo's gate/ (+ _testguard.py)
  base/home/bin/moadix-checker   tests/lib/stub_checker.py (+ bin/stub/ secrets)
  base/shim-bin/docker, podman   tests/lib/docker_shim.py
  base/<products>            throwaway git repos

The phone: codes come from the stub's TOTP secret at the test clock. Each
fresh() moves the shared clock offset forward one 30 s step, so every code is
new without sleeping.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
LIB = os.path.join(REPO, "tests", "lib")
PY = "/usr/bin/python3"
GIT = "/usr/bin/git"
FIXDOCS = os.path.join(REPO, "tests", "fixtures", "product")


def sh(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


class Env(object):
    def __init__(self, tag="g2"):
        root = os.environ.get("TMPDIR") or "/tmp"
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="moadix-%s-" % tag, dir=root))
        self.home = os.path.join(self.base, "home")
        self.shim = os.path.join(self.base, "shim-bin")
        self.offset = 0
        self.secret = None
        self.preflight = False  # 0.9.5: the gate's preflight (gate/preflight.py) is off unless a suite turns it on

    # ------------------------------------------------------------ setup
    def checker_pin(self):
        """The stand-in for the checker's cdhash in the fixture's policy (the stub signer compares its sha1)."""
        with open(os.path.join(self.home, "bin", "moadix-checker"), "rb") as f:
            return hashlib.sha1(f.read()).hexdigest()

    def policy_env(self, **kv):
        """Set (or, with None, remove) env keys in the fixture's managed-settings stand-in."""
        p = os.path.join(self.base, "managed-settings.json")
        with open(p) as f:
            d = json.load(f)
        env = d.setdefault("env", {})
        for k, v in kv.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
        with open(p, "w") as f:
            json.dump(d, f)

    def build(self, src=None):
        """src: another tree to take gate/ from (0.10.1: the upgrade suite builds a released gate from its tag, so
        its ledgers can be replayed by this one); default this repository."""
        shutil.copytree(os.path.join(src or REPO, "gate"), os.path.join(self.home, "gate"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(LIB, "_testguard.py"), os.path.join(self.home, "gate", "_testguard.py"))
        os.makedirs(os.path.join(self.home, "bin", "stub"))
        chk = os.path.join(self.home, "bin", "moadix-checker")
        shutil.copy(os.path.join(LIB, "stub_checker.py"), chk)
        os.chmod(chk, 0o755)
        # 0.11 (item 4): the signer's double, beside the checker's, with its key made now (as install.sh does)
        # (0.11 review, point 1: its checker is the fixed one in this fixture, written in as the real one's is
        # compiled in; the stand-in policy pins the signer's key and the checker, as install.sh's render does)
        sgn = os.path.join(self.home, "bin", "moadix-signer")
        with open(os.path.join(LIB, "stub_signer.py")) as f:
            src = f.read().replace("CHECKER_BASE = None ", "CHECKER_BASE = %r " % self.base, 1)
        with open(sgn, "w") as f:
            f.write(src)
        os.chmod(sgn, 0o755)
        pin = sh([sgn, "init"]).stdout.split("\n")[0].partition("OK pin=")[2].strip()
        # 0.11 (F8): the managed policy's stand-in, with only the template's sandbox block (the hook reads
        # sandbox.excludedCommands from it; no plugin key, so plugin drift is unchanged)
        tpl = json.load(open(os.path.join(REPO, "managed", "managed-settings.json")))
        with open(os.path.join(os.path.dirname(self.home), "managed-settings.json"), "w") as f:
            json.dump({"sandbox": {"excludedCommands": tpl["sandbox"]["excludedCommands"]},
                       "env": {"MOADIX_SIGPUB": pin, "MOADIX_CHECKER_CDHASH": self.checker_pin()}}, f)
        self.secret = base64.b32encode(os.urandom(20)).decode().rstrip("=")
        with open(os.path.join(self.home, "bin", "stub", "secrets.json"), "w") as f:
            json.dump({"totp": self.secret, "key": os.urandom(32).hex()}, f)
        os.makedirs(self.shim)
        for name in ("docker", "podman"):
            p = os.path.join(self.shim, name)
            shutil.copy(os.path.join(LIB, "docker_shim.py"), p)
            os.chmod(p, 0o755)
        with open(os.path.join(self.home, "gate", "config", "trusted-bin.yaml"), "w") as f:
            f.write("# test fixture: the docker shim only\ndirs:\n  - %s\n" % self.shim)
        # increment 7d: the confined runner talks to the engine double in fixture gate copies (never a real
        # engine). The images are cleared in the repository's confinement.yaml (ruling 1 on increment 7d).
        dbl = os.path.join(self.shim, "engine-double")
        shutil.copy(os.path.join(LIB, "engine_double.py"), dbl)
        os.chmod(dbl, 0o755)
        self.engine = dbl
        # 0.8.4: the gate reads the installed claude-security version from Claude Code's installed_plugins.json
        # (a fixture gate copy reads base/plugins/); by default the tested one, as the managed policy installs it
        self.installed_plugins({"version": "0.12.0", "gitCommitSha": "3de591b90821c4739a5ce0971986ecd1ca0347a6"})
        return self

    def installed_plugins(self, *records, key="claude-security@moadix"):
        """Write the fixture's installed_plugins.json: these records (scope managed unless given) under key."""
        d = os.path.join(self.base, "plugins")
        os.makedirs(d, exist_ok=True)
        recs = [dict({"scope": "managed", "installPath": "/x/%s" % r.get("version")}, **r) for r in records]
        with open(os.path.join(d, "installed_plugins.json"), "w") as f:
            json.dump({"version": 2, "plugins": {key: recs} if recs else {}}, f)

    def remove(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def env(self, **extra):
        e = dict(os.environ, MOADIX_GUARD_ROOT=self.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=self.shim,
                 MOADIX_TEST_CLOCK_OFFSET=str(self.offset), MOADIX_TEST_ENGINE=os.path.join(self.shim, "engine-double"),
                 MOADIX_DOUBLE_DIR=os.path.join(self.base, "engine-double"))
        e.pop("MOADIX_FIXTURE_NO_PREFLIGHT", None)
        if not self.preflight:
            e["MOADIX_FIXTURE_NO_PREFLIGHT"] = "1"
        e.update(extra)
        return e

    # ------------------------------------------------------------ the phone
    def code_at(self, step):
        k = base64.b32decode(self.secret + "=" * (-len(self.secret) % 8))
        h = hmac.new(k, struct.pack(">Q", step), hashlib.sha1).digest()
        o = h[19] & 15
        return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

    def fresh(self):
        self.offset += 30
        return self.code_at((int(time.time()) + self.offset) // 30)

    def checker(self, *args):
        return sh([os.path.join(self.home, "bin", "moadix-checker")] + list(args), env=self.env())

    # ------------------------------------------------------------ hooks
    def hook(self, mode, payload, timeout=120):
        t0 = time.time()
        r = sh([PY, "-I", os.path.join(self.home, "gate", "hook.py"), mode], input=json.dumps(payload),
               env=self.env(), timeout=timeout)
        self.last_duration = time.time() - t0
        try:
            out = json.loads(r.stdout) if r.stdout.strip() else {}
        except ValueError:
            out = {"_raw": r.stdout}
        return r.returncode, out, r.stderr

    # 0.10 (item 6, D5): a coded REOPEN needs the free preview of the same phase first. The fixture sends it, as the
    # operator would; a suite that tests the refusal sets reopen_preview = False.
    reopen_preview = True

    def prompt(self, cwd, text):
        m = re.match(r"^\s*REOPEN (\S+) .*\b\d{6}\s*$", text or "", re.S)
        if m and self.reopen_preview:
            self.hook("prompt", {"hook_event_name": "UserPromptSubmit", "session_id": "g2", "cwd": cwd,
                                 "prompt": "REOPEN %s" % m.group(1)})
        rc, out, err = self.hook("prompt", {"hook_event_name": "UserPromptSubmit", "session_id": "g2", "cwd": cwd,
                                            "prompt": text})
        ctx = (out.get("hookSpecificOutput") or {}).get("additionalContext", "")
        if rc != 0 or err.strip():
            ctx += " [rc=%d stderr=%s]" % (rc, err.strip()[-300:])
        return ctx

    def pretool(self, cwd, tool, tool_input):
        rc, out, err = self.hook("pretool", {"hook_event_name": "PreToolUse", "session_id": "g2", "cwd": cwd,
                                             "tool_name": tool, "tool_input": tool_input})
        hs = out.get("hookSpecificOutput") or {}
        return hs.get("permissionDecision", "none"), hs.get("permissionDecisionReason", "")

    # ------------------------------------------------------------ products
    def repo(self, name, docs=("00-brd.md",), commit=True):
        path = os.path.join(self.base, name)
        os.makedirs(os.path.join(path, "sdlc"))
        sh([GIT, "init", "-q", path])
        for d in docs:
            shutil.copy(os.path.join(FIXDOCS, "sdlc", d), os.path.join(path, "sdlc", d))
        with open(os.path.join(path, "README.md"), "w") as f:
            f.write("fixture %s\n" % name)
        if commit:
            self.commit(path, "fixture")
        return path

    def commit(self, path, msg="change"):
        sh([GIT, "-C", path, "add", "-A"])
        return sh([GIT, "-C", path, "-c", "user.email=fixture@example.invalid", "-c", "user.name=fixture",
                   "commit", "-qm", msg, "--allow-empty"])

    def init(self, path, pid):
        return self.prompt(path, "INIT %s %s" % (pid, self.fresh()))

    def stop(self, cwd):
        """The Stop hook (the agent's turn ends): the gate starts the current phase's validators."""
        rc, out, err = self.hook("stop", {"hook_event_name": "Stop", "session_id": "g2", "cwd": cwd})
        return rc, out, err

    def review_until_fresh(self, path, label, tries=60, contract=True):
        """Increment 3 (ruling 2): the agent's turn ends (Stop hook), the gate runs the
        validators, and the read-only REVIEW is polled until it shows a result. Increment 7: the
        phase first gets its contract files and clean gap-critic evidence (tests/lib/contract_fixture)."""
        if contract:
            import contract_fixture
            contract_fixture.ready(self, path, label)
        self.stop(path)
        ctx = ""
        for _ in range(tries):
            ctx = self.prompt(path, "REVIEW %s" % label)
            if "still running" not in ctx and "have no current result" not in ctx:
                return ctx
            time.sleep(0.25)
        return ctx

    def ledger(self, path):
        p = os.path.join(path, ".sdlc", "ledger.jsonl")
        return [json.loads(l) for l in open(p).read().splitlines() if l.strip()] if os.path.exists(p) else []

    def payload(self, path, seq):
        line = self.ledger(path)[seq - 1]
        body = json.loads(line["body"])
        return body, json.loads(base64.b64decode(body["payload_b64"]).decode())

    def write(self, path, rel, text):
        full = os.path.join(path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        return full

    def set_counts(self, counts, fail_stop=False):
        with open(os.path.join(self.shim, "counts.json"), "w") as f:
            json.dump(counts, f)
        fs = os.path.join(self.shim, "fail-stop")
        if fail_stop:
            open(fs, "w").close()
        elif os.path.exists(fs):
            os.unlink(fs)

    def shim_calls(self):
        p = os.path.join(self.shim, "calls.log")
        return [json.loads(l) for l in open(p).read().splitlines()] if os.path.exists(p) else []

    def violations(self):
        p = os.path.join(self.base, "guard-violations.log")
        return [json.loads(l) for l in open(p).read().splitlines() if l.strip()] if os.path.exists(p) else []

    def clear_violations(self, predicate):
        p = os.path.join(self.base, "guard-violations.log")
        keep = [v for v in self.violations() if not predicate(v)]
        with open(p, "w") as f:
            f.write("".join(json.dumps(v) + "\n" for v in keep))


def executable(path):
    st = os.stat(path)
    os.chmod(path, st.st_mode | stat.S_IXUSR)
