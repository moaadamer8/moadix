#!/usr/bin/python3
"""0.9.18 (GF-13): pin Claude Code to one version, or update it deliberately.

Claude Code updates itself in the background. Each update left the gate on a version its corpus had not passed on,
refusing every recorded command until a 75-minute managed/install.sh run. Since 0.9.18 the managed policy turns the
background update off (env DISABLE_AUTOUPDATER=1), and Claude Code changes version only through this module:

    ccpin.py newest <verified-versions.json>        the newest verified version (exit 1 when there is none)
    ccpin.py plan <version|latest|stable>           the command that would install it (changes nothing)
    ccpin.py install <version|latest|stable> [--installer <stand-in>]
                                                    install it, then ask the new `claude --version`; the last line
                                                    is claude-code=<version>; exit 0 when a version target landed
                                                    exactly, or any version landed for latest/stable

managed/install.sh uses it for --pin-claude and --update-claude; gate/doctor.py (managed/doctor.sh) offers to pin
back. The commands are the ones Claude Code's documentation gives (https://code.claude.com/docs/en/setup):
  native  "Install a specific version": curl -fsSL https://claude.ai/install.sh | bash -s <version|latest|stable>
  npm     npm install -g @anthropic-ai/claude-code@<version|latest>  (never sudo)
Homebrew's casks track a channel's current release, so a Homebrew install cannot be pinned here. DISABLE_AUTOUPDATER
"only stops the background check; claude update and claude install still work", which is what keeps this possible;
DISABLE_UPDATES would block it, so the policy does not set that.

--installer (tests and the installer's dry run only) replaces the command with `<stand-in> <target>`.
"""
import json
import os
import re
import shlex
import subprocess
import sys

DOC = "https://code.claude.com/docs/en/setup"
INSTALLER = "https://claude.ai/install.sh"
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
CHANNELS = ("latest", "stable")


def vkey(v):
    return tuple(int(x) for x in v.split("."))


def newest(path):
    """The highest verified version by number (2.1.341 over 2.1.99), or None."""
    try:
        with open(path) as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return None
    vs = doc.get("versions") if isinstance(doc, dict) else None
    names = [str(v.get("version")) for v in vs or [] if isinstance(v, dict) and VERSION.match(str(v.get("version")))]
    return max(names, key=vkey) if names else None


def find_claude(path_env=None):
    for d in (os.environ.get("PATH", "") if path_env is None else path_env).split(os.pathsep):
        c = os.path.join(d, "claude")
        if d and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def method(path):
    """How this Claude Code was installed, from where its binary really is: native, npm, brew or unknown."""
    real = os.path.realpath(path) if path else ""
    parts = real.split(os.sep)
    if len(parts) >= 3 and parts[-3] == "claude" and parts[-2] == "versions" and VERSION.match(parts[-1]):
        return "native"
    if "/node_modules/@anthropic-ai/claude-code/" in real:
        return "npm"
    if "/Caskroom/" in real or "/Cellar/" in real:
        return "brew"
    return "unknown"


def plan(meth, target):
    """(argv, None), or (None, why) when this install cannot be pinned to target here."""
    if not (VERSION.match(target or "") or target in CHANNELS):
        return None, "%r is not a version (x.y.z), latest or stable" % (target,)
    if meth == "native":
        return ["/bin/bash", "-c", "set -o pipefail; curl -fsSL %s | bash -s \"$1\"" % INSTALLER, "bash -s",
                target], None
    if meth == "npm":
        if target == "stable":
            return None, "npm has no stable tag; give a version"
        return ["npm", "install", "-g", "@anthropic-ai/claude-code@%s" % target], None
    if meth == "brew":
        return None, ("this Claude Code is a Homebrew cask, which installs only its channel's current release, so it "
                      "cannot be pinned to one version. Use the native install instead (brew uninstall --cask "
                      "claude-code, then curl -fsSL %s | bash -s <version>; %s)" % (INSTALLER, DOC))
    return None, ("MOADIX cannot tell how this Claude Code was installed, so it will not change it. Install the "
                  "version yourself as %s describes (\"Install a specific version\")" % DOC)


def show(argv):
    if argv and argv[:2] == ["/bin/bash", "-c"]:
        return "curl -fsSL %s | bash -s %s" % (INSTALLER, argv[-1])
    return " ".join(shlex.quote(a) for a in argv)


def ask_version(claude):
    try:
        p = subprocess.run([claude, "--version"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"^\s*(\d+\.\d+\.\d+)\b", p.stdout or "")
    return m.group(1) if p.returncode == 0 and m else None


def install(target, claude=None, installer=None, run=None):
    """(ok, version after, message). Runs the documented command (or the stand-in), then asks claude --version."""
    claude = claude or find_claude()
    if installer:
        argv, why = (shlex.split(installer) + [target], None) if (VERSION.match(target) or target in CHANNELS) \
            else (None, "%r is not a version (x.y.z), latest or stable" % (target,))
    else:
        argv, why = plan(method(claude), target)
    before = ask_version(claude) if claude else None
    if argv is None:
        return False, before, why
    try:
        p = (run or subprocess.run)(argv, text=True, stdin=subprocess.DEVNULL, timeout=900)
        rc = p.returncode
    except (OSError, subprocess.SubprocessError) as e:
        return False, before, "%s failed to run (%s)" % (show(argv), e)
    claude = claude or find_claude()
    after = ask_version(claude) if claude else None
    if rc != 0:
        return False, after, "%s exited %s; Claude Code is now %s" % (show(argv), rc, after or "unknown")
    if VERSION.match(target) and after != target:
        return False, after, "%s left Claude Code %s, not %s" % (show(argv), after or "unknown", target)
    if after is None:
        return False, after, "%s ran, but claude --version does not answer" % show(argv)
    return True, after, "Claude Code is now %s (%s)" % (after, show(argv))


def main(argv):
    if len(argv) == 2 and argv[0] == "newest":
        v = newest(argv[1])
        if v:
            print(v)
        return 0 if v else 1
    if len(argv) == 2 and argv[0] == "plan":
        cmd, why = plan(method(find_claude()), argv[1])
        print(show(cmd) if cmd else why)
        return 0 if cmd else 1
    if len(argv) in (2, 4) and argv[0] == "install" and (len(argv) == 2 or argv[2] == "--installer"):
        ok, after, msg = install(argv[1], installer=argv[3] if len(argv) == 4 else None)
        print(msg)
        print("claude-code=%s" % (after or "unknown"))
        return 0 if ok else 1
    sys.stderr.write("usage: ccpin.py newest <list> | plan <version|latest|stable> | "
                     "install <version|latest|stable> [--installer <stand-in>]\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
