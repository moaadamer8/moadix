#!/usr/bin/python3
"""0.9.13 (Amendment 4 section 9, "Hard to adopt"): the MOADIX doctor.

    /usr/bin/python3 "/Library/Application Support/ClaudeCode/moadix/gate/doctor.py"     (managed/doctor.sh)

One line per check, OK or FAIL, then a summary line; exit 0 when every check is OK. STATUS shows the result in an
installed MOADIX (a home with an install-record).

  checker signature   the checker exists, `codesign --verify --strict` passes, and its CDHash is the one the
                      installer recorded (install-record checker_cdhash)
  Keychain items      `moadix-checker state`: the approval secret and the ledger key are there and match the pin
  managed settings    <cc-dir>/managed-settings.json exists, is root-owned and writable by no one else, pins the
                      checker (MOADIX_PIN) and runs this home's hooks
  plugin version      Claude Code's installed moadix@moadix (installed_plugins.json) is the version installed here
  Claude Code version the running (or, in Terminal, PATH's) Claude Code is in the verified list (gate/ccversion.py)
  0.9.18 (GF-13): the managed-settings check also needs Claude Code's auto-update off (env DISABLE_AUTOUPDATER=1),
  and on an unverified Claude Code the doctor offers to pin it back to the newest verified version (asked in a
  terminal; `--pin` without asking; gate/ccpin.py). That pin is the only change the doctor makes.
  stack Keychain item 0.9.17 (GF-10): for each product root given after the home, when it has `stack:`, the dotenvx
                      key's Keychain item is there; asked without -w, so its value is never read (STATUS shows the
                      same line for its own product)
"""
import json
import os
import re
import subprocess
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    __package__ = "gate"  # noqa: A001

from gate import ccversion  # noqa: E402

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
MOADIX_HOME = os.path.dirname(GATE_DIR)
PLUGIN_KEY = "moadix@moadix"
CODESIGN = "/usr/bin/codesign"


def install_record(home=None):
    rec = {}
    try:
        with open(os.path.join(home or MOADIX_HOME, "install-record")) as f:
            for ln in f:
                k, _s, v = ln.strip().partition("=")
                if k:
                    rec[k] = v
    except OSError:
        return None
    return rec


def _run(argv, timeout=15):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)


def check_checker(home, rec, run=_run):
    chk = os.path.join(home, "bin", "moadix-checker")
    if not os.path.isfile(chk):
        return False, "checker signature", "no checker at %s" % chk
    rc, out = run([CODESIGN, "--verify", "--strict", chk])
    if rc != 0:
        return False, "checker signature", "codesign --verify failed: %s" % out.strip()[:200]
    rc, out = run([CODESIGN, "-dvvv", chk])
    m = re.search(r"^CDHash=([0-9a-f]+)$", out, re.M)
    want = (rec or {}).get("checker_cdhash")
    if not m:
        return False, "checker signature", "no CDHash in codesign's answer"
    if want and m.group(1) != want:
        return False, "checker signature", "CDHash %s is not the installed one (%s)" % (m.group(1)[:16], want[:16])
    return True, "checker signature", "valid, CDHash %s%s" % (m.group(1)[:16], "" if want else
                                                             " (the install-record names none: re-run the installer)")


def check_keychain(home, run=_run):
    rc, out = run([os.path.join(home, "bin", "moadix-checker"), "state"])
    return (rc == 0), "Keychain items", (out.strip()[:200] or "no answer")


def check_policy(home, uid_of=None, env=None):
    env = os.environ if env is None else env
    path = os.path.join(os.path.dirname(home), "managed-settings.json")
    try:
        st = os.stat(path)
        with open(path) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        return False, "managed settings", "%s is missing or unreadable (%s)" % (path, type(e).__name__)
    owner = (uid_of or (lambda s: s.st_uid))(st)
    if owner != 0 or st.st_mode & 0o022:
        return False, "managed settings", "%s is not root-owned and closed to other writers (uid %s, mode %o)" % (
            path, owner, st.st_mode & 0o777)
    pin = ((doc.get("env") or {}) if isinstance(doc, dict) else {}).get("MOADIX_PIN")
    if not pin:
        return False, "managed settings", "%s sets no MOADIX_PIN" % path
    if env.get("MOADIX_PIN") and env["MOADIX_PIN"] != pin:
        return False, "managed settings", "this session's MOADIX_PIN is not the policy's"
    if str(((doc.get("env") or {}) if isinstance(doc, dict) else {}).get("DISABLE_AUTOUPDATER")) != "1":
        # 0.9.18 (GF-13): a background update leaves the gate on an unverified version, refusing every command
        return False, "managed settings", "%s leaves Claude Code's auto-update on (env DISABLE_AUTOUPDATER is not " \
                                          "\"1\"; re-run managed/install.sh)" % path
    hook = os.path.join(home, "gate", "hook.py")
    if hook not in json.dumps(doc.get("hooks") or {}).replace("\\/", "/"):
        return False, "managed settings", "%s does not run this home's hooks (%s)" % (path, hook)
    return True, "managed settings", "%s in place (root-owned, pin set, auto-update off, hooks %s)" % (path, hook)


def plugin_version(installed=None):
    """The installed moadix@moadix version (the managed-scope record, else the only one), or None."""
    from gate import secscan
    try:
        with open(installed or secscan.installed_plugins_file()) as f:
            doc = json.load(f)
        recs = [r for r in (doc.get("plugins") or {}).get(PLUGIN_KEY) or [] if isinstance(r, dict)]
    except (OSError, ValueError, AttributeError):
        return None
    pick = [r for r in recs if r.get("scope") == "managed"] or recs
    return str(pick[0].get("version")) if len(pick) == 1 and pick[0].get("version") else None


def check_plugin(rec, installed=None):
    want = (rec or {}).get("version")
    have = plugin_version(installed)
    if not want:
        return False, "plugin version", "the install-record names no version (re-run managed/install.sh)"
    if have != want:
        return False, "plugin version", "Claude Code has moadix %s installed, the gate is %s (/plugin marketplace " \
                                        "update moadix, then /reload-plugins)" % (have or "none", want)
    return True, "plugin version", "moadix %s, as installed" % want


def check_claude(version_how=None, path=None, terminal=False):
    vh = version_how or ccversion.running(terminal=terminal)
    vs = ccversion.verified(path)
    if vs is None:
        return False, "Claude Code version", "this home has no verified-versions list (re-run managed/install.sh)"
    why = ccversion.problem(vh, path)
    return (why is None), "Claude Code version", ("%s, verified" % vh[0]) if why is None else why


def check_signer(home, rec, run=_run):
    """0.11 (item 4): the ledger signer's code signature and its pinned key (no secret is printed)."""
    sg = os.path.join(home, "bin", "moadix-signer")
    if not os.path.isfile(sg):
        return False, "ledger signer", "no signer at %s (re-run managed/install.sh)" % sg
    rc, out = run([CODESIGN, "-dvvv", sg])
    m = re.search(r"^CDHash=([0-9a-f]+)$", out, re.M)
    if not m or m.group(1) != rec.get("signer_cdhash"):
        return False, "ledger signer", "CDHash %s is not the installed one" % (m.group(1)[:16] if m else "missing")
    rc, out = run([sg, "pubkey"])
    if rc != 0 or "BEGIN PUBLIC KEY" not in out:
        return False, "ledger signer", "the key does not match its pin: %s (lines are still recorded; they wait " \
            "for a countersignature)" % out.strip()[:120]
    return True, "ledger signer", "valid, key pinned"


def check_ledger_backup(root):
    """0.11 (item 4, operator addition 2): the product's last good ledger bundle, and FAILED or OVERDUE."""
    from gate import ledgerbackup
    text = ledgerbackup.status_line(root)
    return ("FAILED" not in text and "OVERDUE" not in text and "none yet" not in text), "ledger backup", text


def check_stack(root):
    """0.9.17 (GF-10): None for a product without `stack:`, else (ok, name, detail); never reads the item's value."""
    from gate import stack
    r = stack.keychain_line(root)
    return None if r is None else (r[0], "stack Keychain item", r[1])


def checks(home=None, terminal=False, **kw):
    home = home or MOADIX_HOME
    rec = install_record(home)
    out = [check_checker(home, rec, kw.get("run", _run)), check_keychain(home, kw.get("run", _run)),
           check_policy(home, kw.get("uid_of"), kw.get("env")), check_plugin(rec, kw.get("installed")),
           check_claude(kw.get("version_how"), kw.get("list_path"), terminal)]
    if (rec or {}).get("signer_cdhash"):  # 0.11: installs from 0.11 on have the signer
        out.append(check_signer(home, rec, kw.get("run", _run)))
    return out


def lines(results):
    out = ["%s %s: %s" % ("OK  " if ok else "FAIL", name, detail) for ok, name, detail in results]
    bad = sum(1 for ok, _n, _d in results if not ok)
    out.append("doctor: %d checks, %d OK, %d FAIL" % (len(results), len(results) - bad, bad))
    return out


def status_text(home=None):
    """STATUS: the doctor's result, in an installed MOADIX (a home with an install-record) only."""
    home = home or MOADIX_HOME
    if install_record(home) is None:
        return ""
    try:
        res = checks(home)
    except Exception as e:  # STATUS always answers
        return " Doctor: could not run (%s)." % type(e).__name__
    bad = [r for r in res if not r[0]]
    if not bad:
        return " Doctor: %d checks OK." % len(res)
    return " Doctor: %d of %d checks FAIL: %s (managed/doctor.sh in Terminal shows each)." % (
        len(bad), len(res), "; ".join("%s: %s" % (n, d) for _ok, n, d in bad))


def offer_pin(results, list_path=None, ask=input, install=None, yes=False, tty=None):
    """0.9.18 (GF-13): on an unverified Claude Code, offer to pin back to the newest verified version.

    Asks on a terminal (yes pins), pins without asking with --pin (yes=True), and otherwise only says how. Returns
    the lines to print; [] when the Claude Code check passed or no version was ever verified."""
    from gate import ccpin
    if all(ok for ok, name, _d in results if name == "Claude Code version"):
        return []
    nw = ccversion.newest(list_path)
    if not nw:
        return []
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if tty is None else tty
    cmd = ccpin.plan(ccpin.method(ccpin.find_claude()), nw)[0]
    later = "Pin later with: managed/doctor.sh --pin (installs Claude Code %s: %s)" % (
        nw, ccpin.show(cmd) if cmd else "see " + ccpin.DOC)
    if not yes:
        if not tty:
            return [later]
        try:
            a = ask("Claude Code is not a verified version. Pin it back to %s, the newest verified version? [y/N] "
                    % nw)
        except EOFError:
            a = ""
        if str(a).strip().lower() not in ("y", "yes"):
            return ["Nothing changed. " + later]
    ok, _after, msg = (install or ccpin.install)(nw)
    if ok:
        return ["OK   pinned: %s. Operator commands are recorded again; open a new Claude Code session." % msg]
    return ["FAIL pin: %s" % msg]


def main(argv):
    yes = "--pin" in argv
    argv = [a for a in argv if a != "--pin"]
    home = argv[0] if argv else MOADIX_HOME
    res = checks(home, terminal=True)
    for root in argv[1:]:  # 0.9.17: doctor.py <home> <product root>... adds each product's stack Keychain item
        r = check_stack(os.path.realpath(root))
        if r:
            res.append(r)
        res.append(check_ledger_backup(os.path.realpath(root)))  # 0.11 (item 4)
    out = lines(res)
    print("\n".join(out))
    extra = offer_pin(res, os.path.join(home, "verified-versions.json"), yes=yes)
    if extra:
        print("\n".join(extra))
        if extra[-1].startswith("OK   pinned"):  # the pin fixed the only failing check
            return 0 if sum(1 for r in res if not r[0]) == 1 else 1
    return 0 if out[-1].endswith(" 0 FAIL") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
