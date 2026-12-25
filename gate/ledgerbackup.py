#!/usr/bin/env python3
"""Backups of the ledger off this Mac (docs/DESIGN-0.11-safety.md item 4; decision D7; operator additions 1 and 2).

After every recorded line and every journal append, the gate writes a bundle of the product's gate state:

    <dir>/<product>-seq<head>-<UTC time>.tar.gz

holding .sdlc/ without cache/ and evidence/ (the ledger and its segments, the countersignatures and public keys, the
journals, product.yaml, config/, the inbox, the critic registers, the metrics) and MANIFEST.json (each file's sha256,
the head seq and hash, the MOADIX version). No Keychain value, TOTP secret or stack key is ever in .sdlc/, so none is
in a bundle.

- The folder is `ledger_backup_dir` in the operator's overlay ~/.config/moadix/settings.yaml (the agent can neither
  read nor write it), by default iCloud Drive's MOADIX/ledger-backups.
- Bundles are versioned: each is a new file created with O_EXCL; an existing name is never opened for writing.
  Rotation deletes only old files: it keeps the newest 50 and the newest of each day for 90 days.
- A failed or overdue backup never blocks recording a line. The result goes to .sdlc/cache/ledger-backup.json, and
  STATUS and the doctor show the last good bundle, and FAILED or OVERDUE.

    python3 gate/ledgerbackup.py --probe     write, read back and delete a file in the folder (INSTALL, doctor)
"""
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    __package__ = "gate"  # noqa: A001

from gate import state  # noqa: E402

DEFAULT_DIR = "~/Library/Mobile Documents/com~apple~CloudDocs/MOADIX/ledger-backups"
EXCLUDE = ("cache", "evidence")
KEEP_LAST = 50
KEEP_DAYS = 90
OVERDUE_S = 3600
NAME = re.compile(r"^(?P<product>[A-Za-z0-9_.-]+)-seq(?P<seq>\d+)-(?P<ts>\d{8}T\d{6}Z)(?:-(?P<n>\d+))?\.tar\.gz$")


def _fixture():
    """A test fixture: the gate copy carries the test guard, or the test process imported it (an in-process unit
    test of the repository's gate). Either way the operator's own settings and iCloud Drive are never touched."""
    from . import stack
    return stack.FIXTURE or "_testguard" in sys.modules


def _opstate():
    """The operator-state directory; in any fixture the fixture's own, never ~/.config/moadix."""
    from . import livestacks
    if _fixture():
        return os.environ.get("MOADIX_FIXTURE_OPSTATE") or os.path.join(
            os.environ.get("MOADIX_GUARD_ROOT") or "/nonexistent-fixture-base", "opstate")
    return livestacks.opstate_dir()


def settings():
    from .v1 import hlib
    p = os.path.join(_opstate(), "settings.yaml")
    try:
        return hlib.load_yaml(p) or {}
    except Exception:  # noqa: BLE001 - no overlay: the defaults
        return {}


def backup_dir():
    d = settings().get("ledger_backup_dir")
    if d:
        return os.path.expanduser(str(d))
    if _fixture():  # a fixture never writes to the operator's iCloud Drive
        return os.path.join(_opstate(), "ledger-backups")
    return os.path.expanduser(DEFAULT_DIR)


def status_path(root):
    return os.path.join(root, state.SDLC, "cache", "ledger-backup.json")


def _files(root):
    base = os.path.join(root, state.SDLC)
    out = []
    for dp, dns, fns in os.walk(base):
        rel = os.path.relpath(dp, base)
        if rel.split(os.sep)[0] in EXCLUDE:
            dns[:] = []
            continue
        dns.sort()
        for fn in sorted(fns):
            if fn.endswith(".tmp") or fn.endswith(".lock"):
                continue
            fp = os.path.join(dp, fn)
            if os.path.isfile(fp) and not os.path.islink(fp):
                out.append(os.path.relpath(fp, base))
    return out


def _version():
    with contextlib.suppress(OSError, ValueError):
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), ".claude-plugin", "plugin.json")
        with open(p) as f:
            return str(json.load(f).get("version") or "unknown")
    return "unknown"


def write(root):
    """(path or None, error or None). Never raises."""
    try:
        prod = state.load_product(root)["product"]
        lines = state.read_ledger(root)
        head = lines[-1] if lines else {}
        seq = len(lines)
        files = _files(root)
        man = {"product": prod, "head_seq": seq, "head_hash": head.get("hash"), "version": _version(),
               "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": {}}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for rel in files:
                with open(os.path.join(root, state.SDLC, rel), "rb") as f:
                    data = f.read()
                man["files"][rel] = hashlib.sha256(data).hexdigest()
                ti = tarfile.TarInfo("sdlc/" + rel)
                ti.size, ti.mtime, ti.mode = len(data), int(time.time()), 0o600
                tar.addfile(ti, io.BytesIO(data))
            mb = json.dumps(man, indent=1, sort_keys=True).encode()
            ti = tarfile.TarInfo("MANIFEST.json")
            ti.size, ti.mtime, ti.mode = len(mb), int(time.time()), 0o600
            tar.addfile(ti, io.BytesIO(mb))
        d = backup_dir()
        os.makedirs(d, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        path = None
        for n in range(0, 100):
            name = "%s-seq%d-%s%s.tar.gz" % (prod, seq, stamp, "" if n == 0 else "-%d" % n)
            cand = os.path.join(d, name)
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue
            with os.fdopen(fd, "wb") as f:
                f.write(buf.getvalue())
                f.flush()
                os.fsync(f.fileno())
            path = cand
            break
        if path is None:
            raise OSError("no free bundle name in %s" % d)
        rotate(d, prod)
        _status(root, {"last_good": {"time": man["written"], "seq": seq, "file": os.path.basename(path)},
                       "failed_since": None, "error": None})
        return path, None
    except Exception as e:  # noqa: BLE001 - recording never depends on the backup
        err = "%s: %s" % (type(e).__name__, e)
        with contextlib.suppress(Exception):
            old = read_status(root)
            _status(root, {"last_good": old.get("last_good") or _newest(root), "error": err,
                           "failed_since": old.get("failed_since") or time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                     time.gmtime())})
        return None, err


def _newest(root):
    """The newest bundle of the product in the folder, as a last_good record (the status file is in cache/, which
    a restore does not carry), or None."""
    with contextlib.suppress(Exception):
        b = max(bundles(backup_dir(), state.load_product(root)["product"]), key=lambda x: (x[0], x[1], x[2]))
        t = datetime.datetime.strptime(b[1], "%Y%m%dT%H%M%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"time": t, "seq": b[0], "file": b[3]}
    return None


def _status(root, doc):
    p = status_path(root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w") as f:
        json.dump(doc, f, sort_keys=True)
    os.replace(p + ".tmp", p)


def read_status(root):
    try:
        with open(status_path(root)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def bundles(d, prod):
    """[(seq, ts, n, name)] of the product's bundles in folder d, oldest first."""
    out = []
    with contextlib.suppress(OSError):
        for n in os.listdir(d):
            m = NAME.match(n)
            if m and m.group("product") == prod:
                out.append((int(m.group("seq")), m.group("ts"), int(m.group("n") or 0), n))
    return sorted(out)


def rotate(d, prod, now=None):
    """Delete the product's old bundles: keep the newest KEEP_LAST and the newest of each day for KEEP_DAYS days."""
    allb = sorted(bundles(d, prod), key=lambda x: (x[1], x[2]))
    keep = {b[3] for b in allb[-KEEP_LAST:]}
    today = (now or datetime.datetime.utcnow()).date()
    by_day = {}
    for b in allb:
        day = datetime.datetime.strptime(b[1], "%Y%m%dT%H%M%SZ").date()
        if (today - day).days <= KEEP_DAYS:
            by_day[day] = b[3]
    keep |= set(by_day.values())
    for b in allb:
        if b[3] not in keep:
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(d, b[3]))


def status_line(root):
    s = read_status(root)
    lg = s.get("last_good") or {}
    text = "ledger backup: last good %s (seq %s)" % (lg.get("time"), lg.get("seq")) if lg else \
        "ledger backup: none yet"
    if s.get("error"):
        text += "; FAILED since %s: %s" % (s.get("failed_since"), s["error"])
    else:
        lines = state.read_ledger(root)
        head_ts = None
        with contextlib.suppress(Exception):
            head_ts = json.loads(lines[-1]["body"]).get("ts") if lines else None
        try:
            gap = (datetime.datetime.strptime(head_ts, "%Y-%m-%dT%H:%M:%SZ") -
                   datetime.datetime.strptime(lg.get("time"), "%Y-%m-%dT%H:%M:%SZ")).total_seconds()
        except (TypeError, ValueError):
            gap = 0
        if lines and (not lg or (lg.get("seq") or 0) < len(lines) and gap > OVERDUE_S):
            text += "; OVERDUE: the head line (seq %d) is not in a bundle" % len(lines)
    return text + " (%s)" % backup_dir()


def probe():
    """(ok, text): a real write and read-back in the folder, through this code (macOS privacy controls)."""
    d = backup_dir()
    p = os.path.join(d, ".moadix-probe-%d" % os.getpid())
    try:
        os.makedirs(d, exist_ok=True)
        data = os.urandom(32)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        with open(p, "rb") as f:
            back = f.read()
        os.unlink(p)
        if back != data:
            return False, "probe: read back different bytes in %s" % d
        return True, "probe: wrote, read back and deleted a file in %s" % d
    except OSError as e:
        with contextlib.suppress(OSError):
            os.unlink(p)
        return False, ("probe: cannot write in %s (%s). If this is iCloud Drive, give the terminal app Files and "
                       "Folders access (System Settings > Privacy & Security > Files and Folders), or set "
                       "ledger_backup_dir in ~/.config/moadix/settings.yaml" % (d, e))


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        ok, text = probe()
        print(text)
        sys.exit(0 if ok else 1)
    if sys.argv[1:] == ["--dir"]:  # install.sh: the folder the policy's denyWrite names
        print(backup_dir())
        sys.exit(0)
    print("usage: ledgerbackup.py --probe | --dir")
    sys.exit(2)
