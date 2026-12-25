#!/usr/bin/python3
"""Restore a product's gate state from a ledger backup bundle (docs/DESIGN-0.11-safety.md item 4). Run by the
operator in Terminal, never by the agent:

    /usr/bin/python3 managed/ledger_restore.py <bundle.tar.gz> <product root> [--older-ok] [--check-only]

1. It checks the bundle: every file against MANIFEST.json, each ledger segment's hash chain, and every line's
   countersignature with the public keys in the bundle (/usr/bin/openssl; no secret needed).
2. It prints the key's fingerprint, to compare with the one saved at install.
3. Stale bundles: it prints the bundle's last line (seq, date, action) and the newest bundle of the product in the
   same folder, warns that later lines would be lost, and stops without --older-ok when a newer bundle exists.
4. Same Mac (the Keychain anchor equals the bundle's head and the HMACs verify): it writes .sdlc/ back; no code.
   The anchor ahead of the bundle: refused, naming how many lines are missing.
5. New Mac (no anchor for the product): the restored ledger becomes a closed segment, verified by public key; the
   operator then sends `RESTORE-LEDGER <fingerprint> <code>` in chat. Journal entries no operator line had
   countersigned are not restored.

It never overwrites an existing .sdlc/ledger.jsonl. --home <MOADIX_HOME> names the installed MOADIX home (default
/Library/Application Support/ClaudeCode/moadix), where the checker is.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile

REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, REPO)

from gate import ledgersig  # noqa: E402

DEFAULT_HOME = "/Library/Application Support/ClaudeCode/moadix"
NAME = re.compile(r"^(?P<product>[A-Za-z0-9_.-]+)-seq(?P<seq>\d+)-(?P<ts>\d{8}T\d{6}Z)(?:-(?P<n>\d+))?\.tar\.gz$")


def fail(msg, rc=2):
    print("REFUSED: " + msg)
    sys.exit(rc)


def read_bundle(path):
    files = {}
    with tarfile.open(path, "r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile() or m.name.startswith("/") or ".." in m.name.split("/"):
                fail("the bundle holds an unsafe member %r" % m.name)
            files[m.name] = tar.extractfile(m).read()
    if "MANIFEST.json" not in files:
        fail("the bundle has no MANIFEST.json")
    man = json.loads(files.pop("MANIFEST.json"))
    have = {k[len("sdlc/"):]: v for k, v in files.items() if k.startswith("sdlc/")}
    if set(have) != set(man.get("files") or {}) or len(have) != len(files):
        fail("the bundle's files differ from its manifest")
    for rel, data in have.items():
        if hashlib.sha256(data).hexdigest() != man["files"][rel]:
            fail("%s does not match its sha256 in the manifest" % rel)
    return man, have


def lines_of(data):
    return [json.loads(x) for x in data.decode().splitlines() if x.strip()]


def sigs_of(data):
    out = {}
    for x in (data or b"").decode().splitlines():
        if x.strip():
            o = json.loads(x)
            out[o["seq"]] = o
    return out


def check_chain(name, lines, product):
    prev = "GENESIS"
    for i, ln in enumerate(lines, 1):
        if hashlib.sha256(ln["body"].encode()).hexdigest() != ln["hash"]:
            fail("%s line %d: the hash does not match the body (edited)" % (name, i))
        b = json.loads(ln["body"])
        if b.get("seq") != i or b.get("prev") != prev or b.get("product") != product:
            fail("%s line %d: the chain is broken (a line dropped, moved or from another product)" % (name, i))
        prev = ln["hash"]
    return prev


def checker(home, args, stdin=None):
    p = subprocess.run([os.path.join(home, "bin", "moadix-checker")] + args, input=stdin, capture_output=True,
                       text=True)
    return p.returncode, p.stdout.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("root")
    ap.add_argument("--older-ok", action="store_true")
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--home", default=DEFAULT_HOME)
    a = ap.parse_args()
    man, files = read_bundle(a.bundle)
    product = man["product"]
    pems = {rel[len("keys/"):-4]: data.decode() for rel, data in files.items()
            if rel.startswith("keys/") and rel.endswith(".pem")}
    pems = {k: v for k, v in pems.items() if ledgersig.kid_of(v) == k}
    segs = sorted(int(m.group(1)) for m in (re.match(r"^ledger-(\d+)\.jsonl$", r) for r in files) if m)
    for n in segs:
        seg = lines_of(files["ledger-%d.jsonl" % n])
        check_chain("segment %d" % n, seg, product)
        sg = sigs_of(files.get("ledger-%d.sig.jsonl" % n))
        bad = ledgersig.verify_items([(i, ln["hash"], sg.get(i)) for i, ln in enumerate(seg, 1)], pems)
        if bad:
            fail("segment %d line %d: %s" % (n, bad[0][0], bad[0][1]))
    lines = lines_of(files.get("ledger.jsonl", b""))
    head = check_chain("the ledger", lines, product)
    if man.get("head_seq") != len(lines) or (lines and man.get("head_hash") != head):
        fail("the manifest's head does not match the ledger in the bundle")
    sg = sigs_of(files.get("ledger.sig.jsonl"))
    bad = ledgersig.verify_items([(i, ln["hash"], sg.get(i)) for i, ln in enumerate(lines, 1)], pems)
    kid = (sg.get(len(lines)) or {}).get("kid") or (sorted(pems) or [None])[0]
    last = json.loads(lines[-1]["body"]) if lines else {}
    print("bundle: product %s, %d line(s), head seq %d; %d closed segment(s); MOADIX %s" % (
        product, len(lines), len(lines), len(segs), man.get("version")))
    print("countersignatures: %s" % ("every line verifies with key %s" % kid if not bad else
                                     "%d line(s) do not verify (first: seq %d, %s)" % (len(bad), bad[0][0], bad[0][1])))
    if kid in pems:
        print("key %s fingerprint: %s  <- compare with the fingerprint you saved at install" % (
            kid, ledgersig.fingerprint(pems[kid])))
    print("last line: seq %s, %s, %s" % (last.get("seq"), last.get("ts"), last.get("action")))
    print("WARNING: lines recorded after seq %s (%s) are not in this bundle and would be lost; if a newer bundle "
          "exists, restore that one." % (last.get("seq"), last.get("ts")))
    d = os.path.dirname(os.path.abspath(a.bundle))
    mine = NAME.match(os.path.basename(a.bundle))
    def key(m):
        return int(m.group("seq")), m.group("ts"), int(m.group("n") or 0)
    newer = []
    for n in os.listdir(d):
        m = NAME.match(n)
        if m and m.group("product") == product and mine and key(m) > key(mine):
            newer.append((key(m), n))
    newer = [n for _k, n in sorted(newer)]
    if newer:
        print("a newer bundle of %s is in the same folder: %s" % (product, newer[-1]))
        if not a.older_ok:
            fail("restore the newer bundle, or pass --older-ok to restore this older one", 3)
    if a.check_only:
        print("check only: nothing written")
        return 0
    sd = os.path.join(a.root, ".sdlc")
    if os.path.exists(os.path.join(sd, "ledger.jsonl")) or any(
            re.match(r"^ledger-\d+\.jsonl$", n) for n in (os.listdir(sd) if os.path.isdir(sd) else [])):
        fail("%s already has a ledger; restore never overwrites one" % sd)
    rc, out = checker(a.home, ["anchor", "--product", product])
    m = re.match(r"^OK (\d+) (\S+)$", out)
    if rc != 0 or not m:
        fail("the checker could not be asked for the anchor (%s)" % out)
    aseq, ahash = int(m.group(1)), m.group(2)
    if aseq:
        if aseq > len(lines):
            fail("the Keychain anchor is at seq %d: this bundle lacks %d line(s) (seq %d to %d). Restore a newer "
                 "bundle; an older one must not roll the ledger back" % (aseq, aseq - len(lines), len(lines) + 1, aseq))
        if aseq != len(lines) or ahash != head:
            fail("the Keychain anchor (seq %d) is not this bundle's head (seq %d)" % (aseq, len(lines)))
        feed = "".join("%s %s\n" % (ln["body"].encode().hex(), ln["hmac"]) for ln in lines)
        rc, out = checker(a.home, ["verify"], stdin=feed)
        if rc != 0 or any(v != "ok" for v in out.split()):
            fail("the HMACs do not verify with this Mac's key")
        write(sd, files, {})
        print("restored on the same Mac: %d line(s), anchor and HMACs verified. STATUS shows INTEGRITY OK; no "
              "code is needed." % len(lines))
        return 0
    if bad:
        fail("%d line(s) have no valid countersignature, so a new Mac cannot verify them" % len(bad))
    k = (segs[-1] + 1) if segs else 1
    ren = {"ledger.jsonl": "ledger-%d.jsonl" % k, "ledger.sig.jsonl": "ledger-%d.sig.jsonl" % k}
    write(sd, files, ren, signed_dir="auto-signed-%d" % k)
    print("restored on a new Mac: segment %d (%d line(s)) verified by public key %s." % (k, len(lines), kid))
    print("Now send in chat: RESTORE-LEDGER %s <code>" % ledgersig.fingerprint(pems[kid]))
    return 0


def write(sd, files, ren, signed_dir=None):
    for rel, data in sorted(files.items()):
        if signed_dir is not None and (rel == "auto.jsonl" or rel.startswith("cache/")):
            continue  # entries no operator line countersigned are not carried to a new Mac
        out = ren.get(rel, rel)
        if signed_dir is not None and rel.startswith("auto-signed/"):
            out = signed_dir + rel[len("auto-signed"):]
        p = os.path.join(sd, out)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)


if __name__ == "__main__":
    sys.exit(main())
