"""Public-key countersignatures of the ledger (docs/DESIGN-0.11-safety.md item 4; F4; decision D7).

Every ledger line keeps its HMAC (the checker's, checked as before). The signer (`<MOADIX_HOME>/bin/moadix-signer`,
root-owned like the checker) adds an ECDSA P-256 countersignature, but only to a line whose HMAC the checker's own
`verify` accepts: running the signer gives nobody anything the ledger does not already hold. The countersignatures
go to .sdlc/ledger.sig.jsonl ({seq, hash, kid, sig}); the public keys to .sdlc/keys/<kid>.pem. A line the signer
could not countersign is still recorded; the next run fills it in, and STATUS counts what is missing.

After the Mac is lost, a restored ledger is a closed segment (.sdlc/ledger-<n>.jsonl with ledger-<n>.sig.jsonl and
auto-signed-<n>/), verified by public key and hash chain only (state.verify_ledger), and continued by the operator's
`RESTORE-LEDGER <fingerprint> <code>`, which the gate checks against the old key's fingerprint.

The signed message is `moadix-ledger-sig-v1 <sha256 hex of the body>`; the body's hash binds every field of the line
and its place in the chain. Verification needs no secret: /usr/bin/openssl, or the signer's `verify`.
"""
import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile

from . import state

MAGIC = "moadix-ledger-sig-v1 "
SIG = "ledger.sig.jsonl"
KEYS = "keys"
OPENSSL = "/usr/bin/openssl"
SEGMENT = re.compile(r"^ledger-(\d{1,3})\.jsonl$")


def signer_path():
    home = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    p = os.path.join(home, "bin", "moadix-signer")
    return p if os.path.exists(p) else None


def sig_path(root, seg=None):
    return os.path.join(root, state.SDLC, SIG if seg is None else "ledger-%d.sig.jsonl" % seg)


def keys_dir(root):
    return os.path.join(root, state.SDLC, KEYS)


def der_of(pem):
    body = "".join(ln for ln in pem.strip().splitlines() if not ln.startswith("-----"))
    return base64.b64decode(body)


def kid_of(pem):
    return hashlib.sha256(der_of(pem)).hexdigest()[:16]


def fingerprint(pem):
    """The short fingerprint the operator saves: 20 hex digits of the key's sha256, in groups of four."""
    h = hashlib.sha256(der_of(pem)).hexdigest()[:20]
    return "-".join(h[i:i + 4] for i in range(0, 20, 4))


def norm_fp(s):
    return re.sub(r"[^0-9a-f]", "", str(s or "").lower())


def _signer(args, stdin=None, timeout=20):
    p = signer_path()
    if not p:
        return 127, "the signer is not installed (managed/install.sh installs it with the checker)"
    try:
        r = subprocess.run([p] + args, input=stdin, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)
    return r.returncode, r.stdout.strip()


def public_key():
    """(pem, error)."""
    rc, out = _signer(["pubkey"])
    if rc != 0 or "BEGIN PUBLIC KEY" not in out:
        return None, out or "the signer gave no public key"
    return out[out.index("-----BEGIN"):].strip() + "\n", None


def read_sigs(root, seg=None):
    out = {}
    try:
        with open(sig_path(root, seg)) as f:
            for ln in f:
                with contextlib.suppress(ValueError):
                    o = json.loads(ln)
                    if isinstance(o, dict) and isinstance(o.get("seq"), int):
                        out[o["seq"]] = o
    except OSError:
        pass
    return out


def missing(root):
    """[seq] of active-ledger lines without a countersignature for their hash."""
    sigs = read_sigs(root)
    out = []
    for i, ln in enumerate(state.read_ledger(root), 1):
        s = sigs.get(i)
        if not s or s.get("hash") != ln.get("hash"):
            out.append(i)
    return out


def countersign(root):
    """(signed, still missing, error). Never raises: recording a line never depends on this."""
    try:
        todo = missing(root)
        if not todo:
            return 0, 0, None
        pem, err = public_key()
        if err:
            return 0, len(todo), err
        kid = kid_of(pem)
        lines = state.read_ledger(root)
        feed = "".join("%s %s\n" % (binascii.hexlify(lines[i - 1]["body"].encode()).decode(), lines[i - 1]["hmac"])
                       for i in todo)
        rc, out = _signer(["countersign"], stdin=feed, timeout=60)
        if rc != 0:
            return 0, len(todo), "the signer exited %s: %s" % (rc, out[-200:])
        res = out.splitlines()
        os.makedirs(keys_dir(root), exist_ok=True)
        kp = os.path.join(keys_dir(root), "%s.pem" % kid)
        if not os.path.exists(kp):
            with open(kp, "w") as f:
                f.write(pem)
        n = 0
        with open(sig_path(root), "a") as f:
            for seq, r in zip(todo, res):
                parts = r.split()
                if len(parts) == 2 and parts[0] == "ok":
                    f.write(json.dumps({"seq": seq, "hash": lines[seq - 1]["hash"], "kid": kid, "sig": parts[1]},
                                       sort_keys=True) + "\n")
                    n += 1
            f.flush()
            os.fsync(f.fileno())
        left = len(todo) - n
        return n, left, (None if not left else "%d line(s) the signer refused (their HMAC did not verify)" % left)
    except Exception as e:  # noqa: BLE001
        return 0, -1, "%s: %s" % (type(e).__name__, e)


def verify_items(items, pems):
    """[(seq, problem)] for items [(seq, hash, sig dict or None)], with pems {kid: pem}. Uses /usr/bin/openssl."""
    probs = []
    with tempfile.TemporaryDirectory(prefix="moadix-sig-") as d:
        kfiles = {}
        for kid, pem in pems.items():
            kfiles[kid] = os.path.join(d, "%s.pem" % kid)
            with open(kfiles[kid], "w") as f:
                f.write(pem)
        for seq, h, s in items:
            if not s:
                probs.append((seq, "no countersignature"))
                continue
            if s.get("hash") != h:
                probs.append((seq, "the countersignature is for another line"))
                continue
            kf = kfiles.get(s.get("kid"))
            if not kf:
                probs.append((seq, "no public key %s" % s.get("kid")))
                continue
            m, sg = os.path.join(d, "m"), os.path.join(d, "s")
            with open(m, "w") as f:
                f.write(MAGIC + h)
            try:
                with open(sg, "wb") as f:
                    f.write(base64.b64decode(s.get("sig") or ""))
            except (binascii.Error, ValueError):
                probs.append((seq, "the countersignature is not base64"))
                continue
            r = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", kf, "-signature", sg, m], capture_output=True,
                               text=True, timeout=20)
            if r.returncode != 0 or "Verified OK" not in r.stdout:
                probs.append((seq, "the countersignature does not verify with key %s" % s.get("kid")))
    return probs


def pems(root):
    out = {}
    d = keys_dir(root)
    with contextlib.suppress(OSError):
        for n in os.listdir(d):
            if n.endswith(".pem"):
                with open(os.path.join(d, n)) as f:
                    pem = f.read()
                if kid_of(pem) == n[:-4]:
                    out[n[:-4]] = pem
    return out


def segments(root):
    """[n] of closed segments, in order."""
    out = []
    with contextlib.suppress(OSError):
        for n in os.listdir(os.path.join(root, state.SDLC)):
            m = SEGMENT.match(n)
            if m:
                out.append(int(m.group(1)))
    return sorted(out)


def segment_lines(root, n):
    out = []
    with open(os.path.join(root, state.SDLC, "ledger-%d.jsonl" % n)) as f:
        for raw in f:
            raw = raw.strip()
            if raw:
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    out.append({"_malformed": raw[:60]})
    return out


def verify_segment(root, n, product_id):
    """(problems, entries, head hash, kid of the last line) of closed segment n: structure, chain, product, and every
    line's countersignature by public key (results cached by the segment's digest)."""
    lines = segment_lines(root, n)
    sigs = read_sigs(root, n)
    problems, entries, prev = [], [], "GENESIS"
    for i, ln in enumerate(lines, 1):
        if "_malformed" in ln or not all(isinstance(ln.get(k), str) for k in ("body", "hash")):
            problems.append("segment %d line %d: malformed" % (n, i))
            continue
        if hashlib.sha256(ln["body"].encode()).hexdigest() != ln["hash"]:
            problems.append("segment %d line %d: hash does not match body" % (n, i))
        try:
            b = json.loads(ln["body"])
        except ValueError:
            problems.append("segment %d line %d: body is not JSON" % (n, i))
            continue
        if b.get("seq") != i:
            problems.append("segment %d line %d: seq %r out of order" % (n, i, b.get("seq")))
        if b.get("prev") != prev:
            problems.append("segment %d line %d: chain broken" % (n, i))
        if b.get("product") != product_id:
            problems.append("segment %d line %d: belongs to product %r" % (n, i, b.get("product")))
        prev = ln["hash"]
        entries.append(b)
    digest = hashlib.sha256(json.dumps([lines, sorted(sigs.items()), sorted(pems(root).items())],
                                       sort_keys=True, default=str).encode()).hexdigest()
    cache = os.path.join(root, state.SDLC, "cache", "segment-%d-verified" % n)
    cached = False
    with contextlib.suppress(OSError), open(cache) as f:
        cached = f.read().strip() == digest
    if not cached and not problems:
        bad = verify_items([(i, ln.get("hash"), sigs.get(i)) for i, ln in enumerate(lines, 1)], pems(root))
        problems += ["segment %d line %d: %s" % (n, s, why) for s, why in bad]
        if not bad:
            with contextlib.suppress(OSError):
                os.makedirs(os.path.dirname(cache), exist_ok=True)
                with open(cache, "w") as f:
                    f.write(digest)
    last_kid = (sigs.get(len(lines)) or {}).get("kid")
    return problems, entries, prev, last_kid


def status_line(root):
    m = missing(root)
    if not m:
        return None
    return "%d ledger line(s) not yet countersigned (seq %s); the next run fills them in" % (
        len(m), ", ".join(str(x) for x in m[:5]))
