#!/usr/bin/python3
"""TEST DOUBLE for moadix-signer (checker/moadix-signer.c). Never installed outside a test fixture.

Same command line as the real signer; its P-256 key is a PEM file under stub/ beside it instead of a Keychain item:

  init                 create the key if there is none; print the public key (PEM)
  pubkey               print the public key (PEM)
  countersign          stdin: lines "<body hex> <hmac hex>". Asks the checker beside it (`verify`) about every
                       line's HMAC; prints "ok <base64 DER signature>" for a valid one, "bad" otherwise. The signed
                       message is "moadix-ledger-sig-v1 <sha256 hex of the body>".
  verify --pub <pem>   stdin: lines "<sha256 hex> <base64 signature>"; prints ok or bad per line

Signatures are made and checked with /usr/bin/openssl. `signer-off` beside it makes every command fail (a signer
that is down: recording must not depend on it).
"""
import base64
import binascii
import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
KEY = os.path.join(HERE, "stub", "signer.pem")
OSSL = "/usr/bin/openssl"
MAGIC = "moadix-ledger-sig-v1 "


def pub():
    r = subprocess.run([OSSL, "ec", "-in", KEY, "-pubout"], capture_output=True, text=True)
    return r.stdout.strip()


def main():
    if os.path.exists(os.path.join(HERE, "signer-off")):
        print("ERR signer-off")
        return 3
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "init":
        if not os.path.exists(KEY):
            subprocess.run([OSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", KEY], check=True,
                           capture_output=True)
            os.chmod(KEY, 0o600)
        print(pub())
        return 0
    if not os.path.exists(KEY):
        print("ERR signer-key-missing")
        return 13
    if cmd == "pubkey":
        print(pub())
        return 0
    if cmd == "countersign":
        lines = [ln.strip() for ln in sys.stdin if ln.strip()]
        r = subprocess.run([os.path.join(HERE, "moadix-checker"), "verify"], input="".join(x + "\n" for x in lines),
                           capture_output=True, text=True)
        verdicts = r.stdout.split()
        with tempfile.TemporaryDirectory() as d:
            for ln, v in zip(lines, verdicts):
                if v != "ok":
                    print("bad")
                    continue
                body = binascii.unhexlify(ln.split()[0])
                m = os.path.join(d, "m")
                with open(m, "w") as f:
                    f.write(MAGIC + hashlib.sha256(body).hexdigest())
                s = subprocess.run([OSSL, "dgst", "-sha256", "-sign", KEY, m], capture_output=True)
                print("ok " + base64.b64encode(s.stdout).decode())
        return 0
    if cmd == "verify" and "--pub" in sys.argv:
        pem = sys.argv[sys.argv.index("--pub") + 1]
        with tempfile.TemporaryDirectory() as d:
            for ln in sys.stdin:
                parts = ln.split()
                if len(parts) != 2:
                    print("bad")
                    continue
                m, s = os.path.join(d, "m"), os.path.join(d, "s")
                with open(m, "w") as f:
                    f.write(MAGIC + parts[0])
                with open(s, "wb") as f:
                    f.write(base64.b64decode(parts[1]))
                r = subprocess.run([OSSL, "dgst", "-sha256", "-verify", pem, "-signature", s, m], capture_output=True,
                                   text=True)
                print("ok" if "Verified OK" in r.stdout else "bad")
        return 0
    print("ERR usage: init|pubkey|countersign|verify --pub <pem>")
    return 2


if __name__ == "__main__":
    sys.exit(main())
