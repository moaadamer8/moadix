#!/usr/bin/python3
"""0.11 (F11): move a secret from an item `security add-generic-password` made to one the signer holds. Run it in
Terminal after the 0.11 install, once per product's stack secret and once for the GitHub token:

    cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py <product-id>                 (service moadix-stack)
    cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py moadix moadix-github-readonly

Why: an item made by `security add-generic-password` trusts /usr/bin/security, so any process that runs
/usr/bin/security (or a copy of it) reads the value without a prompt. The signer's items trust only the signer's code
signature, and the signer refuses to read them inside a sandbox (the agent's commands always are).

What it does (the value is never printed or written to a file):
  1. the signer already holds the item -> "nothing to do";
  2. read the old item with /usr/bin/security (-w);
  3. delete the old item;
  4. store the value with `moadix-signer secret-put` (stdin);
  5. have the signer compare it with the old value (`moadix-signer secret-match`; it never prints it).
If step 4 fails, the old item is put back with /usr/bin/security and nothing else changes. Keep the copy in your
password manager either way (INSTALL, "Store the key").

--signer and --security name other binaries (the fixture tests' doubles only).
"""
import os
import subprocess
import sys

HOME = "/Library/Application Support/ClaudeCode/moadix"


def main(argv):
    signer, security = os.path.join(HOME, "bin", "moadix-signer"), "/usr/bin/security"
    args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--signer":
            signer, i = argv[i + 1], i + 2
        elif argv[i] == "--security":
            security, i = argv[i + 1], i + 2
        else:
            args.append(argv[i])
            i += 1
    if not 1 <= len(args) <= 2:
        sys.exit(__doc__)
    pid, svc = args[0], (args[1] if len(args) == 2 else "moadix-stack")

    def sig(*a, value=None):
        return subprocess.run([signer] + list(a), input=value, capture_output=True, text=True)

    chk = sig("secret-check", svc, pid)
    if chk.returncode == 0 and chk.stdout.strip() == "OK":
        print("%s/%s: already held by the signer; nothing to do" % (svc, pid))
        return 0
    if chk.stdout.strip() == "ERR sandboxed":
        sys.exit("REFUSED: run this in Terminal, not from a Claude Code session (the signer refuses inside a sandbox)")
    old = subprocess.run([security, "find-generic-password", "-s", svc, "-a", pid, "-w"], capture_output=True,
                         text=True)
    value = old.stdout.rstrip("\n") if old.returncode == 0 else ""
    if not value:
        sys.exit("REFUSED: no item %s/%s to move (security exited %d); store it with: \"%s\" secret-put %s %s" % (
            svc, pid, old.returncode, signer, svc, pid))
    d = subprocess.run([security, "delete-generic-password", "-s", svc, "-a", pid], capture_output=True, text=True)
    if d.returncode != 0:
        sys.exit("REFUSED: could not delete the old item (security exited %d); nothing changed" % d.returncode)
    put = sig("secret-put", svc, pid, value=value + "\n")
    if put.returncode != 0 or put.stdout.strip() != "OK":
        back = subprocess.run([security, "add-generic-password", "-s", svc, "-a", pid, "-w", value],
                              capture_output=True, text=True)
        sys.exit("REFUSED: the signer did not store it (%s); the old item was %s" % (
            put.stdout.strip() or put.returncode, "put back" if back.returncode == 0 else
            "NOT put back (security exited %d): store it again from your password manager" % back.returncode))
    got = sig("secret-match", svc, pid, value=value + "\n")  # the signer compares; it never prints a stack secret
    same = got.returncode == 0 and got.stdout.strip() == "OK"
    value = None
    if not same:
        sys.exit("REFUSED: the signer stored %s/%s but reading it back differs; store it again with: \"%s\" secret-put "
                 "%s %s (after removing it in Keychain Access)" % (svc, pid, signer, svc, pid))
    print("%s/%s: moved to the signer; the value read back unchanged. /usr/bin/security can no longer read it without "
          "a prompt" % (svc, pid))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
