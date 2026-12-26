#!/usr/bin/python3
"""0.11 (F11): move a secret from an item `security add-generic-password` made to one the signer holds. Run it in
Terminal after the 0.11 install, once per product's stack secret and once for the GitHub token:

    cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py <product-id>                 (service moadix-stack)
    cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py moadix moadix-github-readonly

Why: an item made by `security add-generic-password` trusts /usr/bin/security, so any process that runs
/usr/bin/security (or a copy of it) reads the value without a prompt. The signer's items trust only the signer's code
signature, and the signer refuses to read them inside a sandbox (the agent's commands always are).

What it does (the value is never printed, written to a file or put on a command line):
  1. the signer already holds the item -> "nothing to do";
  2. read the old item with /usr/bin/security (-w);
  3. prove the signer can store and read this value BEFORE anything is deleted (advisor review, point 5): it stores
     it under a temporary account (<account>.migrating) and compares it (`secret-match`); on any failure the
     temporary item is removed and nothing else changed;
  4. delete the old item, store the value under the real account (`secret-put`, stdin) and compare it again;
  5. remove the temporary item.
If step 4 fails, the old item is put back with `security -i`, which reads the command, value included, from stdin (a
`-w <value>` argument would show in `ps`). If even that fails, the temporary item still holds the value and the
message says so. macOS may ask for your login password when an item the signer made is removed. Keep the copy in
your password manager either way (INSTALL, "Store the key").

--signer and --security name other binaries (the fixture tests' doubles only).
"""
import os
import subprocess
import sys

HOME = "/Library/Application Support/ClaudeCode/moadix"


def quote_i(v):
    """A value as one double-quoted word of `security -i` (backslash and double quote escaped)."""
    return '"%s"' % v.replace("\\", "\\\\").replace('"', '\\"')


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
    tmp = (pid[:54] + ".migrating")

    def sig(*a, value=None):
        return subprocess.run([signer] + list(a), input=value, capture_output=True, text=True)

    def sec(*a, stdin=None):
        return subprocess.run([security] + list(a), input=stdin, capture_output=True, text=True)

    def ok(p):
        return p.returncode == 0 and p.stdout.strip() == "OK"

    chk = sig("secret-check", svc, pid)
    if ok(chk):
        print("%s/%s: already held by the signer; nothing to do" % (svc, pid))
        return 0
    if chk.stdout.strip() == "ERR sandboxed":
        sys.exit("REFUSED: run this in Terminal, not from a Claude Code session (the signer refuses inside a sandbox)")
    old = sec("find-generic-password", "-s", svc, "-a", pid, "-w")
    value = old.stdout.rstrip("\n") if old.returncode == 0 else ""
    if not value:
        sys.exit("REFUSED: no item %s/%s to move (security exited %d); store it with: \"%s\" secret-put %s %s" % (
            svc, pid, old.returncode, signer, svc, pid))
    if "\n" in value or "\r" in value:
        sys.exit("REFUSED: the value of %s/%s spans lines; store it by hand with: \"%s\" secret-put %s %s" % (
            svc, pid, signer, svc, pid))

    # 3. the signer proves it can store and read this value, before the old item is touched
    sec("delete-generic-password", "-s", svc, "-a", tmp)  # a leftover of an interrupted run
    put = sig("secret-put", svc, tmp, value=value + "\n")
    same = ok(put) and ok(sig("secret-match", svc, tmp, value=value + "\n"))
    if not same:
        sec("delete-generic-password", "-s", svc, "-a", tmp)
        sys.exit("REFUSED: the signer could not store and read back a copy (%s); the old item %s/%s is untouched" % (
            put.stdout.strip() or put.returncode, svc, pid))

    # 4. move
    d = sec("delete-generic-password", "-s", svc, "-a", pid)
    if d.returncode != 0:
        sec("delete-generic-password", "-s", svc, "-a", tmp)
        sys.exit("REFUSED: could not delete the old item (security exited %d); nothing changed" % d.returncode)
    put = sig("secret-put", svc, pid, value=value + "\n")
    same = ok(put) and ok(sig("secret-match", svc, pid, value=value + "\n"))
    if not same:
        if ok(put):
            sec("delete-generic-password", "-s", svc, "-a", pid)
        back = sec("-i", stdin="add-generic-password -s %s -a %s -w %s\n" % (svc, pid, quote_i(value)))
        restored = back.returncode == 0 and sec("find-generic-password", "-s", svc, "-a", pid).returncode == 0
        if restored:
            sec("delete-generic-password", "-s", svc, "-a", tmp)
        value = None
        sys.exit("REFUSED: the signer did not store %s/%s (%s); the old item was %s" % (
            svc, pid, put.stdout.strip() or put.returncode, "put back" if restored else
            "NOT put back: the value is still held by the signer as %s/%s. Store it again from your password manager "
            "with: \"%s\" secret-put %s %s" % (svc, tmp, signer, svc, pid)))
    value = None

    # 5. the temporary item goes
    rm = sec("delete-generic-password", "-s", svc, "-a", tmp)
    note = "" if rm.returncode == 0 else (" The temporary item %s/%s could not be removed (security exited %d): remove "
                                          "it in Keychain Access." % (svc, tmp, rm.returncode))
    print("%s/%s: moved to the signer; the value read back unchanged. /usr/bin/security can no longer read it without "
          "a prompt.%s" % (svc, pid, note))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
