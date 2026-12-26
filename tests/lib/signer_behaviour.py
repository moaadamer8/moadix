"""One behaviour test for the ledger signer, run against tests/lib/stub_signer.py (rel0110, group signer-parity) and
against the real test build of checker/moadix-signer.c (the corpus, group signer-review). 0.11 review, point 3: the
stub must behave as the real program does, so every check here is about what a caller sees: output lines and exit
codes.

  run(record, G, sig, good, env=None, line_for=None, stack_svc="moadix-stack", acct="parityfx")
    sig        the signer to test, already initialised and pinned
    good       two lines "<body hex> <hmac hex>" the checker countersign runs accepts (the corpus takes them from
               its fixture's ledger: only the real checker's `record` makes its HMACs)
    line_for   optional: body bytes -> such a line, for the body at the length limit (the stub's fixtures)
    env        the environment to run it in
"""
import base64
import os
import subprocess
import tempfile

MAX_BODY_HEX = 69932


def _run(sig, args, env, data=None):
    return subprocess.run([sig] + list(args), input=data, capture_output=True, text=True, env=env, timeout=600)


def run(record, G, sig, good, env=None, line_for=None, stack_svc="moadix-stack", acct="parityfx"):
    r = _run(sig, ["init"], env)
    record(G, "init again is refused: ERR already-initialised, exit 20, no pin and no key printed",
           r.returncode == 20 and r.stdout.strip() == "ERR already-initialised" and "OK pin=" not in r.stdout and
           "BEGIN PUBLIC KEY" not in r.stdout, (r.returncode, r.stdout))
    r = _run(sig, ["pubkey"], env)
    pem_ok = r.returncode == 0 and r.stdout.startswith("-----BEGIN PUBLIC KEY-----")
    record(G, "pubkey prints the public key (the pin matches)", pem_ok, (r.returncode, r.stdout[:80]))
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, "pub.pem")
        with open(pem, "w") as f:
            f.write(r.stdout)
        good, good2 = good[0], good[1]
        body, _, mac = good.partition(" ")
        over = ("ab" * (MAX_BODY_HEX // 2 + 1)) + " " + mac
        cases = [
            ("a valid line", good, True),
            ("a blank line", "", False),
            ("a whitespace-only line", "   \t", False),
            ("an over-long body (beyond the checker's limit)", over, False),
            ("upper-case hex", body.upper() + " " + mac.upper(), False),
            ("a trailing space", good + " ", False),
            ("a carriage return", good + "\r", False),
            ("two spaces", body + "  " + mac, False),
            ("the first half of a split line", body, False),
            ("the second half of a split line", mac, False),
            ("an odd-length body", body[:-1] + " " + mac, False),
            ("a short HMAC", body + " " + mac[:-2], False),
            ("another valid line after the bad ones", good2, True),
        ]
        if line_for:
            cases.append(("a body at the length limit", line_for(b"\x01" * (MAX_BODY_HEX // 2)), True))
        data = "".join(c[1] + "\n" for c in cases)
        r = _run(sig, ["countersign"], env, data)
        out = r.stdout.split("\n")
        if out and out[-1] == "":
            out.pop()
        record(G, "countersign answers exactly one line per input line, in order (%d in, %d out)" % (
            len(cases), len(out)), r.returncode == 0 and len(out) == len(cases), (r.returncode, out[:3], r.stdout[-200:]))
        for i, (name, ln, ok) in enumerate(cases):
            got = out[i] if i < len(out) else None
            record(G, "countersign, %s: %s" % (name, "ok <signature>" if ok else "bad"),
                   got is not None and (got.startswith("ok ") if ok else got == "bad"), (got or "")[:60])
        sigs = [(c[1], out[i]) for i, c in enumerate(cases) if c[2] and i < len(out) and out[i].startswith("ok ")]
        import hashlib
        vin = "".join("%s %s\n" % (hashlib.sha256(bytes.fromhex(ln.split(" ")[0])).hexdigest(), s[3:])
                      for ln, s in sigs)
        v = _run(sig, ["verify", "--pub", pem], env, vin)
        record(G, "every signature verifies with the public key", sigs and v.stdout.split() == ["ok"] * len(sigs),
               v.stdout)
        swapped = "%s %s\n" % (hashlib.sha256(bytes.fromhex(body)).hexdigest(), sigs[1][1][3:]) if len(sigs) > 1 else ""
        v = _run(sig, ["verify", "--pub", pem], env, swapped)
        record(G, "a signature does not verify for another line", v.stdout.strip() == "bad", v.stdout)
        r = _run(sig, ["countersign"], env, good)
        record(G, "a last line without a newline is still one line", r.stdout.startswith("ok ") and
               r.stdout.count("\n") == 1, r.stdout[:60])
    # secrets
    val = "parity-" + base64.b32encode(os.urandom(10)).decode()
    r = _run(sig, ["secret-put", stack_svc, acct], env, val + "\n")
    record(G, "secret-put stores a stack item", r.returncode == 0 and r.stdout.strip() == "OK", r.stdout)
    r = _run(sig, ["secret-put", stack_svc, acct], env, "other\n")
    record(G, "secret-put never overwrites: ERR exists, exit 46", r.returncode == 46 and r.stdout.strip() == "ERR exists",
           r.stdout)
    r = _run(sig, ["secret-check", stack_svc, acct], env)
    record(G, "secret-check says OK, not the value", r.returncode == 0 and r.stdout.strip() == "OK", r.stdout)
    r = _run(sig, ["secret-get", stack_svc, acct], env)
    record(G, "secret-get refuses a stack item: exit 48, the value never printed",
           r.returncode == 48 and r.stdout.startswith("ERR stack-secret-not-served") and val not in r.stdout + r.stderr,
           r.stdout)
    r = _run(sig, ["secret-match", stack_svc, acct], env, val + "\n")
    record(G, "secret-match: the same value is OK", r.returncode == 0 and r.stdout.strip() == "OK", r.stdout)
    r = _run(sig, ["secret-match", stack_svc, acct], env, val + "x\n")
    record(G, "secret-match: another value is ERR different, exit 49",
           r.returncode == 49 and r.stdout.strip() == "ERR different" and val not in r.stdout, r.stdout)
    r = _run(sig, ["secret-check", stack_svc, acct + "-none"], env)
    record(G, "a missing item: ERR not-found, exit 44", r.returncode == 44 and r.stdout.strip() == "ERR not-found",
           r.stdout)
    r = _run(sig, ["secret-get", "moadix-ledger-sig", "operator"], env)
    record(G, "no other service is served (its own signing key): ERR usage, exit 2",
           r.returncode == 2 and r.stdout.startswith("ERR usage"), r.stdout)
    r = _run(sig, ["stack-run", stack_svc, acct, "DOTENV_PRIVATE_KEY_LOCAL", "merge", "--", "sh", "-c", "env"], env)
    record(G, "stack-run refuses a command that is not dotenvx run ... docker compose (exit 61)",
           r.returncode == 61 and r.stdout.startswith("ERR shape") and val not in r.stdout + r.stderr, r.stdout)
