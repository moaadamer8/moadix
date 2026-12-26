#!/usr/bin/python3
"""TEST DOUBLE for moadix-signer (checker/moadix-signer.c). Never installed outside a test fixture.

Same command line, messages and exit codes as the real signer (0.11 review, point 3: tests/lib/signer_behaviour.py
runs the same checks against this and against the real test build). Its P-256 key is a PEM file under stub/ beside it
instead of a Keychain item. The fixture's paths stand for the real program's fixed ones:
  <base>/managed-settings.json   the pin file (env MOADIX_SIGPUB, MOADIX_CHECKER_CDHASH, MOADIX_STACK_DOTENVX)
  <base>/home/bin/moadix-checker the checker countersign runs: fixed, never the one beside a copy of this file
  <base>/opstate/docker          the gate's Docker settings
  <base>/shim-bin/keychain.json  the fake Keychain (the fake `security` reads the same file)
where <base> is CHECKER_BASE below, written in by tests/lib/fixtures.py when it installs the stub (a copy elsewhere
keeps it, as a copy of the real binary keeps its compiled-in paths).

  init                 create the key; refused if one exists (ERR already-initialised, 20); print "OK pin=<32 hex>"
                       (sha256 of the SubjectPublicKeyInfo DER, first 32 hex) and the public key (PEM)
  pubkey               print the public key, after the pin check (ERR pin-missing 14, ERR pin-mismatch 15)
  countersign          stdin: lines "<body hex> <hmac hex>", strict (lower-case hex, even non-empty body of at most
                       69932 digits, 64-digit HMAC, one space); one checker process per line, whose output must be
                       exactly "ok\\n" with exit 0; exactly one output line per input line: "ok <base64 DER>" or "bad".
                       The checker must sit at the fixed path, be owned by this user, not group/world writable (nor
                       its folders up to <base>), and its sha1 (the stand-in for a cdhash) must equal
                       MOADIX_CHECKER_CDHASH (ERR checker-..., 42).
  verify --pub <pem>   stdin: lines "<sha256 hex> <base64 signature>"; prints ok or bad per line
  secret-put|secret-check|secret-match <svc> <acct>; secret-get <svc> <acct>
                       a stack item (moadix-stack...) is never printed (ERR stack-secret-not-served, 48); secret-match
                       compares stdin with it (OK, or ERR different 49). A plain value is an item the signer made;
                       {"legacy": value} one `security add-generic-password` made (ERR not-readable 45).
  stack-run <svc> <acct> <ENV> merge|stdio -- dotenvx run ... -- docker compose ...
  stack-check <svc> <acct> <ENV> <env file>...
                       as the real signer: the same shapes, a clean environment, output holding the key withheld, the
                       last stderr line "moadix-signer: ran exit=<n> withheld=<0|1>". The stub runs the fixture's fake
                       dotenvx (MOADIX_STACK_DOTENVX, else <base>/shim-bin/dotenvx) itself, not node with it, and the
                       docker shim; an empty cli-plugins folder is accepted (fixtures have no Compose plugin).
`sandboxed` beside it stands for running inside a sandbox (ERR sandboxed, 60, for every command that reads a secret or
the signing key). Signatures are made and checked with /usr/bin/openssl. `signer-off` beside it makes every command
fail (a signer that is down: recording must not depend on it).
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
CHECKER_BASE = None  # fixtures.py writes the fixture's base folder here at install time
BASE = CHECKER_BASE or os.path.dirname(os.path.dirname(HERE))
KEY = os.path.join(HERE, "stub", "signer.pem")
OSSL = "/usr/bin/openssl"
MAGIC = "moadix-ledger-sig-v1 "
MAX_BODY_HEX = 69932
PINFILE = os.path.join(BASE, "managed-settings.json")
CHECKER = os.path.join(BASE, "home", "bin", "moadix-checker")
SHIM = os.path.join(BASE, "shim-bin")
OPSTATE = os.path.join(BASE, "opstate")
META = re.compile(r"[$`;|&<>\n\\*?]")
NAMES = re.compile(r"^(moadix-stack[a-z0-9-]{0,52}|moadix-github-readonly)$")
ACCT = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class Die(Exception):
    def __init__(self, rc, msg):
        Exception.__init__(self, msg)
        self.rc, self.msg = rc, msg


def die(rc, msg):
    raise Die(rc, msg)


def policy(key):
    try:
        v = json.load(open(PINFILE)).get("env", {}).get(key)
    except (OSError, ValueError, AttributeError):
        return None
    return v if isinstance(v, str) and v else None


def spki_der():
    return subprocess.run([OSSL, "ec", "-in", KEY, "-pubout", "-outform", "DER"], capture_output=True).stdout


def pin_of():
    return hashlib.sha256(spki_der()).hexdigest()[:32]


def pub():
    return subprocess.run([OSSL, "ec", "-in", KEY, "-pubout"], capture_output=True, text=True).stdout.strip()


def load_key():
    if not os.path.exists(KEY):
        die(13, "signer-key-missing")
    want = policy("MOADIX_SIGPUB")
    if not want:
        die(14, "pin-missing")
    if want != pin_of():
        die(15, "pin-mismatch")


def owned_ok(path):
    st = os.lstat(path)
    return st.st_uid == os.getuid() and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def trusted_file(path):
    """realpath, a regular file, owned by this user, not group/world writable, nor its folders up to BASE."""
    real = os.path.realpath(path)
    try:
        if not stat.S_ISREG(os.lstat(real).st_mode) or not owned_ok(real):
            return None
        d = os.path.dirname(real)
        stop = os.path.realpath(BASE)
        while d.startswith(stop):
            if not owned_ok(d):
                return None
            if d == stop:
                break
            d = os.path.dirname(d)
    except OSError:
        return None
    return real


def checker_path():
    real = trusted_file(CHECKER)
    if not real:
        die(42, "checker-not-trusted (owner, mode or path)")
    want = (policy("MOADIX_CHECKER_CDHASH") or "").lower()
    if len(want) != 40:
        die(42, "checker-pin-missing")
    if hashlib.sha1(open(real, "rb").read()).hexdigest() != want:
        die(42, "checker-pin-mismatch")
    return real


def line_ok(ln):
    if " " not in ln:
        return False
    body, _, mac = ln.partition(" ")
    if not body or len(body) % 2 or len(body) > MAX_BODY_HEX or len(mac) != 64:
        return False
    return all(c in "0123456789abcdef" for c in body + mac)


def checker_says_ok(chk, ln):
    try:
        r = subprocess.run([chk, "verify"], input=(ln + "\n").encode(), capture_output=True, env={})
    except OSError:
        return False
    return r.stdout == b"ok\n" and r.returncode == 0


def countersign():
    chk = checker_path()
    loaded = False
    with tempfile.TemporaryDirectory() as d:
        for raw in sys.stdin.buffer:
            ln = raw[:-1] if raw.endswith(b"\n") else raw
            try:
                ln = ln.decode("ascii")
            except UnicodeDecodeError:
                print("bad")
                continue
            if not line_ok(ln) or not checker_says_ok(chk, ln):
                print("bad")
                continue
            if not loaded:
                load_key()
                loaded = True
            body = binascii.unhexlify(ln.split(" ")[0])
            m = os.path.join(d, "m")
            with open(m, "w") as f:
                f.write(MAGIC + hashlib.sha256(body).hexdigest())
            s = subprocess.run([OSSL, "dgst", "-sha256", "-sign", KEY, m], capture_output=True)
            print("ok " + base64.b64encode(s.stdout).decode() if s.returncode == 0 and s.stdout else "bad")
            sys.stdout.flush()
    return 0


def kc_path():
    sec = os.environ.get("MOADIX_TEST_SECURITY")
    return os.path.join(os.path.dirname(sec) if sec else SHIM, "keychain.json")


def kc_items():
    try:
        return json.load(open(kc_path()))
    except (OSError, ValueError):
        return {}


def log_call(argv):
    try:
        with open(os.path.join(os.path.dirname(kc_path()), "signer-calls.log"), "a") as f:
            f.write(json.dumps({"argv": argv}) + "\n")
    except OSError:
        pass


def secret_value(svc, acct):
    items = kc_items()
    key = "%s/%s" % (svc, acct)
    if key not in items:
        die(44, "not-found")
    if isinstance(items[key], dict):
        if "other-signer" in items[key]:  # stored by an earlier signer build (advisor review, point 3)
            die(51, "not-readable-other-signer")
        die(45, "not-readable")
    return items[key]


def secret(cmd, svc, acct):
    if cmd == "secret-put":
        items = kc_items()
        key = "%s/%s" % (svc, acct)
        if key in items:
            die(46, "exists")
        v = sys.stdin.read().rstrip("\r\n")
        if not v:
            die(2, "empty-value")
        fail = os.path.join(HERE, "signer-put-fail")  # a test control: puts for the account named in it fail
        if os.path.exists(fail) and open(fail).read().strip() == acct:
            die(47, "create-failed")
        items[key] = v
        with open(kc_path(), "w") as f:
            json.dump(items, f)
        print("OK")
        return 0
    v = secret_value(svc, acct)
    if cmd == "secret-get":
        if svc.startswith("moadix-stack"):
            die(48, "stack-secret-not-served (the stack is started by stack-run, which never prints it)")
        print(v)
    elif cmd == "secret-match":
        cand = sys.stdin.read()
        if cand.endswith("\n"):
            cand = cand[:-1]
        if cand.endswith("\r"):
            cand = cand[:-1]
        if not hmac.compare_digest(cand.encode(), v.encode()):
            die(49, "different")
        print("OK")
    else:
        print("OK")
    return 0


# ------------------------------------------------------------------ point 7: the stack (mirrors the C)
def arg_clean(a):
    return bool(a) and not META.search(a) and len(a) < 1024


def rel_file(f):
    return arg_clean(f) and not f.startswith(("/", "-")) and all(p not in ("", "..") for p in f.split("/"))


def project_ok(p):
    if not re.match(r"^[a-z0-9][a-z0-9_-]{0,62}$", p):
        return False
    return not (p == "moadix" or p.startswith(("moadix-", "moadix_")) or p.endswith(("-test", "_test")))


def env_name_ok(e):
    return bool(re.match(r"^DOTENV_PRIVATE_KEY(?:_[A-Z0-9_]{1,45})?$", e))


def opt_value(a, i, short, long_):
    x = a[i]
    if (short and x == short) or x == long_:
        if i + 1 >= len(a):
            die(61, "shape: an option needs a value")
        return a[i + 1], i + 1
    for o in (short, long_):
        if o and x.startswith(o + "="):
            return x[len(o) + 1:], i
    return None, i


def stack_shape(a):
    """The index of the "--" after dotenvx's options; die on any other shape."""
    if len(a) < 2 or a[0] != "dotenvx" or a[1] != "run":
        die(61, "shape: dotenvx run ... -- docker compose ...")
    i, files = 2, 0
    while i < len(a) and a[i] != "--":
        v, i = opt_value(a, i, "-f", "--env-file")
        if v is not None:
            if not rel_file(v):
                die(61, "shape: an env file outside the product")
            files += 1
        elif a[i] not in ("--no-native", "-q", "--quiet"):
            die(61, "shape: a dotenvx option other than -f, --no-native, --quiet")
        i += 1
    if i >= len(a) or not files:
        die(61, "shape: dotenvx run needs -f and --")
    dash = i
    i += 1
    if len(a) - i < 2 or a[i] != "docker" or a[i + 1] != "compose":
        die(61, "shape: after -- only docker compose")
    i += 2
    proj = None
    while i < len(a) and a[i].startswith("-"):
        v, j = opt_value(a, i, "-p", "--project-name")
        if v is not None:
            if not project_ok(v):
                die(61, "shape: a project name the stack cannot use")
            proj = v
        else:
            v, j = opt_value(a, i, "-f", "--file")
            if v is not None:
                if not rel_file(v):
                    die(61, "shape: a Compose file outside the product")
            else:
                v, j = opt_value(a, i, None, "--profile")
                if v is None:
                    die(61, "shape: a Compose option other than -p, -f, --profile")
                if not arg_clean(v):
                    die(61, "shape: a bad profile")
        i = j + 1
    if i >= len(a):
        die(61, "shape: no Compose subcommand")
    if not proj:
        die(61, "shape: no project (-p)")
    sub, rest = a[i], a[i + 1:]
    if not all(arg_clean(x) for x in rest):
        die(61, "shape: shell syntax in an argument")
    if sub in ("up", "stop", "start", "restart", "ps"):
        return dash
    if sub == "down":
        for x in rest:
            vol = x == "--volumes" or x.startswith("--volumes=") or (
                x.startswith("-") and not x.startswith("--") and "v" in x[1:])
            if vol and not proj.endswith("-drill"):
                die(61, "shape: down -v outside a drill's scratch project")
        return dash
    if sub in ("exec", "run"):
        ex, need, k = sub == "exec", False, 0
        while k < len(rest) and rest[k].startswith("-"):
            x = rest[k]
            if x in ("-T", "--no-TTY"):
                need = need or ex
            elif not ex and x == "--rm":
                need = True
            elif not (not ex and x == "--no-deps"):
                die(61, "shape: an exec or run option not allowed")
            k += 1
        if not need:
            die(61, "shape: compose exec needs -T" if ex else "shape: compose run needs --rm")
        if len(rest) - k < 2:
            die(61, "shape: exec or run names a service and a command")
        return dash
    die(61, "shape: a Compose subcommand the stack does not use")


# advisor review, point 1 (mirrors env_check/env_copy in the C): every env file is checked against a strict grammar
# and copied into a private folder before the key is read; dotenvx gets only the copy.
ENV_DENY_PRE = ("DOCKER_", "COMPOSE_", "BUILDX_", "BUILDKIT_", "DOTENVX_", "NODE_", "NPM_", "DYLD_", "LD_")
ENV_DENY_EXACT = ("PATH", "HOME", "TMPDIR", "SHELL", "ENV", "BASH_ENV", "IFS")
DOTENVX_OFF = {"DOTENVX_NO_ARMOR": "true", "DOTENVX_NO_NATIVE": "true", "DOTENVX_NO_1PASSWORD": "true",
               "DOTENVX_NO_BITWARDEN": "true"}
ENV_DIR = []


def env_name_denied(k):
    u = k.upper()
    if u.startswith("DOTENV_"):
        return not (u == "DOTENV_PUBLIC_KEY" or u.startswith("DOTENV_PUBLIC_KEY_"))
    return u.startswith(ENV_DENY_PRE) or u in ENV_DENY_EXACT


def env_check(name, data):
    """The normalised copy (NAME=VALUE lines), or die 65 naming the line."""
    out, names = [], set()

    def bad(n, why):
        die(65, "env-file %s line %d: %s" % (name, n, why))
    lines = data.split(b"\n")
    for n, raw in enumerate(lines, 1):
        if any(c < 0x20 or c > 0x7e for c in raw):
            bad(n, "a byte that is not printable ASCII (tab, CR, NUL or non-ASCII)")
        line = raw.decode()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]{0,127})=(.*)$", line)
        if not m:
            bad(n, "not NAME=VALUE (export, spaces and other forms are refused)")
        k, v = m.group(1), m.group(2)
        if env_name_denied(k):
            bad(n, "a name that would steer docker, Compose, dotenvx or the loader")
        if k in names:
            bad(n, "a name set twice")
        names.add(k)
        q = ""
        if v[:1] in ("'", '"'):
            q = v[0]
            if len(v) < 2 or v[-1] != q:
                bad(n, "a quote that does not close on its line (multi-line values are refused)")
            v = v[1:-1]
        enc = v.startswith("encrypted:")
        if enc:
            if len(v) == 10:
                bad(n, "an empty encrypted value")
            if not re.match(r"^[A-Za-z0-9+/=]+$", v[10:]):
                bad(n, "an encrypted value that is not base64")
            out.append("%s='%s'" % (k, v))
            continue
        if re.search(r"[$`\\'\"]", v):
            bad(n, "a plain value with $ ` \\ or a quote (dotenvx would expand or run it)")
        if not q and re.search(r"[ #]", v):
            bad(n, "an unquoted value with a space or #")
        out.append("%s=%s%s%s" % (k, q, v, q))
    return ("\n".join(out) + "\n").encode() if out else b""


def env_copy(rel):
    """Read rel without following a symlink on its path, check it, copy it; the copy's path."""
    if len(ENV_DIR) > 16:
        die(61, "shape: more than 16 env files")
    parts = rel.split("/")
    try:
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        for d in parts[:-1]:
            nd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nd
        f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
    except OSError:
        die(65, "env-file %s: missing, or a symlink on its path" % rel)
    st = os.fstat(f)
    if not stat.S_ISREG(st.st_mode) or st.st_size > (1 << 20):
        os.close(f)
        die(65, "env-file: not a regular file of at most 1 MiB")
    with os.fdopen(f, "rb") as fh:
        data = fh.read(st.st_size + 1)
    if len(data) != st.st_size:
        die(65, "env-file: changed while it was read")
    out = env_check(rel, data)
    if not ENV_DIR:
        base = os.path.join(OPSTATE, "stackenv")
        try:
            os.mkdir(base, 0o700)
        except FileExistsError:
            pass
        bst = os.lstat(base)
        if not stat.S_ISDIR(bst.st_mode) or bst.st_uid != os.getuid() or bst.st_mode & 0o077:
            die(65, "env-copy: the private folder is not private")
        ENV_DIR.append(tempfile.mkdtemp(prefix="run.", dir=base))
    sub = os.path.join(ENV_DIR[0], str(len(ENV_DIR) - 1))
    os.mkdir(sub, 0o700)
    ENV_DIR.append(sub)
    path = os.path.join(sub, parts[-1])
    w = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.write(w, out)
    os.close(w)
    return path


def env_clean():
    if ENV_DIR:
        import shutil
        shutil.rmtree(ENV_DIR[0], ignore_errors=True)
        del ENV_DIR[:]


def stack_tools(docker=True):
    dx = trusted_file(policy("MOADIX_STACK_DOTENVX") or os.path.join(SHIM, "dotenvx"))
    if not dx:
        die(62, "dotenvx-not-trusted")
    dk = None
    if docker:
        dk = trusted_file(os.path.join(SHIM, "docker"))
        if not dk:
            die(62, "docker-not-trusted")
    return dx, dk


def docker_cfg():
    d = os.path.join(OPSTATE, "docker")
    try:
        st = os.lstat(d)
    except OSError:
        die(63, "docker-config-not-private")
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        die(63, "docker-config-not-private")
    try:
        cur = open(os.path.join(d, "config.json")).read().strip()
    except OSError:
        die(63, "docker-config-missing")
    if cur != "{}":
        die(63, "docker-config-not-empty")
    plug = os.path.join(d, "cli-plugins")
    if not os.path.isdir(plug):
        die(63, "no-compose-plugin")
    for n in os.listdir(plug):
        if n != "docker-compose" or not trusted_file(os.path.join(plug, n)):
            die(63, "compose-plugin-not-trusted")
    return d


def forms(k):
    b = k.encode()
    b64 = base64.b64encode(b).decode()
    return [k, b.hex(), b.hex().upper(), b64, b64.rstrip("="), b64.rstrip("=").replace("+", "-").replace("/", "_")]


def holds_key(text, k):
    return any(f and f in text for f in forms(k))


def clean_env(extra):
    e = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": pwd.getpwuid(os.getuid()).pw_dir}
    e.update(extra)
    return e


def stack_run(argv):
    if len(argv) < 7 or not argv[0].startswith("moadix-stack") or not env_name_ok(argv[2]) or \
            argv[3] not in ("merge", "stdio") or argv[4] != "--":
        die(2, "usage: stack-run <moadix-stack...> <account> <DOTENV_PRIVATE_KEY...> merge|stdio -- dotenvx run ... "
               "-- docker compose ...")
    svc, acct, envname, mode, a = argv[0], argv[1], argv[2], argv[3], argv[5:]
    dash = stack_shape(a)
    dx, dk = stack_tools()
    cfg = docker_cfg()
    ca, i = [dx, "run"], 2
    while i < dash:  # advisor point 1: the env files checked and copied before the key is read
        v, j = opt_value(a, i, "-f", "--env-file")
        if v is not None:
            ca += ["-f", env_copy(v)]
            i = j + 1
        else:
            ca.append(a[i])
            i += 1
    ca += ["--", dk] + a[dash + 2:]
    key = secret_value(svc, acct)
    env = clean_env(dict(DOTENVX_OFF, DOCKER_CONFIG=cfg, **{envname: key}))
    stdio = mode == "stdio"
    sys.stdout.flush()
    if stdio:
        p = subprocess.run(ca, env=env, stdin=sys.stdin, stdout=sys.stdout, stderr=subprocess.PIPE)
        out = p.stderr
    else:
        p = subprocess.run(ca, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout
    env_clean()
    text = out[:8 << 20].decode("utf-8", "replace")
    withheld = holds_key(text, key)
    dst = sys.stderr if stdio else sys.stdout
    dst.write("output withheld: it contained a secret\n" if withheld else text)
    dst.flush()
    rc = p.returncode if p.returncode >= 0 else 128 - p.returncode
    sys.stderr.write("moadix-signer: ran exit=%d withheld=%d\n" % (rc, int(withheld)))
    sys.stderr.flush()
    return rc


def stack_check(argv):
    if len(argv) < 4 or not argv[0].startswith("moadix-stack") or not env_name_ok(argv[2]):
        die(2, "usage: stack-check <moadix-stack...> <account> <DOTENV_PRIVATE_KEY...> <env file>...")
    if not all(rel_file(f) for f in argv[3:]):
        die(61, "shape: an env file outside the product")
    dx, _ = stack_tools(docker=False)
    copies = [env_copy(f) for f in argv[3:]]  # advisor point 1: before the key is read
    key = secret_value(argv[0], argv[1])
    bad = 0
    for f, c in zip(argv[3:], copies):
        p = subprocess.run([dx, "get", "-f", c], env=clean_env(dict(DOTENVX_OFF, **{argv[2]: key})),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        enc = p.stdout.count(b"encrypted:")
        if p.returncode or enc:
            print("BAD %s exit=%d encrypted=%d" % (f, p.returncode, enc))
            bad = 1
    env_clean()
    if not bad:
        print("OK")
    return bad


def init():
    if os.path.exists(KEY):
        die(20, "already-initialised")
    os.makedirs(os.path.dirname(KEY), exist_ok=True)
    subprocess.run([OSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", KEY], check=True,
                   capture_output=True)
    os.chmod(KEY, 0o600)
    print("OK pin=%s" % pin_of())
    print(pub())
    return 0


def verify(pem):
    with tempfile.TemporaryDirectory() as d:
        for ln in sys.stdin:
            parts = ln.split()
            if len(parts) != 2:
                print("bad")
                continue
            m, s = os.path.join(d, "m"), os.path.join(d, "s")
            with open(m, "w") as f:
                f.write(MAGIC + parts[0])
            try:
                sig = base64.b64decode(parts[1], validate=True)
            except (ValueError, binascii.Error):
                print("bad")
                continue
            with open(s, "wb") as f:
                f.write(sig)
            r = subprocess.run([OSSL, "dgst", "-sha256", "-verify", pem, "-signature", s, m], capture_output=True,
                               text=True)
            print("ok" if "Verified OK" in r.stdout else "bad")
    return 0


USAGE = "usage: init|pubkey|countersign|verify --pub <pem>|secret-put|secret-get|secret-check|secret-match " \
        "<svc> <acct>|stack-run|stack-check"


def main(argv):
    if os.path.exists(os.path.join(HERE, "signer-off")):
        die(3, "signer-off")
    if not argv:
        die(2, USAGE)
    c = argv[0]
    if c == "verify":
        if len(argv) != 3 or argv[1] != "--pub":
            die(2, "usage: verify --pub <pem>")
        return verify(argv[2])
    is_secret = c in ("secret-put", "secret-get", "secret-check", "secret-match")
    is_stack = c in ("stack-run", "stack-check")
    if is_secret or is_stack:
        log_call(argv)
    if (c in ("init", "countersign") or is_secret or is_stack) and os.path.exists(os.path.join(HERE, "sandboxed")):
        die(60, "sandboxed")
    if is_secret and (len(argv) != 3 or not NAMES.match(argv[1]) or not ACCT.match(argv[2])):
        die(2, "usage: secret-* <moadix-stack...|moadix-github-readonly> <account>")
    if is_stack and (len(argv) < 3 or not NAMES.match(argv[1]) or not ACCT.match(argv[2])):
        die(2, "usage: stack-* <moadix-stack...> <account> ...")
    if is_secret:
        return secret(c, argv[1], argv[2])
    if c == "stack-run":
        return stack_run(argv[1:])
    if c == "stack-check":
        return stack_check(argv[1:])
    if c == "init":
        return init()
    if c == "pubkey":
        load_key()
        print(pub())
        return 0
    if c == "countersign":
        return countersign()
    die(2, USAGE)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Die as e:
        sys.stdout.write("ERR %s\n" % e.msg)
        sys.stdout.flush()
        sys.exit(e.rc)
