"""0.9.17 (GF-10, docs/DESIGN-stack-control.md, decided by the operator 2026-12-06): operator-free stack control.

`/moadix:stack start|stop|restart|status` is a gate command the AGENT calls, with no operator code (answer 1). The
PreToolUse hook sees the call and starts this module's worker in the background; the result is
.sdlc/cache/stack.json, which the agent reads. The commands are the operator's 6b runbook's, adopted as `stack:` in
.sdlc/product.yaml:

  stack:
    project: task-tracker
    start:   [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, up, -d, --build, --wait]
    stop:    [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, stop]
    status:  [dotenvx, run, -f, env/local.env, --no-native, --, docker, compose, -p, task-tracker, ps, --status,
              running, --services]
    secrets:
      - env: DOTENV_PRIVATE_KEY_LOCAL     # the one secret: the dotenvx private key (answer 2)
        keychain: moadix-stack            # Keychain service; the account is the product id
    ready: http://localhost:3000/         # optional; status asks it

ADOPT (validate) refuses a command that is not in the approved 6b runbook (compared after removing
`-fk env/.env.keys`), a program other than docker or dotenvx from the trusted directories, any shell, a Compose
subcommand other than up, stop, start, restart, down (never with -v) or ps, a project name the gate's own stacks use
(moadix-*, *-test), and any secret but one dotenvx key. Restart is stop, then start.

The worker runs OUTSIDE the sandbox, in the gate's process, as PARK does: from the product root, with a minimal PATH
(the trusted directories) and HOME. The key is read from the login Keychain through the signer (0.11, F11) and put in the
child's environment only: never argv, a file, the journal, evidence or the reply. Output that holds the key (raw,
base64 or hex) is withheld; other output is returned as a bounded tail, redacted by check_exec.redact.

Before start or restart: a clean committed tree (the commit is named), phase 6b approved and passed, one stack
command at a time, at most 30 starts an hour. Each run is a journal line `STACK <verb>` (gate/auto.py), countersigned
by the next operator code; it holds the verb, the commit, the exit code and for status the services, never output.

Once `stack:` is adopted the Bash hook (side_door) refuses docker inspect/exec/cp/export/commit and compose
exec/config/cp against the stack, and dotenvx run/get/decrypt with the stack's files (answer 4).

    python3 -I gate/stack.py <root> <verb>          the worker (started by start())
"""
import base64
import contextlib
import fcntl
import json
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
FIXTURE = os.path.exists(os.path.join(HERE, "_testguard.py"))
VERBS = ("start", "stop", "restart", "status", "drill", "offsite")  # 0.11 (item 3): drill, offsite
PROGRAMS = ("docker", "dotenvx")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "env", "xargs"}
COMPOSE_SUBS = ("up", "stop", "start", "restart", "down", "ps")
ROLE_SUBS = {"start": ("up", "start"), "stop": ("stop", "down"), "status": ("ps",),
             # 0.11 (item 3): the backup roles run a command inside a service, never a shell of the agent's
             "backup": ("exec", "run"), "restore": ("exec", "run"), "verify": ("exec", "run"), "offsite": ("run", "exec")}
BACKUP_ROLES = ("backup", "restore", "verify", "offsite")
ROLES = ("start", "stop", "status") + BACKUP_ROLES
KEYS = ("project", "start", "stop", "status", "secrets", "ready") + BACKUP_ROLES
TIMEOUTS = {"start": 600, "stop": 120, "status": 30, "backup": 1800, "restore": 1800, "verify": 300, "offsite": 120}
EXEC_OPTS = {"exec": ("-T", "--no-TTY"), "run": ("--rm", "-T", "--no-TTY", "--no-deps")}
MAX_STARTS = 30
TAIL_LINES = 40
TAIL_BYTES = 8000
PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
DOTENV_KEY = re.compile(r"^DOTENV_PRIVATE_KEY(?:_[A-Z0-9_]+)?$")
SERVICE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
READY = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:/[^\s]*)?$")
META = re.compile(r"[$`;|&<>\n\\]|\*|\?")
SKILL = r"^/?(?:moadix:)?%s(?:\s|$)"


class SpecError(Exception):
    pass


# ---------------------------------------------------------------- the call
def command_args(tool, tool_input, name):
    """The argument text of a `/moadix:<name>` call (Skill or SlashCommand), or None when the call is not one."""
    ti = tool_input or {}
    rx = re.compile(SKILL % re.escape(name))
    if tool == "Skill":
        s = str(ti.get("skill") or "").strip()
        if rx.match(s):
            rest = s.split(None, 1)[1] if len(s.split(None, 1)) > 1 else ""
            return (str(ti.get("args") or "") + " " + rest).strip()
        return None
    if tool == "SlashCommand":
        s = str(ti.get("command") or "").strip()
        if rx.match(s):
            return s.split(None, 1)[1].strip() if len(s.split(None, 1)) > 1 else ""
    return None


def cache_path(root, name="stack.json"):
    return os.path.join(root, ".sdlc", "cache", name)


def read(root):
    try:
        with open(cache_path(root)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write(root, doc):
    p = cache_path(root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
    os.replace(p + ".tmp", p)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- the spec
def _trusted_dirs():
    from . import opcmd
    return opcmd._trusted_dirs()


def _resolve(prog, dirs):
    for d in dirs:
        exe = os.path.join(d, prog)
        if os.access(exe, os.X_OK):
            return exe
    return None


def _relfile(v, what):
    if not v or v.startswith(("/", "~")) or ".." in v.split("/"):
        raise SpecError("%s: the file %r must be a path inside the product" % (what, v))
    return os.path.normpath(v)


def _compose(argv, what, project, role):
    """Check `docker compose ...` (argv starts at docker). Returns the files it names."""
    if len(argv) < 2 or argv[1] != "compose":
        raise SpecError("%s: docker runs only as `docker compose ...`" % what)
    i, proj, files = 2, None, []
    while i < len(argv) and argv[i].startswith("-"):
        a = argv[i]
        name, _eq, val = a.partition("=")
        if name in ("-p", "--project-name", "-f", "--file", "--profile"):
            if not _eq:
                if i + 1 >= len(argv):
                    raise SpecError("%s: %s needs a value" % (what, name))
                val = argv[i + 1]
                i += 1
            if name in ("-p", "--project-name"):
                proj = val
            elif name in ("-f", "--file"):
                files.append(_relfile(val, what))
        else:
            raise SpecError("%s: the Compose option %r is not allowed (only -p, -f and --profile)" % (what, a))
        i += 1
    if i >= len(argv):
        raise SpecError("%s: no Compose subcommand" % what)
    sub, rest = argv[i], argv[i + 1:]
    from . import destroy  # advisor review of df537df: Compose also reads -f, -p and --env-file after the subcommand
    late = destroy.late_compose_globals(sub, rest)
    if late:
        raise SpecError("%s: %s" % (what, late))
    if role in BACKUP_ROLES and sub in ("exec", "run"):
        opts = []
        for a in rest:
            if not a.startswith("-"):
                break
            opts.append(a)
        bad = [a for a in opts if a not in EXEC_OPTS[sub]]
        if bad:
            raise SpecError("%s: `compose %s` takes only %s here (got %s)" % (what, sub, ", ".join(EXEC_OPTS[sub]), bad[0]))
        if sub == "exec" and not ({"-T", "--no-TTY"} & set(opts)):
            raise SpecError("%s: `compose exec` needs -T (no terminal: the gate reads its output as data)" % what)
        if sub == "run" and "--rm" not in opts:
            raise SpecError("%s: `compose run` needs --rm (no container is left behind)" % what)
        if len(rest) <= len(opts) + 1:
            raise SpecError("%s: `compose %s` names a service and the command to run in it" % (what, sub))
    elif sub not in COMPOSE_SUBS:
        raise SpecError("%s: the Compose subcommand %r is not allowed (only up, stop, start, restart, down without "
                        "-v, and ps; never exec, config, cp, run or logs)" % (what, sub))
    if sub not in ROLE_SUBS[role]:
        raise SpecError("%s uses `compose %s`; %s uses %s" % (what, sub, role, " or ".join(ROLE_SUBS[role])))
    if sub == "down" and any(a in ("-v", "--volumes") or a.startswith("--volumes=") or
                             re.match(r"^-[A-Za-z]*v", a) for a in rest):
        raise SpecError("%s: `down -v` removes the stack's volumes (the operator's data); it is never configured" %
                        what)
    if proj is None:
        raise SpecError("%s names no project (-p); the stack's commands name project %r" % (what, project))
    if proj != project:
        raise SpecError("%s names project %r, not the stack's project %r" % (what, proj, project))
    return files


def _command(argv, what, project, role, dirs):
    """(argv normalised, files it names). Raises SpecError."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, (str, int)) for a in argv):
        raise SpecError("%s must be a non-empty argv list" % what)
    argv = [str(a) for a in argv]
    prog = argv[0]
    if prog.rsplit("/", 1)[-1] in SHELLS:
        raise SpecError("%s runs %s: a shell is never run; give the argv of docker or dotenvx itself" % (what, prog))
    bad = [a for a in argv if META.search(a)]
    if bad:
        raise SpecError("%s has %r: shell syntax is never run (no shell runs the command)" % (what, bad[0]))
    if prog not in PROGRAMS:
        raise SpecError("%s runs %r; the gate runs docker or dotenvx only, from its trusted directories" % (what, prog))
    files = []
    if prog == "dotenvx":
        if len(argv) < 2 or argv[1] != "run":
            raise SpecError("%s: dotenvx runs only as `dotenvx run ... -- docker compose ...`" % what)
        if "--" not in argv:
            raise SpecError("%s: `dotenvx run` needs `--` before the docker command" % what)
        j = argv.index("--")
        i = 2
        while i < j:
            a = argv[i]
            name, _eq, val = a.partition("=")
            if name in ("-f", "--env-file"):
                if not _eq:
                    if i + 1 >= j:
                        raise SpecError("%s: %s needs a file" % (what, name))
                    val = argv[i + 1]
                    i += 1
                files.append(_relfile(val, what))
            elif a in ("-fk", "--env-keys-file") or name in ("-fk", "--env-keys-file"):
                raise SpecError("%s names a keys file (%s); the gate gives the key from the Keychain, so the "
                                "command names none" % (what, a))
            elif a in ("--no-native", "-q", "--quiet"):
                pass
            else:
                raise SpecError("%s: the dotenvx option %r is not allowed (only -f, --no-native and --quiet)" % (
                    what, a))
            i += 1
        if not files:
            raise SpecError("%s: dotenvx run names no -f file" % what)
        inner = argv[j + 1:]
        if not inner or inner[0] != "docker":
            raise SpecError("%s: after `--` dotenvx runs only docker" % what)
        files += _compose(inner, what, project, role)
    else:
        files += _compose(argv, what, project, role)
    for p in sorted({"dotenvx", "docker"} if prog == "dotenvx" else {"docker"}):
        if not _resolve(p, dirs):
            raise SpecError("%s: %s is not installed in any trusted directory (%s)" % (what, p, ", ".join(dirs) or
                                                                                    "none"))
    return argv, files


def validate(doc, root=None, st=None):
    """The checked spec, or SpecError. With `root`, each command must be in the approved 6b runbook (ADOPT)."""
    if not isinstance(doc, dict):
        raise SpecError("stack must be a mapping (project, start, stop, status, secrets, ready)")
    extra = sorted(k for k in doc if k not in KEYS)
    if extra:
        raise SpecError("stack: unknown key(s) %s (allowed: %s)" % (", ".join(extra), ", ".join(KEYS)))
    for k in ("project", "start", "stop", "status", "secrets"):
        if k not in doc:
            raise SpecError("stack.%s is missing" % k)
    project = str(doc.get("project") or "")
    if not PROJECT.fullmatch(project):
        raise SpecError("stack.project %r is not a Compose project name (lower-case letters, digits, - and _)" %
                        project)
    if project == "moadix" or project.startswith(("moadix-", "moadix_")) or project.endswith(("-test", "_test")):
        raise SpecError("stack.project %r is a name the gate's own stacks use (moadix-*, *-test); the live stack "
                        "has its own" % project)
    dirs = _trusted_dirs()
    spec = {"project": project, "files": []}
    for role in ROLES:
        if role in BACKUP_ROLES and doc.get(role) is None:
            continue
        argv, files = _command(doc.get(role), "stack.%s" % role, project, role, dirs)
        spec[role] = argv
        spec["files"] += [f for f in files if f not in spec["files"]]
    have = [r for r in ("backup", "restore", "verify") if r in spec]
    if have and len(have) != 3:
        raise SpecError("stack: backup, restore and verify come together (the drill runs all three); missing %s" %
                        ", ".join(r for r in ("backup", "restore", "verify") if r not in spec))
    secrets = doc.get("secrets")
    if not isinstance(secrets, list) or not secrets:
        raise SpecError("stack.secrets must list the one Keychain secret: the dotenvx private key")
    if len(secrets) != 1:
        raise SpecError("stack.secrets lists %d secrets; it holds exactly one: the dotenvx private key (the operator's "
                        "answer 2: one Keychain item per product)" % len(secrets))
    s = secrets[0]
    if not isinstance(s, dict) or set(s) != {"env", "keychain"}:
        raise SpecError("stack.secrets[0] must have exactly env: and keychain:")
    env, svc = str(s.get("env") or ""), str(s.get("keychain") or "")
    if not DOTENV_KEY.fullmatch(env):
        raise SpecError("stack.secrets[0].env %r: the only secret is the dotenvx private key (DOTENV_PRIVATE_KEY or "
                        "DOTENV_PRIVATE_KEY_<ENV>); the passwords stay encrypted in the env file" % env)
    if not SERVICE.fullmatch(svc):
        raise SpecError("stack.secrets[0].keychain %r is not a plain Keychain service name" % svc)
    if not any(spec[r][0] == "dotenvx" for r in ("start", "stop", "status") if r in spec):
        raise SpecError("stack.secrets names the dotenvx key, but no command runs dotenvx")
    spec["secrets"] = [{"env": env, "keychain": svc}]
    ready = doc.get("ready")
    if ready is not None:
        if not isinstance(ready, str) or not READY.fullmatch(ready):
            raise SpecError("stack.ready %r must be an http URL on this machine (localhost or 127.0.0.1)" % (ready,))
        spec["ready"] = ready
    if root is not None:
        cmds, where = runbook(root, st)
        for role in ROLES:
            if role not in spec:
                continue
            if spec[role] in cmds:
                continue
            if role in BACKUP_ROLES:  # D5: a product whose 6b closed before 0.11 writes its plan in sdlc/11-*.md
                c11, w11 = release_plan_commands(root)
                if spec[role] in c11:
                    continue
                where = "%s, nor %s" % (where, w11)
            raise SpecError("stack.%s (%s) is not a command of the approved 6b runbook (%s), compared after "
                            "removing `-fk env/.env.keys`" % (role, " ".join(spec[role]), where))
    return spec


# ---------------------------------------------------------------- the runbook
def approved_6b(st):
    """(commit, where) of the latest closed 6b in this state (the scope's, else the product's or a feature's)."""
    from . import pathmap, state
    lab = next(lab for _i, lab, name, _p in pathmap.PHASES if name == "Provisioning")
    best = None
    tables = [("this scope", st.get("phases") or []), ("the product", st.get("product_phases") or [])] + [
        ("feature %s" % f, ph) for f, ph in sorted((st.get("_feature_phases") or {}).items())]
    for name, phases in tables:
        for p in phases:
            if p.get("label") == lab and p.get("status") in state.DECIDED and p.get("commit") and (
                    best is None or (p.get("seq") or 0) > (best[2] or 0)):
                best = (p["commit"], name, p.get("seq"))
    return (best[0], best[1]) if best else (None, None)


def _strip_keys(toks):
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t in ("-fk", "--env-keys-file") and i + 1 < len(toks) and toks[i + 1].rsplit("/", 1)[-1] == ".env.keys":
            i += 2
            continue
        if t.startswith(("-fk=", "--env-keys-file=")) and t.rsplit("/", 1)[-1] == ".env.keys":
            i += 1
            continue
        out.append(t)
        i += 1
    return out


def runbook_commands(text):
    """Every command written in a document as inline code or in a fenced block, as token lists, -fk removed."""
    cands = []
    fenced = re.compile(r"^```[^\n]*\n(.*?)^```", re.S | re.M)
    for m in fenced.finditer(text):
        body = re.sub(r"\\\n\s*", " ", m.group(1))
        cands += body.splitlines()
    rest = fenced.sub("", text)
    cands += re.findall(r"`([^`\n]+)`", rest)
    out = []
    for c in cands:
        c = c.strip()
        if c.startswith("$ "):
            c = c[2:]
        try:
            toks = shlex.split(c, comments=True)
        except ValueError:
            continue
        if toks:
            out.append(_strip_keys(toks))
    return out


def runbook(root, st=None):
    """(commands, where) from the 6b documents at 6b's approved commit. Raises SpecError when 6b is not approved."""
    from . import state
    if st is None:
        st, problems = state.current_state(root)
        if problems:
            raise SpecError("the gate state failed its integrity check")
    commit, _scope = approved_6b(st)
    if not commit:
        raise SpecError("phase 6b is not approved, so there is no approved runbook to compare the stack's commands "
                        "with; ADOPT stack: after APPROVE 6b")
    p = subprocess.run([state.GIT, "-C", root, "ls-tree", "--name-only", commit, "sdlc/"], capture_output=True,
                       text=True, timeout=20)
    docs = [x for x in p.stdout.splitlines() if re.match(r"^sdlc/06b-[^/]*\.md$", x)]
    if p.returncode != 0 or not docs:
        raise SpecError("no sdlc/06b-*.md at 6b's approved commit %s" % commit[:12])
    cmds = []
    for d in docs:
        q = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (commit, d)], capture_output=True, text=True,
                           timeout=20)
        cmds += runbook_commands(q.stdout)
    return cmds, "%s at 6b's approved commit %s" % (", ".join(docs), commit[:12])


def release_plan_commands(root):
    """(commands, where) of the committed sdlc/11-*.md documents at HEAD (decision D5: the backup plan of a product
    whose 6b closed before 0.11)."""
    from . import state
    p = subprocess.run([state.GIT, "-C", root, "ls-tree", "--name-only", "HEAD", "sdlc/"], capture_output=True,
                       text=True, timeout=20)
    docs = [x for x in p.stdout.splitlines() if re.match(r"^sdlc/11-[^/]*\.md$", x)]
    cmds = []
    for d in docs:
        q = subprocess.run([state.GIT, "-C", root, "show", "HEAD:%s" % d], capture_output=True, text=True, timeout=20)
        cmds += runbook_commands(q.stdout)
    return cmds, "%s at HEAD" % (", ".join(docs) or "no sdlc/11-*.md")


# ---------------------------------------------------------------- the adopted spec
def configured(root):
    """The raw `stack:` mapping of .sdlc/product.yaml, or None."""
    from . import state
    from .v1 import hlib
    try:
        doc = hlib.load_yaml(state.paths(root)["product"]) or {}
    except Exception:  # noqa: BLE001 (no stack is configured when the file cannot be read)
        return None
    s = doc.get("stack") if isinstance(doc, dict) else None
    return s if isinstance(s, dict) else None


def load(root):
    """(spec, reason): the adopted stack, checked again as it runs."""
    from . import adopt
    raw = configured(root)
    if raw is None:
        return None, ("this product has no `stack:` in .sdlc/product.yaml: the agent proposes it in "
                      ".sdlc-proposals/product.yaml from the 6b runbook's start, stop and status commands, and the "
                      "operator adopts it with ADOPT <code>")
    if not adopt.adopted(root, os.path.join(".sdlc", "product.yaml")):
        return None, (".sdlc/product.yaml is not what ADOPT recorded (it was edited outside ADOPT), so its `stack:` "
                      "is not run; the operator ADOPTs it again")
    try:
        return validate(raw), None
    except SpecError as e:
        return None, "the adopted stack: no longer passes its rules: %s" % e


def product_id(root):
    from . import state
    try:
        return str(state.load_product(root)["product"])
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- the Keychain
def security_bin():
    if FIXTURE and os.environ.get("MOADIX_TEST_SECURITY"):
        return os.environ["MOADIX_TEST_SECURITY"]
    return "/usr/bin/security"


def signer_bin():
    """0.11 (F11): the stack secret is held by the signer (only its code signature reads the item; it refuses
    inside a sandbox). The installed one; a fixture's stub in the fixture's home."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "moadix-signer")


def setup_command(svc, pid):
    """What the operator types in Terminal to store the secret (it asks for the value, not shown)."""
    return '"%s" secret-put %s %s' % (signer_bin(), svc, pid)


MIGRATE = "cd ~/moadix && /usr/bin/python3 managed/secret_migrate.py"


# 0.11 review, point 7: the stack's key never enters a gate process. The signer starts every dotenvx command itself
# (stack-run) with the key in that child's environment only, and checks decryption (stack-check) without printing.
# A command of docker alone needs no key and runs here as before. SIGNER_CTX is (service, account, env name) for the
# run in progress (the worker sets it; drill's commands read it).
SIGNER_CTX = None
WITHHELD_BY_SIGNER = "output withheld: it contained a secret"
RAN = re.compile(r"\n?moadix-signer: ran exit=(-?\d+) withheld=([01])\n?$")


def signer_argv(argv, mode):
    """The argv that runs `argv`: through the signer when it starts dotenvx (mode merge or stdio), else unchanged."""
    if argv and argv[0] == "dotenvx" and SIGNER_CTX:
        svc, pid, env = SIGNER_CTX
        return [signer_bin(), "stack-run", svc, pid, env, mode, "--"] + list(argv)
    return list(argv)


def signer_result(text):
    """(text without the signer's last line, ran, withheld). ran False: the signer refused (its ERR line is the text)."""
    m = RAN.search(text or "")
    if not m:
        return text, False, False
    return text[:m.start()], True, m.group(2) == "1"


def secret_state(svc, pid):
    """'ok' (the signer holds it), 'legacy' (made by `security`, readable by any caller of /usr/bin/security),
    'other-signer' (stored by an earlier build of the signer, which a changed build cannot read: advisor review,
    point 3), 'missing', or 'unknown'. Never reads the value into this process."""
    try:
        p = subprocess.run([signer_bin(), "secret-check", svc, pid], capture_output=True, text=True, timeout=20,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    out = p.stdout.strip()
    if p.returncode == 0 and out == "OK":
        return "ok"
    if out == "ERR not-readable":
        return "legacy"
    if out == "ERR not-readable-other-signer":
        return "other-signer"
    if out == "ERR not-found":
        return "missing"
    return "unknown"


def restore_steps(svc, pid):
    """What to do with an item an earlier signer build stored (advisor review, point 3)."""
    return ("was stored by an earlier build of the signer; this build cannot read it (the Keychain ties an item to the "
            "program's code signature). Store it again once in Terminal, the value from your password manager: "
            "`/usr/bin/security delete-generic-password -s %s -a %s`, then `%s`" % (svc, pid, setup_command(svc, pid)))


def item_present(svc, pid):
    """True/False: the Keychain item is there, asked WITHOUT -w (its value is never read)."""
    try:
        p = subprocess.run([security_bin(), "find-generic-password", "-s", svc, "-a", pid], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0


def keychain_line(root):
    """(ok, text) for the doctor and STATUS, or None when the product has no `stack:`."""
    raw = configured(root)
    if raw is None:
        return None
    pid = product_id(root) or "?"
    try:
        svc = str((raw.get("secrets") or [{}])[0].get("keychain") or "moadix-stack")
    except (AttributeError, IndexError, TypeError):
        svc = "moadix-stack"
    held = secret_state(svc, pid)
    if held == "ok":
        return True, "Keychain item %s/%s present, held by the signer (its value is not read here)" % (svc, pid)
    if held == "other-signer":
        return False, "Keychain item %s/%s %s" % (svc, pid, restore_steps(svc, pid))
    if held == "legacy" or (held != "missing" and item_present(svc, pid)):
        return False, ("Keychain item %s/%s was made by `security add-generic-password`, so any program that runs "
                       "/usr/bin/security reads it without a prompt (0.11, F11). Move it to the signer once in "
                       "Terminal: `%s %s`" % (svc, pid, MIGRATE, pid))
    return False, ("Keychain item %s/%s MISSING: store the dotenvx key once in Terminal with `%s` (it asks for the "
                   "value, not shown)" % (svc, pid, setup_command(svc, pid)))


# ---------------------------------------------------------------- the call (hook side)
def _phase_ok(st):
    """None when the stack may start in this state, else the reason."""
    from . import pathmap, state
    lab = next(lab for _i, lab, name, _p in pathmap.PHASES if name == "Provisioning")
    phases = st.get("phases") or []
    cur = st.get("current_phase_id")
    six = next((p for p in phases if p.get("label") == lab), None)
    if six is not None:
        if six.get("status") not in state.DECIDED:
            return "phase 6b is not approved; the live stack starts from phase 7 on, after APPROVE 6b"
        if cur is not None and cur <= six["id"]:
            return "the current phase is %s; the live stack starts from phase 7 on" % st.get("current_phase")
        return None
    commit, _w = approved_6b(st)
    return None if commit else "phase 6b is not approved anywhere in this product; the live stack starts after it"


def _starts_path(root):
    return cache_path(root, "stack-starts.json")


def _recent_starts(root, now):
    try:
        with open(_starts_path(root)) as f:
            xs = [float(x) for x in json.load(f)]
    except (OSError, ValueError, TypeError):
        xs = []
    return [x for x in xs if now - x < 3600]


def start(cwd, args):
    """The deny reason, or None when the worker was started. Never raises."""
    try:
        from . import state, verify
        root = state.find_root(cwd)
        if not root:
            return "/moadix:stack runs in a MOADIX product"
        st, problems = state.current_state(root)
        if problems:
            return "/moadix:stack: the gate state failed its integrity check"
        verb = (args or "").strip()
        if verb not in VERBS:
            return "/moadix:stack takes one verb: start, stop, restart, status, drill or offsite (got %r)" % verb
        _spec, why = load(root)
        if why:
            return "/moadix:stack: " + why
        need = {"drill": ("backup", "restore", "verify"), "offsite": ("offsite",)}.get(verb, ())
        missing = [r for r in need if r not in _spec]
        if missing:
            return ("/moadix:stack %s: the adopted stack: has no %s command; the agent proposes it from the backup "
                    "plan's commands (sdlc/06b-*.md, or sdlc/11-*.md) and the operator ADOPTs it" % (
                        verb, " and ".join(missing)))
        from . import livestacks  # 0.11 (item 1, D1): the hook protects every adopted stack on this Mac
        livestacks.register(root, _spec["project"])
        os.makedirs(os.path.dirname(cache_path(root)), exist_ok=True)
        with open(cache_path(root, "stack.lock"), "a") as lk:
            try:
                fcntl.flock(lk.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return "/moadix:stack: another stack command is being started; read .sdlc/cache/stack.json"
            old = read(root) or {}
            if old.get("status") == "running" and _alive(old.get("pid")):
                return ("/moadix:stack: a stack command is running (%s, started %s); one at a time: read "
                        ".sdlc/cache/stack.json until its status is not running" % (old.get("verb"), old.get("started")))
            if verb in ("start", "restart", "drill"):
                why = _phase_ok(st)
                if why:
                    return "/moadix:stack %s: %s" % (verb, why)
                try:
                    dirty = verify.dirty(root)
                except Exception as e:  # noqa: BLE001
                    return "/moadix:stack %s: git could not say whether the tree is clean (%s)" % (verb, e)
                if dirty:
                    return ("/moadix:stack %s runs the committed tree with the live secrets, and the gate names that "
                            "commit: commit first (uncommitted: %s)" % (verb, ", ".join(sorted(dirty)[:5])))
                from . import stackpin  # 0.11 (item 2): every file Compose reads, ignored ones included
                why = stackpin.refusal(root, _spec)
                if why:
                    return "/moadix:stack %s: %s" % (verb, why)
                now = time.time()
                recent = _recent_starts(root, now)
                if len(recent) >= MAX_STARTS:
                    return ("/moadix:stack %s: %d starts in the last hour; at most %d an hour, so a loop cannot thrash "
                            "the operator's machine. Wait, or ask the operator" % (verb, len(recent), MAX_STARTS))
                with open(_starts_path(root) + ".tmp", "w") as f:
                    json.dump(recent + [now], f)
                os.replace(_starts_path(root) + ".tmp", _starts_path(root))
            head = subprocess.run([state.GIT, "-C", root, "rev-parse", "HEAD"], capture_output=True,
                                  text=True).stdout.strip()
            _write(root, {"status": "running", "verb": verb, "commit": head, "started": _now(), "pid": None})
            log = open(cache_path(root, "stack.log"), "w")  # noqa: SIM115 (the worker's)
            w = subprocess.Popen([sys.executable, "-I", os.path.realpath(__file__), root, verb], cwd=root,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                                 close_fds=True)
            log.close()
            _write(root, {"status": "running", "verb": verb, "commit": head, "started": _now(), "pid": w.pid})
        return None
    except Exception as e:  # noqa: BLE001
        return "/moadix:stack could not start: %r" % (e,)


# ---------------------------------------------------------------- the worker
DEFAULT_PLUGIN_DIRS = ("/Applications/Docker.app/Contents/Resources/cli-plugins", "/usr/local/lib/docker/cli-plugins",
                       "/opt/homebrew/lib/docker/cli-plugins")


def _plugin_dirs():
    """The directories a trusted Compose plugin may live in (trusted-bin.yaml plugin_dirs). A fixture gate copy
    without the key links no plugin."""
    from .v1 import hlib
    p = os.path.join(HERE, "config", "trusted-bin.yaml")
    try:
        doc = hlib.load_yaml(p) or {}
    except Exception:  # noqa: BLE001
        doc = {}
    if "plugin_dirs" in doc:
        return [str(d) for d in doc.get("plugin_dirs") or []]
    return [] if FIXTURE else list(DEFAULT_PLUGIN_DIRS)


def docker_config():
    """(DOCKER_CONFIG directory, error). 0.11 (item 2, F1): the worker never reads the operator's ~/.docker, which a
    container could have written; it runs Docker with a gate-owned config whose only plugin is a trusted Compose."""
    from . import livestacks
    d = os.path.join(livestacks.opstate_dir(), "docker")
    plug = os.path.join(d, "cli-plugins")
    try:
        os.makedirs(plug, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)  # 0.11 review, point 7: the signer's stack-run refuses a folder others can read
        cfg = os.path.join(d, "config.json")
        cur = None
        if os.path.isfile(cfg):
            with open(cfg) as f:
                cur = f.read().strip()
        if cur != "{}":
            with open(cfg + ".tmp", "w") as f:
                f.write("{}\n")
            os.replace(cfg + ".tmp", cfg)
    except OSError as e:
        return None, "the gate could not prepare its Docker settings in %s (%s)" % (d, e)
    dirs = [os.path.realpath(x) for x in _plugin_dirs()]
    if not dirs and FIXTURE:
        return d, None
    link = os.path.join(plug, "docker-compose")
    if os.path.lexists(link):
        real = os.path.realpath(link)
        if not any(real.startswith(x.rstrip("/") + "/") for x in dirs):
            return None, ("the gate's Compose plugin link %s points to %s, outside the trusted plugin directories (%s): "
                          "nothing ran. Something changed the gate's own settings; the operator checks it" % (
                              link, real, ", ".join(dirs)))
        return d, None
    for x in dirs:
        cand = os.path.join(x, "docker-compose")
        if os.access(cand, os.X_OK):
            os.symlink(os.path.realpath(cand), link)
            return d, None
    return None, "no Compose plugin in the trusted plugin directories (%s); nothing ran" % ", ".join(dirs)


def _keys_on_disk(root):
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [x for x in dns if x not in (".git", "node_modules", ".sdlc")]
        for fn in fns:
            if fn == ".env.keys" or fn.endswith(".env.keys"):
                out.append(os.path.relpath(os.path.join(dp, fn), root))
        if len(out) > 20:
            break
    return sorted(out)


def _env_files(spec):
    from . import stackpin
    out = []
    for r in ("start", "stop", "status"):
        _f, envf, _s, _a = stackpin._compose_args(spec[r])
        out += [x for x in envf if x not in out]
    return out


def _decrypts(root, spec, env, dirs):
    """(ok, detail): the Keychain key decrypts every env file the stack reads. The values are discarded unread:
    only the exit code and whether any value is still encrypted are looked at."""
    if not SIGNER_CTX:
        return False, "no stack secret is held by the signer"
    svc, pid, envname = SIGNER_CTX
    files = _env_files(spec)
    rc, out = _run([signer_bin(), "stack-check", svc, pid, envname] + files, root, env, 30 * max(1, len(files)))
    if rc == 0 and out.strip() == "OK":
        return True, ""
    bad = [ln for ln in out.splitlines() if ln.startswith(("BAD ", "ERR "))]
    return False, "; ".join(bad) or "the signer's check exited %s" % rc


def _forms(value):
    v = value.encode()
    b64 = base64.b64encode(v).decode()
    return {value, b64, b64.rstrip("="), base64.urlsafe_b64encode(v).decode().rstrip("="), v.hex(), v.hex().upper()}


def holds_secret(text, values):
    return any(f and f in text for v in values for f in _forms(v))


def _run(argv, root, env, timeout):
    """(exit code, combined output). The child is its own process group, killed whole on timeout."""
    try:
        p = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
    except OSError as e:
        return 127, str(e)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(p.pid, 9)
        out, _ = p.communicate()
        return 124, out.decode("utf-8", "replace") + "\n[timed out after %ds]" % timeout


def _ready(url):
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310 (localhost only, checked at ADOPT)
            return {"url": url, "http_status": r.status}
    except urllib.error.HTTPError as e:
        return {"url": url, "http_status": e.code}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "error": "%s: %s" % (type(e).__name__, str(e)[:120])}


def _journal(root, verb, payload):
    from . import auto
    with auto._locked(root):
        auto._append(root, "STACK %s" % verb, payload)
    if verb == "drill":  # 0.11 (item 3): .sdlc/backup/drills.md, rendered from the records
        with contextlib.suppress(Exception):
            from . import backup, state
            d = os.path.join(root, state.SDLC, "backup")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "drills.md"), "w") as f:
                f.write(backup.drills_md(state.current_state(root)[0]))
    with contextlib.suppress(Exception):  # the registry is rendered from the state; it never blocks the record
        from . import inbox, state
        inbox.render(root, state.current_state(root)[0])


def work(root, verb):
    global SIGNER_CTX
    SIGNER_CTX = None
    sys.path.insert(0, os.path.join(HERE, "v1"))
    sys.path.insert(0, os.path.dirname(HERE))
    import importlib
    with contextlib.suppress(ImportError):
        importlib.import_module("gate._testguard")  # exists only in test fixtures
    import check_exec
    from gate import state
    head = subprocess.run([state.GIT, "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    doc = {"status": "running", "verb": verb, "commit": head, "started": _now(), "pid": os.getpid()}
    _write(root, doc)
    payload = {"verb": verb, "commit": head}
    spec, why = load(root)
    values = []
    if why:
        doc.update(exit=None, error=why)
    else:
        pid = product_id(root) or ""
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + ":".join(_trusted_dirs()), "HOME": os.environ.get("HOME", "")}
        missing = []
        legacy = other = False
        for s in spec["secrets"]:
            st_ = secret_state(s["keychain"], pid)
            if st_ != "ok":
                missing.append(s)
                legacy = legacy or st_ == "legacy"
                other = other or st_ == "other-signer"
            else:
                SIGNER_CTX = (s["keychain"], pid, s["env"])
        if missing and other:
            s = missing[0]
            doc.update(exit=None, error="the Keychain item %s/%s %s; nothing ran" % (
                s["keychain"], pid, restore_steps(s["keychain"], pid)))
            payload["error"] = "keychain item from another signer build"
        elif missing and legacy:
            s = missing[0]
            doc.update(exit=None, error="the Keychain item %s/%s was made by `security add-generic-password`, so any "
                                        "program that runs /usr/bin/security reads it; nothing ran. The operator moves "
                                        "it to the signer once in Terminal: `%s %s`" % (s["keychain"], pid, MIGRATE, pid))
            payload["error"] = "keychain item legacy"
        elif missing:
            s = missing[0]
            doc.update(exit=None, error="the Keychain item %s/%s is missing, so nothing ran: the operator stores the "
                                        "dotenvx key once in Terminal with `%s` (it prompts for the value)" % (
                                            s["keychain"], pid, setup_command(s["keychain"], pid)))
            payload["error"] = "keychain item missing"
        dcfg, derr = docker_config() if not missing else (None, None)
        keys = _keys_on_disk(root) if not missing and verb in ("start", "restart", "drill") else []
        if not missing and derr:
            doc.update(exit=None, error=derr)
            payload["error"] = "docker settings"
        elif keys:
            ok, detail = _decrypts(root, spec, env, _trusted_dirs())
            if ok:
                doc.update(exit=None, error=(
                    "%s is on the disk, so nothing ran: an image the agent builds could copy it. The Keychain copy "
                    "of the key works (it decrypts %s). Save a second copy of %s in your password manager, then move "
                    "it off the disk; start runs once no .env.keys is in the product" % (
                        ", ".join(keys), ", ".join(_env_files(spec)), keys[0])))
                payload["error"] = "env-keys on disk; keychain key decrypts"
            else:
                doc.update(exit=None, error=(
                    "%s is on the disk, so nothing ran, and the Keychain item does NOT decrypt %s: do not move %s. "
                    "Store the right key first in Terminal with `%s` (it prompts for the value)" % (
                        ", ".join(keys), detail, keys[0], setup_command(spec["secrets"][0]["keychain"], pid))))
                payload["error"] = "env-keys on disk; keychain key does not decrypt"
        if missing or derr or keys:
            pass
        elif verb in ("drill", "offsite"):  # 0.11 (item 3)
            env["DOCKER_CONFIG"] = dcfg
            from . import drill as _drill
            upd, pupd, texts = (_drill.run if verb == "drill" else _drill.offsite)(root, spec, env, pid)
            del env
            text = "\n".join(texts)
            withheld = holds_secret(text, values) or WITHHELD_BY_SIGNER in text
            doc.update(upd)
            payload.update(pupd)
            if withheld:
                doc.update(output_withheld=True, output="output withheld: it contained a secret")
                payload["withheld"] = True
            else:
                doc["output"] = check_exec.bounded(text, lines=TAIL_LINES, nbytes=TAIL_BYTES)
        else:
            env["DOCKER_CONFIG"] = dcfg
            if verb in ("start", "restart") and "backup" in spec:  # 0.11 (item 3): an earlier drill's leftovers
                from . import drill as _drill
                with contextlib.suppress(Exception):
                    _ok, _t = _drill.retry_cleanup(root, spec, env, pid)
                    if _t:
                        payload["drill_cleanup"] = _t
            dirs = _trusted_dirs()
            steps, outs, rc = [], [], None
            signer_withheld, refused = False, None
            for step in (("stop", "start") if verb == "restart" else (verb,)):
                argv = signer_argv(spec[step], "merge")
                if argv[0] != signer_bin():
                    argv[0] = _resolve(argv[0], dirs) or argv[0]
                rc, out = _run(argv, root, env, TIMEOUTS[step])
                if argv[0] == signer_bin():
                    out, ran, w = signer_result(out)
                    signer_withheld = signer_withheld or w
                    if not ran:
                        refused = out.strip()
                steps.append({"verb": step, "exit": rc})
                outs.append(out)
                if rc != 0:
                    break
            del env
            text = "\n".join(outs)
            withheld = signer_withheld or holds_secret(text, values)
            if refused:
                doc["signer_refused"] = refused[:300]
            doc.update(exit=rc, steps=steps)
            payload.update(exit=rc, steps=steps)
            if withheld:
                doc.update(output_withheld=True, output="output withheld: it contained a secret")
                payload["withheld"] = True
            else:
                doc["output"] = check_exec.bounded(text, lines=TAIL_LINES, nbytes=TAIL_BYTES)
                if holds_secret(doc["output"], values):  # never, after the check above; kept as the last guard
                    doc.update(output_withheld=True, output="output withheld: it contained a secret")
            if verb == "status":
                services = []
                if not withheld and rc == 0 and "--services" in spec["status"]:
                    services = [ln.strip() for ln in text.splitlines() if re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$",
                                                                                   ln.strip())]
                doc["services"] = services
                payload["services"] = services
                if spec.get("ready"):
                    doc["ready"] = _ready(spec["ready"])
                    payload["ready"] = doc["ready"].get("http_status")
    try:
        _journal(root, verb, payload)
    except Exception as e:  # noqa: BLE001 (the run happened; say the record failed)
        doc["journal_error"] = "the journal line could not be written: %s" % e
    doc.update(status="done", finished=_now(), pid=None)
    if values and holds_secret(json.dumps(doc), values):  # the reply never holds the key, whatever went wrong
        doc = {k: v for k, v in doc.items() if k not in ("output", "error", "ready")}
        doc.update(output_withheld=True, output="output withheld: it contained a secret")
    _write(root, doc)
    return 0 if doc.get("exit") == 0 else 1


# ---------------------------------------------------------------- STATUS
def status_text(root):
    if configured(root) is None:
        return ""
    doc = read(root)
    if not doc:
        out = " Stack: no /moadix:stack command has run yet."
    elif doc.get("status") == "running":
        out = " Stack: /moadix:stack %s running since %s." % (doc.get("verb"), doc.get("started"))
    else:
        out = " Stack: last /moadix:stack %s at %s, exit %s, commit %s%s." % (
            doc.get("verb"), doc.get("finished"), doc.get("exit"), (doc.get("commit") or "?")[:12],
            "; output withheld (it held a secret)" if doc.get("output_withheld") else "")
    kl = keychain_line(root)
    if kl:
        out += " %s." % kl[1]
    from . import stackpin  # 0.11 (item 2): the pinned files and whether each still matches
    try:
        out += " " + " ".join(ln + "." for ln in stackpin.status_lines(root))
    except Exception as e:  # noqa: BLE001
        out += " stack pin: could not be read (%s)." % e
    with contextlib.suppress(Exception):  # 0.11 (item 3): a drill's cleanup that failed, until it succeeds
        from . import drill, livestacks
        left = os.path.join(livestacks.opstate_dir(), "drill", product_id(root) or "product", drill.STATE)
        if os.path.exists(left):
            with open(left) as f:
                lo = json.load(f)
            out += (" A restore drill's cleanup failed: the scratch project %s (with its volumes) or its dump is "
                    "still there; the next drill or start retries it." % lo.get("project"))
    return out


# ---------------------------------------------------------------- the hook's side doors (answer 4)
DOCKER_DOORS = {"inspect", "exec", "cp", "export", "commit"}
COMPOSE_DOORS = {"exec", "config", "cp"}


def _services(root):
    from . import opcmd
    from .v1 import hlib
    names, extra = set(), set()
    for f in opcmd.PARK_COMPOSE:
        p = os.path.join(root, f)
        if not os.path.isfile(p):
            continue
        try:
            svcs = (hlib.load_yaml(p) or {}).get("services") or {}
        except Exception:  # noqa: BLE001 (an unreadable compose file names no service; the fallback pattern applies)
            svcs = {}
        if isinstance(svcs, dict):
            for k, v in svcs.items():
                names.add(str(k))
                if isinstance(v, dict) and v.get("container_name"):
                    extra.add(str(v["container_name"]))
    return names, extra


def _container_rx(root, project):
    names, extra = _services(root)
    alts = "|".join(re.escape(n) for n in sorted(names)) if names else r"[A-Za-z0-9_.-]+"
    rx = r"^%s[-_](?:%s)[-_]\d+$" % (re.escape(project), alts)
    if extra:
        rx = r"(?:%s)|^(?:%s)$" % (rx, "|".join(re.escape(x) for x in sorted(extra)))
    return re.compile(rx)


def _norm(path, cwd, root):
    ab = os.path.normpath(os.path.join(cwd or root, os.path.expanduser(path)))
    return os.path.relpath(ab, root)


def side_door(a, cwd, cmd=""):
    """The deny reason when a Bash command (bashcls.analyse result) reaches the live stack's secrets, else None."""
    from . import state
    root = state.find_root(cwd) if cwd else None
    if not root:
        return None
    raw = configured(root)
    if raw is None:
        return None
    project = str(raw.get("project") or "")
    files = set()  # the env files the stack's dotenvx commands decrypt
    for role in ("start", "stop", "status"):
        argv = [str(x) for x in raw.get(role) or [] if isinstance(x, (str, int))]
        if not argv or argv[0] != "dotenvx":
            continue
        head = argv[:argv.index("--")] if "--" in argv else argv
        for i, t in enumerate(head):
            if t in ("-f", "--env-file") and i + 1 < len(head):
                files.add(os.path.normpath(head[i + 1]))
            elif t.startswith(("-f=", "--env-file=")):
                files.add(os.path.normpath(t.split("=", 1)[1]))
    why_pre = "SI-3 (the live stack's credentials): once `stack:` is adopted the agent never runs %s; it controls the " \
              "live stack only through /moadix:stack"
    if a.get("opaque") and cmd and project and re.search(r"\b(?:docker|podman|dotenvx)\b", cmd) and (re.search(r"(?<![A-Za-z0-9_-])%s(?![A-Za-z0-9_])" % re.escape(
            project), cmd) or any(f in cmd for f in files)):
        return why_pre % ("code the gate cannot see into (%s) that names the stack (%s)" % (a.get("opaque_why"),
                                                                                           project))
    crx = None
    for verb, args, ccwd in a.get("commands") or []:
        if verb in ("docker", "podman", "docker-compose"):
            argv = (["compose"] + list(args)) if verb == "docker-compose" else list(args)
            if argv and argv[0] == "compose":
                i, proj = 1, (a.get("resolved") or {}).get("COMPOSE_PROJECT_NAME")
                while i < len(argv) and argv[i].startswith("-"):
                    name, eq, val = argv[i].partition("=")
                    if name in ("-p", "--project-name", "-f", "--file", "--profile", "--env-file",
                                "--project-directory", "--ansi", "--progress", "--parallel"):
                        if not eq and i + 1 < len(argv):
                            val = argv[i + 1]
                            i += 1
                        if name in ("-p", "--project-name"):
                            proj = val
                    i += 1
                sub = argv[i] if i < len(argv) else ""
                if sub in COMPOSE_DOORS:
                    if proj is None:
                        return why_pre % ("`docker compose %s` without naming its project (-p): the default project "
                                          "can be the live stack %s; name the test stack's project with -p" % (
                                              sub, project))
                    if proj == project or bool(re.search(r"\$|`", proj)):
                        return why_pre % ("`docker compose %s` against the live stack's project %s" % (sub, project))
                continue
            sub, rest = (argv[1], argv[2:]) if argv[:1] == ["container"] and len(argv) > 1 else (
                (argv[0], argv[1:]) if argv else ("", []))
            if sub in DOCKER_DOORS:
                crx = crx or _container_rx(root, project)
                for t in rest:
                    if t.startswith("-"):
                        continue
                    name = t.split(":", 1)[0]
                    if re.search(r"\$|`", t):
                        return why_pre % ("`docker %s` on a container named only at run time (%s): name the test "
                                          "stack's container" % (sub, t))
                    if crx.match(name):
                        return why_pre % ("`docker %s` on the live stack's container %s" % (sub, name))
                    if re.match(r"^[0-9a-f]{12,64}$", name):
                        return why_pre % ("`docker %s` on a container given by ID (%s): name the test stack's "
                                          "container instead" % (sub, name))
        elif verb == "dotenvx":
            ops = [x for x in args if not x.startswith("-")]
            sub = ops[0] if ops else ""
            if sub in ("run", "get", "decrypt"):
                named = []
                for i, t in enumerate(args):
                    if t == "--":
                        break
                    if t in ("-f", "--env-file") and i + 1 < len(args):
                        named.append(args[i + 1])
                    elif t.startswith(("-f=", "--env-file=")):
                        named.append(t.split("=", 1)[1])
                for f in named:
                    if _norm(f, ccwd, root) in files or re.search(r"\$|`", f):
                        return why_pre % ("`dotenvx %s` with the live stack's file %s" % (sub, f))
    return None


if __name__ == "__main__":
    # run as the package's module, so its relative imports resolve (python3 -I adds no path of its own)
    sys.path.insert(0, os.path.dirname(HERE))
    from gate import stack as _stack
    sys.exit(_stack.work(os.path.realpath(sys.argv[1]), sys.argv[2]))
