"""0.9.9 (round 0.9 rows 7 and 9, ruled 2026-12-05; task-tracker MF-69, MF-45, MF-38, MF-39, MF-40): the images the
gate's own test runs use.

By default the tests gate and Stryker run on the gate's pinned images (node:24-slim, node:24-bookworm) and the one
service container, postgres:17. A product that ships other images says so in product-tools.yaml, and the gate
builds them from the product's own Dockerfiles at HEAD, under the same build rules as every gate build (pinned FROM,
pinned OS packages, no secrets, the build proxy), and check-trivy scans them like the other images it builds:

    tests:
      command: [npx, vitest, run]
      runner:                       # the image the suite (and Stryker) runs in: needs sh, node and npm
        build:
          context: .
          dockerfile: Dockerfile
          target: test
      services:
        - postgres                  # the gate's postgres:17, as before
        - name: postgres            # or: the gate's postgres service (alias, port, env, data), on the product's image
          build:
            dockerfile: compose/db.Dockerfile
          user: "70:70"             # the image's own database user (Alpine's postgres is 70, Debian's 999)

Every run names the images it used in its notes, and when the gate's default image is used where the product's
Dockerfiles or compose files name another major version of Node or PostgreSQL, a WARN note says so.
"""
import os
import re

STAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
USER = re.compile(r"^[1-9]\d{0,5}:[1-9]\d{0,5}$")


def _build(b, where, probs):
    if not isinstance(b, dict):
        probs.append("%s.build must be a mapping (context, dockerfile, target)" % where)
        return None
    for k in b:
        if k not in ("context", "dockerfile", "target"):
            probs.append("%s.build.%s is refused (context, dockerfile and target only)" % (where, k))
    ctx, df = str(b.get("context") or "."), str(b.get("dockerfile") or "Dockerfile")
    for what, v in (("context", ctx), ("dockerfile", df)):
        if v.startswith("/") or ".." in v.split("/") or "://" in v:
            probs.append("%s.build.%s %s is outside the repository" % (where, what, v))
    tgt = b.get("target")
    if tgt is not None and not STAGE.match(str(tgt)):
        probs.append("%s.build.target %r is not a stage name" % (where, tgt))
    return ctx, df, (str(tgt) if tgt else None)


def runner(pt, probs=None):
    """(context, dockerfile, target) of tests.runner.build, else None."""
    probs = [] if probs is None else probs
    r = ((pt or {}).get("tests") or {}).get("runner")
    if r is None:
        return None
    if not isinstance(r, dict) or "build" not in r or set(r) - {"build"}:
        probs.append("tests.runner takes one key, build: {context, dockerfile, target}")
        return None
    return _build(r["build"], "tests.runner", probs)


def services(pt, known, probs=None):
    """[(name, build or None, user or None)] of tests.services. `known`: the gate's service names."""
    probs = [] if probs is None else probs
    out = []
    for n, item in enumerate(((pt or {}).get("tests") or {}).get("services") or [], 1):
        if isinstance(item, str):
            name, b, user = item, None, None
        elif isinstance(item, dict):
            name = str(item.get("name") or "")
            for k in item:
                if k not in ("name", "build", "user"):
                    probs.append("tests.services entry %d: %s is refused (name, build and user only)" % (n, k))
            b = _build(item["build"], "tests.services entry %d" % n, probs) if "build" in item else None
            user = item.get("user")
            if user is not None and not USER.match(str(user)):
                probs.append("tests.services entry %d: user %r is not uid:gid (not root)" % (n, user))
                user = None
        else:
            probs.append("tests.services entry %d must be a service name or a mapping" % n)
            continue
        if name not in known:
            probs.append("tests.services names %r, which is not one of the gate's service containers (%s)" % (
                name, ", ".join(sorted(known))))
            continue
        out.append((name, b, str(user) if user else None))
    return out


def validate(pt, known):
    probs = []
    runner(pt, probs)
    services(pt, known, probs)
    return probs


def build_targets(pt, known):
    """[(what, context, dockerfile, target)] for check-trivy: the test images the gate builds."""
    out = []
    r = runner(pt)
    if r:
        out.append(("test runner image (%s%s)" % (os.path.normpath(os.path.join(r[0], r[1])),
                                                   " target %s" % r[2] if r[2] else ""),) + r)
    for name, b, _u in services(pt, known):
        if b:
            out.append(("test service %s (%s%s)" % (name, os.path.normpath(os.path.join(b[0], b[1])),
                                                     " target %s" % b[2] if b[2] else ""),) + b)
    return out


NODE = re.compile(r"(?:^|[/\s\"'])node:(\d+)(?:[.\-@:\s\"']|$)", re.M)
POSTGRES = re.compile(r"(?:^|[/\s\"'])postgres:(\d+)(?:[.\-@:\s\"']|$)", re.M)


def shipped_majors(files):
    """{"node": {major: where}, "postgres": {...}} from the product's Dockerfiles and compose files
    ({path: text})."""
    out = {"node": {}, "postgres": {}}
    for path, text in sorted(files.items()):
        for kind, rx in (("node", NODE), ("postgres", POSTGRES)):
            for m in rx.finditer(text):
                out[kind].setdefault(m.group(1), "%s:%d" % (path, text.count("\n", 0, m.start()) + 1))
    return out


def major_of(ref, kind):
    m = (NODE if kind == "node" else POSTGRES).search(" " + str(ref or ""))
    return m.group(1) if m else None


def version_warnings(shipped, used):
    """WARN notes: `used` = {"node": gate image ref or None (a product image was used), "postgres": ...}."""
    notes = []
    for kind, ref in sorted(used.items()):
        if not ref:
            continue
        mine = major_of(ref, kind)
        theirs = shipped.get(kind) or {}
        if mine and theirs and mine not in theirs:
            notes.append("WARN the suite ran on the gate's %s %s image, but the product ships %s %s (%s); declare "
                         "tests.%s in product-tools.yaml to run it on the product's own image" % (
                             kind, mine, kind, ", ".join(sorted(theirs)), "; ".join(theirs[v] for v in sorted(theirs)),
                             "runner" if kind == "node" else "services (build:)"))
    return notes
