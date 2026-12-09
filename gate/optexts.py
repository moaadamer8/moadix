"""0.9.15 (task-tracker DEF-1, generalised): the product's shipped operator texts and their unfilled placeholders.

An operator text is text the product ships that the operator, not the builder, must complete: its terms, its privacy
notice, and anything under design/copy/ or content/ (the copy the app mounts). Templates leave placeholders in them
(`[Company name]`, `[...]`), and task-tracker's DEF-1 was one found only by the live verifier in 10a. So:

  6b   every operator text that still holds a placeholder at HEAD is named in a phase 6b document (an item the operator
       fills), so it is planned when the accounts are, not found in 10a (check-operator-texts-6b);
  10a  no operator text holds a placeholder: the live verifier's launch is refused while one does, and
       check-operator-texts-10a fails on each, path:line;
  11   the same at release (check-operator-texts-11).

A placeholder is a bracketed phrase that starts with a letter, or `[...]`/`[…]`: `[Company name]`, `[insert date]`,
`[ADDRESS]`. Not a placeholder: a Markdown link or reference (`[text](url)`, `[text][ref]`, `[ref]: url`), a checkbox
(`[ ]`, `[x]`), a footnote (`[^1]`), a JSON array, `[sic]`, a regular expression's character class (`[A-Za-z0-9._-]`,
`[a-z]`: 0.9.17, MF-94).

0.9.17 (task-tracker MF-94): a committed text counts only when the product ships it: the image's build context holds
it (a root Dockerfile, or a Compose `build:` context, less its .dockerignore, by Docker's rules) or a Compose bind
mount includes it. A draft kept in design/copy/ that .dockerignore leaves out and nothing mounts is not shipped, so it
blocks nothing and needs no move. With no Dockerfile and no Compose file at the root, or a Compose file the gate
cannot read, every committed text counts, as before.
"""
import fnmatch
import posixpath
import re
import subprocess

from . import state

DIRS = ("design/copy/", "content/")
EXT = (".md", ".mdx", ".markdown", ".txt", ".html", ".htm", ".json", ".yaml", ".yml")
NAMED = re.compile(r"(?i)^(?:terms|tos|eula|privacy|cookies?|imprint|impressum|legal|disclaimer|acceptable[-_]use|"
                   r"refund|dpa|gdpr)(?:[-_.][^/]*)?$")
SKIP = re.compile(r"^(?:sdlc/|docs/|tests?/|\.sdlc|node_modules/|\.github/|templates/)|(?:^|/)(?:node_modules|test|"
                  r"tests|__tests__|fixtures?)/")
PLACEHOLDER = re.compile(r"(?<![\]\\])\[(\.\.\.|…|[A-Za-z][^\[\]\n]{1,60})\](?![(\[:])")
NOT_PLACEHOLDER = {"sic"}
# a regular expression's character class: ranges (a-z) and single characters, at least one range (MF-94)
CHAR_CLASS = re.compile(r"^(?=.*[A-Za-z0-9]-[A-Za-z0-9])(?:[A-Za-z0-9]-[A-Za-z0-9]|\\.|[._+/^$*:@-])+$")
MAX_BYTES = 1 << 20


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, errors="replace",
                       timeout=60)
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout


def is_text(rel):
    """True for a path that is a shipped operator text."""
    if SKIP.search(rel) or not rel.lower().endswith(EXT):
        return False
    return rel.startswith(DIRS) or bool(NAMED.match(rel.rsplit("/", 1)[-1]))


def texts(root, rev="HEAD"):
    """The operator texts committed at `rev`, sorted."""
    return sorted(f for f in _git(root, "ls-tree", "-r", "--name-only", rev).splitlines() if is_text(f))


def placeholders(text):
    """[(line number, placeholder)] in one text."""
    out = []
    for n, ln in enumerate(text.splitlines(), 1):
        for m in PLACEHOLDER.finditer(ln):
            inner = m.group(1).strip()
            if inner.lower() in NOT_PLACEHOLDER or re.match(r"^[xX ]$", inner) or CHAR_CLASS.match(inner):
                continue
            out.append((n, m.group(0)))
    return out


def unfilled(root, rev="HEAD", info=None):
    """{path: [(line, placeholder), ...]} for every operator text the product ships at `rev` that holds one. `info`,
    when given, receives `checked`, `skipped` ({text not shipped: why}) and `note`."""
    out = {}
    keep, skip, note = counted(root, rev)
    if info is not None:
        info.update(checked=len(keep), skipped=skip, note=note)
    for rel in keep:
        raw = _git(root, "show", "%s:%s" % (rev, rel))
        if len(raw) > MAX_BYTES:
            continue
        found = placeholders(raw)
        if found:
            out[rel] = found
    return out


def listed_in_6b(root, st, rev="HEAD"):
    """The text of phase 6b's documents at `rev` (where the operator texts are listed as items to fill)."""
    from . import pathmap
    docs = next((paths[0] for _i, _lab, n, paths in pathmap.PHASES if n == "Provisioning"), None)
    out = []
    for rel in _git(root, "ls-tree", "-r", "--name-only", rev, "--", "sdlc").splitlines():
        if docs and fnmatch.fnmatchcase(rel, docs) and "/" not in rel[len("sdlc/"):]:
            out.append(_git(root, "show", "%s:%s" % (rev, rel)))
    return "\n".join(out)


# ---------------------------------------------------------------- what the product ships (0.9.17, task-tracker MF-94)
COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "compose.override.yaml",
                 "compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml")
IMAGE_FILES = ("Dockerfile", "Containerfile")


def _ignore_rx(pat):
    """A .dockerignore pattern as a regular expression, by Docker's rules (Go's filepath.Match, with `**` for any
    number of directories, none included)."""
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**", i):
            i += 2
            if pat.startswith("/", i):
                out.append("(?:.*/)?")
                i += 1
            else:
                out.append(".*")
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "\\" and i + 1 < len(pat):
            i += 1
            out.append(re.escape(pat[i]))
        elif c == "[":
            j = pat.find("]", i + 1)
            if j < 0:
                out.append(re.escape(c))
            else:
                body = pat[i + 1:j]
                out.append("[" + ("^" + body[1:] if body[:1] in ("!", "^") else body).replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def _ignore_rules(text):
    rules = []
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        neg = ln.startswith("!")
        pat = posixpath.normpath(ln[1:].strip() if neg else ln).lstrip("/")
        if pat in ("", "."):
            continue
        rules.append((neg, _ignore_rx(pat)))
    return rules


def _ignored(rules, rel):
    """True when the .dockerignore rules leave `rel` out of the build context: the last rule that matches the path
    or one of its parent directories decides, as Docker's does."""
    parts = rel.split("/")
    prefixes = ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
    out = False
    for neg, rx in rules:
        if any(rx.match(x) for x in prefixes):
            out = not neg
    return out


def _rel_source(src):
    """A Compose bind mount's source as a path in the product ('' for the whole tree), or None (not in it)."""
    src = str(src).strip()
    if "$" in src:
        return ""  # interpolated: the gate cannot tell which path, so it counts the whole tree (fails closed)
    if src.startswith("~"):
        return None
    if src.startswith("/"):
        return None  # outside the product's committed tree as far as git can tell
    rel = posixpath.normpath(src)
    if rel == ".":
        return ""
    if rel == ".." or rel.startswith("../"):
        return None
    return rel


def _is_bind(src):
    s = str(src)
    return s.startswith((".", "/", "~", "$")) or "/" in s


def shipping(root, rev="HEAD"):
    """(contexts, mounts) of what the product's image ships and Compose mounts, or None when the product has neither
    a Dockerfile nor a Compose file at its root (the gate then counts every committed text). Raises ValueError on a
    Compose file it cannot read (the caller counts every text: fail closed).

    contexts: {build context ('' for the root): .dockerignore rules}; mounts: [bind mount sources]."""
    from .v1 import hlib
    tree = set(_git(root, "ls-tree", "--name-only", rev).splitlines())
    composes = [f for f in COMPOSE_FILES if f in tree]
    images = [f for f in IMAGE_FILES if f in tree]
    if not composes and not images:
        return None
    ctxs, mounts = set(), []
    for cf in composes:
        try:
            doc = hlib.parse_yaml(_git(root, "show", "%s:%s" % (rev, cf)))
        except Exception as e:  # noqa: BLE001
            raise ValueError("%s could not be read (%s)" % (cf, e)) from e
        if not isinstance(doc, dict):
            raise ValueError("%s is not a Compose mapping" % cf)
        services = doc.get("services") or {}
        if not isinstance(services, dict):
            raise ValueError("%s: services is not a mapping" % cf)
        for name, svc in services.items():
            if not isinstance(svc, dict):
                raise ValueError("%s: service %s is not a mapping" % (cf, name))
            b = svc.get("build")
            if b is not None:
                ctx = b if isinstance(b, str) else (b.get("context") or ".") if isinstance(b, dict) else None
                if ctx is None:
                    raise ValueError("%s: service %s has a build the gate cannot read" % (cf, name))
                rel = _rel_source(ctx) if "://" not in str(ctx) else None
                if rel is not None:
                    ctxs.add(rel)
            vols = svc.get("volumes") or []
            if not isinstance(vols, list):
                raise ValueError("%s: service %s: volumes is not a list" % (cf, name))
            for v in vols:
                if isinstance(v, str):
                    src = v.split(":", 1)[0] if ":" in v else None
                    if src and _is_bind(src):
                        rel = _rel_source(src)
                        if rel is not None:
                            mounts.append(rel)
                elif isinstance(v, dict):
                    if str(v.get("type") or "") == "bind" and v.get("source"):
                        rel = _rel_source(v["source"])
                        if rel is not None:
                            mounts.append(rel)
                else:
                    raise ValueError("%s: service %s has a volume the gate cannot read" % (cf, name))
    if images and not any(c == "" for c in ctxs):
        ctxs.add("")  # a Dockerfile at the root: its context is the root (docker build .)
    contexts = {}
    for c in ctxs:
        ign = (c + "/" if c else "") + ".dockerignore"
        contexts[c] = _ignore_rules(_git(root, "show", "%s:%s" % (rev, ign)) if ign in set(
            _git(root, "ls-tree", "-r", "--name-only", rev, "--", ign).splitlines()) else "")
    return contexts, mounts


def _shipped(ship, rel):
    """(shipped, why) for one committed text."""
    contexts, mounts = ship
    for m in mounts:
        if m == "" or rel == m or rel.startswith(m + "/"):
            return True, "Compose mounts %s" % (m or "the whole tree")
    left = []
    for c, rules in sorted(contexts.items()):
        if c and not rel.startswith(c + "/"):
            continue
        inner = rel[len(c) + 1:] if c else rel
        if not _ignored(rules, inner):
            return True, "the image's build context %s holds it" % (c or ".")
        left.append(c or ".")
    why = ("the image's build context %s leaves it out (.dockerignore)" % ", ".join(left) if left else
           "it is outside every build context (%s)" % (", ".join(sorted(c or "." for c in contexts)) or "none"))
    return False, why + ", and no Compose bind mount includes it"


def counted(root, rev="HEAD"):
    """(texts the product ships, {text it does not ship: why}, note). MF-94: a committed text counts only when the
    image ships it or Compose mounts it; with no Dockerfile and no Compose file, or one the gate cannot read, every
    committed text counts."""
    all_texts = texts(root, rev)
    try:
        ship = shipping(root, rev)
    except ValueError as e:
        return all_texts, {}, "every committed operator text counts: %s" % e
    if ship is None:
        return all_texts, {}, None
    keep, skip = [], {}
    for rel in all_texts:
        yes, why = _shipped(ship, rel)
        if yes:
            keep.append(rel)
        else:
            skip[rel] = why
    return keep, skip, None


def summary(found, limit=8):
    """One line naming each placeholder, path:line."""
    items = ["%s:%d %s" % (rel, n, ph) for rel, hits in sorted(found.items()) for n, ph in hits]
    return "; ".join(items[:limit]) + ("; and %d more" % (len(items) - limit) if len(items) > limit else "")


def launch_refusal(root):
    """The live verifier's launch refusal while an operator text holds a placeholder, or None."""
    try:
        found = unfilled(root)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return None  # the validator reports it; the launch is not the place to guess
    if not found:
        return None
    return ("an operator text the product ships still holds template placeholders (%s). The operator fills them "
            "(phase 6b lists them); commit the filled texts, then launch the live verifier" % summary(found))


def check(root, st, label):
    """[(verdict, text)] for check-operator-texts-<label>."""
    from . import pathmap
    info = {}
    found = unfilled(root, info=info)
    extra = [("OK", "%s is not counted: the product does not ship it (%s)" % (rel, why))
             for rel, why in sorted(info["skipped"].items())]
    if info.get("note"):
        extra.append(("OK", info["note"]))
    if not found:
        return [("OK", "no operator text holds a placeholder (%d operator text(s) checked)" % info["checked"])] + extra
    six_b = next((lab for _i, lab, n, _p in pathmap.PHASES if n == "Provisioning"), None)
    if label == six_b:
        listed = listed_in_6b(root, st)
        out = []
        for rel, hits in sorted(found.items()):
            if rel in listed:
                out.append(("OK", "%s is listed in phase 6b as an operator text to fill (%d placeholder(s): %s)" % (
                    rel, len(hits), ", ".join(ph for _n, ph in hits[:4]))))
            else:
                out.append(("FAIL", "%s holds %d placeholder(s) (%s) and is not listed in phase 6b: list it in an "
                            "sdlc/06b-*.md document as an operator text the operator fills" % (
                                rel, len(hits), summary({rel: hits}, 4))))
        return out + extra
    return extra + [("FAIL", "%s:%d holds the placeholder %s: the operator fills it before %s" % (
        rel, n, ph, "the live verifier runs" if label != pathmap.RELEASE else "release"))
            for rel, hits in sorted(found.items()) for n, ph in hits]
