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
(`[ ]`, `[x]`), a footnote (`[^1]`), a JSON array, `[sic]`.
"""
import fnmatch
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
            if inner.lower() in NOT_PLACEHOLDER or re.match(r"^[xX ]$", inner):
                continue
            out.append((n, m.group(0)))
    return out


def unfilled(root, rev="HEAD"):
    """{path: [(line, placeholder), ...]} for every operator text at `rev` that holds one."""
    out = {}
    for rel in texts(root, rev):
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
    found = unfilled(root)
    if not found:
        n = len(texts(root))
        return [("OK", "no operator text holds a placeholder (%d operator text(s) checked)" % n)]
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
        return out
    return [("FAIL", "%s:%d holds the placeholder %s: the operator fills it before %s" % (
        rel, n, ph, "the live verifier runs" if label != pathmap.RELEASE else "release"))
            for rel, hits in sorted(found.items()) for n, ph in hits]
