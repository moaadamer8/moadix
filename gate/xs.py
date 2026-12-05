"""0.9.11 (Amendment 4 section 2; round 0.9 row 10, release 1 of 4): the XS size class, feature cycles only.

A feature's BRD additions may declare `- **Size:** XS`. XS collapses phases 1, 3, 4, 5, 6, 6b, 10c and 11b
(gate/config/profiles.yaml sizes.XS, reason "XS: no change in this area (verified by diff)"), by the same COLLAPSE
(or AUTO-COLLAPSE under collapse_by_size) as any size collapse. Phases 0, 2, 7, 8, 9, 10b, 11 and 12 always run.

XS is a claim about the change, and the gate checks it against the real diff of the feature (the commit FEATURE
was recorded on to HEAD), whenever its turn ends (gate/auto.py advance) and in REVIEW:

  files<=5             at most 5 files changed outside documents (sdlc/, docs/, README, the gate's own state)
  no-schema            no migration, SQL or schema file
  no-api               no API contract (phase 5's api/ and openapi/ paths, or an OpenAPI file anywhere)
  no-sensitive-module  no auth, payment or tenancy module (the fix lane's SENSITIVE pattern)
  no-new-dependency    package.json adds no dependency, peerDependency or optionalDependency
  no-new-screen        no new page, screen or view file (pages/, screens/, views/, app/**/page.*)

A broken claim reclassifies the feature to S: the gate writes `RECLASSIFY <phase>` to its journal (countersigned
by the next operator code), which records size S for the feature and reopens the first phase XS collapsed that S
does not (3, 4, 5, 6 or 11b), when it was collapsed, so those phases are done. Before that phase is reached the
size is just recorded. A reclassified feature is never XS again.
"""
import os
import re
import subprocess

from . import state

FILES_MAX = 5
SCHEMA = re.compile(r"(?i)(?:^|/)(?:migrations?|drizzle|prisma|db/schema|schema)(?:/|\.[a-z]+$)|\.sql$|"
                    r"(?:^|/)schema\.prisma$")
API = re.compile(r"(?i)^(?:api|openapi)/|(?:^|/)openapi[^/]*\.(?:ya?ml|json)$|(?:^|/)swagger[^/]*\.(?:ya?ml|json)$")
SCREEN = re.compile(r"(?i)(?:^|/)(?:pages|screens|views)/.+\.(?:tsx|jsx|ts|js|vue|svelte)$|"
                    r"(?:^|/)app/(?:.+/)?page\.(?:tsx|jsx|ts|js|mdx)$")
DEP_KEYS = ("dependencies", "peerDependencies", "optionalDependencies")
DOCS = re.compile(r"^(?:sdlc|docs)/|^README\.md$|^CLAUDE\.md$|^\.sdlc/|^\.sdlc-proposals/")


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, errors="replace",
                       timeout=120)
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout


def _head(root):
    return _git(root, "rev-parse", "--verify", "HEAD").strip()


def declared_xs(root, st):
    """True when the active feature declares XS and the gate has not reclassified it."""
    from . import contract
    from . import pathmap
    if not st.get("feature") or pathmap.is_hotfix(st["feature"]) or (st.get("_size_override") or {}).get(
            st["feature"]):
        return False
    size, _ruling = contract.size_and_ruling(root, st)
    return size == "XS"


def broken_claims(root, base, head):
    """[sentence]: the XS claims the diff base..head breaks (Amendment 4 section 2)."""
    from . import lane
    out = []
    lines = _git(root, "diff", "--name-status", "--no-renames", base, head).splitlines()
    changed, added = [], []
    for ln in lines:
        parts = ln.split("\t")
        if len(parts) < 2:
            continue
        status, path = parts[0], parts[-1]
        if DOCS.search(path):
            continue
        changed.append(path)
        if status.startswith("A"):
            added.append(path)
    if len(changed) > FILES_MAX:
        out.append("files<=5: %d files changed outside the documents (%s%s)" % (
            len(changed), ", ".join(changed[:6]), ", ..." if len(changed) > 6 else ""))
    for name, rx, pool in (("no-schema", SCHEMA, changed), ("no-api", API, changed),
                           ("no-sensitive-module", lane.SENSITIVE, changed), ("no-new-screen", SCREEN, added)):
        hit = [p for p in pool if rx.search(p)]
        if hit:
            out.append("%s: %s" % (name, ", ".join(hit[:4])))
    if "package.json" in changed:
        before, after = lane._json_at(root, base, "package.json"), lane._json_at(root, head, "package.json")
        if before is None or after is None:
            out.append("no-new-dependency: package.json is not valid JSON on both sides, so the claim cannot be "
                       "checked")
        else:
            new = sorted("%s %s" % (k, n) for k in DEP_KEYS for n in (after.get(k) or {})
                         if n not in (before.get(k) or {}))
            if new:
                out.append("no-new-dependency: package.json adds %s" % ", ".join(new[:4]))
    return out


def _reopen_target(root, st):
    """The first phase XS collapses and S does not, if it is collapsed now and before the current phase."""
    from .v1 import hlib
    prof = hlib.load_yaml(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config", "profiles.yaml")) or {}
    sizes = prof.get("sizes") or {}
    xs = [str(e.get("phase")) for e in (sizes.get("XS") or {}).get("collapse") or []]
    s = {str(e.get("phase")) for e in (sizes.get("S") or {}).get("collapse") or []}
    order = [p["label"] for p in st["phases"]]
    status = {p["label"]: p["status"] for p in st["phases"]}
    cur = st["current_phase"]
    for lab in order:
        if lab == cur:
            return None
        if lab in xs and lab not in s and status.get(lab) == "COLLAPSED":
            return lab
    return None


def status(root, st):
    """(claims broken or [], None) for an XS feature; (None, None) otherwise; (None, why) when unreadable."""
    if not declared_xs(root, st):
        return None, None
    base = st.get("scope_base")
    if not base:
        return None, "the feature has no start commit"
    try:
        return broken_claims(root, base, _head(root)), None
    except Exception as e:  # noqa: BLE001
        return None, "the diff could not be read (%s)" % e


def reclassify(root):
    """Called from gate/auto.py advance (the journal lock held). The RECLASSIFY journal entry written, or None."""
    from . import auto
    st, problems = state.current_state(root)
    if problems or st["current_phase"] == "done":
        return None
    broken, _why = status(root, st)
    if not broken:
        return None
    target = _reopen_target(root, st)
    payload = {"feature": st["feature"], "size_from": "XS", "size_to": "S", "claims": broken,
               "from_phase": st["current_phase"], "phase": target, "source_commit": _head(root)}
    j = auto._append(root, "RECLASSIFY %s" % (target or st["current_phase"]), payload)
    st2, problems2 = state.current_state(root)
    if not problems2 or all("phase.yaml differs" in x for x in problems2):
        state.write_phase(root, st2)
    return j


def review_text(root, st):
    """One sentence for REVIEW in an XS feature, or ''."""
    broken, why = status(root, st)
    if broken is None and why is None:
        if st.get("feature") and (st.get("_size_override") or {}).get(st["feature"]):
            return " The feature was reclassified from XS to %s (a broken XS claim)." % st["_size_override"][
                st["feature"]]
        return ""
    if why:
        return " XS claims: UNKNOWN (%s)." % why
    if broken:
        return " XS claims broken (the gate reclassifies the feature to S when your turn ends): %s." % "; ".join(
            broken)
    return " XS claims hold on the feature's diff (at most %d files; no schema, API, auth/payment/tenancy, new " \
           "dependency or new screen)." % FILES_MAX
