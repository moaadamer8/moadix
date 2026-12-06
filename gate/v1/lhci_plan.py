"""0.9.15 (round 0.9 small fix GF-3): the pages the Lighthouse check (lhci, phase 10a) measures.

Until 0.9.14 the check measured one URL, the app's `/`, signed out. An app whose `/` needs a session redirects it to
its sign-in page, so the check scored the sign-in page as the product. The operator may now declare the pages to
measure in .sdlc/config/product-tools.yaml, adopted with ADOPT:

    lighthouse:
      urls: ["/", "/pricing", "/about"]

Each is an app-relative path the app serves without a session. With no `lighthouse` section the page is `/`, as before.
A page whose report ends on another path (a redirect, to a sign-in page say) is a failure that says so; it is never
scored. A sign-in step before collecting is not built: Lighthouse CI's puppeteerScript needs puppeteer, which the gate's
pinned lhci tool set does not hold.
"""
import re

KEY = "urls"
MAX = 10
DEFAULT = ["/"]
URL_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*$")


def from_tools(doc):
    """([path, ...], problems) from a product-tools.yaml mapping; (["/"], []) when it declares no pages."""
    lh = (doc or {}).get("lighthouse")
    if lh is None:
        return list(DEFAULT), []
    if not isinstance(lh, dict) or any(k != KEY for k in lh):
        return list(DEFAULT), ["product-tools.yaml lighthouse: may only hold urls (the app-relative pages Lighthouse "
                               "measures)"]
    raw = lh.get(KEY)
    if not isinstance(raw, list) or not raw:
        return list(DEFAULT), ["lighthouse.urls must be a list of app-relative paths, such as [\"/\", \"/pricing\"]"]
    if len(raw) > MAX:
        return list(DEFAULT), ["lighthouse.urls lists %d pages; at most %d" % (len(raw), MAX)]
    out, probs = [], []
    for v in raw:
        p = v if isinstance(v, str) else ""
        if not URL_PATH.match(p) or p.startswith("//") or "/../" in p.split("?", 1)[0] + "/":
            probs.append("lighthouse.urls: %r is not an app-relative path (it must start with / and name no host)" % (v,))
        elif p in out:
            probs.append("lighthouse.urls: %s is listed twice" % p)
        else:
            out.append(p)
    return (out if not probs else list(DEFAULT)), probs


# 0.9.16 (task-tracker MF-87): the category scores of quality-thresholds.yaml are judged where Lighthouse runs, by the
# gate's own check-exec-lhci-10a. check-live-verification asked for a report from an MCP tool (`lighthouse_audit`) that
# no MOADIX session has; it now reads only a report someone put under evidence/live/ (the operator's, stamped).
def scores(lhr):
    """{category: 0-100} from an LHR (categories.<id>.score, 0..1)."""
    out = {}
    for k, v in ((lhr or {}).get("categories") or {}).items():
        sc = v.get("score") if isinstance(v, dict) else None
        if isinstance(sc, (int, float)) and not isinstance(sc, bool):
            out[str(k)] = int(round(float(sc) * 100)) if sc <= 1 else int(round(float(sc)))
    return out


def categories(cfg):
    """[(category, threshold, enforced)] from quality-thresholds.yaml's `lighthouse` mapping."""
    out = []
    for cat, spec in ((cfg or {}).get("categories") or {}).items():
        thr = spec.get("threshold") if isinstance(spec, dict) else spec
        enforced = bool(spec.get("enforced", True)) if isinstance(spec, dict) else True
        if isinstance(thr, (int, float)) and not isinstance(thr, bool):
            out.append((str(cat), int(thr), enforced))
    return out


def judge(pages, cfg):
    """(fails, notes) for [(page, {category: score})] against the thresholds. An enforced category below its threshold
    fails, naming the page; an unenforced one is a note; a category the report lacks fails only when enforced and the
    report holds categories at all (a report with none, like the fixtures before 0.9.16, is judged on its budgets)."""
    fails, notes = [], []
    for page, sc in pages:
        if not sc:
            continue
        where = "" if len(pages) == 1 else " page %s" % page
        for cat, thr, enforced in categories(cfg):
            got = sc.get(cat)
            if got is None:
                if enforced:
                    fails.append("lighthouse%s: the report has no %s score (quality-thresholds.yaml asks for %d)" % (
                        where, cat, thr))
            elif got < thr:
                (fails if enforced else notes).append(
                    "lighthouse%s: %s %d is below the threshold of %d (quality-thresholds.yaml%s)" % (
                        where, cat, got, thr, "" if enforced else ", not enforced"))
        notes.append("lighthouse%s scores: %s" % (where, ", ".join("%s %d" % kv for kv in sorted(sc.items()))))
    return fails, notes
