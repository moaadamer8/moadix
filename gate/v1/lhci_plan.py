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
