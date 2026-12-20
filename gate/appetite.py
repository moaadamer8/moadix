"""Risk appetite per product (docs/DESIGN-0.10-operator-load.md item 4).

Under `low` or `medium` (INIT risk=..., or policies.yaml risk_appetite.level by ADOPT) the gate accepts some of the
agent's residuals for the operator: a finding the agent tried to fix (attempts), offering a waiver, in the current
phase. The acceptance is a POLICY-ACCEPT journal entry, countersigned by the operator's next line, plus an fyi item
the operator can answer with `D-n revoke`. It works like a 30-day waiver of the finding.

| level  | accepted                                                                                  |
| none   | nothing                                                                                   |
| low    | a residual below BLOCKER that touches no real users' data                                 |
| medium | as low, and a non-security residual below BLOCKER that touches real users' data            |

Never, at any level: a security, privacy or tenant-isolation residual that touches real users' data; a BLOCKER, a
high or critical finding; a MAJOR under fix-all; a mandatory gate's phase; what WAIVE itself would refuse.

The class is the gate's (gate/route.py, from the catalogue's keywords; the agent's `security: true` raises it). Real
users' data is the gate's reading too: the product holds it once released (phase 11 approved) when phase 0 does not
rule out personal data, or when the operator says so (INIT real-data=yes, policies.yaml real_user_data). A residual
touches it when the product holds it, unless every piece of evidence is a document under sdlc/ or docs/.
"""
import datetime

from . import pathmap, state

DAYS = 30
NEVER = ("blocker", "high", "critical")
DOC_PREFIXES = ("sdlc/", "docs/")


def holds_real_data(root, st, pol):
    if pol.get("real_user_data"):
        return True
    from . import policy
    rel = next((p for p in st.get("product_phases") or st.get("phases") or [] if p["label"] == pathmap.RELEASE), None)
    if not rel or rel["status"] not in ("APPROVED", "PROCEED-PAST"):
        return False
    return policy.sensitive(root)[0]


def touches(root, st, pol, item):
    if not holds_real_data(root, st, pol):
        return False
    ev = [str(e).split(":", 1)[0] for e in item.get("evidence") or []]
    return not ev or not all(e.startswith(DOC_PREFIXES) for e in ev)


def judge(root, st, item):
    """(accept, detail): detail is the refusal's reason, or the acceptance's record."""
    from . import auto, opcmd, policy, route
    pol = policy.current(root)
    level = pol.get("level") or "none"
    if level == "none":
        return False, "risk appetite none"
    if item.get("kind") not in ("finding", "risk") or not item.get("finding") or not item.get("attempts"):
        return False, "not a residual (a finding with its fix attempts and a finding id)"
    if "waive" not in {o["effect"] for o in item.get("options") or []}:
        return False, "it offers no waiver"
    sev = str(item.get("severity") or "")
    if sev in NEVER or not sev:
        return False, "a %s finding is never accepted" % (sev or "severity-less")
    if sev == "major" and pol.get("fix_all"):
        return False, "a MAJOR under fix-all is never accepted"
    if item["phase"] in auto.MANDATORY or item["phase"] != st.get("current_phase"):
        return False, "only a residual of the current phase, never a mandatory gate's"
    cls = route.classify("%s %s" % (item.get("what") or "", " ".join(item.get("evidence") or [])),
                         item.get("security"))
    real = touches(root, st, pol, item)
    if real and cls != "other":
        return False, "a %s residual that touches real users' data is never accepted" % cls
    if real and level == "low":
        return False, "under low, a residual that touches real users' data is not accepted"
    expiry = (datetime.date.today() + datetime.timedelta(days=DAYS)).isoformat()
    w = {"id": item["finding"], "owner": "policy", "scope": "phase-%s" % item["phase"], "expiry": expiry,
         "reason": "risk appetite %s" % level}
    why = opcmd._waive_gate(root, dict(w), {})
    if why:
        return False, why
    return True, {"finding": item["finding"], "severity": sev, "class": cls, "level": level, "expiry": expiry,
                  "touches_real_data": real, "what": item.get("what"), "evidence": item.get("evidence") or [],
                  "policy_sha256": pol.get("sha256")}


def accept(root, st, item, rel, res):
    """Journal the POLICY-ACCEPT, then file the fyi item. Returns the fyi item id."""
    from . import auto, inbox
    pl = {"phase": item["phase"], "residual": dict(res, item=rel), "source_commit": auto._head(root)}
    if st.get("feature"):
        pl["feature"] = st["feature"]
    with auto._locked(root):
        problems = auto.check(root)[2]
        if problems:
            raise state.GateError("auto journal: " + "; ".join(problems))
        auto._append(root, "POLICY-ACCEPT %s" % item["phase"], pl)
        st2, problems2 = state.current_state(root)  # the waiver it grants is part of phase.yaml
        if not problems2 or all("phase.yaml differs" in x for x in problems2):
            state.write_phase(root, st2)
    doc = {"phase": item["phase"], "kind": "fyi",
           "what": ("accepted under risk appetite %s (%s, %s%s): %s" % (
               res["level"], res["severity"].upper() if res["severity"] in ("major", "minor") else res["severity"],
               res["class"], ", touches real users' data" if res["touches_real_data"] else "",
               item.get("what") or ""))[:1200],
           "evidence": (list(item.get("evidence") or [])[:18] + ["policy-accept:%s" % item["finding"]]),
           "choice": "accepted as a 30-day waiver of %s (expires %s)" % (item["finding"], res["expiry"]),
           "options": [{"key": "keep", "effect": "strict", "text": "keep the acceptance"},
                       {"key": "revoke", "effect": "revoke", "text": "revoke it: the residual is an open item again"}],
           "recommendation": "keep", "why": item.get("why") or "the agent's fix attempts failed",
           "blocks": "nothing", "finding": item["finding"], "severity": item.get("severity"),
           "check": item.get("check"), "security": res["class"] != "other", "attempts": item.get("attempts")}
    return inbox.add_gate_item(root, doc, state.unverified_state(root))


def security_residuals(st):
    """The accepted, unrevoked security, privacy or tenant-isolation residuals: listed before the release."""
    return [a for a in st.get("_policy_accepts") or [] if (a.get("residual") or {}).get("class") not in (None, "other")
            and not a.get("revoked")]


def refile_revoked(root):
    """For each fyi acceptance the operator revoked, file the residual again as an open gate item (once)."""
    from . import inbox
    st, problems = state.current_state(root)
    if problems:
        return []
    items = {it["id"]: it for it in inbox.read(root) if "_malformed" not in it}
    tags = {t for it in items.values() for t in it.get("evidence") or []}
    out = []
    for did, a in (st.get("_decisions") or {}).items():
        if a.get("effect") != "revoke" or "revoked:%s" % did in tags or did not in items:
            continue
        it = items[did]
        doc = {"phase": it["phase"] if it["phase"] in [p["label"] for p in st["phases"]] else st["current_phase"],
               "kind": "finding", "what": ("revoked acceptance (%s): %s" % (did, it["what"]))[:1200],
               "evidence": [e for e in it.get("evidence") or [] if not str(e).startswith("policy-accept:")][:19] +
               ["revoked:%s" % did],
               "choice": "the finding is open: it is fixed, or the operator waives it",
               "options": [{"key": "keep-open", "effect": "strict", "text": "the finding stays open"},
                           {"key": "waive", "effect": "waive", "text": "waive it for 30 days"}],
               "recommendation": "keep-open", "why": "the operator revoked the policy acceptance",
               "blocks": "phase %s" % it["phase"], "finding": it.get("finding"), "severity": it.get("severity"),
               "check": it.get("check"), "security": it.get("security"), "attempts": it.get("attempts")}
        out.append(inbox.add_gate_item(root, doc, st))
    return out
