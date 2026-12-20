"""0.9.1 (Amendment 5 section 12.1, ruling R8): the operator's policies, set once per product.

    .sdlc-proposals/config/policies.yaml      proposed by the agent
    .sdlc/config/policies.yaml                adopted: by APPROVE 0 or APPROVE 4 (the phase that proposes it), or
                                              later by ADOPT <code>; its bytes are checked against the line that
                                              adopted it, like every adopted config (adopt.drift)

    fix_all: on            a MAJOR is fixed, never waived: WAIVE of a MAJOR (or of a carry, which counts as one),
                           APPROVE WITH-WAIVERS covering one, and a DECIDE answer that waives one are refused
    no_skipping: on        PROCEED-PAST only for a check that is itself broken: every failing validator must be
                           covered by a DECIDE answer (effect proceed-past) on a broken-check inbox item for that
                           check; never a phase-9 security check
    risk_appetite:
      level: low           0.10 (item 4): none, low or medium; set at INIT (risk=...), changed here by ADOPT. Under
                           low or medium the gate accepts the agent's residuals within fixed limits (gate/appetite.py)
      auto_accept: [unfixed-image]
                           the risks the gate may accept on the operator's behalf (POLICY-ACCEPT, gate/auto.py).
                           Only `unfixed-image` exists: the one risk a code accepts today (APPROVE 9, 0.8.2).

The gate refuses a file that would let a product with payments or customer data auto-accept anything, and any
accept kind other than unfixed-image (a fixable finding, a confirmed high finding: never accepted, by policy or
otherwise). "Payments or customer data" is read from phase 0, strictly: the product is sensitive unless phase 0's
COVERAGE.md settles B22 (money flows) as N/A AND the BRD declares `- **Customer personal data:** none`.
"""
import hashlib
import os
import re

from . import pathmap, state

CONFIG = "policies.yaml"
KEYS = ("fix_all", "no_skipping", "risk_appetite", "real_user_data")
LEVELS = ("none", "low", "medium")
ACCEPT_KINDS = ("unfixed-image",)
SETTING_PHASES = (pathmap.BRD, pathmap.THREAT_MODEL)
NO_PERSONAL = re.compile(r"^\s*[-*]\s*\*\*Customer personal data:\*\*\s*(?:none|no)\b", re.I | re.M)


class PolicyError(Exception):
    pass


def _onoff(v, key):
    if v in (True, "on", "yes", "true"):
        return True
    if v in (False, None, "off", "no", "false"):
        return False
    raise PolicyError("policies.yaml: %s must be on or off" % key)


def sensitive(root):
    """(True, why) when phase 0 does not rule out payments and customer personal data; (False, None) otherwise."""
    why = []
    try:
        from . import contract
        st = state.unverified_state(root)
        scope = dict(st, feature=None)
        ents = contract.coverage_entries(root, scope, "0") or {}
    except Exception:
        ents = {}
    b22 = ents.get("B22")
    if not b22 or b22.get("na") is None:
        why.append("phase 0 does not settle B22 (money flows) as N/A")
    try:
        with open(os.path.join(root, "sdlc", "00-brd.md"), encoding="utf-8", errors="replace") as f:
            brd = f.read()
    except OSError:
        brd = ""
    if not NO_PERSONAL.search(brd):
        why.append("the BRD does not declare '- **Customer personal data:** none'")
    return (True, "; ".join(why)) if why else (False, None)


def validate(doc, root):
    """The normalized policies of `doc`, or PolicyError."""
    if not isinstance(doc, dict) or not doc:
        raise PolicyError("policies.yaml must be a non-empty mapping")
    bad = sorted(str(k) for k in doc if k not in KEYS)
    if bad:
        raise PolicyError("policies.yaml: unknown key(s) %s (allowed: %s)" % (", ".join(bad), ", ".join(KEYS)))
    out = {"fix_all": _onoff(doc.get("fix_all"), "fix_all"), "no_skipping": _onoff(doc.get("no_skipping"),
                                                                                    "no_skipping"), "auto_accept": []}
    if "real_user_data" in doc:
        out["real_user_data"] = _onoff(doc.get("real_user_data"), "real_user_data")
    ra = doc.get("risk_appetite")
    if ra not in (None, "none", "off"):
        if not isinstance(ra, dict) or not ra or any(k not in ("auto_accept", "level") for k in ra):
            raise PolicyError("policies.yaml: risk_appetite takes level (none, low or medium) and auto_accept (a "
                              "list, or none)")
        if "level" in ra:
            if str(ra["level"]) not in LEVELS:
                raise PolicyError("policies.yaml: risk_appetite.level must be none, low or medium")
            out["level"] = str(ra["level"])
        acc = ra.get("auto_accept")
        if acc in (None, "none", "off"):
            acc = []
        if not isinstance(acc, list):
            raise PolicyError("policies.yaml: risk_appetite.auto_accept must be a list")
        for k in acc:
            if str(k) not in ACCEPT_KINDS:
                raise PolicyError(
                    "policies.yaml: risk_appetite may auto-accept only a risk the operator could accept with a code "
                    "today (%s); %r is refused (a fixable finding, or a confirmed high finding in the product's own "
                    "code, is never accepted, by policy or otherwise)" % (", ".join(ACCEPT_KINDS), k))
        out["auto_accept"] = sorted({str(k) for k in acc})
        if out["auto_accept"]:
            sens, why = sensitive(root)
            if sens:
                raise PolicyError("policies.yaml: a product with payments or customer data never auto-accepts a "
                                  "risk, and phase 0 does not rule them out (%s)" % why)
    return out


def path(root):
    return os.path.join(root, state.SDLC, "config", CONFIG)


def proposal_path(root):
    return os.path.join(root, ".sdlc-proposals", "config", CONFIG)


def current(root):
    """The adopted policies (all off when none is adopted, or the adopted file no longer validates). 0.10: `level`
    and `real_user_data` come from the adopted file when it sets them, else from INIT's line."""
    out = _current(root)
    init = {}
    try:
        init = state.unverified_state(root).get("_risk_init") or {}
    except Exception:  # noqa: BLE001 - no readable state: the strictest values
        init = {}
    out.setdefault("level", init.get("level") or "none")
    out.setdefault("real_user_data", bool(init.get("real_data")))
    return out


def _current(root):
    off = {"fix_all": False, "no_skipping": False, "auto_accept": [], "adopted": False, "sha256": None}
    from . import adopt
    rel = os.path.relpath(path(root), root)
    if not adopt.adopted(root, rel):
        return off
    try:
        from .v1 import hlib
        with open(path(root), "rb") as f:
            raw = f.read()
        out = validate(hlib.parse_yaml(raw.decode("utf-8")), root)
    except Exception:
        return off
    out.update(adopted=True, sha256=hashlib.sha256(raw).hexdigest())
    return out


def describe(p):
    return "fix-all %s, no-skipping %s, risk appetite: %s (auto-accept %s)%s" % (
        "on" if p["fix_all"] else "off", "on" if p["no_skipping"] else "off", p.get("level", "none"),
        ", ".join(p["auto_accept"]) or "none", "; real users' data: yes" if p.get("real_user_data") else "")
