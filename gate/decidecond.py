"""The ready-made DECIDE message's conditions, prices and recommendation (docs/DESIGN-0.11-safety.md item 5; findings
F3 and F7; decisions D8 and D9).

- An option may carry `condition:`, a list of checks the gate evaluates (CHECKS). An option whose text states a
  condition without one is refused at filing. An item whose recommended option has an unmet condition is left out of
  the ready-made DECIDE lines and listed as not ready; a DECIDE line choosing an option whose condition is not met is
  left open (D8), not recorded.
- Items filed before 0.11 carry no structured condition: a non-strict option of an item blocking a later phase than
  the current one is unmet (`phase-current`), and a non-strict option whose text states a condition is not checkable
  by the gate, so it is unmet too.
- Every option has a price the gate computes: phases reopened, closed phases held, mandatory gates re-approved,
  codes beyond the DECIDE, findings open again, and (renewals) the waivers WAIVE's checks would refuse.
- The recommendation of the gate's own items follows from the prices (D9): never past a security, privacy or tenant
  finding or a BLOCKER; else the smaller price (mandatory gates, then codes, then phases); strict on a tie. An agent's
  item keeps the agent's recommendation unless rule 1 vetoes it: the gate cannot see the price of the agent's strict
  option (the work of the fix), so it does not compare it.
"""
import calendar
import os
import re
import time

from . import state

COND_TEXT = re.compile(r"\b(?:on a condition|on condition|only if|provided that|as long as|once the|when the agent "
                       r"reports|if and only if)\b", re.I)
SEVERITY_WORDS = ("blocker", "major", "minor", "critical", "high", "medium", "low")
CHECKS = ("phase-current", "fresh-result", "only-fails", "after-run", "no-open")
SECURITY_ROLES = ("sa-hunter", "sa-verifier", "sa-coverage-critic", "sf-triager", "security")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")


class CondError(Exception):
    pass


def validate(cond, phases):
    """The normalized condition list, or CondError."""
    if not isinstance(cond, list) or not 1 <= len(cond) <= 6:
        raise CondError("condition must list 1 to 6 checks")
    out = []
    for c in cond:
        if not isinstance(c, dict) or len(c) != 1:
            raise CondError("each condition check is a one-key mapping, one of %s" % ", ".join(CHECKS))
        (k, v), = c.items()
        k = str(k)
        if k == "phase-current":
            if str(v) not in phases:
                raise CondError("phase-current %r is not a phase of this product" % v)
            out.append({k: str(v)})
        elif k == "fresh-result":
            if not NAME.match(str(v)):
                raise CondError("fresh-result names a validator id")
            out.append({k: str(v)})
        elif k == "only-fails":
            if not isinstance(v, dict) or sorted(v) != ["check", "ids"] or not isinstance(v["ids"], list) or \
                    not 1 <= len(v["ids"]) <= 20 or not NAME.match(str(v["check"])) or \
                    not all(NAME.match(str(x)) for x in v["ids"]):
                raise CondError("only-fails is {check: <validator>, ids: [<id or commit>, ...]} (1 to 20 ids)")
            out.append({k: {"check": str(v["check"]), "ids": [str(x) for x in v["ids"]]}})
        elif k == "after-run":
            if str(v) != "gap-critic":
                raise CondError("after-run takes gap-critic")
            out.append({k: "gap-critic"})
        elif k == "no-open":
            vs = [str(x).lower() for x in (v if isinstance(v, list) else [v])]
            if not vs or any(x not in ("blocker", "major") for x in vs):
                raise CondError("no-open lists blocker and/or major")
            out.append({k: sorted(set(vs))})
        else:
            raise CondError("condition check %r is not one of %s" % (k, ", ".join(CHECKS)))
    return out


def states_condition(text):
    return bool(COND_TEXT.search(text or ""))


def _ts(s):
    try:
        return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def _ids(st):
    return {p["label"]: p["id"] for p in st.get("phases") or []}


def _fresh(root, st):
    from . import validation
    cur = st.get("current_phase")
    if cur in (None, "done"):
        return None
    status, data, _d = validation.read(root, cur, st)
    return data if status == "fresh" else None


def _check(root, st, item, c, memo):
    """None when check `c` is met, else the reason."""
    (k, v), = c.items()
    cur = st.get("current_phase")
    if k == "phase-current":
        return None if cur == v else "phase %s is not the current phase (%s)" % (v, cur)
    if "fresh" not in memo:
        memo["fresh"] = _fresh(root, st)
    data = memo["fresh"]
    if k == "fresh-result":
        if not data:
            return "phase %s has no fresh validator result on HEAD" % cur
        if not any(r.get("validator") == v for r in data.get("results") or []):
            return "the fresh result of phase %s does not include %s" % (cur, v)
        return None
    if k == "only-fails":
        if not data:
            return "phase %s has no fresh validator result on HEAD" % cur
        r = next((r for r in data.get("results") or [] if r.get("validator") == v["check"]), None)
        if r is None:
            return "the fresh result of phase %s does not include %s" % (cur, v["check"])
        if r.get("result") == "pass":
            return None
        text = " ".join(str(r.get(x) or "") for x in ("first_line", "detail", "output"))
        named = set(re.findall(r"\b[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9.-]*[0-9]\b|\b[0-9a-f]{7,40}\b", text))
        extra = sorted(x for x in named if not any(x == i or x.startswith(i) or i.startswith(x) for i in v["ids"]))
        return ("%s fails on more than the listed ids (%s)" % (v["check"], ", ".join(extra[:5]))) if extra else None
    if k == "after-run":
        from . import critic
        run, reg = critic.latest_run(root, st, item["phase"])
        at = _ts((run or {}).get("at"))
        if at is None and run:
            try:
                at = os.path.getmtime(critic.registry_path(root, st, item["phase"]))
            except OSError:
                at = None
        filed = _ts(item.get("ts"))
        if at is None or filed is None or at <= filed:
            return "the gap critic has not run on phase %s since %s was filed" % (item["phase"], item["id"])
        return None
    if k == "no-open":
        from . import critic
        run, reg = critic.latest_run(root, st, item["phase"])
        own = str(item.get("finding") or "").split(".")[-1]
        left = []
        for gid in set((run or {}).get("map", {}).values()):
            sev = str(((run or {}).get("severity") or {}).get(gid) or (reg["findings"].get(gid) or {}).get("severity")
                      or "").lower()
            if sev in v and gid != own:
                left.append(gid)
        return ("phase %s has open %s finding(s) %s" % (item["phase"], "/".join(v).upper(), ", ".join(
            sorted(left)[:5]))) if left else None
    return "unknown check %s" % k


def unmet(root, st, item, key, memo=None):
    """[reason] of option `key`'s unmet conditions (empty when it can be chosen now)."""
    from . import inbox
    memo = {} if memo is None else memo
    o = inbox.option(item, key)
    if o is None or o["effect"] == "strict":
        return []
    cond = o.get("condition")
    if cond:
        return [r for r in (_check(root, st, item, c, memo) for c in cond) if r]
    out = []
    m = re.match(r"^phase (\S+)$", item.get("blocks") or "")
    ids = _ids(st)
    cur = st.get("current_phase")
    if m and cur not in (None, "done") and ids.get(m.group(1), -1) > ids.get(cur, 99):
        out.append("phase %s is not the current phase (%s)" % (m.group(1), cur))
    if states_condition(o.get("text")):
        out.append("option %s states a condition the gate cannot check (filed before 0.11): the agent files the "
                   "item again with a structured condition once it believes the condition holds" % key)
    return out


# ---------------------------------------------------------------- classes

def _finding_class(root, st, fid):
    """(protected, severity) of a finding or waiver id, from the gate's own records."""
    from . import critic
    fid = str(fid)
    m = re.match(r"^(?P<role>[a-z][a-z0-9-]*)\.(?P<id>.+)$", fid)
    role, gid = (m.group("role"), m.group("id")) if m else ("", fid)
    if role == "gap-critic" or critic.GC_ID.match(gid):
        label = gid.split("-")[1] if gid.count("-") >= 2 else None
        f = {}
        if label:
            try:
                f = (critic.load(root, st, label).get("findings") or {}).get(gid) or {}
            except Exception:  # noqa: BLE001
                f = {}
        if not f:
            return True, "unknown"  # not in the register: never recommend past it
        return critic.protected(f), str(f.get("severity") or "").lower()
    if role in SECURITY_ROLES or gid.split("-")[0].upper() in ("SEC", "TH", "TB", "SF"):
        return True, ""
    return False, ""


def _item_findings(item):
    return [str(x) for x in (item.get("waivers") or [])] or ([str(item["finding"])] if item.get("finding") else [])


# ---------------------------------------------------------------- the price

def _held_rows(root, st, target):
    from . import auto, hold
    rows = []
    try:
        lines = hold.price(root, st, target)
    except Exception:  # noqa: BLE001
        return rows
    for ln in lines:
        m = re.match(r"^phase (\S+) ", ln)
        if m:
            rows.append({"label": m.group(1), "mandatory": m.group(1) in auto.MANDATORY, "can": "can be affected" in ln})
    return rows


def price(root, st, item, key, memo=None):
    """{"reopen": [ph], "held": [ph], "mandatory": [ph], "maybe_mandatory": [ph], "codes": n, "findings": [id],
    "refused": [{"id", "why"}], "note": str}."""
    from . import auto, inbox, opcmd
    memo = {} if memo is None else memo
    o = inbox.option(item, key) or {}
    eff = o.get("effect")
    phases = {p["label"]: p for p in st.get("phases") or []}
    ids = _ids(st)
    p = {"reopen": [], "held": [], "mandatory": [], "maybe_mandatory": [], "codes": 0, "later_codes": 0,
         "findings": [], "refused": [], "note": ""}
    gate_waiver = item.get("source") == "gate" and item.get("kind") in ("waiver-expired", "waiver-migration")
    reopen = []
    if eff == "strict" and gate_waiver:
        p["findings"] = _item_findings(item)
        for lab in item.get("phases") or []:
            ph = phases.get(lab)
            if not ph or ph["status"] not in state.DONE:
                continue
            if lab in auto.MANDATORY:
                p["mandatory"].append(lab)
                # not this answer's: REOPEN <ph> (preview, then a code) and APPROVE <ph>, if the operator chooses it
                p["later_codes"] += 2
            else:
                reopen.append(lab)
        if p["mandatory"]:
            p["note"] = ("phase %s is a mandatory gate: this answer does not reopen it; REOPEN %s would (a preview, "
                         "then a code) and hold every later phase" % (", ".join(p["mandatory"]), p["mandatory"][0]))
    elif eff in ("renew", "renew-all"):
        import datetime

        from . import clock, policy
        pol = policy.current(root)
        exp = (clock.today() + datetime.timedelta(days=opcmd.WAIVE_DEFAULT_DAYS)).isoformat()
        for wid in item.get("waivers") or []:
            w = {"id": wid, "owner": opcmd.WAIVE_DEFAULT_OWNER, "scope": "phase-%s" % item["phase"], "expiry": exp,
                 "reason": "price of %s %s" % (item["id"], key)}
            try:
                why = opcmd._renew_gate(root, st, w, pol)
            except Exception as e:  # noqa: BLE001
                why = "the dry run failed (%s)" % e
            if why:
                p["refused"].append({"id": wid, "why": why})
        p["note"] = "the renewed ones expire again on %s and file their own items then" % exp
        if p["refused"]:
            p["note"] += "; each refused one stays expired and files its own strict-or-renew item"
    elif eff in ("waive", "proceed-past", "accept-risk", "other", "wider-reading"):
        ph = phases.get(item["phase"])
        if ph and ph["status"] in state.DONE:
            if item["phase"] in auto.MANDATORY:
                p["mandatory"].append(item["phase"])
                p["codes"] += 2
                p["note"] = "phase %s is a closed mandatory gate: REOPEN %s <reason> <code> first" % (
                    item["phase"], item["phase"])
            else:
                reopen.append(item["phase"])
    elif eff == "revoke":
        p["findings"] = _item_findings(item)
        p["note"] = "the residual is an open item again"
    elif eff == "strict" and item.get("blocks") not in (None, "nothing"):
        p["note"] = "%s stays blocked until the agent fixes it" % item["blocks"]
    if reopen:
        target = min(reopen, key=lambda x: ids.get(x, 99))
        p["reopen"] = [target]
        rows = _held_rows(root, st, target)
        p["held"] = [r["label"] for r in rows]
        p["maybe_mandatory"] = [r["label"] for r in rows if r["mandatory"] and r["can"]]
        later = [x for x in reopen if x != target]
        if later:
            p["note"] = ("then %s %s judged again and re-close%s the normal way" % (
                ", ".join(later), "is" if len(later) == 1 else "are", "s" if len(later) == 1 else "") +
                ("; " + p["note"] if p["note"] else ""))
    return p


def price_key(p):  # the later codes weigh as before: the recommendation does not change with the wording
    return (len(p["mandatory"]), p["codes"] + p.get("later_codes", 0), len(p["reopen"]) + len(p["held"]))


def first_sentence(text):
    """The text up to its first sentence end (". " or a final "."), never a dot inside an id like gap-critic.B11."""
    m = re.search(r"\.(?:\s|$)", text)
    return text[:m.start()] if m else text


def price_text(p):
    bits = []
    if p["reopen"]:
        bits.append("reopens phase %s" % ", ".join(p["reopen"]))
    if p["held"]:
        bits.append("holds %d closed phase(s) (%s)" % (len(p["held"]), ", ".join(p["held"])))
    if p["mandatory"] and p.get("later_codes"):
        bits.append("mandatory gate(s) %s stay closed: %s would cost %d more code(s)" % (
            ", ".join(p["mandatory"]), " and ".join("REOPEN %s and APPROVE %s" % (m, m) for m in p["mandatory"]),
            p["later_codes"]))
    elif p["mandatory"]:
        bits.append("mandatory gate(s) %s need a code again" % ", ".join(p["mandatory"]))
    if p["maybe_mandatory"]:
        bits.append("APPROVE %s <code> if the change reaches it" % " / ".join(p["maybe_mandatory"]))
    bits.append("%d code(s) beyond this DECIDE" % p["codes"])
    if p["findings"]:
        bits.append("%d finding(s) open again" % len(p["findings"]))
    if p["refused"]:
        bits.append("%d refused by WAIVE's checks (%s)" % (len(p["refused"]), ", ".join(
            r["id"] for r in p["refused"][:6])))
    if not p["reopen"] and not p["held"] and not p["mandatory"]:
        bits.insert(0, "reopens nothing")
    return "; ".join(bits) + (". %s" % p["note"][0].upper() + p["note"][1:] if p["note"] else "")


# ---------------------------------------------------------------- the recommendation

def _leaves_protected(root, st, item, key):
    """The reason option `key` would leave a security, privacy or tenant finding or a BLOCKER, or None."""
    from . import inbox
    o = inbox.option(item, key) or {}
    if o.get("effect") in ("strict", "extra-run"):
        return None
    sev = str(item.get("severity") or "").lower()
    if sev == "blocker":
        return "it would leave a BLOCKER"
    from . import pathmap
    if item.get("security") or (item.get("phase") == pathmap.SECURITY and o.get("effect") == "proceed-past"):
        return "it would leave a security finding"
    for fid in _item_findings(item):
        prot, fsev = _finding_class(root, st, fid)
        if fsev == "blocker":
            return "it would leave BLOCKER %s" % fid
        if prot:
            return "it would leave %s, a security, privacy or tenant finding%s" % (
                fid, " (or one the gate cannot class)" if fsev == "unknown" else "")
    return None


def recommend(root, st, item, memo=None):
    """(key, why, prices): the recommendation the message shows, and every option's price."""
    memo = {} if memo is None else memo
    prices = {o["key"]: price(root, st, item, o["key"], memo) for o in item["options"]}
    usable = {o["key"]: o for o in item["options"] if not unmet(root, st, item, o["key"], memo)}
    veto = {k: _leaves_protected(root, st, item, k) for k in usable}
    ok = [k for k in usable if not veto[k]]
    strict = item["options"][0]["key"]
    agent = item.get("recommendation")
    if item.get("source") != "gate":
        if agent in ok:
            return agent, item.get("why") or "", prices
        why = veto.get(agent) or "its condition is not met"
        return strict, "the gate recommends %s instead of %s: %s" % (strict, agent, why), prices
    if not ok:
        return strict, "every other option would leave a protected finding", prices
    best = min(ok, key=lambda k: (price_key(prices[k]), k != strict))
    others = [k for k in usable if k != best]
    why = "%s costs %s" % (best, first_sentence(price_text(prices[best])))
    for k in others[:2]:
        why += "; %s costs %s%s" % (k, first_sentence(price_text(prices[k])), (" and %s" % veto[k]) if veto.get(k)
                                     else "")
    if best == strict and others and price_key(prices[best]) == min(price_key(prices[k]) for k in others):
        why += "; on a tie the strict option is recommended"
    return best, why, prices
