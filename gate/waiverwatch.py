"""Waivers near and past their expiry (docs/DESIGN-0.10-operator-load.md item 7). Run by auto.advance.

- 3 days before a waiver expires: one fyi item (no answer needed), with `D-n renew` for 30 more days.
- A waiver that expired after 0.10 first ran, recorded while a phase now closed was current: one gate item, `strict`
  (the finding counts again; the closed phase is reopened by the DECIDE that answers it) or `renew`.
- Waivers that had already expired when 0.10 first ran: one migration item listing them all, `strict` or
  `renew-all`, and a MIGRATE journal entry. They file nothing else, and nothing is reopened until the item is
  answered.

Each item is filed once (a tag in its evidence). Renewals go through the checks of the operator's own WAIVE.
"""
import datetime

from . import clock, state

WARN_DAYS = 3
RELEASE = "0.10"


def _date(s):
    try:
        return datetime.date(*(int(x) for x in str(s).split("-")))
    except (TypeError, ValueError):
        return None


def _tags(root):
    from . import inbox
    return {t for it in inbox.read(root) if "_malformed" not in it for t in it.get("evidence") or []}


def relied_closed(st, wid):
    """The closed phases of the current scope that were current when waiver `wid` was recorded."""
    wp = (st.get("_waiver_payload") or {}).get(wid) or {}
    if wp.get("feature") != st.get("feature"):
        return []
    lab = wp.get("phase_at")
    return [p["label"] for p in st.get("phases") or [] if p["label"] == lab and p["status"] in state.DONE]


def _phase(st):
    cur = st.get("current_phase")
    return cur if cur not in (None, "done") else (st.get("phases") or [{}])[-1].get("label")


def run(root, today=None):
    """The items filed now: [ids]."""
    from . import auto, inbox, route
    st, problems = state.current_state(root)
    if problems:
        return []
    first, _made = route.first_run(root, st)
    install = _date(first.get("day")) or clock.today()
    today = today or clock.today()
    tags = _tags(root)
    out = []
    ws = [w for w in st.get("waivers") or [] if _date(w.get("expiry"))]
    # the migration: every waiver already expired when 0.10 first ran
    pre = sorted((w for w in ws if _date(w["expiry"]) < install), key=lambda w: str(w["id"]))
    mtag = "waiver-migration:%s" % RELEASE
    if pre and mtag not in tags:
        ids = [str(w["id"]) for w in pre]
        phases = sorted({lab for w in pre for lab in relied_closed(st, str(w["id"]))},
                        key=lambda x: next((p["id"] for p in st["phases"] if p["label"] == x), 99))
        if RELEASE not in (st.get("_migrations") or {}):
            with auto._locked(root):
                if not auto.check(root)[2]:
                    auto._append(root, "MIGRATE %s" % RELEASE, {"release": RELEASE, "day": install.isoformat(),
                                                                "waivers": ids, "source_commit": auto._head(root)})
        detail = "; ".join("%s (expired %s%s)" % (
            w["id"], w["expiry"], ", relied on by closed phase %s" % ", ".join(relied_closed(st, str(w["id"])))
            if relied_closed(st, str(w["id"])) else "") for w in pre)
        out.append(inbox.add_gate_item(root, {
            "phase": _phase(st), "kind": "waiver-migration",
            "what": ("%d waiver(s) had already expired when MOADIX 0.10 was installed (%s): %s" % (
                len(ids), install.isoformat(), detail))[:1200],
            "evidence": [mtag], "waivers": ids, "phases": phases,
            "choice": "nothing is reopened until you answer; the expired waivers cover nothing",
            "options": [{"key": "strict", "effect": "strict",
                         "text": "keep them expired; reopen the closed phases that relied on them (%s)" % (
                             ", ".join(phases) or "none")},
                        {"key": "renew-all", "effect": "renew-all",
                         "text": "renew each for 30 days, through the checks of WAIVE (a refused one stays expired)"}],
            "recommendation": "renew-all" if not phases else "strict",
            "why": "waivers that expired before 0.10 file one item, not one each, and reopen nothing by themselves",
            "blocks": "nothing"}, st))
        tags.add(mtag)
    for w in ws:
        wid, exp = str(w["id"]), _date(w["expiry"])
        if exp < install and wid not in (st.get("_renew_refused") or {}):
            continue  # the migration item covers it (0.11, F7: unless its renewal was refused: it files its own)
        left = (exp - today).days
        if 0 <= left <= WARN_DAYS:
            tag = "waiver-warn:%s:%s" % (wid, exp.isoformat())
            if tag not in tags:
                rel = relied_closed(st, wid) or [str(((st.get("_waiver_payload") or {}).get(wid) or {}).get(
                    "phase_at") or _phase(st))]
                out.append(inbox.add_gate_item(root, {
                    "phase": _phase(st), "kind": "fyi",
                    "what": "waiver %s expires %s; phases relying on it: %s" % (wid, exp.isoformat(), ", ".join(rel)),
                    "evidence": [tag], "waivers": [wid], "phases": rel, "finding": wid,
                    "choice": "nothing: it expires on its date unless renewed",
                    "options": [{"key": "ok", "effect": "strict", "text": "let it expire"},
                                {"key": "renew", "effect": "renew", "text": "30 more days, through the checks of WAIVE"}],
                    "recommendation": "ok", "why": "a waiver nearing its expiry", "blocks": "nothing"}, st))
                tags.add(tag)
        elif left < 0:
            rel = relied_closed(st, wid)
            tag = "waiver-expired:%s:%s" % (wid, exp.isoformat())
            if rel and tag not in tags:
                out.append(inbox.add_gate_item(root, {
                    "phase": _phase(st), "kind": "waiver-expired",
                    "what": "waiver %s expired %s; phase %s was closed relying on it" % (
                        wid, exp.isoformat(), ", ".join(rel)),
                    "evidence": [tag], "waivers": [wid], "phases": rel, "finding": wid,
                    "choice": "the waiver covers nothing now; the finding counts again",
                    "options": [{"key": "strict", "effect": "strict",
                                 "text": "the finding is open again: reopen phase %s to fix it" % ", ".join(rel)},
                                {"key": "renew", "effect": "renew", "text": "30 more days, through the checks of WAIVE"}],
                    "recommendation": "strict", "why": "a closed phase relied on a waiver that has expired",
                    "blocks": "nothing", "severity": "major"}, st))
                tags.add(tag)
    return out
