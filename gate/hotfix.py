"""0.9.11 (Amendment 4 section 1): the hotfix lane's gate-side helpers (the scope itself is gate/pathmap.py
HOTFIX, the command HOTFIX <id> <code> in gate/opcmd.py, the checks gate/v1/check_hotfix.py).

HF8, the follow-up (the hotfix's phase 12), is approved within FOLLOW_UP_DAYS of the release (its phase 11's
approval); past that STATUS shows it overdue.
"""
import calendar
import time

from . import pathmap

FOLLOW_UP_DAYS = 7


def _epoch(ts):
    try:
        return calendar.timegm(time.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def follow_up(st, now=None):
    """(days since the release, overdue: bool) for an active hotfix at its follow-up, else None."""
    if not pathmap.is_hotfix(st.get("feature")) or st.get("current_phase") != pathmap.RETRO:
        return None
    rel = next((p for p in st["phases"] if p["label"] == pathmap.RELEASE), None)
    t = _epoch((rel or {}).get("at"))
    if t is None:
        return None
    days = int(((now if now is not None else time.time()) - t) // 86400)
    return days, days >= FOLLOW_UP_DAYS


def status_text(st, now=None):
    f = follow_up(st, now)
    if f is None:
        return ""
    days, overdue = f
    hid = pathmap.hotfix_id(st["feature"])
    if overdue:
        return (" HOTFIX %s FOLLOW-UP OVERDUE: released %d days ago; HF8 (phase %s: the regression test, the product "
                "documents to update, the root-cause follow-up) is due within %d days of the release." % (
                    hid, days, pathmap.RETRO, FOLLOW_UP_DAYS))
    return " Hotfix %s: follow-up (HF8, phase %s) due within %d days of the release (%d left)." % (
        hid, pathmap.RETRO, FOLLOW_UP_DAYS, FOLLOW_UP_DAYS - days)
