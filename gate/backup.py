"""Backups of product data (docs/DESIGN-0.11-safety.md item 3; decisions D4, D5, D6; operator addition 3).

A product that holds or will hold real users' data needs, before APPROVE 11:
  - a backup plan: a `## Backups` section in sdlc/06b-*.md (or, for a product whose 6b closed before 0.11, in
    sdlc/11-*.md: D5) naming the stores, the backup, restore, verify and off-machine list commands, RPO, RTO,
    retention, and an encrypted copy outside the machine that runs the product, with its schedule, retention and key
    holder (check-backup-6b, and again at 11);
  - evidence of the off-machine copy: a `STACK offsite` record of the gate's own listing, fresh, not empty, and named
    with the plan's encryption;
  - a timed restore drill the gate ran (`STACK drill`): verify matched, backup + restore within the RTO, at most 30
    days old, on the current stack pin (check-backup-drill).

A product is exempt when the gate reads that it holds no real users' data: phase 0 rules out customer personal data
and money flows (policy.sensitive) and `real_user_data` is not on. The exemption ends when either changes.
"""
import calendar
import hashlib
import json
import os
import re
import time

from . import state

FIELDS = ("Real users' data", "Stores", "Backup command", "Restore command", "Verify command", "Frequency and RPO",
          "RTO", "Retention", "Off-machine copy", "Off-machine schedule", "Off-machine retention",
          "Off-machine list command", "Key holder")
DURATION = re.compile(r"(\d+(?:\.\d+)?)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?)\b", re.I)
ENCRYPTION = {"age": ".age", "gpg": ".gpg", "pgp": ".gpg", "openpgp": ".gpg", "openssl": ".enc", "restic": "",
              "borg": ""}
LOCAL = re.compile(r"(?:\blocalhost\b|\b127\.0\.0\.1\b|this (?:mac|machine)|same (?:mac|machine)|(?:^|\s)[~/]\S*|"
                   r"\bthe repo(?:sitory)?\b|\bproduct tree\b|\bdocker volume\b)", re.I)
BAD_HOLDER = re.compile(r"\b(?:repo(?:sitory)?|agent|claude|\.env|the product|the server|ci)\b", re.I)
DRILL_MAX_DAYS = 30
DRILL_DUE_DAYS = 90
SECTION = re.compile(r"^##\s+Backups\s*$", re.M)


def _secs(text):
    """Seconds of the first duration in `text`, or None."""
    m = DURATION.search(text or "")
    if not m:
        return None
    n, u = float(m.group(1)), m.group(2).lower()
    mult = 1 if u.startswith("s") else 60 if u.startswith("m") else 3600 if u.startswith("h") else 86400
    return int(n * mult)


def required(root, st=None):
    """(True, why) when the product holds or will hold real users' data; (False, why exempt)."""
    from . import policy
    try:
        pol = policy.current(root)
    except Exception:  # noqa: BLE001 - unreadable policies: not exempt
        pol = {}
    if pol.get("real_user_data"):
        return True, "real_user_data is on (.sdlc/config/policies.yaml)"
    sens, why = policy.sensitive(root)
    if sens:
        return True, why
    return False, "the BRD declares no customer personal data and B22 (money flows) is N/A"


def plan_text(root):
    """(text, path) of the `## Backups` section at HEAD: 6b's documents first, then 11's (D5); (None, None)."""
    d = os.path.join(root, "sdlc")
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return None, None
    for pat in (r"^06b-.*\.md$", r"^11-.*\.md$"):
        for n in names:
            if not re.match(pat, n):
                continue
            with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                text = f.read()
            m = SECTION.search(text)
            if m:
                rest = text[m.end():]
                nxt = re.search(r"^##\s", rest, re.M)
                return rest[:nxt.start()] if nxt else rest, "sdlc/%s" % n
    return None, None


def parse(text):
    out = {}
    for m in re.finditer(r"^\s*-\s*\*\*([^*]+?):\*\*\s*(.*)$", text or "", re.M):
        out[m.group(1).strip()] = m.group(2).strip()
    return out


def _cmd(v):
    m = re.search(r"`([^`]+)`", v or "")
    return m.group(1) if m else ""


def encryption_suffix(plan):
    """The file suffix the off-machine copy's name must end with, from the method the plan names ("" for tools whose
    copies are not single files), or None when no method is named."""
    text = (plan.get("Off-machine copy") or "").lower()
    for k, suf in ENCRYPTION.items():
        if re.search(r"\b%s\b" % re.escape(k), text):
            return suf
    return ".enc" if "encrypt" in text else None


def named_volumes(root):
    """Named volumes of the stack's Compose files (top-level `volumes:`), or []."""
    from . import stack, stackpin
    from .v1 import hlib
    spec = None
    raw = stack.configured(root)
    if raw:
        try:
            spec = stack.validate(raw)
        except stack.SpecError:
            spec = None
    names = []
    try:
        files = [f["path"] for f in stackpin.compute(root, spec, strict=False)["files"] if f["why"] in (
            "a Compose file",) or f["why"].startswith("included by")] if spec else []
    except Exception:  # noqa: BLE001
        files = []
    if not files:
        files = [n for g in stackpin.LOOKUP for n in g if os.path.isfile(os.path.join(root, n))][:2]
    for rel in files:
        try:
            doc = hlib.load_yaml(os.path.join(root, rel)) or {}
        except Exception:  # noqa: BLE001,S112 - an unreadable file names no volume; the pin check reports it
            continue
        vols = doc.get("volumes") if isinstance(doc, dict) else None
        if isinstance(vols, dict):
            for k, v in vols.items():
                if isinstance(v, dict) and v.get("external"):
                    continue
                if k not in names:
                    names.append(str(k))
    return names


def plan_check(root, st, phase):
    """[(verdict, text)] for the plan."""
    from . import pathmap
    req, why = required(root, st)
    text, where = plan_text(root)
    if text is None:
        if not req:
            return [("PASS", "exempt: %s; no backup plan is needed until real users' data arrives" % why)]
        return [("FAIL", "the product holds or will hold real users' data (%s), and no sdlc/06b-*.md%s has a "
                         "`## Backups` section (the fields: %s)" % (why, " or sdlc/11-*.md" if phase == pathmap.RELEASE else "",
                                                                   ", ".join(FIELDS)))]
    plan = parse(text)
    rows = []
    real = (plan.get("Real users' data") or "").strip().lower()
    if real.startswith("none"):
        if req:
            return [("FAIL", "%s says no real users' data (none), but the gate reads otherwise: %s" % (where, why))]
        return [("PASS", "exempt, as %s says: %s" % (where, why))]
    missing = [f for f in FIELDS if not plan.get(f)]
    if missing:
        rows.append(("FAIL", "%s: the backup plan lacks %s" % (where, ", ".join(missing))))
    for f in ("Backup command", "Restore command", "Verify command", "Off-machine list command"):
        if plan.get(f) and not _cmd(plan[f]):
            rows.append(("FAIL", "%s: %s gives no command in backticks" % (where, f)))
    rpo = _secs(plan.get("Frequency and RPO"))
    rto = _secs(plan.get("RTO"))
    if plan.get("Frequency and RPO") and (rpo is None or "rpo" not in plan["Frequency and RPO"].lower()):
        rows.append(("FAIL", "%s: Frequency and RPO must state the RPO as a number with a unit (e.g. RPO 24 h)" % where))
    if plan.get("RTO") and rto is None:
        rows.append(("FAIL", "%s: RTO must be a number with a unit (e.g. 30 min)" % where))
    stores = (plan.get("Stores") or "").lower()
    for v in named_volumes(root):
        if v.lower() not in stores:
            rows.append(("FAIL", "%s: Stores does not cover the named volume %s of the stack's Compose files" % (
                where, v)))
    off = plan.get("Off-machine copy") or ""
    if off:
        if encryption_suffix(plan) is None:
            rows.append(("FAIL", "%s: the off-machine copy names no encryption method (age, gpg, openssl, restic, "
                                 "borg)" % where))
        if LOCAL.search(off):
            rows.append(("FAIL", "%s: the off-machine copy must be outside the machine that runs the product (%r "
                                 "names a local place)" % (where, LOCAL.search(off).group(0).strip())))
    for f in ("Off-machine schedule", "Off-machine retention"):
        if plan.get(f) and not re.search(r"\d|daily|weekly|hourly|monthly", plan[f], re.I):
            rows.append(("FAIL", "%s: %s gives no interval or count" % (where, f)))
    kh = plan.get("Key holder") or ""
    if kh and BAD_HOLDER.search(kh) and not re.search(r"\bnever\b", kh, re.I):
        rows.append(("FAIL", "%s: the key holder must be a person (the operator), never %r" % (
            where, BAD_HOLDER.search(kh).group(0))))
    if not rows:
        rows.append(("PASS", "%s: the backup plan names every field; RPO %ss, RTO %ss; off-machine copy %s" % (
            where, rpo, rto, off[:120])))
    return rows


def _records(st, action):
    return [r for r in st.get("_gate_records") or [] if r.get("action") == action]


def _ts(s):
    try:
        return calendar.timegm(time.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def offsite_check(root, st, plan, now=None):
    now = now or _now_epoch()
    recs = _records(st, "STACK offsite")
    if not recs:
        return [("FAIL", "no `STACK offsite` record: run /moadix:stack offsite (no code) so the gate lists the "
                         "off-machine copies itself")]
    pl = recs[-1]["payload"]
    newest = pl.get("newest") or {}
    if pl.get("exit") != 0 or not newest:
        return [("FAIL", "the last /moadix:stack offsite (%s) listed no copy (exit %s%s)" % (
            recs[-1].get("ts"), pl.get("exit"), "; %s" % pl["error"] if pl.get("error") else ""))]
    rows = []
    interval = _secs(plan.get("Off-machine schedule")) or (86400 if re.search(r"daily", plan.get(
        "Off-machine schedule") or "", re.I) else 7 * 86400 if re.search(r"weekly", plan.get(
            "Off-machine schedule") or "", re.I) else 3600 if re.search(r"hourly", plan.get(
                "Off-machine schedule") or "", re.I) else 86400)
    t = _ts(newest.get("time"))
    if t is None or now - t > 2 * interval:
        rows.append(("FAIL", "the newest off-machine copy %s is from %s, older than twice the schedule (%ss)" % (
            newest.get("name"), newest.get("time"), 2 * interval)))
    if not isinstance(newest.get("size"), int) or newest["size"] <= 0:
        rows.append(("FAIL", "the newest off-machine copy %s is empty" % newest.get("name")))
    suf = encryption_suffix(plan)
    if suf and not str(newest.get("name") or "").endswith(suf):
        rows.append(("FAIL", "the newest off-machine copy %s is not named with the plan's encryption (%s)" % (
            newest.get("name"), suf)))
    if not rows:
        rows.append(("PASS", "off-machine copy %s (%d bytes, %s; %d listed), listed by the gate at %s. The gate cannot "
                             "decrypt it: encryption is attested by the plan and the name, not proven" % (
                                 newest["name"], newest["size"], newest["time"], pl.get("count") or 0,
                                 recs[-1].get("ts"))))
    return rows


def _now_epoch():
    from . import clock
    if getattr(clock, "FIXTURE", False) and os.environ.get("MOADIX_FIXTURE_NOW"):
        return int(os.environ["MOADIX_FIXTURE_NOW"])
    return int(time.time())


def pin_digest(pin):
    return hashlib.sha256(json.dumps(pin or {}, sort_keys=True).encode()).hexdigest() if pin else None


def drill_check(root, st, plan, now=None):
    from . import stackpin
    now = now or _now_epoch()
    recs = [r for r in _records(st, "STACK drill") if (r.get("payload") or {}).get("verify_match") is not None]
    if not recs:
        return [("FAIL", "no restore drill: run /moadix:stack drill (no code); the gate backs up the live stack, "
                         "restores into a scratch project, compares, and removes the scratch")]
    r = recs[-1]
    pl = r["payload"]
    rows = []
    rto = _secs(plan.get("RTO"))
    if not pl.get("verify_match"):
        rows.append(("FAIL", "the last drill (%s): the restored data did not match the live data (verify)" % r.get("ts")))
    took = (pl.get("backup_s") or 0) + (pl.get("restore_s") or 0)
    if rto is not None and took > rto:
        rows.append(("FAIL", "the last drill took %.0fs (backup %.0fs + restore %.0fs), more than the RTO %ss" % (
            took, pl.get("backup_s") or 0, pl.get("restore_s") or 0, rto)))
    t = _ts(r.get("ts"))
    if t is None or now - t > DRILL_MAX_DAYS * 86400:
        rows.append(("FAIL", "the last drill is from %s, more than %d days ago" % (r.get("ts"), DRILL_MAX_DAYS)))
    pin, _seq = stackpin.pinned(root)
    if pl.get("pin") != pin_digest(pin):
        rows.append(("FAIL", "the last drill ran on another stack pin (the stack: was adopted again since): drill "
                             "again"))
    if not rows:
        rows.append(("PASS", "restore drill at %s: verify matched; backup %.0fs + restore %.0fs within RTO %ss" % (
            r.get("ts"), pl.get("backup_s") or 0, pl.get("restore_s") or 0, rto)))
    return rows


def release_check(root, st):
    """[(verdict, text)] for check-backup-drill (phase 11)."""
    req, why = required(root, st)
    if not req:
        return [("PASS", "exempt: %s" % why)]
    from . import pathmap
    rows = plan_check(root, st, pathmap.RELEASE)
    if any(v == "FAIL" for v, _t in rows):
        return rows
    text, _w = plan_text(root)
    plan = parse(text)
    return rows + offsite_check(root, st, plan) + drill_check(root, st, plan)


def drills_md(st):
    lines = ["# Restore drills", "", "Rendered by the gate from its STACK drill records; never edited by hand.", "",
             "| When | Verify | Backup s | Restore s | Dump sha256 | Cleanup |", "|---|---|---|---|---|---|"]
    for r in _records(st, "STACK drill"):
        pl = r.get("payload") or {}
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            r.get("ts"), {True: "match", False: "MISMATCH"}.get(pl.get("verify_match"), "not reached"),
            pl.get("backup_s"), pl.get("restore_s"), str(pl.get("dump_sha256") or "")[:16], pl.get("cleanup")))
    return "\n".join(lines) + "\n"


def watch(root, now=None):
    """D4 and D6, run by auto.advance: [item ids filed]. A released product that holds real users' data gets one item
    when its backups are not proven (the plan, the off-machine copy, a drill), and an fyi item when its last drill is
    older than 90 days. Neither needs a code; the release check (check-backup-drill) is what blocks the next feature's
    APPROVE 11, and a hotfix (its own scope) is not blocked."""
    from . import inbox, pathmap, waiverwatch
    st, problems = state.current_state(root)
    if problems:
        return []
    req, why = required(root, st)
    if not req:
        return []
    rel = next((p for p in st.get("product_phases") or st.get("phases") or [] if p["label"] == pathmap.RELEASE),
               None)
    if not rel or rel["status"] not in ("APPROVED", "PROCEED-PAST"):
        return []
    tags = waiverwatch._tags(root)
    out, now = [], now or _now_epoch()
    rows = release_check(root, st)
    fails = [t for v, t in rows if v == "FAIL"]
    tag = "backup-due:%s" % (rel.get("seq") or "release")
    if fails and tag not in tags:
        out.append(inbox.add_gate_item(root, {
            "phase": waiverwatch._phase(st), "kind": "fyi",
            "what": ("real users' data arrived (%s) and the backups are not proven: %s. The next feature's APPROVE 11 "
                     "waits for them (check-backup-drill); a hotfix does not" % (why, "; ".join(fails[:3])))[:1200],
            "evidence": [tag], "choice": "the agent writes the backup plan, then runs /moadix:stack offsite and drill",
            "options": [{"key": "ok", "effect": "strict", "text": "the agent does it now"},
                        {"key": "noted", "effect": "other", "text": "noted; nothing changes"}],
            "recommendation": "ok", "why": "a product with real users' data needs a tested restore", "blocks": "nothing"},
            st))
    drills = [r for r in _records(st, "STACK drill") if (r.get("payload") or {}).get("verify_match")]
    last = _ts(drills[-1].get("ts")) if drills else None
    if not fails and last is not None and now - last > DRILL_DUE_DAYS * 86400:
        tag = "drill-due:%s" % drills[-1].get("ts")
        if tag not in tags:
            out.append(inbox.add_gate_item(root, {
                "phase": waiverwatch._phase(st), "kind": "fyi",
                "what": "restore drill due: the last one ran %s, more than %d days ago" % (drills[-1].get("ts"),
                                                                                        DRILL_DUE_DAYS),
                "evidence": [tag], "choice": "the agent runs /moadix:stack drill (no code)",
                "options": [{"key": "ok", "effect": "strict", "text": "the agent runs it"},
                            {"key": "noted", "effect": "other", "text": "noted; nothing changes"}],
                "recommendation": "ok", "why": "decision D6: every 90 days once the product holds real data",
                "blocks": "nothing"}, st))
    return out
