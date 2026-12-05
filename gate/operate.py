#!/usr/bin/python3
"""0.9.12 (Amendment 4 section 3): phase 13, Operate: the site reliability record of a released product.

It opens with the product's first release (the first APPROVE 11, or an onboarded product's APPROVE B) and stays open:
it is not a ledger phase and nothing approves it. The gate reads it when the operator sends STATUS or opens a session,
never on an agent schedule. Continuous monitoring lives in the product's own CI and hosting.

The record (committed; read at HEAD, so an uncommitted edit changes nothing):

  sdlc/operate/13-operate.md      OP1 SLOs with alert thresholds, OP2 synthetic checks of the top three journeys,
                                  OP3 error tracking and a dated deliberate-error test, OP6 the restore drill's cadence
                                  and last drill (with committed evidence), OP8 the cost review against R7 and OP10
                                  the tool-pin and Claude Code review (each with its cadence), OP9 feedback items
                                  (each closed as HOTFIX <id>, FEATURE <id>, rejected: <reason>, or open)
  sdlc/operate/incidents/INC-n.md OP4 the incident (Time, Severity SEV1-SEV4, Impact, Cause, Fix, Link, Status); OP5 a
                                  `## Postmortem` for a resolved SEV1 or SEV2

OP7, the dependency and CVE watch, is the gate's own: OSV and Trivy re-run on the released commit (check-scanners
--phase 13, evidence under .sdlc/evidence/13/), started by STATUS when the last scan is missing, older than 30 days
or of an older release. Its result is .sdlc/cache/operate-scan.json.

What the gate says: every item that is missing, wrong or overdue appears in STATUS and at session start. None blocks
feature work, except an open SEV1 incident, which refuses FEATURE (gate/opcmd.py). An incident's Link names a hotfix
(HF-<id>) or a feature cycle (FC-<id>) the ledger has, or `rejected: <reason>`.

    operate.py scan <product-root> <release-commit>      the OP7 worker (started by STATUS)
"""
import calendar
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    __package__ = "gate"  # noqa: A001

from gate import pathmap, state  # noqa: E402

DIR = "sdlc/operate"
RECORD = DIR + "/13-operate.md"
INCIDENTS = DIR + "/incidents"
SCAN_MAX_DAYS = 30
SCAN_TOOLS = ("osv-scanner", "trivy")
SCAN_TIMEOUT = 3600
JOURNEYS = 3
FIELD = re.compile(r"\*\*([A-Za-z][A-Za-z0-9 _/-]*?):\*\*\s*([^|]*)")
DATE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})")
PATHREF = re.compile(r"(?:^|\s)((?:docs|sdlc|ops|evidence|tests)/[A-Za-z0-9_./-]+)")
SEVERITY = re.compile(r"^SEV([1-4])\b")
INC_FILE = re.compile(r"^INC-(\d{1,6})\.md$")


def is_open(st):
    return bool(st.get("_last_release"))


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout


def _show(root, rel):
    rc, out = _git(root, "show", "HEAD:" + rel)
    return out if rc == 0 else None


def _tracked(root, rel):
    rc, out = _git(root, "ls-tree", "--name-only", "HEAD", "--", rel)
    return rc == 0 and out.strip() == rel


def _placeholder(v):
    return not v or not v.strip() or bool(re.search(r"\{\{|\bTBD\b|\bTODO\b|^<.*>$", v.strip()))


def _records(text, key):
    """Each `- **<key>[-n]:** ... | **X:** ...` line as a dict of its fields (the first under its own name)."""
    out = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s.startswith(("- ", "* ")):
            continue
        fields = [(n.strip(), v.strip()) for n, v in FIELD.findall(s)]
        if fields and (fields[0][0] == key or re.match(r"^%s-\d+$" % re.escape(key), fields[0][0])):
            d = {"_id": fields[0][0], "_value": fields[0][1]}
            d.update(fields[1:])
            out.append(d)
    return out


def _field(text, name):
    for r in _records(text, name):
        return r["_value"]
    return None


def _epoch_day(s):
    m = DATE.match(s or "")
    if not m:
        return None
    try:
        return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d"))
    except ValueError:
        return None


def _days(v):
    m = re.match(r"^\s*(\d{1,4})\s*days?\b", v or "")
    return int(m.group(1)) if m else None


def _item(op, text, overdue=False, blocks=None):
    return {"op": op, "text": text, "overdue": overdue, "blocks": blocks}


def _cadenced(text, op, cadence_name, last_name, what, now, evidence=None):
    """An item list for a dated review on a stated cadence (OP6, OP8, OP10)."""
    items = []
    cad = _days(_field(text, cadence_name))
    last = _field(text, last_name)
    t = _epoch_day(last)
    if cad is None:
        items.append(_item(op, "%s: no cadence (`- **%s:** <n> days`)" % (what, cadence_name)))
    if t is None:
        items.append(_item(op, "%s: no dated last one (`- **%s:** YYYY-MM-DD ...`)" % (what, last_name)))
    elif cad is not None and now - t > cad * 86400:
        items.append(_item(op, "%s OVERDUE: the last was on %s, and the cadence is %d days" % (
            what, time.strftime("%Y-%m-%d", time.gmtime(t)), cad), overdue=True))
    if evidence is not None and t is not None:
        refs = PATHREF.findall(last or "")
        if not refs:
            items.append(_item(op, "%s: the last one names no evidence file" % what))
        for ref in refs:
            if not evidence(ref):
                items.append(_item(op, "%s: its evidence %s is not committed" % (what, ref)))
    return items


def _scopes(st):
    return {f["id"]: f.get("kind") or "feature" for f in st.get("features") or []}


def _closed_as(v, scopes):
    """None when `v` closes a feedback item or links an incident validly, else why not."""
    v = (v or "").strip()
    m = re.match(r"^(?:HOTFIX\s+|HF-)([A-Za-z0-9_.-]+)$", v)
    if m:
        return None if scopes.get(pathmap.HOTFIX_PREFIX + m.group(1)) == "hotfix" else \
            "names %s, a hotfix the ledger does not have" % v
    m = re.match(r"^(?:FEATURE\s+|FC-)([A-Za-z0-9_.-]+)$", v)
    if m:
        return None if scopes.get(m.group(1)) == "feature" else \
            "names %s, a feature the ledger does not have" % v
    m = re.match(r"^rejected:\s*(.*)$", v, re.I)
    if m:
        return None if not _placeholder(m.group(1)) else "is rejected without a reason"
    return "is neither HOTFIX <id>, FEATURE <id> nor rejected: <reason>"


def _record_items(root, text, st, now):
    items = []
    slos = _records(text, "SLO")
    if not slos:
        items.append(_item("OP1", "no SLO (`- **SLO-n:** ... | **Target:** ... | **Alert:** ...`)"))
    for r in slos:
        if _placeholder(r.get("Target")):
            items.append(_item("OP1", "%s has no target" % r["_id"]))
        if _placeholder(r.get("Alert")):
            items.append(_item("OP1", "%s has no alert threshold" % r["_id"]))
    journeys = [r for r in _records(text, "Journey") if not _placeholder(r["_value"]) and
                not _placeholder(r.get("Check"))]
    if len(journeys) < JOURNEYS:
        items.append(_item("OP2", "%d synthetic check(s); the top three journeys each need one "
                                  "(`- **Journey:** ... | **Check:** ...`)" % len(journeys)))
    if _placeholder(_field(text, "Error tracking")):
        items.append(_item("OP3", "no error tracking named"))
    det = _field(text, "Deliberate error test")
    if _epoch_day(det) is None:
        items.append(_item("OP3", "no dated deliberate error test (`- **Deliberate error test:** YYYY-MM-DD <evidence>`)"))
    else:
        for ref in PATHREF.findall(det):
            if not _tracked(root, ref):
                items.append(_item("OP3", "the deliberate error test's evidence %s is not committed" % ref))
    items += _cadenced(text, "OP6", "Restore drill cadence", "Last restore drill", "the restore drill", now,
                       evidence=lambda ref: _tracked(root, ref))
    items += _cadenced(text, "OP8", "Cost review cadence", "Last cost review", "the cost review (against R7)", now)
    scopes = _scopes(st)
    for r in _records(text, "FB"):
        closed = r.get("Closed")
        if (closed or "").strip().lower() == "open":
            items.append(_item("OP9", "%s is open (%s)" % (r["_id"], r["_value"][:80])))
            continue
        why = _closed_as(closed, scopes)
        if why:
            items.append(_item("OP9", "%s %s" % (r["_id"], why)))
    items += _cadenced(text, "OP10", "Tool-pin review cadence", "Last tool-pin review",
                       "the tool-pin and Claude Code version review", now)
    return items


def incidents(root):
    """[(id, text)] of the committed incident files, in number order."""
    rc, out = _git(root, "ls-tree", "--name-only", "HEAD", INCIDENTS + "/")
    files = []
    for rel in out.splitlines() if rc == 0 else []:
        m = INC_FILE.match(os.path.basename(rel))
        if m:
            files.append((int(m.group(1)), rel))
    return [("INC-%d" % n, _show(root, rel) or "") for n, rel in sorted(files)]


def _incident_items(root, st):
    items, scopes = [], _scopes(st)
    for iid, text in incidents(root):
        sev = SEVERITY.match(_field(text, "Severity") or "")
        status = (_field(text, "Status") or "").strip().lower()
        if not sev:
            items.append(_item("OP4", "%s has no severity (SEV1 to SEV4)" % iid))
        if status not in ("open", "resolved"):
            items.append(_item("OP4", "%s has no status (open or resolved)" % iid))
        if sev and sev.group(1) == "1" and status == "open":
            items.append(_item("OP4", "%s is an open SEV1 incident" % iid, blocks="FEATURE"))
        link = _field(text, "Link")
        if status == "resolved":
            for name in ("Time", "Impact", "Cause", "Fix"):
                if _placeholder(_field(text, name)):
                    items.append(_item("OP4", "%s is resolved without its %s" % (iid, name.lower())))
            why = "has no link (HF-<id>, FC-<id> or rejected: <reason>)" if _placeholder(link) else \
                _closed_as(link, scopes)
            if why:
                items.append(_item("OP4", "%s %s" % (iid, why)))
            if sev and sev.group(1) in ("1", "2"):
                pm = re.search(r"^##\s+Postmortem\s*$(.*?)(?=^##\s|\Z)", text, re.M | re.S)
                if not pm or _placeholder(pm.group(1)):
                    items.append(_item("OP5", "%s (SEV%s, resolved) has no postmortem (`## Postmortem`)" % (
                        iid, sev.group(1))))
        elif not _placeholder(link):
            why = _closed_as(link, scopes)
            if why:
                items.append(_item("OP4", "%s %s" % (iid, why)))
    return items


# ---------------------------------------------------------------- OP7: the gate's scan of the released commit
def scan_file(root):
    return os.path.join(root, state.SDLC, "cache", "operate-scan.json")


def _lock(root):
    return os.path.join(root, state.SDLC, "cache", "operate-scan.lock")


def last_scan(root):
    try:
        with open(scan_file(root)) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def scan_due(root, st, now=None):
    """Why the OP7 scan is due (missing, a newer release, older than 30 days), else None."""
    now = time.time() if now is None else now
    data = last_scan(root)
    if not data:
        return "OP7: the gate's OSV and Trivy scan of the released commit has not run"
    if data.get("release") != st.get("_last_release"):
        return "OP7: the last scan was of release %s; the released commit is now %s" % (
            str(data.get("release"))[:12], str(st.get("_last_release"))[:12])
    if now - float(data.get("at_epoch") or 0) > SCAN_MAX_DAYS * 86400:
        return "OP7 OVERDUE: the last scan of the released commit is older than %d days (%s)" % (
            SCAN_MAX_DAYS, data.get("at"))
    return None


def _scan_items(root, st, now):
    due = scan_due(root, st, now)
    if due:
        return [_item("OP7", due, overdue="OVERDUE" in due)]
    items = []
    for tool, r in sorted((last_scan(root) or {}).get("results", {}).items()):
        if r.get("rc") == 1:
            items.append(_item("OP7", "%s found high or critical issues on the released lockfile: %s (a HOTFIX or a "
                                      "FEATURE closes them)" % (tool, r.get("summary", "")[:200])))
        elif r.get("rc") != 0:
            items.append(_item("OP7", "%s could not run on the released commit: %s" % (tool, r.get("summary", "")[:200])))
    return items


def _scanner(root, ref, tool):
    """The default runner: the gate's check-scanners on the exported release commit, recorded under phase 13."""
    from gate import validate
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/var/empty"),
           "LANG": "en_US.UTF-8", "MOADIX_PRODUCT_ROOT": root, "MOADIX_GATE_RUN": "yes", "MOADIX_SCAN_REF": ref,
           "TMPDIR": tempfile.gettempdir()}
    if os.path.exists(os.path.join(validate.GATE_DIR, "_testguard.py")):  # test fixtures only
        env.update({k: os.environ[k] for k in validate.GUARD_KEYS if k in os.environ})
    p = subprocess.run([sys.executable, "-I", os.path.join(validate.GATE_DIR, "v1", "check_scanners.py"),
                        "--tool", tool, "--phase", "13"], cwd=root, env=env, capture_output=True, text=True,
                       timeout=SCAN_TIMEOUT)
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    return p.returncode, " ".join(lines[:3])[:600]


def run_scan(root, release, runner=None):
    runner = runner or _scanner
    res = {"release": release, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "at_epoch": time.time(),
           "results": {}}
    for tool in SCAN_TOOLS:
        try:
            rc, summary = runner(root, release, tool)
        except Exception as e:  # unknown, never a pass
            rc, summary = 2, "%s: %s" % (type(e).__name__, str(e)[:200])
        res["results"][tool] = {"rc": rc, "summary": summary}
    os.makedirs(os.path.dirname(scan_file(root)), exist_ok=True)
    with open(scan_file(root) + ".tmp", "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
    os.replace(scan_file(root) + ".tmp", scan_file(root))
    return res


def _running(root):
    try:
        with open(_lock(root)) as f:
            pid, started = f.read().split()
        os.kill(int(pid), 0)
        return time.time() - float(started) < SCAN_TIMEOUT * len(SCAN_TOOLS)
    except (OSError, ValueError):
        return False


def start_scan(root, release):
    """Start the OP7 worker unless one runs. Never raises."""
    if _running(root):
        return False
    try:
        os.makedirs(os.path.dirname(_lock(root)), exist_ok=True)
        with open(os.path.join(os.path.dirname(_lock(root)), "operate-scan.log"), "w") as log:
            subprocess.Popen([sys.executable, "-I", os.path.realpath(__file__), "scan", root, release], cwd=root,
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                             close_fds=True)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- what the gate says
def review(root, st, now=None):
    """Every operate item: [{op, text, overdue, blocks}]. Empty before the first release."""
    if not is_open(st):
        return []
    now = time.time() if now is None else now
    text = _show(root, RECORD)
    items = [_item("OP1", "no operate record yet (%s, from the template of /moadix:operate)" % RECORD)] \
        if text is None else _record_items(root, text, st, now)
    items += _incident_items(root, st)
    items += _scan_items(root, st, now)
    return items


def feature_block(root, st):
    """Why FEATURE is refused (an open SEV1 incident), else None."""
    with contextlib.suppress(Exception):
        sev1 = [i for i in review(root, st) if i.get("blocks") == "FEATURE"]
        if sev1:
            return ("%s: an open SEV1 incident blocks FEATURE until it is resolved (Amendment 4 section 3; a HOTFIX is "
                    "allowed)" % "; ".join(i["text"] for i in sev1))
    return None


def status_text(root, st, start=True, now=None):
    """The STATUS and session-start lines for phase 13; starts the OP7 scan when it is due."""
    if not is_open(st):
        return ""
    try:
        items = review(root, st, now)
    except Exception as e:  # STATUS always answers
        return " Operate (phase 13): could not be read (%s)." % type(e).__name__
    started = ""
    if start and scan_due(root, st, now):
        started = " The gate started the OP7 scan of release %s (OSV and Trivy); its result shows in the next " \
                  "STATUS." % str(st["_last_release"])[:12] if start_scan(root, st["_last_release"]) else \
            " The OP7 scan is running."
    if not items:
        return " Operate (phase 13): nothing open or overdue.%s" % started
    over = sum(1 for i in items if i["overdue"])
    return " Operate (phase 13): %d item(s)%s: %s.%s" % (
        len(items), ", %d overdue" % over if over else "", "; ".join("%s %s" % (i["op"], i["text"]) for i in items),
        started)


def main(argv):
    if len(argv) != 3 or argv[0] != "scan":
        sys.stderr.write("usage: operate.py scan <product-root> <release-commit>\n")
        return 2
    root, release = os.path.realpath(argv[1]), argv[2]
    if not re.match(r"^[0-9a-f]{40}$", release):
        return 2
    with open(_lock(root), "w") as f:
        f.write("%d %f" % (os.getpid(), time.time()))
    try:
        run_scan(root, release)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(_lock(root))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
