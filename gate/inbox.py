"""0.9.1 (Amendment 5 sections 12.2 to 12.5, ruling R8): the decision inbox.

The agent never pauses for a decision outside the policies. It takes the strictest option (12.3), applies it,
proposes the item and goes on with the work that does not depend on it:

    .sdlc-proposals/inbox/<any name>.yaml
        phase: "7"                       the phase it came up in
        kind: broken-check               finding | broken-check | risk | unknown | carry | collapse | proposal |
                                         business | budget | builder | auto-refused
        what: "..."                      the finding, check or question, with path:line or evidence references
        evidence: ["path:line", ...]
        choice: "..."                    the strictest option, already applied
        options:                         every option, the strict one first (effect strict)
          - {key: keep-failing, effect: strict, text: "..."}
          - {key: proceed-past, effect: proceed-past, text: "..."}
        recommendation: proceed-past     an option key
        why: "..."                       why the agent recommends it
        blocks: "nothing"                nothing | phase <label> | all
        check: check-x-7                 (broken-check: the failing validator)
        finding: gap-critic.GC-7-3       (finding: the finding id WAIVE would name)
        severity: MAJOR                  required on finding and broken-check items: BLOCKER | MAJOR | MINOR |
                                         critical | high | medium | low | info. A MINOR, low or info finding,
                                         broken-check, risk, unknown or carry item is never filed: the gate
                                         journals it as an AUTO-CARRY (gate/route.py, 0.10 item 1)
        risk: unfixed-image              (risk: unfixed-image | other)
        attempts:                        0.9.10 (Amendment 5 section 3.1): required when an option waives or
          - fix: "..."                   proceeds past: each fix tried, the checks re-run, and why it failed
            rerun: "..."                 (optional `commit`: the attempt's commit, which must exist)
            failed: "..."

The gate takes it in (ingest, run by the Stop hook, the validator worker and every recorded command): it checks
the fields, gives it the next ID `D-n` (never reused), appends it to the hash-chained `.sdlc/inbox.jsonl` and
removes the proposal. A proposal that fails its check stays where it is, and REVIEW says why. Only the gate
writes the inbox: the hook refuses the agent's writes under .sdlc/. Every operator line records the inbox's
length and head hash (`inbox` in its payload), so a removed or changed item is an integrity failure.

The gate renders `.sdlc/DECISIONS-PENDING.md` (open items) and `.sdlc/decisions.md` (the registry: answered
items, with the answer and its ledger seq) for the agent and the operator to read. Amendment 5 names sdlc/ for
them; a file the gate writes in the product's tree is the MF-46 trap (the agent can neither commit nor remove it),
so they live beside the rest of the gate's state.

Answers are `DECIDE <code>` (opcmd), one `D-n <option key>` line per item.

0.9.10 (Amendment 5 section 3.1, fix before escalating): an item that offers a waiver or a PROCEED-PAST lists the
fix attempts and why each failed; under the fix-all policy an item never offers a MAJOR for waiver (12.1). The gate
writes items of its own (`source: gate`, kind auto-refused) when it refuses an agent's AUTO-REOPEN request
(gate/reopen.py): a refused AUTO action becomes an escalation (section 3).
"""
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import time

from . import state

KINDS = ("finding", "broken-check", "risk", "unknown", "carry", "collapse", "proposal", "business", "budget",
         "builder", "auto-refused", "critic-cap", "fyi", "waiver-expired", "waiver-migration")
# 0.10: kinds only the gate files (an agent's proposal of one is refused); fyi needs no answer and blocks nothing
GATE_KINDS = ("critic-cap", "fyi", "waiver-expired", "waiver-migration")
# 0.10 (item 3): extra-run grants one more scoped gap-critic run to a critic item's phase
SEVERITIES = ("blocker", "major", "minor", "critical", "high", "medium", "low", "info")
EFFECTS = ("strict", "waive", "proceed-past", "accept-risk", "wider-reading", "other", "extra-run",
           "renew", "renew-all", "revoke")  # 0.10 (items 4 and 7): the gate's own waiver and acceptance items
KEY = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
ID = re.compile(r"^D-(\d{1,4})$")
BLOCKS = re.compile(r"^(?:nothing|all|phase (?:\d{1,2}[a-z]?|B))$")
PROPOSALS = os.path.join(".sdlc-proposals", "inbox")
MAX_TEXT = 1200
MAX_ITEMS = 200
MAX_ATTEMPTS = 10
ATTEMPT_KEYS = ("fix", "rerun", "failed")
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
RELAXING = ("waive", "proceed-past")  # 3.1: an item offering one of these lists its fix attempts
LOG = "inbox.jsonl"
PENDING_MD = "DECISIONS-PENDING.md"
REGISTRY_MD = "decisions.md"


class InboxError(Exception):
    pass


def log_path(root):
    return os.path.join(root, state.SDLC, LOG)


def _hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def read(root):
    out = []
    try:
        with open(log_path(root), encoding="utf-8") as f:
            for i, ln in enumerate(f):
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    e = json.loads(ln)
                except ValueError:
                    e = {"_malformed": i + 1}
                out.append(e if isinstance(e, dict) else {"_malformed": i + 1})
    except FileNotFoundError:
        pass
    return out


def check(root, items=None):
    """Problems of the log itself: JSON, hashes, the chain, IDs in order."""
    items = read(root) if items is None else items
    problems, prev = [], "GENESIS"
    for i, e in enumerate(items):
        if "_malformed" in e:
            problems.append("%s line %d is not JSON" % (LOG, e["_malformed"]))
            return problems
        if e.get("hash") != _hash(e):
            problems.append("%s line %d: its hash does not match its content" % (LOG, i + 1))
        if e.get("prev") != prev:
            problems.append("%s line %d does not chain to the line before it" % (LOG, i + 1))
        if e.get("id") != "D-%d" % (i + 1):
            problems.append("%s line %d has id %s, not D-%d (IDs are never reused or skipped)" % (
                LOG, i + 1, e.get("id"), i + 1))
        prev = e.get("hash")
    return problems


def head(items):
    return {"count": len(items), "head": items[-1].get("hash") if items else "GENESIS"}


def check_against(items, recorded):
    """Problems when the log no longer holds what an operator line recorded (`inbox`: count and head)."""
    if not isinstance(recorded, dict):
        return []
    n = int(recorded.get("count") or 0)
    if n == 0:
        return []
    if len(items) < n:
        return ["%s holds %d item(s), but ledger recorded %d: items were removed" % (LOG, len(items), n)]
    if items[n - 1].get("hash") != recorded.get("head"):
        return ["%s item D-%d differs from what the ledger recorded" % (LOG, n)]
    return []


@contextlib.contextmanager
def _locked(root):
    lp = os.path.join(root, state.SDLC, "inbox.lock")
    with open(lp, "a") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def _text(v, name, required=True):
    if v is None or v == "":
        if required:
            raise InboxError("%s is required" % name)
        return None
    s = " ".join(str(v).split())
    if len(s) > MAX_TEXT:
        raise InboxError("%s is %d characters; at most %d" % (name, len(s), MAX_TEXT))
    return s


def attempts_of(v, name="attempts"):
    """0.9.10 (3.1): [{fix, rerun, failed[, commit]}], or InboxError."""
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > MAX_ATTEMPTS:
        raise InboxError("%s must be a list of at most %d fix attempts" % (name, MAX_ATTEMPTS))
    out = []
    for i, a in enumerate(v):
        if not isinstance(a, dict) or not set(ATTEMPT_KEYS) <= set(a) or set(a) - set(ATTEMPT_KEYS) - {"commit"}:
            raise InboxError("%s %d must have fix (what you changed), rerun (the checks you ran again) and failed "
                             "(why the fix did not clear the finding), and optionally commit" % (name, i + 1))
        x = {k: _text(a[k], "%s %d %s" % (name, i + 1, k)) for k in ATTEMPT_KEYS}
        if a.get("commit") not in (None, ""):
            c = str(a["commit"]).strip().lower()
            if not COMMIT.match(c):
                raise InboxError("%s %d commit %r is not 7 to 40 hex digits" % (name, i + 1, a["commit"]))
            x["commit"] = c
        out.append(x)
    return out


def validate(doc, phases, fix_all=False, gate=False):
    """The normalized item (no id, hash or chain), or InboxError. `fix_all`: the adopted fix-all policy (12.1).
    `gate`: an item the gate files itself (add_gate_item)."""
    if not isinstance(doc, dict):
        raise InboxError("an inbox item must be a YAML mapping")
    allowed = {"phase", "kind", "what", "evidence", "choice", "options", "recommendation", "why", "blocks", "check",
               "finding", "severity", "risk", "security", "attempts"} | ({"waivers", "phases"} if gate else set())
    bad = sorted(str(k) for k in doc if k not in allowed)
    if bad:
        raise InboxError("unknown field(s) %s" % ", ".join(bad))
    phase = str(doc.get("phase") or "")
    if phase not in phases:
        raise InboxError("phase %r is not a phase of this product" % phase)
    kind = str(doc.get("kind") or "")
    if kind not in KINDS:
        raise InboxError("kind %r is not one of %s" % (kind, ", ".join(k for k in KINDS if k not in GATE_KINDS)))
    if kind in GATE_KINDS and not gate:
        raise InboxError("kind %s is filed by the gate only" % kind)
    ev = doc.get("evidence") or []
    if not isinstance(ev, list) or len(ev) > 20:
        raise InboxError("evidence must be a list of at most 20 references")
    opts = doc.get("options")
    if not isinstance(opts, list) or not 2 <= len(opts) <= 8:
        raise InboxError("options must list 2 to 8 options, the strict one first")
    norm, keys = [], set()
    for i, o in enumerate(opts):
        if not isinstance(o, dict) or sorted(x for x in o if x != "condition") != ["effect", "key", "text"]:
            raise InboxError("option %d must have exactly key, effect and text (and, optionally, condition)" % (i + 1))
        k, eff = str(o["key"]), str(o["effect"])
        if not KEY.match(k) and KEY.match(k.lower()):  # 0.9.15 (GF-6): the operator types the key in DECIDE
            raise InboxError("option key %r must be lower-case letters, digits and '-': write %r" % (k, k.lower()))
        if not KEY.match(k) or k in keys:
            raise InboxError("option key %r must be lower-case letters, digits and '-', unique" % k)
        if eff not in EFFECTS:
            raise InboxError("option %s: effect %r is not one of %s" % (k, eff, ", ".join(EFFECTS)))
        if (i == 0) != (eff == "strict"):
            raise InboxError("the first option, and only the first, is the strict one (effect strict)")
        keys.add(k)
        no = {"key": k, "effect": eff, "text": _text(o["text"], "option %s text" % k)}
        # 0.11 (item 5): a condition the gate evaluates; an option stating one in prose only is refused
        from . import decidecond
        if o.get("condition") is not None:
            if eff == "strict":
                raise InboxError("option %s: the strict option is always available, so it takes no condition" % k)
            try:
                no["condition"] = decidecond.validate(o["condition"], phases)
            except decidecond.CondError as e:
                raise InboxError("option %s: %s" % (k, e)) from None
        elif eff != "strict" and decidecond.states_condition(no["text"]):
            raise InboxError("option %s states a condition in its text (%r) but has no `condition:`: give the checks "
                             "the gate evaluates (%s), so the ready-made DECIDE offers it only when they hold" % (
                                 k, decidecond.COND_TEXT.search(no["text"]).group(0), ", ".join(decidecond.CHECKS)))
        norm.append(no)
    rec = str(doc.get("recommendation") or "")
    if rec not in keys:
        raise InboxError("recommendation %r is not one of the option keys (%s)" % (rec, ", ".join(sorted(keys))))
    blocks = str(doc.get("blocks") or "nothing")
    if not BLOCKS.match(blocks):
        raise InboxError("blocks must be nothing, all, or phase <label>")
    effects = {o["effect"] for o in norm}
    if "proceed-past" in effects and not doc.get("check"):
        raise InboxError("an option that proceeds past a check needs `check` (the failing validator)")
    if "waive" in effects and not doc.get("finding"):
        raise InboxError("an option that waives needs `finding` (the id WAIVE would name)")
    if "extra-run" in effects and not (kind == "critic-cap" or (kind == "finding" and
                                                                str(doc.get("check") or "").startswith("gap-critic"))):
        raise InboxError("extra-run grants a gap-critic run, so it is offered only on a gap-critic finding (kind finding, "
                         "check gap-critic) or the gate's critic-cap item")
    if effects & {"renew", "renew-all", "revoke"} and not gate:
        raise InboxError("renew, renew-all and revoke are the gate's own options (waiver and acceptance items)")
    if "accept-risk" in effects and str(doc.get("risk") or "") != "unfixed-image":
        raise InboxError("only an unfixed image finding (risk: unfixed-image) can be accepted; a code could accept "
                         "no other risk")
    sev = doc.get("severity")
    if sev is not None and str(sev).lower() not in SEVERITIES:
        raise InboxError("severity %r is not BLOCKER, MAJOR, MINOR, critical, high, medium, low or info" % sev)
    if sev is None and kind in ("finding", "broken-check"):  # 0.10 (item 1): the gate routes by it
        raise InboxError("a %s item needs `severity` (BLOCKER, MAJOR, MINOR, critical, high, medium, low or info): "
                         "MINOR, low and info are carried by the gate, never filed" % kind)
    attempts = attempts_of(doc.get("attempts"))
    relaxing = sorted(effects & set(RELAXING))
    if relaxing and not attempts and not gate:  # the gate fixes nothing: the rule is the agent's (3.1)
        raise InboxError("an item that offers to %s lists the fix attempts and why each failed (Amendment 5 section "
                         "3.1): attempts: [{fix, rerun, failed}]. Try a fix and re-run the checks first" %
                         " or ".join(relaxing))
    if fix_all and "waive" in effects and str(sev or "").lower() == "major":
        raise InboxError("the fix-all policy is on: a MAJOR is never offered for waiver (Amendment 5 sections 3.1 and "
                         "12.1). Fix it; if you cannot, offer only the strict option (the phase stays open) and other "
                         "non-waiver options")
    return {"phase": phase, "kind": kind, "what": _text(doc.get("what"), "what"),
            "evidence": [_text(x, "evidence") for x in ev], "choice": _text(doc.get("choice"), "choice"),
            "options": norm, "recommendation": rec, "why": _text(doc.get("why"), "why"), "blocks": blocks,
            "check": _text(doc.get("check"), "check", False), "finding": _text(doc.get("finding"), "finding", False),
            "severity": str(sev).lower() if sev is not None else None,
            "risk": _text(doc.get("risk"), "risk", False), "security": bool(doc.get("security")),
            "attempts": attempts, **({"waivers": [str(x) for x in doc.get("waivers") or []][:60],
                                      "phases": [str(x) for x in doc.get("phases") or []][:20]} if gate else {})}


def proposals(root):
    d = os.path.join(root, PROPOSALS)
    if not os.path.isdir(d):
        return []
    return sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith((".yaml", ".yml")))


def errors_path(root):
    return os.path.join(root, state.SDLC, "cache", "inbox-errors.json")


def ingest(root, st=None):
    """Take in every valid proposal: [new item ids]. Invalid ones stay; their reasons go to inbox-errors.json."""
    props = proposals(root)
    errs = {}
    if not props:
        with contextlib.suppress(OSError):
            os.unlink(errors_path(root))
        return []
    from . import policy
    from .v1 import hlib
    st = st or state.unverified_state(root)
    phases = [p["label"] for p in st["phases"]]
    fix_all = policy.current(root)["fix_all"]
    added, routed, accepted = [], [], []
    from . import route
    with _locked(root):
        items = read(root)
        if check(root, items):
            return []  # a broken log is an integrity failure; nothing is added to it
        for p in props:
            rel = os.path.relpath(p, root)
            try:
                if os.path.islink(p) or not os.path.isfile(p) or os.lstat(p).st_nlink > 1:
                    raise InboxError("not a plain file")
                if os.path.getsize(p) > 32768:
                    raise InboxError("larger than 32 KiB")
                if len(items) >= MAX_ITEMS:
                    raise InboxError("the inbox holds %d items, the most it takes" % MAX_ITEMS)
                with open(p, encoding="utf-8") as f:
                    doc = hlib.parse_yaml(f.read())
                item = validate(doc, phases, fix_all)
                for i, a in enumerate(item["attempts"]):
                    if a.get("commit") and not _is_commit(root, a["commit"]):
                        raise InboxError("attempts %d commit %s is not a commit of this repository" % (i + 1,
                                                                                                    a["commit"]))
            except Exception as e:  # noqa: BLE001 (any reason is the agent's to fix; the gate keeps going)
                errs[rel] = str(e)
                continue
            if route.routed(item):  # 0.10 (item 1): carried by the gate, never a D-n
                routed.append((rel, item, p))
                continue
            try:  # 0.10 (item 4): a residual the risk appetite accepts is an fyi item, not a D-n
                from . import appetite
                ok, res = appetite.judge(root, st, item)
            except Exception:  # noqa: BLE001 - when in doubt, the operator decides
                ok, res = False, None
            if ok:
                accepted.append((rel, item, p, res))
                continue
            item.update(id="D-%d" % (len(items) + 1), n=len(items) + 1,
                        ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), proposal=rel,
                        after_seq=st.get("ledger_seq"), prev=items[-1]["hash"] if items else "GENESIS")
            item["hash"] = _hash(item)
            with open(log_path(root), "a", encoding="utf-8") as f:
                f.write(json.dumps(item, sort_keys=True) + "\n")
            items.append(item)
            added.append(item["id"])
            os.unlink(p)
    if routed:
        try:
            route.carry_proposals(root, st, [(rel, it) for rel, it, _p in routed])
            for _rel, _it, p in routed:
                os.unlink(p)
            route.render(root)
        except Exception as e:  # noqa: BLE001 - the proposals stay and say why
            for rel, _it, _p in routed:
                errs[rel] = "the gate could not carry this %s item: %s" % (_it["severity"], e)
    for rel, it, p, res in accepted:
        try:
            from . import appetite
            added.append(appetite.accept(root, st, it, rel, res))
            os.unlink(p)
        except Exception as e:  # noqa: BLE001 - the proposal stays and says why
            errs[rel] = "the gate could not record the acceptance: %s" % e
    with contextlib.suppress(OSError):
        os.rmdir(os.path.join(root, PROPOSALS))
    if errs:
        os.makedirs(os.path.dirname(errors_path(root)), exist_ok=True)
        with open(errors_path(root), "w") as f:
            json.dump(errs, f, sort_keys=True, indent=1)
    else:
        with contextlib.suppress(OSError):
            os.unlink(errors_path(root))
    render(root, st)
    return added


def _is_commit(root, c):
    import subprocess
    return subprocess.run([state.GIT, "-C", root, "cat-file", "-e", c + "^{commit}"],
                          capture_output=True).returncode == 0


def add_gate_item(root, doc, st=None):
    """0.9.10: an item the gate itself writes (a refused AUTO action becomes an escalation, section 3). The same
    checks as an agent's proposal, then `source: gate`. Returns its id. Raises InboxError on a broken log."""
    st = st or state.unverified_state(root)
    item = validate(doc, [p["label"] for p in st["phases"]], gate=True)
    with _locked(root):
        items = read(root)
        if check(root, items):
            raise InboxError("the inbox log fails its integrity check; nothing is added to it")
        if len(items) >= MAX_ITEMS:
            raise InboxError("the inbox holds %d items, the most it takes" % MAX_ITEMS)
        item.update(id="D-%d" % (len(items) + 1), n=len(items) + 1, source="gate",
                    ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), proposal=None,
                    after_seq=st.get("ledger_seq"), prev=items[-1]["hash"] if items else "GENESIS")
        item["hash"] = _hash(item)
        with open(log_path(root), "a", encoding="utf-8") as f:
            f.write(json.dumps(item, sort_keys=True) + "\n")
    render(root, st)
    return item["id"]


def lint(root, st=None):
    """0.9.15 (round 0.9 small fix GF-6): every proposal in .sdlc-proposals/inbox/ checked as ingest() will file it,
    so an error reaches the agent when it writes the proposal (contract.py proposals, the preflight) rather than only
    in inbox-errors.json after the gate refused it. ["inbox/<name>.yaml: <reason>"]; changes nothing."""
    props = proposals(root)
    if not props:
        return []
    from . import policy
    from .v1 import hlib
    st = st or state.unverified_state(root)
    phases = [p["label"] for p in st["phases"]]
    try:
        fix_all = policy.current(root)["fix_all"]
    except Exception:  # noqa: BLE001 (an unreadable policy is reported where it is adopted)
        fix_all = False
    out = []
    for p in props:
        rel = os.path.relpath(p, root)
        try:
            if os.path.islink(p) or not os.path.isfile(p) or os.lstat(p).st_nlink > 1:
                raise InboxError("not a plain file")
            if os.path.getsize(p) > 32768:
                raise InboxError("larger than 32 KiB")
            with open(p, encoding="utf-8") as f:
                doc = hlib.parse_yaml(f.read())
            item = validate(doc, phases, fix_all)
            for i, a in enumerate(item["attempts"]):
                if a.get("commit") and not _is_commit(root, a["commit"]):
                    raise InboxError("attempts %d commit %s is not a commit of this repository" % (i + 1, a["commit"]))
        except Exception as e:  # noqa: BLE001 (as ingest: any reason is the agent's to fix)
            out.append("%s: %s" % (rel, e))
    return out


def proposal_errors(root):
    try:
        with open(errors_path(root)) as f:
            errs = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in errs.items() if os.path.exists(os.path.join(root, k))}


def view(root, st):
    """[(item, answer or None)]: every item, with the DECIDE answer the ledger records for it."""
    ans = st.get("_decisions") or {}
    return [(it, ans.get(it.get("id"))) for it in read(root) if "_malformed" not in it]


def open_items(root, st, fyi=False):
    """Unanswered items. An fyi item needs no answer, so it is left out unless `fyi`."""
    return [it for it, a in view(root, st) if a is None and (fyi or it.get("kind") != "fyi")]


def option(item, key):
    return next((o for o in item.get("options") or [] if o["key"] == key), None)


def _age_days(ts):
    try:
        t = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None
    return max(0, (datetime.datetime.utcnow() - t).days)


def status_text(root, st):
    op = open_items(root, st)
    errs = proposal_errors(root)  # 0.9.15 (GF-6): a proposal the gate refused is named in STATUS too
    tail = (" Inbox proposals the gate refused (fix them): %s." % "; ".join(
        "%s: %s" % (k, v) for k, v in sorted(errs.items())[:6])) if errs else ""
    if not op:
        return " Decision inbox: no open item." + tail
    oldest = op[0]
    age = _age_days(oldest.get("ts"))
    return " Decision inbox: %d open item(s); the oldest, %s (phase %s), is %s day(s) old.%s" % (
        len(op), oldest["id"], oldest["phase"], "?" if age is None else age, tail)


def stop(root, st):
    """(True, text) when every remaining path depends on an open item or on the operator (12.5)."""
    from . import auto, validation
    cur = st.get("current_phase")
    op = open_items(root, st)
    blocking = [it for it in op if it["blocks"] == "all" or it["blocks"] == "phase %s" % cur]
    why = []
    if cur not in (None, "done") and cur in auto.MANDATORY:
        status, data, _d = validation.read(root, cur, st)
        if status == "fresh" and data.get("verdict") == "pass":
            why.append("phase %s is a mandatory gate and is ready: APPROVE %s <code>" % (cur, cur))
    if blocking:
        why.append("open item(s) block phase %s: %s" % (cur, ", ".join(it["id"] for it in blocking)))
    if not why:
        return False, None
    text = "Stop: every remaining path depends on the operator (%s)." % "; ".join(why)
    if blocking:
        ready, _not = ready_items(root, st, blocking)
        lines = ["%s %s" % (it["id"], rec) for it, rec, _w, _p in ready]
        if lines:
            text += " The DECIDE that would unblock it, with the recommendations: DECIDE <code> / %s (%s)." % (
                " / ".join(lines), "; ".join("%s: %s" % (it["id"], w) for it, _r, w, _p in ready))
        if _not:
            text += " Not ready (left out): %s." % "; ".join("%s: %s" % (it["id"], "; ".join(rs)) for it, rs in _not)
    return True, text


def work_left(root, st):
    """0.10 (item 5): what the agent can still do in the current phase, or None when every remaining path depends
    on the operator. Work is left when the phase's fresh validator result fails on a validator no open item covers
    (an item naming that check, or blocking the phase), or when a proposal the gate refused waits to be fixed. A
    phase whose result passes, or is not fresh yet (the gate is running it), leaves no work to stop for."""
    from . import validation
    cur = st.get("current_phase")
    if cur in (None, "done"):
        return None
    errs = proposal_errors(root)
    if errs:
        return "inbox proposal(s) the gate refused: %s" % "; ".join("%s: %s" % kv for kv in sorted(errs.items())[:3])
    status, data, _d = validation.read(root, cur, st)
    if status != "fresh" or (data or {}).get("verdict") == "pass":
        return None
    op = open_items(root, st)
    if any(it["blocks"] in ("all", "phase %s" % cur) and it["phase"] == cur for it in op):
        return None
    covered = {it.get("check") for it in op if it.get("check")}
    failing = [r["validator"] for r in data.get("results") or [] if r.get("result") in ("fail", "unknown", "stale")
               and r["validator"] not in covered]
    if not failing:
        return None
    return "phase %s: %d validator(s) failing (%s) and no open item blocks the phase" % (
        cur, len(failing), ", ".join(failing[:6]))


def decide_message(root, st):
    """The DECIDE message for the operator: every open item with its options and the agent's recommendation, and
    one line to copy per item. None when nothing is open."""
    op = open_items(root, st)
    if not op:
        return None
    ready, notready = ready_items(root, st, op[:60])
    if ready:
        lines = ["MOADIX: %d decision(s) wait for you. Answer them with one code:" % len(ready), "", "DECIDE <code>"]
        lines += ["%s %s" % (it["id"], rec) for it, rec, _w, _p in ready]
        lines += ["", "The items (change a line's key to choose another option; each option shows its price):"]
    else:
        lines = ["MOADIX: no decision can be answered now: every open item waits on a condition."]
    for it, rec, why, prices in ready:
        from . import decidecond
        lines.append("- %s (phase %s, %s): %s" % (it["id"], it["phase"], it["kind"], it["what"]))
        for o in it["options"]:
            lines.append("  - %s%s: %s. Price: %s" % (o["key"], " (recommended)" if o["key"] == rec else "", o["text"],
                                                       decidecond.price_text(prices[o["key"]])))
        lines.append("  Why: %s" % why)
    if notready:
        lines += ["", "Not ready (left out of the DECIDE above):"]
        lines += ["- %s: %s" % (it["id"], "; ".join(rs)) for it, rs in notready]
    return "\n".join(lines)


def ready_items(root, st, items):
    """([(item, recommended key, why, prices)], [(item, [unmet reasons])]). 0.11 (item 5): an item whose recommended
    option's condition is not met is not ready; the recommendation follows decidecond.recommend (D9)."""
    from . import decidecond
    memo, ready, notready = {}, [], []
    for it in items:
        rs = decidecond.unmet(root, st, it, it.get("recommendation"), memo)
        if rs:
            notready.append((it, rs))
            continue
        try:
            rec, why, prices = decidecond.recommend(root, st, it, memo)
        except Exception as e:  # noqa: BLE001 - the message still goes out, with the agent's recommendation
            rec, why = it["recommendation"], "%s (the gate could not compute the prices: %s)" % (it.get("why"), e)
            prices = {o["key"]: {"reopen": [], "held": [], "mandatory": [], "maybe_mandatory": [], "codes": 0,
                                 "findings": [], "refused": [], "note": "not computed"} for o in it["options"]}
        ready.append((it, rec, why, prices))
    return ready, notready


def review_text(root, st, label):
    items = [it for it in open_items(root, st) if it["phase"] == label]
    out = ""
    if items:
        out += " Open inbox items of phase %s: %s." % (label, "; ".join(
            "%s %s: %s (strict choice applied: %s; recommended: %s)" % (
                it["id"], it["kind"], it["what"][:160], it["choice"][:120], it["recommendation"]) for it in items[:8]))
    errs = proposal_errors(root)
    if errs:
        out += " Inbox proposals the gate refused (fix them): %s." % "; ".join(
            "%s: %s" % (k, v) for k, v in sorted(errs.items())[:6])
    from . import reopen  # 0.9.10: a reopen request the gate could not take, and why (the agent's to fix)
    rerrs = reopen.request_errors(root)
    if rerrs:
        out += " AUTO-REOPEN request(s) the gate did not take (fix them): %s." % "; ".join(
            "%s: %s" % (k, v) for k, v in sorted(rerrs.items())[:3])
    ok, text = stop(root, st)
    if ok:
        out += " " + text
    return out


def render(root, st=None):
    """Write .sdlc/DECISIONS-PENDING.md and .sdlc/decisions.md from the log and the ledger's answers."""
    st = st or state.unverified_state(root)
    pend = ["# Decisions pending", "", "Generated by the MOADIX gate from .sdlc/inbox.jsonl. Do not edit: propose "
            "items in .sdlc-proposals/inbox/; the operator answers with DECIDE <code> and one `D-n <option>` line "
            "per item.", ""]
    reg = ["# Decision registry", "", "Generated by the MOADIX gate: every answered inbox item, with its answer "
           "and the ledger line that recorded it.", ""]
    for it, a in view(root, st):
        block = ["## %s (phase %s, %s, %s)" % (it["id"], it["phase"], it["kind"], it.get("ts")), "",
                 "- **What happened:** %s" % it["what"],
                 "- **Evidence:** %s" % ("; ".join(it.get("evidence") or []) or "none"),
                 "- **Choice taken:** %s" % it["choice"],
                 "- **Options:** %s" % "; ".join("`%s` (%s) %s" % (o["key"], o["effect"], o["text"])
                                                 for o in it["options"]),
                 "- **Recommendation:** `%s`: %s" % (it["recommendation"], it["why"]),
                 "- **Blocks:** %s" % it["blocks"]]
        if it.get("attempts"):
            block.append("- **Fix attempts:** %s" % "; ".join(
                "%d. %s; re-ran %s; failed: %s%s" % (i + 1, x["fix"], x["rerun"], x["failed"],
                                                     " (commit %s)" % x["commit"][:12] if x.get("commit") else "")
                for i, x in enumerate(it["attempts"])))
        if it.get("source") == "gate":
            block.append("- **Written by:** the gate")
        if a is None:
            pend += block + [""]
        else:
            reg += block + ["- **Answer:** `%s` (%s), DECIDE at ledger seq %s" % (a["key"], a["effect"], a["seq"]),
                            ""]
    hist = st.get("_reopen_history") or {}
    if hist:  # 0.9.10 (3.2.1): every AUTO-REOPEN keeps its registry entry beside the ledger line and the commit
        reg += ["## Gate actions: AUTO-REOPEN", ""]
        for issue in sorted(hist):
            for h in hist[issue]:
                reg.append("- **%s, phase %s** (%s): %s; from phase %s; cycle %s of %s; paths %s; commit %s; %s" % (
                    issue, h.get("phase"), "ledger seq %s" % h["seq"] if h.get("seq") else "awaiting countersignature",
                    h.get("why") or h.get("by"), h.get("from_phase") or "?", h.get("cycle"), h.get("budget"),
                    ", ".join(h.get("paths") or []) or "none named", (h.get("source_commit") or "?")[:12],
                    h.get("by")))
        reg.append("")
    recs = st.get("_gate_records") or []
    if recs:  # 0.9.17 (GF-10): the agent's stack commands and CLEANs, as the journal and the ledger hold them
        reg += ["## Gate actions: STACK and CLEAN", ""]
        for r in recs:
            pl = r.get("payload") or {}
            if str(r.get("action")).startswith("STACK"):
                what = "exit %s%s%s" % (pl.get("exit"), "; services %s" % ", ".join(pl["services"]) if pl.get(
                    "services") else "", "; output withheld" if pl.get("withheld") else "")
                if pl.get("error"):
                    what = pl["error"]
            else:
                parts = ["%s %s" % (k, ", ".join(x["path"] for x in pl[k])) for k in ("removed", "restored")
                         if pl.get(k)]
                what = "; ".join(parts) or "nothing"
            reg.append("- **%s** (%s, %s): commit %s; %s" % (
                r.get("action"), r.get("ts"), "ledger seq %s" % r["seq"] if r.get("seq") else
                "awaiting countersignature", (pl.get("commit") or "?")[:12], what))
        reg.append("")
    d = os.path.join(root, state.SDLC)
    for name, lines in ((PENDING_MD, pend), (REGISTRY_MD, reg)):
        tmp = os.path.join(d, name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip() + "\n")
        os.replace(tmp, os.path.join(d, name))
