"""0.9.0 (Amendment 5 part 1): what the gate does without an operator code, and how it is countersigned.

Off until the operator adopts `.sdlc-proposals/config/autonomy.yaml` (ADOPT <code>):

  auto_close: on            # every phase that is not a mandatory gate; or a list of phase labels
  auto_collapse: on         # a phase the platform ruling retires (11b under WEB) collapses by itself
  collapse_by_size: [10c]   # size-profile collapses the operator chose in advance (each must be one the
                            # size profile allows at the product's size)
  orchestration: off        # Amendment 5 section 6 is not built; `on` is refused
  auto_reopen: on           # 0.9.10 (Amendment 5 3.2, R6, R7): the agent's code-free AUTO-REOPEN request
                            # (gate/reopen.py); off when absent

ADOPT refuses a file that names a mandatory gate (0, 2, 6, 11, 11b, 12, B) under auto_close or
collapse_by_size, an unknown key, or orchestration on.

Recording (ruling R10, 2026-12-04: countersign). The checker writes a ledger line only after a
valid operator code, and that does not change. An action the gate takes on its own (AUTO-CLOSE,
AUTO-COLLAPSE) goes to the journal `.sdlc/auto.jsonl` and takes effect at once. The next operator
command the gate records (any verb, with its code) carries every pending journal entry in its
payload (`countersigned`), so the signed ledger holds them, and the journal is emptied. Between
codes the state rests on the journal, which only the gate writes (the agent cannot write
.sdlc/: the hook and the sandbox refuse it), the same trust APPROVE already places in the
validator results under .sdlc/cache/.

The checker caps a payload at 16 KiB, so the operator's line carries a reference, not the
entries: `countersigned: {"file": "auto-signed/<seq>.jsonl", "sha256", "count", "actions",
"hashes"}`. The gate writes the entries to .sdlc/auto-signed/<seq>.jsonl before the checker
records the line (and removes the file if it refuses). Replay reads the file and checks its
sha256 against the signed one: a missing or changed file is an integrity failure.

Each journal line: {"n", "after_seq", "prev", "ts", "action", "payload", "hash"}. `prev` chains
the lines from the hash of the ledger's last line, `after_seq` is that line's seq, and `hash` is
the sha256 of the line without it. A journal line that does not chain from the ledger's head,
or names a seq other than the ledger's length, is an integrity failure. Replay applies an auto
line only to the current phase of its scope, and AUTO-CLOSE never to a mandatory gate; any other
is an integrity failure too (state.replay `_auto_rejected`).

What "clean" means is Amendment 5 section 2.1, checked by `clean()`; the weakening check is
gate/weakening.py.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import subprocess
import time

from . import pathmap, state

JOURNAL = "auto.jsonl"
CONFIG = "autonomy.yaml"
MANDATORY = state.AUTO_MANDATORY  # one definition (gate/state.py), declared in hardcoded-state-exemptions.yaml
AUTO_VERBS = state.AUTO_VERBS  # 0.9.1: and POLICY-ACCEPT
KEYS = ("auto_close", "auto_collapse", "collapse_by_size", "orchestration", "auto_reopen", "critic")
MAX_STEPS = 20


class SettingsError(Exception):
    pass


# ---------------------------------------------------------------- settings
def _labels():
    from . import pathmap
    return set(pathmap.LABELS) | {"B"}


def _onoff(v):
    if v is True or str(v).lower() in ("on", "true", "yes"):
        return True
    if v is False or v is None or str(v).lower() in ("off", "false", "no"):
        return False
    return None


def validate_settings(doc):
    """Raise SettingsError when an autonomy.yaml proposal is not adoptable."""
    if not isinstance(doc, dict):
        raise SettingsError("autonomy.yaml must be a mapping")
    bad = sorted(k for k in doc if k not in KEYS)
    if bad:
        raise SettingsError("autonomy.yaml: unknown key(s) %s; allowed: %s" % (", ".join(bad), ", ".join(KEYS)))
    labels = _labels()
    ac = doc.get("auto_close")
    if isinstance(ac, list):
        for x in ac:
            if str(x) not in labels:
                raise SettingsError("autonomy.yaml: auto_close names %r, which is not a phase" % x)
            if str(x) in MANDATORY:
                raise SettingsError("autonomy.yaml: auto_close names phase %s, a mandatory gate: it is always an "
                                    "explicit APPROVE with a code (Amendment 5 section 1)" % x)
    elif "auto_close" in doc and _onoff(ac) is None:
        raise SettingsError("autonomy.yaml: auto_close is on, off or a list of phase labels")
    if "auto_collapse" in doc and _onoff(doc.get("auto_collapse")) is None:
        raise SettingsError("autonomy.yaml: auto_collapse is on or off")
    if "auto_reopen" in doc and _onoff(doc.get("auto_reopen")) is None:
        raise SettingsError("autonomy.yaml: auto_reopen is on or off")
    cs = doc.get("collapse_by_size")
    if cs is not None:
        if not isinstance(cs, list):
            raise SettingsError("autonomy.yaml: collapse_by_size is a list of phase labels")
        for x in cs:
            if str(x) not in labels or str(x) in MANDATORY:
                raise SettingsError("autonomy.yaml: collapse_by_size names %r; only a phase that is not a mandatory "
                                    "gate may be listed" % x)
    from . import runcap  # 0.10 (item 3)
    cprobs = runcap.validate(doc.get("critic"))
    if cprobs:
        raise SettingsError("autonomy.yaml: " + "; ".join(cprobs))
    if _onoff(doc.get("orchestration")):
        raise SettingsError("autonomy.yaml: orchestration is not built (Amendment 5 section 6); leave it off")


def settings(root):
    """The adopted settings, or None when autonomy is not adopted (or the file does not validate)."""
    p = os.path.join(root, state.SDLC, "config", CONFIG)
    if not os.path.isfile(p):
        return None
    try:
        from .v1 import hlib
        with open(p, encoding="utf-8") as f:
            doc = hlib.parse_yaml(f.read())
        validate_settings(doc)
    except Exception:
        return None
    ac = doc.get("auto_close")
    close = {str(x) for x in ac} if isinstance(ac, list) else (
        (_labels() - MANDATORY) if _onoff(ac) else set())
    return {"close": close - MANDATORY, "collapse": bool(_onoff(doc.get("auto_collapse"))),
            "by_size": {str(x) for x in (doc.get("collapse_by_size") or [])} - MANDATORY,
            "reopen": bool(_onoff(doc.get("auto_reopen")))}


# ---------------------------------------------------------------- the journal
def journal_path(root):
    return os.path.join(root, state.SDLC, JOURNAL)


def _hash(obj):
    body = {k: v for k, v in obj.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(root):
    p = journal_path(root)
    if not os.path.exists(p):
        return []
    out = []
    with open(p) as f:
        for n, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                out.append(json.loads(raw))
            except ValueError:
                out.append({"_malformed": raw[:80], "_line": n})
    return out


def _ledger_head(root):
    lines = state.read_ledger(root)
    last = lines[-1] if lines else None
    h = last.get("hash") if isinstance(last, dict) else None
    signed = set()
    if isinstance(last, dict) and isinstance(last.get("body"), str):
        with contextlib.suppress(ValueError):
            cs = state.decode_payload(json.loads(last["body"])).get("countersigned")
            signed = {str(h) for h in (cs.get("hashes") or [])} if isinstance(cs, dict) else set()
    return len(lines), (h or "GENESIS"), signed


def check(root):
    """(pending entries, stale count, problems): the journal lines still to countersign, checked
    against the ledger's head. Lines the ledger's last line already countersigned are stale (the
    journal was not emptied after the write): ignored here, removed by the next advance()."""
    seq, prev, signed = _ledger_head(root)
    pending, stale, problems = [], 0, []
    for i, j in enumerate(read(root), 1):
        if "_malformed" in j:
            problems.append("auto journal line %d is not JSON" % i)
            continue
        if not all(k in j for k in ("n", "after_seq", "prev", "ts", "action", "payload", "hash")):
            problems.append("auto journal line %d is malformed" % i)
            continue
        if j["hash"] in signed:
            stale += 1
            continue
        if _hash(j) != j["hash"]:
            problems.append("auto journal line %d: hash does not match its content" % i)
        if j["after_seq"] != seq:
            problems.append("auto journal line %d was written after ledger seq %s, but the ledger is at seq %d and "
                            "its last line did not countersign it" % (i, j["after_seq"], seq))
        if j["prev"] != prev:
            problems.append("auto journal line %d does not chain from the line before it (or the ledger's head)" % i)
        if str(j["action"]).split(" ", 1)[0] not in AUTO_VERBS:
            problems.append("auto journal line %d: %r is not a gate action" % (i, j["action"]))
        prev = j["hash"]
        pending.append(j)
    return pending, stale, problems


@contextlib.contextmanager
def _locked(root):
    p = journal_path(root) + ".lock"
    with open(p, "a") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _rewrite(root, items):
    p = journal_path(root)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        f.write("".join(json.dumps(j, sort_keys=True) + "\n" for j in items))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


def _append(root, action, payload):
    """Append one gate action, chained (caller holds the lock and has checked the journal)."""
    seq, prev, _signed = _ledger_head(root)
    pending, _stale, problems = check(root)
    if problems:
        raise state.GateError("auto journal: " + "; ".join(problems))
    j = {"n": len(pending) + 1, "after_seq": seq, "prev": pending[-1]["hash"] if pending else prev,
         "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": action,
         "payload": dict(payload, rules=state.RULES)}  # 0.10.1: the rules it replays under
    j["hash"] = _hash(j)
    _rewrite(root, pending + [j])
    with contextlib.suppress(Exception):  # 0.11 (item 4): a bundle off this Mac; never blocks the journal
        from . import ledgerbackup
        ledgerbackup.write(root)
    return j


SIGNED_DIR = "auto-signed"


def signed_path(root, seq):
    return os.path.join(root, state.SDLC, SIGNED_DIR, "%d.jsonl" % int(seq))


def _signed_bytes(items):
    return "".join(json.dumps(j, sort_keys=True) + "\n" for j in items).encode()


def countersign_prepare(root, seq):
    """(reference for the payload, entries) for the operator line about to be recorded as `seq`: the
    pending entries written to .sdlc/auto-signed/<seq>.jsonl. (None, []) when nothing is pending."""
    pending, _stale, problems = check(root)
    if problems:
        raise state.GateError("auto journal: " + "; ".join(problems))
    if not pending:
        return None, []
    items = [{k: j[k] for k in ("n", "after_seq", "prev", "ts", "action", "payload", "hash")} for j in pending]
    raw = _signed_bytes(items)
    p = signed_path(root, seq)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(p + ".tmp", p)
    ref = {"file": "%s/%d.jsonl" % (SIGNED_DIR, int(seq)), "sha256": hashlib.sha256(raw).hexdigest(),
           "count": len(items), "actions": [j["action"] for j in items], "hashes": [j["hash"] for j in items]}
    return ref, items


def countersign_abort(root, seq):
    with contextlib.suppress(OSError):
        os.unlink(signed_path(root, seq))


def load_signed(root, entries):
    """({seq: [entries]}, problems): the archived auto entries each verified ledger line countersigned."""
    out, problems = {}, []
    for e in entries:
        cs = state.decode_payload(e).get("countersigned")
        if cs is None:
            continue
        raw_seq = e.get("_raw_seq", e["seq"])  # 0.11 (item 4): a segment's own numbering and folder
        if not isinstance(cs, dict) or cs.get("file") != "%s/%d.jsonl" % (SIGNED_DIR, raw_seq):
            problems.append("ledger seq %s: countersigned reference is malformed" % e.get("seq"))
            continue
        path = signed_path(root, raw_seq) if not e.get("_segment") else os.path.join(
            root, state.SDLC, "%s-%d" % (SIGNED_DIR, e["_segment"]), "%d.jsonl" % int(raw_seq))
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            problems.append("ledger seq %s countersigned %s, which is missing" % (e["seq"], cs["file"]))
            continue
        if hashlib.sha256(raw).hexdigest() != cs.get("sha256"):
            problems.append("ledger seq %s: %s differs from what the line signed" % (e["seq"], cs["file"]))
            continue
        try:
            items = [json.loads(ln) for ln in raw.decode().splitlines() if ln.strip()]
        except ValueError:
            problems.append("ledger seq %s: %s is not JSON lines" % (e["seq"], cs["file"]))
            continue
        if [j.get("hash") for j in items] != list(cs.get("hashes") or []):
            problems.append("ledger seq %s: %s does not hold the entries the line signed" % (e["seq"], cs["file"]))
            continue
        out[e["seq"]] = items
    return out, problems


def clear(root, items):
    """After the operator line carrying `items` was recorded: drop them from the journal."""
    done = {j["hash"] for j in items}
    with _locked(root):
        keep = [j for j in read(root) if j.get("hash") not in done]
        if keep:
            _rewrite(root, keep)
        else:
            with contextlib.suppress(OSError):
                os.unlink(journal_path(root))


# ---------------------------------------------------------------- clean (section 2.1)
def _scope_phase(st, label):
    return next((p for p in st["phases"] if p["label"] == label), None)


def waiver_hold(st, label):
    """(reasons, relied). 0.10 (item 7): a waiver within its expiry no longer holds auto-close, whatever command
    granted it; the close lists each one recorded in the phase, with its expiry (gate/waiverwatch.py warns before
    it expires and files a gate item when a closed phase loses one)."""
    from . import verify
    aw = verify.active_waivers(st)
    wpay = st.get("_waiver_payload") or {}
    exp = {str(w.get("id")): w.get("expiry") for w in st.get("waivers") or []}
    mine = [wid for wid in sorted(aw) if (wpay.get(wid) or {}).get("phase_at") == label and
            (wpay.get(wid) or {}).get("feature") == st.get("feature")]
    # 0.10.1: a waiver the operator recorded under the 0.9 rules still holds the phase, as it did when recorded (a
    # DECIDE answer's waiver never did)
    held = [wid for wid in mine if (wpay.get(wid) or {}).get("rules", state.LEGACY_RULES) == state.LEGACY_RULES and
            not (wpay.get(wid) or {}).get("decided")]
    relied = [{"id": wid, "expiry": exp.get(wid)} for wid in mine if wid not in held]
    return (["waiver(s) recorded in this phase: %s" % ", ".join(held)] if held else []), relied


def clean(root, st, label):
    """(reasons, extras). No reasons: phase `label` is clean on the current commit and may auto-close.
    extras: the validation the close rests on, the carries it settles and the weakening flags."""
    from . import adopt, contract, critic, validation, verify, weakening
    reasons, extras = [], {}
    if label in MANDATORY:
        return ["phase %s is a mandatory gate: always APPROVE %s <code>" % (label, label)], extras
    cfg = settings(root)
    if not cfg or label not in cfg["close"]:
        return ["auto-close is not adopted for phase %s (.sdlc/config/%s)" % (label, CONFIG)], extras
    # proposals first: they hold the phase whatever the validators say (a policy proposal in phase 4: APPROVE 4)
    props = adopt.pending(root)
    if props or os.path.exists(os.path.join(root, adopt.DIR, adopt.WAIVERS)):
        reasons.append("proposals await the operator in %s/: %s" % (
            adopt.DIR, ", ".join(props + ([adopt.WAIVERS] if os.path.exists(os.path.join(root, adopt.DIR,
                                                                                         adopt.WAIVERS)) else []))))
    status, data, detail = validation.read(root, label, st)
    if status != "fresh":
        return reasons + ["the validators have no fresh result for this commit (%s)" % detail], extras
    # 0.9.1: a failing check the operator's DECIDE ruled broken (effect proceed-past) does not hold the phase open
    ro = st.get("_auto_reopen") or {}
    ruled = {a.get("check"): a["id"] for a in (st.get("_decisions") or {}).values()
             if a.get("effect") == "proceed-past" and a.get("phase") == label and label != pathmap.SECURITY}
    if label == pathmap.THREAT_MODEL and ro.get("phase") == label:
        ruled = {}  # 0.9.10 (R7): a phase 4 the agent reopened never passes a security check by the gate's own action
    bad = [r["validator"] for r in data.get("results") or [] if r.get("result") not in ("pass", "n/a-by-profile")]
    passed_by = {v: ruled[v] for v in bad if v in ruled and
                 next(r for r in data["results"] if r["validator"] == v).get("result") == "fail"}
    left = [v for v in bad if v not in passed_by]
    if data.get("verdict") != "pass" and (left or not bad):
        reasons.append("the validators did not all pass (%s)" % data.get("verdict"))
    elif left:
        reasons.append("validator(s) %s did not pass" % ", ".join(left))
    if passed_by:
        extras["checks_passed_by_decision"] = [{"validator": v, "decision": d} for v, d in sorted(passed_by.items())]
    if data.get("frozen_blockers"):
        reasons.append("%d frozen BLOCKER(s) await the operator" % len(data["frozen_blockers"]))
    if any(not u.get("accepted_seq") for u in data.get("unfixed") or []):
        reasons.append("unfixed scanner findings await the operator's acceptance (APPROVE 9)")
    extras["validation"] = {"commit": data["key"]["commit"], "verdict": data.get("verdict"),
                            "finished_at": data.get("finished_at"), "digest": data.get("_digest"),
                            "results": [{"validator": r["validator"], "result": r["result"],
                                         "exit_code": r.get("exit_code")} for r in data.get("results") or []],
                            "minor": data.get("minor"), "minor_file": data.get("minor_file")}
    # 0.10 (item 7): a waiver within its expiry does not hold the phase; the close lists the ones it relies on
    aw = verify.active_waivers(st)
    wpay = st.get("_waiver_payload") or {}
    hold, relied = waiver_hold(st, label)
    reasons += hold
    if relied:
        extras["waivers_relied_on"] = relied
    decided = sorted(wid for wid in aw if (wpay.get(wid) or {}).get("phase_at") == label and
                     (wpay.get(wid) or {}).get("decided"))
    if decided:  # 0.9.1: waived by the operator's DECIDE answer: nothing awaits the operator
        extras["waived_by_decision"] = [{"id": w, "decision": wpay[w]["decided"]} for w in decided]
    # 0.9.1 (12.6): an open inbox item whose strict choice leaves something awaiting the operator keeps it open
    from . import inbox
    waiting = [it["id"] for it in inbox.open_items(root, st) if it["phase"] == label and
               it["kind"] in ("finding", "broken-check", "risk")]
    if waiting:
        reasons.append("open inbox item(s) %s leave a finding, a check or a risk awaiting the operator's DECIDE" %
                       ", ".join(waiting))
    errs = inbox.proposal_errors(root)
    if errs or inbox.proposals(root):
        reasons.append("inbox proposal(s) the gate has not taken in: %s" % (
            "; ".join("%s: %s" % kv for kv in sorted(errs.items())[:3]) or "not yet read"))
    # carries: each one addressed here is settled with a cited section the critic raised nothing on
    ev, _run, _sch = verify.current_critic(root, st, label)
    closing = set(critic.carries_closing(st, label, ev, aw)) if ev else set()
    ents = contract.coverage_entries(root, st, label) or {}
    settled = []
    for cid, _c in critic.carries_in(st, label, aw):
        e = ents.get(cid)
        if cid not in closing:
            reasons.append("carry %s: the critic raised a finding on it, or has no evidence" % cid)
        elif e is None or e.get("na") is not None:
            reasons.append("carry %s is settled by N/A; dropping a carry is the operator's UNCARRY" % cid)
        else:
            settled.append({"id": cid, "coverage": contract.coverage_rel(st, label), "line": e.get("line"),
                            "sections": [list(s) for s in e.get("sections") or []][:6]})
    if label == "9":
        sec = sorted(cid for cid, c in critic.open_carries(st, aw) if str(c.get("class")) == "security")
        if sec:
            reasons.append("security carry(ies) still open: %s; a security carry never passes phase 9 by itself" %
                           ", ".join(sec))
    extras["carries_settled"] = settled
    extras["carries_closed"] = [s["id"] for s in settled]
    with contextlib.suppress(Exception):  # 0.10 (item 2): what the close carries, as an APPROVE records it
        ev, run, _sch = verify.current_critic(root, st, label)
        out = critic.carries_out(root, st, label, run, ev, aw)
        if out:
            extras["carries"] = out
    # weakening (section 4)
    try:
        fl = weakening.judged(root, verify.base_commit(st, label), data["key"]["commit"])
    except Exception as e:  # unreadable history: not clean, never a pass
        reasons.append("the weakening check could not read the phase's commits (%s)" % e)
        fl = []
    open_fl = [f for f in fl if not f.get("adr")]
    if open_fl:
        reasons.append("%d change(s) loosen a check with no ADR naming the commit: %s" % (
            len(open_fl), "; ".join(weakening.text(open_fl, 3))))
    extras["weakening"] = {"flags": len(fl), "accepted": [{"commit": f["commit"][:12], "kind": f["kind"],
                                                           "path": f["path"], "adr": f["adr"]} for f in fl if
                                                          f.get("adr")][:20]}
    # 0.9.10 (A5 3.2): a phase the agent reopened closes only on the paths its request declared
    from . import reopen
    extra_paths = reopen.undeclared(root, st, label)
    if extra_paths:
        reasons.append("the AUTO-REOPEN of phase %s declared %s, but the commits since changed %s too: the path map "
                       "confirmed only the declared paths (the operator's APPROVE %s, or a new request)" % (
                           label, ", ".join(ro.get("paths") or []) or "nothing", ", ".join(extra_paths[:6]), label))
    if extra_paths is not None:
        extras["auto_reopen"] = {"seq": ro.get("seq"), "finding": ro.get("finding"), "paths": ro.get("paths")}
    # 0.9.10 (A5 3.2.1, R7): phase 4 closing again is compared with the threat model it was last closed on
    base = (st.get("_prior_commits") or {}).get(label) if label == pathmap.THREAT_MODEL else None
    if base:
        tmc = reopen.threat_model_changes(root, st, base, data["key"]["commit"])
        if tmc["weakened"]:
            reasons.append("the threat model was weakened since phase %s last closed (escalated to the operator, "
                           "never closed by the gate): %s" % (label, "; ".join(tmc["weakened"][:6])))
        if tmc["unresolved"]:
            reasons.append("an unresolved critical or high risk is escalated to the operator: %s" % "; ".join(
                tmc["unresolved"][:6]))
        extras["threat_model_changes"] = {k: tmc[k] for k in ("base", "added", "strengthened")}
    # budget: the gate has no critic-run limit or cost budget yet (Amendment 4 section 6 is not built)
    return reasons, extras


# ---------------------------------------------------------------- FIX-LANE (Amendment 4 proposal 8)
def fix_lane(root):
    """The FIX-LANE journal entries written for the current phase's proven lane commits (cached proofs only:
    advance() never starts a test run; check-lane-<phase> does, in the validator worker)."""
    from . import lane
    st, problems = state.current_state(root)
    if problems or st["current_phase"] not in pathmap.LANE:
        return []
    out = []
    for c, _changed in lane.lane_commits(root, st, st["current_phase"]):
        if c in lane.recorded(st) or not os.path.exists(lane.cache_path(root, c)):
            continue
        for pl in lane.to_record(root, st, st["current_phase"]):
            if pl["commit"] == c:
                if st.get("feature"):
                    pl["feature"] = st["feature"]
                out.append(_append(root, "FIX-LANE %s" % st["current_phase"], dict(pl, source_commit=_head(root))))
    return out


# ---------------------------------------------------------------- POLICY-ACCEPT (Amendment 5 12.1)
EVIDENCE = os.path.join("sdlc", "9", "RISK-ACCEPTANCE.yaml")
CITE = re.compile(r"^(?P<path>[^\s:]+):(?P<line>\d{1,6})$")


def _cited(root, head, cite):
    m = CITE.match(str(cite or ""))
    if not m:
        return False
    rc = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (head, m.group("path"))], capture_output=True)
    return rc.returncode == 0 and 1 <= int(m.group("line")) <= rc.stdout.count(b"\n") + 1


def policy_evidence(root, unfixed):
    """(evidence sha256, None), or (None, reason): sdlc/9/RISK-ACCEPTANCE.yaml at HEAD names, for every unfixed
    finding (cve and package), where the product shows it unreachable and the guard that fails if it becomes
    reachable, each as path:line in a file at HEAD."""
    from .v1 import hlib
    head = _head(root)
    rc = subprocess.run([state.GIT, "-C", root, "show", "%s:%s" % (head, EVIDENCE)], capture_output=True)
    if rc.returncode != 0:
        return None, "%s is not committed" % EVIDENCE
    try:
        doc = hlib.parse_yaml(rc.stdout.decode("utf-8"))
    except Exception as e:
        return None, "%s is not valid YAML (%s)" % (EVIDENCE, e)
    rows = (doc or {}).get("accept") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return None, "%s must hold `accept:`, a list of {cve, package, unreachable, guard}" % EVIDENCE
    have = {}
    for r in rows:
        if isinstance(r, dict):
            have[(str(r.get("cve")), str(r.get("package")))] = r
    for u in unfixed:
        r = have.get((str(u.get("cve")), str(u.get("package"))))
        if r is None:
            return None, "%s has no entry for %s %s" % (EVIDENCE, u.get("cve"), u.get("package"))
        for k in ("unreachable", "guard"):
            if not _cited(root, head, r.get(k)):
                return None, "%s: %s %s: %s %r is not path:line in a file at HEAD" % (
                    EVIDENCE, u.get("cve"), u.get("package"), k, r.get(k))
    return hashlib.sha256(rc.stdout).hexdigest(), None


def policy_accept(root):
    """The POLICY-ACCEPT 9 journal entry written, or None. Phase 9 is current; its fresh result fails only on
    unfixed image findings no acceptance covers; the adopted risk appetite auto-accepts unfixed-image; phase 0
    rules out payments and customer data; the product's evidence covers each finding."""
    from . import opcmd, policy, validation
    pol = policy.current(root)
    if "unfixed-image" not in pol["auto_accept"]:
        return None
    st, problems = state.current_state(root)
    if problems or st["current_phase"] != pathmap.SECURITY or st.get("feature"):
        return None
    if policy.sensitive(root)[0]:
        return None
    status, data, _d = validation.read(root, pathmap.SECURITY, st)
    if status != "fresh" or not opcmd.unfixed_approvable(data):
        return None
    un = [u for u in data.get("unfixed") or [] if not u.get("accepted_seq")]
    acc = opcmd.unfixed_payload(data)
    if not un or not acc:
        return None
    for a in read(root):
        if str(a.get("action")).startswith("POLICY-ACCEPT") and (a.get("payload") or {}).get(
                "unfixed_accepted", {}).get("sha256") == acc["sha256"]:
            return None
    ev, why = policy_evidence(root, un)
    if not ev:
        _log(root, "POLICY-ACCEPT 9 not taken: %s" % why)
        return None
    return _append(root, "POLICY-ACCEPT %s" % pathmap.SECURITY, {"phase": pathmap.SECURITY, "source_commit": _head(root), "unfixed_accepted": acc,
                                             "evidence": {"file": EVIDENCE, "sha256": ev},
                                             "policy_sha256": pol["sha256"],
                                             "validation": {"digest": data.get("_digest"),
                                                            "commit": data["key"]["commit"]}})


# ---------------------------------------------------------------- collapse (section 3.4)
def collapse_ruling(root, st, label):
    """(payload, None) when phase `label` may collapse by itself, else (None, reason)."""
    from . import opcmd
    cfg = settings(root)
    if not cfg:
        return None, "autonomy is not adopted"
    if cfg["collapse"]:
        ruled = opcmd._ruling_collapse(root, st, label)
        if ruled:
            return dict(ruled, basis="platform ruling"), None
    if label in cfg["by_size"]:
        extra, why = opcmd._collapse_gate(root, st, label)
        if extra and not extra.get("ruling"):
            return dict(extra, basis="size profile, chosen in autonomy.yaml"), None
        return None, why
    return None, "no ruling retires phase %s" % label


# ---------------------------------------------------------------- advance
def advance(root):
    """Close or collapse the current phase while the rules allow, then the next. Returns the
    journal entries written. Never raises: called from the validator worker, the Stop hook and
    after every recorded operator command."""
    written = []
    try:
        from . import inbox
        with contextlib.suppress(Exception):  # 0.9.1: the agent's inbox proposals; errors stay with the proposal
            inbox.ingest(root)
        with _locked(root):  # 0.9.1: POLICY-ACCEPT needs no autonomy.yaml, only the adopted risk appetite
            if not check(root)[2]:
                j = policy_accept(root)
                if j:
                    written.append(j)
                written += fix_lane(root)  # 0.9.2: each proven fix-lane commit
                from . import reopen  # 0.9.10: the agent's AUTO-REOPEN request (Amendment 5 3.2)
                j = reopen.process(root)
                if j:
                    written.append(j)
                from . import xs  # 0.9.11: a broken XS claim reclassifies the feature to S (A4 section 2)
                j = xs.reclassify(root)
                if j:
                    written.append(j)
        with contextlib.suppress(Exception), _locked(root):  # 0.10 (item 6): held phases restored, re-run or reset
            if not check(root)[2]:
                from . import hold
                written += hold.process(root)
        with contextlib.suppress(Exception):  # 0.10 (item 2): at the cap, BLOCKERs and security findings escalate
            from . import runcap
            runcap.escalate(root)
        with contextlib.suppress(Exception):  # 0.10 (item 1): a closed phase's MINOR lines are carried
            from . import route
            if route.carry_closed(root):
                route.render(root)
        with contextlib.suppress(Exception):  # 0.10 (item 7): waiver warnings, expiries and the migration item
            from . import waiverwatch
            waiverwatch.run(root)
        with contextlib.suppress(Exception):  # 0.11 (item 4): countersign any line still without one (backfill)
            from . import ledgersig
            if ledgersig.missing(root):
                n, _left, _err = ledgersig.countersign(root)
                if n:
                    from . import ledgerbackup
                    ledgerbackup.write(root)
        with contextlib.suppress(Exception):  # 0.11 (item 3, D4, D6): backups due once real users' data arrived
            from . import backup
            backup.watch(root)
        with contextlib.suppress(Exception):  # 0.10 (item 4): a revoked acceptance is an open item again
            from . import appetite
            appetite.refile_revoked(root)
        if settings(root) is None:
            return written
        with _locked(root):
            _pending, stale, problems = check(root)
            if problems:
                return written
            if stale:
                _rewrite(root, check(root)[0])
            for _ in range(MAX_STEPS):
                st, problems = state.current_state(root)
                if problems or st["current_phase"] == "done":
                    break
                label = st["current_phase"]
                ph = _scope_phase(st, label)
                if ph and ph["status"] in ("HELD", "SUSPECT"):
                    break  # 0.10 (item 6): decided by gate/hold.py, never auto-closed or collapsed
                from . import hotfix  # 0.9.12: a resumed feature closes nothing until it holds the hotfix's change
                if hotfix.owed_reason(root, st):
                    break
                head = _head(root)
                base = {"phase": label, "source_commit": head}
                if st.get("feature"):
                    base["feature"] = st["feature"]
                pl, _why = collapse_ruling(root, st, label)
                if pl:
                    j = _append(root, "AUTO-COLLAPSE %s" % label, dict(base, **pl))
                elif ph and label not in MANDATORY:
                    reasons, extras = clean(root, st, label)
                    if reasons:
                        break
                    j = _append(root, "AUTO-CLOSE %s" % label, dict(base, policy_sha256=_settings_sha(root),
                                                                   **extras))
                else:
                    break
                written.append(j)
                st2, problems2 = state.current_state(root)
                if not problems2 or all("phase.yaml differs" in p for p in problems2):
                    state.write_phase(root, st2)
    except Exception as e:  # never block the worker or the hook; the next trigger tries again, and REVIEW shows it
        _log(root, "advance failed: %r" % (e,))
        return written
    return written


def log_path(root):
    return os.path.join(root, state.SDLC, "cache", "auto.log")


def _log(root, line):
    """The last errors of advance(), kept so a failure can be diagnosed from the gate's own files (MF-56)."""
    import traceback
    with contextlib.suppress(OSError):
        os.makedirs(os.path.dirname(log_path(root)), exist_ok=True)
        with open(log_path(root), "a") as f:
            f.write("%s %s\n%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line,
                                     traceback.format_exc(limit=4)))


def last_error(root):
    with contextlib.suppress(OSError):
        with open(log_path(root)) as f:
            text = f.read()
        blocks = [b for b in text.split("\n") if " advance failed: " in b]
        return blocks[-1] if blocks else None
    return None


def _head(root):
    import subprocess
    p = subprocess.run([state.GIT, "-C", root, "rev-parse", "--verify", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def _settings_sha(root):
    p = os.path.join(root, state.SDLC, "config", CONFIG)
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def describe(items):
    """Plain words for replies: 'AUTO-CLOSE 1, AUTO-COLLAPSE 11b'."""
    return ", ".join(str(j.get("action")) for j in items)
