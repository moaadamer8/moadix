""".sdlc/ state: product.yaml, phase.yaml, ledger.jsonl.

The ledger is the truth. Each line is produced by the checker after a valid
TOTP code:  {"body": "<json>", "hash": sha256(body), "hmac": HMAC(key, body)}
body = {"seq", "prev", "ts", "product", "action", "payload_b64"}.
The checker also keeps the anchor (last seq + hash, MAC'd) in the Keychain,
so neither truncation nor a rewritten chain goes unnoticed.

phase.yaml is derived: replay(ledger) rendered by yamlite.emit. STATUS
recomputes it and compares byte for byte.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import time

from . import pathmap, yamlite

SDLC = ".sdlc"
PHASE_HEADER = "# MOADIX gate state, derived from ledger.jsonl. Written only by the gate.\n"
# Bumped when the rendering changes. A phase.yaml with an OLDER version line is
# regenerated from the verified ledger (a gate update), not reported as drift.
RENDER_VERSION = 5  # increment 7b: phase 12 (Retro) is a gated phase
GIT = "/usr/bin/git"
GATE_FILES = ("product", "phase", "ledger")


class GateError(Exception):
    pass


def checker_path():
    """<MOADIX_HOME>/bin/moadix-checker, where MOADIX_HOME is the directory this
    gate package was installed into (root-owned in production:
    /Library/Application Support/ClaudeCode/moadix). Deliberately NOT taken
    from an environment variable: a project settings file can set `env`, and
    a Docker mount can write one (Amendment 1 §4)."""
    home = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    p = os.path.join(home, "bin", "moadix-checker")
    if not os.path.exists(p):
        raise GateError("checker not installed at %s (run managed/install.sh)" % p)
    return p


def run_checker(args, stdin=None, timeout=8):
    p = subprocess.run([checker_path()] + args, input=stdin, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout.strip()


def find_root(start):
    """The product repo root: nearest ancestor holding .sdlc/product.yaml."""
    d = os.path.realpath(start or os.getcwd())
    while True:
        if os.path.isfile(os.path.join(d, SDLC, "product.yaml")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def paths(root):
    s = os.path.join(root, SDLC)
    return {"dir": s, "product": os.path.join(s, "product.yaml"), "phase": os.path.join(s, "phase.yaml"),
            "ledger": os.path.join(s, "ledger.jsonl"), "evidence": os.path.join(s, "evidence"),
            "knowledge": os.path.join(s, "knowledge.md"), "untested": os.path.join(s, "untested.yaml")}


def load_product(root):
    with open(paths(root)["product"]) as f:
        doc = yamlite.parse_flat(f.read())
    pid = str(doc.get("product") or "")
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", pid):
        raise GateError("product.yaml: invalid product id")
    return doc


def read_ledger(root):
    p = paths(root)["ledger"]
    if not os.path.exists(p):
        return []
    out = []
    with open(p) as f:
        for n, raw in enumerate(f, 1):
            raw = raw.rstrip("\n")
            if not raw:
                continue
            try:
                out.append(json.loads(raw))
            except ValueError:
                out.append({"_malformed": raw, "_line": n})
    return out


RESTORE_PENDING = "restored ledger:"  # 0.11 (item 4): the one problem RESTORE-LEDGER may be sent under


def _restore_link(b, last):
    """None when ledger line `b` is a RESTORE-LEDGER continuing closed segment `last`, else the reason."""
    if not str(b.get("action") or "").startswith("RESTORE-LEDGER"):
        return "its first line is %r, not the operator's RESTORE-LEDGER" % b.get("action")
    r = decode_payload(b).get("restore") or {}
    for k in ("segment", "head_seq", "head_hash", "kid"):
        if r.get(k) != last.get(k):
            return "its RESTORE-LEDGER names %s %r, but segment %s has %r" % (k, r.get(k), last.get("segment"),
                                                                             last.get(k))
    return None


def verify_ledger(root, product_id):
    """(ok, problems, entries). Checks structure, chain, HMACs and the anchor. 0.11 (item 4): closed segments
    (.sdlc/ledger-<n>.jsonl, a ledger restored after the Mac or its key was lost) are verified by public key and hash
    chain, and the active ledger must begin with the RESTORE-LEDGER that continues the last one; replay numbers the
    lines on across the segments. A ledger without segments is checked exactly as before."""
    from . import ledgersig
    segs = ledgersig.segments(root)
    closed, offset, last, seg_problems = [], 0, None, []
    for n in segs:
        sp, ents, head, kid = ledgersig.verify_segment(root, n, product_id)
        seg_problems += sp
        if last is not None and ents:
            why = _restore_link(ents[0], last)
            if why:
                seg_problems.append("segment %d: %s" % (n, why))
        closed += [dict(b, _segment=n, _raw_seq=b.get("seq"), seq=(b.get("seq") or 0) + offset) for b in ents]
        offset += len(ents)
        last = {"segment": n, "head_seq": len(ents), "head_hash": head, "kid": kid}
    lines = read_ledger(root)
    problems, entries, prev = list(seg_problems), [], "GENESIS"
    for i, ln in enumerate(lines, 1):
        if "_malformed" in ln or not all(isinstance(ln.get(k), str) for k in ("body", "hash", "hmac")):
            problems.append("line %d: malformed" % i)
            continue
        body = ln["body"]
        if hashlib.sha256(body.encode()).hexdigest() != ln["hash"]:
            problems.append("line %d: hash does not match body" % i)
        try:
            b = json.loads(body)
        except ValueError:
            problems.append("line %d: body is not JSON" % i)
            continue
        if b.get("seq") != i:
            problems.append("line %d: seq %r out of order" % (i, b.get("seq")))
        if b.get("prev") != prev:
            problems.append("line %d: chain broken (prev does not match line %d)" % (i, i - 1))
        if b.get("product") != product_id:
            problems.append("line %d: belongs to product %r" % (i, b.get("product")))
        prev = ln["hash"]
        entries.append(b)
    if lines:
        feed = "".join("%s %s\n" % (binascii.hexlify(l.get("body", "").encode()).decode(), l.get("hmac", ""))
                       for l in lines if isinstance(l.get("body"), str))
        rc, out = run_checker(["verify"], stdin=feed)
        if rc != 0:
            problems.append("signature check unavailable: %s" % out)
        else:
            for i, verdict in enumerate(out.splitlines(), 1):
                if verdict != "ok":
                    problems.append("line %d: signature invalid (not written by the checker)" % i)
    rc, out = run_checker(["anchor", "--product", product_id])
    m = re.match(r"^OK (\d+) (\S+)$", out)
    if rc != 0 or not m:
        problems.append("anchor unavailable: %s" % out)
    else:
        aseq, ahash = int(m.group(1)), m.group(2)
        if aseq != len(lines) or ahash != prev:
            problems.append("anchor mismatch: Keychain anchor says seq %d, ledger has %d lines%s" % (
                aseq, len(lines), "" if aseq != len(lines) else " with a different head"))
    if segs:
        if not entries:
            problems.append("%s %d line(s) in %d segment(s) verified by public key %s; nothing changes until the "
                            "operator sends RESTORE-LEDGER <fingerprint> <code> (the fingerprint saved at install)" % (
                                RESTORE_PENDING, offset, len(segs), (last or {}).get("kid")))
        else:
            why = _restore_link(entries[0], last or {})
            if why:
                problems.append("the active ledger does not continue the restored one: %s" % why)
        entries = closed + [dict(b, _raw_seq=b.get("seq"), seq=(b.get("seq") or 0) + offset) for b in entries]
    return (not problems), problems, entries


def decode_payload(entry):
    if isinstance(entry.get("_payload"), dict):  # 0.9.0: an auto line (countersigned or pending)
        return entry["_payload"]
    try:
        return json.loads(base64.b64decode(entry.get("payload_b64") or "e30=").decode())
    except (ValueError, binascii.Error):
        return {}


DONE = ("APPROVED", "PROCEED-PAST", "COLLAPSED", "AUTO-CLOSED")
# 0.9.0 (Amendment 5): a phase closed by a decision, the operator's or the gate's own under the adopted
# autonomy settings. AUTO-CLOSED is never APPROVED: it is shown, listed and reopened as itself.
DECIDED = ("APPROVED", "PROCEED-PAST", "AUTO-CLOSED")
AUTO_VERBS = ("AUTO-CLOSE", "AUTO-COLLAPSE", "POLICY-ACCEPT",  # 0.9.1: POLICY-ACCEPT (Amendment 5 12.1)
              "FIX-LANE",  # 0.9.2: a proven fix-lane commit (gate/lane.py)
              "AUTO-REOPEN",  # 0.9.10: the agent's code-free reopen of an earlier phase (gate/reopen.py, A5 3.2)
              "RECLASSIFY",  # 0.9.11: a broken XS claim reclassifies the feature to S (gate/xs.py, A4 section 2)
              "STACK", "CLEAN",  # 0.9.17 (GF-10): the agent's stack commands and CLEANs, recorded; they change no phase
              "AUTO-CARRY",  # 0.10 (item 1): MINOR, low and info findings the gate carried (gate/route.py)
              "MIGRATE",  # 0.10 (item 7): the release's one-time migration, once per product (gate/waiverwatch.py)
              "RESTORE", "SUSPECT", "RESET")  # 0.10 (item 6): a held phase restored, re-validated or reset (gate/hold.py)
HOLD_VERBS = ("RESTORE", "SUSPECT", "RESET")
RECORD_VERBS = ("STACK", "CLEAN")  # 0.9.17: journal lines that only record what the gate did (gate/stack.py, clean.py)
AUTO_MANDATORY = frozenset({"0", "2", "6", "11", "11b", "12", "B", "HF"})  # 0.9.11: HF, the hotfix's one approval
PHASE_VERBS = ("APPROVE", "PROCEED-PAST", "REOPEN", "COLLAPSE", "AUTO-CLOSE", "AUTO-COLLAPSE") + HOLD_VERBS

# 0.10.1: a line replays under the rules in force when it was recorded. Every ledger line and journal entry the gate
# writes carries its rules in the payload (`rules`), which the checker signs with the line (a journal entry is signed
# by the operator line that countersigns it). A line without them was recorded before 0.10.1: it replays under the
# 0.9 rules unless a line recorded under 0.10 comes before it, which only a 0.10 gate writes (RULES_010_VERBS, or a
# payload key in RULES_010_KEYS). Bump RULES only when the replay gives a recorded line a new meaning, and keep the
# old meaning for lines that carry the old value.
RULES = "0.11"  # 0.11 (item 5): DECIDE's kept_expired and renew_refused change what the hold and the waiver watch do
RULES_010 = "0.10"
LEGACY_RULES = "0.9"
KNOWN_RULES = (LEGACY_RULES, RULES_010, RULES)
RULES_010_VERBS = ("AUTO-CARRY", "MIGRATE") + HOLD_VERBS
RULES_010_KEYS = {"INIT": ("risk",), "DECIDE": ("reopen_needs_code", "revoked", "renew_refused"),
                  "APPROVE": ("security_residuals",), "POLICY-ACCEPT": ("residual",)}


def recorded_rules(verb, pl, after_010):
    """The rules a line replays under: its own `rules`, else 0.10 when it or a line before it shows a 0.10 gate
    (`after_010`), else the 0.9 rules."""
    r = pl.get("rules")
    if r in KNOWN_RULES:
        return r
    if after_010 or verb in RULES_010_VERBS or any(k in pl for k in RULES_010_KEYS.get(verb, ())):
        return RULES_010  # a line without `rules` is never 0.11: every 0.11 gate line carries them
    return LEGACY_RULES


def _fresh_phases(table):
    return [{"id": pid, "label": label, "name": name, "status": "draft", "seq": None, "at": None, "note": None,
             "commit": None, "evidence": None}
            for pid, label, name, _ in table]


def _apply(phases, verb, e, pl):
    """One phase-state line (APPROVE, PROCEED-PAST, REOPEN, COLLAPSE) onto a phase list."""
    ph = next((p for p in phases if p["label"] == pl.get("phase")), None)
    if ph is None:
        return
    if verb in ("APPROVE", "PROCEED-PAST", "AUTO-CLOSE", "AUTO-COLLAPSE", "COLLAPSE"):
        ph.pop("held", None)  # 0.10 (item 6): a held phase closed the normal way
    if verb == "APPROVE":
        val = pl.get("validation") or {}
        ph.update(status="APPROVED", seq=e["seq"], at=e["ts"], note=None, commit=pl.get("source_commit"),
                  evidence=[{"validator": r.get("validator"), "result": r.get("result"),
                             "exit_code": r.get("exit_code")} for r in (val.get("results") or [])] or None)
    elif verb == "PROCEED-PAST":
        ph.update(status="PROCEED-PAST", seq=e["seq"], at=e["ts"], note=pl.get("reason"),
                  commit=pl.get("source_commit"),
                  evidence=[{"validator": v, "result": "fail"} for v in (pl.get("failing") or [])] or None)
    elif verb == "AUTO-CLOSE":
        # 0.9.0 (Amendment 5 section 2.2): closed by the gate on a clean phase; never read as an APPROVE.
        val = pl.get("validation") or {}
        ph.update(status="AUTO-CLOSED", seq=e["seq"], at=e["ts"],
                  note="auto-closed by the gate (%s)" % ("countersigned" if e.get("_auto") == "signed" else
                                                         "awaiting countersignature"),
                  commit=pl.get("source_commit"),
                  evidence=[{"validator": r.get("validator"), "result": r.get("result"),
                             "exit_code": r.get("exit_code")} for r in (val.get("results") or [])] or None)
    elif verb == "AUTO-COLLAPSE":
        ph.update(status="COLLAPSED", seq=e["seq"], at=e["ts"],
                  note="auto-collapsed (%s): %s" % (pl.get("basis") or "ruling", pl.get("reason") or ""),
                  commit=pl.get("source_commit"),
                  evidence=[{"validator": v, "result": "not-run (collapsed)"} for v in (pl.get("checks_not_run") or [])]
                  or None)
    elif verb == "COLLAPSE":
        # Increment 6 (item C): a size-profile collapse is a RECORDED ruling, not a silent skip.
        ph.update(status="COLLAPSED", seq=e["seq"], at=e["ts"], note=pl.get("reason"), commit=pl.get("source_commit"),
                  evidence=[{"validator": v, "result": "not-run (collapsed)"} for v in (pl.get("checks_not_run") or [])]
                  or None)
    elif verb == "REOPEN":
        # 0.10 (item 6): every closed phase after the target is HELD, its closure kept, until the target closes
        # again and the gate restores, re-validates or resets it (gate/hold.py); the rest return to draft
        target_commit = ph.get("commit")
        for p in phases:
            if p["id"] > ph["id"] and not pl.get("reset") and (p["status"] in DONE or p["status"] in ("HELD", "SUSPECT")):
                held = p.get("held") or {k: p.get(k) for k in ("status", "seq", "at", "note", "commit", "evidence")}
                p.update(status="HELD", held=dict(held, target=ph["label"], target_commit=target_commit,
                                                  reopen_seq=e["seq"]),
                         note="held by REOPEN %s; it keeps its %s closure unless what changed affects it" % (
                             ph["label"], held.get("status")))
            elif p["id"] >= ph["id"]:
                p.update(status="draft", seq=None, at=None, note=None, commit=None, evidence=None)
                p.pop("held", None)
        ph.update(status="REOPENED", seq=e["seq"], at=e["ts"], note=pl.get("reason"))
    elif verb == "RESTORE":
        h = ph.pop("held", None) or {}
        ph.update(status=h.get("status") or "APPROVED", seq=h.get("seq"), at=h.get("at"), commit=h.get("commit"),
                  evidence=h.get("evidence"), restored=e["seq"],
                  note="RESTORED by the gate (%s): %s" % ("ledger seq %s" % e["seq"] if e.get("seq") else
                                                         "awaiting countersignature", pl.get("reason") or ""))
    elif verb == "SUSPECT":
        ph.update(status="SUSPECT", note="SUSPECT: %s; its validators run on the new commit" % (pl.get("reason") or ""))
    elif verb == "RESET":
        ph.pop("held", None)
        ph.update(status="draft", seq=None, at=None, commit=None, evidence=None,
                  note="reset by the gate: %s" % (pl.get("reason") or ""))


def _current(phases):
    return next((p for p in phases if p["status"] not in DONE), None)


def _clean(phases):
    return [{k: v for k, v in p.items() if v is not None} for p in phases]


def _expand(entries, pending, signed):
    """0.9.0: the ledger entries with each line's countersigned auto entries in front of it (they happened
    before the operator's command; gate/auto.py load_signed), then the journal's pending ones (seq None)."""
    out = []
    for e in entries:
        for a in (signed or {}).get(e["seq"]) or []:
            if isinstance(a, dict) and str(a.get("action") or "").split(" ", 1)[0] in AUTO_VERBS:
                out.append({"seq": e["seq"], "ts": a.get("ts") or e["ts"], "action": str(a["action"]),
                            "_payload": a.get("payload") if isinstance(a.get("payload"), dict) else {},
                            "_auto": "signed"})
        out.append(e)
    for a in pending or []:
        out.append({"seq": None, "ts": a.get("ts"), "action": str(a.get("action")),
                    "_payload": a.get("payload") if isinstance(a.get("payload"), dict) else {}, "_auto": "pending"})
    return out


def replay(product_id, entries, pending=(), signed=None):
    """Phase state from verified ledger entries.

    Increment 6 (Amendment 2): INIT's payload says whether the product was onboarded
    (mode onboarding: one product phase, B). FEATURE <id> starts a feature cycle with
    its own 16 phases; every later phase line whose payload names that feature applies
    to the feature, not the product. One feature is active at a time; it closes when all
    its phases are done. `phases`/`current_phase` describe the scope in force (the active
    feature's, else the product's); `product_phases` and `features` hold the rest."""
    mode = "greenfield"
    product = _fresh_phases(pathmap.PHASES)
    features, order, active = {}, [], None
    waivers, parked = {}, None
    # 0.7.0 (docs/critic-convergence-design.md): the carry register, UNCARRY rulings and the waivers'
    # fingerprints. Kept under underscore keys: never rendered, so phase.yaml does not change.
    carries, uncarried, wpay = {}, set(), {}
    line = {"rules": LEGACY_RULES, "after_010": False}  # 0.10.1: the rules of the line being replayed

    def _carry_lines(scope_name, phases, verb, pl, e):
        ids = {p["label"]: p["id"] for p in phases}
        if verb in ("REOPEN", "RESET"):
            # 0.10 (item 6): a REOPEN voids only the target's carries (the held phases keep theirs until the gate
            # restores or resets them); a RESET voids the reset phase's. A REOPEN recorded under the 0.9 rules reset
            # every later phase, so it voided the carries of each (0.10.1).
            at = ids.get(pl.get("phase"))
            legacy = verb == "REOPEN" and line["rules"] == LEGACY_RULES
            for c in carries.values():
                if c["scope"] != scope_name or at is None:
                    continue
                frm, by = ids.get(c["from"], -1), ids.get(c.get("closed_by"), -1)
                if (frm >= at if legacy else frm == at) and c["status"] != "voided":
                    c.update(status="voided", voided_seq=e["seq"])  # its phase will be approved again
                elif c["status"] == "closed" and (by >= at if legacy else by == at):
                    c.update(status="open", closed_seq=None, closed_by=None)
            return
        if verb not in ("APPROVE", "PROCEED-PAST", "AUTO-CLOSE"):
            return
        for item in pl.get("carries") or []:
            if isinstance(item, dict) and item.get("id"):
                carries[str(item["id"])] = dict(item, scope=scope_name, status="open", seq=e["seq"])
        if verb in ("APPROVE", "AUTO-CLOSE"):  # 0.9.0: AUTO-CLOSE settles carries cited in COVERAGE.md
            for cid in pl.get("carries_closed") or []:
                c = carries.get(str(cid))
                if c and c["status"] == "open" and c["scope"] == scope_name:
                    c.update(status="closed", closed_seq=e["seq"], closed_by=pl.get("phase"))

    rejected = []
    records = []  # 0.9.17 (GF-10): STACK and CLEAN lines, signed or pending
    kept_expired, renew_refused = {}, {}  # 0.11 (item 5): from DECIDE lines recorded under the 0.11 rules
    decisions, cycles, accepts, lanes = {}, {}, [], []  # 0.9.1: DECIDE answers, AUTO-REOPEN cycles per issue (R6), POLICY-ACCEPT
    # 0.9.10 (A5 3.2, 3.2.1): each reopen's history per issue, the open AUTO-REOPEN per scope, and the commit each
    # phase was closed on before its last reopen (phase 4's threat model is compared with it when it closes again)
    history, open_ro, prior = {}, {}, {}
    # 0.10 (item 3): a critic epoch per phase. Every reopen that resets a phase starts a new epoch for it, and an
    # extra-run answer grants one run in the epoch it was given in (gate/runcap.py).
    epochs, extra_runs = {}, {}
    auto_carries = []  # 0.10 (item 1): every AUTO-CARRY item; the protected ones are also open carries
    risk_init, migrations = {"level": "none", "real_data": False}, {}  # 0.10 (items 4 and 7)

    def _bump(sc_name, sc, target):
        at = next((p["id"] for p in sc if p["label"] == target), None)
        if at is None:
            return
        for p in sc:
            if p["id"] >= at:
                key = (sc_name, p["label"])
                epochs[key] = epochs.get(key, 0) + 1
    sizes = {}  # 0.9.11: features the gate reclassified (a broken XS claim): {feature: size}
    # 0.9.12 (ruling of 2026-12-05): the commit of the last release (the last APPROVE 11 in any scope, else an
    # onboarded product's APPROVE B), where a hotfix that pauses a feature starts
    last_release = None

    def _reopen(sc_name, sc, e, rpl):
        if line["rules"] == LEGACY_RULES:
            rpl = dict(rpl, reset=True)  # 0.10.1: recorded under the 0.9 rules, which reset every later phase
        at = next((p["id"] for p in sc if p["label"] == rpl.get("phase")), None)
        if at is not None:
            for p in sc:
                if p["id"] >= at and p.get("commit"):
                    prior.setdefault(sc_name, {})[p["label"]] = p["commit"]
        _carry_lines(sc_name, sc, "REOPEN", rpl, e)
        _bump(sc_name, sc, rpl.get("phase"))
        _apply(sc, "REOPEN", e, rpl)
        open_ro.pop(sc_name, None)

    for e in _expand(entries, pending, signed):
        verb = e["action"].split(" ", 1)[0]
        pl = decode_payload(e)
        line["rules"] = recorded_rules(verb, pl, line["after_010"])
        line["after_010"] = line["after_010"] or line["rules"] != LEGACY_RULES
        if verb == "REOPEN" and line["rules"] == LEGACY_RULES:
            pl = dict(pl, reset=True)  # 0.10.1: the operator's REOPEN under the 0.9 rules reset every later phase
        if verb in RECORD_VERBS:  # 0.9.17: a record of what the gate ran or removed for the agent; no phase changes
            records.append({"seq": e["seq"], "auto": e.get("_auto"), "ts": e.get("ts"), "action": e["action"],
                            "payload": pl})
            continue
        if verb in AUTO_VERBS:
            fid0 = pl.get("feature")
            sc = features[fid0]["phases"] if fid0 and fid0 in features else product
            cur = _current(sc)
            if verb == "AUTO-REOPEN":
                # the target: a closed (not collapsed) phase before the current one, never a mandatory gate
                tgt = next((p for p in sc if p["label"] == pl.get("phase")), None)
                bad = (fid0 and (fid0 not in features or features[fid0]["status"] != "active")) or cur is None or \
                    tgt is None or tgt["id"] >= cur["id"] or tgt["status"] not in DECIDED or \
                    pl.get("phase") in AUTO_MANDATORY or cur["label"] != pl.get("from_phase")
                if bad:
                    rejected.append("%s (%s): phase %s is not a closed phase before the current one, or is a "
                                    "mandatory gate" % (e["action"], "pending" if e.get("_auto") == "pending" else
                                                        "ledger seq %s" % e["seq"], pl.get("phase")))
                    continue
            elif verb == "RECLASSIFY":
                tgt = next((p for p in sc if p["label"] == pl.get("phase")), None) if pl.get("phase") else None
                bad = not fid0 or fid0 not in features or features[fid0]["status"] != "active" or cur is None or \
                    cur["label"] != pl.get("from_phase") or fid0 in sizes or \
                    (pl.get("phase") and (tgt is None or tgt["id"] >= cur["id"] or tgt["status"] != "COLLAPSED"))
                if bad:
                    rejected.append("%s (%s): not an XS feature's reclassification at its current phase" % (
                        e["action"], "pending" if e.get("_auto") == "pending" else "ledger seq %s" % e["seq"]))
                    continue
            elif verb == "MIGRATE":
                pass  # 0.10 (item 7): a record of the install day and what it found; it names no phase to change
            elif verb == "AUTO-CARRY":
                # 0.10 (item 1): a carry record may name any phase of its scope (a closed phase's MINOR lines)
                if (fid0 and fid0 not in features) or not any(p["label"] == pl.get("phase") for p in sc):
                    rejected.append("%s (%s): phase %s is not a phase of its scope" % (
                        e["action"], "pending" if e.get("_auto") == "pending" else "ledger seq %s" % e["seq"],
                        pl.get("phase")))
                    continue
            elif (fid0 and (fid0 not in features or features[fid0]["status"] != "active")) or cur is None or \
                    cur["label"] != pl.get("phase") or (verb == "AUTO-CLOSE" and pl.get("phase") in AUTO_MANDATORY) or \
                    (verb in HOLD_VERBS and cur["status"] not in ("HELD", "SUSPECT")) or \
                    (verb == "RESTORE" and pl.get("phase") in AUTO_MANDATORY):
                rejected.append("%s (%s): phase %s is not the current phase%s" % (
                    e["action"], "pending" if e.get("_auto") == "pending" else "ledger seq %s" % e["seq"],
                    pl.get("phase"), " or is a mandatory gate" if verb == "AUTO-CLOSE" else ""))
                continue
        if verb == "INIT":
            if pl.get("risk") in ("none", "low", "medium"):  # 0.10 (item 4): INIT <id> <code> risk=... real-data=...
                risk_init = {"level": pl["risk"], "real_data": bool(pl.get("real_data"))}
            if pl.get("mode") == "onboarding":
                mode = "onboarding"
                product = _fresh_phases(pathmap.BASELINE)
            continue
        if verb == "HOTFIX":
            # 0.9.11 (Amendment 4 section 1): a hotfix runs as a scope of its own (HF, 11, 12), like a feature
            fid = str(pl.get("feature") or "")
            if fid and pathmap.is_hotfix(fid) and fid not in features:
                # 0.9.12: a hotfix during a feature pauses it (payload `paused`); the feature resumes at the hotfix's
                # release (its APPROVE 11) and owes the hotfix's merge from then on
                pz = pl.get("paused") if isinstance(pl.get("paused"), dict) else None
                pf = str((pz or {}).get("feature") or "")
                if pz and not (active and active == pf and features[pf]["status"] == "active" and
                               features[pf].get("kind") != "hotfix"):
                    pz = None
                if pz:
                    features[pf]["status"] = "paused"
                features[fid] = {"id": fid, "status": "active", "seq": e["seq"], "at": e["ts"], "kind": "hotfix",
                                 "commit": pl.get("source_commit"), "phases": _fresh_phases(pathmap.hotfix_phases(fid)),
                                 "merged": None, "paused": pz}
                order.append(fid)
                active = fid
            continue
        if verb == "FEATURE":
            fid = str(pl.get("feature") or "")
            if fid and fid not in features:
                features[fid] = {"id": fid, "status": "active", "seq": e["seq"], "at": e["ts"],
                                 "commit": pl.get("source_commit"), "phases": _fresh_phases(pathmap.PHASES),
                                 "merged": None}
                order.append(fid)
                active = fid
                for c in carries.values():  # a baseline's to-be items go to the next feature's phase 0
                    if c["scope"] == "product" and c["status"] == "open" and c.get("to") == "feature":
                        c.update(scope=fid, to=pathmap.PHASES[0][1], bound_seq=e["seq"])
            continue
        fid = pl.get("feature")
        if verb == "UNCARRY":
            cid = str(pl.get("id") or "")
            if cid.startswith("GC-"):
                uncarried.add(cid)
            elif cid in carries and carries[cid]["status"] == "open":
                carries[cid].update(to=pl.get("phase"), scope=fid or "product", uncarried_seq=e["seq"])
            continue
        if verb == "APPROVE" and isinstance(pl.get("waivers"), list):
            # 0.7.3 (item 5): APPROVE <phase> WITH-WAIVERS records the proposed waivers under the approval's code
            for w in pl["waivers"]:
                if isinstance(w, dict) and w.get("id"):
                    wid = str(w["id"])
                    waivers[wid] = {"id": wid, "owner": w.get("owner"), "scope": w.get("scope"),
                                    "expiry": w.get("expiry"), "reason": w.get("reason"), "seq": e["seq"],
                                    "at": e["ts"], "feature": fid}
                    wpay[wid] = {"seq": e["seq"], "rules": line["rules"], "source_commit": pl.get("source_commit"),
                                 "phase_at": pl.get("phase"), "feature": fid,
                                 "fingerprints": {k: v for k, v in (pl.get("fingerprints") or {}).items() if k == wid},
                                 "carry": (pl.get("carries_waived") or {}).get(wid)}
        if verb in PHASE_VERBS:
            if verb == "REOPEN":  # 0.9.10: remember what each reset phase was closed on
                sc0 = features[fid]["phases"] if fid and fid in features else (None if fid else product)
                at = next((p["id"] for p in sc0 or [] if p["label"] == pl.get("phase")), None)
                for p in sc0 or []:
                    if at is not None and p["id"] >= at and p.get("commit"):
                        prior.setdefault(fid or "product", {})[p["label"]] = p["commit"]
                if sc0 is not None:
                    _bump(fid or "product", sc0, pl.get("phase"))
            if verb == "APPROVE" and pl.get("phase") == pathmap.RELEASE or (
                    verb == "APPROVE" and pl.get("phase") == "B" and not fid and last_release is None):
                last_release = pl.get("source_commit") or last_release
            if fid:
                fs = features[fid]["status"] if fid in features else None
                # 0.9.12: a hotfix awaiting its follow-up takes only its own phase 12 (APPROVE 12 HF-<id>)
                if fs != "active" and not (fs == "follow-up" and verb == "APPROVE" and
                                           pl.get("phase") == pathmap.RETRO):
                    continue  # a line for a feature that is not running applies to nothing
                _carry_lines(fid, features[fid]["phases"], verb, pl, e)
                _apply(features[fid]["phases"], verb, e, pl)
                if verb == "APPROVE" and pl.get("merge"):
                    features[fid]["merged"] = {"seq": e["seq"], "at": e["ts"],
                                               "files": [f.get("target") for f in (pl["merge"].get("files") or [])]}
                pz = features[fid].get("paused")
                if pz and verb == "APPROVE" and pl.get("phase") == pathmap.RELEASE and fs == "active":
                    pf = pz["feature"]
                    features[fid]["status"] = "follow-up"
                    features[pf]["status"] = "active"
                    features[pf].setdefault("owed", []).append({
                        "hotfix": fid, "commit": pl.get("source_commit"), "base": features[fid]["commit"],
                        "seq": e["seq"]})
                    active = pf
                elif _current(features[fid]["phases"]) is None:
                    features[fid]["status"] = "done"
                    if active == fid:
                        active = None
            else:
                _carry_lines("product", product, verb, pl, e)
                _apply(product, verb, e, pl)
            sc_name = fid or "product"
            sc = features[fid]["phases"] if fid and fid in features else product
            ro0 = open_ro.get(sc_name)
            if verb == "REOPEN":  # the operator's REOPEN: the reopen is the operator's now
                open_ro.pop(sc_name, None)
            elif ro0 and next((p["status"] for p in sc if p["label"] == ro0["phase"]), None) in DONE:
                open_ro.pop(sc_name, None)  # the reopened phase closed again
        elif verb == "AUTO-CARRY":
            sc_name = fid if fid and fid in features else "product"
            for it in pl.get("items") or []:
                if not isinstance(it, dict) or not it.get("key"):
                    continue
                n = len(auto_carries) + 1
                rec = dict(it, id="AC-%d" % n, scope=sc_name, seq=e["seq"], auto=e.get("_auto"))
                if str(it.get("class")) in ("security", "privacy", "tenant-isolation"):
                    cid = "CARRY-AUTO-%d" % n
                    rec["id"] = cid
                    carries[cid] = {"id": cid, "from": str(it.get("from")), "to": str(it.get("to")), "rule": "auto",
                                    "class": str(it.get("class")), "severity": str(it.get("severity")),
                                    "topic": cid, "quote": str(it.get("what") or "")[:600], "what": it.get("what"),
                                    "citation": "", "fix": "", "scope": sc_name, "status": "open", "seq": e["seq"]}
                auto_carries.append(rec)
        elif verb == "RECLASSIFY":
            # 0.9.11 (A4 section 2): the feature is S from here; the first phase XS skipped and S does not reopens
            sizes[fid] = str(pl.get("size_to") or "S")
            if pl.get("phase"):
                # 0.10 (item 6): a reclassification resets the later phases, never holds them: phases closed or
                # collapsed under the broken XS claims must run again under S
                _reopen(fid, features[fid]["phases"], e, {
                    "phase": pl["phase"], "reason": "RECLASSIFY XS to S: %s" % "; ".join(pl.get("claims") or []),
                    "reset": True})
        elif verb == "AUTO-REOPEN":
            # 0.9.10 (A5 3.2): the agent's request, checked by the gate (gate/reopen.py); counted toward R6
            sc_name = fid if fid in features else "product"
            sc = features[fid]["phases"] if fid in features else product
            rpl = {"phase": pl.get("phase"), "reason": "AUTO-REOPEN for %s (%s)" % (pl.get("finding"),
                                                                                     pl.get("why") or "")}
            _reopen(sc_name, sc, e, rpl)
            iss = str(pl.get("issue") or pl.get("finding") or "")
            cycles[iss] = cycles.get(iss, 0) + 1 + len(pl.get("attempts") or [])
            history.setdefault(iss, []).append({
                "seq": e["seq"], "phase": pl.get("phase"), "from_phase": pl.get("from_phase"), "why": pl.get("why"),
                "cycle": cycles[iss], "budget": pl.get("budget"), "paths": pl.get("paths"),
                "source_commit": pl.get("source_commit"), "by": "AUTO-REOPEN (agent request)"})
            open_ro[sc_name] = {"phase": pl.get("phase"), "finding": pl.get("finding"), "paths": pl.get("paths") or [],
                                "source_commit": pl.get("source_commit"), "seq": e["seq"],
                                "closed_commit": pl.get("closed_commit")}
        elif verb == "WAIVE":
            # 0.6.4 (F-5): one WAIVE line may carry several ids (payload `ids`); each is its own waiver.
            ids = pl.get("ids") if isinstance(pl.get("ids"), list) and pl.get("ids") else [pl.get("id")]
            cur = _current(features[fid]["phases"] if fid in features else product)
            for wid in ids:
                waivers[wid] = {"id": wid, "owner": pl.get("owner"),
                                "scope": (pl.get("scopes") or {}).get(wid) or pl.get("scope"),
                                "expiry": pl.get("expiry"), "reason": pl.get("reason"), "seq": e["seq"],
                                "at": e["ts"], "feature": fid}
                wpay[wid] = {"seq": e["seq"], "rules": line["rules"], "source_commit": pl.get("source_commit"),
                             "phase_at": cur["label"] if cur else None, "feature": fid,
                             "fingerprints": {k: v for k, v in (pl.get("fingerprints") or {}).items() if k == wid},
                             "carry": (pl.get("carries_waived") or {}).get(wid)}
        elif verb == "UNWAIVE":
            waivers.pop(pl.get("id"), None)
        elif verb == "FIX-LANE":
            lanes.append({"seq": e["seq"], "auto": e.get("_auto"), "phase": pl.get("phase"),
                          "commit": pl.get("commit"), "entry": pl.get("entry"), "feature": fid})
        elif verb == "MIGRATE":
            migrations[str(pl.get("release"))] = {"seq": e["seq"], "auto": e.get("_auto"), "day": pl.get("day"),
                                                  "waivers": pl.get("waivers") or []}
        elif verb == "POLICY-ACCEPT":
            acc = {"seq": e["seq"], "phase": pl.get("phase"), "auto": e.get("_auto"), "ts": e.get("ts"),
                   "unfixed": len((pl.get("unfixed_accepted") or {}).get("findings") or [])}
            res = pl.get("residual")
            if isinstance(res, dict) and res.get("finding"):
                # 0.10 (item 4): a residual accepted under the risk appetite works like a waiver of its finding
                wid = str(res["finding"])
                acc["residual"] = dict(res)
                waivers[wid] = {"id": wid, "owner": "policy", "scope": "phase-%s" % pl.get("phase"),
                                "expiry": res.get("expiry"), "reason": "POLICY-ACCEPT under risk appetite %s" %
                                res.get("level"), "seq": e["seq"], "at": e.get("ts"), "feature": fid}
                wpay[wid] = {"seq": e["seq"], "rules": line["rules"], "source_commit": pl.get("source_commit"),
                             "phase_at": pl.get("phase"), "feature": fid, "fingerprints": {}, "carry": None,
                             "decided": "policy"}
            accepts.append(acc)
        elif verb == "DECIDE":
            # 0.9.1 (Amendment 5 12.4): the operator's answers to the decision inbox, under one code
            for a in pl.get("answers") or []:
                if isinstance(a, dict) and a.get("id"):
                    decisions[str(a["id"])] = dict(a, seq=e["seq"], at=e["ts"])
                    if a.get("effect") == "extra-run" and a.get("phase"):
                        key = (fid if fid in features else "product", str(a["phase"]))
                        ek = key + (epochs.get(key, 0),)
                        extra_runs[ek] = extra_runs.get(ek, 0) + 1
            for w in pl.get("waivers") or []:
                if isinstance(w, dict) and w.get("id"):
                    wid = str(w["id"])
                    waivers[wid] = {"id": wid, "owner": w.get("owner"), "scope": w.get("scope"),
                                    "expiry": w.get("expiry"), "reason": w.get("reason"), "seq": e["seq"],
                                    "at": e["ts"], "feature": fid}
                    old = wpay.get(wid) or {}
                    wpay[wid] = {"seq": e["seq"], "rules": line["rules"], "source_commit": pl.get("source_commit"),
                                 "phase_at": w.get("phase"), "feature": fid,
                                 # 0.10 (item 7): a renewal keeps the fingerprint, so it still lapses on a change
                                 "fingerprints": old.get("fingerprints") or {} if w.get("renews") else {},
                                 "carry": old.get("carry") if w.get("renews") else None,
                                 "decided": w.get("decided")}
            if line["rules"] == RULES:  # 0.11 (item 5, F3, F7): what strict keeps and what renew-all refused
                for k0 in pl.get("kept_expired") or []:
                    if isinstance(k0, dict) and k0.get("waiver"):
                        kept_expired[str(k0["waiver"])] = dict(k0, seq=e["seq"], feature=fid)
                for r0 in pl.get("renew_refused") or []:
                    if isinstance(r0, dict) and r0.get("id"):
                        renew_refused[str(r0["id"])] = dict(r0, seq=e["seq"], feature=fid)
                for w in pl.get("waivers") or []:
                    if isinstance(w, dict) and w.get("id"):
                        kept_expired.pop(str(w["id"]), None)
                        renew_refused.pop(str(w["id"]), None)
            for rv in pl.get("revoked") or []:  # 0.10 (item 4): D-n revoke ends a policy acceptance
                if isinstance(rv, dict) and rv.get("finding") and (wpay.get(str(rv["finding"])) or {}).get(
                        "decided") == "policy":
                    waivers.pop(str(rv["finding"]), None)
                    for a0 in accepts:
                        if (a0.get("residual") or {}).get("finding") == rv["finding"]:
                            a0["revoked"] = e["seq"]
            ro = pl.get("reopen")
            if isinstance(ro, dict) and ro.get("phase"):
                # the AUTO-REOPEN the answer needs (3.2), signed by the DECIDE's code; counted toward R6
                rpl = {"phase": ro["phase"], "reason": "AUTO-REOPEN for %s" % ", ".join(ro.get("items") or [])}
                sc_name = fid if fid in features else "product"
                sc = features[fid]["phases"] if fid in features else product
                _reopen(sc_name, sc, e, rpl)
                for iss in ro.get("issues") or []:
                    cycles[str(iss)] = cycles.get(str(iss), 0) + 1
                    history.setdefault(str(iss), []).append({
                        "seq": e["seq"], "phase": ro["phase"], "cycle": cycles[str(iss)], "budget": 3,
                        "by": "DECIDE %s" % ", ".join(ro.get("items") or [])})
        elif verb == "PARK":
            parked = {"seq": e["seq"], "at": e["ts"], "commit": pl.get("source_commit"),
                      "counts": pl.get("counts") or {}}
    scope = features[active]["phases"] if active else product
    current = _current(scope)
    head = entries[-1] if entries else None
    return {
        "version": RENDER_VERSION,
        "product": product_id,
        "mode": mode,
        "ledger_seq": len(entries),
        "feature": active,
        "current_phase": current["label"] if current else "done",
        "current_phase_id": current["id"] if current else None,
        "phases": _clean(scope),
        "product_phases": _clean(product),
        "features": [{k: v for k, v in {
            "id": f["id"], "status": f["status"], "seq": f["seq"], "at": f["at"], "commit": f["commit"],
            "kind": f.get("kind"),
            "current_phase": (_current(f["phases"]) or {}).get("label", "done"),
            "merged_seq": (f["merged"] or {}).get("seq")}.items() if v is not None}
            for f in (features[x] for x in order)],
        "waivers": [{k: v for k, v in w.items() if v is not None}
                    for w in sorted(waivers.values(), key=lambda w: w["seq"])],
        "parked": parked,
        "scope_base": features[active]["commit"] if active else None,
        "_feature_phases": {fid: _clean(features[fid]["phases"]) for fid in order},
        "_feature_merged": {fid: features[fid]["merged"] for fid in order},
        "_head_ts": head["ts"] if head else None,
        "_entries": list(entries),  # verified ledger bodies (not rendered): payload digests, scorecard
        "_carries": carries,
        "_uncarried": sorted(uncarried),
        "_waiver_payload": wpay,
        "_auto_pending": [{"action": a.get("action"), "ts": a.get("ts")} for a in pending or []],
        "_auto_rejected": rejected,
        "_decisions": decisions,
        "_kept_expired": kept_expired,
        "_renew_refused": renew_refused,
        "_reopen_cycles": cycles,
        "_reopen_history": history,
        "_size_override": sizes,
        "_auto_reopen": open_ro.get(active or "product"),
        "_prior_commits": prior.get(active or "product") or {},
        "_policy_accepts": accepts,
        "_auto_carries": auto_carries,
        "_risk_init": risk_init,
        "_migrations": migrations,
        "_critic_epochs": {lab: n for (sc, lab), n in epochs.items() if sc == (active or "product")},
        "_extra_runs": {"%s@%d" % (lab, ep): n for (sc, lab, ep), n in extra_runs.items() if sc == (active or "product")},
        "_fix_lane": lanes,
        "_gate_records": records,  # 0.9.17 (GF-10)
        # 0.9.12: the hotfix pause (ruling of 2026-12-05)
        "_last_release": last_release,
        "_follow_ups": [x for x in order if features[x]["status"] == "follow-up"],
        "_feature_commit": {x: features[x]["commit"] for x in order},
        "_paused": (features[active].get("paused") or None) if active else None,
        "_owed": list(features[active].get("owed") or []) if active else [],
    }


def view(st, sid):
    """0.9.12: the state as seen from scope `sid` (a hotfix awaiting its follow-up while the feature it paused runs
    again): the same ledger, with that scope's phases in force. Commands on it are typed with the scope
    (APPROVE 12 HF-<id>, REVIEW 12 HF-<id>); its validator results are kept apart (validation.slot)."""
    phases = (st.get("_feature_phases") or {}).get(sid)
    if phases is None:
        raise GateError("no scope %s" % sid)
    cur = next((p for p in phases if p["status"] not in DONE), None)
    v = dict(st)
    v.update(feature=sid, phases=phases, current_phase=cur["label"] if cur else "done",
             current_phase_id=cur["id"] if cur else None, scope_base=(st.get("_feature_commit") or {}).get(sid),
             _view=sid, _active=st.get("feature"), _auto_reopen=None, _prior_commits={}, _paused=None, _owed=[])
    return v


def scope_table(st):
    """The path-map phase table in force for this state (pathmap.scope_phases)."""
    return pathmap.scope_phases(st.get("mode"), st.get("feature"))


def render_phase(st):
    """.sdlc/phase.yaml: the PRODUCT's state (its phases, and a summary of each feature)."""
    doc = {"version": st["version"], "product": st["product"], "mode": st.get("mode", "greenfield"),
           "ledger_seq": st["ledger_seq"], "feature": st.get("feature"), "current_phase": st["current_phase"],
           "phases": st.get("product_phases", st["phases"]), "features": st.get("features") or [],
           "waivers": st["waivers"], "parked": st["parked"]}
    return PHASE_HEADER + yamlite.emit(doc) + "\n"


def feature_phase_path(root, fid):
    return os.path.join(paths(root)["dir"], "features", fid, "phase.yaml")


def render_feature(st, fid):
    """.sdlc/features/<fid>/phase.yaml, rebuilt from the ledger like the product's (Amendment 2 §6)."""
    f = next(x for x in st["features"] if x["id"] == fid)
    doc = {"version": st["version"], "product": st["product"], "feature": fid, "status": f["status"],
           "started_seq": f["seq"], "started_commit": f.get("commit"), "current_phase": f["current_phase"],
           "merged": st["_feature_merged"].get(fid), "phases": st["_feature_phases"][fid]}
    return PHASE_HEADER + yamlite.emit(doc) + "\n"


def rendered_files(root, st):
    """{absolute path: text} of every derived state file."""
    out = {paths(root)["phase"]: render_phase(st)}
    for f in st.get("features") or []:
        out[feature_phase_path(root, f["id"])] = render_feature(st, f["id"])
    return out


def hardlinked(root):
    """Gate files with more than one directory entry. A hard link made from
    outside .sdlc/ is a second, unprotected path to the same bytes, so writes
    through it pass both the hook and the sandbox's .sdlc/ rule."""
    p = paths(root)
    out = []
    for k in GATE_FILES:
        try:
            if os.lstat(p[k]).st_nlink > 1:
                out.append(os.path.relpath(p[k], root))
        except OSError:
            pass
    return out


def _render_version(text):
    m = re.search(r"^version: (\d+)$", text, re.M)
    return int(m.group(1)) if m else 0


def current_state(root):
    """(state, problems). On any problem the state is the last verified prefix's; callers fail closed."""
    prod = load_product(root)
    ok, problems, entries = verify_ledger(root, prod["product"])
    if ok:
        from . import adopt  # late: adopt imports this module
        problems.extend(adopt.drift(root, entries))
    links = hardlinked(root)
    if links:
        problems.append("hard link(s) to gate state: %s (a second path to these bytes bypasses .sdlc/ "
                        "protection)" % ", ".join(links))
    pending, signed = [], {}
    if ok:
        from . import auto  # late: auto imports this module
        signed, sprob = auto.load_signed(root, entries)
        pending, _stale, jprob = auto.check(root)
        problems.extend(sprob + jprob)
        if jprob:
            pending = []
    st = replay(prod["product"], entries if ok else [], pending, signed)
    if ok:  # 0.9.1: the decision inbox: its chain, and what the last operator line recorded of it
        from . import inbox
        items = inbox.read(root)
        problems.extend(inbox.check(root, items))
        rec = None
        for e in entries:
            rec = decode_payload(e).get("inbox") or rec
        problems.extend(inbox.check_against(items, rec))
    if st.get("_auto_rejected"):
        problems.extend("auto action refused by replay: %s" % r for r in st["_auto_rejected"])
    if ok:
        for path, want in rendered_files(root, st).items():
            on_disk = ""
            if os.path.exists(path):
                with open(path) as f:
                    on_disk = f.read()
            if on_disk == want:
                continue
            if on_disk and _render_version(on_disk) < RENDER_VERSION and not links:
                write_phase(root, st)  # gate update: re-derive from the verified ledger
                break
            name = os.path.relpath(path, paths(root)["dir"])
            problems.append("phase.yaml differs from the state the ledger replays to (drift)%s" % (
                "" if name == "phase.yaml" else " in %s" % name))
    return st, problems


def unverified_state(root):
    """0.6.4 (F-1): the state the ledger replays to WITHOUT checking signatures or the anchor,
    for an agent's feedback run of the contract linters where no checker program is installed
    (the plugin directory). Never used for a decision: the gate's own runs use current_state."""
    prod = load_product(root)
    entries = []
    for ln in read_ledger(root):
        try:
            b = json.loads(ln["body"])
        except (KeyError, TypeError, ValueError):
            continue
        if isinstance(b, dict) and b.get("product") == prod["product"]:
            entries.append(b)
    from . import auto  # 0.9.0: the gate's own actions, unchecked here like the rest
    signed, _sp = auto.load_signed(root, entries)
    pending = [j for j in auto.read(root) if "_malformed" not in j]
    return replay(prod["product"], entries, pending, signed)


def append_line(root, line_json):
    p = paths(root)
    with open(p["ledger"], "a") as f:
        f.write(line_json.rstrip("\n") + "\n")
        f.flush()
        os.fsync(f.fileno())


def write_phase(root, st):
    """Write every derived state file: .sdlc/phase.yaml and each feature's phase.yaml."""
    for p, text in rendered_files(root, st).items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, p)


PRODUCT_TEMPLATE = """# MOADIX product definition. Gate-owned: created by INIT; agents cannot write
# .sdlc/. Settings change only through ADOPT <code>: the agent proposes them in
# .sdlc-proposals/product.yaml (keys platform, size, app_run, test_targets, park).
product: %s
created: "%s"
path_map: default
platform: null
size: null
app_run: null
test_targets: null
# PARK stops the stack, measures the declared counts, records them and tags.
# argv lists (no shell); argv[0] must be docker or podman, resolved from the
# gate's trusted directories. A count command prints one integer. Example:
#   park:
#     stop: [docker, compose, -p, myproduct, stop]
#     counts:
#       orders: [docker, compose, -p, myproduct, run, --rm, db, psql, -tAc, "select count(*) from orders"]
park: null
"""


def init_product(root, product_id):
    """Creates .sdlc/ (INIT, recorded by the hook; or sdlc_init.py from a terminal)."""
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", product_id):
        raise GateError("invalid product id")
    p = paths(root)
    if os.path.exists(p["product"]):
        raise GateError(".sdlc/ already exists")
    os.makedirs(p["evidence"], exist_ok=True)
    with open(p["product"], "w") as f:
        f.write(PRODUCT_TEMPLATE % (product_id, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    open(p["ledger"], "a").close()
    for name, text in (("knowledge", "# Operational knowledge (read by verification)\n"),
                       ("untested", "# Acceptance criteria known to be untested; 10a reads this.\nuntested: []\n")):
        if not os.path.exists(p[name]):
            with open(p[name], "w") as f:
                f.write(text)
    with open(os.path.join(p["dir"], ".gitignore"), "w") as f:
        f.write("# validator results are a per-machine cache\ncache/\n")
    write_phase(root, replay(product_id, []))
