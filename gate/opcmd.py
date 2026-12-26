"""UserPromptSubmit: operator commands typed in chat (Amendment 1).

- The WHOLE message (surrounding whitespace trimmed) must match one command.
  Anything else (a quote, a pasted report, a longer message) records nothing.
- State-changing commands end with a 6-digit authenticator code. The checker
  alone verifies it (single use, cooldown after 3 wrong codes) and alone signs
  the ledger line.
- Never blocks: the outcome goes to the agent as added context, and the
  agent relays it. The ledger is the truth.
- Every 6-digit token in any message that did not become a recorded action is
  burned, so a valid code that lands in the agent's context is already spent.

Increment 2:
- APPROVE runs the current phase's validators: it reads their cached results
  (gate/validation.py) and refuses with their findings unless a FRESH result
  for the current commit passed. Missing, running, stale or dirty = refused.
- Increment 3 (ruling 2): REVIEW is no longer required before APPROVE. The gate
  starts the validators itself when the agent's turn ends (Stop hook) or the
  agent calls /moadix:request-review (gate/autoval.py). REVIEW <phase> is an
  optional, read-only view of the cache. Each APPROVE line records the digest
  of the exact validator result it relied on.
- INIT, WAIVE (owner, scope, expiry; high severity unwaivable), PROCEED-PAST
  (v1's progression waiver) and PARK (stop, measure, record, tag).
- ADOPT <code> (ruling 3, increment 3): adopts the product settings the agent
  proposed under .sdlc-proposals/ into .sdlc/ (gate/adopt.py).
"""
import base64
import contextlib
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import time

from . import adopt, clock, pathmap, state, validation

PH = r"(?P<phase>\d{1,2}[a-z]?|B|HF)"  # 0.9.11: HF, a hotfix's first phase (gate/pathmap.py HOTFIX)
TEXT = r"[ !#-\[\]-~]{1,300}?"  # printable ASCII without " and \ (the checker's alphabet)
CODE = r" (?P<code>\d{6})"
# 0.9.12: a hotfix's follow-up while the feature it paused runs again is named by its scope (APPROVE 12 HF-<id>)
SCOPE = r"(?: (?P<scope>HF-[A-Za-z0-9_.-]{1,61}))?"
PID = r"(?P<id>[A-Za-z0-9_.-]{1,64})"
# 0.6.4 (F-5): one WAIVE may name up to WAIVE_MAX findings, comma-separated, under one code;
# each becomes its own waiver (state.replay), each checked as if waived alone.
WAIVE_MAX = 20
PIDS = r"(?P<id>[A-Za-z0-9_.-]{1,64}(?:,[A-Za-z0-9_.-]{1,64}){0,%d})" % (WAIVE_MAX - 1)
COMMANDS = [
    ("APPROVE", re.compile(r"^APPROVE " + PH + SCOPE + r"(?P<ww> WITH-WAIVERS)?" + CODE + r"$")),
    ("REOPEN", re.compile(r"^REOPEN " + PH + r" (?P<reason>" + TEXT + r")" + CODE + r"$")),
    # 0.7.3 (item 5): owner, scope and expiry are optional; they default to `operator`, the finding's document and
    # 30 days (waiver_defaults). The order stays fixed.
    ("WAIVE", re.compile(r"^WAIVE " + PIDS + r"(?: owner=(?P<owner>[A-Za-z0-9_.@-]{1,64}))?"
                         r"(?: scope=(?P<scope>[A-Za-z0-9_./:*@-]{1,128}))?"
                         r"(?: expiry=(?P<expiry>\d{4}-\d{2}-\d{2}))? reason=(?P<reason>" + TEXT + r")" + CODE + r"$")),
    ("UNWAIVE", re.compile(r"^UNWAIVE " + PID + CODE + r"$")),
    ("UNCARRY", re.compile(r"^UNCARRY (?P<id>(?:GC|CARRY)-[A-Za-z0-9_.-]{1,64})" + CODE + r"$")),
    ("PROCEED-PAST", re.compile(r"^PROCEED-PAST " + PH + r" (?P<reason>" + TEXT + r")" + CODE + r"$")),
    ("PARK", re.compile(r"^PARK" + CODE + r"$")),
    ("INIT", re.compile(r"^INIT " + PID + CODE + r"(?: risk=(?P<risk>[A-Za-z]{1,16}))?"
                        r"(?: real-data=(?P<rd>[A-Za-z]{1,8}))?$")),  # 0.10 (item 4): the risk appetite
    ("FEATURE", re.compile(r"^FEATURE " + PID + CODE + r"$")),
    ("HOTFIX", re.compile(r"^HOTFIX " + PID + CODE + r"$")),  # 0.9.11 (Amendment 4 section 1)
    ("COLLAPSE", re.compile(r"^COLLAPSE " + PH + CODE + r"$")),
    ("ADOPT", re.compile(r"^ADOPT" + CODE + r"$")),
    ("STAMP", re.compile(r"^STAMP" + CODE + r"$")),  # 0.9.16: the operator's stamp on evidence the operator made
    ("REVIEW", re.compile(r"^REVIEW " + PH + SCOPE + r"$")),
    ("STATUS", re.compile(r"^STATUS$")),
    # 0.11 (item 4): continues a ledger restored on a new Mac; the fingerprint is the one saved at install
    ("RESTORE-LEDGER", re.compile(r"^RESTORE-LEDGER (?P<fp>[0-9A-Fa-f]{4}(?:-?[0-9A-Fa-f]{4}){4})" + CODE + r"$")),
]
# 0.9.1 (Amendment 5 12.4): DECIDE <code>, then one line per inbox item, `D-n <option key>`, in the same message
DECIDE_RX = re.compile(r"^DECIDE (?P<code>\d{6})(?P<lines>(?:\n[ \t]*D-\d{1,4}[ \t]+[a-z0-9][a-z0-9-]{0,39}[ \t]*)+)$")
DECIDE_LINE = re.compile(r"^[ \t]*(D-\d{1,4})[ \t]+([a-z0-9][a-z0-9-]{0,39})[ \t]*$")
REOPEN_PREVIEW = re.compile(r"^REOPEN " + PH + r"$")
DECIDE_MAX = 60  # 0.10 (item 5): the operator answers everything open under one code
VERBS = {name for name, _ in COMMANDS} | {"DECIDE"}
USAGE = {
    "APPROVE": "APPROVE <phase> [HF-<id>] [WITH-WAIVERS] <code>",
    "REOPEN": "REOPEN <phase> <reason> <code>",
    "WAIVE": "WAIVE <id>[,<id>...] [owner=<name>] [scope=<what it covers>] [expiry=YYYY-MM-DD] reason=<text> <code>",
    "UNWAIVE": "UNWAIVE <id> <code>",
    "UNCARRY": "UNCARRY <GC id or CARRY id> <code>",
    "PROCEED-PAST": "PROCEED-PAST <phase> <reason> <code>",
    "PARK": "PARK <code>",
    "INIT": "INIT <product-id> <code> [risk=none|low|medium] [real-data=yes|no]",
    "FEATURE": "FEATURE <feature-id> <code>",
    "HOTFIX": "HOTFIX <hotfix-id> <code>",
    "COLLAPSE": "COLLAPSE <phase> <code>",
    "ADOPT": "ADOPT <code>",
    "STAMP": "STAMP <code>",
    "REVIEW": "REVIEW <phase> [HF-<id>]",
    "STATUS": "STATUS",
    "DECIDE": "DECIDE <code>, then one line per item: D-<n> <option>",
    "RESTORE-LEDGER": "RESTORE-LEDGER <fingerprint> <code>",
}
# 0.7.1 (task-tracker MF-4): what each command does, for the README's table, which
# command_table() generates from USAGE and this map (tests/rel071 checks they agree).
HELP = {
    "INIT": "Starts a product: creates `.sdlc/` at the repo root and the first ledger line. `risk=` sets the risk appetite (none when left out); `real-data=yes` says the product already holds real users' data.",
    "STATUS": "Shows the gate's state. It starts with `INTEGRITY OK` when the ledger and state verify.",
    "REVIEW": "Read-only. Shows the latest validator result for a phase and its digest.",
    "APPROVE": "Approves a phase. Refused, with the findings, unless the phase's validators passed on the current "
               "commit. With WITH-WAIVERS it also records, under the same code, exactly the waivers the agent proposed "
               "in `.sdlc-proposals/waivers.yaml` (REVIEW shows them); refused if one names a BLOCKER or an unknown id. "
               "`APPROVE 12 HF-<id>` approves the follow-up of a hotfix that paused a feature, while the feature runs.",
    "REOPEN": "Reopens a closed phase. `REOPEN <phase>` alone first shows, free, which later phases it would hold.",
    "WAIVE": "Waives findings for at most 180 days; owner defaults to operator, scope to the finding's document "
             "and expiry to 30 days. A gap-critic finding is named `gap-critic.<GC id>`, a carry `CARRY-<phase>-<n>`. BLOCKERs, high or critical security findings, and security, privacy or "
             "tenant-isolation carries can't be waived.",
    "UNWAIVE": "Withdraws a waiver.",
    "UNCARRY": "Pulls a carried finding back into the current phase (a GC id counts as a MAJOR; a CARRY id is "
               "readdressed to this phase).",
    "PROCEED-PAST": "Moves past a phase whose validators definitely failed on the current commit; the findings it "
                    "passes are recorded.",
    "COLLAPSE": "Collapses the current phase when the size profile (S: phases 1, 6b, 10c) or the platform ruling "
                "declares it not applicable (see /moadix:coverage) allows it, recording the reason and the checks that will "
                "not run.",
    "FEATURE": "Starts a feature cycle on a released (or onboarded) product.",
    "HOTFIX": "Starts a hotfix on a released (or onboarded) product: phase HF (incident brief, failing test, fix, "
              "tests, security delta, regression; one APPROVE HF), then its release (11) and follow-up (12). During a "
              "feature it pauses the feature: the hotfix starts from the last release on branch hotfix/<id>, and its "
              "APPROVE 11 resumes the feature and merges the hotfix into it.",
    "ADOPT": "Adopts what the agent proposed in `.sdlc-proposals/` (product settings, coverage overrides, standing "
             "instructions).",
    "STAMP": "Stamps evidence the operator made (a Lighthouse run signed in, a Firefox or Safari check): each file "
             "`.sdlc-proposals/stamps.yaml` names, committed and unchanged, is recorded with its sha256, claims and "
             "method, and the provenance audit accepts it at release while its bytes stay the same.",
    "PARK": "Stops the product's stack (the declared `park:` commands, else the root compose file or live.compose), records the counts and tags the repo.",
    "RESTORE-LEDGER": "Continues a ledger restored on a new Mac (managed/ledger_restore.py): the fingerprint is the one "
                      "the installer printed and you saved. Refused unless it matches the restored ledger's key.",
    "DECIDE": "Answers the decision inbox (`.sdlc/DECISIONS-PENDING.md`) in one batch: one `D-n <option>` line per "
              "item, under one code. Items not named stay open. An answer that relaxes a choice is held to the rules "
              "of the operator's own command, and reopens a closed phase that is not a mandatory gate.",
}
TABLE_ORDER = ("INIT", "STATUS", "REVIEW", "APPROVE", "REOPEN", "WAIVE", "UNWAIVE", "UNCARRY", "PROCEED-PAST",
               "COLLAPSE", "FEATURE", "HOTFIX", "ADOPT", "STAMP", "DECIDE", "PARK", "RESTORE-LEDGER")


def command_table():
    """The README's operator-command table, generated from USAGE and HELP."""
    rows = ["| Command | What it does |", "|---|---|"]
    rows += ["| `%s` | %s |" % (USAGE[v], HELP[v]) for v in TABLE_ORDER]
    return "\n".join(rows)


CODE_TOKEN = re.compile(r"(?<!\d)\d{6}(?!\d)")
FINDING_ID = re.compile(r"^(?:SF|SEC)-\d+$")
PREFIX = "MOADIX gate: "
PARK_STOP_TIMEOUT = 45
PARK_COUNT_TIMEOUT = 10
PARK_VERBS = ("docker", "podman")


def _ctx(text):
    return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": PREFIX + text}}


def _burn_all(message, keep=None):
    for tok in CODE_TOKEN.findall(message)[:8]:
        if tok == keep:
            continue
        with contextlib.suppress(state.GateError, OSError, subprocess.SubprocessError):
            state.run_checker(["burn", "--code", tok])


def _git(root, *args, timeout=10):
    try:
        p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)


def _git_head(root):
    rc, out, _ = _git(root, "rev-parse", "--verify", "HEAD")
    return out if rc == 0 and out else None


ANSWER_LIKE = re.compile(r"^[ \t]*(D-\d{1,4})[ \t]+(\S+)[ \t]*$", re.I)


def _embedded(msg):
    """0.9.15 (round 0.9 small fix GF-7): the parts of a message that holds a command line and other text: {"verb",
    "line" (its code masked), "answers" (the D-n lines read), "other" (how many other lines)}, or None. A command line
    is a line that starts with a verb and holds a six-digit code (`DECIDE <code>` for DECIDE)."""
    lines = [ln.strip() for ln in msg.split("\n") if ln.strip()]
    cmd = next((ln for ln in lines if ln.split(" ", 1)[0] in VERBS and CODE_TOKEN.search(ln)), None)
    if cmd is None:
        return None
    answers = [[m.group(1).upper(), m.group(2)] for m in (ANSWER_LIKE.match(ln) for ln in lines) if m]
    other = len(lines) - 1 - len(answers)
    return {"verb": cmd.split(" ", 1)[0], "line": CODE_TOKEN.sub("<code>", cmd)[:200], "answers": answers[:DECIDE_MAX],
            "other": other}


# Cosmetic slips the gate forgives before parsing (docs/DESIGN-0.10-operator-load.md item 10): wrapping quotes,
# backticks or a code fence, spacing, the verb's case, a trailing dot, `d-n` and an upper-case option key. A message
# that matches after this is the command; nothing else is relaxed.
WRAPS = {'"': '"', "'": "'", "`": "`", "\u201c": "\u201d", "\u2018": "\u2019"}
FENCE = re.compile(r"^```[A-Za-z]*\n(.*)\n```$", re.S)
# A placeholder where the code goes. 000000 is a valid code, so digits never count as a placeholder.
PLACEHOLDER = re.compile(r"^(?:<[^<>\s]{1,24}>|\{[^{}\s]{1,24}\}|\[[^\[\]\s]{1,24}\]|CODE|[Xx]{6}|[Nn]{6}|#{6}|"
                         r"\*{6}|_{6})$")
WRONG_LENGTH = re.compile(r"^(?:\d{4,5}|\d{7,8})$")
ANSWER_SLIP = re.compile(r"^[dD]-(\d{1,4}) ([A-Za-z0-9][A-Za-z0-9-]{0,39})\.?$")


def _normalise(raw):
    s = FENCE.sub(lambda m: m.group(1).strip(), raw)
    for _ in range(3):
        if len(s) >= 2 and s[0] in WRAPS and s[-1] == WRAPS[s[0]]:
            s = s[1:-1].strip()
        else:
            break
    out = []
    for ln in s.split("\n"):
        ln = re.sub(r"[ \t]+", " ", ln).strip()
        if not ln:
            continue
        words = ln.split(" ")
        if words[0].upper() in VERBS:
            words = [words[0].upper()] + ["WITH-WAIVERS" if w.upper() == "WITH-WAIVERS" else w for w in words[1:]]
            ln = " ".join(words)
            if re.search(r"\d\.$", ln):
                ln = ln[:-1]
        else:
            m = ANSWER_SLIP.match(ln)
            if m:
                ln = "D-%s %s" % (m.group(1), m.group(2).lower())
        out.append(ln)
    return "\n".join(out)


def _format_error(raw, msg):
    """A command the operator evidently meant whose code is a placeholder or has the wrong number of digits:
    {"verb", "cmd" (its code masked), "placeholder" or "digits"}, or None."""
    first_line = msg.split("\n", 1)[0]
    words = first_line.split(" ")
    if words[0] not in VERBS or len(words) < 2:
        return None
    if "\n" in msg and words[0] != "DECIDE":
        return None
    last = words[1] if words[0] == "DECIDE" else words[-1]
    g = {"verb": words[0], "cmd": CODE_TOKEN.sub("<code>", first_line)[:200]}
    if PLACEHOLDER.match(last):
        g["placeholder"] = last
        return g
    if WRONG_LENGTH.match(last):
        g["digits"] = len(last)
        return g
    return None


def parse(message):
    raw = message.strip().replace("\r\n", "\n")
    msg = _normalise(raw)
    name, g = _parse_exact(msg)
    if name is not None and name != "MALFORMED":
        return name, g
    fe = _format_error(raw, msg)
    if fe:
        return "MALFORMED", fe
    if name == "MALFORMED":
        typed = re.sub(r"^[\"'`\u201c\u2018\s]+", "", raw).split(None, 1)[:1]
        if typed and typed[0] not in VERBS and not CODE_TOKEN.search(raw) and not g.get("line"):
            return None, None  # chat that starts with a lower-case verb ("approve the plan ..."), not a command
    return name, g


def _parse_exact(msg):
    if msg.split(None, 1)[:1] == ["DECIDE"]:
        m = DECIDE_RX.match(msg)
        if not m:
            e = _embedded(msg)
            return "MALFORMED", (e if e and e["other"] > 0 else {"verb": "DECIDE"})
        answers = [DECIDE_LINE.match(ln).groups() for ln in m.group("lines").split("\n") if ln.strip()]
        return "DECIDE", {"code": m.group("code"), "answers": answers}
    for name, rx in COMMANDS:
        m = rx.match(msg)
        if m:
            return name, m.groupdict()
    m = REOPEN_PREVIEW.match(msg)
    if m:  # 0.10 (item 6): REOPEN <phase> alone is the free preview of the price
        return "REOPEN-PREVIEW", m.groupdict()
    first = msg.split(" ", 1)[0] if msg else ""
    if first in VERBS and "\n" not in msg:
        return "MALFORMED", {"verb": first}
    e = _embedded(msg)  # 0.9.15 (GF-7): a command inside other text is refused out loud, never in silence
    if e:
        return "MALFORMED", e
    return None, None


def _summary(st):
    rows = ["%s %s: %s" % (p["label"], p["name"], p["status"]) for p in st["phases"]]
    scope = "product (%s)" % st.get("mode", "greenfield")
    if st.get("feature"):
        f = next((x for x in st.get("features") or [] if x["id"] == st["feature"]), {})
        scope = "feature %s (started at ledger seq %s; the product's documents are frozen)" % (
            st["feature"], f.get("seq"))
    done = [x for x in st.get("features") or [] if x["status"] == "done"]
    if done:
        scope += "; finished features: %s" % ", ".join("%s (merged at seq %s)" % (x["id"], x.get("merged_seq"))
                                                       for x in done)
    w = ", ".join("%s (owner %s, scope %s, expires %s)" % (x["id"], x.get("owner"), x.get("scope") or "-",
                                                           x.get("expiry")) for x in st["waivers"]) or "none"
    parked = ""
    if st.get("parked"):
        parked = "; PARKED at ledger seq %s (counts: %s)" % (st["parked"]["seq"], json.dumps(st["parked"].get("counts")))
    pend = retro_pending(st)
    if st.get("feature") and st["current_phase"] == pathmap.RETRO:
        pend = "phase %s (Retro) of feature %s is pending (no new FEATURE until it is approved)" % (
            pathmap.RETRO, st["feature"])
    if pend:
        parked += "; PENDING: %s" % pend
    with contextlib.suppress(Exception):  # 0.9.16: the operator's stamps on evidence
        from . import stamps
        n_st = stamps.recorded(st)
        if n_st:
            parked += "; operator stamps: %d file(s)" % len(n_st)
    return "scope %s; current phase %s; ledger seq %d; waivers: %s%s; phases: %s" % (
        scope, st["current_phase"], st["ledger_seq"], w, parked, "; ".join(rows))


def proceeded_phases(st):
    """0.7.0 (Addition 2): [(label, reason, [still-open passed findings])] for every phase of the
    scope closed by PROCEED-PAST. A passed finding is still open unless a waiver now covers it
    (gap-critic.<GC id>, or a pre-0.7.0 topic waiver)."""
    from . import verify
    aw = verify.active_waivers(st)
    out = []
    for p in st.get("phases") or []:
        if p.get("status") != "PROCEED-PAST":
            continue
        pl = {}
        for e in reversed(st.get("_entries") or []):
            if e["action"].split(" ", 1)[0] == "PROCEED-PAST":
                x = state.decode_payload(e)
                if x.get("phase") == p["label"] and x.get("feature") == st.get("feature"):
                    pl = x
                    break
        still = [f for f in pl.get("passed_findings") or []
                 if not ((f.get("gc") and "gap-critic.%s" % f["gc"] in aw) or
                         (not f.get("gc") and "gap-critic.%s" % f.get("topic") in aw and f.get("severity") == "MAJOR"))]
        out.append((p["label"], p.get("note") or pl.get("reason") or "", still))
    return out


def proceeded_summary(st):
    from . import critic, verify
    rows = proceeded_phases(st)
    over = critic.overdue_carries(st, verify.active_waivers(st))
    if not rows and not over:
        return ""
    t = ""
    if rows:
        t += " Phases closed by PROCEED-PAST (reported, not blocking): %s." % "; ".join(
            "phase %s (%s)%s" % (lab, why[:160], ": still-open findings it passed: %s" % ", ".join(
                "%s %s%s (%s)" % (f.get("severity"), f.get("id"), " [%s]" % f["gc"] if f.get("gc") else "",
                                  f.get("topic")) for f in still[:8]) if still else ", no finding it passed is open")
            for lab, why, still in rows)
    if over:
        t += " Open carried items whose target phase is closed (release blockers until settled or WAIVEd): %s." % (
            ", ".join("%s (to phase %s, %s)" % (cid, c.get("to"), c.get("class")) for cid, c in over[:12]))
    return t


def carry_text(st2, payload, name, label):
    from . import critic, verify
    t = ""
    if payload.get("carries"):
        t += " Carried to later phases (recorded in this ledger line): %s." % ", ".join(
            "%s -> phase %s (%s, %s)" % (c["id"], c["to"], c["rule"], c["class"]) for c in payload["carries"][:12])
    if payload.get("carries_closed"):
        t += " Settled here and closed: %s." % ", ".join(payload["carries_closed"])
    if name == "PROCEED-PAST":
        left = [cid for cid, c in critic.overdue_carries(st2, verify.active_waivers(st2)) if str(c.get("to")) == label]
        if left:
            t += (" Carried items addressed to phase %s stay OPEN and block the release until settled (REOPEN) or "
                  "closed by WAIVE <carry id>: %s." % (label, ", ".join(left)))
    return t


def contract_status(root, st):
    """0.7.0: STATUS lines for the critic's runs, carries, lapsed waivers and standing instructions."""
    from . import critic, verify
    aw = verify.active_waivers(st)
    t = ""
    label = st.get("current_phase")
    if label and label != "done":
        _run, reg = critic.latest_run(root, st, label)
        if reg["runs"]:
            t += (" Gap critic on phase %s: %d run(s); findings per run %s; late findings %d; regressions %d; "
                  "frozen-text findings %d." % (
                      label, len(reg["runs"]),
                      ", ".join(str(sum((r.get("counts") or {}).values())) for r in reg["runs"]),
                      sum(len(r.get("late") or []) for r in reg["runs"]),
                      sum(len(r.get("regressions") or []) for r in reg["runs"]),
                      sum(len(r.get("frozen") or {}) for r in reg["runs"])))
        cin = critic.carries_in(st, label, aw)
        if cin:
            t += " Carried into phase %s: %s." % (label, ", ".join(c for c, _x in cin))
    allc = critic.carries(st)
    if allc:
        n_open = len(critic.open_carries(st, aw))
        over = critic.overdue_carries(st, aw)
        t += " Carries: %d recorded, %d open%s." % (len(allc), n_open, "; release blockers: %s" % ", ".join(
            c for c, _x in over) if over else "")
    hd = _git_head(root)
    lapsed = critic.lapsed_waivers(root, st, hd, aw) if hd else []
    if lapsed:
        t += " Lapsed waivers (the cited text changed; the finding is judged afresh): %s." % ", ".join(
            "%s (%s)" % (w, p) for w, p in lapsed)
    si = adopt.standing_status(root, st)
    if si:
        t += " %s." % si
    return t


def _approval_digest(st, label):
    """The validator-result digest recorded by the APPROVE that approved `label`, if any."""
    for e in reversed(st.get("_entries") or []):
        if e["action"].split(" ", 1)[0] in ("APPROVE", "REOPEN"):
            pl = state.decode_payload(e)
            if pl.get("phase") == label:
                return (pl.get("validation") or {}).get("digest") if e["action"].startswith("APPROVE") else None
    return None


def waive_ids(text):
    """The finding ids one WAIVE names (0.6.4, F-5), in the order typed."""
    return [x for x in str(text or "").split(",") if x]


def _phase(st, label):
    return next((p for p in st["phases"] if p["label"] == label), None)


def _precheck(name, g, st):
    """Reason string if the action cannot apply to this state, else None."""
    ph = _phase(st, g.get("phase")) if "phase" in g else None
    if "phase" in g and ph is None:
        return "there is no phase %s in this scope (phases: %s)" % (
            g["phase"], ", ".join(p["label"] for p in st["phases"]))
    if name in ("APPROVE", "PROCEED-PAST", "COLLAPSE") and g["phase"] != st["current_phase"]:
        return "phase %s is not the current phase (current: %s%s)" % (
            g["phase"], st["current_phase"], ", in feature %s" % st["feature"] if st.get("feature") else "")
    if name == "FEATURE":
        return _feature_precheck(g["id"], st)
    if name == "HOTFIX":
        return _hotfix_precheck(g["id"], st)
    if name == "REOPEN" and ph["status"] not in state.DECIDED:  # 0.9.0: an AUTO-CLOSED phase reopens too
        return "phase %s is not approved, so there is nothing to reopen" % g["phase"]
    if name == "WAIVE":
        ids = waive_ids(g["id"])
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            return "the WAIVE names %s more than once" % ", ".join(dup)
        if len("WAIVE %s owner=%s scope=%s expiry=%s reason=%s" % (
                g["id"], g["owner"], g["scope"], g["expiry"], g["reason"])) > 512:
            return "the WAIVE is longer than the ledger's 512-character action limit; split it in two"
        have = [i for i in ids if any(w["id"] == i for w in st["waivers"])]
        if have:
            return "waiver %s already exist%s" % (", ".join(have), "s" if len(have) == 1 else "")
    if name == "UNCARRY":
        return _uncarry_precheck(g["id"], st)
    if name == "UNWAIVE" and not any(w["id"] == g["id"] for w in st["waivers"]):
        return "there is no active waiver %s" % g["id"]
    if name == "PARK" and st["parked"]:
        return "the product is already parked"
    return None


def _minutes(seconds):
    m = max(1, (int(seconds) + 59) // 60)
    return "%d minute%s" % (m, "" if m == 1 else "s") if m < 120 else "%d hours" % ((m + 59) // 60)


def _refusal(out):
    """Operator-facing text for a checker refusal."""
    parts = out.split()
    if out == "ERR wrong-code":
        return "the code is wrong"
    if len(parts) == 3 and parts[1] == "wrong-code-paused" and parts[2].isdigit():
        return ("the code is wrong; after repeated wrong codes, approvals are PAUSED for %s. "
                "A valid code after the pause works normally" % _minutes(parts[2]))
    if len(parts) == 3 and parts[1] == "paused" and parts[2].isdigit():
        return ("approvals are PAUSED for another %s after repeated wrong codes (this attempt was not "
                "evaluated and does not extend the pause)" % _minutes(parts[2]))
    if out == "ERR code-already-used":
        return "that code was already used; wait for the next one"
    return out


def _paused():
    """Seconds left in a wrong-code pause, or 0."""
    try:
        rc, out = state.run_checker(["state"])
    except (state.GateError, OSError, subprocess.SubprocessError):
        return 0
    m = re.search(r"paused_for=(\d+)", out)
    return int(m.group(1)) if rc == 0 and m else 0


# ---------------------------------------------------------------- validators

def _validation_text(status, data, detail, label):
    if status == "fresh":
        head = "validators for phase %s: %s (%s; result %s)" % (label, data["verdict"].upper(), detail,
                                                                 data["_digest"][:19])
        return head + ". " + "; ".join(validation.summary(data))
    if status == "running":
        return "validators for phase %s are still running (%s); send REVIEW %s again in a minute" % (
            label, detail, label)
    if status in ("missing", "stale"):
        return ("validators for phase %s have no current result (%s); the gate runs them when the agent's turn "
                "ends or the agent calls /moadix:request-review" % (label, detail))
    if status == "dirty":
        return "validators for phase %s cannot run yet (%s)" % (label, detail)
    return "validators for phase %s cannot be judged (%s)" % (label, detail)


def auto_text(root, st, label):
    """0.9.0: REVIEW says whether the phase would close by itself, and why not."""
    from . import auto
    try:
        if label in auto.MANDATORY:
            return ". Phase %s is a mandatory gate: APPROVE %s%s <code>" % (
                label, label, " " + st["_view"] if st.get("_view") else "")
        if auto.settings(root) is None:
            return ""
        reasons, _x = auto.clean(root, st, label)
        return ". Auto-close: %s" % ("ready; the gate closes the phase on its next run" if not reasons else
                                     "not clean: " + " | ".join(reasons[:6]))
    except Exception as e:  # REVIEW always answers
        return ". Auto-close: unknown (%s)" % type(e).__name__


def _approve_gate(root, st, label):
    """(ok, reason, data). APPROVE passes only on a fresh, passing result."""
    status, data, detail = validation.read(root, label, st)
    if status != "fresh":
        hint = ("; the gate runs them when the agent's turn ends, so send APPROVE again in a minute (REVIEW %s "
                "shows when they are done)" % label) if status in ("missing", "stale", "running") else ""
        if status == "dirty":
            hint = "; the agent must commit the work first; the gate then runs them when its turn ends"
        return False, "the phase's validators have no fresh result for this commit (%s), and a stale or missing " \
                      "result counts as a failure%s" % (detail, hint), None
    if data["verdict"] != "pass" and unfixed_approvable(data):
        return True, None, data  # 0.8.2: this APPROVE is the operator's acceptance of the unfixed set REVIEW listed
    if data["verdict"] != "pass":
        fz = validation.frozen_text(data)  # 0.7.2 (ruling A1)
        return False, "the phase %s validators did not pass (%s). Findings: %s%s" % (
            label, data["verdict"].upper(), " | ".join(validation.findings(data)) or "see REVIEW %s" % label,
            ". " + fz if fz else ""), data
    return True, None, data


def unfixed_approvable(data, also=()):
    """0.8.2: True when every failing validator failed only on unfixed image findings the last APPROVE did not accept
    (it printed UNFIXED-ONLY; validate.py lists it in unfixed_only), or is one of `also`. Those findings have no fix
    to apply: the operator accepts them by approving, and the ledger line records the set."""
    only = set((data or {}).get("unfixed_only") or [])
    failing = [r for r in (data or {}).get("results") or [] if r.get("result") not in ("pass", "n/a-by-profile")]
    return bool(only) and bool(failing) and all(
        (r["validator"] in only and r.get("result") == "fail") or r["validator"] in also for r in failing)


def unfixed_payload(data):
    """0.8.2: what APPROVE records about the unfixed set: its sha256 and each finding (CVE, package, installed version,
    image digest, and for a built image its Dockerfile: validation.unfixed_key says what the acceptance binds)."""
    un = (data or {}).get("unfixed") or []
    if not un:
        return None
    keep = ("cve", "severity", "package", "installed", "image", "digest", "dockerfile", "stage", "scan_date")
    return {"sha256": validation.unfixed_digest(un),  # 0.9.7: a built image's stage (target) is part of its key
            "findings": [{k: u.get(k) for k in keep if k not in ("dockerfile", "stage") or u.get(k)} for u in un]}


def _proceed_gate(root, st, label):
    """v1 progression_state: only a DETERMINATE, CURRENT failure may be proceeded past."""
    status, data, detail = validation.read(root, label, st)
    if status != "fresh":
        return False, "there is no fresh validator result for this commit (%s). A waiver is an exception to " \
                      "something known; send REVIEW %s first" % (detail, label), None
    unknown = [r["validator"] for r in data["results"] if r["result"] == "unknown"]
    if unknown:
        return False, "validator(s) %s could not reach their instrument (UNKNOWN), so the result says nothing " \
                      "about the product; UNKNOWN is not a basis for proceeding" % ", ".join(unknown), data
    stale = [r["validator"] for r in data["results"] if r["result"] == "stale"]
    if stale:  # 0.8.1 (task-tracker MF-62): a verifier had not written its evidence yet; that is not a known failure
        return False, "validator(s) %s read verifier evidence that was still being written (STALE); send REVIEW %s " \
                      "again once every launched verifier has finished" % (", ".join(stale), label), data
    failing = [r["validator"] for r in data["results"] if r["result"] == "fail"]
    if not failing:
        return False, "every validator passed, so there is nothing to proceed past; APPROVE %s instead" % label, data
    return True, failing, data


# ---------------------------------------------------------------- 0.9.1: policies, no-skipping, DECIDE
R6_CYCLES = 3  # ruling R6: three unsuccessful correction cycles per issue; each AUTO-REOPEN counts as one


def _policy_adoption(root, st, label, payload):
    """(adoption items or None, refusal or None). APPROVE 0 or APPROVE 4 adopts a proposed config/policies.yaml
    (Amendment 5 12.1): the line records it like an ADOPT (payload `files`, checked by adopt.drift)."""
    from . import policy
    prop = policy.proposal_path(root)
    if label not in policy.SETTING_PHASES or st.get("feature") or not os.path.exists(prop):
        return None, None
    from .v1 import hlib
    try:
        with open(prop, "rb") as f:
            raw = f.read()
        norm = policy.validate(hlib.parse_yaml(raw.decode("utf-8")), root)
    except (policy.PolicyError, OSError, ValueError, UnicodeDecodeError) as e:
        return None, "the proposed .sdlc-proposals/config/policies.yaml was refused: %s" % e
    rel = os.path.join("config", policy.CONFIG)
    items = [(rel, policy.path(root), raw, {"kind": "config"})]
    payload["files"] = adopt.payload(root, items)["files"]
    payload["policies"] = norm
    return items, None


def _after_record(root):
    """0.11 (item 4): countersign the new line and write a backup bundle. Neither can undo or block the record."""
    with contextlib.suppress(Exception):
        from . import ledgersig
        ledgersig.countersign(root)
    with contextlib.suppress(Exception):
        from . import ledgerbackup
        ledgerbackup.write(root)


def _restore_ledger(root, problems, g, code, message):
    """0.11 (item 4): RESTORE-LEDGER <fingerprint> <code> continues a ledger restored on a new Mac (a closed
    segment, verified by public key) with a new segment whose first line names the old one's head and key. Refused
    unless the restored segment is the only thing the integrity check reports and the fingerprint is the old key's."""
    from . import inbox, ledgersig
    segs = ledgersig.segments(root)
    other = [p for p in problems if not p.startswith(state.RESTORE_PENDING)]
    why = None
    if not segs:
        why = "there is no restored ledger to continue (no .sdlc/ledger-<n>.jsonl); RESTORE-LEDGER follows managed/ledger_restore.py"
    elif state.read_ledger(root):
        why = "the restored ledger was already continued (the active ledger has lines)"
    elif other:
        why = "the gate state has other integrity problems (%s)" % "; ".join(other)
    pid = state.load_product(root)["product"]
    fp = n = head = kid = None
    count = 0
    if not why:
        n = segs[-1]
        sp, ents, head, kid = ledgersig.verify_segment(root, n, pid)
        count = len(ents)
        pem = ledgersig.pems(root).get(kid or "")
        if sp or not pem:
            why = "segment %d does not verify (%s)" % (n, "; ".join(sp) or "no public key %s" % kid)
        else:
            fp = ledgersig.fingerprint(pem)
            if ledgersig.norm_fp(g["fp"]) != ledgersig.norm_fp(fp):
                why = ("the fingerprint %s is not the restored ledger's key (%s). Compare with the one saved at "
                       "install; a ledger whose fingerprint you did not save cannot be tied to you" % (g["fp"], kid))
    if why:
        _burn_all(message)
        return _ctx("RESTORE-LEDGER NOT recorded: %s. Nothing changed; the code is spent." % why)
    payload = {"restore": {"segment": n, "head_seq": count, "head_hash": head, "kid": kid, "fingerprint": fp},
               "source_commit": _git_head(root), "inbox": inbox.head(inbox.read(root)), "rules": state.RULES}
    rc, out = state.run_checker(["record", "--product", pid, "--action", "RESTORE-LEDGER %s" % fp, "--code", code,
                                 "--payload-b64", base64.b64encode(json.dumps(payload, sort_keys=True).encode()).decode()])
    if rc != 0:
        _burn_all(message)
        return _ctx("RESTORE-LEDGER NOT recorded: %s. Nothing changed." % _refusal(out))
    _burn_all(message, keep=code)
    state.append_line(root, out)
    _after_record(root)
    st2, problems2 = state.current_state(root)
    if not problems2 or all("phase.yaml differs" in p for p in problems2):
        state.write_phase(root, st2)
    return _ctx("RESTORE-LEDGER recorded: segment %d (%d lines, key %s, fingerprint %s) continues in a new segment; "
                "the gate state is current again (phase %s). Tell the operator it was recorded." % (
                    n, count, kid, fp, st2.get("current_phase")))


def _decided(st, label, effect):
    return {a.get("check") or a.get("finding"): a for a in (st.get("_decisions") or {}).values()
            if a.get("effect") == effect and a.get("phase") == label}


def _no_skipping(root, st, label, failing):
    """Refusal or None: under no-skipping, PROCEED-PAST only past checks the operator's DECIDE ruled broken."""
    from . import policy
    if not policy.current(root)["no_skipping"]:
        return None
    if label == pathmap.SECURITY:
        return "security never passes phase 9 by PROCEED-PAST (Amendment 5 section 8; no-skipping policy)"
    ruled = _decided(st, label, "proceed-past")
    left = [v for v in failing if v not in ruled]
    if left:
        return ("the no-skipping policy is on: PROCEED-PAST only past a check that is itself broken, and no DECIDE "
                "answer rules %s broken. A failure the product causes is fixed; a check the agent believes is broken "
                "goes to the decision inbox (kind broken-check) for DECIDE" % ", ".join(left))
    return None


def _decide_gate(root, st, answers, payload, message):
    """Refusal or None. Fills payload: answers, waivers, unfixed_accepted, reopen. One refusal refuses the whole
    message (nothing is recorded); items not named stay open."""
    from . import auto, inbox, policy
    if len(answers) > DECIDE_MAX:
        return "a DECIDE answers at most %d items" % DECIDE_MAX
    items = {it.get("id"): it for it in inbox.read(root) if "_malformed" not in it}
    answered = st.get("_decisions") or {}
    pol = policy.current(root)
    phases = {p["label"]: p for p in st["phases"]}
    out, waivers, reopen, issues, seen = [], [], [], {}, set()
    reopen_items, needs_code, refused, revoked = [], [], [], []  # 0.10 (items 4 and 7)
    kept, left_open = [], []  # 0.11 (item 5): waivers strict keeps expired; lines whose condition is not met (D8)
    from . import decidecond
    memo = {}
    wpay = st.get("_waiver_payload") or {}
    for did, key in answers:
        if did in seen:
            return "%s is named twice" % did
        seen.add(did)
        it = items.get(did)
        if it is None:
            return "%s is not an item of the decision inbox (.sdlc/DECISIONS-PENDING.md)" % did
        if did in answered:
            return "%s was already answered (ledger seq %s)" % (did, answered[did].get("seq"))
        o = inbox.option(it, key)
        if o is None:
            return "%s has no option %r (its options: %s)" % (did, key, ", ".join(x["key"] for x in it["options"]))
        eff = o["effect"]
        unmet = decidecond.unmet(root, st, it, key, memo)
        if unmet:  # D8: this line is not recorded; its item stays open and the reply names it
            left_open.append({"id": did, "key": key, "unmet": unmet})
            continue
        rec = {"id": did, "key": key, "effect": eff, "phase": it["phase"], "kind": it["kind"]}
        for k in ("check", "finding"):
            if it.get(k):
                rec[k] = it[k]
        out.append(rec)
        if eff == "strict" and it.get("source") == "gate" and it["kind"] in ("waiver-expired", "waiver-migration"):
            # 0.10 (item 7): the waivers stay expired, so each closed phase that relied on one is reopened
            kept += [{"waiver": str(w0), "item": did, "phases": [str(x) for x in it.get("phases") or []]}
                     for w0 in it.get("waivers") or []]
            for lab in it.get("phases") or []:
                ph = phases.get(lab)
                if not ph or ph["status"] not in state.DONE:
                    continue
                if lab in auto.MANDATORY:
                    needs_code.append(lab)
                    continue
                issue = "waiver:%s" % ",".join(it.get("waivers") or [did])
                n = (st.get("_reopen_cycles") or {}).get(issue, 0)
                if n >= R6_CYCLES:
                    return "%s would reopen phase %s for %s a fourth time (R6)" % (did, lab, issue)
                reopen.append(lab)
                reopen_items.append(did)
                issues[issue] = n + 1
            continue
        if eff == "strict" or (eff == "other" and it.get("kind") == "fyi"):  # 0.11: an fyi's `noted` changes nothing
            continue
        if eff in ("renew", "renew-all"):  # 0.10 (item 7): 30 more days, through the checks of WAIVE
            for wid in it.get("waivers") or []:
                w = {"id": wid, "owner": WAIVE_DEFAULT_OWNER, "scope": "phase-%s" % it["phase"],
                     "expiry": (clock.today() + datetime.timedelta(days=WAIVE_DEFAULT_DAYS)).isoformat(),
                     "reason": "DECIDE %s %s" % (did, key)}
                why = _renew_gate(root, st, dict(w), pol)
                if why:
                    if eff == "renew":
                        return "%s: %s" % (did, why)
                    refused.append({"id": wid, "why": why})
                    continue
                waivers.append(dict(w, phase=(wpay.get(wid) or {}).get("phase_at") or it["phase"], decided=did,
                                    renews=True))
            continue
        if eff == "revoke":  # 0.10 (item 4): the policy acceptance ends; the residual is an open item again
            if it.get("kind") != "fyi" or not it.get("finding"):
                return "%s is not a policy acceptance, so there is nothing to revoke" % did
            revoked.append({"finding": it["finding"], "item": did})
            continue
        if eff == "extra-run":  # 0.10 (item 3): one more scoped critic run in the phase's current epoch
            ph = phases.get(it["phase"])
            if ph and ph["status"] in state.DONE:
                return "%s grants a critic run to phase %s, which is closed" % (did, it["phase"])
            continue
        # a relaxation: held to the rules of the operator's own command (12.4)
        sev = str(it.get("severity") or "")
        if eff == "waive":
            if sev == "blocker" or (it.get("security") and sev in ("high", "critical")):
                return "%s would waive a %s%s finding, which no command can waive" % (
                    did, "security " if it.get("security") else "", sev.upper() if sev == "blocker" else sev)
            if sev == "major" and pol["fix_all"]:
                return "%s would waive a MAJOR, and the fix-all policy is on: a MAJOR is fixed, never waived" % did
            w = {"id": it["finding"], "owner": WAIVE_DEFAULT_OWNER, "scope": "phase-%s" % it["phase"],
                 "expiry": (clock.today() + datetime.timedelta(days=WAIVE_DEFAULT_DAYS)).isoformat(),
                 "reason": "DECIDE %s %s" % (did, key)}
            why = _waive_gate(root, dict(w), {})
            if why:
                return "%s: %s" % (did, why)
            waivers.append(dict(w, phase=it["phase"], decided=did))
        if eff == "proceed-past" and (it["phase"] == pathmap.SECURITY or it.get("security")):
            return "%s would pass a security check past phase 9, which nothing allows" % did
        if eff == "accept-risk":
            if it["phase"] != pathmap.SECURITY or st["current_phase"] != pathmap.SECURITY:
                return "%s accepts an unfixed image finding, which only phase 9, as the current phase, accepts" % did
            status, data, _d = validation.read(root, pathmap.SECURITY, st)
            if status != "fresh" or not unfixed_approvable(data) or not unfixed_payload(data):
                return ("%s: there is no fresh phase-9 result failing only on unfixed image findings, so there is "
                        "nothing a code could accept now" % did)
            payload["unfixed_accepted"] = unfixed_payload(data)
        ph = phases.get(it["phase"])
        if ph and ph["status"] in state.DONE:
            if it["phase"] in auto.MANDATORY:
                return ("%s relaxes a choice in phase %s, a mandatory gate that is closed: REOPEN %s <reason> <code> "
                        "first, then answer it" % (did, it["phase"], it["phase"]))
            issue = it.get("finding") or it.get("check") or did
            n = (st.get("_reopen_cycles") or {}).get(issue, 0)
            if n >= R6_CYCLES:
                return ("%s would reopen phase %s for %s a %s time; the correction budget (ruling R6: %d cycles) is "
                        "used up, so the agent escalates with the history instead" % (
                            did, it["phase"], issue, "fourth" if n == 3 else "%dth" % (n + 1), R6_CYCLES))
            reopen.append(it["phase"])
            issues[issue] = n + 1
    if left_open and not out:
        return "no line of this DECIDE can be recorded: %s" % "; ".join(
            "%s %s: %s" % (x["id"], x["key"], "; ".join(x["unmet"])) for x in left_open)
    if left_open:
        payload["left_open"] = left_open
    if kept:
        payload["kept_expired"] = kept
    payload["answers"] = out
    payload["message_sha256"] = hashlib.sha256(message.strip().encode()).hexdigest()
    payload["phase"] = st["current_phase"]
    if waivers:
        payload["waivers"] = waivers
    if refused:
        payload["renew_refused"] = refused
    if revoked:
        payload["revoked"] = revoked
    if needs_code:
        payload["reopen_needs_code"] = sorted(set(needs_code))
    if reopen:
        ids = {p["label"]: p["id"] for p in st["phases"]}
        target = min(reopen, key=lambda x: ids.get(x, 99))
        payload["reopen"] = {"phase": target, "items": [a["id"] for a in out if (a["phase"] in reopen and
                                                                                a["effect"] != "strict") or
                                                        a["id"] in reopen_items],
                             "issues": sorted(issues), "cycles": issues}
    return None


# ---------------------------------------------------------------- FEATURE, COLLAPSE (increment 6)

def baseline_approved(st):
    """Amendment 2: a product has an approved baseline when it was released (phase 11
    approved or proceeded past) or, onboarded, when its phase B was approved."""
    want = pathmap.BASELINE[0][1] if st.get("mode") == "onboarding" else pathmap.RELEASE
    ph = next((p for p in st.get("product_phases") or [] if p["label"] == want), None)
    return bool(ph and ph["status"] in ("APPROVED", "PROCEED-PAST")), want


def retro_pending(st):
    """Ruling 2 on increment 7: a product released through its own cycle must have approved that
    cycle's phase 12 (Retro) before a FEATURE starts. A sentence when it is pending, else None.
    (An onboarded product's baseline has no retro; a feature's retro keeps the feature active.)"""
    if st.get("feature") or st.get("mode") == "onboarding":
        return None
    ph = next((p for p in st.get("product_phases") or [] if p["label"] == pathmap.RETRO), None)
    rel = next((p for p in st.get("product_phases") or [] if p["label"] == pathmap.RELEASE), None)
    if ph and rel and rel["status"] in ("APPROVED", "PROCEED-PAST") and \
            ph["status"] not in ("APPROVED", "PROCEED-PAST", "COLLAPSED"):
        return ("phase %s (Retro) of the product's cycle is pending: the release is done, but a new FEATURE waits "
                "until the retro is approved (APPROVE %s)" % (pathmap.RETRO, pathmap.RETRO))
    return None


def _hotfix_precheck(hid, st):
    """0.9.11 (Amendment 4 section 1): a hotfix starts on a released (or onboarded) product, when no feature or
    other hotfix is active (one scope at a time), with an id never used."""
    if not pathmap.FEATURE_ID.match(hid) or ".." in hid or len(hid) > 61:
        return "%r is not a usable hotfix id (letters, digits, '.', '_' and '-', at most 61)" % hid
    ok, want = baseline_approved(st)
    if not ok:
        return ("the product has no approved baseline yet: a hotfix fixes a released product (phase %s approved%s)" % (
            want, ", onboarding: APPROVE B" if want == "B" else ""))
    if st.get("feature") and pathmap.is_hotfix(st["feature"]):
        # 0.9.12: a feature is paused by a hotfix (ruling of 2026-12-05); another hotfix is not
        return ("hotfix %s is active (its current phase is %s). One hotfix at a time: finish it before HOTFIX %s" % (
                pathmap.hotfix_id(st["feature"]), st["current_phase"], hid))
    if st.get("feature") and not st.get("_last_release"):
        return "no release is recorded to start the hotfix from (an APPROVE 11, or an onboarded product's APPROVE B)"
    sid = pathmap.HOTFIX_PREFIX + hid
    if any(f["id"] == sid for f in st.get("features") or []):
        return "hotfix id %s was already used (ledger seq %s); every hotfix needs its own id" % (
            hid, next(f["seq"] for f in st["features"] if f["id"] == sid))
    return None


def _feature_precheck(fid, st):
    if not pathmap.FEATURE_ID.match(fid) or ".." in fid:
        return "%r is not a usable feature id (letters, digits, '.', '_' and '-', starting with a letter or digit)" % fid
    if pathmap.is_hotfix(fid):  # 0.9.11: HF-<id> is a hotfix's scope
        return "a feature id may not start with %s, which names a hotfix's scope" % pathmap.HOTFIX_PREFIX
    ok, want = baseline_approved(st)
    if not ok:
        return ("the product has no approved baseline yet: a feature cycle starts once the product's phase %s is "
                "approved (%s)" % (want, "onboarding: APPROVE B" if want == "B" else "released at phase 11"))
    if st.get("feature") and pathmap.is_hotfix(st["feature"]):  # 0.9.11
        return ("hotfix %s is active (its current phase is %s; its follow-up, phase %s, ends it). One scope at a time: "
                "finish it before starting %s" % (pathmap.hotfix_id(st["feature"]), st["current_phase"], pathmap.RETRO,
                                                    fid))
    if not st.get("feature") and st.get("_follow_ups"):  # 0.9.12
        return ("hotfix %s awaits its follow-up (HF8): a new FEATURE waits until it is approved (APPROVE %s %s <code>)"
                % (", ".join(pathmap.hotfix_id(x) for x in st["_follow_ups"]), pathmap.RETRO, st["_follow_ups"][0]))
    if st.get("feature"):
        if st["current_phase"] == pathmap.RETRO:
            return ("phase %s (Retro) of feature %s is pending: its release is done, but a new FEATURE waits until the "
                    "previous cycle's retro is approved (APPROVE %s)" % (pathmap.RETRO, st["feature"], pathmap.RETRO))
        return ("feature %s is active (its current phase is %s). One feature at a time: finish it (approving its "
                "phase 11 merges it) before starting %s" % (st["feature"], st["current_phase"], fid))
    pending = retro_pending(st)
    if pending:
        return pending
    if any(f["id"] == fid for f in st.get("features") or []):
        return "feature id %s was already used (ledger seq %s); every feature needs its own id" % (
            fid, next(f["seq"] for f in st["features"] if f["id"] == fid))
    return None


def _collapse_gate(root, st, label):
    """(payload extras, reason). Increment 6 (item C): a phase the declared size profile
    collapses is skipped only through a RECORDED ruling: the size (S) is read from the
    approved BRD (the feature's own BRD in a feature cycle) and must agree with
    .sdlc/product.yaml's size when that is set; profiles.yaml names the reason and the
    checks that will not run, and the ledger line carries both."""
    from .v1 import hlib
    brd = None
    if st.get("feature"):
        from . import feature
        brd = feature.feature_doc(root, st["feature"], "0")
        if not brd:
            return None, "the feature has no BRD additions (%s/00-*.md) declaring its size" % feature.folder(st["feature"])
        brd = os.path.join(root, brd)
    ruled = _ruling_collapse(root, st, label)
    if ruled:
        return ruled, None
    stt, val = hlib.collapsed_phases(root, brd, (st.get("_size_override") or {}).get(st.get("feature") or ""))
    if stt != "ok":
        return None, "whether phase %s may collapse is unknown: %s" % (label, val)
    if label not in val:
        return None, ("the size profile does not collapse phase %s (it collapses %s); do the phase, or PROCEED-PAST it "
                      "with a reason" % (label, ", ".join(sorted(val)) or "nothing at this size"))
    size = str(state.load_product(root).get("size") or "")
    # 0.9.11: XS exists only in a feature cycle (and a reclassified feature is S), so product.yaml's size, the
    # product's, is compared only for a size a product can have
    xs_feature = bool(st.get("feature")) and (val[label]["size"] == "XS" or (st.get("_size_override") or {}).get(
        st["feature"]))
    if not xs_feature and size and size not in ("null", "None") and size.upper() != val[label]["size"]:
        return None, ("the BRD declares size %s but .sdlc/product.yaml says %s; they must agree before anything is "
                      "collapsed" % (val[label]["size"], size))
    return {"size": val[label]["size"], "reason": val[label]["reason"],
            "checks_not_run": val[label]["checks_not_run"]}, None


def _ruling_collapse(root, st, label):
    """0.7.1 (task-tracker MF-3): a phase the Target Platform Ruling's profile retires (left out of
    `active_phases` AND declared not_applicable with a reason: 11b under WEB) collapses at any size.
    The reason and the checks that will not run come from the profile's `not_applicable`
    entries for that phase. None when the ruling does not retire the phase (or is undeclared)."""
    from . import contract
    _size, ruling = contract.size_and_ruling(root, st)
    if not ruling:
        return None
    prof = (contract._yaml(os.path.join(contract.GATE_DIR, "config", "profiles.yaml")).get("profiles") or {}).get(
        ruling) or {}
    if not contract.ruling_retires(prof, label):
        return None
    nas = [na for na in prof.get("not_applicable") or [] if str(na.get("phase")) == label]
    reason = " ".join(" ".join(str(na.get("reason") or "").split()) for na in nas).strip()
    return {"size": None, "ruling": ruling, "reason": reason,
            "checks_not_run": [str(na["validator"]) for na in nas if na.get("validator")]}


# ---------------------------------------------------------------- WAIVE

def _finding_severities(root):
    """{finding-id: severity|None} from sdlc/09-security-report.md (v1
    gate._finding_severities), or None when the report cannot be read."""
    try:
        with open(os.path.join(root, "sdlc", "09-security-report.md"), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    out = {}
    for m in re.finditer(r"^\|\s*((?:SF|SEC)-\d+)\s*\|([^|]*)\|", text, re.M):
        out[m.group(1).upper()] = m.group(2).strip().lower() or None
    for m in re.finditer(r"^#{2,4}\s+((?:SF|SEC)-\d+)\b", text, re.M):
        out.setdefault(m.group(1).upper(), None)
    return out


VERIFIER_FINDING = re.compile(r"^(?P<role>[a-z][a-z0-9-]*)\.(?P<fid>[A-Za-z0-9_.-]{1,64})$")


def _verifier_finding(root, wid, extra=None):
    """Increment 5: a verifier finding id is `<role>.<finding id>` (code-reviewer.S2,
    live-verifier.F1), and Claude Security's are SF-n from the gate's register.
    Returns None when wid is neither; else (severity or None, where/why). The severity
    is the one in the gate-checked evidence at HEAD, never one the report claims."""
    from . import secscan, verify
    m = VERIFIER_FINDING.match(wid)
    if m and m.group("role") in verify.roles() and verify.roles()[m.group("role")].get("critic"):
        return _critic_finding(root, m.group("role"), m.group("fid"), extra)
    if m and m.group("role") in verify.roles() and verify.roles()[m.group("role")].get("audit"):
        # 0.9.14 (Amendment 4 section 12): SV18's records are waived as sa-verifier.SA-<n>
        if verify.roles()[m.group("role")]["audit"] != "verifier":
            return None, "SV18's records are waived through its verifier: %s.SA-<n>" % verify.audit_name("verifier")
        st, problems = state.current_state(root)
        if problems:
            return None, "gate state failed its integrity check"
        return verify.audit_record(root, st, m.group("fid"))
    if m and m.group("role") in verify.roles():
        role = verify.roles()[m.group("role")]
        ef = verify.evidence_file(root, str(role["phase"]), m.group("role"))
        try:
            with open(ef) as f:
                ev = json.load(f)
        except (OSError, ValueError):
            return None, "%s has no evidence at %s" % (m.group("role"), os.path.relpath(ef, root))
        for fd in ev.get("findings") or []:
            if isinstance(fd, dict) and str(fd.get("id")) == m.group("fid"):
                sev = str(fd.get("severity") or "")
                return (sev if sev in verify.SEVERITIES else "unknown"), "phase %s evidence of %s" % (
                    role["phase"], m.group("role"))
        return None, "%s's evidence has no finding %s" % (m.group("role"), m.group("fid"))
    if re.match(r"^SF-\d+$", wid, re.I):
        try:
            with open(secscan.result_file(root)) as f:
                res = json.load(f)
        except (OSError, ValueError):
            return None  # no Claude Security result: the phase-9 report's table decides (v1)
        for fd in res.get("findings") or []:
            if str(fd.get("id")).upper() == wid.upper():
                where = "Claude Security, commit %s" % str(res.get("head"))[:12]
                tri = {}
                if not fd.get("confirmed"):
                    with contextlib.suppress(Exception):
                        st, problems = state.current_state(root)
                        tri = {} if problems else verify.triage_of(root, st)
                stt, sev = secscan.judge(fd, tri.get(wid.upper()))
                if stt != "confirmed":
                    # Increment 6 (ruling 1): an unconfirmed (or triager-rejected) finding is waivable
                    # with a reason; only a CONFIRMED critical/high/unknown one is not.
                    return stt, where
                return sev, where + ("" if fd.get("confirmed") else ", confirmed by moadix:sf-triager")
        return None
    return None


def _critic_finding(root, role, fid, extra=None):
    """0.7.0: a gap-critic waiver binds ONE finding, `gap-critic.<GC id>` (the stable id the gate
    gave it, shown in REVIEW and the brief). It may waive a MAJOR in the current phase's current
    evidence; a BLOCKER is never waivable and a CARRY is not waived (it carries, or the operator
    UNCARRYs it). The finding's fingerprint (topic, path, section, sha256 of the cited text) goes
    in the ledger line through `extra`, so the waiver lapses when that text changes. A topic id
    (`gap-critic.B9`, the pre-0.7.0 form) is refused for new waivers. Returns (severity or None, where)."""
    from . import critic, verify
    st, problems = state.current_state(root)
    if problems:
        return None, "gate state failed its integrity check"
    label = st["current_phase"]
    if not critic.GC_ID.match(fid):
        return None, ("since 0.7.0 a gap-critic waiver binds one finding: name it by its id, gap-critic.GC-<phase>-<n> "
                      "(REVIEW %s lists them), not by topic" % label)
    ev, run, _sch = verify.current_critic(root, st, label)
    if not ev:
        return None, "%s has no current evidence for phase %s (launch it again)" % (role, label)
    inv = {g: c for c, g in (run or {}).get("map", {}).items()}
    cid = inv.get(fid)
    fd = next((x for x in ev.get("findings") or [] if isinstance(x, dict) and str(x.get("id")) == cid), None)
    where = "phase %s evidence of %s" % (label, role)
    if fd is None:
        return None, "%s's current evidence has no finding %s" % (role, fid)
    sev = str(fd.get("severity"))
    if sev == "BLOCKER":
        return "blocker", where
    if sev == "CARRY" and fid not in (st.get("_uncarried") or []):
        return None, ("%s is a CARRY, which is not waived: it carries to phase %s, or the operator pulls it back with "
                      "UNCARRY %s <code>" % (fid, fd.get("to"), fid))
    fp = (run.get("prints") or {}).get(fid) or {}
    if extra is not None:
        extra.setdefault("fingerprints", {})["%s.%s" % (role, fid)] = {
            "gc": fid, "topic": str(fd.get("topic")), "path": fp.get("path"), "section": fp.get("section"),
            "text": fp.get("text"), "text_sha": fp.get("text_sha"), "commit": run.get("commit"), "phase": label}
    return ("major" if sev in ("MAJOR", "CARRY") else "minor"), where


def _uncarry_precheck(fid, st):
    return None  # judged with the evidence in _uncarry_gate


def _uncarry_gate(root, st, fid):
    """Ruling Q2: the operator pulls a carry back to the current phase. A GC id: a CARRY finding of
    the current phase's current evidence then counts as a MAJOR. A CARRY id: an open carry in the
    register is readdressed to the current phase, whose COVERAGE.md must then settle it. Reason or None."""
    from . import critic, verify
    label = st["current_phase"]
    if critic.GC_ID.match(fid):
        if fid in (st.get("_uncarried") or []):
            return "%s was already uncarried" % fid
        ev, run, _sch = verify.current_critic(root, st, label)
        if not ev:
            return "the gap critic has no current evidence for phase %s" % label
        cid = {g: c for c, g in (run or {}).get("map", {}).items()}.get(fid)
        fd = next((x for x in ev.get("findings") or [] if isinstance(x, dict) and str(x.get("id")) == cid), None)
        if not fd or fd.get("severity") != "CARRY":
            return "%s is not a CARRY finding in phase %s's current evidence" % (fid, label)
        return None
    c = critic.carries(st).get(fid)
    if not c or c.get("status") != "open":
        return "%s is not an open carried item" % fid
    if str(c.get("to")) == str(label) and c.get("scope") == (st.get("feature") or "product"):
        return "%s is already addressed to the current phase %s" % (fid, label)
    return None


def _carry_waive(root, cid, extra):
    """Ruling Q5: an open carry whose target phase is already closed (approved, proceeded past or
    collapsed) may be closed with WAIVE and a reason, one item at a time; the ledger line carries the
    carry's text. A security, privacy or tenant-isolation carry cannot be waived. Reason or None."""
    from . import critic, verify
    st, problems = state.current_state(root)
    if problems:
        return "gate state failed its integrity check"
    c = critic.carries(st).get(cid)
    if c is None or c.get("status") != "open":
        return "%s is not an open carried item" % cid
    if cid not in {x for x, _c in critic.overdue_carries(st, verify.active_waivers(st))}:
        return ("%s is addressed to phase %s, which is still to come or still open: settle it there. A WAIVE closes "
                "only a carry whose target phase was closed without settling it" % (cid, c.get("to")))
    if c.get("class") in critic.rules()["protected"]:
        return "%s is a %s carry and CANNOT be waived; settle it (REOPEN its target phase)" % (cid, c.get("class"))
    extra.setdefault("carries_waived", {})[cid] = {k: c.get(k) for k in (
        "from", "to", "rule", "class", "topic", "quote", "citation", "fix", "commit", "gc")}
    return None


def _fix_all(root):
    from . import policy
    return policy.current(root)["fix_all"]


def _waiver_policy():
    from .v1 import hlib
    out = {"require_expiry": True, "max_expiry_days": 180, "unwaivable_severities": ["high", "critical"]}
    try:
        cfg = hlib.load_yaml(os.path.join(os.path.dirname(os.path.realpath(__file__)), "config", "waivers.yaml"))
    except Exception:
        cfg = {}
    for k, v in out.items():
        if isinstance((cfg or {}).get(k), type(v)):
            out[k] = cfg[k]
    out["unwaivable_severities"] = [str(x).lower() for x in out["unwaivable_severities"]]
    return out


def _waive_gate(root, g, extra=None):
    pol = _waiver_policy()
    try:
        exp = datetime.date(*(int(x) for x in g["expiry"].split("-")))
    except ValueError:
        return "expiry %s is not a real date" % g["expiry"]
    days = (exp - clock.today()).days
    if days < 0:
        return "expiry %s is already in the past; that waiver would grant nothing" % g["expiry"]
    if days > pol["max_expiry_days"]:
        return "expiry %s is %d days out, beyond the %d-day maximum (gate/config/waivers.yaml)" % (
            g["expiry"], days, pol["max_expiry_days"])
    from . import critic
    if critic.CARRY_ID.match(g["id"]):
        if _fix_all(root):
            return ("%s is a carry, which counts as a MAJOR, and the fix-all policy is on: settle it in its phase "
                    "(REOPEN it), never waive it" % g["id"])
        return _carry_waive(root, g["id"], extra if extra is not None else {})
    vf = _verifier_finding(root, g["id"], extra)
    if vf is not None:
        sev, where = vf
        if sev is None:
            return "%s names a verifier finding, but %s; refusing rather than granting blind" % (g["id"], where)
        if sev in ("unconfirmed", "rejected"):
            return None  # ruling 1: waivable with the reason the command carries
        if sev == "blocker":
            return ("%s names an open BLOCKER of the gap critic (%s); a BLOCKER cannot be waived. Fix the document "
                    "and run the critic again" % (g["id"], where))
        if sev == "major" and _fix_all(root):
            return ("%s is a MAJOR, and the fix-all policy is on (.sdlc/config/policies.yaml): a MAJOR is fixed, never "
                    "waived. If it cannot be fixed, it goes to the decision inbox and the phase stays open" % g["id"])
        if sev in ("major", "minor"):
            return None  # Amendment 3: a MAJOR needs a WAIVE with a reason, which the command carries
        if sev in pol["unwaivable_severities"] or sev == "unknown":
            return ("%s is a confirmed %s-severity finding (%s) and CANNOT be waived. Fix it and verify again" % (
                g["id"], sev, where))
        return None
    key = g["id"].split(":", 1)[0].strip().upper()
    sevs = _finding_severities(root)
    if FINDING_ID.match(key):
        if sevs is None:
            return ("%s names a security finding, but sdlc/09-security-report.md cannot be read, so whether it is "
                    "high severity is UNKNOWN; refusing rather than granting blind" % g["id"])
        if key in sevs and sevs[key] is None:
            return ("%s is a finding in the phase-9 report and its severity cannot be read (add a row "
                    "'| %s | <severity> | ... |'); refusing rather than granting blind" % (g["id"], key))
    sev = (sevs or {}).get(key)
    if sev and (sev in pol["unwaivable_severities"] or sev == "unknown"):
        return ("%s is a %s-severity finding and CANNOT be waived. Fix it, or downgrade it with evidence in the "
                "phase-9 report" % (g["id"], sev))
    return None


RESIDUALS_SEEN = os.path.join("cache", "release-residuals-seen.json")


def _residual_key(a):
    r = a.get("residual") or {}
    return "%s@%s" % (r.get("finding"), a.get("ts"))


def _residuals_text(res):
    return "; ".join("%s (%s, %s, phase %s, expires %s): %s" % (
        a["residual"].get("finding"), a["residual"].get("severity"), a["residual"].get("class"), a.get("phase"),
        a["residual"].get("expiry"), str(a["residual"].get("what") or "")[:200]) for a in res)


def _residuals_review(root, st):
    """0.10 (item 4): REVIEW 11 lists the security, privacy and tenant-isolation residuals the risk appetite
    accepted, and notes that the operator has seen them (APPROVE 11 requires it)."""
    from . import appetite
    res = appetite.security_residuals(st)
    if not res:
        return ""
    with contextlib.suppress(OSError):
        p = os.path.join(root, state.SDLC, RESIDUALS_SEEN)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".tmp", "w") as f:
            json.dump({"seen": [_residual_key(a) for a in res], "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                      time.gmtime())}, f)
        os.replace(p + ".tmp", p)
    return ("; security residuals accepted under the risk appetite (APPROVE 11 records them; D-n revoke undoes one): "
            "%s" % _residuals_text(res))


def _residuals_gate(root, st, payload):
    """Refusal or None: APPROVE 11 only after REVIEW 11 has shown every accepted security residual."""
    from . import appetite
    res = appetite.security_residuals(st)
    if not res:
        return None
    try:
        with open(os.path.join(root, state.SDLC, RESIDUALS_SEEN)) as f:
            seen = set(json.load(f).get("seen") or [])
    except (OSError, ValueError):
        seen = set()
    unseen = [a for a in res if _residual_key(a) not in seen]
    if unseen:
        return ("the risk appetite accepted security residual(s) you have not been shown: %s. Send REVIEW 11 to see "
                "them (and revoke any with DECIDE), then APPROVE 11" % _residuals_text(unseen))
    payload["security_residuals"] = [dict(a["residual"], phase=a.get("phase")) for a in res]
    return None


def _renew_gate(root, st, w, pol):
    """0.10 (item 7): refusal or None for renewing waiver `w` for 30 days. The finding was judged when a code first
    waived it; what can have changed is the policy and the expiry rules. A gap-critic finding of a closed phase has no
    current evidence, so its severity comes from the critic registry: a BLOCKER is never renewed, nor a MAJOR under
    fix-all, nor (under fix-all) a finding the registry no longer holds. Every other id takes WAIVE's own checks."""
    from . import critic
    m = VERIFIER_FINDING.match(w["id"])
    if m and m.group("role") == "gap-critic" and critic.GC_ID.match(m.group("fid")):
        gid = m.group("fid")
        label = gid.split("-")[1]
        try:
            sev = str(((critic.load(root, st, label).get("findings") or {}).get(gid) or {}).get("severity") or "")
        except Exception:  # noqa: BLE001 - an unreadable registry is unknown, handled below
            sev = ""
        if sev == "BLOCKER":
            return "%s is a BLOCKER, which is never waived" % w["id"]
        if pol["fix_all"] and sev in ("MAJOR", "CARRY", ""):
            return ("%s %s, and the fix-all policy is on: it is fixed, never waived" % (
                w["id"], "is a MAJOR" if sev else "is no longer in the critic's register (its severity is unknown)"))
        return None
    return _waive_gate(root, w, {})


# ---------------------------------------------------------------- 0.7.3: waiver defaults and proposals (item 5)
WAIVE_DEFAULT_OWNER = "operator"
WAIVE_DEFAULT_DAYS = 30
PROPOSED_WAIVERS = ".sdlc-proposals/waivers.yaml"
SCOPE_CHARS = re.compile(r"[^A-Za-z0-9_./:*@-]")
# 0.9.5 (MF-32, MF-33): the rule of each field of a proposed waiver, named in every error and in the agent's guide
WAIVER_FIELDS = {
    "id": "letters, digits and `_.-`, at most 64: a verifier finding <role>.<id>, gap-critic.GC-..., SF-n, SEC-n or "
          "CARRY-...",
    "reason": "is required: printable ASCII without double quotes or backslashes, at most 300 characters",
    "owner": "optional; letters, digits and `_.@-` only ([A-Za-z0-9_.@-]{1,64}), no spaces",
    "expiry": "optional; a real date, YYYY-MM-DD",
    "scope": "optional; a repo-relative path, letters, digits and `_./:*@-` only",
}


def _iso_date(s):
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return False
    try:
        datetime.date.fromisoformat(s)
    except ValueError:
        return False
    return True


def finding_doc(root, st, wid):
    """The repository document a finding cites, as a waiver's default scope; `phase-<label>` when unknown."""
    from . import critic, secscan, verify
    label = (st or {}).get("current_phase") or "?"
    path = None
    m = VERIFIER_FINDING.match(wid)
    if m and m.group("role") in verify.roles() and verify.roles()[m.group("role")].get("critic"):
        _r, reg = critic.latest_run(root, st, label)
        path = (reg["findings"].get(m.group("fid")) or {}).get("path")
    elif m and m.group("role") in verify.roles():
        role = verify.roles()[m.group("role")]
        try:
            with open(verify.evidence_file(root, str(role["phase"]), m.group("role"))) as f:
                ev = json.load(f)
            fd = next((x for x in ev.get("findings") or [] if isinstance(x, dict) and str(x.get("id")) == m.group("fid")),
                      {})
            cit = (fd.get("citations") or [fd.get("citation")])[0]
            path = str(cit).split(":", 1)[0] if cit else None
        except (OSError, ValueError):
            path = None
    elif critic.CARRY_ID.match(wid):
        path = str((critic.carries(st).get(wid) or {}).get("citation") or "").split(":", 1)[0] or None
    elif re.match(r"^SF-\d+$", wid, re.I):
        try:
            with open(secscan.result_file(root)) as f:
                res = json.load(f)
            fd = next((x for x in res.get("findings") or [] if str(x.get("id")).upper() == wid.upper()), {})
            path = fd.get("path") or fd.get("file")
        except (OSError, ValueError):
            path = None
    out = SCOPE_CHARS.sub("-", str(path))[:128] if path else "phase-%s" % label
    return out or "phase-%s" % label


def waiver_defaults(root, st, g):
    """Fill a WAIVE's omitted owner and expiry (0.7.3). The scope is per finding: {id: scope}."""
    g = dict(g)
    g["owner"] = g.get("owner") or WAIVE_DEFAULT_OWNER
    g["expiry"] = g.get("expiry") or (clock.today() + datetime.timedelta(days=WAIVE_DEFAULT_DAYS)).isoformat()
    scopes = {i: (g.get("scope") or finding_doc(root, st, i)) for i in waive_ids(g["id"])}
    g["scope"] = g.get("scope") or (list(scopes.values())[0] if len(set(scopes.values())) == 1 else "per-finding")
    return g, scopes


def known_finding(root, wid):
    """True when `wid` names a finding the gate can judge (a verifier's, Claude Security's, the phase-9 report's or
    a carry); a WITH-WAIVERS proposal naming anything else is an unknown id."""
    from . import critic
    if critic.CARRY_ID.match(wid) or VERIFIER_FINDING.match(wid):
        return True
    key = wid.split(":", 1)[0].strip().upper()
    if not FINDING_ID.match(key):
        return False
    vf = _verifier_finding(root, key)  # SF-n in Claude Security's result
    return bool(vf and vf[0] is not None) or key in (_finding_severities(root) or {})


def proposed_waivers(root, st):
    """(items, sha256 of the file, problems). Each item: {id, reason, owner, scope, expiry}; the file is
    .sdlc-proposals/waivers.yaml, written by the agent:

        waivers:
          - id: gap-critic.GC-1-4
            reason: the operator accepts this for the first release
            owner: operator        # optional
            expiry: 2026-12-31     # optional
            scope: sdlc/01-research.md   # optional

    Nothing is judged here except the shape; the gate judges each id with _waive_gate."""
    import hashlib
    from .v1 import hlib
    p = os.path.join(root, PROPOSED_WAIVERS)
    if not os.path.isfile(p) or os.path.islink(p):
        return [], None, ["there is no %s (the agent proposes waivers there)" % PROPOSED_WAIVERS]
    with open(p, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        doc = hlib.load_yaml(p) or {}
    except Exception as e:
        return [], digest, ["%s is not readable YAML (%s)" % (PROPOSED_WAIVERS, e)]
    items, probs = [], []
    rows = doc.get("waivers") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows:
        return [], digest, ["%s lists no `waivers:`" % PROPOSED_WAIVERS]
    text = re.compile(r"^" + TEXT + r"$")
    for n, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            probs.append("entry %d is not a mapping" % n)
            continue
        wid, reason = str(r.get("id") or "").strip(), str(r.get("reason") or "").strip()
        if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", wid):
            probs.append("entry %d: id %r is not a finding id (%s)" % (n, wid, WAIVER_FIELDS["id"]))
            continue
        owner = str(r.get("owner") or WAIVE_DEFAULT_OWNER)
        expiry = str(r.get("expiry") or (clock.today() + datetime.timedelta(days=WAIVE_DEFAULT_DAYS)).isoformat())
        scope = str(r.get("scope") or finding_doc(root, st, wid))
        # 0.9.5 (task-tracker MF-32, MF-33): each field is named with its rule, all of them at once
        bad = []
        if not reason or not text.match(reason):
            bad.append("reason %s" % WAIVER_FIELDS["reason"])
        if not re.match(r"^[A-Za-z0-9_.@-]{1,64}$", owner):
            bad.append("owner %r: %s" % (owner, WAIVER_FIELDS["owner"]))
        if not _iso_date(expiry):
            bad.append("expiry %r: %s" % (expiry, WAIVER_FIELDS["expiry"]))
        if SCOPE_CHARS.search(scope) or not scope:
            bad.append("scope %r: %s" % (scope, WAIVER_FIELDS["scope"]))
        if bad:
            probs.extend("%s: %s" % (wid, b) for b in bad)
            continue
        items.append({"id": wid, "reason": reason, "owner": owner, "scope": scope[:128], "expiry": expiry})
    ids = [i["id"] for i in items]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        probs.append("%s proposed more than once" % ", ".join(dup))
    return items, digest, probs


def judge_proposals(root, st, items, extra):
    """[(id, refusal or None)] for each proposed waiver, judged exactly as WAIVE judges it, plus: an unknown id
    is refused, and so is an id already waived."""
    out = []
    for it in items:
        if not known_finding(root, it["id"]):
            out.append((it["id"], "%s is not a finding id the gate knows (a verifier finding <role>.<id>, "
                                  "gap-critic.GC-..., SF-n, SEC-n or CARRY-...)" % it["id"]))
        elif any(w["id"] == it["id"] for w in st["waivers"]):
            out.append((it["id"], "waiver %s already exists" % it["id"]))
        else:
            out.append((it["id"], _waive_gate(root, it, extra)))
    return out


def _with_waivers_gate(root, st, label, data, items, extra):
    """(ok, reason). APPROVE WITH-WAIVERS on a result that did not pass: every failing validator must be one that
    judges verifier evidence (check-verifiers-*), and with the proposed waivers in force that evidence must pass."""
    from . import verify
    if data is None:
        return False, "there is no fresh validator result"
    failing = [r["validator"] for r in data["results"] if r["result"] not in ("pass", "n/a-by-profile")]
    other = [v for v in failing if not v.startswith("check-verifiers-") and
             v not in (data.get("unfixed_only") or [])]  # 0.8.2: accepted by this APPROVE
    if other:
        return False, ("validator(s) %s failed, and a waiver covers a finding, not a failing check: fix them first"
                       % ", ".join(other))
    st2 = dict(st)
    st2["waivers"] = list(st["waivers"]) + [dict(it, seq=None, at=None, feature=st.get("feature")) for it in items]
    wp = dict(st.get("_waiver_payload") or {})
    for it in items:
        wp[it["id"]] = {"fingerprints": {k: v for k, v in (extra.get("fingerprints") or {}).items() if k == it["id"]},
                        "phase_at": label, "source_commit": _git_head(root)}
    st2["_waiver_payload"] = wp
    still = [(name, probs) for name, status, probs, _i in verify.check_phase(root, st2, label) if status != "ok"]
    if still:
        return False, "with the proposed waivers the verifier evidence still fails: %s" % "; ".join(
            "%s: %s" % (n, "; ".join(p[:3])) for n, p in still)
    return True, None


def proposals_text(root, st):
    """REVIEW's lines for the proposed waivers, each judged now, or ""."""
    items, digest, probs = proposed_waivers(root, st)
    if digest is None:
        return ""
    judged = judge_proposals(root, st, items, {})
    rows = ["%s (%s; owner %s, scope %s, expiry %s)%s" % (it["id"], it["reason"], it["owner"], it["scope"],
                                                        it["expiry"], " REFUSED: %s" % why if why else "")
            for it, (_i, why) in zip(items, judged)]
    ok = not probs and not any(w for _i, w in judged)
    return " Proposed waivers (%s, sha256 %s): %s%s. %s" % (
        PROPOSED_WAIVERS, digest[:12], " | ".join(rows) or "none", "; problems: %s" % "; ".join(probs) if probs else "",
        "APPROVE %s WITH-WAIVERS <code> records exactly these with the approval." % st["current_phase"] if ok else
        "APPROVE %s WITH-WAIVERS would be refused until every proposal is valid." % st["current_phase"])


# ---------------------------------------------------------------- PARK

def _trusted_dirs():
    from .v1 import hlib
    p = os.path.join(os.path.dirname(os.path.realpath(__file__)), "config", "trusted-bin.yaml")
    try:
        return [str(d) for d in (hlib.load_yaml(p) or {}).get("dirs") or []]
    except Exception:
        return []


def _park_spec(root):
    """(spec, reason). spec = {"stop": argv, "counts": {name: argv}} with argv[0] resolved."""
    from .v1 import hlib
    try:
        doc = hlib.load_yaml(state.paths(root)["product"]) or {}
    except Exception as e:
        return None, ".sdlc/product.yaml could not be parsed (%s)" % e
    park = doc.get("park")
    dirs = _trusted_dirs()
    if park is None:  # 0.9.8 (GF-1): PARK needs no setup
        return _park_default(root, dirs)
    if not isinstance(park, dict):
        return None, ".sdlc/product.yaml's `park:` is not a mapping (a stop command and counts)"

    def resolve(argv, what):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, (str, int)) for a in argv):
            return None, "%s must be a non-empty argv list" % what
        argv = [str(a) for a in argv]
        if argv[0] not in PARK_VERBS:
            return None, ("%s starts with %r; PARK runs outside the sandbox with the operator's authority, so it "
                          "only runs %s (resolved from the gate's trusted directories)" % (
                              what, argv[0], " or ".join(PARK_VERBS)))
        for d in dirs:
            exe = os.path.join(d, argv[0])
            if os.access(exe, os.X_OK):
                return [exe] + argv[1:], None
        return None, "%s is not installed in any trusted directory (%s)" % (argv[0], ", ".join(dirs) or "none")

    stop, why = resolve(park.get("stop"), "park.stop")
    if why:
        return None, why
    counts = {}
    for name, argv in (park.get("counts") or {}).items():
        if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", str(name)):
            return None, "park.counts name %r is not a plain identifier" % name
        counts[str(name)], why = resolve(argv, "park.counts.%s" % name)
        if why:
            return None, why
    if not counts:
        return None, "park.counts is empty; PARK records the counts it measures, so declare at least one"
    return {"stop": stop, "counts": counts}, None


def _run(argv, root, timeout):
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + ":".join(_trusted_dirs()), "HOME": os.environ.get("HOME", "")}
    try:
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ds" % timeout
    except OSError as e:
        return 127, "", str(e)


PARK_COMPOSE = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")


def _park_default(root, dirs):
    """0.9.8 (GF-1): the spec when product.yaml has no `park:` section. The stack is the root compose file (the one
    the operator runs), else product-tools.yaml's live.compose; it is stopped with `docker compose -f <file> stop`,
    and the count is its running containers before and after (`docker compose -f <file> ps -q`, one line each).
    With no compose file either, PARK records the line and the tag with empty counts and says nothing was stopped."""
    from .v1 import hlib
    files = [f for f in PARK_COMPOSE if os.path.isfile(os.path.join(root, f))]
    if not files:
        try:
            pt = hlib.load_yaml(os.path.join(state.paths(root)["dir"], "config", "product-tools.yaml")) or {}
        except Exception:
            pt = {}
        rel = str(((pt.get("live") or {}) if isinstance(pt, dict) else {}).get("compose") or "")
        if rel and not rel.startswith("/") and ".." not in rel.split("/") and os.path.isfile(os.path.join(root, rel)):
            files = [rel]
    if not files:
        return {"stop": None, "counts": {}, "default": "no compose file and no `park:` section, so nothing was "
                                                       "stopped"}, None
    exe = next((os.path.join(d, "docker") for d in dirs if os.access(os.path.join(d, "docker"), os.X_OK)), None)
    if not exe:
        return None, "docker is not installed in any trusted directory (%s)" % (", ".join(dirs) or "none")
    f = os.path.join(root, files[0])
    base = [exe, "compose", "-f", f]
    try:  # the file's own project name, as Compose reads it (else Compose names the project after the directory)
        name = str((hlib.load_yaml(f) or {}).get("name") or "")
    except Exception:
        name = ""
    if re.match(r"^[a-z0-9][a-z0-9_-]{0,62}$", name):
        base += ["-p", name]
    ps = base + ["ps", "-q"]
    return {"stop": base + ["stop"], "counts": {"running_after": ps}, "before": {"running_before": ps},
            "lines": True, "default": "the stack of %s (no `park:` section)" % files[0]}, None


def _park_execute(root, spec):
    """Stop the stack, then measure. (counts, error). 0.9.8 (GF-1): a default spec also counts before the stop, counts
    output lines, and may have no stop at all."""
    counts = {}
    for name, argv in (spec.get("before") or {}).items():
        rc, out, err = _run(argv, root, PARK_COUNT_TIMEOUT)
        if rc != 0:
            return None, "measuring %s failed (exit %d%s)" % (name, rc, (": " + err.strip()[:120]) if err.strip() else "")
        counts[name] = len([ln for ln in out.splitlines() if ln.strip()])
    if spec.get("stop"):
        rc, out, err = _run(spec["stop"], root, PARK_STOP_TIMEOUT)
        if rc != 0:
            return None, "the stop command failed (exit %d: %s)" % (rc, (err or out).strip()[:200])
    for name, argv in spec["counts"].items():
        rc, out, err = _run(argv, root, PARK_COUNT_TIMEOUT)
        if spec.get("lines") and rc == 0:
            counts[name] = len([ln for ln in out.splitlines() if ln.strip()])
            continue
        val = out.strip()
        if rc != 0 or not re.match(r"^-?\d+$", val):
            return None, "measuring %s failed (exit %d, output %r%s)" % (
                name, rc, val[:60], (": " + err.strip()[:120]) if err.strip() else "")
        counts[name] = int(val)
    return counts, None


# ---------------------------------------------------------------- INIT

def _init(message, g, cwd):
    pid, code = g["id"], g["code"]
    risk, rd = (g.get("risk") or "none").lower(), (g.get("rd") or "no").lower()
    if risk not in ("none", "low", "medium") or rd not in ("yes", "no"):
        _burn_all(message)
        return _ctx("INIT NOT recorded: risk= takes none, low or medium (none when left out), and real-data= takes yes "
                    "or no. Nothing changed; the code is spent. Send INIT %s <new code> risk=low, for example." % pid)
    if state.find_root(cwd):
        _burn_all(message)
        return _ctx("INIT NOT recorded: %s is already inside the MOADIX product at %s. Nothing changed; the code "
                    "is spent." % (cwd, state.find_root(cwd)))
    rc, top, _ = _git(cwd or ".", "rev-parse", "--show-toplevel")
    if rc != 0 or not top:
        _burn_all(message)
        return _ctx("INIT NOT recorded: %s is not inside a git repository; run `git init` there first. Nothing "
                    "changed; the code is spent." % cwd)
    root = os.path.realpath(top)
    mode, code_files = onboarding_mode(root)
    try:
        rc, out = state.run_checker(["anchor", "--product", pid])
    except (state.GateError, OSError, subprocess.SubprocessError) as e:
        _burn_all(message)
        return _ctx("INIT NOT recorded: the checker is unavailable (%s). Nothing changed." % e)
    if out != "OK 0 GENESIS":
        _burn_all(message)
        return _ctx("INIT NOT recorded: the product id %s already has a ledger on this Mac (%s); every product "
                    "needs its own id. Nothing changed; the code is spent." % (pid, out))
    created = not os.path.exists(state.paths(root)["dir"])
    try:
        state.init_product(root, pid)
    except (state.GateError, OSError) as e:
        _burn_all(message)
        return _ctx("INIT NOT recorded: %s. Nothing changed; the code is spent." % e)
    payload = {"product": pid, "source_commit": _git_head(root), "risk": risk, "real_data": rd == "yes",
               "rules": state.RULES}  # 0.10.1: the rules the product's lines replay under
    if mode == "onboarding":
        payload.update(mode="onboarding", code_files=code_files)
    rc, out = state.run_checker(["record", "--product", pid, "--action", "INIT %s" % pid, "--code", code,
                                 "--payload-b64", base64.b64encode(json.dumps(payload, sort_keys=True).encode()).decode()])
    if rc != 0:
        if created:
            shutil.rmtree(state.paths(root)["dir"], ignore_errors=True)
        _burn_all(message)
        return _ctx("INIT NOT recorded: %s. Nothing changed (.sdlc/ was not created)." % _refusal(out))
    _burn_all(message, keep=code)
    state.append_line(root, out)
    _after_record(root)
    st, _ = state.current_state(root)
    state.write_phase(root, st)
    with contextlib.suppress(OSError):
        validation.exclude_os_metadata(root)  # 0.6.4 (F-2): .DS_Store and kin never block a verifier
    from . import bmadcore
    bm = bmadcore.ensure(root) or ""
    if mode == "onboarding":
        return _ctx("INIT %s recorded (ledger seq 1): %s/.sdlc created. The repository already has code (%d tracked "
                    "file(s)), so the product starts in ONBOARDING mode at phase B (Baseline): document what exists, "
                    "citing the code (path:line), from the templates of /moadix:baseline. APPROVE B <code> approves the "
                    "baseline; from then on every change is a feature cycle (FEATURE <id> <code>). %s Tell the "
                    "operator it was recorded." % (pid, root, code_files, bm))
    return _ctx("INIT %s recorded (ledger seq 1): %s/.sdlc created; the current phase is %s. Risk appetite: %s%s. %s "
                "Tell the operator it was recorded." % (pid, root, st["current_phase"], risk,
                                                         "; the product holds real users' data" if rd == "yes" else "",
                                                         bm))


NOT_CODE = re.compile(r"^(?:README[^/]*|LICENSE[^/]*|CHANGELOG[^/]*|CLAUDE\.md|\.gitignore|\.gitattributes|"
                      r"docs/.*|sdlc/.*|\.sdlc-proposals/.*|\.github/[^/]*\.md)$", re.I)


def onboarding_mode(root):
    """('onboarding', n) when the repository already has code at HEAD (Amendment 2: INIT on
    a repo with code starts at phase B), else ('greenfield', n). Code = any tracked file
    other than documentation (README, LICENSE, docs/, sdlc/, ...)."""
    rc, out, _ = _git(root, "ls-files", "-z")
    files = [f for f in out.split("\0") if f] if rc == 0 else []
    code = [f for f in files if not NOT_CODE.match(f)]
    return ("onboarding" if code else "greenfield"), len(code)


# ---------------------------------------------------------------- handle

ONCE_FILE = "last-command.json"  # 0.9.17 (task-tracker MF-92): the last recorded operator message
ONCE_WINDOW = 600  # seconds in which a second check of the same message is the same command, not a new one
NOT_RECORDING = (None, "STATUS", "REVIEW", "MALFORMED", "INIT", "REOPEN-PREVIEW")


def _once_paths(root):
    d = os.path.join(root, state.SDLC, "cache")
    return os.path.join(d, ONCE_FILE), os.path.join(d, "operator-command.lock")


def _once_seen(root, digest, name):
    """The reply the gate gave when it recorded this exact message, or None. 0.9.17 (MF-92): Claude Code may run
    the prompt hook twice for one prompt; the second check must not refuse what the first recorded."""
    path, _lk = _once_paths(root)
    try:
        with open(path) as f:
            last = json.load(f)
        seq, out = int(last["seq"]), last["reply"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if last.get("sha256") != digest or last.get("name") != name or time.time() - float(last.get("at") or 0) > \
            ONCE_WINDOW:
        return None
    lines = state.read_ledger(root)
    if len(lines) < seq:
        return None
    try:
        action = json.loads(lines[seq - 1]["body"])["action"]
    except (ValueError, KeyError, TypeError):
        return None
    return out if str(action).split(" ", 1)[0] == name else None


def handle(hook_input):
    """Judge one operator message (handle_once), then count the typed command for STATUS's codes per phase
    (gate/metrics.py). A second check of a message already recorded is not counted again."""
    message = hook_input.get("prompt") or ""
    name, g = parse(message)
    from . import metrics
    mroot = None
    if name not in metrics.NOT_COUNTED:
        r = state.find_root(hook_input.get("cwd"))
        mroot = r if r and os.path.isdir(os.path.join(r, state.SDLC)) else None
    n0 = len(state.read_ledger(mroot)) if mroot else 0
    seen = []
    out = handle_once(hook_input, seen)
    if mroot and not seen:
        n1 = len(state.read_ledger(mroot))
        outcome = "recorded" if n1 > n0 else ("format" if name == "MALFORMED" else "refused")
        verb = g.get("verb") if name == "MALFORMED" and isinstance(g, dict) else name
        phase = g.get("phase") if isinstance(g, dict) and isinstance(g.get("phase"), str) else None
        if phase is None:
            try:
                phase = state.unverified_state(mroot).get("current_phase")
            except Exception:  # noqa: BLE001 - measurement never breaks a command
                phase = None
        metrics.note(mroot, message, verb, phase, outcome, CODE_TOKEN.search(message), seq=n1 if n1 > n0 else None)
    return out


def handle_once(hook_input, seen=None):
    """0.9.17 (task-tracker MF-92): one operator message is judged once. A command that records takes a per-product
    lock, so two checks of one prompt never run at once; the first records and remembers the message's sha256, the
    ledger seq and its reply; a second check of the same message within ONCE_WINDOW gets that reply again and
    changes nothing (no line, no refusal, no code spent). A message that was refused is not remembered: a second
    check judges it afresh, and is refused again."""
    message = hook_input.get("prompt") or ""
    name, _g = parse(message)
    root = state.find_root(hook_input.get("cwd")) if name not in NOT_RECORDING else None
    if not root or not os.path.isdir(os.path.join(root, state.SDLC)):
        return _handle(hook_input)
    import fcntl
    path, lock = _once_paths(root)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    digest = hashlib.sha256(message.strip().encode()).hexdigest()
    with open(lock, "a") as lk:
        fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
        try:
            again = _once_seen(root, digest, name)
            if again is not None:
                if seen is not None:
                    seen.append(True)
                return again
            n = len(state.read_ledger(root))
            out = _handle(hook_input)
            lines = state.read_ledger(root)
            if len(lines) > n:
                with contextlib.suppress(OSError, TypeError, ValueError):
                    with open(path + ".tmp", "w") as f:
                        json.dump({"sha256": digest, "name": name, "seq": len(lines), "at": time.time(),
                                   "reply": out}, f)
                    os.replace(path + ".tmp", path)
            return out
        finally:
            fcntl.flock(lk.fileno(), fcntl.LOCK_UN)


def _handle(hook_input):
    message = hook_input.get("prompt") or ""
    name, g = parse(message)
    cwd = hook_input.get("cwd")

    if name is None:
        _burn_all(message)
        return None
    from . import ccversion  # 0.9.13 (A4 section 9): only on a Claude Code version the full corpus passed on
    cc = ccversion.running() if ccversion.verified() is not None else (None, "no list")
    if name not in ("STATUS", "REVIEW", "MALFORMED", "REOPEN-PREVIEW"):
        why = ccversion.problem(cc)
        if why:
            _burn_all(message)
            return _ctx("%s NOT recorded: %s. Nothing changed; the code is spent. Relay this to the operator "
                        "verbatim." % (name, why))
    if name == "INIT":
        return _init(message, g, cwd)
    if name == "MALFORMED":
        _burn_all(message)
        if g.get("line") and not state.find_root(cwd):
            return None  # outside a MOADIX product the gate stays passive about chat that mentions a command
        spent = ("the code in it is now spent" if CODE_TOKEN.search(message) else "no code was spent")
        if g.get("placeholder"):
            return _ctx("%s NOT recorded: `%s` is a placeholder, not a code, so nothing was recorded and %s. Tell the "
                        "operator to send the command alone, with the 6-digit code from the authenticator in place of "
                        "`%s`: `%s`. Relay this to the operator verbatim." % (
                            g["verb"], g["placeholder"], spent, g["placeholder"],
                            g["cmd"].replace(g["placeholder"], "<your 6-digit code>")))
        if g.get("digits"):
            return _ctx("%s NOT recorded: the code has %d digits; an authenticator code has 6. Nothing was recorded and "
                        "%s. Tell the operator to send the command alone with the current 6-digit code, as: %s. Relay "
                        "this to the operator verbatim." % (g["verb"], g["digits"], spent,
                                                             USAGE.get(g["verb"], g["verb"])))
        if g.get("line"):  # 0.9.15 (GF-7): the command was sent with other text in the same message
            ans = ""
            if g["verb"] == "DECIDE":
                ans = (" The D-n lines read: %s; resend them unchanged under a new code." % (
                    "; ".join("%s %s" % tuple(a) for a in g["answers"]) or "none"))
            return _ctx("%s NOT recorded: the message held other text besides the command (%d other line(s)), so it "
                        "was not taken as a command. Nothing was recorded, and the code in it is now spent. The line "
                        "that looked like the command: `%s`.%s Tell the operator to send the command alone, with a new "
                        "code, as: %s. Relay this to the operator verbatim." % (
                            g["verb"], g["other"], g["line"], ans, USAGE.get(g["verb"], g["verb"])))
        return _ctx("'%s' was not recognised as an exact operator command, so nothing was recorded and %s. Tell the "
                    "operator to send the command alone, as: %s" % (g["verb"], spent, USAGE.get(g["verb"], g["verb"])))
    root = state.find_root(cwd)
    if root is None:
        _burn_all(message)
        return _ctx("%s ignored: this repository has no .sdlc/ (MOADIX is passive here; INIT <product-id> <code> "
                    "creates it). Nothing recorded." % name)

    st, problems = state.current_state(root)
    # (WAIVE has a `scope` group of its own: the waiver's scope)
    scope = g.pop("scope", None) if name in ("APPROVE", "REVIEW") and isinstance(g, dict) else None
    if scope:  # 0.9.12: APPROVE 12 HF-<id> / REVIEW 12 HF-<id>: a hotfix's follow-up while its feature runs
        if problems or scope not in (st.get("_follow_ups") or []) or g.get("phase") != pathmap.RETRO:
            why = ("%s is not awaiting its follow-up (hotfixes awaiting one: %s); the scoped form names only phase %s "
                   "of such a hotfix" % (scope, ", ".join(st.get("_follow_ups") or []) or "none", pathmap.RETRO))
            if name == "REVIEW":
                return _ctx("REVIEW: %s. Relay this to the operator verbatim." % why)
            _burn_all(message)
            return _ctx("%s NOT recorded: %s. Nothing changed; the code is spent." % (name, why))
        st = state.view(st, scope)
    if name == "STATUS":
        integrity = "INTEGRITY OK (ledger chain, signatures, Keychain anchor, phase.yaml)" if not problems else \
            "INTEGRITY FAILURE: " + "; ".join(problems)
        val = ""
        left = _paused()
        if left:
            # 0.11 (operator ruling 2026-12-25): a known limit until the checker is rebuilt (F8). Any process that runs
            # the checker, the agent's included, can send wrong codes; it cannot record or read anything
            val += (" Approvals are PAUSED for another %s after repeated wrong codes. Any program that runs the checker "
                    "can cause this pause, the agent included, and it lasts at most 24 hours; it records and reveals "
                    "nothing (known limit of 0.11, finding F8). A valid code works when the pause ends." % _minutes(
                        str(left)))
        if not problems and st["current_phase"] != "done":
            val += " " + _validation_text(*validation.read(root, st["current_phase"], st), st["current_phase"]) + "."
        if not problems:
            try:
                from . import manifest
                val += " Phase %s manifest: %s." % (st["current_phase"], manifest.budget(st["current_phase"]))
            except Exception as e:  # STATUS still answers; the PreToolUse check fails closed on its own
                val += " Phase manifest unreadable (%s)." % type(e).__name__
        props = adopt.pending(root)
        if props:
            try:
                adopt.plan(root)
                verdict = "valid; ADOPT <code> adopts them"
            except (adopt.ProposalError, OSError) as e:
                verdict = "NOT adoptable as they stand: %s" % e
            val += " Pending proposals in %s/: %s (%s)." % (adopt.DIR, ", ".join(props[:10]), verdict)
        if not problems:
            with contextlib.suppress(Exception):  # STATUS always answers
                val += contract_status(root, st)
            if st.get("_auto_pending"):  # 0.9.0
                val += " The gate's own actions awaiting countersignature by the next operator code: %s." % ", ".join(
                    str(a["action"]) for a in st["_auto_pending"])
            from . import inbox, policy  # 0.9.1
            pol = policy.current(root)
            if pol["adopted"]:
                val += " Policies: %s." % policy.describe(pol)
            else:  # 0.10 (item 4): the level INIT set
                val += " Risk appetite: %s%s." % (pol.get("level", "none"), "; real users' data: yes" if
                                                  pol.get("real_user_data") else "")
            val += inbox.status_text(root, st)
            with contextlib.suppress(Exception):  # STATUS always answers
                from . import metrics
                val += metrics.status_text(root, st)
            from . import hotfix  # 0.9.11: HF8 is due within 7 days of the hotfix's release
            val += hotfix.status_text(st)
            with contextlib.suppress(Exception):  # STATUS always answers
                val += hotfix.pause_text(root, st)  # 0.9.12: the paused feature, a merge owed, follow-ups due
            from . import operate  # 0.9.12: phase 13 (Amendment 4 section 3), read when STATUS is sent
            val += operate.status_text(root, st)
            with contextlib.suppress(Exception):  # STATUS always answers
                from . import stack  # 0.9.17 (GF-10): the last stack command and the Keychain item
                val += stack.status_text(root)
            stopped, stext = inbox.stop(root, st)
            if stopped:
                val += " " + stext
        with contextlib.suppress(Exception):  # 0.11 (item 4): countersignatures and the ledger backup
            from . import ledgerbackup, ledgersig
            sl = ledgersig.status_line(root)
            val += (" %s." % sl) if sl else ""
            val += " %s." % ledgerbackup.status_line(root)
        val += ccversion.describe(cc)  # 0.9.13
        from . import doctor  # 0.9.13: the doctor's result, in an installed MOADIX
        val += doctor.status_text()
        with contextlib.suppress(OSError):  # 0.9.13: what the installer's canary reads back (managed/install.sh)
            os.makedirs(os.path.join(root, state.SDLC, "cache"), exist_ok=True)
            with open(os.path.join(root, state.SDLC, "cache", "claude-code.json"), "w") as f:
                json.dump({"version": cc[0], "how": cc[1], "verified": ccversion.problem(cc) is None}, f)
        return _ctx("STATUS. %s. %s.%s Relay this to the operator verbatim." % (integrity, _summary(st), val))
    if name == "REOPEN-PREVIEW":
        if problems:
            return _ctx("REOPEN %s: gate state failed its integrity check (%s). Relay this to the operator verbatim." % (
                g["phase"], "; ".join(problems)))
        from . import hold
        return _ctx("%s Relay this to the operator verbatim." % hold.preview_text(root, st, g["phase"]))
    if name == "REVIEW":
        ph = _phase(st, g["phase"])
        if ph is None:
            return _ctx("REVIEW: there is no phase %s." % g["phase"])
        head = "REVIEW %s (%s): status %s; source commit %s; open waivers %d" % (
            ph["label"] + (" " + st["_view"] if st.get("_view") else ""), ph["name"], ph["status"],
            _git_head(root) or "none", len(st["waivers"]))
        if ph["label"] == pathmap.RELEASE and not problems:
            head += _residuals_review(root, st)
        if problems:
            return _ctx("%s; gate state failed its integrity check (%s), so validators were not run. Relay this to "
                        "the operator verbatim." % (head, "; ".join(problems)))
        if ph["label"] == st["current_phase"]:
            # Read-only (ruling 2): REVIEW never starts a run; it shows what the gate's last run left.
            status, data, detail = validation.read(root, ph["label"], st)
            text = _validation_text(status, data, detail, ph["label"])
            if status == "fresh" and data["verdict"] != "pass":
                text += ". Findings: " + " | ".join(validation.findings(data))
            text += proposals_text(root, st)
            text += auto_text(root, st, ph["label"])
            with contextlib.suppress(Exception):  # REVIEW always answers
                from . import inbox
                text += "." + inbox.review_text(root, st, ph["label"]) if inbox.review_text(root, st, ph["label"]) \
                    else ""
            with contextlib.suppress(Exception):  # 0.9.11: an XS feature's claims, checked on its diff
                from . import xs
                text += xs.review_text(root, st)
            with contextlib.suppress(Exception):  # 0.9.12: a hotfix's merge the resumed feature owes
                from . import hotfix
                owed = hotfix.owed_reason(root, st)
                if owed:
                    text += ". Merge owed (no phase of the feature closes): " + owed
            if st.get("_view"):
                text += ". Scope: hotfix %s's follow-up (the active scope is feature %s)" % (
                    pathmap.hotfix_id(st["_view"]), st.get("_active") or "-")
        else:
            ev = ph.get("evidence") or []
            relied = _approval_digest(st, ph["label"])
            text = "not the current phase (%s); recorded validator evidence: %s%s" % (
                st["current_phase"], ", ".join("%s %s" % (e.get("validator"), e.get("result")) for e in ev) or "none",
                "; approved on validator result %s" % relied if relied else "")
        with contextlib.suppress(Exception):  # REVIEW always answers
            from . import metrics
            text += metrics.status_text(root, st, only=ph["label"])
        return _ctx("%s; %s. Relay this to the operator verbatim." % (head, text))

    code = g.pop("code")
    if name == "RESTORE-LEDGER":  # 0.11 (item 4): the one command sent while a restored ledger waits
        return _restore_ledger(root, problems, g, code, message)
    ww = bool(g.pop("ww", None))
    scopes = {}
    if name == "WAIVE" and not problems:
        g, scopes = waiver_defaults(root, st, g)
    if problems:
        _burn_all(message)
        return _ctx("%s NOT recorded: gate state failed its integrity check (%s). Nothing changed; the code is spent. "
                    "Tell the operator to run STATUS." % (name, "; ".join(problems)))
    why = _precheck(name, g, st)
    if not why and name == "REOPEN":  # 0.10 (item 6, D5): the price is seen before the code is spent
        from . import hold
        why = hold.preview_missing(root, g["phase"])
    payload = dict(g, source_commit=_git_head(root))
    if name == "FEATURE":
        payload["feature"] = g["id"]
    elif name == "HOTFIX":  # 0.9.11: the hotfix's scope id; its later lines carry it like a feature's
        payload["feature"] = pathmap.HOTFIX_PREFIX + g["id"]
        payload["hotfix"] = g["id"]
        if not why and st.get("feature"):  # 0.9.12: it pauses the active feature and starts from the last release
            from . import hotfix
            left = hotfix.dirty(root)
            if left:
                why = ("feature %s has uncommitted changes (%s): commit them first, so the feature can resume where "
                       "it stopped" % (st["feature"], ", ".join(left[:5])))
            else:
                payload["paused"] = {"feature": st["feature"], "branch": hotfix.current_branch(root),
                                     "head": payload["source_commit"], "phase": st["current_phase"]}
                payload["source_commit"] = st["_last_release"]
    elif st.get("feature") and name in ("APPROVE", "REOPEN", "PROCEED-PAST", "COLLAPSE", "WAIVE", "UNWAIVE",
                                         "UNCARRY", "DECIDE"):
        payload["feature"] = st["feature"]  # Amendment 2 §6: ledger lines carry the feature id
    if not why and name == "FEATURE":
        from . import operate  # 0.9.12: an open SEV1 incident blocks FEATURE (Amendment 4 section 3)
        why = operate.feature_block(root, st)
    if not why and name in ("APPROVE", "PROCEED-PAST", "COLLAPSE") and st.get("_owed"):
        from . import hotfix  # 0.9.12: the resumed feature closes no phase until it holds the hotfix's change
        why = hotfix.owed_reason(root, st)
    if not why and name == "APPROVE" and g["phase"] == pathmap.RELEASE:
        why = _residuals_gate(root, st, payload)  # 0.10 (item 4): every accepted security residual, seen first
    if not why and name == "COLLAPSE":
        extra, why = _collapse_gate(root, st, g["phase"])
        if extra:
            payload.update(extra)
    if not why and name == "APPROVE" and ww:
        # 0.7.3 (item 5): one code approves the phase and records exactly the proposed waivers
        items, digest, probs = proposed_waivers(root, st)
        wextra = {}
        judged = judge_proposals(root, st, items, wextra)
        refused = ["%s: %s" % (i, w) for i, w in judged if w]
        if probs or refused or not items:
            why = "the proposed waivers were refused (%s); nothing was recorded" % "; ".join(probs + refused)
        else:
            ok, why0, data = _approve_gate(root, st, g["phase"])
            if not ok and data is not None and data.get("verdict") == "fail":
                ok, why0 = _with_waivers_gate(root, st, g["phase"], data, items, wextra)
            why = why0
            if ok:
                payload.update(waivers=items, waivers_file=PROPOSED_WAIVERS, waivers_file_sha256=digest,
                               fingerprints=wextra.get("fingerprints") or {}, with_waivers=True)
                if unfixed_payload(data):  # 0.8.2: the operator's acceptance of the unfixed set
                    payload["unfixed_accepted"] = unfixed_payload(data)
                payload["validation"] = {"commit": data["key"]["commit"], "verdict": data["verdict"],
                                         "finished_at": data.get("finished_at"), "digest": data["_digest"],
                                         "passed_with_waivers": data["verdict"] != "pass",
                                         "results": [{"validator": r["validator"], "result": r["result"],
                                                      "exit_code": r["exit_code"]} for r in data["results"]]}
    if not why and name == "APPROVE" and not ww:
        ok, why, data = _approve_gate(root, st, g["phase"])
        if ok and unfixed_payload(data):  # 0.8.2: the operator's acceptance of the unfixed set REVIEW listed
            payload["unfixed_accepted"] = unfixed_payload(data)
        if ok:
            payload["validation"] = {"commit": data["key"]["commit"], "verdict": data["verdict"],
                                     "finished_at": data.get("finished_at"), "digest": data["_digest"],
                                     "results": [{"validator": r["validator"], "result": r["result"],
                                                  "exit_code": r["exit_code"]} for r in data["results"]]}
            if data["verdict"] != "pass":  # 0.8.2: failing only on the unfixed set this APPROVE accepts
                payload["validation"]["passed_with_unfixed_accepted"] = True
    policy_items = None
    if not why and name == "APPROVE":
        policy_items, why = _policy_adoption(root, st, g["phase"], payload)
    if not why and name == "DECIDE":
        why = _decide_gate(root, st, g["answers"], payload, message)
    merge = None
    if not why and name == "APPROVE" and st.get("feature") and g["phase"] == pathmap.RELEASE and \
            not pathmap.is_hotfix(st["feature"]):  # 0.9.11: a hotfix merges no documents (its HF8 lists them)
        from . import feature
        try:
            merge = feature.merge_plan(root, st["feature"], st["ledger_seq"] + 1)
            payload["merge"] = {"feature": st["feature"], "commit_before": payload["source_commit"],
                                "files": merge["files"]}
        except (feature.FeatureError, OSError) as e:
            why = "the feature's additions cannot be merged into the product documents: %s" % e
    if not why and name == "PROCEED-PAST":
        ok, res, data = _proceed_gate(root, st, g["phase"])
        if ok:
            res2 = _no_skipping(root, st, g["phase"], res)
            if res2:
                ok, res = False, res2
        if ok:
            payload["failing"] = res
            from . import verify
            passed = verify.passed_findings(root, st, g["phase"])
            if passed:  # increment 7b: the gap-critic findings this PROCEED-PAST passes, on the record
                payload["passed_findings"] = passed
        else:
            why = res
    if not why and name == "WAIVE":
        ids = waive_ids(g["id"])
        if len(ids) > 1:
            payload["ids"] = ids
        # Each id is judged as if waived alone; one refusal refuses the whole message (nothing is recorded).
        if len(set(scopes.values())) > 1:
            payload["scopes"] = scopes
        for i in ids:
            why = _waive_gate(root, dict(g, id=i), payload)
            if why:
                if len(ids) > 1:
                    why = "%s (no id of this WAIVE was recorded)" % why
                break
    if not why and name == "UNCARRY":
        why = _uncarry_gate(root, st, g["id"])
        payload["phase"] = st["current_phase"]  # the phase the carry is pulled back to
    if not why and name in ("APPROVE", "PROCEED-PAST"):
        # 0.7.0: the phase's carries go in the ledger line (the register is the ledger), and an APPROVE
        # closes the carries addressed to this phase that the critic raised nothing on.
        from . import critic, verify
        aw = verify.active_waivers(st)
        ev, run, _sch = verify.current_critic(root, st, g["phase"])
        out = critic.carries_out(root, st, g["phase"], run, ev, aw)
        if out:
            payload["carries"] = out
        if name == "APPROVE" and ev:
            closing = critic.carries_closing(st, g["phase"], ev, aw)
            if closing:
                payload["carries_closed"] = closing
    if not why and name == "PROCEED-PAST" and st.get("feature") and g["phase"] == pathmap.RELEASE:
        why = ("a feature's phase 11 merges its additions into the product documents, so it can only be APPROVED "
               "(on passing validators), never proceeded past")
    adoption = None
    if not why and name == "ADOPT":
        try:
            adoption = adopt.plan(root)
            payload.update(adopt.payload(root, adoption))
        except adopt.NothingToAdopt as e:  # 0.9.15: say first that there was nothing to adopt
            _burn_all(message)
            return _ctx("ADOPT NOT recorded: there was nothing to adopt. %s Nothing changed. The code is spent, as on "
                        "every refusal: have the agent write the proposal first (.sdlc-proposals/<file>), then send "
                        "ADOPT with a new code. Relay this to the operator verbatim." % e)
        except (adopt.ProposalError, OSError) as e:
            why = "the proposal was refused: %s" % e
    stamped = None
    if not why and name == "STAMP":  # 0.9.16: the operator's stamp on evidence the operator made
        from . import stamps
        try:
            stamped = stamps.plan(root)
            payload["stamps"] = stamped
        except stamps.NothingToStamp as e:
            _burn_all(message)
            return _ctx("STAMP NOT recorded: there was nothing to stamp. %s. Nothing changed. The code is spent, as on "
                        "every refusal: send STAMP with a new code once the proposal is written. Relay this to the "
                        "operator verbatim." % e)
        except (stamps.StampError, OSError, subprocess.SubprocessError) as e:
            why = "the stamp proposal was refused: %s" % e
    park = None
    if not why and name == "PARK":
        spec, why = _park_spec(root)
        if not why and _paused():
            why = "approvals are PAUSED after repeated wrong codes, so nothing was stopped or measured"
        if not why:
            counts, err = _park_execute(root, spec)
            if err:
                _burn_all(message)
                stopped = "" if err.startswith(("the stop command", "measuring running_before")) or \
                    not spec.get("stop") else " The stack WAS stopped."
                return _ctx("PARK NOT recorded: %s.%s Nothing was recorded or tagged, and the code is spent." % (
                    err, stopped))
            park = {"counts": counts, "default": spec.get("default"), "stopped": bool(spec.get("stop"))}
            payload.update(counts=counts, stop=(spec["stop"] or [None])[1:], tag="moadix-parked-%d" % (st["ledger_seq"] + 1))
            if spec.get("default"):
                payload["park_default"] = spec["default"]  # 0.9.8 (GF-1)
    if why:
        _burn_all(message)
        tail = proceeded_summary(st) if name == "APPROVE" and g.get("phase") == pathmap.RELEASE else ""
        return _ctx("%s NOT recorded: %s. Nothing changed; the code is spent.%s" % (name, why, tail))

    # 0.9.0 (Amendment 5, ruling R10): this line countersigns every action the gate took on its own since the last
    # code (gate/auto.py): the entries go to .sdlc/auto-signed/<seq>.jsonl, the line signs their sha256.
    from . import auto
    try:
        countersigned, auto_items = auto.countersign_prepare(root, len(state.read_ledger(root)) + 1)  # raw seq
    except (state.GateError, OSError) as e:
        _burn_all(message)
        return _ctx("%s NOT recorded: the gate's own pending actions could not be countersigned (%s). Nothing "
                    "changed; the code is spent. Tell the operator to run STATUS." % (name, e))
    if countersigned:
        payload["countersigned"] = countersigned
    if name == "HOTFIX" and payload.get("paused"):  # 0.9.12: the work tree goes to the last release first
        from . import hotfix
        err = hotfix.start(root, g["id"], payload["source_commit"])
        if err:
            if countersigned:
                auto.countersign_abort(root, st["ledger_seq"] + 1)
            _burn_all(message)
            return _ctx("HOTFIX NOT recorded: the gate could not start branch %s at the last release %s (%s). "
                        "Nothing changed; the code is spent." % (hotfix.branch_of(g["id"]),
                                                                 payload["source_commit"][:12], err))
    from . import inbox  # 0.9.1: every operator line records the inbox's length and head (append-only check)
    payload["inbox"] = inbox.head(inbox.read(root))
    if name == "DECIDE":
        action = "DECIDE " + " ".join("%s=%s" % (i, k) for i, k in g["answers"])
        if len(action) > 480:  # 0.10 (item 5): up to 60 answers; the checker takes 512 characters, the payload has all
            action = "DECIDE %d answers, %s=%s to %s=%s (each in the payload)" % (
                len(g["answers"]), g["answers"][0][0], g["answers"][0][1], g["answers"][-1][0], g["answers"][-1][1])
    else:
        # the command as parsed, without its code: a forgiven slip (case, quotes, a fence, a trailing dot) is recorded
        # in the exact form the replay knows, never as the raw text
        typed = _normalise(message.strip().replace("\r\n", "\n"))
        action = typed[: -len(code) - 1] if typed.endswith(" " + code) else ""
    if action.split(" ", 1)[0] not in VERBS or "\n" in action:
        if countersigned:
            auto.countersign_abort(root, st["ledger_seq"] + 1)
        _burn_all(message)
        return _ctx("%s NOT recorded: the gate could not form the exact command from the message. Send it on a line "
                    "of its own, as typed in the command table. Nothing changed; the code is spent." % name)
    prod = state.load_product(root)
    payload["rules"] = state.RULES  # 0.10.1: the rules this line replays under, signed with it
    rc, out = state.run_checker(["record", "--product", prod["product"], "--action", action, "--code", code,
                                 "--payload-b64", base64.b64encode(json.dumps(payload, sort_keys=True).encode()).decode()])
    if rc != 0:
        if countersigned:
            auto.countersign_abort(root, st["ledger_seq"] + 1)
        if name == "HOTFIX" and payload.get("paused"):  # 0.9.12: back where the feature was
            from . import hotfix
            hotfix.switch(root, payload["paused"]["branch"] or payload["paused"]["head"])
        _burn_all(message)  # including this code: a refused valid code (e.g. during a pause) must not stay live
        tail = " The stack WAS stopped and measured (%s), but nothing was recorded or tagged." % json.dumps(
            park["counts"]) if park else ""
        return _ctx("%s NOT recorded: %s. Nothing changed.%s" % (name, _refusal(out), tail))
    _burn_all(message, keep=code)
    state.append_line(root, out)
    if auto_items:
        auto.clear(root, auto_items)
    _after_record(root)
    if adoption:
        adopt.apply(root, adoption)
        from . import livestacks, stack as _stack  # 0.11 (item 1, D1): every adopted stack is protected
        _raw = _stack.configured(root)
        if _raw and _raw.get("project"):
            livestacks.register(root, str(_raw["project"]))
    if stamped:
        from . import stamps
        stamps.done(root)
    if policy_items:
        adopt.apply(root, policy_items)
    merged = ""
    if merge:
        from . import feature
        seq0 = json.loads(json.loads(out)["body"])["seq"]
        try:
            commit, files = feature.apply_merge(root, st["feature"], payload["merge"], seq0)
            merged = " Feature %s merged into the product documents (%s), committed by the gate as %s." % (
                st["feature"], ", ".join(f["target"] for f in files), commit[:12])
        except Exception as e:  # recorded: the ledger holds the plan; say plainly that the write failed
            merged = " The merge was RECORDED (ledger) but writing it failed: %s. Tell the operator." % e
    resumed = ""
    if name == "APPROVE" and g["phase"] == pathmap.RELEASE and st.get("_paused") and not st.get("_view"):
        from . import hotfix  # 0.9.12: the hotfix is released: its feature resumes and takes the hotfix's change
        try:
            _ok, resumed = hotfix.resume(root, pathmap.hotfix_id(st["feature"]), st["_paused"])
        except Exception as e:  # recorded: say plainly what is left to do
            resumed = " The feature's resume (switch and merge) failed: %r. Tell the operator." % (e,)
        resumed += " The hotfix's follow-up (HF8) is due within 7 days: APPROVE %s %s <code>." % (
            pathmap.RETRO, st["feature"])
    st2, problems2 = state.current_state(root)
    if not problems2 or all("phase.yaml differs" in p for p in problems2):
        state.write_phase(root, st2)
    advanced = auto.advance(root)  # 0.9.0: e.g. APPROVE 11, then 11b collapses under a WEB ruling
    if advanced:
        st2, _p = state.current_state(root)
    seq = json.loads(json.loads(out)["body"])["seq"]
    if st2.get("_gate_records"):  # 0.9.17 (GF-10): decisions.md lists the STACK and CLEAN lines, now countersigned
        with contextlib.suppress(Exception):
            from . import inbox as _ibr
            _ibr.render(root, st2)
    nxt = ""
    if name == "APPROVE":
        nxt = " It rests on validator result %s." % payload["validation"]["digest"][:19]
        if payload.get("unfixed_accepted"):  # 0.8.2
            ua = payload["unfixed_accepted"]
            nxt += " It accepts %d unfixed High/Critical image finding(s) as residual risk (set sha256 %s): %s." % (
                len(ua["findings"]), ua["sha256"][:12], ", ".join("%s %s (%s)" % (
                    u["cve"], u["package"], u["digest"]) for u in ua["findings"]))
        fz = validation.frozen_text(data)  # 0.7.2 (ruling A1): shown, never blocking
        if fz:
            nxt += " %s." % fz
    if name in ("APPROVE", "PROCEED-PAST", "COLLAPSE"):
        nxt += merged + resumed
        if resumed:
            nxt += " Proceed with feature %s at phase %s." % (st2.get("feature"), st2["current_phase"])
        elif st.get("_view"):
            nxt += " Hotfix %s is complete; feature %s continues at phase %s." % (
                pathmap.hotfix_id(st["feature"]), st2.get("feature"), st2["current_phase"])
        elif pathmap.is_hotfix(st.get("feature")) and st2.get("feature") != st["feature"]:
            nxt += " Hotfix %s is complete." % pathmap.hotfix_id(st["feature"])
        elif st.get("feature") and st2.get("feature") != st["feature"]:
            nxt += " Feature %s is complete; the product's documents now include it. FEATURE <id> <code> starts " \
                   "the next one." % st["feature"]
        elif st2["current_phase"] != "done":
            nxt += " Proceed to %sphase %s." % ("feature %s " % st2["feature"] if st2.get("feature") else "",
                                                 st2["current_phase"])
        elif st.get("mode") == "onboarding" or (st2.get("product_phases") and not st2.get("feature")):
            nxt += " All phases are done. From here every change is a feature cycle (FEATURE <id> <code>)."
        else:
            nxt += " All phases are done."
    if name == "PROCEED-PAST" and payload.get("passed_findings"):
        nxt = " It passes these open gap-critic findings, recorded in the ledger: %s.%s" % (
            "; ".join("%s %s%s (%s) at %s" % (f["severity"], f["id"], " [%s]" % f["gc"] if f.get("gc") else "",
                                               f["topic"], f["citation"])
                      for f in payload["passed_findings"][:8]), nxt)
    if name in ("APPROVE", "PROCEED-PAST"):
        nxt += carry_text(st2, payload, name, g["phase"])
        if g["phase"] == pathmap.RELEASE:
            nxt += proceeded_summary(st2)
    if name == "UNCARRY":
        from . import critic
        nxt = (" %s now counts as a MAJOR of phase %s: fix it, or WAIVE gap-critic.%s with a reason." % (
            g["id"], st["current_phase"], g["id"]) if critic.GC_ID.match(g["id"]) else
            " %s is now addressed to phase %s: its COVERAGE.md must settle it." % (g["id"], st["current_phase"]))
    if name == "APPROVE" and payload.get("waivers"):
        nxt += " Under the same code it recorded %d waiver(s) from %s (sha256 %s): %s." % (
            len(payload["waivers"]), PROPOSED_WAIVERS, payload["waivers_file_sha256"][:12],
            "; ".join("%s (%s, until %s)" % (w["id"], w["reason"], w["expiry"]) for w in payload["waivers"]))
        with contextlib.suppress(OSError):  # the proposals are used up, as ADOPT removes what it adopted
            os.unlink(os.path.join(root, PROPOSED_WAIVERS))
    if name == "COLLAPSE":
        nxt = " Phase %s collapsed by the %s (recorded ruling; checks not run: %s).%s" % (
            g["phase"], "%s platform ruling" % payload["ruling"] if payload.get("ruling") else
            "size-%s profile" % payload["size"], ", ".join(payload["checks_not_run"]) or "none", nxt)
    if name == "FEATURE":
        nxt = (" Feature %s started at phase %s; its documents go in sdlc/features/%s/ (see /moadix:feature); the "
               "product's approved documents are frozen until the feature's phase 11 merges the additions." % (
                   g["id"], st2["current_phase"], g["id"]))
    if name == "HOTFIX":
        nxt = (" Hotfix %s started at phase %s; its documents go in %s/%s/ (the incident brief, HF-*.md). Commit the "
               "failing test first, then the fix; the gate checks both, the limits, the tests, the security delta and "
               "the regression, then the operator approves once: APPROVE %s <code>." % (
                   g["id"], st2["current_phase"], pathmap.HOTFIXES_DIR, g["id"], pathmap.HOTFIX))
        if payload.get("paused"):
            from . import hotfix
            nxt += (" Feature %s is paused at phase %s. The hotfix starts from the last release (%s): the gate "
                    "switched the work tree to branch %s there, keeping the gate's state. APPROVE %s of the hotfix "
                    "resumes the feature on %s and merges the hotfix into it." % (
                        payload["paused"]["feature"], payload["paused"]["phase"], payload["source_commit"][:12],
                        hotfix.branch_of(g["id"]), pathmap.RELEASE, payload["paused"]["branch"] or "its commit"))
    if name == "REOPEN":
        nxt = " Phase %s is open again; continue from there." % g["phase"]
        with contextlib.suppress(Exception):  # 0.10 (item 6): the price, repeated
            from . import hold
            held = [p for p in st2["phases"] if p.get("status") == "HELD"]
            if held:
                nxt += (" HELD until phase %s closes again (each keeps its closure unless what changes affects it): "
                        "%s." % (g["phase"], ", ".join("phase %s (%s)" % (p["label"], (p.get("held") or {}).get(
                            "status")) for p in held)))
    if name == "APPROVE" and payload.get("policies"):
        from . import policy
        nxt += " It adopts the product's policies: %s (.sdlc/config/policies.yaml, sha256 %s)." % (
            policy.describe(payload["policies"]), payload["files"][0]["result_sha256"][:12])
    if name == "DECIDE":
        nxt = " Answered: %s." % "; ".join("%s %s (%s)" % (a["id"], a["key"], a["effect"]) for a in payload["answers"])
        for x in payload.get("left_open") or []:  # 0.11 (D8): recorded without it; the code is spent once
            nxt += " Left open, not recorded: %s %s, because %s." % (x["id"], x["key"], "; ".join(x["unmet"]))
        if payload.get("kept_expired"):
            nxt += (" Kept expired: %s; a held phase that relied on one is judged again, never restored as it was." %
                    ", ".join(k["waiver"] for k in payload["kept_expired"]))
        if payload.get("waivers"):
            nxt += " It records the waiver(s) %s." % ", ".join(w["id"] for w in payload["waivers"])
        if payload.get("unfixed_accepted"):
            nxt += " It accepts %d unfixed High/Critical image finding(s) as residual risk (set sha256 %s)." % (
                len(payload["unfixed_accepted"]["findings"]), payload["unfixed_accepted"]["sha256"][:12])
        for r0 in payload.get("renew_refused") or []:
            nxt += " Not renewed (it stays expired): %s: %s." % (r0["id"], r0["why"])
        if payload.get("revoked"):
            nxt += " Revoked: %s; each is an open inbox item again." % ", ".join(r["finding"] for r in payload["revoked"])
        if payload.get("reopen_needs_code"):
            nxt += " Phase %s is a mandatory gate: REOPEN %s <reason> <code> reopens it." % (
                ", ".join(payload["reopen_needs_code"]), payload["reopen_needs_code"][0])
        if payload.get("reopen"):
            ro = payload["reopen"]
            nxt += " Phase %s is reopened for %s (AUTO-REOPEN; correction cycles so far: %s)." % (
                ro["phase"], ", ".join(ro["items"]), ", ".join("%s %d of %d" % (k, v, R6_CYCLES)
                                                              for k, v in sorted(ro["cycles"].items())))
        with contextlib.suppress(Exception):
            from . import inbox as _ib
            _ib.render(root, st2)
            nxt += " Still open: %d item(s)." % len(_ib.open_items(root, st2))
    if name == "ADOPT":
        nxt = " Adopted into .sdlc/: %s; the proposals were removed. Validator results computed before this are now " \
              "stale." % ", ".join("%s (sha256 %s)" % (f["target"], f["result_sha256"][:12]) for f in payload["files"])
    if name == "STAMP":
        nxt = " Stamped as the operator's: %s; the proposal was removed. The provenance audit accepts each file for " \
              "its claims while its bytes keep that sha256." % "; ".join("%s (sha256 %s) for %s" % (
                  s["path"], s["sha256"][:12], ", ".join(s["for"])) for s in stamped)
    if name == "PARK":
        tag = payload["tag"]
        rc, _o, err = _git(root, "tag", "-a", tag, "-m", "MOADIX PARK (ledger seq %d) counts %s" % (
            seq, json.dumps(park["counts"], sort_keys=True)))
        what = "Stack stopped" if park["stopped"] else "Nothing was stopped (%s)" % park["default"]
        if park["stopped"] and park.get("default"):
            what += " (%s)" % park["default"]
        nxt = " %s; counts %s; tagged %s." % (what, json.dumps(park["counts"], sort_keys=True), tag) if rc == 0 \
            else " %s; counts %s; the tag %s could NOT be created (%s)." % (
                what, json.dumps(park["counts"], sort_keys=True), tag, err[:120])
    if countersigned:
        nxt += " This line countersigns the gate's own actions since the last code: %s." % ", ".join(
            countersigned["actions"])
    if advanced:
        nxt += " The gate then took, on its own (countersigned by the next code): %s." % auto.describe(advanced)
    return _ctx("%s recorded (ledger seq %d).%s Tell the operator it was recorded." % (action, seq, nxt))
