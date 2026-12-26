"""The cross-phase contract (increment 7; docs/AMENDMENT-3.md sections 1-3).

Every phase (Baseline and feature cycles too) leaves, beside its documents:

  sdlc/<label>/COVERAGE.md    every topic ID of the phase, each with a section anchor
                              ([text](doc.md#anchor)) or `N/A: <reason>`
  sdlc/<label>/DISCOVERY.md   the operator's answers, asked in rounds, logged as Q-n
  sdlc/<label>/adr/ADR-nnn-*.md   MADR-style decision records

(in a feature cycle the same files live under sdlc/features/<id>/<label>/). The gate's
linters check them; the agent may run them for feedback, but only the gate's run counts:

  coverage-lint   every topic present once, anchors resolve to a section that is not
                  hollow, N/A reasons real; the size rule's defaults and what it turns on
  discovery-lint  the log exists; each Q-n has 2-4 options, a recommendation (or, for a
                  question of fact, `Recommendation: none (question of fact)`), a choice
  adr-lint        the MADR schema (context, >=2 alternatives, criteria, decision,
                  consequences, sources with URL and date)
  trace-lint      every downstream ID points at an existing upstream ID; no dangling
                  references; no ID defined twice; an ID approved once never disappears
  ears-lint       each acceptance criterion matches an EARS template, no vague terms, no
                  compound requirement, an unwanted-behaviour AC per story, every NFR has a
                  number and a unit, a complete role x action matrix with a deny
  cite-lint       every URL carries a date, every research claim carries a source, every
                  link resolves (checked by the gate, cached in .sdlc/cache/links.json)
  critic-schema   CRITIC.json, the gap critic's evidence (gate/config/critic.schema.json)

Output convention (gate/validation.py): FAIL lines block APPROVE, MINOR lines go to the
operator's minor-findings file and never into the summary.

    python3 -I <plugin dir>/gate/contract.py <lint> <product-root> <phase-label>   (feedback runs)

<lint> is coverage, discovery, adr, trace, ears or cite (a `-lint` suffix is accepted). A
feedback run needs no checker program: when the ledger cannot be verified where it runs (the
plugin directory has none), it replays the ledger unverified and says so on its first line.
Only the gate's own run, against the verified ledger, counts (0.6.4, F-1).
"""
import contextlib
import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
CONFIG = os.path.join(GATE_DIR, "config", "coverage-topics.yaml")
SCHEMA = os.path.join(GATE_DIR, "config", "critic.schema.json")
GIT = "/usr/bin/git"
OVERRIDES = "coverage-overrides.yaml"  # .sdlc/config/, adopted by the operator (ADOPT)
SIZE_DEFAULT = "size-default"
OPERATOR_NA = "operator"
CRITIC = "gap-critic"
CRITIC_FILE = "CRITIC.json"
CRITIC_SEVERITIES = ("BLOCKER", "MAJOR", "MINOR", "CARRY")
CARRY_SEV = "CARRY"
_CACHE: dict = {}

# ------------------------------------------------------------------ catalogue


def _yaml(path):
    sys.path.insert(0, os.path.join(GATE_DIR, "v1"))
    import hlib
    return hlib.load_yaml(path) or {}


def catalogue():
    if "cat" not in _CACHE:
        doc = _yaml(CONFIG)
        if not isinstance(doc.get("phases"), dict) or not doc["phases"]:
            raise ValueError("coverage-topics.yaml has no phases")
        _CACHE["cat"] = doc
    return _CACHE["cat"]


def phase_entry(label):
    return (catalogue()["phases"] or {}).get(str(label))


def gated(label):
    e = phase_entry(label)
    return bool(e) and e.get("gated", True) is not False


def topics(label, feature=False):
    """[(id, title)] of the phase; in a feature cycle the FC topics assigned to it are added."""
    e = phase_entry(label) or {}
    out = [(str(t["id"]), str(t.get("title") or "")) for t in (e.get("topics") or [])]
    if feature:
        for t in (catalogue().get("feature_topics") or {}).get("topics") or []:
            if str(t.get("phase")) == str(label):
                out.append((str(t["id"]), str(t.get("title") or "")))
    return out


def all_topic_ids():
    ids = set()
    for e in catalogue()["phases"].values():
        ids |= {str(t["id"]) for t in e.get("topics") or []}
    ids |= {str(t["id"]) for t in (catalogue().get("feature_topics") or {}).get("topics") or []}
    return ids


# ------------------------------------------------------------------ scope


def doc_dir(st):
    """The repo-relative folder of the scope's documents."""
    from gate import pathmap
    if st and st.get("feature") and pathmap.is_hotfix(st["feature"]):  # 0.9.11: a hotfix's documents
        return "%s/%s" % (pathmap.HOTFIXES_DIR, pathmap.hotfix_id(st["feature"]))
    if st and st.get("feature"):
        return "sdlc/features/%s" % st["feature"]
    return "sdlc"


def contract_dir(st, label):
    return "%s/%s" % (doc_dir(st), label)


def coverage_rel(st, label):
    return contract_dir(st, label) + "/COVERAGE.md"


def discovery_rel(st, label):
    return contract_dir(st, label) + "/DISCOVERY.md"


def _read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _strip_comments(text):
    return re.sub(r"<!--.*?-->", "", text or "", flags=re.S)


SIZE_RE = re.compile(r"^\s*[-*]\s*\*\*Size:?\*\*:?\s*(XS|[SML])\b", re.M | re.I)  # 0.9.11: XS (feature cycles)
RULING_RE = re.compile(r"^\s*[-*]\s*\*\*Target Platform Ruling:?\*\*:?\s*(.+?)\s*$", re.M | re.I)


def _canon_ruling(raw):
    """The ruling as profiles.yaml names it (gate/v1/check_profile.py CANON, the declaring source)."""
    sys.path.insert(0, os.path.join(GATE_DIR, "v1"))
    import check_profile
    return check_profile.CANON.get(raw.upper().replace(" ", "")) or check_profile.CANON.get(raw)


def size_and_ruling(root, st):
    """(size or None, ruling or None) from B19: the BRD's `- **Size:**` and `- **Target
    Platform Ruling:**` fields. A feature cycle reads its own BRD additions first (FC11)."""
    texts = []
    if st and st.get("feature"):
        d = os.path.join(root, doc_dir(st))
        if os.path.isdir(d):
            texts += [_read(root, "%s/%s" % (doc_dir(st), f)) for f in sorted(os.listdir(d)) if re.match(r"^00-.*\.md$", f)]
    texts.append(_read(root, "sdlc/00-brd.md"))
    size = ruling = None
    for t in texts:
        t = _strip_comments(t)
        if size is None:
            m = SIZE_RE.search(t)
            size = m.group(1).upper() if m else None
            if size == "XS" and not (st and st.get("feature")):
                size = None  # 0.9.11: XS is a feature-cycle size only (Amendment 4 section 2)
        if ruling is None:
            m = RULING_RE.search(t)
            ruling = _canon_ruling(m.group(1).strip()) if m else None
    if st and st.get("feature") and (st.get("_size_override") or {}).get(st["feature"]):
        size = st["_size_override"][st["feature"]]  # 0.9.11: reclassified by the gate (a broken XS claim)
    return size, ruling


def bar_size(size):
    """0.9.11: the coverage bars of XS are S's (Amendment 4 section 2 adds XS only as a collapse class)."""
    return "S" if size == "XS" else size


def overrides(root):
    """The operator's overrides of the size rule (.sdlc/config/coverage-overrides.yaml, written
    only by ADOPT): {"turn_on": set(topic), "na": {topic: reason}}."""
    p = os.path.join(root, ".sdlc", "config", OVERRIDES)
    out = {"turn_on": set(), "na": {}}
    if not os.path.isfile(p):
        return out
    doc = _yaml(p)
    out["turn_on"] = {str(x).strip() for x in (doc.get("turn_on") or [])}
    for e in doc.get("na") or []:
        if isinstance(e, dict) and e.get("topic") and str(e.get("reason") or "").strip():
            out["na"][str(e["topic"]).strip()] = str(e["reason"]).strip()
    return out


def has_mobile(ruling):
    """A ruling plans a mobile client unless its profile rules the store release N/A
    (gate/config/profiles.yaml, `not_applicable` naming check-store-readiness). The default
    profile applies when the ruling is not declared yet."""
    prof = _yaml(os.path.join(GATE_DIR, "config", "profiles.yaml"))
    entry = (prof.get("profiles") or {}).get(ruling or prof.get("default")) or {}
    return not any(str(na.get("validator")) == "check-store-readiness" for na in entry.get("not_applicable") or [])


def _condition_holds(when, ruling):
    if not when:
        return True
    if when == "no-mobile":
        return not has_mobile(ruling)
    # "no-ai" is the default assumption; the operator turns the topic on when the product has AI
    return when == "no-ai"


def defaults(label, size, ruling, ov=None, feature=False):
    """{topic: {"reason", "partial"}} the size rule pre-fills as N/A (partial: only that part is
    N/A and the topic still needs a section), minus the topics the operator turned on."""
    ov = ov or {"turn_on": set(), "na": {}}
    out = {}
    if not size:
        return out
    ids = {t for t, _ in topics(label, feature)}
    for e in ((catalogue().get("sizes") or {}).get(bar_size(size)) or {}).get("na") or []:
        if not _condition_holds(e.get("when"), ruling):
            continue
        targets = [str(e["topic"])] if e.get("topic") else (
            sorted(ids) if str(e.get("phase")) == str(label) else [])
        for t in targets:
            if t in ids and t not in ov["turn_on"]:
                out[t] = {"reason": str(e.get("reason") or "").strip(), "partial": e.get("partial")}
    return out


def bars(size, ov=None):
    """{topic: bar} the size relaxes (0.7.2, design §10.5, ruling A4), minus topics the operator turned on."""
    ov = ov or {"turn_on": set(), "na": {}}
    if not size:
        return {}
    return {str(e["topic"]): str(e["bar"]) for e in ((catalogue().get("sizes") or {}).get(bar_size(size)) or {}).get("bars") or []
            if e.get("topic") and e.get("bar") and str(e["topic"]) not in ov["turn_on"]}


def turned_on(size, ov=None):
    ov = ov or {"turn_on": set(), "na": {}}
    return list(((catalogue().get("turned_on") or {}).get(bar_size(size)) or [])) if size else []


# ------------------------------------------------------------------ markdown


def slug(heading):
    """GitHub's heading anchor."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s, flags=re.U)
    return s.replace(" ", "-")


HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
EXPLICIT_ANCHOR = re.compile(r"\{#([\w-]+)\}|<a\s+(?:id|name)=[\"']([\w-]+)[\"']")


def _lines_no_code(text):
    """Lines with fenced code blocks blanked (line numbers kept)."""
    out, fence = [], False
    for ln in text.splitlines():
        if re.match(r"^\s*(```|~~~)", ln):
            fence = not fence
            out.append("")
            continue
        out.append("" if fence else ln)
    return out


def sections(text):
    """{anchor: (level, title, start line (1-based), body text)} for every heading."""
    lines = _lines_no_code(_strip_comments(text))
    heads = []
    for i, ln in enumerate(lines):
        m = HEADING.match(ln)
        if m:
            heads.append((i, len(m.group(1)), m.group(2)))
    out, seen = {}, {}
    for k, (i, lvl, title) in enumerate(heads):
        end = len(lines)
        for j, l2, _t in heads[k + 1:]:
            if l2 <= lvl:
                end = j
                break
        body = "\n".join(lines[i + 1:end])
        anchors = [slug(EXPLICIT_ANCHOR.sub("", title))]
        for a, b in EXPLICIT_ANCHOR.findall(title):
            anchors.append(a or b)
        for a in anchors:
            n = seen.get(a, 0)
            seen[a] = n + 1
            key = a if n == 0 else "%s-%d" % (a, n)
            out.setdefault(key, (lvl, title, i + 1, body))
    for i, ln in enumerate(lines):  # explicit anchors on their own line
        for a, b in EXPLICIT_ANCHOR.findall(ln):
            if not HEADING.match(ln):
                out.setdefault(a or b, (7, a or b, i + 1, "\n".join(lines[i + 1:i + 40])))
    return out


def hollow(body):
    """A section with no real content: nothing but blank lines, headings, placeholders."""
    words = []
    for ln in body.splitlines():
        s = ln.strip()
        if not s or HEADING.match(s) or re.match(r"^\|?[\s:|-]+\|?$", s):
            continue
        if re.search(r"\{\{|\bTBD\b|\bTODO\b|lorem ipsum", s, re.I):
            continue
        words += re.findall(r"[A-Za-z0-9]{2,}", s)
    return len(words) < 4


# ------------------------------------------------------------------ coverage-lint

_TOPIC_OR_CARRY = r"(?P<id>[A-Z]{1,3}\d{1,2}|CARRY-[A-Za-z0-9_.-]+-\d{1,4})"  # 0.7.0: carried items too
ENTRY = re.compile(r"^\s*(?:[-*]|\d+\.)\s+\**" + _TOPIC_OR_CARRY + r"\**\s*(?::|—|–|-)\s*(?P<rest>.*)$")
TABLE_ENTRY = re.compile(r"^\s*\|\s*\**" + _TOPIC_OR_CARRY + r"\**\s*\|(?P<rest>.*)$")
LINK = re.compile(r"\[[^\]]*\]\((?P<target>[^)\s]+)\)")
NA = re.compile(r"^\s*\**N/?A\**\s*(?:(?::|—|–|-|\()\s*(?P<reason>.*?)\)?)?\s*$", re.I)
BOILERPLATE = {"", "n/a", "na", "none", "not applicable", "not relevant", "irrelevant", "not needed", "tbd", "todo",
               "tbc", "-", "--", "...", "same as above", "see above", "as above", "nothing", "no", "skip", "skipped",
               "later", "out of scope", "not in scope", "not required", "does not apply", "not applicable here",
               "n/a for now", "not yet", "nope", "na for this product"}


def _norm(s):
    return re.sub(r"\s+", " ", re.sub(r"[*_`]", "", s or "")).strip().lower().rstrip(".")


def parse_coverage(text):
    """[(line no, topic id, rest)] in file order (list items and table rows)."""
    out = []
    for n, ln in enumerate(_lines_no_code(_strip_comments(text)), 1):
        m = ENTRY.match(ln) or TABLE_ENTRY.match(ln)
        if m:
            rest = m.group("rest").strip()
            if TABLE_ENTRY.match(ln):
                rest = " ".join(c.strip() for c in rest.strip("|").split("|") if c.strip())
            out.append((n, m.group("id"), rest))
    return out


def _resolve_anchor(root, base_rel, target, scope_root):
    """(file rel, section or None, problem or None)."""
    if re.match(r"^[a-z]+://", target) or target.startswith("mailto:"):
        return None, None, "%s is an external link; a topic anchors a section of this product's documents" % target
    path, _, anchor = target.partition("#")
    rel = os.path.normpath(os.path.join(os.path.dirname(base_rel), path)) if path else base_rel
    if rel.startswith("..") or not (rel == scope_root or rel.startswith("sdlc/")):
        return rel, None, "%s points outside sdlc/" % target
    text = _read(root, rel)
    if text is None:
        return rel, None, "%s: %s does not exist" % (target, rel)
    if not anchor:
        return rel, None, "%s names no section (#anchor)" % target
    sec = sections(text).get(anchor)
    if sec is None:
        return rel, None, "%s: %s has no section #%s" % (target, rel, anchor)
    return rel, sec, None


def coverage_entries(root, st, label):
    """{topic: {"line", "na": reason|None, "sections": [(rel, sec)], "problems": []}} or None
    when COVERAGE.md is missing. Shared by coverage-lint, cite-lint and ears-lint."""
    rel = coverage_rel(st, label)
    text = _read(root, rel)
    if text is None:
        return None
    out = {}
    for n, tid, rest in parse_coverage(text):
        e = {"line": n, "na": None, "sections": [], "problems": [], "dup": tid in out}
        m = NA.match(rest)
        if m:
            e["na"] = (m.group("reason") or "").strip()
        else:
            links = [x.group("target") for x in LINK.finditer(rest)]
            if not links:
                e["problems"].append("neither a section anchor ([text](doc.md#anchor)) nor `N/A: <reason>`")
            for t in links:
                frel, sec, why = _resolve_anchor(root, rel, t, doc_dir(st))
                if why:
                    e["problems"].append(why)
                else:
                    e["sections"].append((frel, sec))
        if e["dup"]:
            out[tid]["dup"] = True
            out[tid]["problems"].append("listed more than once (line %d and line %d)" % (out[tid]["line"], n))
        else:
            out[tid] = e
    return out


def section_text(entry):
    return "\n".join("%s\n%s" % (sec[1], sec[3]) for _rel, sec in (entry or {}).get("sections") or [])


def coverage_lint(root, st, label):
    """(fails, minors, info)."""
    fails, minors = [], []
    feature = bool(st and st.get("feature"))
    want = topics(label, feature)
    rel = coverage_rel(st, label)
    if not want:
        return ["phase %s has no coverage topics in gate/config/coverage-topics.yaml" % label], [], {}
    ents = coverage_entries(root, st, label)
    if ents is None:
        return ["%s is missing: it lists every topic of phase %s (%s) with a section anchor or `N/A: <reason>`" % (
            rel, label, ", ".join(t for t, _ in want))], [], {"topics": len(want)}
    size, ruling = size_and_ruling(root, st)
    ov = overrides(root)
    dfl = defaults(label, size, ruling, ov, feature)
    ids = [t for t, _ in want]
    from . import critic, verify
    cin = critic.carries_in(st, label, verify.active_waivers(st))
    for tid in ents:
        if tid not in ids and tid not in {c for c, _x in cin}:
            fails.append("%s line %d: %s is not a topic of phase %s%s" % (
                rel, ents[tid]["line"], tid, label, " nor an open carry addressed to it" if tid.startswith("CARRY-")
                else ""))
    for cid, c in cin:  # 0.7.0: every open carry addressed to the phase is settled here
        e = ents.get(cid)
        if e is None:
            fails.append("%s: carried item %s (from phase %s, rule %s: \"%s\") is missing; settle it with a section "
                         "anchor, or `N/A: <reason>`" % (rel, cid, c.get("from"), c.get("rule"),
                                                         str(c.get("quote"))[:80]))
            continue
        for p in e["problems"]:
            fails.append("%s line %d: %s: %s" % (rel, e["line"], cid, p))
        if e["na"] is not None:
            if _norm(e["na"]) in BOILERPLATE or len(re.findall(r"[A-Za-z]{2,}", e["na"])) < 4:
                fails.append("%s: %s N/A reason %r is empty or boilerplate; say why the carried item needs nothing "
                             "here" % (rel, cid, e["na"]))
        else:
            for frel, sec in e["sections"]:
                if hollow(sec[3]):
                    fails.append("%s: %s anchors %s#%s (line %d), which is hollow" % (
                        rel, cid, frel, slug(sec[1]), sec[2]))
    reasons = {}
    na_count = anchored = 0
    for tid, title in want:
        e = ents.get(tid)
        if e is None:
            fails.append("%s: topic %s (%s) is missing" % (rel, tid, title))
            continue
        for p in e["problems"]:
            fails.append("%s line %d: %s: %s" % (rel, e["line"], tid, p))
        if e["na"] is not None:
            na_count += 1
            r = e["na"]
            nr = _norm(r)
            canned = dfl.get(tid)
            if nr in (SIZE_DEFAULT, _norm(canned["reason"]) if canned else None):
                if not size:
                    fails.append("%s: %s claims the size default, but the BRD declares no size (B19)" % (rel, tid))
                elif tid in ov["turn_on"]:
                    fails.append("%s: %s is N/A by default at size %s, but the operator turned it on "
                                 "(.sdlc/config/%s)" % (rel, tid, size, OVERRIDES))
                elif not canned:
                    fails.append("%s: %s is not N/A by default at size %s%s; give a section or a real reason" % (
                        rel, tid, size, " with ruling %s" % ruling if ruling else ""))
                elif canned.get("partial"):
                    fails.append("%s: at size %s only %s of %s is N/A by default; the topic still needs a section "
                                 "(%s)" % (rel, size, canned["partial"], tid, canned["reason"]))
                continue
            if nr == OPERATOR_NA:
                if tid not in ov["na"]:
                    fails.append("%s: %s says the operator ruled it N/A, but .sdlc/config/%s has no such ruling" % (
                        rel, tid, OVERRIDES))
                continue
            if tid in ov["turn_on"] and tid in {t for t, _ in want}:
                pass  # turned on: a real reason is still a valid N/A only if the topic was not turned on
            if nr in BOILERPLATE or len(re.findall(r"[A-Za-z]{2,}", r)) < 4:
                fails.append("%s: %s N/A reason %r is empty or boilerplate; say why the topic does not apply" % (
                    rel, tid, r))
            elif tid in ov["turn_on"]:
                fails.append("%s: the operator turned %s on (.sdlc/config/%s); it cannot be N/A" % (
                    rel, tid, OVERRIDES))
            reasons.setdefault(nr, []).append(tid)
        else:
            anchored += 1
            for frel, sec in e["sections"]:
                if hollow(sec[3]):
                    fails.append("%s: %s anchors %s#%s (line %d), which is hollow (no content under the heading)" % (
                        rel, tid, frel, slug(sec[1]), sec[2]))
    for _nr, tids in sorted(reasons.items()):
        if len(tids) >= 3:
            fails.append("%s: the same N/A reason is given for %s; a copied reason is boilerplate, give each its own" % (
                rel, ", ".join(tids)))
    for item in turned_on(size, ov):
        tid = str(item.get("topic"))
        if tid not in ids:
            continue
        e = ents.get(tid)
        what = "size %s turns on %s (%s)" % (size, item.get("what"), tid)
        if e is None:
            continue  # already reported as missing
        if e["na"] is not None:
            fails.append("%s: %s, so %s cannot be N/A" % (rel, what, tid))
            continue
        txt = section_text(e)
        chk = item.get("check")
        if chk == "mention" and not re.search(str(item.get("arg")), txt):
            fails.append("%s: %s, and the %s section does not mention it" % (rel, what, tid))
        elif chk == "min_percent":
            nums = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*%", txt)]
            if not nums or max(nums) < float(item.get("arg")):
                fails.append("%s: %s, and the %s section states no threshold of at least %s%%" % (
                    rel, what, tid, item.get("arg")))
    info = {"topics": len(want), "anchored": anchored, "na": na_count, "size": size, "ruling": ruling,
            "defaults": sorted(dfl)}
    return fails, minors, info


def skeleton(root, st, label):
    """A COVERAGE.md the agent starts from: every topic, the size rule's defaults pre-filled
    with their canned reason (the operator's rulings too)."""
    feature = bool(st and st.get("feature"))
    size, ruling = size_and_ruling(root, st)
    ov = overrides(root)
    dfl = defaults(label, size, ruling, ov, feature)
    e = phase_entry(label) or {}
    L = ["# Coverage: phase %s (%s)" % (label, e.get("name")), "",
         "<!-- Written by the MOADIX gate from gate/config/coverage-topics.yaml. Size %s, ruling %s. Replace each "
         "TODO with a link to the section that covers the topic ([title](../NN-doc.md#section)) or `N/A: <reason>`. "
         "Pre-filled N/A lines are the size rule's defaults; keep or replace them. -->" % (size or "unknown",
                                                                                          ruling or "unknown"), ""]
    for tid, title in topics(label, feature):
        d = dfl.get(tid)
        if tid in ov["na"]:
            L.append("- %s: N/A: %s  <!-- %s; operator ruling: %s -->" % (tid, OPERATOR_NA, title, ov["na"][tid]))
        elif d and not d.get("partial"):
            L.append("- %s: N/A: %s  <!-- %s -->" % (tid, d["reason"], title))
        elif d:
            L.append("- %s: TODO  <!-- %s; %s -->" % (tid, title, d["reason"]))
        else:
            L.append("- %s: TODO  <!-- %s -->" % (tid, title))
    from . import critic, verify
    for cid, c in critic.carries_in(st, label, verify.active_waivers(st)):
        L.append("- %s: TODO  <!-- carried from phase %s (%s): %s -->" % (
            cid, c.get("from"), c.get("rule"), str(c.get("quote"))[:120].replace("--", "-")))
    return "\n".join(L) + "\n"


def skeleton_path(root, st, label):
    return os.path.join(root, ".sdlc", "coverage", "%s-%s-COVERAGE.md" % (
        ("feature-%s" % st["feature"]) if st and st.get("feature") else "product", label))


def write_skeleton(root, st):
    """Gate side (Stop hook, never blocking): keep .sdlc/coverage/<scope>-<label>-COVERAGE.md, the
    pre-filled skeleton of the current phase, up to date with the size rule. The agent copies it
    to sdlc/<label>/COVERAGE.md; .sdlc/ stays gate-written."""
    label = (st or {}).get("current_phase")
    if not label or label == "done" or not gated(label) or not topics(label):
        return None
    from gate import pathmap
    if pathmap.is_hotfix((st or {}).get("feature")):  # 0.9.11: a hotfix has no coverage contract
        return None
    p = skeleton_path(root, st, label)
    text = skeleton(root, st, label)
    try:
        with open(p) as f:
            if f.read() == text:
                return p
    except OSError:
        pass
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w") as f:
        f.write(text)
    os.replace(p + ".tmp", p)
    return p


# ------------------------------------------------------------------ discovery-lint

Q_HEAD = re.compile(r"^#{2,4}\s+(Q-(\d+))\b\s*[:—–-]?\s*(.*)$")
OPTION = re.compile(r"^\s*[-*]\s+\**(?:Option\s+)?([A-Z])\**\s*[:).—–-]\s*(.+)$")
FACT = re.compile(r"^\s*[-*]?\s*\**Recommend(?:ation|ed)\**\s*:?\**\s*:?\s*\**none\b.*\bfact\b", re.I)
RECO = re.compile(r"^\s*[-*]?\s*\**Recommend(?:ation|ed)\**\s*:?\**\s*:?\s*\**([A-D])\b", re.I)
CHOSEN = re.compile(r"^\s*[-*]?\s*\**(?:Chosen|Answer|Operator(?:'s)? (?:choice|answer))\**\s*:?\**\s*:?\s*\**([A-D])\b",
                    re.I)


def discovery_lint(root, st, label):
    rel = discovery_rel(st, label)
    text = _read(root, rel)
    if text is None:
        return ["%s is missing: the phase's questions to the operator, asked in rounds, logged as Q-n with 2-4 "
                "options, a recommendation (or `Recommendation: none (question of fact)`) and the chosen option (or a "
                "line `No questions: <reason>`)" % rel], [], {}
    lines = _lines_no_code(_strip_comments(text))
    qs, cur = [], None
    for n, ln in enumerate(lines, 1):
        m = Q_HEAD.match(ln)
        if m:
            cur = {"id": m.group(1), "line": n, "q": m.group(3).strip(), "opts": [], "reco": None, "chosen": None,
                   "fact": False}
            qs.append(cur)
            continue
        if cur is None:
            continue
        if HEADING.match(ln):
            cur = None
            continue
        o = OPTION.match(ln)
        if FACT.match(ln):
            # 0.6.4 (F-4): a question of fact has no recommendation; recommending a fact would invent it.
            cur["fact"] = True
            continue
        r = RECO.match(ln)
        c = CHOSEN.match(ln)
        if r:
            cur["reco"] = r.group(1).upper()
        elif c:
            cur["chosen"] = c.group(1).upper()
        elif o:
            cur["opts"].append(o.group(1).upper())
    fails = []
    if not qs:
        m = re.search(r"(?im)^\s*No questions:\s*(.+)$", "\n".join(lines))
        if not m or len(re.findall(r"[A-Za-z]{2,}", m.group(1))) < 4:
            fails.append("%s has no Q-n entry and no `No questions: <reason>` line" % rel)
        return fails, [], {"questions": 0}
    seen = {}
    for q in qs:
        where = "%s line %d: %s" % (rel, q["line"], q["id"])
        if q["id"] in seen:
            fails.append("%s is used twice (line %d); Q-n IDs are never reused" % (where, seen[q["id"]]))
        seen.setdefault(q["id"], q["line"])
        if not q["q"]:
            fails.append("%s states no question" % where)
        opts = q["opts"]
        if len(opts) != len(set(opts)):
            fails.append("%s lists an option letter twice" % where)
        if not 2 <= len(set(opts)) <= 4:
            fails.append("%s has %d options; a question offers 2-4" % (where, len(set(opts))))
        if q["fact"] and q["reco"] is not None:
            fails.append("%s is marked a question of fact and also recommends %s; a question has one or the other" % (
                where, q["reco"]))
        elif q["fact"]:
            pass
        elif q["reco"] is None:
            fails.append("%s has no `Recommendation: <letter>` (for a question of fact, write "
                         "`Recommendation: none (question of fact)`)" % where)
        elif q["reco"] not in opts:
            fails.append("%s recommends %s, which is not one of its options" % (where, q["reco"]))
        if q["chosen"] is None:
            fails.append("%s has no chosen option (`Chosen: <letter>`): the operator's answer is not logged" % where)
        elif q["chosen"] not in opts:
            fails.append("%s: chosen %s is not one of its options" % (where, q["chosen"]))
    return fails, [], {"questions": len(qs), "facts": sum(1 for q in qs if q["fact"])}


# ------------------------------------------------------------------ adr-lint

ADR_FILE = re.compile(r"^ADR-(\d{3,4})(?:[-_ ].*)?\.md$")
DATE = re.compile(r"\b(20\d\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
URL = re.compile(r"https?://[^\s)>\]|\"']+")
ADR_SECTIONS = [
    ("context", r"context(?: and problem statement)?|problem"),
    ("alternatives", r"(?:considered )?(?:options|alternatives)(?: considered)?"),
    ("criteria", r"(?:decision )?(?:criteria|drivers)"),
    ("decision", r"decision(?: outcome)?"),
    ("consequences", r"consequences"),
    ("sources", r"sources|references"),
]


def adr_files(root, st):
    """Repo-relative ADR files of the scope (any sdlc/**/adr/ folder, and sdlc/adr/)."""
    base = doc_dir(st)
    out = []
    for a, dirs, fs in os.walk(os.path.join(root, base)):
        rela = os.path.relpath(a, root)
        if not (st and st.get("feature")) and rela.startswith("sdlc/features"):
            dirs[:] = []
            continue
        if os.path.basename(a) == "adr":
            out += ["%s/%s" % (rela, f) for f in sorted(fs) if ADR_FILE.match(f)]
    return sorted(out)


def _parse_date(s):
    m = DATE.search(s or "")
    if not m:
        return None
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def adr_lint(root, st, label=None):
    fails = []
    nums = {}
    files = adr_files(root, st)
    for rel in files:
        text = _read(root, rel) or ""
        num = ADR_FILE.match(os.path.basename(rel)).group(1)
        if num in nums:
            fails.append("%s: ADR-%s is also %s; ADR numbers are never reused" % (rel, num, nums[num]))
        nums.setdefault(num, rel)
        first = next((ln for ln in _lines_no_code(text) if HEADING.match(ln)), "")
        if not re.match(r"^#\s+ADR-%s\b" % num, first):
            fails.append("%s: the title must be `# ADR-%s: <decision>` (found %r)" % (rel, num, first[:60]))
        secs = sections(text)
        bytitle = {}
        for _a, (lvl, title, line, body) in secs.items():
            for key, rx in ADR_SECTIONS:
                if lvl == 2 and re.fullmatch(rx, _norm(title)):
                    bytitle.setdefault(key, (line, body))
        for key, _rx in ADR_SECTIONS:
            if key not in bytitle:
                fails.append("%s: no `## %s` section (MADR)" % (rel, key.capitalize()))
                continue
            body = bytitle[key][1]
            if key == "alternatives":
                items = [ln for ln in body.splitlines() if re.match(r"^\s*(?:[-*]|\d+\.)\s+\S", ln)
                         or re.match(r"^###\s+\S", ln)]
                if len(items) < 2:
                    fails.append("%s: Alternatives lists %d option(s); a decision record compares at least two" % (
                        rel, len(items)))
            elif key == "sources":
                items = [ln for ln in body.splitlines() if re.match(r"^\s*(?:[-*]|\d+\.)\s+\S", ln)]
                if not items:
                    fails.append("%s: Sources is empty; each source has a URL and a date" % rel)
                for ln in items:
                    if not URL.search(ln) or not _parse_date(ln):
                        fails.append("%s: source %r needs a URL and a date (YYYY-MM-DD)" % (rel, ln.strip()[:80]))
            elif hollow(body):
                fails.append("%s: the %s section is hollow" % (rel, key.capitalize()))
        m = re.search(r"(?im)^\s*[-*]?\s*\**Supersedes:?\**:?\s*(ADR-\d+)", text)
        if m and not any(os.path.basename(f).startswith(m.group(1)) for f in files):
            fails.append("%s supersedes %s, which does not exist" % (rel, m.group(1)))
    return fails, [], {"adrs": len(files)}


# ------------------------------------------------------------------ trace-lint

# Amendment 3's trace levels; a definition of a level-k ID must reference at least one
# existing ID of a lower level. BG, NFR, TB and CON are MOADIX's built prefixes (v1).
# Ruling 1 on increment 7: T- is a task (phase 7) and SR- a shared resource (phase 4), as
# built; threats are TH- and store-release items STR-; TASK- is dropped. A shared resource
# and a threat cite an architecture item, story or trust boundary; a SEC-ID cites its threat
# or trust boundary (TB 4 < TH/SR 4.2 < SEC 4.5).
LEVELS = {"B": 0, "BR": 0, "BG": 0, "R": 1, "P": 2, "US": 2, "NFR": 2, "H": 3, "ADR": 3, "TB": 4, "TH": 4.2,
          "SR": 4.2, "SEC": 4.5, "L": 5, "U": 6, "V": 7, "T": 8, "TS": 9, "SF": 10, "LV": 11, "RG": 12, "CL": 13,
          "CON": 13, "RL": 14, "STR": 15, "RT": 16, "BL": 0, "FC": 0}
ROOTS = {"B", "BR", "BG", "BL", "FC", "SF", "NFR", "TB", "CON"}
PREFIXES = sorted(LEVELS, key=len, reverse=True)
TRACE_ID = re.compile(r"(?<![\w/-])(%s)-(\d{1,4})\b(?!-\w)" % "|".join(PREFIXES))
DEF_HEAD = re.compile(r"^#{1,6}\s+\**(%s)-(\d{1,4})\b" % "|".join(PREFIXES))
DEF_LIST = re.compile(r"^\s*[-*]\s+\*\*(%s)-(\d{1,4})\b" % "|".join(PREFIXES))
DEF_ROW = re.compile(r"^\s*\|\s*\**(%s)-(\d{1,4})\**\s*\|" % "|".join(PREFIXES))
AC_DEF = re.compile(r"^\s*[-*]\s*\*\*(AC-\d+)\b", re.I)
SKIP_FILES = ("COVERAGE.md",)
# 0.8.0 (task-tracker MF-58): check-security requires a `### SEC-nnn` heading in the phase 9 report for each SEC-ID of
# the threat model, so in that report such a heading verifies the ID: a reference, never a second definition.
# 0.9.16 (task-tracker MF-89): the same for the `### US-n` and `### NFR-n` verdict headings check-live-verification
# (and its mobile form) requires in the phase 10a reports
REFERENCE_HEADS = {"09-security-report.md": ("SEC",), "10a-live-verification.md": ("US", "NFR"),
                   "10a-live-verification-mobile.md": ("US", "NFR")}
WEAK = "\x00weak\x00"  # a row of an ID table: a register entry, not the ID's own definition


def trace_docs(root, st):
    """Repo-relative markdown documents of the scope: the product's sdlc/ (feature folders
    excluded), plus, in a feature cycle, the active feature's folder."""
    out = []
    for a, dirs, fs in os.walk(os.path.join(root, "sdlc")):
        rela = os.path.relpath(a, root)
        if rela == "sdlc/features":
            dirs[:] = [d for d in dirs if st and st.get("feature") == d]
        dirs.sort()
        out += ["%s/%s" % (rela, f) for f in sorted(fs) if f.endswith(".md") and f not in SKIP_FILES]
    return out


def _definitions(rel, text):
    """[(id, line, context text)] for the IDs a document defines. A table row defines its first
    cell only in a table whose header's first column is `ID`."""
    lines = _lines_no_code(_strip_comments(text))
    out, story, id_table = [], None, False
    heads = [(i, len(HEADING.match(ln).group(1))) for i, ln in enumerate(lines) if HEADING.match(ln)]

    def section_end(i, lvl):
        for j, l2 in heads:
            if j > i and l2 <= lvl:
                return j
        return len(lines)
    for i, ln in enumerate(lines):
        if re.match(r"^\s*\|", ln):
            if i == 0 or not re.match(r"^\s*\|", lines[i - 1]):
                id_table = bool(re.match(r"^\s*\|\s*\**ID\**\s*\|", ln, re.I))
        else:
            id_table = False
        m = DEF_HEAD.match(ln)
        if m and m.group(1) in REFERENCE_HEADS.get(os.path.basename(rel), ()):
            m = None  # a reference (counted by trace_lint's reference scan), not a definition
        if m:
            lvl = len(HEADING.match(ln).group(1))
            ident = "%s-%s" % (m.group(1), m.group(2))
            out.append((ident, i + 1, "\n".join(lines[i:section_end(i, lvl)])))
            story = ident if m.group(1) in ("US", "NFR") else (None if lvl <= 2 else story)
            continue
        if HEADING.match(ln) and len(HEADING.match(ln).group(1)) <= 2:
            story = None
        a = AC_DEF.match(ln)
        if a and story:
            out.append(("%s/%s" % (story, a.group(1).upper()), i + 1, ln))
            continue
        m = DEF_LIST.match(ln)
        if m:
            ctx = [ln]
            ind = len(ln) - len(ln.lstrip())
            for ln2 in lines[i + 1:]:
                if ln2.strip() and len(ln2) - len(ln2.lstrip()) <= ind:
                    break
                ctx.append(ln2)
            out.append(("%s-%s" % (m.group(1), m.group(2)), i + 1, "\n".join(ctx)))
            continue
        m = DEF_ROW.match(ln)
        if m and id_table:
            out.append(("%s-%s" % (m.group(1), m.group(2)), i + 1, WEAK + ln))
    return out


def _git(root, *args, timeout=20):
    p = subprocess.run([GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout


def _approved_ids(root, st):
    """{id: commit} for IDs defined in sdlc/ at a commit an earlier phase was approved on."""
    commits = []
    for ph in (st or {}).get("phases") or []:
        c = ph.get("commit")
        if c and c not in commits and ph.get("status") in ("APPROVED", "PROCEED-PAST", "AUTO-CLOSED"):
            commits.append(c)
    for ph in (st or {}).get("product_phases") or []:
        c = ph.get("commit")
        if c and c not in commits and ph.get("status") in ("APPROVED", "PROCEED-PAST", "AUTO-CLOSED"):
            commits.append(c)
    out = {}
    for c in commits:
        rc, files = _git(root, "ls-tree", "-r", "--name-only", c, "--", "sdlc")
        if rc != 0:
            continue
        for rel in files.splitlines():
            if not rel.endswith(".md") or os.path.basename(rel) in SKIP_FILES:
                continue
            if rel.startswith("sdlc/features/") and not (st.get("feature") and
                                                         rel.startswith("sdlc/features/%s/" % st["feature"])):
                continue
            rc2, text = _git(root, "show", "%s:%s" % (c, rel))
            if rc2 == 0:
                for ident, _n, ctx in _definitions(rel, text):
                    if not ctx.startswith(WEAK):
                        out.setdefault(ident, c)
    return out


def trace_lint(root, st, label=None):
    fails = []
    defs = {}
    refs = []
    weak = set()
    docs = trace_docs(root, st)
    for rel in docs:
        text = _read(root, rel) or ""
        for ident, n, ctx in _definitions(rel, text):
            defs.setdefault(ident, []).append((rel, n, ctx))
        for n, ln in enumerate(_lines_no_code(_strip_comments(text)), 1):
            for m in TRACE_ID.finditer(ln):
                refs.append(("%s-%s" % (m.group(1), m.group(2)), rel, n))
    for ident in list(defs):
        strong = [w for w in defs[ident] if not w[2].startswith(WEAK)]
        defs[ident] = strong or [defs[ident][0]]
        if not strong:
            weak.add(ident)  # only in register tables: counted as defined, but not checked for upstream
    for ident, where in sorted(defs.items()):
        if len(where) > 1:
            fails.append("%s is defined %d times (%s); an ID is defined once and never reused" % (
                ident, len(where), ", ".join("%s:%d" % (r, n) for r, n, _c in where[:4])))
    defined_prefixes = {i.split("-", 1)[0] for i in defs if "/" not in i}
    for ident, rel, n in refs:
        pre = ident.split("-", 1)[0]
        if pre in defined_prefixes and ident not in defs and pre not in ("SF",):
            fails.append("%s:%d references %s, which no document defines (dangling)" % (rel, n, ident))
    for ident, where in sorted(defs.items()):
        if "/" in ident:
            continue
        pre = ident.split("-", 1)[0]
        lvl = LEVELS.get(pre)
        if pre in ROOTS or lvl is None or ident in weak:
            continue
        rel, n, ctx = where[0]
        ups = {"%s-%s" % (m.group(1), m.group(2)) for m in TRACE_ID.finditer(ctx)} - {ident}
        ok = [u for u in ups if u in defs and LEVELS.get(u.split("-", 1)[0]) is not None
              and LEVELS[u.split("-", 1)[0]] < lvl]
        if not ok:
            fails.append("%s:%d: %s points at no existing upstream ID (an orphan; it must cite one of %s)" % (
                rel, n, ident, ", ".join(sorted(p for p, v in LEVELS.items() if v is not None and v < lvl))))
    try:
        approved = _approved_ids(root, st)
    except (OSError, subprocess.SubprocessError) as e:
        return fails + ["the approved documents could not be read from git (%s)" % e], [], {}
    for ident, commit in sorted(approved.items()):
        if ident not in defs:
            fails.append("%s was defined when an earlier phase was approved (commit %s) and is gone now; IDs are never "
                         "reused or deleted: keep it and mark it withdrawn" % (ident, commit[:12]))
    return fails, [], {"defined": len(defs), "references": len(refs), "documents": len(docs)}


# ------------------------------------------------------------------ ears-lint

AC_LINE = re.compile(r"^\s*[-*]\s*\*\*(AC-\d+)\s*(?:\(([^)]*)\))?\s*:?\*\*\s*:?\s*(?P<text>.*)$", re.I)
STORY_HEAD = re.compile(r"^#{2,4}\s+(US-\d+)\b")
NFR_HEAD = re.compile(r"^#{2,4}\s+(NFR-\d+)\b")
EARS = [
    ("unwanted", re.compile(r"^(?:while\s+[^,]+,\s*)?if\s+.+?,\s*then\s+(?:the\s+)?\S.*?\s+shall\s+\S", re.I)),
    ("complex", re.compile(r"^while\s+[^,]+,\s*when\s+.+?,\s*(?:the\s+)?\S.*?\s+shall\s+\S", re.I)),
    ("event", re.compile(r"^when\s+.+?,\s*(?:the\s+)?\S.*?\s+shall\s+\S", re.I)),
    ("state", re.compile(r"^while\s+.+?,\s*(?:the\s+)?\S.*?\s+shall\s+\S", re.I)),
    ("optional", re.compile(r"^where\s+.+?,\s*(?:the\s+)?\S.*?\s+shall\s+\S", re.I)),
    ("ubiquitous", re.compile(r"^the\s+\S.*?\s+shall\s+\S", re.I)),
]
VAGUE = re.compile(r"\b(fast|faster|quick|quickly|user[- ]friendly|appropriate|appropriately|etc\.?|tbd|tbc|easy|"
                   r"easily|simple|simply|intuitive|robust|efficient|efficiently|flexible|adequate|reasonable|"
                   r"reasonably|as needed|if possible|as appropriate|seamless|seamlessly|optimal|sufficient|"
                   r"and/or|should|may|might|could|user friendly|modern|nice)\b", re.I)
UNIT = re.compile(r"\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|sec|seconds?|min|minutes?|h|hours?|days?|%|percent|"
                  r"req/s|requests?(?:/s| per second)?|rps|qps|users?|MB|GB|KB|kB|TB|MiB|GiB|items?|concurrent|"
                  r"errors?|x|times|connections?|rows?|records?|bytes?|chars?|characters?|px|pt|:1)(?!\w)", re.I)  # 0.7.2 (MF-23): `\b` never matched after %
ALLOW_CELL = re.compile(r"^(?:✓|✔|✅|yes|y|allow|allowed|permit|permitted|own|own only|read|write|r|w|rw|crud)$", re.I)
DENY_CELL = re.compile(r"^(?:✗|✘|❌|×|no|n|deny|denied|forbidden|none|must not)$", re.I)


def prd_docs(root, st):
    base = doc_dir(st)
    d = os.path.join(root, base)
    if not os.path.isdir(d):
        return []
    return ["%s/%s" % (base, f) for f in sorted(os.listdir(d)) if re.match(r"^02-.*\.md$", f)]


def _matrix(root, st, label, docs):
    """The role x action matrix (P3): the table in the section COVERAGE.md anchors for P3, or
    else under a heading naming roles and actions. Returns (rows, where) or (None, why)."""
    body = None
    ents = coverage_entries(root, st, label) or {}
    if ents.get("P3") and ents["P3"]["na"] is None and ents["P3"]["sections"]:
        body = ents["P3"]["sections"][0][1][3]
        where = "%s#%s" % (ents["P3"]["sections"][0][0], slug(ents["P3"]["sections"][0][1][1]))
    else:
        for rel in docs:
            for _a, (_lvl, title, line, sbody) in sections(_read(root, rel) or "").items():
                if re.search(r"role.*(action|permission)|(authori[sz]ation|permission|access)\s+matrix", title, re.I):
                    body, where = sbody, "%s:%d" % (rel, line)
                    break
            if body is not None:
                break
    if body is None:
        return None, "no role x action matrix (P3): a table with a row per role and a column per action"
    rows = [ln for ln in body.splitlines() if re.match(r"^\s*\|", ln)]
    rows = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows if not re.match(r"^\s*\|[\s:|-]+\|?\s*$", r)]
    if len(rows) < 2 or len(rows[0]) < 2:
        return None, "the role x action matrix at %s has no table with roles and actions" % where
    return rows, where


def ears_lint(root, st, label):
    fails, minors = [], []
    docs = prd_docs(root, st)
    baseline = label == "B"
    if not docs:
        return ["no PRD (%s/02-*.md) to check" % doc_dir(st)], [], {}
    acs = []
    stories = {}
    nfrs = []
    for rel in docs:
        lines = _lines_no_code(_strip_comments(_read(root, rel) or ""))
        story = None
        for n, ln in enumerate(lines, 1):
            m = STORY_HEAD.match(ln)
            if m:
                story = m.group(1)
                stories.setdefault(story, [])
                continue
            m = NFR_HEAD.match(ln)
            if m:
                story = None
                body = []
                for ln2 in lines[n:]:
                    if HEADING.match(ln2):
                        break
                    body.append(ln2)
                nfrs.append((m.group(1), rel, n, ln + "\n" + "\n".join(body)))
                continue
            if HEADING.match(ln) and len(HEADING.match(ln).group(1)) <= 2:
                story = None
            a = AC_LINE.match(ln)
            if a and story:
                acs.append((story, a.group(1).upper(), rel, n, a.group("text").strip()))
    out_acs = []
    for story, ac, rel, n, text in acs:
        where = "%s:%d %s/%s" % (rel, n, story, ac)
        plain = re.sub(r"[*_`]", "", text).strip()
        if baseline and re.search(r"\(as-is, not EARS:\s*\S", plain):
            out_acs.append({"ac": "%s/%s" % (story, ac), "template": "as-is", "path": rel, "line": n})
            continue
        kind = next((k for k, rx in EARS if rx.match(plain)), None)
        if not kind:
            fails.append("%s does not match an EARS template (The/When/While/If ... then/Where ..., the <system> "
                         "shall <response>): %r" % (where, plain[:100]))
        v = VAGUE.findall(plain)
        if v:
            fails.append("%s uses vague term(s) %s; state a measurable response" % (where, ", ".join(sorted({x.lower() for x in v}))))
        if len(re.findall(r"\bshall\b", plain, re.I)) > 1:
            fails.append("%s is a compound requirement (more than one `shall`); split it" % where)
        stories.setdefault(story, []).append(kind)
        out_acs.append({"ac": "%s/%s" % (story, ac), "template": kind, "path": rel, "line": n})
    for story, kinds in sorted(stories.items()):
        if not kinds:
            fails.append("%s has no acceptance criteria" % story)
        elif "unwanted" not in kinds and not baseline:
            fails.append("%s has no unwanted-behaviour AC (`If <condition>, then the <system> shall ...`) (P16)" % story)
    for nid, rel, n, body in nfrs:
        if not UNIT.search(re.sub(r"^#+\s+NFR-\d+", "", body)):
            fails.append("%s:%d %s states no number with a unit (ms, %%, req/s, ...): an NFR must be measurable" % (
                rel, n, nid))
    if not baseline:
        rows, where = _matrix(root, st, label, docs)
        if rows is None:
            fails.append(where)
        else:
            head, body = rows[0], rows[1:]
            deny = 0
            for r in body:
                if len(r) < len(head):
                    r = r + [""] * (len(head) - len(r))
                for c, cell in zip(head[1:], r[1:]):
                    v = re.sub(r"[*_`]", "", cell).strip()
                    if ALLOW_CELL.match(v):
                        continue
                    if DENY_CELL.match(v):
                        deny += 1
                        continue
                    fails.append("role x action matrix (%s): %s / %s is %r; each cell is allow (✓) or deny (✗)" % (
                        where, r[0] or "?", c or "?", cell))
            if not body:
                fails.append("role x action matrix (%s) has no role rows" % where)
            elif deny == 0:
                fails.append("role x action matrix (%s) denies nothing: it must say who must not (P3)" % where)
    return fails, minors, {"acs": out_acs, "stories": len(stories), "nfrs": len(nfrs)}


# ------------------------------------------------------------------ cite-lint

CLAIM_TOPICS = ("R2", "R3", "R4", "R5", "R6", "R7", "R8", "R11", "R12", "R13", "R14")
FOOTNOTE_REF = re.compile(r"\[\^([\w-]+)\]")
FOOTNOTE_DEF = re.compile(r"^\s*\[\^([\w-]+)\]:\s*(.*)$")
LINK_TTL_DAYS = 30
LINK_TIMEOUT = 8.0
LINK_BUDGET = 90.0


def research_docs(root, st):
    base = doc_dir(st)
    out = []
    d = os.path.join(root, base)
    if os.path.isdir(d):
        out += ["%s/%s" % (base, f) for f in sorted(os.listdir(d)) if re.match(r"^01-.*\.md$", f)]
    cd = os.path.join(root, contract_dir(st, "1"))
    for a, _d, fs in os.walk(cd):
        out += [os.path.relpath(os.path.join(a, f), root) for f in sorted(fs)
                if f.endswith(".md") and f not in ("COVERAGE.md", "DISCOVERY.md")]
    return out


def links_cache(root):
    return os.path.join(root, ".sdlc", "cache", "links.json")


def _load_links(root):
    try:
        with open(links_cache(root)) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _probe(url):
    """HTTP status, or None when the host could not be reached (unknown, never a pass)."""
    if not re.match(r"^https?://", url):
        return None
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": "moadix-cite-lint/1"})  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=LINK_TIMEOUT) as r:  # noqa: S310 (http/https only, checked)
                return int(r.status)
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (403, 405, 501):
                continue
            return int(e.code)
        except (urllib.error.URLError, OSError, ValueError):
            if method == "HEAD":
                continue
            return None
    return None


def resolve_links(root, urls, write):
    """{url: status or None}. A gate run probes URLs not checked in the last LINK_TTL_DAYS and
    records them in .sdlc/cache/links.json; a feedback run reads the cache only."""
    cache = _load_links(root)
    now = time.time()
    out, changed = {}, False
    t0 = time.time()
    for u in sorted(set(urls)):
        e = cache.get(u) or {}
        if e.get("status") and now - float(e.get("checked") or 0) < LINK_TTL_DAYS * 86400:
            out[u] = int(e["status"])
            continue
        if not write or time.time() - t0 > LINK_BUDGET:
            out[u] = None
            continue
        st = _probe(u)
        out[u] = st
        if st is not None:
            cache[u] = {"status": st, "checked": now}
            changed = True
    if write and changed:
        p = links_cache(root)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".tmp", "w") as f:
            json.dump(cache, f, indent=1, sort_keys=True)
        os.replace(p + ".tmp", p)
    return out


def cite_lint(root, st, label="1", write_cache=False, today=None):
    """(fails, minors, info, unknown): unknown lists links whose status could not be learned."""
    fails, minors = [], []
    today = today or datetime.date.today()
    docs = research_docs(root, st)
    if not docs:
        if st and st.get("feature"):  # a feature's research additions are optional (Amendment 2, as built)
            return [], [], {"documents": 0}, []
        return ["no research document (%s/01-*.md) to check" % doc_dir(st)], [], {}, []
    urls = []
    footdefs = {}
    for rel in docs:
        lines = _lines_no_code(_strip_comments(_read(root, rel) or ""))
        for n, ln in enumerate(lines, 1):
            m = FOOTNOTE_DEF.match(ln)
            if m:
                footdefs[m.group(1)] = (rel, n, m.group(2))
            for u in URL.findall(ln):
                u = u.rstrip(".,;:")
                urls.append((u, rel, n))
                d = _parse_date(ln)
                if d is None and not (m and _parse_date(m.group(2))):
                    fails.append("%s:%d: %s has no retrieval date (YYYY-MM-DD) on its line" % (rel, n, u))
                elif d and d > today:
                    fails.append("%s:%d: the date %s is in the future" % (rel, n, d.isoformat()))
    for key, (rel, n, txt) in sorted(footdefs.items()):
        if not URL.search(txt) or not _parse_date(txt):
            fails.append("%s:%d: source [^%s] needs a URL and a date" % (rel, n, key))
    ents = coverage_entries(root, st, "1") or {}
    claims = 0
    for tid in CLAIM_TOPICS:
        e = ents.get(tid)
        if not e or e["na"] is not None:
            continue
        for frel, sec in e["sections"]:
            for k, ln in enumerate(sec[3].splitlines()):
                s = ln.strip()
                is_item = re.match(r"^(?:[-*]|\d+\.)\s+\S", s) or (re.match(r"^\|", s) and
                                                                     not re.match(r"^\|[\s:|-]+\|?$", s))
                if not is_item:
                    continue
                if re.match(r"^\|", s) and k + 1 < len(sec[3].splitlines()) and \
                        re.match(r"^\s*\|[\s:|-]+\|?\s*$", sec[3].splitlines()[k + 1]):
                    continue  # table header
                claims += 1
                ok = bool(URL.search(s) and _parse_date(s))
                for fn in FOOTNOTE_REF.findall(s):
                    if fn in footdefs and URL.search(footdefs[fn][2]) and _parse_date(footdefs[fn][2]):
                        ok = True
                if not ok:
                    sev = "legal" if tid == "R4" else "cost" if tid == "R7" else "research"
                    fails.append("%s line %d (%s): this %s claim has no source with a URL and a date: %r" % (
                        frel, sec[2] + k + 1, tid, sev, s[:90]))
    status = resolve_links(root, [u for u, _r, _n in urls], write_cache)
    unknown = []
    for u, rel, n in urls:
        code = status.get(u)
        if code is None:
            unknown.append("%s:%d %s" % (rel, n, u))
        elif code in (404, 410) or code >= 500:
            fails.append("%s:%d: %s does not resolve (HTTP %d)" % (rel, n, u, code))
    return fails, minors, {"urls": len(urls), "claims": claims, "documents": len(docs)}, unknown


# ------------------------------------------------------------------ critic schema


def schema():
    if "schema" not in _CACHE:
        with open(SCHEMA) as f:
            _CACHE["schema"] = json.load(f)
    return _CACHE["schema"]


def _type_ok(v, t):
    return {"object": isinstance(v, dict), "array": isinstance(v, list), "string": isinstance(v, str),
            "integer": isinstance(v, int) and not isinstance(v, bool), "boolean": isinstance(v, bool)}.get(t, False)


def validate_schema(v, s, where="CRITIC.json"):
    """The JSON Schema subset critic.schema.json uses: type, required, properties,
    additionalProperties false, enum, pattern, minLength, maxLength, items, maxItems,
    uniqueItems."""
    out = []
    if "type" in s and not _type_ok(v, s["type"]):
        return ["%s is not of type %s" % (where, s["type"])]
    if "enum" in s and v not in s["enum"]:
        out.append("%s is %r, not one of %s" % (where, v, ", ".join(map(str, s["enum"]))))
    if isinstance(v, str):
        if "minLength" in s and len(v.strip()) < s["minLength"]:
            out.append("%s is empty" % where if s["minLength"] == 1 else "%s is too short" % where)
        if "maxLength" in s and len(v) > s["maxLength"]:
            out.append("%s is longer than %d characters" % (where, s["maxLength"]))
        if "pattern" in s and not re.search(s["pattern"], v):
            out.append("%s %r does not match %s" % (where, v[:60], s["pattern"]))
    if isinstance(v, dict):
        for k in s.get("required") or []:
            if k not in v:
                out.append("%s has no %r" % (where, k))
        props = s.get("properties") or {}
        if s.get("additionalProperties") is False:
            extra = sorted(set(v) - set(props))
            if extra:
                out.append("%s has keys the schema does not allow: %s (findings only, never a verdict)" % (
                    where, ", ".join(extra)))
        for k, sub in props.items():
            if k in v:
                out += validate_schema(v[k], sub, "%s.%s" % (where, k))
    if isinstance(v, list):
        if "maxItems" in s and len(v) > s["maxItems"]:
            out.append("%s has more than %d items" % (where, s["maxItems"]))
        if s.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in v}) != len(v):
            out.append("%s has duplicate items" % where)
        if "items" in s:
            for i, x in enumerate(v):
                out += validate_schema(x, s["items"], "%s[%d]" % (where, i))
    return out


def _quote_in(root, hd, citation, quote):
    m = re.match(r"^(?P<path>[^:\s][^:]*):(?P<a>\d+)(?:-(?P<b>\d+))?$", citation or "")
    if not m:
        return False
    rc, text = _git(root, "show", "%s:%s" % (hd, m.group("path")))
    if rc != 0:
        return False
    lines = text.splitlines()
    a, b = int(m.group("a")), int(m.group("b") or m.group("a"))
    win = " ".join(lines[max(0, a - 3):min(len(lines), b + 2)])

    def norm(s):
        return re.sub(r"\s+", " ", re.sub(r"[*_`>|#]", " ", s)).strip().lower()
    return norm(quote) in norm(win)


FIX_CUT = " [... cut by the gate: the fix ran %d characters over the %d-character limit]"


def truncate_fixes(ev):
    """0.8.1 (task-tracker MF-52): a finding's fix longer than the schema's limit is cut to the limit, ending with a
    marker that says so, in place; the run's findings are read as findings instead of the whole file failing the schema
    ("findings[3].fix is longer than 1000 characters" dropped four BLOCKERs). Returns one note per cut fix."""
    try:
        lim = int(schema()["properties"]["findings"]["items"]["properties"]["fix"]["maxLength"])
    except (KeyError, TypeError, ValueError):
        return []
    found = ev.get("findings") if isinstance(ev, dict) else None
    out = []
    for i, f in enumerate(found if isinstance(found, list) else []):
        fix = f.get("fix") if isinstance(f, dict) else None
        if isinstance(fix, str) and len(fix) > lim:
            mark = FIX_CUT % (len(fix) - lim, lim)
            f["fix"] = fix[:lim - len(mark)].rstrip() + mark
            out.append("finding %s: its fix was %d characters; the gate kept the first %d and marked the cut "
                       "(the limit is %d)" % (f.get("id") or "#%d" % (i + 1), len(fix), lim - len(mark), lim))
    return out


FINDING_AT = re.compile(r"^CRITIC\.json\.findings\[(\d+)\]")
FINDING_PROBLEM = re.compile(r"^finding (\S+?)(?=: | names )")


def critic_check(root, st, label, ev, hd, citation_problem, active_waivers, run=None):
    """(problems, blocking, info) for the gap critic's CRITIC.json: the schema, every topic of
    the phase (and every carry addressed to it) checked, each finding's topic one of them, its
    citation resolving at the reviewed commit and its quote found there. BLOCKERs block; MAJORs
    block unless the finding is WAIVEd (`gap-critic.<GC id>`, 0.7.0); a CARRY must meet the hard
    rules (gate/critic.py) and blocks only when the operator UNCARRYs it; MINORs go to the
    operator's file. `run` is the gate's archive of this evidence (critic.ingest): stable ids,
    late findings, regressions."""
    from . import critic
    cut = truncate_fixes(ev)  # 0.8.1 (task-tracker MF-52): a long fix is cut with a marker, never the whole file refused
    # 0.9.3 (task-tracker MF-79, design §11.2): a problem of one finding drops that finding (named under `dropped`);
    # only a problem of the file as a whole fails the evidence
    per_index, probs = {}, []
    for pr in validate_schema(ev, schema()):
        m = FINDING_AT.match(pr)
        if m:
            per_index.setdefault(int(m.group(1)), []).append(pr[len(m.group(0)):].strip() or pr)
        else:
            probs.append(pr)
    feature = bool(st and st.get("feature"))
    want = {t for t, _ in topics(label, feature)}
    cin = {cid for cid, _c in critic.carries_in(st, label, active_waivers)}
    if ev.get("phase") != str(label):
        probs.append("phase %r, expected %r" % (ev.get("phase"), str(label)))
    checked = set(ev.get("topics_checked") or []) if isinstance(ev.get("topics_checked"), list) else set()
    miss = sorted(want - checked)
    if miss:
        probs.append("topics_checked misses %s: a gap critic checks every topic of the phase" % ", ".join(miss))
    miss = sorted(cin - checked)
    if miss:
        probs.append("topics_checked misses the carried item(s) %s: a gap critic checks every carry addressed to the "
                     "phase" % ", ".join(miss))
    run = run or {"map": {}, "late": [], "regressions": [], "problems": [], "prints": {}}
    per_id = {}
    for pr in run.get("problems") or []:
        m = FINDING_PROBLEM.match(pr)
        if m:
            per_id.setdefault(m.group(1), []).append(pr[len("finding %s" % m.group(1)):].lstrip(": ") or pr)
        else:
            probs.append(pr)
    dropped = []
    frozen_runs, sev_set = run.get("frozen") or {}, run.get("severity") or {}
    frozen_minor, frozen_blockers, severity_notes = [], [], []
    uncarried = set((st or {}).get("_uncarried") or [])
    at_cap = False
    if run.get("n"):
        from . import runcap
        with contextlib.suppress(Exception):
            at_cap = runcap.at_cap(root, st or {}, label, run)
    prios = None
    blocking, majors, minors, waived, carried, lapsed = [], [], [], [], [], []
    for i, f in enumerate(ev.get("findings") or []) if isinstance(ev.get("findings"), list) else []:
        fprobs = list(per_index.get(i) or [])
        if not isinstance(f, dict):
            dropped.append("#%d: %s" % (i + 1, "; ".join(fprobs) or "not an object"))
            continue
        fid = str(f.get("id") or "#%d" % (i + 1))
        tid = str(f.get("topic") or "")
        gid = run["map"].get(fid)
        fprobs += per_id.get(fid) or []
        if tid not in want and tid not in cin:
            fprobs.append("topic %r is not a topic of phase %s nor a carry addressed to it" % (tid, label))
        why = citation_problem(f.get("citation"))
        if why:
            fprobs.append(why)
        elif f.get("quote") and not _quote_in(root, hd, str(f.get("citation")), str(f.get("quote"))):
            fprobs.append("its quote is not at %s (evidence must quote the document)" % f.get("citation"))
        if fprobs:
            dropped.append("%s %s (%s)%s: %s%s" % (
                fid, f.get("severity"), tid, " [%s]" % gid if gid else "", "; ".join(fprobs)[:400],
                " -- a BLOCKER, not counted: the critic raises it again, correctly formed, on its next run"
                if f.get("severity") == "BLOCKER" else ""))
            continue
        sev = f.get("severity")
        if gid in sev_set:  # 0.7.2 (§10.3, ruling A3): the claim table's severity, from claim_class and decision
            severity_notes.append("%s %s: severity %s set by the uncited-claim rule (the critic said %s)" % (
                fid, gid, sev_set[gid], sev))
            sev = sev_set[gid]
        tags = []
        if gid in (run.get("late") or []):
            tags.append("late")
        if gid in (run.get("regressions") or []):
            tags.append("regression")
        line = "%s %s (%s)%s%s: %s" % (sev, fid, tid, " [%s]" % gid if gid else "",
                                       " [%s]" % ", ".join(tags) if tags else "", str(f.get("quote") or "")[:100])
        if f.get("fix"):
            line += " -> fix: %s" % str(f["fix"])[:120]
        fp = (run.get("prints") or {}).get(gid)
        oos = gid in frozen_runs
        if oos and sev not in ("BLOCKER", "MAJOR", CARRY_SEV):
            # 0.10 (item 2): a new finding on text unchanged since the run's scope base keeps its severity; a MINOR
            # there goes to the MINOR file, tagged out-of-scope
            frozen_minor.append("[out-of-scope] %s (%s)" % (line, frozen_runs[gid]))
            continue
        if oos and sev == "BLOCKER":
            line += " [out-of-scope, still blocking]"
        if sev == CARRY_SEV:
            if prios is None:
                prios = critic.story_priorities(root, st)
            cp = critic.carry_problems(root, st, label, f, prios)
            probs += cp
            if gid and gid in uncarried:
                sev = "MAJOR"
                line = "MAJOR (uncarried by the operator) " + line[len(CARRY_SEV) + 1:]
            elif not cp:
                carried.append("%s -> phase %s (%s, %s)" % (line, f.get("to"), f.get("defer_rule"), f.get("class")))
                continue
        if sev == "BLOCKER":
            blocking.append(line)
        elif sev == "MAJOR":
            covered, lapse = critic.waiver_covers(root, st, label, gid, tid, fp, active_waivers) if gid else (False, None)
            if lapse:
                lapsed.append(lapse)
            if covered:
                waived.append(line)
            elif gid and gid not in uncarried and not critic.protected(f) and (oos or at_cap):
                # 0.10 (item 2): carried by the gate as a MAJOR (never to the MINOR file); the closing line records it
                carried.append("AUTO-CARRY %s -> %s (%s)" % (line, critic.auto_target(st, label, f), (
                    "out of scope: %s" % frozen_runs[gid]) if oos else "the phase's critic runs are used up"))
            else:
                majors.append((line, gid))
        elif sev == "MINOR":
            minors.append(line)
    big = len(blocking) + len(majors) + len(waived) + len(carried)
    note = None
    if carried and big and len(carried) / float(big) > critic.rules()["carry_note_ratio"]:
        note = ("this run carries %d of its %d MAJOR-or-worse findings (more than %d%%); the operator may UNCARRY any "
                "of them" % (len(carried), big, int(critic.rules()["carry_note_ratio"] * 100)))
    minors += frozen_minor + severity_notes + cut
    info = {"blockers": blocking, "majors": [m for m, _g in majors], "minors": minors, "waived": waived,
            "frozen": len(frozen_minor), "frozen_blockers": frozen_blockers,
            "carried": carried, "lapsed": sorted(set(lapsed)), "late": list(run.get("late") or []),
            "regressions": list(run.get("regressions") or []), "carry_note": note, "dropped": dropped,
            "topics": len(want), "findings": len(ev.get("findings") or [])}
    return probs, blocking + ["%s (WAIVE %s.%s with a reason, or fix it)" % (
        m, CRITIC, g or "<GC id>") for m, g in majors], info


# ------------------------------------------------------------------ the phase's lints


def lints_for(label, feature=False):
    """The lints the gate runs for a phase (in this order)."""
    out = ["coverage", "discovery", "adr", "trace"]
    if label in ("2", "B"):
        out.append("ears")
    if label == "1":
        out.append("cite")
    return out


def run(root, st, label, which=None, write_cache=False):
    """[(lint, fails, minors, info, unknown)]."""
    feature = bool(st and st.get("feature"))
    out = []
    for lint in which or lints_for(label, feature):
        unknown = []
        if lint == "coverage":
            f, m, i = coverage_lint(root, st, label)
        elif lint == "discovery":
            f, m, i = discovery_lint(root, st, label)
        elif lint == "adr":
            f, m, i = adr_lint(root, st, label)
        elif lint == "trace":
            f, m, i = trace_lint(root, st, label)
        elif lint == "ears":
            f, m, i = ears_lint(root, st, label)
        elif lint == "cite":
            f, m, i, unknown = cite_lint(root, st, label, write_cache=write_cache)
        else:
            raise ValueError("unknown lint %r" % lint)
        out.append((lint, f, m, i, unknown))
    return out


def opcmd_usage(verb):
    """The operator command's form as the gate parses it (gate/opcmd.py USAGE): the one source for
    every place that shows a command (task-tracker MF-9, MF-13)."""
    sys.path.insert(0, os.path.dirname(GATE_DIR))
    from gate import opcmd
    return opcmd.USAGE[verb]


def size_collapses(size):
    """Phases profiles.yaml lets a product of `size` collapse."""
    prof = _yaml(os.path.join(GATE_DIR, "config", "profiles.yaml"))
    return [str(e.get("phase")) for e in ((prof.get("sizes") or {}).get(size) or {}).get("collapse") or []]


def ruling_retires(profile, label):
    """True when a platform profile retires phase `label`: the phase is not in its active_phases AND
    the profile declares it not applicable (a `not_applicable` entry for that phase, with a reason).
    Both, so a phase merely missing from the list (12, the retro) is never retired by a ruling."""
    active = [str(x) for x in (profile or {}).get("active_phases") or []]
    return bool(active) and str(label) not in active and any(
        str(na.get("phase")) == str(label) and str(na.get("reason") or "").strip()
        for na in (profile or {}).get("not_applicable") or [])


def ruling_retired():
    """{phase label: [rulings]} for each product phase a platform ruling's profile leaves out of its
    active_phases (computed from profiles.yaml and the phase table, never a hardcoded label)."""
    sys.path.insert(0, os.path.dirname(GATE_DIR))
    from gate import pathmap
    prof = _yaml(os.path.join(GATE_DIR, "config", "profiles.yaml"))
    out = {}
    for _pid, lab, _name, _globs in pathmap.PHASES:
        rs = [name for name, e in (prof.get("profiles") or {}).items() if ruling_retires(e, lab)]
        if rs:
            out[lab] = rs
    return out


def size_definition(size):
    """The one definition of a size (task-tracker MF-2): coverage-topics.yaml `sizes.<size>.profile`.
    profiles.yaml points here instead of keeping its own."""
    return str(((catalogue().get("sizes") or {}).get(size) or {}).get("profile") or "")


def _app_origin_example():
    """The gate's app origin for live.port 3000 (gate/confined.py app_origin, the one value every live gate uses)."""
    from gate import confined
    return confined.APP_HOST, confined.app_origin(3000)


def _waiver_fields():
    from . import opcmd
    return list(opcmd.WAIVER_FIELDS.items())


def coverage_doc():
    """commands/coverage.md, generated from the catalogue (tests/inc7 checks the file matches)."""
    cat = catalogue()
    L = ["---",
         "description: How the MOADIX cross-phase contract works in every phase (COVERAGE.md, DISCOVERY.md, ADRs, the "
         "gap critic, the size rule) and the coverage topics of each phase. Changes no gate state.",
         "---",
         "<!-- Generated from gate/config/coverage-topics.yaml by gate/contract.py coverage_doc(). Do not edit. -->",
         "Every phase (Baseline and feature cycles too) leaves three things beside its documents, in `sdlc/<label>/` "
         "(`sdlc/features/<id>/<label>/` in a feature cycle). The gate checks them. For feedback before you commit, "
         "run a linter from the product root: `python3 -I \"${CLAUDE_PLUGIN_ROOT}/gate/contract.py\" <lint> . <phase>` "
         "(`${CLAUDE_PLUGIN_ROOT}` is the moadix plugin directory; <lint> is coverage, discovery, adr, trace, ears or "
         "cite). It prints FAIL and MINOR lines; only the gate's own run counts.",
         "",
         "1. **Discovery, in rounds.** Ask the operator in rounds, not one question per message:",
         "   - A round holds only questions that do not depend on each other. A question whose options depend on "
         "another answer waits for the next round.",
         "   - Each question has 2-4 lettered options (A-D) and your recommendation with one line of why. A question "
         "of fact (the operator's tax status, where they deliver) has options but no recommendation: say so.",
         "   - The operator answers the whole round in one line, for example `Q-4 B, Q-5 A, Q-6 C`.",
         "   - Ask as many rounds as the phase needs. Never guess an answer to avoid asking; an assumption the "
         "operator did not confirm is a question for the next round.",
         "",
         "   Log each answer in `DISCOVERY.md` (the format is the same whatever the round):",
         "",
         "   ```",
         "   ## Q-1: <the question>",
         "   - A: <option>",
         "   - B: <option>",
         "   Recommendation: B, <why>",
         "   Chosen: B",
         "   ```",
         "",
         "   For a question of fact, the recommendation line is `Recommendation: none (question of fact)`. If the "
         "phase raises no question, write `No questions: <why>`. Q-n IDs are never reused.",
         "2. **Coverage.** `COVERAGE.md` lists every topic ID of the phase (below), each as `- <ID>: [title](../NN-doc.md"
         "#section)` pointing at the section that covers it, or `- <ID>: N/A: <reason>`. coverage-lint refuses a "
         "missing or duplicated ID, an anchor that does not resolve, a hollow section, and an empty, boilerplate or "
         "copied reason. The gate keeps a pre-filled skeleton at `.sdlc/coverage/<scope>-<label>-COVERAGE.md`: copy "
         "it and fill it in.",
         "3. **Decision records.** Each decision is `adr/ADR-nnn-<slug>.md` (MADR): `# ADR-nnn: <decision>`, then "
         "`## Context`, `## Alternatives` (at least two), `## Criteria`, `## Decision`, `## Consequences`, "
         "`## Sources` (each with a URL and a date, YYYY-MM-DD). A superseding record says `Supersedes: ADR-nnn`.",
         "",
         "**Trace IDs.** Every downstream ID cites an existing upstream ID in its own section or item (trace-lint): "
         "B-/BR-/BG- -> R- -> P-/US-(/AC-) -> H-/ADR- -> TH-/SR- -> SEC- -> L- -> U- -> V- -> T- (task) -> TS- -> "
         "LV-/RG-/CL- -> RL- -> STR- -> RT-. An ID is defined once (a heading or a bold list item; a row of a table whose first column is "
         "`ID` is a register entry), never reused, and never deleted once a phase was approved: mark it withdrawn.",
         "",
         "**Phase 2** (ears-lint): each acceptance criterion is EARS (`The <system> shall ...`, `When <trigger>, the "
         "<system> shall ...`, `While <state>, ...`, `If <condition>, then the <system> shall ...`, `Where <feature>, "
         "...`), one `shall`, no vague words (fast, user-friendly, appropriate, etc., TBD, should, ...); every story "
         "has an `If ..., then ...` AC; every NFR has a number and a unit; the role x action matrix (P3) marks every "
         "cell allow or deny and denies something. **Phase 1** (cite-lint): every URL carries a retrieval date on its "
         "line, every research claim has a source, and every link resolves.",
         "",
         "**The gap critic.** When the phase is committed, launch `moadix:gap-critic` (the gate writes its brief). Its "
         "findings are BLOCKER (refuses APPROVE, cannot be waived), MAJOR (refuses APPROVE until fixed or waived by "
         "the operator), MINOR (a file for the operator) or CARRY (below the phase's depth: recorded for the later "
         "phase its defers rule names; never blocks this phase). The operator's waiver line is exactly `%s`, with "
         "`gap-critic.<GC id>` as the id; one WAIVE may name several, comma-separated; owner, scope and expiry default "
         "to operator, the finding's document and 30 days. To keep a phase to one code, write the waivers you "
         "propose to `.sdlc-proposals/waivers.yaml` (`waivers:` entries with `id` and `reason`, optionally `owner`, "
         "`scope`, `expiry`): REVIEW shows them, and `APPROVE <phase> WITH-WAIVERS <code>` approves the phase and "
         "records exactly those waivers under that one code (a proposal naming a BLOCKER or an unknown id refuses the "
         "whole command). The gate gives every finding "
         "a stable id, `GC-<phase>-<n>`: the brief says which ids the run's new findings will get, and the critic's "
         "final message lists `C<k> = GC-...`, so a WAIVE can be typed before REVIEW. The next brief lists earlier "
         "findings with what happened to each (waived, carried, ruled, fixed?, open), so findings converge. A waiver "
         "binds one finding and lapses when the cited text changes. To rule on a finding in the log, write `Rules: "
         "GC-<phase>-<n>` in the Q-n or ADR that decides it. Fix the documents, commit, and launch it again. It "
         "never passes a phase. Runs 1 and 2 of a phase are full reviews; from run 3 a run reviews only the earlier "
         "findings and the sections changed since the previous run, and a new finding on a section unchanged since "
         "run n-2 counts only as a security, privacy, tenant-isolation or upstream-contradiction BLOCKER (otherwise "
         "it goes to the MINOR file, tagged frozen). An uncited claim is a BLOCKER only when it is a legal, cost, "
         "security or feasibility claim a decision depends on; cite the source's sentence for such a claim, because "
         "the critic has no network and judges support only from quoted text. Its result is tied to the documents it read: a fix commit to them needs a new run "
         "before APPROVE, so plan on at least two runs for a phase with a BLOCKER. A verifier's result stays current "
         "while its document set is byte-identical to the commit it reviewed: committing other files does not make "
         "it stale." % opcmd_usage("WAIVE"),
         "",
         "**Depth and carries.** Each phase below lists what it decides and what it defers (to which phase). A gap "
         "that matches no defers rule is judged at the current phase exactly as before; decides wins every overlap; "
         "nothing about security, privacy or tenant isolation is carried past phase 9. On APPROVE or PROCEED-PAST "
         "the gate records the phase's carries in the ledger as `CARRY-<phase>-<n>`. The target phase's COVERAGE.md "
         "lists each one addressed to it (`- CARRY-0-3: [section](../NN-doc.md#anchor)` or `N/A: <reason>`; the "
         "gate's skeleton pre-lists them). A carry left open after its target phase closes blocks the release; the "
         "operator may close it with `WAIVE CARRY-<phase>-<n> ...` and a reason (never a security, privacy or "
         "tenant-isolation one) or pull a carry back with `UNCARRY <GC id or CARRY id> <code>`.",
         "",
         "**The size rule.** The size and platform ruling come from B19 (the BRD's `- **Size:**` and `- **Target "
         "Platform Ruling:**`). Topics N/A by default at that size may stay `N/A: size-default` (the skeleton fills "
         "in the canned reason); `partial` defaults still need a section. The operator can turn a default back on or "
         "rule a topic N/A through `ADOPT` of `.sdlc-proposals/config/coverage-overrides.yaml` (`turn_on: [ID]`, "
         "`na: [{topic: ID, reason: ...}]`); then write `N/A: operator`.",
         "",
         "**Collapsing a phase.** At size S the operator may instead collapse phases %s (`%s`), recorded with the "
         "reason and the checks that will not run; a collapsed phase needs no COVERAGE.md and no critic run. When "
         "such a phase is not collapsed, its topics follow the size rule below. A phase the platform ruling leaves "
         "out (%s) collapses the same way at any size." % (
             ", ".join(size_collapses("S")) or "none", opcmd_usage("COLLAPSE"),
             "; ".join("%s under %s" % (lab, " and ".join(rs)) for lab, rs in ruling_retired().items()) or "none"),
         "",
         "**XS (feature cycles only).** A feature may declare `- **Size:** XS` in its BRD additions: phases %s "
         "collapse the same way, and its coverage bars are size S's. XS is a claim the gate checks on the feature's "
         "real diff whenever your turn ends and in REVIEW: at most 5 files outside the documents; no migration, SQL "
         "or schema file; no API contract; no auth, payment or tenancy module; no new dependency; no new page or "
         "screen. A broken claim makes the feature S for good: the gate records `RECLASSIFY` (countersigned by the "
         "next operator code) and reopens the first phase XS skipped that S runs, so it is done. A small fix to a "
         "released product's promised behaviour is a hotfix instead (`/moadix:hotfix`)." % (
             ", ".join(size_collapses("XS")) or "none"),
         "",
         "**A hotfix pauses the feature.** When the operator types HOTFIX during a feature, the feature is "
         "paused where it stands (commit its work first: HOTFIX is refused on an uncommitted tree). The gate moves "
         "the work tree to branch `hotfix/<id>` at the last release, keeping its own state; the hotfix holds only its "
         "fix, never the feature's commits. The hotfix's APPROVE 11 puts the work tree back on the feature's branch "
         "and the gate merges `hotfix/<id>` into it. If that merge conflicts, the gate aborts it and the feature owes "
         "the hotfix: no phase of the feature closes (APPROVE, COLLAPSE, PROCEED-PAST, the gate's own AUTO-CLOSE) "
         "until HEAD holds the hotfix's release commit or its change, so port the change and its test by hand. Never "
         "check out, merge or rebase yourself. The hotfix's follow-up, `sdlc/hotfixes/<id>/12-*.md`, stays writable "
         "while the feature runs; the operator approves it with `APPROVE 12 HF-<id> <code>`.",
         "",
         "**Phase 13, Operate.** From the product's first release, `sdlc/operate/` is writable in every "
         "scope: `13-operate.md` (OP1 SLOs with alert thresholds, OP2 synthetic checks of the top three journeys, OP3 "
         "error tracking and a dated deliberate-error test, OP6 the restore drill, OP8 the cost review, OP9 feedback "
         "items, OP10 the tool-pin and Claude Code review, each review on a stated cadence) and "
         "`incidents/INC-n.md` (OP4; OP5 a postmortem for a resolved SEV1 or SEV2). The gate reads them as committed "
         "when the operator sends STATUS or opens a session, and runs OP7 itself (OSV and Trivy on the released "
         "commit, at least every 30 days). Items appear in STATUS; only an open SEV1 incident blocks FEATURE. See "
         "`/moadix:operate`.",
         "",
         "**Docker runs outside the sandbox only as the whole command.** The policy lets a command that starts with "
         "`docker` reach the Docker engine only when it is the entire command: no `cd`, `&&`, `;`, pipe, environment "
         "prefix or script around it (in any other form the socket is refused: `connect: operation not permitted`). "
         "Use docker's own flags instead of `cd`: `docker compose --project-directory app -f app/compose.yaml up -d`, "
         "`docker build -f app/Dockerfile app`, `docker run --rm -w /work <image> <command>`, `docker exec -w /app "
         "<container> <command>`, and `--env-file <file>` instead of an environment prefix. One docker command per "
         "Bash call. The same holds for every command the policy runs outside the sandbox (docker, gh, firebase): "
         "the hook refuses one with anything around it. Docker's CLI is allowlisted (no plugin subcommands, no "
         "`buildx bake`, no `--config`, `--context` or `-H`, no Compose provider service or remote include); `gh pr "
         "create` names `--head`, `--title` and `--body`; `firebase deploy` names `--only` from hosting, firestore, "
         "storage and database.",
         "",
         "**End-to-end tests run through `/moadix:run-tests`.** Playwright runs inside the sandbox (0.11), where it "
         "cannot reach the app. `/moadix:run-tests` runs the `ui` targets of product-tests.yaml in a live run: the "
         "gate starts the app in its confined runner and runs them there. The Playwright MCP's browser tools stay "
         "available where the phase allows them; `browser_run_code_unsafe` is refused (it runs code outside the "
         "sandbox).",
         "",
         "**Live gates: the app's origin.** Every gate that talks to the running app (Schemathesis, ZAP, Lighthouse "
         "CI, axe) reaches it at one origin the gate owns, `http://%s:<port>` (product-tools.yaml `live.port`), and "
         "uses it for its URL, its Host header and, where it sends one, its Origin header. In the gate test stack "
         "(`live.compose`), set `APP_ORIGIN` (or the product's own allowed-origin setting) to exactly that value, "
         "for example `APP_ORIGIN: %s` for port 3000, and allow no other host. `.localhost` is a secure context over "
         "plain http, so `Secure` and `__Host-` cookies work there unchanged." % (
             _app_origin_example()[0], _app_origin_example()[1]),
         "",
         "**Phase 9: SEC headings and test-fixture secrets.** In `09-security-report.md`, a `### SEC-nnn` heading "
         "verifies the threat model's SEC-ID: trace-lint reads it as a reference, not a second definition. A gitleaks "
         "hit is high and cannot be waived. When one is a test fixture (a throwaway password in `tests/` or a "
         "`fixtures/` directory, never under `src/`), propose an entry per finding in "
         "`.sdlc-proposals/config/product-tools.yaml` for the operator to review and ADOPT: `gitleaks: allow: - "
         "{fingerprint: \"<commit>:<path>:<rule>:<line>\" (history) or \"<path>:<rule>:<line>\" (tree), path: "
         "<path>, reason: \"<why it is not a credential>\", fixture: true}`. check-gitleaks prints each finding's "
         "fingerprint. A whole rule or path is never allowlisted; REVIEW lists every finding the allowlist lets "
         "through. A quote of such a fixture's value in another tracked file (a findings log, a README; never under "
         "`src/`, never configuration) takes an entry with `same-value-as: \"<the tests/ fixture entry's "
         "fingerprint>\"` in place of `fixture: true`; the gate applies it only when the quoted value is that "
         "fixture's. check-security's own secret scan applies the same allowlist. **Schemathesis:** an operation "
         "whose contract documents a refusal status ST201 does not count (413 for a body over the limit) is accepted "
         "by `schemathesis: refusal-statuses: [413]` in the same file, adopted the same way. **Image "
         "vulnerabilities:** check-trivy scans the images declared under `images:` (bases) and every image the gate "
         "builds from the product's Dockerfiles: the root `Dockerfile` (the shipped image), each `build:` of "
         "`live.compose`, and each Dockerfile under `tests/gate/`. Each is built as the live gates build it (FROM "
         "pinned by digest, the same build network), scanned before the run is cleaned up and recorded by its image "
         "ID in `trivy-built.json`; a Dockerfile the gate cannot build fails. Declaring a base never exempts what is "
         "built on it. check-trivy fails on a High or Critical that has a fixed version (never waivable: update the "
         "image). One with no fixed version is residual risk: the gate lists it in `trivy-unfixed.json` (CVE, "
         "package, image digest, scan date), REVIEW 9 lists every one, and the operator accepts them only by "
         "APPROVE 9, whose ledger line records the set. check-trivy passes an unfixed finding only when the last "
         "APPROVE 9 recorded it: for a declared image by CVE, package and the image's pinned digest; for a built "
         "image by CVE, package, installed version and Dockerfile path, since a built image's ID changes on every "
         "run (the run's label is in its config). A new one, or a new installed version, fails until the next "
         "APPROVE 9. Text you write never accepts anything: "
         "describe each one under `## Residual risk` in `09-security-report.md` as documentation. Every scan "
         "checks again, so one that gets a fix fails from then on.",
         "",
         "**Phase 8: exempted acceptance criteria.** An acceptance criterion no test can verify here is exempted in "
         "`.sdlc-proposals/config/traceability-exemptions.yaml` (ADOPT): `{kind: untested-story, story: US-001, "
         "reason: ...}` for a whole story, or `{kind: untested-ac, ac: US-001/AC-2, reason: ...}` for one criterion. "
         "The ac-coverage-critic's check (check-verifiers) then accepts it with no test and prints it as exempt.",
         "",
         "**Phases that close themselves.** When the operator has adopted "
         "`.sdlc-proposals/config/autonomy.yaml` (`auto_close: on`, `auto_collapse: on`, optional `collapse_by_size: "
         "[...]`, and always `auto_reopen: on` in the same proposal, so it is one ADOPT; also when you propose "
         "it again for a product that adopted autonomy before), the gate closes a phase that is not a mandatory gate (0, 2, 6, 11, 11b, 12, B) by itself once its "
         "validators pass on your last commit and nothing awaits the operator. You never ask for it: commit, end your "
         "turn, and REVIEW says `Auto-close: ready` or why not. A carry addressed to the phase is settled by a section "
         "in COVERAGE.md (never by N/A, which is the operator's UNCARRY). A commit that deletes or skips a test, drops "
         "or widens an assertion, loosens a threshold or timeout, narrows a scan or mutation scope, or adds an "
         "allowlist entry or inline suppression is flagged (REVIEW and the gap critic's brief list each one). A flag "
         "keeps the phase open until an ADR names that commit (7 or more hex digits) and says why the check did not "
         "lose anything it needs; never loosen a check to make a fix pass.",
         "",
         "**The decision inbox.** Never stop for a decision outside the operator's "
         "policies. Take the strictest option, apply it, and propose the item in "
         "`.sdlc-proposals/inbox/<name>.yaml`: `phase`, `kind` (finding, broken-check, risk, unknown, carry, "
         "collapse, proposal, business, budget, builder, auto-refused), `what` (with path:line), `evidence` (a list), "
         "`choice` (the strict option you applied), `options` (a list of `{key, effect, text}`, the strict one first "
         "with effect `strict`; other effects: waive, proceed-past, accept-risk, wider-reading, other), "
         "`recommendation` (an option key), `why`, `blocks` (nothing, all, or phase <label>), and where it applies "
         "`check` (the failing validator), `finding` (the id WAIVE would name), `severity` (required on finding and "
         "broken-check items: BLOCKER, MAJOR, MINOR, critical, high, medium, low or info), `security`, `risk` "
         "(unfixed-image), plus `extra-run` among the effects on a gap-critic finding. A MINOR, low or info item is "
         "never filed: the gate carries it (`.sdlc/carried.md`), so do not wait on it. "
         "The gate takes the rest in at the end of your turn as `D-n` (read `.sdlc/DECISIONS-PENDING.md`; "
         "REVIEW names a proposal it refused). The operator answers with `DECIDE <code>`. A business question gets "
         "the narrower reading, recorded as an assumption, never a decision. Strictest options: an unfixable finding "
         "stays open; a check you believe is broken is not passed (kind broken-check, naming the defect and showing "
         "the product meets the check's intent); a risk outside the policy is not accepted; an UNKNOWN counts as "
         "FAIL. Under the fix-all policy a MAJOR is never waived; under no-skipping PROCEED-PAST is refused unless a "
         "DECIDE ruled the check broken. Work on what does not depend on the item; stop only when every remaining "
         "path depends on one (/moadix:request-review says how the gate holds a stop while work is left). **Fix before escalating:** on any finding, first try to fix it, re-run the checks and re-verify. An item that offers a "
         "waiver or a PROCEED-PAST lists every attempt: `attempts: [{fix, rerun, failed}]` (what you changed, the "
         "checks you ran again, why it did not clear the finding; optionally `commit`). Under fix-all an item never "
         "offers a MAJOR for waiver.",
         "",
         "**AUTO-REOPEN.** When the operator has adopted "
         "`auto_reopen: on` in autonomy.yaml, you may reopen an earlier closed phase without a code when a "
         "correction belongs there. Write one request, `.sdlc-proposals/reopen/<name>.yaml`: `phase`, `finding` (a "
         "verifier or critic finding `<role>.<id>`, SF-n, SEC-nnn, CARRY-..., a validator failing in the current "
         "phase, or an open inbox item D-n; for phase 4 also `new-risk:<slug>` with `evidence`), `why`, `paths` "
         "(every file the fix will change), `attempts` (the fix cycles already tried) and, only when the fix lane "
         "would apply, `why_not_lane`. The gate takes it at the end of your turn. It refuses a mandatory gate (0, 2, "
         "6, 11, 11b, 12, B), a path that is not the target phase's own or is also a mandatory gate's (the PRD's "
         "acceptance criteria and the UX decisions are never changed this way), a collapsed phase, an item the "
         "operator answered, and a fourth correction cycle for the same issue (R6: each reopen and each listed "
         "attempt is one cycle). A refusal becomes an inbox item the gate writes (kind auto-refused, with the "
         "history); a malformed request stays and REVIEW says why. Prefer the fix lane when it applies. The reopened "
         "phase closes by itself only if its commits since the reopen changed just the declared paths and its own "
         "`sdlc/<label>/` files. **Phase 4:** you may reopen it, including for a new risk the implementation "
         "revealed; add or strengthen SEC-IDs, never remove or weaken one. When phase 4 closes again the gate "
         "compares its threat model with the one it last closed on: a SEC-ID removed, a severity lowered, a "
         "mitigation, threat, trust boundary or STRIDE category dropped or rewritten (rather than extended), or a "
         "SEC-ID added (or whose severity rose) that is critical or high and not mitigated, or that states no "
         "`**Severity:**`, "
         "keeps phase 4 open for the operator: propose an inbox item (kind risk). A check ruled broken never passes "
         "a phase 4 you reopened.",
         "",
         "**The fix lane.** In phases 8, 9, 10a, 10b and 10c you fix the defect you "
         "find in phase 7's code without REOPEN 7: you may write phase 7's code paths and the tests (never phase 7's "
         "documents). Record the defect first (DEF-n in the defect register in phases 8 and 10; SF-n, SEC-n or the "
         "CVE in the phase 9 report), then commit the fix together with a test that fails without it, one defect per "
         "commit, with the trailer `Fix-Lane: <entry>`. A dependency override, lockfile change or Dockerfile pin may "
         "instead carry `Fix-Lane-Check: <validator id>`, naming the check that failed before it. A lane commit "
         "changes at most 10 files and 300 lines, never adds a runtime dependency (package.json: devDependencies and "
         "overrides only), and touches an auth, payment or tenancy module only after the operator's WAIVE "
         "FIX-LANE-<commit>. check-lane-<phase> runs your tests on the parent and on the commit; phase 7's code "
         "reviewer reviews the lane's files before the phase closes. A larger change is REOPEN 7.",
         "",
         "**Pins.** Before a validator run that builds an image, the gate looks up every `apk add "
         "name=version` and `apt-get install name=version` of your Dockerfiles in its branch's package index; a pin "
         "the index no longer has stops the run (`preflight-pins` in REVIEW names the versions the index has). The "
         "branch comes from the stage's FROM tag (alpine:3.20, *-alpine3.20, debian:bookworm-slim); when the tag does "
         "not say (postgres:18-alpine, node:22-slim), the gate reads it from the image's own os-release if the FROM "
         "is pinned by digest. A `# moadix-os: alpine v3.20` or `# moadix-os: debian bookworm` line in the "
         "stage still overrides, and fails the preflight when it disagrees with the image. Build with "
         "`--no-cache` before you commit evidence, so a cached layer never hides a pin that is gone. To find "
         "newer pins, run `python3 -I \"${CLAUDE_PLUGIN_ROOT}/gate/pins.py\" propose .`: it writes "
         "`.sdlc-proposals/pins.yaml` (OS packages, exact npm versions at least 14 days old, image digests) and "
         "changes nothing else. Apply it in your own commit (the fix lane after phase 7), as written: the gate "
         "checks that each pin it names is at its current or proposed version. Never ADOPT it. The vulnerability "
         "database check-trivy reads must be at most 3 days old in phase 9 and at release, 7 days elsewhere.",
         "",
         "**The preflight.** When you launch the gap critic or call /moadix:request-review, the gate first "
         "runs the phase's linters and refuses while any of them FAILs, printing every FAIL line. It runs the contract lints above; from phase 7 on, the task format check-traceability applies in "
         "phase 8 (each task's **Implements stories:**, **Design:** naming a file that exists, **Satisfies "
         "SEC-IDs:**, and a task for every story) and a check that every test case in your committed test files "
         "names a story, an SF-n or a SEC-ID in its title or in a describe block around it; and every file in "
         "`.sdlc-proposals/`, checked as ADOPT would check it. Run `python3 -I \"${CLAUDE_PLUGIN_ROOT}/gate/"
         "contract.py\" preflight . <phase>` before you launch the critic, and `... contract.py\" proposals . "
         "<phase>` after you write a proposal. In `.sdlc-proposals/waivers.yaml` each field has one rule:",
         *["- `%s`: %s" % kv for kv in _waiver_fields()],
         "",
         "**SEC-IDs in phase 8's map.** Each SEC-ID the threat model gives owner phase 5 or 7 is a "
         "criterion of the ac-coverage critic's map, like an acceptance criterion. Name its tests after it "
         "(`SEC-001 ...`), and make them carry out its verification method: when the product declares an API "
         "contract in product-surface.yaml, a SEC-ID whose tests call none of its routes is a blocking finding.",
         "",
         "**Review requests, env files and phase 7's files.** /moadix:request-review takes the gate's current phase as its only argument; any "
         "other argument is refused. It starts the gate's validators, not the verifier agents: after a fix "
         "commit, launch the gap critic again first. In phase 6b, an env file check-env reads (`env.files`) "
         "that dotenvx has fully encrypted is not a secret file to check-provisioning, and its keys count as present. "
         "Phase 7 may write `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `knip.json` and "
         "`tsconfig.*.json`. An accepted-risk row of SEC-CONTROLS.csv needs a well-formed `asvs_id`, or `none`.",
         "**Running the tests.** From phase 7 on (and in onboarding phase B), call /moadix:run-tests: the gate "
         "runs the committed tree's tests in its confined container and writes the result to "
         "`.sdlc/cache/testrun.json` (status, each target's counts, the failures, the images used, the log). Your "
         "session cannot reach a database on 127.0.0.1 and must not start containers: this is the supported way to "
         "run integration tests. It runs product-tests.yaml's unit-level targets, else "
         "product-tools.yaml `tests.command`; a `ui` target is left to the phase 8 gate. The run is never evidence "
         "for APPROVE. The tests gate, Stryker and /moadix:run-tests run on the gate's Node image and its postgres:17 "
         "unless product-tools.yaml says otherwise: `tests.runner.build` (context, dockerfile, target) is the image "
         "the suite runs in, and a `tests.services` entry with `name: postgres`, `build:` and `user: <uid:gid>` runs the "
         "gate's postgres service on the product's own image. The gate builds them from the product's Dockerfiles at "
         "HEAD under its build rules, check-trivy scans them, and every run names its images; when the product ships "
         "another Node or PostgreSQL major than the gate's image used, the run says WARN. Write these "
         "keys in block style (`build:` on its own line, then `dockerfile: ...`), not `{...}`.",
         "**Test services, JUnit files and Lighthouse.** A test service's data volume goes where its image keeps the data: the image's "
         "`PGDATA` (PostgreSQL 18 keeps it under `/var/lib/postgresql/18/docker`), else its one VOLUME, else "
         "`/var/lib/postgresql/data`; the run names the path. /moadix:run-tests keeps each target's JUnit "
         "file and the test database's log in `.sdlc/cache/testrun/<run>/` (the last 5 runs); `kept` in testrun.json "
         "names them, so read them after a failing run. Lighthouse (10a) measures `/` unless product-tools.yaml "
         "declares the pages, adopted by ADOPT: `lighthouse:` then `urls: [\"/\", \"/pricing\"]` (app-relative "
         "pages served without a session, at most 10). A page that redirects (to a sign-in page) fails and is not "
         "scored. When the live verifier signs up its own throwaway account, say so in phase 6b's document "
         "with the line `- **Live verifier account:** signs up`; once 6b is approved, the gate writes an empty "
         "`.auth/storage-state.json` at the verifier's launch and its brief tells it to sign up, so the operator "
         "prepares no session. Check an inbox proposal with `contract.py proposals` after you write it: option "
         "keys are lower case, since the operator types them in DECIDE. A DECIDE, or any command with a code, "
         "sent with other text in the same message is refused and its code spent: the operator sends the command "
         "alone. In phases 8 to 10c a commit that touches only docs/, .gitignore, README.md or CLAUDE.md is "
         "not a fix-lane commit and needs no Fix-Lane trailer. **Operator texts** are the texts the product "
         "ships that the operator completes: terms, privacy and other legal files, and every text file under "
         "design/copy/ or content/. A template placeholder in one (`[Company name]`, `[...]`) is listed in phase 6b: "
         "name each such file in an sdlc/06b-*.md document as an operator text to fill (check-operator-texts-6b). "
         "None may remain at 10a or 11 (check-operator-texts-10a, -11), and the live verifier's launch is refused "
         "while one does (DEF-1).",
         "**Phase 10a and evidence.** The `### US-n` and `### NFR-n` verdict headings of "
         "sdlc/10a-live-verification.md are references, not second definitions. Lighthouse is measured by the "
         "gate's own check-exec-lhci-10a, which also judges the category scores of quality-thresholds.yaml; "
         "check-live-verification reads a report under evidence/live/ only if one is there. A row of sdlc/10a/LV-INVENTORY.csv with no URL is covered by axe.checked_elsewhere as a "
         "design/screen-states.csv row is, matched on its target and state. **Stamp each capture as you make "
         "it**, never afterwards (the stamp records the commit and the time): `python3 -I "
         "\"${CLAUDE_PLUGIN_ROOT}/gate/stamp.py\" . --for 10a:US-3 --by \"the agent's pass (Playwright MCP)\" "
         "--method \"browser_take_screenshot\" evidence/live/us3.png` writes the sidecar the release gate needs; the "
         "capture's own files never count as uncommitted changes. Evidence the operator makes (Lighthouse "
         "signed in, a Firefox or Safari check) is committed under evidence/, proposed in "
         "`.sdlc-proposals/stamps.yaml` (`stamps:`, each with `path`, `for` (claims such as 10a:lighthouse or "
         "10a:US-3:firefox) and `method`, how the operator made it) and stamped by the operator with `STAMP <code>`. "
         "The ledger records each file's sha256, and the provenance audit accepts it at release while its bytes stay "
         "the same. A check the operator's DECIDE ruled broken (proceed-past on a broken-check item) no longer refuses "
         "the gap critic's launch or request-review in that phase: the preflight leaves out its lines and "
         "`contract.py preflight` names the ruling.",
         "",
         "**The live stack, CLEAN and TESTS-ONLY.** Once the operator has adopted `stack:`, start, stop, "
         "restart or ask the status of the live stack with `/moadix:stack <verb>` and read `.sdlc/cache/stack.json`; "
         "never reach its containers or env files another way (the hook refuses docker inspect, exec, cp, export and "
         "commit on them, compose exec, config and cp on its project, and dotenvx run, get and decrypt with its "
         "files). `/moadix:clean <path>...` removes files you created and restores your own uncommitted edits of "
         "tracked files to HEAD, from the gate's record of your writes; read `.sdlc/cache/clean.json`, and give the "
         "operator the `operator_command` of each refusal. In sdlc/10a-live-verification.md a story verified by "
         "automated tests and not observed live is `- **Verdict:** TESTS-ONLY`, with `- **Tests:** <test files>` and "
         "`- **Decision:** D-n`, the operator's DECIDE answer of phase 10a that accepts it (any effect but strict); "
         "check-live-verification counts it and notes the live observation as owed. Never write PASS for a "
         "story you did not observe live. A command the operator sent is judged once: when Claude Code checks the "
         "same message twice, the gate's second reply repeats the first. An operator text counts only when the "
         "product ships it: the image's build context holds it (less .dockerignore) or a Compose bind mount includes "
         "it, so a draft kept in design/copy/ that the image leaves out blocks nothing and needs no move. A "
         "fix-lane commit whose fix is in docs/ or .gitignore, with its test, is a fix, not \"only tests\".",
         "",
         "**Claude Code memory is off in a product.** The gate refuses writes to `~/.claude/projects/*/memory/`: a "
         "note there would reach later sessions without the operator. A lasting instruction goes in "
         "`.sdlc-proposals/standing.md` for the operator to ADOPT.",
         ""]
    for size in ("S", "M", "L"):
        z = (cat.get("sizes") or {}).get(size) or {}
        na = []
        for e in z.get("na") or []:
            t = e.get("topic") or "all of phase %s" % e.get("phase")
            if e.get("partial"):
                t += " (%s only)" % e["partial"]
            if e.get("when"):
                t += " if %s" % str(e["when"]).replace("-", " ")
            na.append(t)
        on = ", ".join("%s (%s)" % (x.get("what"), x.get("topic")) for x in (cat.get("turned_on") or {}).get(size) or [])
        br = "; ".join("%s %s" % (t, b) for t, b in bars(size).items())
        L.append("- **%s** (%s). N/A by default: %s. Turned on: %s.%s" % (
            size, size_definition(size), ", ".join(na) or "none", on or "nothing",
            " Bars relaxed (quantities only): %s." % br if br else ""))
    L += ["", "## Topics per phase", ""]
    for label, e in cat["phases"].items():
        L.append("### Phase %s %s (role: %s)%s" % (label, e.get("name"), e.get("role"), "" if e.get("gated", True)
                                                  is not False else ", not gated in MOADIX (no APPROVE 12)"))
        L += ["", " · ".join("%s %s" % (t["id"], t["title"]) for t in e.get("topics") or []), ""]
        if e.get("blockers"):
            L += ["Critic BLOCKER: %s" % e["blockers"], ""]
        dep = e.get("depth") or {}
        if dep:
            L += ["Decides: %s." % "; ".join("%s %s" % (r["id"], r.get("what")) for r in dep.get("decides") or []),
                  "Defers: %s." % ("; ".join("%s %s -> phase %s" % (r["id"], r.get("what"), r.get("to"))
                                             for r in dep.get("defers") or []) or "nothing"), ""]
    ft = cat.get("feature_topics") or {}
    L += ["### Feature cycles (each in the feature's COVERAGE.md of the phase shown)", "",
          " · ".join("%s %s (phase %s)" % (t["id"], t["title"], t["phase"]) for t in ft.get("topics") or []), "",
          "Critic BLOCKER: %s" % ft.get("blockers"), ""]
    return "\n".join(L)


# ------------------------------------------------------------------ prompt-lint
# 0.10 (item 12): MOADIX's own prompts say what to do. Release tags, amendment and section references, ruling and
# finding ids are history (kept in docs/), and shouting adds nothing; this lint keeps them out of the files and the
# strings agents read. Vendored skills are upstream copies and are not in scope.
PROMPT_GLOBS = ("commands/*.md", "agents/*.md", "skills/reflect-queue/SKILL.md")
PROMPT_MODULES = ("gate/verify.py", "gate/critic.py", "gate/session.py", "gate/pretool.py", "gate/policy.py",
                  "gate/mainguard.py", "gate/bashcls.py", "gate/contract.py")
PROMPT_RULES = (
    ("a release tag", re.compile(r"(?<![\w.])0\.\d{1,2}\.\d{1,2}(?![\w.])|\(0\.\d{1,2}[,)]|\b[Rr]ound 0\.\d")),
    ("an amendment or section reference", re.compile(r"\bAmendments?\b|\(§\s?\d|\bsections? \d+\.\d")),
    ("a ruling id", re.compile(r"\brulings? (?:R?\d|[A-Z]\d)")),
    ("a finding id", re.compile(r"\b(?:MF|GF|SI)-\d+")),
    ("shouting", re.compile(r"\b(?:%s)\b" % "|".join(w.upper() for w in ("must", "never", "always", "important",
                                                                          "critical")))),
)


def prompt_files(root):
    import glob
    out = []
    for g in PROMPT_GLOBS:
        out += sorted(os.path.relpath(f, root) for f in glob.glob(os.path.join(root, g)))
    return out + [m for m in PROMPT_MODULES if os.path.exists(os.path.join(root, m))]


def prompt_lint_text(name, text):
    """["name:line: <what>: <the line>"] for each line of `text` that breaks a prompt rule."""
    out = []
    for i, ln in enumerate((text or "").splitlines(), 1):
        for what, rx in PROMPT_RULES:
            m = rx.search(ln)
            if m:
                out.append("%s:%d: %s (%s): %s" % (name, i, what, m.group(0), ln.strip()[:160]))
    return out


def _module_strings(path):
    """The string constants of a gate module that agents can read (briefs, refusals, session text): every string
    literal but docstrings, and each f-string's literal parts."""
    import ast
    with open(path) as f:
        tree = ast.parse(f.read())
    docs = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body and \
                isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            docs.add(id(n.body[0].value))
    return [(n.lineno, n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and id(n) not in docs]


def prompt_lint(root):
    out = []
    for rel in prompt_files(root):
        path = os.path.join(root, rel)
        if rel.endswith(".py"):
            for line, text in _module_strings(path):
                out += ["%s:%d: %s" % (rel, line, h.split(": ", 1)[1]) for h in prompt_lint_text(rel, text)]
        else:
            with open(path) as f:
                out += prompt_lint_text(rel, f.read())
    return out


def main(argv):
    if len(argv) == 1 and argv[0] == "doc":
        sys.stdout.write(coverage_doc())
        return 0
    if len(argv) == 2 and argv[0] == "prompt-lint":
        hits = prompt_lint(argv[1])
        for h in hits:
            print("FAIL prompt-lint: %s" % h)
        if not hits:
            print("OK prompt-lint: %d file(s)" % len(prompt_files(argv[1])))
        return 1 if hits else 0
    if len(argv) != 3:
        print("usage: contract.py <coverage|discovery|adr|trace|ears|cite|skeleton|preflight|proposals> <product-root> "
              "<phase-label>")
        return 2
    lint, root, label = argv
    if lint.endswith("-lint"):
        lint = lint[:-len("-lint")]
    if lint in ("preflight", "proposals"):  # 0.9.5: the gate's preflight (SI-4) and the proposal lints
        sys.path.insert(0, os.path.dirname(GATE_DIR))
        from gate import adopt, preflight, state
        try:
            st, problems = state.current_state(root)
        except state.GateError as e:
            st, problems = state.unverified_state(root), []
            print("NOTE feedback run: the ledger was not verified here (%s); only the gate's run counts" % e)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        left_out = []  # 0.9.16: the checks a DECIDE ruled broken, whose lines the preflight leaves out
        out = preflight.run(root, st, label, left_out) if lint == "preflight" else [
            "FAIL proposals: %s" % x for x in adopt.lint(root, st)]
        for x in left_out + out:
            print(x)
        if not out:
            print("OK %s: phase %s" % (lint, label))
        return 1 if out else 0
    if lint not in ("coverage", "discovery", "adr", "trace", "ears", "cite", "skeleton"):
        print("usage: contract.py <coverage|discovery|adr|trace|ears|cite|skeleton|preflight|proposals> <product-root> "
              "<phase-label>")
        return 2
    sys.path.insert(0, os.path.dirname(GATE_DIR))
    from gate import state
    try:
        st, problems = state.current_state(root)
    except state.GateError as e:
        # 0.6.4 (F-1): the plugin directory has no checker program, so a feedback run cannot verify
        # the ledger. It replays it unverified; only the gate's own run (verified) counts.
        st, problems = state.unverified_state(root), []
        print("NOTE feedback run: the ledger was not verified here (%s); only the gate's run counts" % e)
    if problems:
        print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
        return 2
    if lint == "skeleton":
        sys.stdout.write(skeleton(root, st, label))
        return 0
    bad = 0
    for name, fails, minors, _info, unknown in run(root, st, label, [lint]):
        for x in fails:
            print("FAIL %s-lint: %s" % (name, x))
        for x in minors:
            print("MINOR %s-lint: %s" % (name, x))
        for x in unknown:
            print("UNKNOWN %s-lint: link status not known yet (the gate's run checks it): %s" % (name, x))
        bad += len(fails)
    if not bad:
        print("OK %s-lint: phase %s" % (lint, label))
    return 1 if bad else 0


if __name__ == "__main__":
    # 0.7.1 (task-tracker MF-15): run as a file (`python3 -I <plugin>/gate/contract.py ...`, the form
    # /moadix:coverage gives), this module has no package, and the linters' `from . import critic`
    # failed. Re-enter through the package so the file form and `-m gate.contract` behave the same.
    sys.path.insert(0, os.path.dirname(GATE_DIR))
    from gate import contract as _packaged
    sys.exit(_packaged.main(sys.argv[1:]))
