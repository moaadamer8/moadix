"""Fresh-context verification (increment 4; DESIGN.md §5, Amendment 1).

A verifier never sees the builder's framing. The gate writes its brief, the
verifier writes evidence, and the gate decides.

Schedule   gate/config/verifiers.yaml maps each role to a phase. A role is
           scheduled when its phase is the current phase (and, for `when:
           changed`, the diff range touches its scope). Launching any other
           MOADIX verifier is refused.
Brief      built by the gate from artifacts only: the diff range (base = the
           commit the previous phase was approved on, head = HEAD), the changed
           files in the role's scope (the required evidence paths), the story
           and acceptance-criteria IDs from sdlc/02-*.md, and the knowledge.md
           sections that mention them. Never from the builder's prompt. The
           gate computes its sha256.
Launch     PreToolUse on the Agent tool (main thread): the builder's prompt is
           REPLACED by the brief (updatedInput). The prompt also carries a
           one-time receipt the builder never sees; the gate keeps only its
           sha256. Evidence counts only if it quotes the receipt, so if the
           replacement ever did not happen, no evidence can pass (fail closed).
Evidence   .sdlc/cache/verify/<phase>/<role>/evidence/findings.json, written
           with the Write tool by that verifier only (the hook allows nothing
           else to write there; the sandbox keeps every Bash process out of
           .sdlc/). gitignored, so it neither dirties the tree nor moves HEAD.
           Findings only, never a verdict.
Check      the gate checks the stamp (role, source commit = HEAD, brief hash,
           receipt), that every citation resolves (path:line exists at HEAD),
           that every required path was reviewed and, for the AC-coverage
           critic, that every acceptance criterion maps to a test. Findings at a
           failing severity fail. gate/v1/check_verifiers.py runs this as the
           phase's validator, so APPROVE refuses on missing, stale or failing
           evidence.

Gate-owned files per role (the verifier cannot write them):
  .sdlc/cache/verify/<phase>/<role>/brief.md       the brief (hashed)
  .sdlc/cache/verify/<phase>/<role>/schedule.json  base, head, brief/receipt sha256
"""
import hashlib
import contextlib
import json
import os
import re
import secrets
import subprocess
import time

from . import pathmap, state

CONFIG = os.path.join(os.path.dirname(os.path.realpath(__file__)), "config", "verifiers.yaml")
PLUGIN = "moadix"
AGENT_TOOLS = ("Agent", "Task")
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
SEVERITIES = ("critical", "high", "medium", "low", "info")
EVIDENCE_NAME = "findings.json"
VERDICT_WORDS = re.compile(r"^(verdict|approved?|approval|pass(ed)?|ready|decision|status|result|outcome|lgtm|"
                           r"accept(ed)?|ship|merge)$", re.I)
TOP_KEYS = {"role", "source_commit", "brief_sha256", "docset_sha256", "receipt", "reviewed", "findings", "coverage",
            "buttons", "notes", "triage", "ledger", "candidates", "gaps", "records"}
# 0.9.14 (Amendment 4 section 12): SV18, the deep security audit (the vendored Cloudflare security-audit skill). Three
# roles run in order at one commit: the hunter (coverage ledger and candidates), the coverage critic (gaps; a clean
# pass has none) and the verifier (one record per candidate). Their evidence lives under
# .sdlc/cache/verify/<phase>/security-audit/<role>/.
AUDIT_DIR = "security-audit"
AUDIT_ORDER = ("hunter", "critic", "verifier")
AUDIT_TOPICS = {"9": "SV18", "B": "BL16"}  # the coverage topic that turns the audit on, per phase
AUDIT_OUT = ("sdlc", ".sdlc", ".sdlc-proposals")  # the gate's own records, outside the audit's scope
RECORD_STATUSES = ("confirmed", "needs_validation", "rejected")
UNIT_STATUSES = ("covered", "out_of_scope")
SA_ID = re.compile(r"^SA-\d{1,4}$")
GAP_ID = re.compile(r"^G\d{1,4}$")
ASSESSMENTS = ("confirmed", "rejected")
AC_RE = re.compile(r"^\s*[-*]\s*\*\*(AC-\d+)\s*(?:\(([^)]*)\))?\s*:?\*\*", re.I)  # v1 check_traceability
CITATION = re.compile(r"^(?P<path>[^:\s][^:]*):(?P<a>\d+)(?:-(?P<b>\d+))?$")
_CACHE: dict = {}

# A verifier's tools. Everything else is refused for a verifier agent.
VERIFIER_TOOLS = {"Read", "Grep", "Glob", "Bash", "Write", "Edit", "MultiEdit", "Skill", "TodoWrite"}
# How a subagent returns its result to the agent that launched it (Claude Code
# 2.1.322). Denying it does not stop the subagent's work, it only loses the
# reply: the parent is told "no report was delivered". It carries text back to
# the parent and writes nothing, so a verifier and the probe may always call it.
# Exact name only.
HANDBACK_TOOL = "SubagentHandback"
READONLY_VERBS = {"git", "cat", "head", "tail", "sed", "grep", "egrep", "fgrep", "rg", "ls", "wc", "find", "sort",
                  "uniq", "nl", "shasum", "sha256sum", "file", "tree", "jq", "diff", "echo", "printf", "test", "true",
                  "pwd", "stat", "cut", "tr", "column", "basename", "dirname", "realpath", "["}
READONLY_GIT = {"log", "diff", "show", "rev-parse", "ls-files", "ls-tree", "blame", "status", "grep", "cat-file",
                "merge-base", "rev-list", "shortlog", "describe", "name-rev", "for-each-ref"}


# Live measurement (increment 4): does Claude Code apply a managed hook's
# updatedInput to an Agent call, and what agent_type does a plugin agent report?
# moadix:replacement-probe's prompt is always replaced by a line with a one-time
# nonce; the gate logs the nonce and the agent_type of the probe's own tool call.
# The probe produces no evidence and is never scheduled as a verifier.
PROBE = "replacement-probe"
TRIAGER = "sf-triager"


class VerifyError(Exception):
    pass


def probe_log_path():
    return os.path.join(os.path.expanduser("~"), "Library", "Logs", "moadix", "probe.log")


def probe_log(line):
    p = probe_log_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "a") as f:
        f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line))


def is_probe(agent_type):
    return bool(agent_type) and str(agent_type).rpartition(":")[2] == PROBE


def probe_launch(tool_input):
    nonce = secrets.token_hex(8)
    probe_log("launch nonce=%s given_prompt_sha256=%s" % (
        nonce, sha256(str((tool_input or {}).get("prompt") or ""))))
    new = dict(tool_input)
    new["prompt"] = ("MOADIX replacement probe. First call the Read tool once on /dev/null. Then reply with exactly "
                     "this line and nothing else:\nPROBE-REPLACED %s\n" % nonce)
    new["subagent_type"] = "%s:%s" % (PLUGIN, PROBE)
    return "replace", new


def probe_restrict(tool, tool_input, agent_type, agent_id):
    ti = tool_input or {}
    if tool == "Read" and str(ti.get("file_path")) == "/dev/null":
        r = "allow", "replacement probe: its one Read of /dev/null"
    elif tool == HANDBACK_TOOL:
        r = "allow", "replacement probe: handing its reply back"
    else:
        r = "deny", "the replacement probe has no other tools"
    extra = " file_path=%s" % ti.get("file_path") if tool == "Read" else ""
    probe_log("tool=%s agent_type=%s agent_id=%s%s decision=%s" % (
        tool, agent_type, "present" if agent_id else "absent", extra, r[0]))
    return r


# ---------------------------------------------------------------- config
def load():
    if "doc" not in _CACHE:
        from .v1 import hlib
        doc = hlib.load_yaml(CONFIG) or {}
        roles = doc.get("roles")
        if not isinstance(roles, list) or not roles:
            raise ValueError("verifiers.yaml has no roles")
        _CACHE["doc"] = doc
    return _CACHE["doc"]


def roles():
    return {str(r["agent"]): r for r in load()["roles"]}


def role_of_agent_type(agent_type):
    """The verifier role an agent type names (namespaced or bare), else None.
    Restrictions apply to both spellings: over-restricting is the safe side."""
    if not agent_type:
        return None
    plugin, _, bare = str(agent_type).rpartition(":")
    if bare in roles() and plugin in ("", PLUGIN):
        return bare
    return None


# ---------------------------------------------------------------- git
def _git(root, *args, timeout=15):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise VerifyError("git %s failed: %s" % (" ".join(args[:2]), (p.stderr or "").strip()[:200]))
    return p.stdout


def head(root):
    return _git(root, "rev-parse", "--verify", "HEAD").strip()


def dirty(root):
    from . import validation  # late: validation imports this module late too
    out = _git(root, "status", "--porcelain=v1", "--untracked-files=all", *validation.status_pathspec())
    return validation.changed_paths(root, out)  # 0.7.6 (MF-46): not the gate's own generated leftover


def base_commit(st, label):
    """The commit the phase before `label` was approved (or proceeded past) on;
    the empty tree when there is none, so the range covers everything."""
    labels = [p["label"] for p in st["phases"]]
    i = labels.index(label) if label in labels else 0
    for ph in reversed(st["phases"][:i]):
        if ph.get("commit"):
            return ph["commit"]
    # Increment 6: a feature cycle's range starts at the commit FEATURE was recorded on.
    return st.get("scope_base") or EMPTY_TREE


def changed_files(root, base, hd):
    out = _git(root, "diff", "--name-only", "--no-renames", "--diff-filter=ACMRT", base, hd)
    return sorted(p for p in out.splitlines() if p.strip())


def in_scope(role, paths):
    return [p for p in paths if pathmap.any_glob(role.get("scope") or [], p)]


# ---------------------------------------------------------------- schedule
def _dir(root, label, name):
    if (roles().get(name) or {}).get("audit"):  # 0.9.14: SV18's output directory (Amendment 4 section 12)
        return os.path.join(root, state.SDLC, "cache", "verify", label, AUDIT_DIR, name)
    return os.path.join(root, state.SDLC, "cache", "verify", label, name)


def evidence_dir(root, label, name):
    return os.path.join(_dir(root, label, name), "evidence")


def evidence_file(root, label, name):
    from . import contract
    return os.path.join(evidence_dir(root, label, name), contract.CRITIC_FILE if name == contract.CRITIC
                        else EVIDENCE_NAME)


def role_for(name, label):
    """The role as it applies to phase `label`. Increment 7: the gap critic's role names every
    gated phase (`phase: "*"`); its copy carries the phase it is scheduled for."""
    r = dict(roles()[name])
    if str(r.get("phase")) == "*":
        r["phase"] = str(label)
    return r


def critic_paths(root, st, label, hd):
    """Increment 7: the files a phase's gap critic must review: every file at HEAD the phase's
    path map gives the scope's documents (sdlc/..., the feature's folder in a cycle), its
    contract folder included."""
    pats = []
    for _pid, lab, _name, globs in pathmap.scope_phases(st.get("mode"), st.get("feature")):
        if lab == str(label):
            pats = [g for g in globs if g.startswith("sdlc/")]
    files = _git(root, "ls-tree", "-r", "--name-only", hd, "--", "sdlc").splitlines()
    return sorted(p for p in files if pathmap.any_glob(pats, p))


def critic_upstream(root, st, hd, required):
    """The upstream and frozen documents a gap critic reads for contradictions."""
    from . import contract
    feature = bool(st.get("feature"))
    return sorted(p for p in _git(root, "ls-tree", "-r", "--name-only", hd, "--", "sdlc").splitlines()
                  if p not in required and p.endswith(".md") and (not p.startswith("sdlc/features/") or
                                                                   (feature and p.startswith(contract.doc_dir(st)))))


def tied_to_head(role):
    """0.7.0 (Addition 1): roles whose result stays tied to HEAD, not to a document set.
    live-verifier: it exercises the app built from the whole tree, so any file can change what it saw.
    baseline-verifier: it checks the baseline's claims against code anywhere in the repository.
    sf-triager: it triages the Claude Security scan, which the gate keys to HEAD (gate/secscan.py)."""
    return bool(role.get("live") or role.get("baseline") or role.get("triage") or role.get("audit"))


def docset(root, st, name, role, base, hd, required):
    """(paths, sha256) of the phase's document set for this verifier at commit hd, or (None, None)
    for a role tied to HEAD. A result stays current while every one of these files is
    byte-identical (same blob) to the commit it reviewed; a commit that changes only other files
    does not make it stale."""
    if tied_to_head(role):
        return None, None
    paths = list(required)
    if role.get("critic"):
        paths += critic_upstream(root, st, hd, required)
    elif role.get("coverage"):
        paths += [s[3] for s in stories(root, st)]  # the acceptance criteria the tests are mapped to
        if os.path.isfile(os.path.join(root, THREAT_MODEL)):
            paths.append(THREAT_MODEL)  # 0.9.5: and the SEC-IDs (Amendment 4 proposal 9)
    paths = sorted(set(paths))
    blobs = {}
    if paths:
        for ln in _git(root, "ls-tree", hd, "--", *paths).splitlines():
            meta, _, p = ln.partition("\t")
            parts = meta.split()
            if len(parts) == 3:
                blobs[p] = parts[2]
    h = hashlib.sha256()
    for p in paths:
        h.update(("%s\0%s\n" % (p, blobs.get(p, "(missing)"))).encode())
    return paths, h.hexdigest()


def scheduled(root, st, label=None):
    """{role name: (role, base, head, required paths)} the gate schedules for the
    current phase at HEAD. Raises VerifyError when git cannot answer."""
    label = label or st["current_phase"]
    if label == "done":
        return {}
    hd = head(root)
    base = base_commit(st, label)
    changed = changed_files(root, base, hd)
    out = {}
    if pathmap.is_hotfix(st.get("feature")):
        # 0.9.11 (Amendment 4 section 1): a hotfix has no coverage contract and no gap critic; phase 7's reviewers
        # (the code reviewer, and the TypeScript reviewer when TS/JS changed) review its files in phase HF
        if str(label) != pathmap.HOTFIX:
            return {}
        for name, r in roles().items():
            if r.get("lane"):
                req = in_scope(r, changed)
                if req or str(r.get("when") or "always") == "always":
                    out[name] = (dict(r, phase=pathmap.HOTFIX), base, hd, req)
        return out
    for name, r in roles().items():
        if r.get("audit"):  # 0.9.14 (Amendment 4 section 12): SV18 in phase 9, and BL16 in phase B
            if str(label) in audit_phases(r) and audit_on(root, st, label):
                out[name] = (dict(r, phase=str(label)), base, hd, audit_required(root, r, hd))
            continue
        if r.get("triage") and str(label) == "B":  # 0.9.14: the audit's needs_validation records in phase B
            unc = unconfirmed(root, hd, st, "B")
            if unc:
                out[name] = (dict(r, phase="B"), base, hd, sorted({f["path"] for f in unc if f.get("path")}))
            continue
        if r.get("critic"):
            from . import contract
            if str(r.get("phase")) == "*" and contract.gated(label) and contract.topics(label):
                out[name] = (role_for(name, label), base, hd, critic_paths(root, st, label, hd))
            continue
        if r.get("lane") and str(label) in pathmap.LANE and str(r.get("phase")) != str(label):
            # 0.9.2 (Amendment 4 proposal 8): phase 7's reviewers review the fix lane's files before the phase closes
            from . import lane
            req = in_scope(r, lane.files(root, st, label))
            if req:
                out[name] = (dict(r, phase=str(label)), base, hd, req)
            continue
        if str(r.get("phase")) != str(label):
            continue
        if str(r.get("when") or "always") == "unconfirmed":
            unc = unconfirmed(root, hd, st, str(label))
            if not unc:
                continue
            out[name] = (r, base, hd, sorted({f["path"] for f in unc if f.get("path")}))
            continue
        req = in_scope(r, changed)
        if str(r.get("when") or "always") == "changed" and not req:
            continue
        out[name] = (r, base, hd, req)
    return out


def unconfirmed(root, hd, st=None, label="9"):
    """Increment 6 (ruling 1): the Claude Security findings in the gate's scan result for
    commit hd that the plugin could not confirm, as [{id, severity, rule, location, path,
    line, summary}]. Only files that exist at hd count as paths. 0.9.14: and SV18's needs_validation records
    (SA-n) when the audit's verifier evidence is stamped at hd (phase 9, and phase B where there is no scan)."""
    out = _audit_unconfirmed(root, hd, label) if st is not None and audit_on(root, st, label) else []
    if str(label) != "9":
        return out
    from . import secscan
    try:
        with open(secscan.result_file(root)) as f:
            res = json.load(f)
    except (OSError, ValueError):
        return out
    if res.get("head") != hd or res.get("error"):
        return out
    for fd in res.get("findings") or []:
        if fd.get("confirmed"):
            continue
        loc = str(fd.get("location") or "")
        path, _, line = loc.rpartition(":")
        try:
            _git(root, "cat-file", "-e", "%s:%s" % (hd, path))
        except VerifyError:
            path = ""
        out.append({"id": str(fd.get("id")), "severity": fd.get("severity"), "rule": fd.get("rule"),
                    "location": loc, "path": path or None, "line": line, "summary": fd.get("summary") or "",
                    "plugin_severity": fd.get("plugin_severity")})
    return out


def triage_of(root, st, label="9"):
    """{SF-n or SA-n: triage entry} from moadix:sf-triager's evidence when it holds at HEAD (status
    ok), else {}. Read by check_claude_security, by the audit's verifier check and by WAIVE."""
    try:
        sch = scheduled(root, st, label)
    except VerifyError:
        return {}
    if TRIAGER not in sch:
        return {}
    role, base, hd, req = sch[TRIAGER]
    status, _probs, info = check_role(root, st, TRIAGER, role, base, hd, req)
    return (info.get("triage") or {}) if status == "ok" else {}


# ---------------------------------------------------------------- SV18, the deep security audit (0.9.14)
def audit_phases(role):
    """The phases an audit role runs in: its own (9) and `also` (B)."""
    return [str(role.get("phase"))] + [str(x) for x in role.get("also") or []]


def audit_on(root, st, label):
    """Amendment 4 section 12: the audit runs in phase 9 (topic SV18) and phase B (topic BL16) unless the size rule
    makes the topic N/A: on by default at sizes M and L (and when the size is not declared), off at S and XS
    unless the operator turns it on (`turn_on` in .sdlc/config/coverage-overrides.yaml, through ADOPT), and off
    when the operator records the topic N/A with a reason there (`na`). Never in a hotfix."""
    from . import contract
    topic = AUDIT_TOPICS.get(str(label))
    if not topic or not st or pathmap.is_hotfix(st.get("feature")):
        return False
    try:
        size, ruling = contract.size_and_ruling(root, st)
        ov = contract.overrides(root)
        na = contract.defaults(str(label), size, ruling, ov, bool(st.get("feature")))
    except Exception:
        return True  # the rule could not be read: audit (the safe side)
    return topic not in na and topic not in ov["na"]  # the operator's recorded N/A (ADOPT) also turns it off


def audit_name(kind):
    """The role name of audit kind `kind` (hunter, critic, verifier)."""
    return next(n for n, r in roles().items() if r.get("audit") == kind)


def audit_required(root, role, hd):
    """The hunter and the critic account for every top-level entry at hd (the gate's own records excepted); the
    verifier's are its candidates, checked one by one."""
    if role.get("audit") == "verifier":
        return []
    out = set()
    for p in _git(root, "ls-tree", "--name-only", hd).splitlines():
        if p.strip() and p.strip() not in AUDIT_OUT:
            out.add(p.strip())
    return sorted(out)


def _audit_raw(root, label, name):
    try:
        with open(evidence_file(root, label, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def audit_upstream(root, label, name, role):
    """{earlier role: sha256 of its evidence} an audit role's brief was built from (None when not an audit role).
    The critic is briefed on the hunter's ledger; the verifier on the hunter's candidates after a clean critic."""
    if not role or not role.get("audit"):
        return None
    kinds = AUDIT_ORDER[:AUDIT_ORDER.index(role["audit"])]
    return {audit_name(k): _audit_raw(root, label, audit_name(k)) for k in kinds}


def _audit_stamped(root, label, kind, hd):
    """The evidence of audit role `kind` when it carries its schedule's receipt, is about hd and was briefed on
    the earlier roles' current evidence; else None."""
    name = audit_name(kind)
    sch, ev, _raw = _read_stamped(root, label, name)
    if not sch or sch.get("head") != hd:
        return None
    if (sch.get("upstream") or {}) != (audit_upstream(root, label, name, roles()[name]) or {}):
        return None
    return ev


def audit_schedule(root, label, name, role, hd):
    """What the gate briefed an audit role on, kept in its schedule: the hunter the critic's last gaps at hd, the
    critic the hunter's units, the verifier the hunter's candidate ids."""
    if not role or not role.get("audit"):
        return None
    kind = role["audit"]
    if kind == "hunter":
        sch, ev, _raw = _read_stamped(root, label, audit_name("critic"))
        gaps = [g for g in (ev or {}).get("gaps") or [] if isinstance(g, dict) and GAP_ID.match(str(g.get("id")))] \
            if sch and sch.get("head") == hd else []
        return {"gaps": [{"id": str(g["id"]), "paths": [str(x) for x in g.get("paths") or []][:20],
                          "why": str(g.get("why") or "")[:400]} for g in gaps]}
    hunt = _audit_stamped(root, label, "hunter", hd) or {}
    if kind == "critic":
        return {"units": [str(u.get("unit")) for u in hunt.get("ledger") or [] if isinstance(u, dict)]}
    return {"candidates": [str(c.get("id")) for c in hunt.get("candidates") or [] if isinstance(c, dict)]}


def audit_prereq(root, st, label, name):
    """Why an audit role cannot be launched yet (the roles run in order at one commit), or None."""
    kind = roles()[name]["audit"]
    sch = scheduled(root, st, label)
    for k in AUDIT_ORDER[:AUDIT_ORDER.index(kind)]:
        dep = audit_name(k)
        if dep not in sch:
            return "%s:%s is not scheduled, so %s:%s cannot run" % (PLUGIN, dep, PLUGIN, name)
        role, base, hd, req = sch[dep]
        status, probs, _info = check_role(root, st, dep, role, base, hd, req)
        if status != "ok":
            what = "clean (no gaps)" if k == "critic" else "current and well formed"
            return ("SV18's roles run in order at one commit (hunter, coverage critic, verifier): launch %s:%s first "
                    "and let its evidence be %s. Now it is %s: %s" % (PLUGIN, dep, what, status,
                                                                       "; ".join(probs[:2]) or "-"))
    return None


def _audit_unconfirmed(root, hd, label):
    """The audit verifier's needs_validation records at hd, in unconfirmed()'s shape, for moadix:sf-triager."""
    try:
        ev = _audit_stamped(root, str(label), "verifier", hd)
    except (VerifyError, StopIteration):
        return []
    out = []
    for rec in (ev or {}).get("records") or []:
        if not isinstance(rec, dict) or rec.get("status") != "needs_validation" or not SA_ID.match(str(rec.get("id"))):
            continue
        cits = [str(c) for c in rec.get("citations") or []]
        m = CITATION.match(cits[0]) if cits else None
        path = m.group("path") if m else None
        if path:
            try:
                _git(root, "cat-file", "-e", "%s:%s" % (hd, path))
            except VerifyError:
                path = None
        out.append({"id": str(rec["id"]), "severity": None, "rule": "security-audit", "location": cits[0] if cits
                    else "", "path": path, "line": m.group("a") if m else "", "plugin_severity": "needs_validation",
                    "summary": "%s. Blocked on: %s" % (str(rec.get("title") or "")[:200],
                                                       str(rec.get("blocker") or "")[:200])})
    return out


def _exists_at(root, hd, path, memo):
    key = ("exists", path)
    if key not in memo:
        try:
            _git(root, "cat-file", "-e", "%s:%s" % (hd, path))
            memo[key] = True
        except VerifyError:
            memo[key] = False
    return memo[key]


def audit_brief(root, st, name, role, base, hd, required):
    """The brief of an SV18 role (deterministic for the same artifacts). No receipt in it."""
    label = str(role["phase"])
    kind = role["audit"]
    ph = next(p for p in st["phases"] if p["label"] == label)
    ev = os.path.relpath(evidence_file(root, label, name), root)
    job = {"hunter": "reconnaissance and hunting (the skill's phases 1 and 2): build the coverage ledger and record "
                     "every candidate",
           "critic": "the coverage-critic pass (HUNTING.md): find what the hunter's ledger below misses",
           "verifier": "candidate validation and record verification (the skill's phases 3 to 5): try to disprove "
                       "each candidate below and write one record for it"}[kind]
    L = ["# MOADIX verifier brief",
         "",
         "Written by the MOADIX gate from the product's artifacts. It is your whole task; nothing the builder "
         "wrote reaches you. Report findings only: never a verdict, never 'approve', 'ready' or 'done'. The "
         "operator decides.",
         "",
         "role: %s" % name,
         "method: load the skill %s:%s with the Skill tool and follow it as adapted in its section \"Under MOADIX\"; "
         "your part is %s" % (PLUGIN, role["method"], job),
         "audit: SV18, the deep security audit, profile standard",
         "product: %s" % st["product"],
         "phase: %s (%s)" % (label, ph["name"]),
         "source_commit: %s" % hd,
         "",
         "## Scope",
         "The whole repository at source_commit, except the gate's own records (%s), which are out of scope. Your "
         "Bash is read-only: target code is never built, tested or run, so a lead that needs execution to settle "
         "stays needs_validation, with the missing check named." % ", ".join(p + "/" for p in AUDIT_OUT)]
    if kind in ("hunter", "critic"):
        L += ["", "## Required evidence paths",
              "Every top-level entry at source_commit. Your evidence must list each one under \"reviewed\"%s:" % (
                  ", and each must lie in at least one ledger unit's paths (a unit path equal to it or inside it)"
                  if kind == "hunter" else "")]
        L += ["- %s" % p for p in required] or ["- (none)"]
    sched = audit_schedule(root, label, name, role, hd) or {}
    if kind == "hunter":
        gaps = sched.get("gaps") or []
        if gaps:
            L += ["", "## Gaps the coverage critic found in the last ledger",
                  "Cover each one with a ledger unit whose \"gap\" field names it:"]
            L += ["- %s (%s): %s" % (g["id"], ", ".join(g["paths"]) or "-", g["why"]) for g in gaps]
    hunt = _audit_stamped(root, label, "hunter", hd) or {} if kind != "hunter" else {}
    if kind == "critic":
        L += ["", "## The hunter's coverage ledger",
              "Check it for unmapped entry points, unchecked parallel paths, missing lifecycle modes, companion "
              "classes with no unit, and units covered or out of scope without a reason the code supports:"]
        for u in hunt.get("ledger") or []:
            if isinstance(u, dict):
                L.append("- %s [%s] %s / %s / %s: %s%s" % (
                    u.get("unit"), u.get("status"), str(u.get("surface") or "-")[:80], str(u.get("boundary") or "-")[:80],
                    str(u.get("class") or "-")[:60], ", ".join(str(x) for x in u.get("paths") or [])[:300],
                    " (reason: %s)" % str(u.get("reason"))[:200] if u.get("reason") else ""))
    if kind == "verifier":
        L += ["", "## Candidates (write one record for EACH)"]
        for c in hunt.get("candidates") or []:
            if isinstance(c, dict):
                L.append("- %s (unit %s, fingerprint %s): %s. Boundary: %s. Result: %s. Cited: %s" % (
                    c.get("id"), c.get("unit"), str(c.get("fingerprint") or "-")[:80], str(c.get("title"))[:200],
                    str(c.get("boundary") or "-")[:200], str(c.get("result") or "-")[:200],
                    ", ".join(str(x) for x in c.get("citations") or [])[:300]))
        if not hunt.get("candidates"):
            L.append("- (none: the hunter recorded no candidate; write records: [])")
    L += ["", "## Evidence",
          "Write exactly one file with the Write tool: %s" % ev,
          "It is JSON with these keys and no others:",
          "- role: \"%s\"" % name,
          "- source_commit: \"%s\"" % hd,
          "- brief_sha256: the brief_sha256 given at the end of this prompt",
          "- receipt: the receipt given at the end of this prompt",
          "- reviewed: [repo-relative paths you reviewed]",
          "- findings: [] (the audit's results go in the key below)"]
    if kind == "hunter":
        L += ["- ledger: [{\"unit\": \"U1\", \"surface\": \"...\", \"boundary\": \"...\", \"class\": \"...\", "
              "\"paths\": [\"repo-relative path\", ...], \"status\": \"covered\" or \"out_of_scope\", \"reason\": "
              "\"... (required when out_of_scope)\", \"gap\": \"G1\" (only when the unit covers a gap listed above)}]",
              "- candidates: [{\"id\": \"SA-1\", \"fingerprint\": \"...\", \"unit\": \"U1\", \"title\": \"...\", "
              "\"boundary\": \"...\", \"result\": \"...\", \"citations\": [\"path:line\" or \"path:start-end\", ...]}] "
              "with ids SA-1, SA-2, ...; [] when you found none"]
    elif kind == "critic":
        L += ["- gaps: [{\"id\": \"G1\", \"paths\": [\"repo-relative path\", ...], \"why\": \"...\", \"citations\": "
              "[\"path:line\", ...]}]; [] is a clean pass"]
    else:
        L += ["- records: [{\"id\": \"SA-1\", \"fingerprint\": \"...\", \"status\": \"confirmed\" or "
              "\"needs_validation\" or \"rejected\", \"severity\": critical/high/medium/low/informational (only when "
              "confirmed), \"title\": \"...\", \"citations\": [\"path:line\", ...] (at least one), \"reasoning\": "
              "\"...\", \"blocker\": \"the fact or check that is missing (needs_validation only)\", "
              "\"validation_plan\": \"... (needs_validation only)\"}] with one record per candidate listed above"]
    L += ["- notes: optional free text",
          "Every citation must point at a line that exists in source_commit. Do not include a verdict, a pass/fail "
          "field or a recommendation to proceed. Do not write anywhere else; you cannot start other agents.",
          "In your final reply, do not repeat the receipt."]
    return "\n".join(L) + "\n"


def _cits(root, hd, where, cits, probs, memo, need=True):
    if not isinstance(cits, list) or (need and not cits):
        probs.append("%s has no citations" % where)
        return
    for c in cits:
        why = _citation_problem(root, hd, c, memo)
        if why:
            probs.append("%s: %s" % (where, why))


def _sev(s):
    s = str(s or "").lower()
    return "info" if s == "informational" else s


def _check_audit(root, st, name, role, hd, ev, sch, probs, blocking, info, memo):
    """SV18 (Amendment 4 section 12). The hunter's ledger accounts for every top-level entry and every gap the critic
    found, and its candidates cite lines at HEAD; the critic's gaps block until a new hunt covers them and the
    critic passes clean; the verifier writes one record per candidate. A confirmed critical or high record blocks
    and is not waivable; a needs_validation record blocks until moadix:sf-triager confirms or rejects it, or the
    operator WAIVEs sa-verifier.<SA-n>."""
    kind = role["audit"]
    label = str(role["phase"])
    plan = sch.get("audit") or {}
    if kind == "hunter":
        units, ids = ev.get("ledger"), {}
        if not isinstance(units, list) or not units:
            probs.append("ledger is not a non-empty list of units")
            units = []
        for i, u in enumerate(units):
            if not isinstance(u, dict) or not str(u.get("unit") or "").strip():
                probs.append("ledger entry %d has no unit id" % (i + 1))
                continue
            uid = str(u["unit"])
            if uid in ids:
                probs.append("ledger unit %s appears twice" % uid)
            ids[uid] = u
            paths = u.get("paths")
            if not isinstance(paths, list) or not paths:
                probs.append("ledger unit %s names no paths" % uid)
                paths = []
            for p in paths:
                if not isinstance(p, str) or not _exists_at(root, hd, p.rstrip("/"), memo):
                    probs.append("ledger unit %s: %r does not exist at source_commit" % (uid, p))
            if u.get("status") not in UNIT_STATUSES:
                probs.append("ledger unit %s: status %r is not one of %s" % (uid, u.get("status"),
                                                                            "/".join(UNIT_STATUSES)))
            elif u["status"] == "out_of_scope" and not str(u.get("reason") or "").strip():
                probs.append("ledger unit %s is out_of_scope with no reason" % uid)
        for req in sch.get("required") or []:
            if not any(isinstance(p, str) and (p.rstrip("/") == req or p.startswith(req + "/"))
                       for u in ids.values() for p in u.get("paths") or []):
                probs.append("the ledger has no unit for %s (every top-level entry is covered or out of scope with a "
                             "reason)" % req)
        named = {str(u.get("gap")) for u in ids.values() if u.get("gap")}
        for g in plan.get("gaps") or []:
            if g["id"] not in named:
                probs.append("the coverage critic's gap %s is not covered by a unit naming it (\"gap\": \"%s\")" % (
                    g["id"], g["id"]))
        cands, seen = ev.get("candidates"), set()
        if not isinstance(cands, list):
            probs.append("candidates is not a list")
            cands = []
        for i, c in enumerate(cands):
            cid = str((c or {}).get("id") if isinstance(c, dict) else "")
            if not SA_ID.match(cid):
                probs.append("candidate %d: id %r is not SA-<n>" % (i + 1, cid))
                continue
            if cid in seen:
                probs.append("candidate %s appears twice" % cid)
            seen.add(cid)
            if str(c.get("unit")) not in ids:
                probs.append("candidate %s: unit %r is not in the ledger" % (cid, c.get("unit")))
            if not str(c.get("title") or "").strip():
                probs.append("candidate %s has no title" % cid)
            _cits(root, hd, "candidate %s" % cid, c.get("citations"), probs, memo)
        info["audit"] = {"units": len(ids), "candidates": len(seen)}
        return
    if kind == "critic":
        gaps, seen = ev.get("gaps"), set()
        if not isinstance(gaps, list):
            probs.append("gaps is not a list")
            gaps = []
        for i, g in enumerate(gaps):
            gid = str((g or {}).get("id") if isinstance(g, dict) else "")
            if not GAP_ID.match(gid) or gid in seen:
                probs.append("gap %d: id %r is not a unique G<n>" % (i + 1, gid))
                continue
            seen.add(gid)
            if not str(g.get("why") or "").strip() or not isinstance(g.get("paths"), list) or not g.get("paths"):
                probs.append("gap %s needs paths and a why" % gid)
            _cits(root, hd, "gap %s" % gid, g.get("citations") or [], probs, memo, need=False)
            blocking.append("coverage gap %s (%s): %s. Launch %s:%s again (its brief lists the gaps), then this critic "
                            "again" % (gid, ", ".join(str(x) for x in g.get("paths") or [])[:120],
                                       str(g.get("why"))[:160], PLUGIN, audit_name("hunter")))
        info["audit"] = {"gaps": len(seen)}
        return
    want = list(plan.get("candidates") or [])
    recs, got = ev.get("records"), {}
    if not isinstance(recs, list):
        probs.append("records is not a list")
        recs = []
    for r in recs:
        if isinstance(r, dict) and SA_ID.match(str(r.get("id"))):
            if str(r["id"]) in got:
                probs.append("record %s appears twice" % r["id"])
            got[str(r["id"])] = r
        else:
            probs.append("a record has no SA-<n> id")
    for extra in sorted(set(got) - set(want)):
        probs.append("record %s is not one of the candidates in the brief" % extra)
    fail_sev = set(load().get("failing_severities") or [])
    counts = dict.fromkeys(RECORD_STATUSES, 0)
    notes, tri, waived = [], None, active_waivers(st)
    for cid in want:
        r = got.get(cid)
        if r is None:
            probs.append("candidate %s has no record" % cid)
            continue
        stt, sev = r.get("status"), _sev(r.get("severity"))
        if stt not in RECORD_STATUSES:
            probs.append("record %s: status %r is not one of %s" % (cid, stt, "/".join(RECORD_STATUSES)))
            continue
        counts[stt] += 1
        if stt == "confirmed" and sev not in SEVERITIES:
            probs.append("record %s is confirmed with no severity (critical/high/medium/low/informational)" % cid)
        if stt != "confirmed" and r.get("severity") not in (None, ""):
            probs.append("record %s is %s and has a severity: only confirmed records have one" % (cid, stt))
        if stt == "needs_validation" and not str(r.get("blocker") or "").strip():
            probs.append("record %s is needs_validation with no blocker (the missing fact or check)" % cid)
        _cits(root, hd, "record %s" % cid, r.get("citations"), probs, memo)
        title = str(r.get("title") or "")[:120]
        if stt == "confirmed":
            if sev in fail_sev:
                blocking.append("%s confirmed %s: %s (a confirmed critical or high record is fixed, not waived)" % (
                    cid, sev, title))
            else:
                notes.append("%s confirmed %s: %s" % (cid, sev, title))
        elif stt == "rejected":
            notes.append("%s rejected: %s" % (cid, title))
        else:
            if tri is None:
                tri = triage_of(root, st, label)
            t = tri.get(cid)
            if t and t["assessment"] == "rejected":
                notes.append("%s needs_validation, rejected by %s:%s: %s" % (cid, PLUGIN, TRIAGER, title))
            elif t and _sev(t.get("severity")) in fail_sev:
                blocking.append("%s needs_validation, confirmed %s by %s:%s: %s (not waivable)" % (
                    cid, t.get("severity"), PLUGIN, TRIAGER, title))
            elif t:
                notes.append("%s needs_validation, confirmed %s by %s:%s: %s" % (cid, t.get("severity"), PLUGIN,
                                                                                TRIAGER, title))
            elif "%s.%s" % (name, cid) in waived:
                notes.append("%s needs_validation, waived (%s.%s): %s" % (cid, name, cid, title))
            else:
                blocking.append("%s needs validation: it blocks until %s:%s confirms or rejects it (launch it now), or "
                                "the operator WAIVEs %s.%s with a reason (%s; blocked on: %s)" % (
                                    cid, PLUGIN, TRIAGER, name, cid, title, str(r.get("blocker") or "")[:120]))
    info["audit"] = dict(counts)
    info["audit_notes"] = notes


def audit_record(root, st, sid):
    """WAIVE sa-verifier.<SA-n>: (severity or state, where) from the audit verifier's evidence at HEAD. A confirmed
    record has its severity (critical and high are not waivable); a needs_validation one is waivable unless
    moadix:sf-triager confirmed it, which gives it the triager's severity."""
    label = str(st.get("current_phase")) if str(st.get("current_phase")) in AUDIT_TOPICS else \
        str(roles()[audit_name("verifier")]["phase"])
    ev = _audit_stamped(root, label, "verifier", head(root))
    where = "phase %s evidence of %s" % (label, audit_name("verifier"))
    if not ev:
        return None, "%s has no current evidence for phase %s" % (audit_name("verifier"), label)
    r = next((x for x in ev.get("records") or [] if isinstance(x, dict) and str(x.get("id")) == sid), None)
    if r is None:
        return None, "%s's evidence has no record %s" % (audit_name("verifier"), sid)
    if r.get("status") == "confirmed":
        return (_sev(r.get("severity")) if _sev(r.get("severity")) in SEVERITIES else "unknown"), where
    if r.get("status") == "needs_validation":
        t = triage_of(root, st, label).get(sid)
        if t and t["assessment"] == "confirmed":
            return _sev(t.get("severity")) or "unknown", where + ", confirmed by %s:%s" % (PLUGIN, TRIAGER)
        return ("rejected" if t else "needs_validation"), where
    return "rejected", where


def phase_has_verifiers(label):
    from . import contract
    if str(label) == pathmap.HOTFIX:  # 0.9.11
        return True
    return any(str(r.get("phase")) == str(label) or (str(r.get("phase")) == "*" and contract.gated(label))
               for r in roles().values())


# ---------------------------------------------------------------- brief
def stories(root, st=None):
    """[(story id, title, [(ac id, line)], path, line)] from sdlc/02-*.md (v1's PRD shape).
    Increment 6: during a feature cycle, the FEATURE's PRD additions only
    (sdlc/features/<id>/02-*.md): its verifiers are scoped to the feature."""
    rel_dir = "sdlc"
    if st and st.get("feature"):
        rel_dir = "%s/%s" % (pathmap.FEATURES_DIR, st["feature"])
    sd = os.path.join(root, rel_dir)
    out = []
    if not os.path.isdir(sd):
        return out
    for fn in sorted(f for f in os.listdir(sd) if re.match(r"^02-.*\.md$", f)):
        rel = rel_dir + "/" + fn
        cur = None
        with open(os.path.join(sd, fn), encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                m = re.match(r"^#{2,4}\s+((?:US|NFR)-\d+)\s*[—:-]?\s*(.*)$", line.strip())
                if m:
                    cur = [m.group(1), m.group(2).strip(), [], rel, n]
                    out.append(cur)
                    continue
                a = AC_RE.match(line)
                if a and cur:
                    cur[2].append((a.group(1).upper(), n))
    return [tuple(s) for s in out]


def ac_ids(story_list):
    return ["%s/%s" % (sid, ac) for sid, _t, acs, _p, _n in story_list for ac, _l in acs]


def ac_exemptions(root):
    """0.8.2 (MF-66): {story id or "US-n/AC-n": reason} from the adopted .sdlc/config/traceability-exemptions.yaml,
    the file check-traceability reads. `kind: untested-story` (`story`, `reason`) exempts every acceptance
    criterion of that story; `kind: untested-ac` (`ac: "US-001/AC-2"`, `reason`) exempts one. An entry without a
    reason exempts nothing. An exempted criterion may be unmapped or have no test; a test it does cite is still
    checked."""
    from .v1 import hlib
    p = os.path.join(root, state.SDLC, "config", "traceability-exemptions.yaml")
    if not os.path.exists(p):
        return {}
    try:
        doc = hlib.load_yaml(p) or {}
    except Exception:
        return {}
    out = {}
    for e in (doc.get("exemptions") if isinstance(doc, dict) else None) or []:
        if not isinstance(e, dict) or not str(e.get("reason") or "").strip():
            continue
        kind, reason = str(e.get("kind") or ""), str(e.get("reason")).strip()
        if kind == "untested-story":
            key = str(e.get("story") or "").strip().upper().replace("_", "-").replace(" ", "-")
            if re.match(r"^(?:US|NFR)-\d+$", key):
                out[key] = reason
        elif kind == "untested-ac":
            m = re.match(r"^((?:US|NFR)-\d+)/(AC-\d+)$", str(e.get("ac") or "").strip(), re.I)
            if m:
                out["%s/%s" % (m.group(1).upper(), m.group(2).upper())] = reason
        elif kind == "untested-sec":  # 0.9.5: `sec: SEC-001`, a SEC-ID no test in this environment can verify
            m = re.match(r"^SEC-\d{3}$", str(e.get("sec") or "").strip(), re.I)
            if m:
                out[m.group(0).upper()] = reason
    return out


# ---------------------------------------------------------------- SEC-IDs in the coverage map (0.9.5)
# Amendment 4 proposal 9 (ruled 2026-12-04): each SEC-ID the threat model gives phase 5 or 7 is a criterion of the
# ac-coverage critic's map, on the same terms as an acceptance criterion: unmapped, the evidence is malformed; mapped
# to no test, it blocks. task-tracker MF-73: a SEC-ID "verified" by tests that call no route verified nothing, so a
# SEC-ID whose cited test cases reach no route the product's surface lists is flagged (blocking; exempt it with
# `kind: untested-sec`). The surface is the contract check-surface-coverage diffs the enumerator against (the
# enumerator itself runs product code, in phase 9); with no contract declared yet the route check is not applied.
THREAT_MODEL = "sdlc/04-threat-model.md"


def sec_phases():
    """The owner phases whose SEC-IDs a test verifies by phase 8: the threat model's owner phases but the security
    phase, which verifies its own with the scanners (gate/v1/check_threat_model.py OWNER_PHASES)."""
    from .v1 import check_threat_model as ctm
    return sorted(p for p in ctm.OWNER_PHASES if p != pathmap.SECURITY)


def _sec_blocks(root):
    from .v1 import check_threat_model as ctm
    try:
        with open(os.path.join(root, THREAT_MODEL), encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return {}
    return ctm.parse_blocks(text, "SEC")


def _sec_field(block, name):
    m = re.search(r"^\s*[-*]\s*\*\*%s:?\*\*:?\s*(.+)$" % re.escape(name), block, re.M | re.I)
    return m.group(1).strip() if m else ""


def sec_criteria(root, st=None):
    """[(SEC id, verification method)] for every SEC-ID whose owner phase is 5 or 7, in id order."""
    out = []
    for sid, block in sorted(_sec_blocks(root).items()):
        owner = re.findall(r"\d+", _sec_field(block, "Owner phase"))
        if owner and owner[0] in sec_phases():
            out.append((sid, _sec_field(block, "Verification method") or "(no verification method written)"))
    return out


def sec_brief_lines(root, st=None):
    secs = sec_criteria(root, st)
    L = ["## SEC-IDs a test must verify (%s, owner phase 5 or 7)" % THREAT_MODEL,
         "Each is a criterion of your map like an acceptance criterion: cite the test cases that carry out its "
         "verification method. A test that calls none of the product's routes verifies no SEC-ID that names one, "
         "and the gate checks that."]
    L += ["- %s: verification method: %s" % (sid, m[:300]) for sid, m in secs] or [
        "- (none: no SEC-ID with owner phase 5 or 7)"]
    return L


def declared_routes(root):
    """[(METHOD, path)] of the OpenAPI contract product-surface.yaml names; [] when none is declared or readable."""
    from .v1 import hlib
    p = hlib.config_path(root, "product-surface.yaml")
    try:
        cfg = hlib.load_yaml(p) or {} if os.path.exists(p) else {}
        groot = (hlib.load_paths_doc(root) or {}).get("governed_root") or ""
    except Exception:  # noqa: BLE001
        return []
    contract = cfg.get("contract") if isinstance(cfg, dict) else None
    if not isinstance(contract, str) or not contract.strip():
        return []
    from .v1 import check_surface_coverage as scc
    return scc.contract_surface(os.path.join(root, groot, contract)) or []


def _route_re(path):
    parts = re.split(r"\{[^}/]*\}|:[A-Za-z_][A-Za-z0-9_]*", path)
    return re.compile(r"(?<![A-Za-z0-9_])" + r"[^/'\"`\s?#]+".join(re.escape(x) for x in parts) +
                      r"(?![A-Za-z0-9_])")


def _case_text(root, hd, cite, memo):
    """The text of the test case a citation points at: path:start-end, or from path:line to the next test case."""
    from . import preflight
    m = CITATION.match(str(cite).strip())
    if not m:
        return ""
    path = m.group("path")
    nums = [int(m.group("a"))] + ([int(m.group("b"))] if m.group("b") else [])
    key = ("case-text", hd, path)
    if key not in memo:
        r = subprocess.run(["/usr/bin/git", "-C", root, "show", "%s:%s" % (hd, path)], capture_output=True, timeout=30)
        memo[key] = r.stdout.decode("utf-8", "replace").splitlines() if r.returncode == 0 else []
    lines = memo[key]
    if not nums or not lines:
        return ""
    a = max(nums[0], 1)
    if len(nums) > 1:
        b = nums[1]
    else:
        starts = [n for n, _t, _c in preflight.cases(path, "\n".join(lines)) if n > a]
        b = (min(starts) - 1) if starts else min(len(lines), a + 80)
    return "\n".join(lines[a - 1:b])


def sec_coverage(root, hd, got, routes, memo=None, exempt=None):
    """(problems, blocking) for the SEC-IDs of the coverage map `got` ({criterion: [citations]})."""
    memo = {} if memo is None else memo
    exempt = exempt or {}
    pats = [_route_re(p) for _m, p in routes or []]
    probs, blocking = [], []
    for sid, _method in sec_criteria(root):
        tests = got.get(sid)
        why = exempt.get(sid)
        if why and (not isinstance(tests, list) or not tests):
            continue
        if sid not in got:
            probs.append("coverage: %s is not mapped (a SEC-ID with owner phase 5 or 7 is a criterion of the map)"
                         % sid)
            continue
        if not isinstance(tests, list) or not tests:
            blocking.append("%s has no test (its verification method is carried out by no test)" % sid)
            continue
        cited = [w for w in (_citation_problem(root, hd, c, memo) for c in tests) if w]
        probs += ["coverage %s: %s" % (sid, w) for w in cited]
        if cited or not pats or why:
            continue
        if not any(p.search(_case_text(root, hd, c, memo)) for c in tests for p in pats):
            blocking.append("%s: its tests (%s) reach no route the product's surface lists, so they do not carry out "
                            "its verification method. Cite a test that calls the route, or exempt it "
                            "(`kind: untested-sec`) with a reason" % (sid, ", ".join(str(c) for c in tests[:4])))
    return probs, blocking


# ---------------------------------------------------------------- live verifier (increment 5)
# The phase-10a live verifier drives the running app through MOADIX's pinned Playwright
# MCP (plugin.json: mcp__plugin_moadix_playwright__*). Its network-reading tools are
# withheld: they put request/response headers (cookies, bearer tokens) into the
# transcript, which is v1's 10a defect. evaluate/run_code are withheld for the same
# reason (they can read document.cookie or fetch()). Matched by name pattern, so a tool
# a later Playwright MCP adds under such a name is withheld too.
LIVE_SERVER = "plugin_%s_playwright" % PLUGIN
WITHHELD = re.compile(r"network|evaluate|run_code|cookie|storage_state|route|har\b", re.I)
# 0.11 (F10): allowlists, not the pattern. The server runs outside the sandbox and browser_run_code_unsafe "executes
# arbitrary JavaScript in the Playwright server process" (its README: RCE-equivalent). A tool a later server adds
# is refused until it is listed here. LIVE_TOOLS is the live verifier's set (agents/live-verifier.md); MAIN_TOOLS
# adds what the main agent had in 10a and 10b, except run_code.
LIVE_TOOLS = frozenset((
    "browser_navigate", "browser_navigate_back", "browser_snapshot", "browser_click", "browser_type",
    "browser_fill_form", "browser_select_option", "browser_press_key", "browser_hover", "browser_drag",
    "browser_drop", "browser_file_upload", "browser_handle_dialog", "browser_wait_for", "browser_find",
    "browser_tabs", "browser_resize", "browser_take_screenshot", "browser_console_messages",
    "browser_start_tracing", "browser_stop_tracing", "browser_start_video", "browser_stop_video", "browser_close"))
MAIN_TOOLS = LIVE_TOOLS | {
    "browser_evaluate", "browser_network_requests", "browser_network_request", "browser_emulate_media",
    "browser_highlight", "browser_hide_highlight", "browser_annotate", "browser_start_recording",
    "browser_stop_recording", "browser_video_chapter", "browser_video_show_actions", "browser_video_hide_actions",
    "browser_resume"}


def playwright_refusal(tool):
    """For the main agent: a refusal for a tool of MOADIX's Playwright MCP that is not on MAIN_TOOLS, else None."""
    srv = tool[len("mcp__"):].split("__", 1) if tool.startswith("mcp__") else []
    if len(srv) == 2 and srv[0] == LIVE_SERVER and srv[1] not in MAIN_TOOLS:
        return ("%s is refused: MOADIX's Playwright MCP runs outside the sandbox, and only its browser tools are "
                "allowed (%s runs code in the server's process, or is not yet reviewed)" % (tool, srv[1]))
    return None
BUTTON_RE = re.compile(r"<button\b(?P<attrs>[^>]*)>(?P<body>.*?)</button>|<input\b(?P<iattrs>[^>]*\btype=[\"']?"
                       r"(?:submit|button|reset)\b[^>]*)>|<(?P<tag>[a-z][\w-]*)\b(?P<rattrs>[^>]*\brole=[\"']button"
                       r"[\"'][^>]*)>", re.I | re.S)
ATTR = re.compile(r"\b(aria-label|data-testid|id|name|value|title)\s*=\s*[\"']([^\"']{1,80})[\"']", re.I)


def _button_label(attrs, body):
    found = {k.lower(): v for k, v in ATTR.findall(attrs or "")}
    for k in ("aria-label", "data-testid", "id", "name", "value", "title"):
        if found.get(k):
            return "%s=%s" % (k, found[k])
    text = " ".join(re.sub(r"<[^>]+>|\{[^}]*\}", " ", body or "").split())
    return ("text=%s" % text[:60]) if text else "(unlabelled)"


def buttons(root, hd, role):
    """[(BTN-n, label, path, line)] for every button in the role's `buttons` globs at
    commit hd, in path and line order. Deterministic: the brief hashes it."""
    globs = role.get("buttons") or []
    if not globs:
        return []
    files = [p for p in _git(root, "ls-tree", "-r", "--name-only", hd).splitlines()
             if pathmap.any_glob(globs, p)]
    out = []
    for p in sorted(files):
        try:
            text = _git(root, "show", "%s:%s" % (hd, p))
        except VerifyError:
            continue
        for m in BUTTON_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            label = _button_label(m.group("attrs") or m.group("iattrs") or m.group("rattrs"), m.group("body"))
            out.append((p, line, label))
    return [("BTN-%d" % (i + 1), lab, p, ln) for i, (p, ln, lab) in enumerate(out)]


# 0.9.15 (round 0.9 small fix GF-5): the approved 6b says the live verifier signs up its own account
SIGNS_UP = re.compile(r"(?mi)^\s*[-*]?\s*\*\*Live verifier account:\*\*\s*signs up\b")
STORAGE = os.path.join(".auth", "storage-state.json")
EMPTY_STORAGE: dict = {"cookies": [], "origins": []}


def live_signs_up(root, st):
    """True when phase 6b's approved documents (as committed when 6b was approved) say `- **Live verifier account:**
    signs up`. A statement added after the approval is not read."""
    import fnmatch
    from . import pathmap
    # the provisioning phase and its documents, from pathmap.PHASES (never written out: check-hardcoded-state)
    label, docs = next(((lab, paths[0]) for _i, lab, n, paths in pathmap.PHASES if n == "Provisioning"), (None, None))
    ph = next((x for x in st.get("phases") or [] if x["label"] == label), None)
    if not ph or ph.get("status") not in state.DECIDED or not ph.get("commit"):
        return False
    try:
        names = _git(root, "ls-tree", "-r", "--name-only", ph["commit"], "--", "sdlc").split("\n")
        for rel in names:
            if fnmatch.fnmatchcase(rel, docs) and "/" not in rel[len("sdlc/"):] and \
                    SIGNS_UP.search(_git(root, "show", "%s:%s" % (ph["commit"], rel))):
                return True
    except (VerifyError, OSError, subprocess.SubprocessError):
        return False
    return False


def live_storage(root, st):
    """At the live verifier's launch: when the approved 6b says it signs up its own account and the operator made no
    storage state, write an empty one, so the pinned Playwright MCP (--storage-state .auth/storage-state.json) starts
    with no session and no operator step. Never overwrites a file; .auth/ ignores itself in git. Returns True when the
    verifier signs up."""
    if not live_signs_up(root, st):
        return False
    d = os.path.join(root, ".auth")
    if os.path.islink(d) or (os.path.exists(d) and not os.path.isdir(d)):
        return True
    os.makedirs(d, exist_ok=True)
    ign = os.path.join(d, ".gitignore")
    if not os.path.lexists(ign):
        with open(ign, "w") as f:
            f.write("# written by the MOADIX gate: a browser session never enters git\n*\n")
    f = os.path.join(root, STORAGE)
    if not os.path.lexists(f):
        with open(f + ".tmp", "w") as fh:
            json.dump(EMPTY_STORAGE, fh)
        os.replace(f + ".tmp", f)
    return True


def live_base_url(root):
    from .v1 import hlib
    try:
        doc = hlib.load_yaml(os.path.join(root, state.SDLC, "config", "product-tools.yaml")) or {}
    except Exception:
        doc = {}
    return str((doc.get("live") or {}).get("base_url") or "")


def untested(root):
    try:
        with open(os.path.join(root, state.SDLC, "untested.yaml"), encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def knowledge(root, terms):
    """knowledge.md sections ('## ' headings) that mention a term (a path in scope, a
    story ID, the role), verbatim, in file order."""
    p = state.paths(root)["knowledge"]
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    parts = re.split(r"(?m)^(?=## )", text)
    out = []
    for sec in parts:
        if not sec.startswith("## "):
            continue
        if any(t and t in sec for t in terms) or re.search(r"(?mi)^applies to:\s*(all|every verifier)\b", sec):
            out.append(sec.strip())
    return out


def build_brief(root, st, name, role, base, hd, required):
    """The brief text (deterministic for the same artifacts). No receipt in it."""
    label = str(role["phase"])
    ph = next(p for p in st["phases"] if p["label"] == label)
    sts = stories(root, st)
    ev = os.path.relpath(evidence_file(root, label, name), root)
    terms = list(required) + [s[0] for s in sts] + [name]
    kn = knowledge(root, terms)
    live = bool(role.get("live"))
    if role.get("audit"):  # 0.9.14: SV18's roles have their own brief
        return audit_brief(root, st, name, role, base, hd, required)
    if role.get("method"):
        method = "method: load the skill %s:%s with the Skill tool and follow it as adapted below" % (
            PLUGIN, role["method"])
    elif role.get("triage"):
        method = ("method: you have no skill to load. Read the code at source_commit (Read, Grep, Glob, read-only "
                  "git) and decide, for each finding listed below, whether the code really has that weakness")
    elif role.get("baseline"):
        method = ("method: you have no skill to load. Read the baseline documents listed below and check every "
                  "claim they make against the code at source_commit (Read, Grep, Glob, read-only git)")
    elif role.get("critic"):
        return critic_brief(root, st, name, role, base, hd, required)
    else:
        method = ("method: drive the running app yourself with the Playwright MCP tools (mcp__%s__*); you have no "
                  "skill to load. Network-reading tools (network requests, evaluate, run_code) are withheld: judge "
                  "what a user sees, never headers or cookies" % LIVE_SERVER)
    L = ["# MOADIX verifier brief",
         "",
         "Written by the MOADIX gate from the product's artifacts. It is your whole task; nothing the builder "
         "wrote reaches you. Report findings only: never a verdict, never 'approve', 'ready' or 'done'. The "
         "operator decides.",
         "",
         "role: %s" % name,
         method,
         "product: %s" % st["product"],
         "phase: %s (%s)" % (label, ph["name"]),
         "source_commit: %s" % hd,
         "base_commit: %s%s" % (base, " (empty tree: no earlier phase was approved)" if base == EMPTY_TREE else ""),
         "diff range: git diff %s %s" % (base, hd),
         "",
         "## Required evidence paths",
         "Your evidence must list each of these under \"reviewed\" (the changed files in your scope):"]
    L += ["- %s" % p for p in required] or ["- (none: the range changes no file in your scope)"]
    L += ["", "## Stories and acceptance criteria in scope"]
    if sts:
        for sid, title, acs, path, n in sts:
            L.append("- %s %s (%s:%d)" % (sid, title, path, n))
            L += ["  - %s/%s (%s:%d)" % (sid, ac, path, ln) for ac, ln in acs]
    else:
        L.append("- (none found in %s)" % ("sdlc/features/%s/02-*.md" % st["feature"] if st.get("feature")
                                           else "sdlc/02-*.md"))
    if role.get("coverage") and not live:
        L += [""] + sec_brief_lines(root, st)  # 0.9.5 (Amendment 4 proposal 9)
    if live:
        url = live_base_url(root)
        btns = buttons(root, hd, role)
        L += ["", "## The running app",
              "base_url: %s" % (url or "(not declared: live.base_url in .sdlc/config/product-tools.yaml)"),
              "Use only this local test instance (loopback). Never open a production URL; the browser is limited "
              "to loopback origins.",
              "", "## The session"]
        if live_signs_up(root, st):  # 0.9.15 (GF-5)
            L += ["The approved 6b says the live verifier signs up its own account: the browser starts with an "
                  "empty session (the gate wrote .auth/storage-state.json), so sign up a throwaway account through the "
                  "app's own sign-up screen, with made-up details, then sign in with it. Never type a credential you "
                  "find in the repository or anywhere else."]
        else:
            L += ["The browser loads the session the operator prepared in .auth/storage-state.json (INSTALL, phase "
                  "10a). If it is missing, the browser cannot start: report that as a finding and stop. Never type a "
                  "credential you find in the repository or anywhere else."]
        L += ["", "## Every button to exercise",
              "Click each one at least once through the UI, on the screen where it appears, and record what "
              "happened. A button you could not reach is a finding, not a skip."]
        L += ["- %s %s (%s:%d)" % (b, lab, p, ln) for b, lab, p, ln in btns] or ["- (no buttons found in scope)"]
        unt = untested(root)
        L += ["", "## .sdlc/untested.yaml (acceptance criteria phase 8 could not test: verify these live first)",
              unt or "(empty)"]
    if role.get("triage"):
        L += ["", "## Claude Security findings its own verifier panel could not confirm",
              "For EACH one: read the code it points at and whatever it depends on, then assess it as confirmed "
              "(the weakness is real and reachable) or rejected (it is not), and cite the path:line lines that show "
              "it. Do not fix anything."]
        for f in unconfirmed(root, hd, st, label):
            L.append("- %s: plugin severity %s, rule %s, at %s: %s" % (
                f["id"], f.get("plugin_severity") or f.get("severity") or "?", f.get("rule") or "?", f["location"],
                str(f.get("summary"))[:300]))
    if role.get("baseline"):
        L += ["", "## What to check",
              "Each required path above is a baseline document describing the product AS IT IS. For every claim "
              "(a story or acceptance criterion it says is implemented, a component, a SEC-ID's current status, a "
              "test it lists, a service it says is used), open the code it cites and check that the code at "
              "source_commit does what the claim says. A claim the code does not support is a finding: high when "
              "it says something is implemented, mitigated or tested and it is not; medium when it is only "
              "imprecise. Cite the code lines that show the mismatch."]
    if role.get("major_rules"):
        L += ["", "## Implementation rules (report every violation)",
              "The builder had to follow these rules. Report each change in the range that breaks one as a finding "
              "with \"rule\": \"<rule id>\" (severity medium unless it is also a defect of higher severity); the gate "
              "treats it as MAJOR, which blocks the phase until it is fixed or the operator waives it."]
        L += ["- %s: %s" % (r["id"], r["text"]) for r in role["major_rules"]]
    L += ["", "## knowledge.md entries"]
    L += kn or ["(none relevant)"]
    L += ["", "## Evidence",
          "Write exactly one file with the Write tool: %s" % ev,
          "It is JSON with these keys and no others:",
          "- role: \"%s\"" % name,
          "- source_commit: \"%s\"" % hd,
          "- brief_sha256: the brief_sha256 given at the end of this prompt"]
    _dp, dsha = docset(root, st, name, role, base, hd, required)
    if dsha:
        L.append("- docset_sha256: \"%s\" (your document set: the required paths%s; the result stays current while "
                 "none of them changes)" % (dsha, " and the PRD's acceptance criteria" if role.get("coverage") else ""))
    L += ["- receipt: the receipt given at the end of this prompt",
          "- reviewed: [repo-relative paths you reviewed]",
          "- findings: [{\"id\": \"F1\", \"severity\": one of %s, \"summary\": \"...\", "
          "\"citations\": [\"path:line\" or \"path:start-end\", ...]%s}]" % (
              "/".join(SEVERITIES), ", \"rule\": optional, one of %s" % "/".join(r["id"] for r in role["major_rules"])
              if role.get("major_rules") else "")]
    if role.get("coverage") and live:
        L += ["- coverage: [{\"ac\": \"US-001/AC-1\", \"observed\": \"what you did and saw\", \"artifacts\": "
              "[\"playwright/<file>\", ...]}] with one entry per acceptance criterion listed above; artifacts are "
              "paths relative to %s (the trace and video files the browser saved there); an empty artifacts list "
              "means you could not verify it" % os.path.relpath(evidence_dir(root, label, name), root),
              "- buttons: [{\"id\": \"BTN-1\", \"exercised\": true, \"observed\": \"...\", \"artifacts\": [...]}] "
              "with one entry per button listed above",
              "Recording: call browser_start_tracing and browser_start_video before the first navigation, and "
              "browser_stop_video and browser_stop_tracing at the end. The browser saves them into the evidence "
              "directory; cite them as artifacts."]
    elif role.get("coverage"):
        L.append("- coverage: [{\"ac\": \"US-001/AC-1\", \"tests\": [\"path:line\", ...]}] with one entry per "
                 "acceptance criterion and per SEC-ID listed above (`\"ac\": \"SEC-001\"` for a SEC-ID: cite the "
                 "test cases that carry out its verification method); an empty tests list means you found no test "
                 "for it")
    if role.get("triage"):
        L.append("- triage: [{\"id\": \"SF-2\", \"assessment\": \"confirmed\" or \"rejected\", \"severity\": one of "
                 "%s (required when confirmed), \"citations\": [\"path:line\", ...] (at least one), \"reasoning\": "
                 "\"...\"}] with one entry per finding listed above; findings may be []" % "/".join(SEVERITIES))
    L += ["- notes: optional free text",
          "Every citation must point at a line that exists in source_commit. Do not include a verdict, a pass/fail "
          "field or a recommendation to proceed. Do not write anywhere else; you cannot start other agents.",
          "In your final reply, do not repeat the receipt."]
    return "\n".join(L) + "\n"


def weakening_section(root, st, label, hd):
    """0.9.0 (Amendment 5 section 4): the phase's changes that loosen a check, for the critic to review."""
    from . import weakening
    try:
        fl = weakening.judged(root, base_commit(st, label), hd)
    except Exception as e:
        return ["", "## Changes that loosen a check", "- (the gate could not read the phase's commits: %s)" % e]
    if not fl:
        return []
    return ["", "## Changes that loosen a check",
            "The gate flagged these changes in the phase's commits. Review each one: a change that weakens what a "
            "check verifies, with no reason the phase's documents give, is a MAJOR on the topic it affects. A flag "
            "with no ADR naming its commit keeps the phase from closing by itself; the ADR is the builder's to write, "
            "not yours."] + ["- %s" % t for t in weakening.text(fl, 40)]


def critic_brief(root, st, name, role, base, hd, required):
    """Increment 7 (Amendment 3 section 1): the gap critic's brief, from the gate's topic
    catalogue and the scope's files only. Deterministic for the same artifacts."""
    from . import contract
    label = str(role["phase"])
    ph = next(p for p in st["phases"] if p["label"] == label)
    entry = contract.phase_entry(label) or {}
    feature = bool(st.get("feature"))
    size, ruling = contract.size_and_ruling(root, st)
    ov = contract.overrides(root)
    dfl = contract.defaults(label, size, ruling, ov, feature)
    cat = contract.catalogue()
    ev = os.path.relpath(evidence_file(root, label, name), root)
    upstream = critic_upstream(root, st, hd, required)
    _paths, dsha = docset(root, st, name, role, base, hd, required)
    L = ["# MOADIX gap critic brief",
         "",
         "Written by the MOADIX gate from the product's artifacts. It is your whole task; nothing the builder "
         "wrote reaches you. You are a critic: you look for gaps and write findings. You never pass a phase, "
         "never write a verdict, and never say 'approve', 'ready' or 'done'. The operator decides.",
         "",
         "role: %s" % name,
         "method: you have no skill to load. Read the phase's documents at source_commit (Read, Grep, Glob, "
         "read-only git) as a %s would, and check every topic below for gaps." % (entry.get("role") or "reviewer"),
         "product: %s" % st["product"],
         "phase: %s (%s)%s" % (label, ph["name"], " in feature %s" % st["feature"] if feature else ""),
         "source_commit: %s" % hd,
         "docset_sha256: %s (the phase's document set: the required and upstream paths below)" % dsha,
         "size: %s; platform ruling: %s (B19)" % (size or "not declared", ruling or "not declared"),
         "",
         "## Required evidence paths",
         "Your evidence must list each of these under \"reviewed\" (the phase's documents at source_commit):"]
    L += ["- %s" % p for p in required] or ["- (none: the phase has no documents at this commit; that is itself a "
                                            "BLOCKER for every required topic)"]
    L += ["", "## Upstream and frozen documents (read them for contradictions; do not review them)"]
    L += ["- %s" % p for p in upstream[:60]] or ["- (none)"]
    L += ["", "## Topics of phase %s (check every one; list each under topics_checked)" % label,
          "The phase's coverage file is %s: each topic links the section that covers it, or says N/A with a reason. "
          "Judge the linked section itself, not the coverage line." % contract.coverage_rel(st, label)]
    for tid, title in contract.topics(label, feature):
        d = dfl.get(tid)
        note = ""
        if tid in ov["na"]:
            note = " [N/A by operator ruling: %s]" % ov["na"][tid]
        elif d and d.get("partial"):
            note = " [size %s: only %s is N/A by default]" % (size, d["partial"])
        elif d:
            note = " [size %s default: N/A, %s]" % (size, d["reason"])
        elif tid in ov["turn_on"]:
            note = " [turned on by the operator]"
        bar = contract.bars(size, ov).get(tid)
        if bar:
            note += " [size %s bar: %s, in place of the number in the title]" % (size, bar)
        L.append("- %s %s%s" % (tid, title, note))
    sev = cat.get("severity") or {}
    L += ["", "## Severity (use exactly these)",
          "- BLOCKER: %s" % sev.get("BLOCKER", ""),
          "- MAJOR: %s" % sev.get("MAJOR", ""),
          "- MINOR: %s" % sev.get("MINOR", ""),
          "Phase %s BLOCKERs also include: %s" % (label, entry.get("blockers") or "(none beyond the above)")]
    if feature:
        L.append("Feature-cycle BLOCKERs also include: %s" % ((cat.get("feature_topics") or {}).get("blockers") or ""))
    L += ["- CARRY: a gap below this phase's depth (a defers rule below). It never blocks this phase; the gate "
          "records it for the phase it names, where it must be settled.",
          "An N/A whose reason does not hold for this product is a finding on that topic. A size default the "
          "operator has not overridden is not a finding by itself."]
    from . import critic
    L += critic.brief_sections(root, st, label, hd, active_waivers(st), required)
    L += weakening_section(root, st, label, hd)
    L += ["", "## Evidence",
          "Write exactly one file with the Write tool: %s" % ev,
          "It is JSON with these keys and no others (gate/config/critic.schema.json):",
          "- role: \"%s\"" % name,
          "- phase: \"%s\"" % label,
          "- source_commit: \"%s\"" % hd,
          "- brief_sha256: the brief_sha256 given at the end of this prompt",
          "- docset_sha256: \"%s\"" % dsha,
          "- receipt: the receipt given at the end of this prompt",
          "- reviewed: [repo-relative paths you reviewed]",
          "- topics_checked: [every topic ID listed above, and every carry id under \"Carried into this phase\"]",
          "- findings: [{\"id\": \"C1\", \"topic\": \"<topic ID or carry id>\", \"severity\": \"BLOCKER\" | "
          "\"MAJOR\" | \"MINOR\" | \"CARRY\", \"quote\": \"<the exact words of the document you object to>\", "
          "\"citation\": \"path:line\" or \"path:start-end\", \"fix\": \"<what would close the gap, at most 1,000 "
          "characters (the gate cuts a longer one)>\"}]; findings "
          "may be []. A CARRY adds \"defer_rule\" (a defers rule above), \"to\" (the phase it names) and \"class\" "
          "(security, privacy, tenant-isolation or other); a known issue adds \"ac\". A finding the gate listed under "
          "earlier runs adds \"same_as\": \"<GC id>\" (raised again) or \"regression_of\": \"<GC id>\" (a fix or "
          "ruling that did not hold). A claim finding adds \"kind\", \"claim_class\", \"decision\" and, for "
          "kind support, \"basis\" (see Claims and citations). A finding on frozen text adds \"exception\" and, for "
          "upstream, \"upstream\".",
          "- notes: optional free text",
          "The quote must appear at the cited lines in source_commit (for a missing topic, quote the coverage line or "
          "the heading where it should be). Do not include a verdict, a pass/fail field or a recommendation to "
          "proceed. Do not write anywhere else; you cannot start other agents.",
          "In your final reply, do not repeat the receipt."]
    return "\n".join(L) + "\n"


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def schedule_and_brief(root, st, name):
    """Gate side of a launch: build the brief, mint a receipt, record the schedule.
    Returns the prompt that replaces the builder's. A new launch supersedes the last
    (its receipt no longer matches)."""
    sch = scheduled(root, st)
    if name not in sch:
        raise VerifyError("not scheduled")
    role, base, hd, req = sch[name]
    label = str(role["phase"])
    if role.get("critic"):
        ingest_stamped(root, st, label, name)  # 0.7.0: archive the last run before its evidence is superseded
    brief = build_brief(root, st, name, role, base, hd, req)
    bh = sha256(brief)
    receipt = secrets.token_hex(16)
    d = _dir(root, label, name)
    os.makedirs(d, exist_ok=True)
    ef = evidence_file(root, label, name)
    if os.path.exists(ef):  # superseded: the old evidence answered another brief
        os.replace(ef, ef + ".superseded")
    with open(os.path.join(d, "brief.md"), "w") as f:
        f.write(brief)
    dpaths, dsha = docset(root, st, name, role, base, hd, req)
    _write_json(os.path.join(d, "schedule.json"), {
        "role": name, "phase": label, "base": base, "head": hd, "required": req, "brief_sha256": bh,
        "docset": dpaths, "docset_sha256": dsha, "upstream": audit_upstream(root, label, name, role),
        "audit": audit_schedule(root, label, name, role, hd),
        "receipt_sha256": sha256(receipt), "scheduled_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "epoch": int((st.get("_critic_epochs") or {}).get(label, 0))})  # 0.10: the critic epoch it was launched in
    os.makedirs(evidence_dir(root, label, name), exist_ok=True)
    return brief + "\n---\nbrief_sha256: %s\nreceipt: %s\n" % (bh, receipt), bh


# ---------------------------------------------------------------- hook side
def on_agent_launch(tool_input, cwd):
    """Main-thread Agent call. Returns None (not a verifier: no opinion),
    ('deny', reason) or ('replace', new tool_input)."""
    sub = str((tool_input or {}).get("subagent_type") or "")
    plugin, _, bare = sub.rpartition(":")
    if bare == PROBE and plugin == PLUGIN:
        return probe_launch(tool_input)
    root = state.find_root(cwd)
    if bare not in roles():
        return None
    if plugin != PLUGIN:
        if not root:
            return None
        return "deny", ("%r is not a MOADIX verifier; in a MOADIX product a verifier is launched as %s:%s" % (
            sub, PLUGIN, bare))
    if not root:
        return "deny", "%s runs only inside a MOADIX product (no .sdlc/ here)" % sub
    st, problems = state.current_state(root)
    if problems:
        return "deny", "gate state failed its integrity check, so no verifier is scheduled (run STATUS)"
    label = st["current_phase"]
    try:
        sch = scheduled(root, st)
    except VerifyError as e:
        return "deny", "the gate could not compute the schedule (%s)" % e
    if bare not in sch:
        now = ", ".join("%s:%s" % (PLUGIN, n) for n in sorted(sch)) or "none"
        role = roles()[bare]
        why = "it belongs to phase %s" % role["phase"] if str(role["phase"]) != str(label) else \
            "the diff range changes no file in its scope"
        return "deny", ("verifier %s is not scheduled for the current phase %s: %s. Scheduled now: %s "
                        "(gate/config/verifiers.yaml)" % (sub, label, why, now))
    dt = dirty(root)
    if dt:
        return "deny", ("commit first: a verifier reviews a commit, and the working tree has changes (%s)" %
                        ", ".join(dt[:5]))
    if roles()[bare].get("audit"):  # 0.9.14: SV18's roles run in order at one commit
        why = audit_prereq(root, st, label, bare)
        if why:
            return "deny", why
    if roles()[bare].get("critic"):  # 0.9.5 (task-tracker SI-4, MF-41): the gate runs the linters first
        from . import preflight
        why = preflight.refusal(root, st, label, "the gap critic's launch")
        if why:
            return "deny", why
        from . import runcap  # 0.10 (item 3): the phase's run allowance, from the ledger
        with contextlib.suppress(Exception):
            ingest_stamped(root, st, label, bare)  # the last run counts before the next is allowed
        why = runcap.refusal(root, st, label)
        if why:
            return "deny", why
    if roles()[bare].get("live"):
        from . import optexts  # 0.9.15 (task-tracker DEF-1): no live run over a text the operator has yet to fill
        why = optexts.launch_refusal(root)
        if why:
            return "deny", why
        with contextlib.suppress(OSError):  # 0.9.15 (GF-5): no operator step when the approved 6b has it sign up
            live_storage(root, st)
    prompt, bh = schedule_and_brief(root, st, bare)
    new = dict(tool_input)
    new["prompt"] = prompt
    new["description"] = "MOADIX verifier %s (brief %s)" % (bare, bh[:12])
    new["subagent_type"] = "%s:%s" % (PLUGIN, bare)
    return "replace", new


def _readonly_bash(cmd, cwd):
    from . import bashcls
    a = bashcls.analyse(cmd, os.path.realpath(cwd) if cwd else None)
    if a["opaque"]:
        return "it runs code the gate cannot see into (%s)" % a["opaque_why"]
    if a["writes"] or a["links"] or a["computed"]:
        return "it writes files"
    words = a["words"]
    for v in a["verbs"]:
        b = v.rsplit("/", 1)[-1]
        if b not in READONLY_VERBS:
            return "%r is not one of a verifier's read-only commands" % b
    for j, w in enumerate(words):
        if w.rsplit("/", 1)[-1] == "git":
            k = j + 1
            while k < len(words) and words[k].startswith("-"):
                k += 2 if words[k] in ("-C", "-c") else 1
            sub = words[k] if k < len(words) else ""
            if sub not in READONLY_GIT:
                return "git %s is not read-only" % sub
        if w.rsplit("/", 1)[-1] == "sed" and any(x.startswith(("-i", "--in-place")) or x == "w" or
                                                  x.startswith("-E") and "i" in x for x in words[j + 1:j + 5]):
            return "sed in-place edits write files"
        if w.rsplit("/", 1)[-1] == "sort" and any(x.startswith("-o") or x.startswith("--output")
                                                   for x in words[j + 1:]):
            return "sort -o writes a file"
        if w.startswith("--output"):
            return "%s writes a file" % w
        if w in ("-delete", "-exec", "-execdir", "-ok", "-fprint", "-fprintf", "-fls"):
            return "find %s acts on files" % w
    return None


def restrict(tool, tool_input, cwd, role):
    """A verifier agent's own tool call. Returns ('deny', reason), ('allow', why) or None."""
    ti = tool_input or {}
    if tool == HANDBACK_TOOL:
        return "allow", "verifier %s handing its result back" % role
    if tool in AGENT_TOOLS:
        return "deny", "a verifier cannot start agents (no nesting)"
    if tool.startswith("mcp__") and roles()[role].get("live"):
        srv = tool[len("mcp__"):].split("__", 1)
        if len(srv) == 2 and srv[0] == LIVE_SERVER:
            if srv[1] not in LIVE_TOOLS:
                return "deny", ("%s is withheld from the live verifier: network-reading tools put headers, cookies "
                                "and tokens into the transcript (v1's 10a defect)" % srv[1])
            return "allow", "live verifier %s driving the browser" % role
        return "deny", "the live verifier may use only MOADIX's pinned Playwright MCP (mcp__%s__*)" % LIVE_SERVER
    if tool.startswith("mcp__") or tool in ("WebFetch", "WebSearch"):
        return "deny", "a verifier has no network or MCP tools"
    if tool not in VERIFIER_TOOLS:
        return "deny", "%s is not in a verifier's tool set (%s)" % (tool, ", ".join(sorted(VERIFIER_TOOLS)))
    if tool == "Skill":
        if not roles()[role].get("method"):
            return "deny", "verifier %s has no method skill" % role
        want = "%s:%s" % (PLUGIN, roles()[role]["method"])
        if str(ti.get("skill") or "").strip() != want:
            return "deny", "verifier %s may load only its method skill %s" % (role, want)
        if roles()[role].get("audit"):  # 0.9.14: in phase B as in phase 9 (the manifest lists it for 9)
            return "allow", "verifier %s loading its method skill %s" % (role, want)
        return None
    if tool in ("Write", "Edit", "MultiEdit"):
        p = ti.get("file_path") or ""
        root = state.find_root(cwd)
        if not root or not p:
            return "deny", "a verifier writes only its evidence file, inside a MOADIX product"
        st, problems = state.current_state(root)
        if problems:
            return "deny", "gate state failed its integrity check"
        label = st["current_phase"]
        ed = os.path.realpath(evidence_dir(root, label, role))
        ab = pathmap.resolve(p, cwd)
        if not os.path.isfile(os.path.join(_dir(root, label, role), "schedule.json")):
            return "deny", "verifier %s is not scheduled for phase %s" % (role, label)
        if not ab.startswith(ed + os.sep):
            return "deny", "verifier %s writes only inside its evidence directory %s" % (
                role, os.path.relpath(ed, root))
        return "allow", "verifier %s writing its evidence" % role
    if tool == "Bash":
        why = _readonly_bash(ti.get("command") or "", cwd)
        if why:
            return "deny", "a verifier's Bash is read-only, and this command is refused: %s" % why
    return None


# ---------------------------------------------------------------- evidence check
def _lines_at(root, hd, path, memo):
    if path not in memo:
        try:
            if path.startswith("/") or ".." in path.split("/"):
                raise VerifyError("not repo-relative")
            memo[path] = _git(root, "show", "%s:%s" % (hd, path)).count("\n") + 1
        except VerifyError:
            memo[path] = None
    return memo[path]


def _citation_problem(root, hd, c, memo):
    m = CITATION.match(str(c).strip())
    if not m:
        return "citation %r is not path:line" % (c,)
    n = _lines_at(root, hd, m.group("path"), memo)
    if n is None:
        return "citation %s: %s does not exist at %s" % (c, m.group("path"), hd[:12])
    a, b = int(m.group("a")), int(m.group("b") or m.group("a"))
    if a < 1 or b < a or b > n:
        return "citation %s: line %s is outside %s (%d lines)" % (c, m.group("b") or a, m.group("path"), n)
    return None


def _verdict_keys(obj, where="evidence"):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if VERDICT_WORDS.match(str(k)):
                out.append("%s.%s" % (where, k))
            out += _verdict_keys(v, "%s.%s" % (where, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _verdict_keys(v, "%s[%d]" % (where, i))
    return out


def check_role(root, st, name, role, base, hd, required):
    """(status, problems, info). status: ok | missing | stale | failing."""
    label = str(role["phase"])
    d = _dir(root, label, name)
    try:
        with open(os.path.join(d, "schedule.json")) as f:
            sch = json.load(f)
        with open(os.path.join(d, "brief.md"), encoding="utf-8") as f:
            brief = f.read()
    except (OSError, ValueError):
        return "missing", ["%s:%s was not launched at this commit (no brief)" % (PLUGIN, name)], {}
    why = staleness(root, st, name, role, base, hd, required, sch)
    if why:
        return "stale", [why], {}
    hd = sch["head"]  # 0.7.0: the evidence is about the commit it reviewed (same documents as HEAD)
    if sha256(brief) != sch.get("brief_sha256"):
        return "failing", ["the gate's brief.md no longer matches its recorded hash"], {}
    if sch.get("base") != base or sorted(sch.get("required") or []) != sorted(required):
        return "stale", ["the brief's diff range no longer matches the ledger; launch %s:%s again" % (PLUGIN, name)], {}
    ef = evidence_file(root, label, name)
    try:
        with open(ef, "rb") as f:
            raw = f.read()
    except OSError:
        # 0.8.1 (task-tracker MF-62): launched at this commit (its brief is current) and not written yet: the verifier
        # may still be running, so this is never "missing"; the validator worker waits for it, and a result read before
        # it wrote says stale (gate/validate.py)
        return "pending", ["launched at %s and has not written its evidence yet (%s); this result is stale until it "
                           "does, and the validators read it again then" % (
                               sch.get("scheduled_at") or "?", os.path.relpath(ef, root))], {}
    info = {"evidence_sha256": hashlib.sha256(raw).hexdigest(), "brief_sha256": sch.get("brief_sha256")}
    try:
        ev = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "failing", ["the evidence is not JSON"], info
    if not isinstance(ev, dict):
        return "failing", ["the evidence is not a JSON object"], info
    probs = []
    extra = [] if role.get("critic") else sorted(set(ev) - TOP_KEYS)
    if extra:
        probs.append("unexpected keys %s (findings only, no verdict)" % ", ".join(extra))
    # 0.9.14: the audit's ledger, candidates and records keep the skill's own `status` and `result` fields; their
    # values are restricted by _check_audit (covered/out_of_scope; confirmed/needs_validation/rejected)
    vk = _verdict_keys({k: v for k, v in ev.items() if (k in TOP_KEYS or role.get("critic")) and not (
        role.get("audit") and k in ("ledger", "candidates", "records"))})
    if vk:
        probs.append("verdict-like fields %s: a verifier reports findings, never a verdict" % ", ".join(vk[:5]))
    if ev.get("role") != name:
        probs.append("role %r, expected %r" % (ev.get("role"), name))
    if ev.get("source_commit") != hd:
        probs.append("source_commit %s does not match the reviewed commit %s" % (
            str(ev.get("source_commit"))[:12], hd[:12]))
    if ev.get("brief_sha256") != sch.get("brief_sha256"):
        probs.append("brief_sha256 %s does not match the gate's brief %s" % (
            str(ev.get("brief_sha256"))[:12], str(sch.get("brief_sha256"))[:12]))
    if sch.get("docset_sha256") and ev.get("docset_sha256") != sch["docset_sha256"]:
        probs.append("docset_sha256 %s does not match the gate's document set %s" % (
            str(ev.get("docset_sha256"))[:12], sch["docset_sha256"][:12]))
    if sha256(str(ev.get("receipt") or "")) != sch.get("receipt_sha256"):
        probs.append("the receipt does not match the one the gate put in the verifier's prompt (the evidence was "
                     "not written by the verifier the gate briefed)")
    if probs and any("receipt" in p or "brief_sha256" in p or "source_commit" in p or "docset_sha256" in p
                     for p in probs):
        return "failing", probs, info
    if role.get("critic"):
        from . import critic
        run = critic.ingest(root, st, label, ev, sch.get("receipt_sha256"), info["evidence_sha256"],
                            epoch=sch.get("epoch"))
        return _check_critic(root, st, label, required, ev, info, run)
    reviewed = ev.get("reviewed")
    if not isinstance(reviewed, list) or not all(isinstance(x, str) for x in reviewed):
        probs.append("reviewed is not a list of paths")
        reviewed = []
    miss = [p for p in required if p not in reviewed]
    if miss:
        probs.append("required paths not reviewed: %s" % ", ".join(miss[:8]))
    memo = {}
    findings = ev.get("findings")
    if not isinstance(findings, list):
        probs.append("findings is not a list")
        findings = []
    fail_sev = set(load().get("failing_severities") or [])
    blocking = []
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            probs.append("finding %d is not an object" % (i + 1))
            continue
        fid = str(f.get("id") or "#%d" % (i + 1))
        if f.get("severity") not in SEVERITIES:
            probs.append("finding %s: severity %r is not one of %s" % (fid, f.get("severity"), "/".join(SEVERITIES)))
        if not str(f.get("summary") or "").strip():
            probs.append("finding %s has no summary" % fid)
        cits = f.get("citations")
        if not isinstance(cits, list) or not cits:
            probs.append("finding %s has no citations" % fid)
            cits = []
        for c in cits:
            why = _citation_problem(root, hd, c, memo)
            if why:
                probs.append("finding %s: %s" % (fid, why))
        if f.get("severity") in fail_sev:
            blocking.append("%s (%s): %s" % (fid, f.get("severity"), str(f.get("summary"))[:120]))
        elif f.get("rule") is not None and role.get("major_rules"):
            ids = [r["id"] for r in role["major_rules"]]
            if f.get("rule") not in ids:
                probs.append("finding %s: rule %r is not one of %s" % (fid, f.get("rule"), "/".join(ids)))
            elif "%s.%s" % (name, fid) not in active_waivers(st):
                blocking.append("MAJOR %s (%s, %s): %s (WAIVE %s.%s with a reason, or fix it)" % (
                    fid, f.get("rule"), f.get("severity"), str(f.get("summary"))[:120], name, fid))
    if role.get("triage"):
        _check_triage(root, hd, ev, probs, info, memo, st, label)
    if role.get("audit"):
        _check_audit(root, st, name, role, hd, ev, sch, probs, blocking, info, memo)
    if role.get("live"):
        _check_live(root, label, name, role, hd, ev, probs, blocking, info, st)
    elif role.get("coverage"):
        want = ac_ids(stories(root, st))
        cov = ev.get("coverage")
        got = {}
        if not isinstance(cov, list):
            probs.append("coverage is not a list")
            cov = []
        for e in cov:
            if isinstance(e, dict) and isinstance(e.get("ac"), str):
                got[e["ac"]] = e.get("tests")
        exempt = ac_exemptions(root)  # 0.8.2 (MF-66)
        info["exempt_acs"] = []
        for ac in want:
            tests = got.get(ac)
            why = exempt.get(ac) or exempt.get(ac.split("/", 1)[0])
            if why and (not isinstance(tests, list) or not tests):
                info["exempt_acs"].append("%s (%s)" % (ac, why[:120]))
                continue
            if ac not in got:
                probs.append("coverage: %s is not mapped" % ac)
            elif not isinstance(tests, list) or not tests:
                blocking.append("%s has no test (untested acceptance criterion)" % ac)
            else:
                for c in tests:
                    why = _citation_problem(root, hd, c, memo)
                    if why:
                        probs.append("coverage %s: %s" % (ac, why))
        info["acs"] = len(want)
        sp, sb = sec_coverage(root, hd, got, declared_routes(root), memo, exempt)  # 0.9.5 (proposal 9, MF-73)
        probs += sp
        blocking += sb
        info["secs"] = len(sec_criteria(root))
    info["findings"] = len(findings)
    if probs:
        return "failing", probs, info
    if blocking:
        if role.get("audit"):  # 0.9.14: SV18's own wording (a needs_validation record has no severity)
            return "failing", ["SV18: %s" % b for b in blocking], info
        return "failing", ["finding at a failing severity: %s" % b for b in blocking], info
    return "ok", [], info


def active_waivers(st):
    """Waiver ids in force today (expiry not passed)."""
    from . import clock
    out = set()
    today = clock.today_iso()
    for w in (st or {}).get("waivers") or []:
        if str(w.get("expiry") or "9999-12-31") >= today:
            out.add(str(w.get("id")))
    return out


def _check_critic(root, st, label, required, ev, info, run=None):
    """Increment 7: the gap critic's CRITIC.json (gate/contract.py critic_check). A critic never
    passes a phase: its evidence can only block it (an open BLOCKER, an unwaived MAJOR)."""
    from . import contract
    hd = ev.get("source_commit")
    memo = {}
    reviewed = ev.get("reviewed") if isinstance(ev.get("reviewed"), list) else []
    probs, blocking, cinfo = contract.critic_check(
        root, st, label, ev, hd, lambda c: _citation_problem(root, hd, c, memo), active_waivers(st), run)
    if run and run.get("scope_base"):  # 0.10 (item 2): a scoped run reviews what changed and what it re-judges
        from . import critic
        scoped = {c[0] for c in critic.changed_sections(root, run["scope_base"], hd, list(required), memo)}
        _r, reg = critic.latest_run(root, st, label)
        scoped |= {f.get("path") for f in reg["findings"].values() if f.get("commit") == run["scope_base"]}
        required = [p for p in required if p in scoped]
    miss = [p for p in required if p not in reviewed]
    if miss:
        probs.append("required paths not reviewed: %s" % ", ".join(miss[:8]))
    info.update(cinfo)
    if probs:
        return "failing", probs, info
    if blocking:
        return "failing", ["open finding: %s" % b for b in blocking], info
    return "ok", [], info


def _check_triage(root, hd, ev, probs, info, memo, st=None, label="9"):
    """sf-triager: one entry per unconfirmed finding, confirmed or rejected, each citing
    path:line lines that exist at HEAD; a confirmed one names its severity."""
    want = [f["id"] for f in unconfirmed(root, hd, st, label)]
    lst = ev.get("triage")
    if not isinstance(lst, list):
        probs.append("triage is not a list")
        lst = []
    got = {}
    for e in lst:
        if isinstance(e, dict) and isinstance(e.get("id"), str):
            got[e["id"].upper()] = e
    out = {}
    for fid in want:
        e = got.get(fid.upper())
        if e is None:
            probs.append("triage: %s is not assessed" % fid)
            continue
        a = e.get("assessment")
        if a not in ASSESSMENTS:
            probs.append("triage %s: assessment %r is not one of %s" % (fid, a, "/".join(ASSESSMENTS)))
            continue
        if a == "confirmed" and e.get("severity") not in SEVERITIES:
            probs.append("triage %s: a confirmed finding needs a severity (%s)" % (fid, "/".join(SEVERITIES)))
            continue
        cits = e.get("citations")
        if not isinstance(cits, list) or not cits:
            probs.append("triage %s: no path:line citation (an assessment without evidence is not one)" % fid)
            continue
        bad = [w for w in (_citation_problem(root, hd, c, memo) for c in cits) if w]
        if bad:
            probs += ["triage %s: %s" % (fid, w) for w in bad]
            continue
        out[fid] = {"id": fid, "assessment": a, "severity": e.get("severity"), "citations": list(cits),
                    "reasoning": str(e.get("reasoning") or "")[:400]}
    info["triage"] = out


def _artifact_problem(edir, a):
    a = str(a)
    if a.startswith("/") or ".." in a.split("/"):
        return "artifact %r is not a path inside the evidence directory" % a
    p = os.path.join(edir, a)
    if not os.path.exists(p) or (os.path.isfile(p) and os.path.getsize(p) == 0):
        return "artifact %s does not exist (or is empty) in the evidence directory" % a
    return None


def _check_live(root, label, name, role, hd, ev, probs, blocking, info, st=None):
    """The live verifier: every AC and every button exercised, each backed by artifacts
    the browser saved into the evidence directory, with a trace and a video present."""
    edir = evidence_dir(root, label, name)
    files = []
    for a, _d, fs in os.walk(edir):
        files += [os.path.relpath(os.path.join(a, f), edir) for f in fs]
    if not any(f.endswith(".webm") for f in files):
        probs.append("no video (.webm) in the evidence directory: start browser_start_video before navigating")
    if not any(os.path.basename(f).startswith("trace") or "/trace" in f or f.endswith(".trace") for f in files):
        probs.append("no trace in the evidence directory: start browser_start_tracing before navigating")
    for key, want, what in (("coverage", ac_ids(stories(root, st)), "ac"),
                            ("buttons", [b[0] for b in buttons(root, hd, role)], "id")):
        got = {}
        lst = ev.get(key)
        if not isinstance(lst, list):
            probs.append("%s is not a list" % key)
            lst = []
        for e in lst:
            if isinstance(e, dict) and isinstance(e.get(what), str):
                got[e[what]] = e
        for k in want:
            e = got.get(k)
            if e is None:
                probs.append("%s: %s is not mapped" % (key, k))
                continue
            arts = e.get("artifacts")
            if key == "buttons" and e.get("exercised") is not True:
                blocking.append("%s was not exercised" % k)
            if not isinstance(arts, list) or not arts:
                blocking.append("%s %s has no artifact (not verified live)" % ("button" if key == "buttons" else "", k))
                continue
            for a in arts:
                why = _artifact_problem(edir, a)
                if why:
                    probs.append("%s %s: %s" % (key, k, why))
        info["acs" if key == "coverage" else "buttons"] = len(want)


def staleness(root, st, name, role, base, hd, required, sch):
    """None when the verifier's result is current at hd, else why it is stale. 0.7.0 (Addition 1):
    a result stays current while every file in its document set is byte-identical to the commit it
    reviewed (digests compared, not HEAD). Roles tied to HEAD (tied_to_head), and schedules written
    before 0.7.0 (no digest), still compare HEAD."""
    if sch.get("base") != base or sorted(sch.get("required") or []) != sorted(required):
        return "the brief's diff range or required paths no longer match; launch %s:%s again" % (PLUGIN, name)
    if tied_to_head(role) or not sch.get("docset_sha256"):
        if sch.get("head") != hd:
            return "the brief was for commit %s, HEAD is %s; launch %s:%s again" % (
                str(sch.get("head"))[:12], hd[:12], PLUGIN, name)
        if role.get("audit") and (sch.get("upstream") or {}) != audit_upstream(root, str(role["phase"]), name, role):
            return ("the %s evidence it was briefed on changed since; launch %s:%s again" % (
                " and ".join(sorted(sch.get("upstream") or {})) or "earlier", PLUGIN, name))
        return None
    _paths, now = docset(root, st, name, role, base, hd, required)
    if now != sch["docset_sha256"]:
        return ("a document the verifier reviewed at commit %s changed since (document set %s, now %s); launch "
                "%s:%s again" % (str(sch.get("head"))[:12], sch["docset_sha256"][:12], now[:12], PLUGIN, name))
    return None


def _read_stamped(root, label, name):
    """(schedule, evidence, raw) when the evidence carries the schedule's receipt, brief and commit."""
    d = _dir(root, label, name)
    try:
        with open(os.path.join(d, "schedule.json")) as f:
            sch = json.load(f)
        with open(evidence_file(root, label, name), "rb") as f:
            raw = f.read()
        ev = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None, None, None
    if not isinstance(ev, dict) or sha256(str(ev.get("receipt") or "")) != sch.get("receipt_sha256") or \
            ev.get("brief_sha256") != sch.get("brief_sha256") or ev.get("source_commit") != sch.get("head"):
        return None, None, None
    return sch, ev, raw


def ingest_stamped(root, st, label, name):
    """Archive the critic's current evidence as a run (critic.ingest) if it is stamped; None otherwise."""
    from . import critic
    sch, ev, raw = _read_stamped(root, label, name)
    if not sch:
        return None
    return critic.ingest(root, st, label, ev, sch.get("receipt_sha256"), hashlib.sha256(raw).hexdigest(),
                         epoch=sch.get("epoch"))


def current_critic(root, st, label):
    """(evidence, run, schedule) of the phase's gap critic when its evidence is stamped and current
    (not stale) at HEAD; (None, None, None) otherwise."""
    try:
        sch_all = scheduled(root, st, label)
    except VerifyError:
        return None, None, None
    for name, (role, base, hd, req) in sch_all.items():
        if not role.get("critic"):
            continue
        sch, ev, _raw = _read_stamped(root, label, name)
        if not sch or staleness(root, st, name, role, base, hd, req, sch):
            return None, None, None
        return ev, ingest_stamped(root, st, label, name), sch
    return None, None, None


def check_phase(root, st, label):
    """[(role, status, problems, info)] for every verifier the phase requires."""
    out = []
    for name, (role, base, hd, req) in sorted(scheduled(root, st, label).items()):
        if role.get("triage"):
            continue  # the triager's evidence is consumed by check-claude-security (ruling 1), not required here
        status, probs, info = check_role(root, st, name, role, base, hd, req)
        out.append((name, status, probs, info))
    return out


def passed_findings(root, st, label):
    """Increment 7b: the open gap-critic findings (BLOCKER, and MAJOR not waived) in the phase's
    CRITIC.json at HEAD, for the PROCEED-PAST ledger line: PROCEED-PAST is the operator's only way
    past a BLOCKER, and the ledger records what it passed. [] when there is no critic evidence."""
    from . import critic
    out = []
    ev, run, sch = current_critic(root, st, label)
    if not ev:
        return out
    waived = active_waivers(st)
    uncarried = set(st.get("_uncarried") or [])
    for fd in ev.get("findings") or []:
        if not isinstance(fd, dict):
            continue
        sev = fd.get("severity")
        gid = (run or {}).get("map", {}).get(str(fd.get("id")))
        fp = (run or {}).get("prints", {}).get(gid)
        if gid in ((run or {}).get("frozen") or {}):
            continue  # 0.7.2 (A1): frozen-text findings block nothing, so a PROCEED-PAST passes nothing for them
        sev = ((run or {}).get("severity") or {}).get(gid, sev)
        if sev == "CARRY" and gid in uncarried:
            sev = "MAJOR"
        if sev == "BLOCKER" or (sev == "MAJOR" and not critic.waiver_covers(
                root, st, label, gid, str(fd.get("topic")), fp, waived)[0]):
            out.append({"role": "gap-critic", "id": str(fd.get("id")), "gc": gid, "topic": str(fd.get("topic")),
                        "severity": sev, "quote": str(fd.get("quote") or "")[:300],
                        "citation": str(fd.get("citation") or ""), "evidence_sha256": (run or {}).get("evidence_sha256"),
                        "source_commit": sch.get("head")})
    return out


def evidence_digest(root, label):
    """sha256 over the phase's verify directory (part of the validator cache key):
    new evidence or a new launch makes a cached result stale."""
    d = os.path.join(root, state.SDLC, "cache", "verify", str(label))
    h = hashlib.sha256()
    if not os.path.isdir(d):
        return "none"
    for a, dirs, fs in os.walk(d):
        dirs.sort()
        for f in sorted(fs):
            full = os.path.join(a, f)
            h.update(os.path.relpath(full, d).encode() + b"\0")
            try:
                with open(full, "rb") as fh:
                    h.update(fh.read())
            except OSError:
                h.update(b"(unreadable)")
            h.update(b"\0")
    return h.hexdigest()
