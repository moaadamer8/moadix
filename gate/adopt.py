"""ADOPT <code>: product settings the agent proposes, adopted by the operator (ruling 3, increment 3).

The agent may not write .sdlc/. It writes PROPOSALS instead, under
<repo>/.sdlc-proposals/ (always writable, in every phase):

  .sdlc-proposals/config/<name>.yaml   -> .sdlc/config/<name>.yaml   (whole file)
       <name> is one of the product config files the validators read
       (gate/v1/hlib.PRODUCT_CONFIG: product-surface, product-tests, ...)
  .sdlc-proposals/product.yaml         -> merged into .sdlc/product.yaml,
       top-level keys platform, size, app_run, test_targets, park, stack only (0.9.17: stack, gate/stack.py)
       (the product id, created and path_map are never proposable)

The operator types `ADOPT <code>`. The gate validates every proposal (allowed
name, regular file, size, YAML that parses to a mapping, product keys allowed,
`park:` well formed), records ONE signed ledger line naming every adopted file
with the sha256 of the proposal and of the resulting .sdlc/ file, then writes
.sdlc/ and removes the proposals. Nothing is written if validation or the code
fails. STATUS afterwards checks that every adopted .sdlc/ file still has the
sha256 the ledger recorded, so a later hand edit shows as drift.
This replaces editing .sdlc/config and park: in Terminal.
"""
import base64
import hashlib
import os
import re

from . import state

DIR = ".sdlc-proposals"
PRODUCT_KEYS = ("platform", "size", "app_run", "test_targets", "park", "stack")  # 0.9.17: stack (GF-10)
MAX_FILES = 20
MAX_BYTES = 65536
INLINE_LIMIT = 6000  # proposal text is stored in the ledger line when all of it fits


class ProposalError(Exception):
    pass


class NothingToAdopt(ProposalError):
    """0.9.15 (task-tracker, 2026-12-06): ADOPT found no adoptable proposal; opcmd says so plainly."""


def _hlib():
    from .v1 import hlib
    return hlib


def proposals_dir(root):
    return os.path.join(root, DIR)


def pending(root):
    """Relative paths of every file under .sdlc-proposals/ (empty list if none)."""
    d = proposals_dir(root)
    out = []
    if not os.path.isdir(d):
        return out
    for dp, dns, fns in os.walk(d):
        dns.sort()
        for f in sorted(fns):
            rel = os.path.relpath(os.path.join(dp, f), d)
            if rel not in (WAIVERS, PINS, STAMPS) and not rel.startswith(("inbox" + os.sep, "reopen" + os.sep)):
                # 0.7.3: proposed waivers are recorded by APPROVE <phase> WITH-WAIVERS, never adopted;
                # 0.9.1: inbox items are taken in by the gate (gate/inbox.py), never adopted;
                # 0.9.10: AUTO-REOPEN requests are taken by the gate (gate/reopen.py), never adopted
                out.append(rel)
    return out


WAIVERS = "waivers.yaml"
STAMPS = "stamps.yaml"  # 0.9.16: the operator's stamp on evidence (gate/stamps.py), recorded by STAMP, never adopted
PINS = "pins.yaml"  # 0.9.4: the pin helper's proposal, applied by the agent's commit (gate/pins.py), never adopted
# 0.9.1: the lines whose payload `files` adopt .sdlc/ files: ADOPT, and APPROVE 0 or 4 adopting policies.yaml
ADOPTING = ("ADOPT", "APPROVE")


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _blocks(text):
    """{top-level key: (start, end)} line ranges of a block YAML text."""
    lines = text.splitlines(True)
    out, cur = {}, None
    for i, ln in enumerate(lines):
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:", ln)
        if m:
            if cur:
                out[cur[0]] = (cur[1], i)
            cur = (m.group(1), i)
        elif cur and ln.strip() and not ln.startswith((" ", "\t", "#")):
            out[cur[0]] = (cur[1], i)
            cur = None
    if cur:
        out[cur[0]] = (cur[1], len(lines))
    # trailing comment/blank lines belong to the next block, not this one
    for k, (a, b) in list(out.items()):
        while b > a + 1 and (not lines[b - 1].strip() or lines[b - 1].lstrip().startswith("#")):
            b -= 1
        out[k] = (a, b)
    return out, lines


def merge_product(current, proposal, keys):
    """current product.yaml text with each `keys` block replaced by the proposal's block."""
    pblocks, plines = _blocks(proposal)
    cblocks, clines = _blocks(current)
    for k in keys:
        a, b = pblocks[k]
        new = [ln if ln.endswith("\n") else ln + "\n" for ln in plines[a:b]]
        if k in cblocks:
            ca, cb = cblocks[k]
            clines[ca:cb] = new
            cblocks, clines = _blocks("".join(clines))
        else:
            if clines and not clines[-1].endswith("\n"):
                clines[-1] += "\n"
            clines += new
    return "".join(clines)


def _validate_park(park):
    """Same rules PARK applies when it runs (opcmd._park_spec), checked at adoption."""
    if park is None:
        return
    if not isinstance(park, dict):
        raise ProposalError("product.yaml: park must be a mapping with stop: and counts:")
    from .opcmd import PARK_VERBS
    stop = park.get("stop")
    counts = park.get("counts")
    for what, argv in [("park.stop", stop)] + [("park.counts.%s" % n, v) for n, v in (counts or {}).items()]:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, (str, int)) for a in argv):
            raise ProposalError("product.yaml: %s must be a non-empty argv list" % what)
        if str(argv[0]) not in PARK_VERBS:
            raise ProposalError("product.yaml: %s starts with %r; PARK only runs %s" % (
                what, argv[0], " or ".join(PARK_VERBS)))
    if not isinstance(counts, dict) or not counts:
        raise ProposalError("product.yaml: park.counts must declare at least one count")
    for n in counts:
        if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", str(n)):
            raise ProposalError("product.yaml: park.counts name %r is not a plain identifier" % n)


def nothing_text(root):
    """0.9.15: why there is nothing to adopt: what .sdlc-proposals/ holds that ADOPT never takes, and what the last
    ADOPT took (from the ledger), so the operator sees whether it already happened."""
    d = proposals_dir(root)
    held = []
    if os.path.isfile(os.path.join(d, WAIVERS)):
        held.append("%s (proposed waivers: APPROVE <phase> WITH-WAIVERS records them)" % WAIVERS)
    if os.path.isfile(os.path.join(d, PINS)):
        held.append("%s (the pin helper's proposal: the agent applies it by a commit)" % PINS)
    if os.path.isfile(os.path.join(d, STAMPS)):
        held.append("%s (the operator's stamps on evidence: STAMP records them)" % STAMPS)
    for sub, what in (("inbox", "decision inbox items: the gate files them; answer with DECIDE"),
                      ("reopen", "AUTO-REOPEN requests: the gate takes them")):
        if os.path.isdir(os.path.join(d, sub)) and os.listdir(os.path.join(d, sub)):
            held.append("%s/ (%s)" % (sub, what))
    text = ("%s/ holds no proposal to adopt%s." % (DIR, (": only " + "; ".join(held)) if held else
                                                   " (it is empty or missing)"))
    try:
        prod = state.load_product(root)
        ok, _problems, entries = state.verify_ledger(root, prod["product"])
    except Exception:  # noqa: BLE001 (the note is optional)
        ok, entries = False, []
    last = next((e for e in reversed(entries) if e["action"].split(" ", 1)[0] == "ADOPT"), None) if ok else None
    if last:
        files = [f.get("target") for f in state.decode_payload(last).get("files") or []]
        text += " The last ADOPT was ledger seq %s (%s), which adopted %s." % (
            last["seq"], last.get("ts") or "?", ", ".join(files) or "nothing")
    return text


def plan(root):
    """Validate every proposal. Returns [(rel, target_abs, new_bytes, info)] or raises ProposalError."""
    hlib = _hlib()
    d = proposals_dir(root)
    rels = pending(root)
    if not rels:
        raise NothingToAdopt(nothing_text(root))
    if len(rels) > MAX_FILES:
        raise ProposalError("%d files proposed; at most %d per ADOPT" % (len(rels), MAX_FILES))
    out = []
    for rel in rels:
        out.append(_plan_one(root, d, rel, hlib))
    return out


def _plan_one(root, d, rel, hlib, lint=False):
    """(rel, target_abs, new_bytes, info) for one proposal, or ProposalError. `lint`: the shape only (0.9.5), so a
    policies.yaml proposal is checked even in the phase whose APPROVE adopts it."""
    full = os.path.join(d, rel)
    st = os.lstat(full)
    if not os.path.isfile(full) or os.path.islink(full) or st.st_nlink > 1:
        raise ProposalError("%s/%s is not a plain file (links are refused)" % (DIR, rel))
    if st.st_size > MAX_BYTES:
        raise ProposalError("%s/%s is %d bytes; the limit is %d" % (DIR, rel, st.st_size, MAX_BYTES))
    with open(full, "rb") as f:
        raw = f.read()
    if rel == STANDING:
        return (rel, standing_path(root), standing_result(root, raw), {"kind": "standing"})
    try:
        text = raw.decode("utf-8")
        doc = hlib.parse_yaml(text)
    except Exception as e:
        raise ProposalError("%s/%s is not valid YAML (%s)" % (DIR, rel, e)) from None
    if not isinstance(doc, dict) or not doc:
        raise ProposalError("%s/%s must be a non-empty YAML mapping" % (DIR, rel))
    parts = rel.split(os.sep)
    if len(parts) == 2 and parts[0] == "config" and parts[1] in hlib.PRODUCT_CONFIG:
        if parts[1] == "coverage-overrides.yaml":
            _validate_overrides(doc)
        if parts[1] == "product-tools.yaml":
            _validate_tools(doc)
        if parts[1] == "product-surface.yaml":  # 0.9.5 (MF-74, MF-80)
            _validate_surface(doc)
        if parts[1] == "policies.yaml":  # 0.9.1: set by APPROVE 0 or APPROVE 4; ADOPT changes it later
            from . import policy
            cur = state.unverified_state(root).get("current_phase")
            if cur in policy.SETTING_PHASES and not lint:
                raise ProposalError("config/policies.yaml is adopted by APPROVE %s <code>, the phase that sets "
                                    "the policies, not by ADOPT" % cur)
            try:
                policy.validate(doc, root)
            except policy.PolicyError as e:
                raise ProposalError(str(e)) from None
        if parts[1] == "autonomy.yaml":  # 0.9.0: never a mandatory gate, never orchestration (not built)
            from . import auto
            try:
                auto.validate_settings(doc)
            except auto.SettingsError as e:
                raise ProposalError(str(e)) from None
            if lint and isinstance(doc, dict) and "auto_reopen" not in doc:
                # 0.9.10 (operator, 2026-12-05): every autonomy proposal states auto_reopen, so it is one ADOPT
                raise ProposalError("%s/%s: state `auto_reopen: on` (Amendment 5 3.2, the agent's AUTO-REOPEN) in "
                                    "the same proposal, so the operator adopts autonomy in one ADOPT; write "
                                    "`auto_reopen: off` only if the operator said so" % (DIR, rel))
        target = os.path.join(root, state.SDLC, "config", parts[1])
        return (rel, target, raw, {"kind": "config"})
    if rel == "product.yaml":
        bad = sorted(k for k in doc if k not in PRODUCT_KEYS)
        if bad:
            raise ProposalError("product.yaml may only set %s; refused key(s): %s" % (
                ", ".join(PRODUCT_KEYS), ", ".join(bad)))
        if "park" in doc:
            _validate_park(doc["park"])
        if "stack" in doc:  # 0.9.17 (GF-10): the 6b runbook's commands, checked against 6b's approved commit
            from . import stack
            try:
                spec = stack.validate(doc["stack"], root)
            except stack.SpecError as e:
                raise ProposalError("product.yaml: %s" % e) from None
            from . import stackpin  # 0.11 (item 2): the digest of every file Compose reads, signed with the ADOPT
            try:
                stack_pin = stackpin.compute(root, spec)
            except stackpin.PinError as e:
                raise ProposalError("product.yaml: stack: %s" % e) from None
        target = state.paths(root)["product"]
        with open(target, encoding="utf-8") as f:
            current = f.read()
        merged = merge_product(current, text, list(doc))
        after = hlib.parse_yaml(merged) or {}
        before = hlib.parse_yaml(current) or {}
        for k in doc:
            if after.get(k) != doc[k]:
                raise ProposalError("product.yaml: merging %s did not reproduce the proposed value" % k)
        for k in before:
            if k not in doc and after.get(k) != before.get(k):
                raise ProposalError("product.yaml: merging would change %s, which was not proposed" % k)
        if state.yamlite.parse_flat(merged).get("product") != state.yamlite.parse_flat(current).get("product"):
            raise ProposalError("product.yaml: the merge would change the product id")
        info = {"kind": "product", "keys": sorted(doc)}
        if "stack" in doc:
            info["stack_pin"] = stack_pin
        return (rel, target, merged.encode("utf-8"), info)
    raise ProposalError("%s/%s is not adoptable. Allowed: product.yaml (keys %s), %s and config/<name> for "
                        "%s" % (DIR, rel, ", ".join(PRODUCT_KEYS), STANDING, ", ".join(sorted(hlib.PRODUCT_CONFIG))))


def lint(root, st=None):
    """0.9.5 (task-tracker MF-32, MF-33, MF-74, MF-80): every proposal in .sdlc-proposals/ checked when written, as
    ADOPT (or APPROVE ... WITH-WAIVERS for waivers.yaml) would check it, each error naming the file, the field and
    the rule. [] when all are well formed. The gate's preflight (gate/preflight.py) refuses the critic's launch and
    request-review on them; `contract.py proposals <root> <phase>` prints them. Changes nothing."""
    hlib = _hlib()
    d = proposals_dir(root)
    out = []
    if os.path.isfile(os.path.join(d, WAIVERS)):
        from . import opcmd
        _items, _digest, probs = opcmd.proposed_waivers(root, st or state.unverified_state(root))
        out += ["%s/%s: %s" % (DIR, WAIVERS, x) for x in probs]
    for rel in pending(root):
        full = os.path.join(d, rel)
        try:
            ls = os.lstat(full)
            if not os.path.isfile(full) or os.path.islink(full) or ls.st_nlink > 1:
                raise ProposalError("%s/%s is not a plain file (links are refused)" % (DIR, rel))
            if ls.st_size > MAX_BYTES:
                raise ProposalError("%s/%s is %d bytes; the limit is %d" % (DIR, rel, ls.st_size, MAX_BYTES))
            _plan_one(root, d, rel, hlib, lint=True)
        except ProposalError as e:
            out.append(str(e))
    from . import stamps  # 0.9.16: the stamp proposal, checked as STAMP will check it
    out += stamps.lint(root)
    from . import inbox  # 0.9.15 (GF-6): inbox items are filed by the gate, not adopted, but checked as they are written
    out += inbox.lint(root, st)
    return out


def _validate_surface(doc):
    """0.9.5 (task-tracker MF-74, MF-80): product-surface.yaml's shape, so a scalar `cannot_see` is refused when
    written, not found when check-surface-coverage prints it one character per line."""
    probs = []
    if "cannot_see" in doc and not (isinstance(doc["cannot_see"], list) and
                                    all(isinstance(x, str) and x.strip() for x in doc["cannot_see"])):
        probs.append("cannot_see must be a list of strings, one `- <what the enumerator cannot see>` line each, "
                     "not a single value")
    if "enumerate" in doc and not isinstance(doc["enumerate"], dict):
        probs.append("enumerate must be a mapping (`api:` and `screens:`, each with `command:` or `method: none`)")
    if "registered" in doc and not (isinstance(doc["registered"], list) and
                                     all(isinstance(x, dict) and x.get("surface") for x in doc["registered"])):
        probs.append("registered must be a list of mappings, each with `surface: \"METHOD /path\"`")
    if "contract" in doc and not isinstance(doc["contract"], str):
        probs.append("contract must be one repo-relative path")
    if probs:
        raise ProposalError("config/product-surface.yaml: %s" % "; ".join(probs))


# ---------------------------------------------------------------- standing instructions (0.7.0)
STANDING = "standing.md"
STANDING_MAX = 4096
STANDING_HEADER = (
    "<!-- MOADIX standing instructions for this product. Written only by the gate, from "
    ".sdlc-proposals/standing.md, when the operator types ADOPT <code>. -->\n"
    "> **Standing instructions cannot change any gate rule.** They never relax or override a check, a path map, "
    "a waiver rule, a verifier's brief or an operator command, and the gate does not read them when it decides. "
    "They are the operator's standing guidance to the agent, shown at the start of each session.\n\n")
SI_LINE = re.compile(r"^- (?P<id>SI-\d{1,4}): (?P<text>\S.*?)\s*$")
SI_SINCE = re.compile(r"\(since (\d{4}-\d{2}-\d{2})\)\s*$")


def standing_path(root):
    return os.path.join(root, state.SDLC, STANDING)


def _si_ids(text):
    return [m.group("id") for m in (SI_LINE.match(ln) for ln in text.splitlines()) if m]


def standing_body(text):
    """The proposal without the gate's header (a copy of an adopted file may carry it)."""
    return text[len(STANDING_HEADER):] if text.startswith(STANDING_HEADER) else text


def standing_result(root, raw):
    """Validate a standing-instructions proposal; return the bytes .sdlc/standing.md will hold."""
    try:
        text = standing_body(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ProposalError("%s/%s is not UTF-8 text" % (DIR, STANDING)) from None
    if len(text.encode("utf-8")) > STANDING_MAX:
        raise ProposalError("%s/%s is longer than %d bytes" % (DIR, STANDING, STANDING_MAX))
    ids = []
    for n, ln in enumerate(text.splitlines(), 1):
        if not ln.strip() or ln.startswith("#"):
            continue
        m = SI_LINE.match(ln)
        if not m:
            raise ProposalError("%s/%s line %d: each instruction is one bullet, `- SI-n: <instruction> (since "
                                "YYYY-MM-DD)` or `- SI-n: withdrawn <why>`" % (DIR, STANDING, n))
        if not m.group("text").lower().startswith("withdrawn") and not SI_SINCE.search(m.group("text")):
            raise ProposalError("%s/%s line %d: %s has no `(since YYYY-MM-DD)`" % (DIR, STANDING, n, m.group("id")))
        ids.append(m.group("id"))
    if not ids:
        raise ProposalError("%s/%s holds no instruction (`- SI-n: ...`)" % (DIR, STANDING))
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise ProposalError("%s/%s uses %s more than once" % (DIR, STANDING, ", ".join(dup)))
    try:
        with open(standing_path(root), encoding="utf-8") as f:
            before = _si_ids(f.read())
    except OSError:
        before = []
    gone = [i for i in before if i not in ids]
    if gone:
        raise ProposalError("%s/%s drops %s; an instruction is never deleted or renumbered, mark it `withdrawn`" % (
            DIR, STANDING, ", ".join(gone)))
    return (STANDING_HEADER + text.lstrip("\n")).encode("utf-8")


def standing(root, st, problems=()):
    """(text or None, note). The adopted standing instructions, shown only when the file is exactly
    what its last ADOPT recorded; on drift, a note instead of the text."""
    p = standing_path(root)
    if not os.path.exists(p):
        return None, None
    if any(STANDING in x for x in problems or ()):
        return None, ("%s/%s was changed outside ADOPT, so it is not shown as the operator's standing instructions; "
                      "the operator re-adopts it (ADOPT <code>)" % (state.SDLC, STANDING))
    seq = None
    for e in (st or {}).get("_entries") or []:
        files = state.decode_payload(e).get("files") or [] if e["action"].split(" ", 1)[0] == "ADOPT" else []
        if any(f.get("target") == "%s/%s" % (state.SDLC, STANDING) for f in files):
            seq = e["seq"]
    if seq is None:
        return None, ("%s/%s exists but no ADOPT recorded it, so it is not shown as the operator's" % (
            state.SDLC, STANDING))
    with open(p, encoding="utf-8") as f:
        return f.read(), "adopted at ledger seq %d" % seq


def standing_status(root, st):
    text, note = standing(root, st)
    if text is None:
        return "standing instructions: %s" % note if note else ""
    active = [ln for ln in text.splitlines() if SI_LINE.match(ln) and
              not SI_LINE.match(ln).group("text").lower().startswith("withdrawn")]
    return "standing instructions: %d active (%s)" % (len(active), note)


def _validate_overrides(doc):
    """Increment 7 (Amendment 3 section 2): the operator overrides the size rule. `turn_on` lists
    topics whose size default N/A no longer applies; `na` rules topics N/A with a reason."""
    from . import contract
    bad = sorted(k for k in doc if k not in ("turn_on", "na"))
    if bad:
        raise ProposalError("coverage-overrides.yaml may only set turn_on and na; refused key(s): %s" % ", ".join(bad))
    known = contract.all_topic_ids()
    for t in doc.get("turn_on") or []:
        if str(t) not in known:
            raise ProposalError("coverage-overrides.yaml: turn_on names %r, which is not a coverage topic" % t)
    for e in doc.get("na") or []:
        if not isinstance(e, dict) or str(e.get("topic")) not in known:
            raise ProposalError("coverage-overrides.yaml: each na entry names a coverage topic (topic: <id>)")
        r = str(e.get("reason") or "").strip()
        if contract._norm(r) in contract.BOILERPLATE or len(r.split()) < 4:
            raise ProposalError("coverage-overrides.yaml: the N/A ruling for %s needs a real reason" % e["topic"])
        if str(e["topic"]) in {str(t) for t in doc.get("turn_on") or []}:
            raise ProposalError("coverage-overrides.yaml: %s is both turned on and ruled N/A" % e["topic"])


def _validate_tools(doc):
    """0.8.0 (task-tracker MF-59): the gitleaks test-fixture allowlist is checked before it is adopted."""
    from .v1 import gitleaks_allow, lhci_plan, st_refusal
    _entries, probs = gitleaks_allow.from_tools(doc)
    probs = probs + st_refusal.from_tools(doc)[1]  # 0.8.1 (task-tracker MF-60): Schemathesis refusal statuses
    probs = probs + lhci_plan.from_tools(doc)[1]  # 0.9.15 (GF-3): the pages Lighthouse measures
    from .v1 import testimages  # 0.9.9 (MF-69, MF-45): tests.runner and tests.services build:
    from . import confined
    probs = probs + testimages.validate(doc, set(confined.config().get("services") or {}))
    if probs:
        raise ProposalError("product-tools.yaml: %s" % "; ".join(probs[:6]) + (
            "; and %d more" % (len(probs) - 6) if len(probs) > 6 else ""))


def adopted(root, rel):
    """0.8.0: True when the gate-state file `rel` (repo-relative) has exactly the bytes its last ADOPT recorded, in a
    ledger that verifies; False for a file never adopted, edited since, or a ledger that fails its check."""
    try:
        prod = state.load_product(root)
        ok, _problems, entries = state.verify_ledger(root, prod["product"])
    except Exception:  # no product, an unreadable ledger: not adopted
        return False
    if not ok:
        return False
    want = None
    for e in entries:
        if e["action"].split(" ", 1)[0] in ADOPTING:
            for f in state.decode_payload(e).get("files") or []:
                if f.get("target") == rel:
                    want = f.get("result_sha256")
    try:
        with open(os.path.join(root, rel), "rb") as f:
            return want is not None and _sha(f.read()) == want
    except OSError:
        return False


def payload(root, items):
    files = []
    inline = sum(os.path.getsize(os.path.join(proposals_dir(root), r)) for r, _t, _n, _i in items)
    for rel, target, new, info in items:
        with open(os.path.join(proposals_dir(root), rel), "rb") as f:
            prop = f.read()
        e = {"proposal": "%s/%s" % (DIR, rel), "target": os.path.relpath(target, root), "kind": info["kind"],
             "proposal_sha256": _sha(prop), "result_sha256": _sha(new), "bytes": len(prop)}
        if info.get("keys"):
            e["keys"] = info["keys"]
        if info.get("stack_pin"):
            e["stack_pin"] = info["stack_pin"]
        if inline <= INLINE_LIMIT:
            e["content_b64"] = base64.b64encode(prop).decode()
        files.append(e)
    return {"files": files}


def apply(root, items):
    for _rel, target, new, _info in items:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        tmp = target + ".adopt.tmp"
        with open(tmp, "wb") as f:
            f.write(new)
        os.replace(tmp, target)
    for rel, _t, _n, _i in items:
        os.unlink(os.path.join(proposals_dir(root), rel))
    for dp, _dns, _fns in sorted(os.walk(proposals_dir(root)), key=lambda x: -len(x[0])):
        if not os.listdir(dp):
            os.rmdir(dp)


def drift(root, entries):
    """Problems: an adopted .sdlc/ file whose bytes differ from what its last ADOPT recorded."""
    last = {}
    for e in entries:
        if e["action"].split(" ", 1)[0] in ADOPTING:
            for f in state.decode_payload(e).get("files") or []:
                last[f.get("target")] = (f.get("result_sha256"), e["seq"])
    out = []
    for target, (sha, seq) in sorted(last.items()):
        p = os.path.join(root, target)
        try:
            with open(p, "rb") as f:
                cur = _sha(f.read())
        except OSError:
            cur = None
        if cur != sha:
            out.append("%s differs from what ADOPT recorded at ledger seq %d (%s)" % (
                target, seq, "missing" if cur is None else "edited outside ADOPT"))
    return out
