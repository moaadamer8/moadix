"""MOADIX 0.10 suite: operator load (docs/DESIGN-0.10-operator-load.md). Written before each fix and committed red.

Run: /usr/bin/python3 tests/rel0100/run.py [group ...]

Groups (one per design item; each is added red before its fix):
  format   item 10: commands forgive cosmetic formatting; placeholders and wrong-length codes get a reply naming
           the line to resend; the burn rule is unchanged
  metrics  STATUS counts codes per phase (gate, other, refused, format) and non-gate codes per day

Fixtures only: throwaway repos under $TMPDIR, the engine double, the stub checker.
"""
import base64
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
sys.path.insert(0, REPO)

import fixtures  # noqa: E402

E = fixtures.Env("r0100").build()
sys.path.insert(0, os.path.join(E.home, "gate", "v1"))
sys.path.insert(0, E.home)
os.environ.update(MOADIX_GUARD_ROOT=E.base, MOADIX_GUARD_REPO=REPO, MOADIX_GUARD_SHIM=E.shim)
import _testguard  # noqa: E402,F401
from gate import inbox, opcmd, pathmap, state  # noqa: E402

RESULTS = []
T0 = time.time()
SD = "." + "sdlc"


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def git(p, *args):
    return subprocess.run([fixtures.GIT, "-C", p] + list(args), capture_output=True, text=True).stdout.strip()


def head(p):
    return git(p, "rev-parse", "HEAD")


def to_yaml(doc):
    """The flat YAML the gate's reader (gate/yamlite.py) takes: values as JSON scalars, lists of maps as items."""
    out = []
    for k, v in doc.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out.append("%s:" % k)
            for d in v:
                out.append("  - " + "\n    ".join("%s: %s" % (kk, json.dumps(vv)) for kk, vv in d.items()))
        else:
            out.append("%s: %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def stub_line(p, pid, action, pl):
    """A ledger line written straight through the stub checker (not through the prompt hook)."""
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    state.write_phase(p, state.replay(pid, [json.loads(ln["body"]) for ln in E.ledger(p)]))


def approve_until(p, pid, target):
    for label in pathmap.LABELS[:pathmap.LABELS.index(target)]:
        stub_line(p, pid, "APPROVE %s" % label, {"phase": label, "source_commit": head(p), "validation": {
            "verdict": "pass", "results": [], "digest": "sha256:fixture"}})


def item(p, name, key="narrow", phase="1", **extra):
    doc = {"phase": phase, "kind": "business",
           "what": "the BRD does not say whether archived tasks count (sdlc/00-brd.md:3)",
           "evidence": ["sdlc/00-brd.md:3"], "choice": "archived tasks are not counted (the narrower reading)",
           "options": [{"key": key, "effect": "strict", "text": "do not count them"},
                       {"key": "wide", "effect": "wider-reading", "text": "count them"}],
           "recommendation": key, "why": "nothing in the BRD asks for it", "blocks": "nothing"}
    doc.update(extra)
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, to_yaml(doc))


def file_items(p):
    E.stop(p)
    for _ in range(60):
        if not inbox.proposals(p):
            return True
        time.sleep(0.25)
    return False


def product_at(name, phase="1", docs=("00-brd.md", "01-research.md")):
    p = E.repo(name, docs=docs)
    E.init(p, name + "fx")
    approve_until(p, name + "fx", phase)
    return p, name + "fx"


# ------------------------------------------------------------------ format (item 10)
def test_format():
    G = "format"
    code = "123456"
    for msg in ('"APPROVE 0 %s"' % code, "`APPROVE 0 %s`" % code, "```\nAPPROVE 0 %s\n```" % code,
                "APPROVE 0 %s." % code, "  APPROVE   0  %s  " % code, "approve 0 %s" % code,
                "“APPROVE 0 %s”" % code):
        name, g = opcmd.parse(msg)
        record(G, "cosmetic: %r parses as APPROVE 0" % msg, name == "APPROVE" and g.get("phase") == "0" and
               g.get("code") == code, (name, g))
    name, g = opcmd.parse("APPROVE 0 000000")
    record(G, "000000 is a valid code, not a placeholder", name == "APPROVE" and g.get("code") == "000000", (name, g))
    name, g = opcmd.parse("decide %s\nd-3 Strict\n  D-4 wide." % code)
    record(G, "decide with d-3 Strict and a trailing dot parses, keys lower-cased",
           name == "DECIDE" and [tuple(a) for a in g.get("answers") or []] == [("D-3", "strict"), ("D-4", "wide")],
           (name, g))
    for msg, tok in (("PROCEED-PAST 8 <code>", "<code>"), ("APPROVE 7 <code>", "<code>"), ("ADOPT {code}", "{code}"),
                     ("APPROVE 7 XXXXXX", "XXXXXX"), ("DECIDE <code>\nD-1 wide", "<code>"), ("ADOPT CODE", "CODE")):
        name, g = opcmd.parse(msg)
        record(G, "placeholder %r is named as one" % msg, name == "MALFORMED" and (g or {}).get("placeholder") == tok,
               (name, g))
    for msg, n in (("APPROVE 7 12345", 5), ("ADOPT 1234567", 7)):
        name, g = opcmd.parse(msg)
        record(G, "%r: the code has %d digits, and the reply data says so" % (msg, n),
               name == "MALFORMED" and (g or {}).get("digits") == n, (name, g))
    name, g = opcmd.parse("Here are my answers:\nDECIDE %s\nD-1 narrow" % code)
    record(G, "a command inside prose is still refused (not executed)", name == "MALFORMED" and g.get("line"), (name, g))
    for chat in ("what does DECIDE do?\nthanks", "approve the plan once you are happy with it",
                 "please approve 7 when the tests pass"):
        record(G, "plain chat %r stays chat" % chat, opcmd.parse(chat)[0] is None, opcmd.parse(chat))

    p, pid = product_at("fm")
    item(p, "a")
    record(G, "the fixture's inbox item was filed", file_items(p))
    n0 = len(E.ledger(p))
    ctx = E.prompt(p, "PROCEED-PAST 1 <code>")
    record(G, "a placeholder reply names it, says no code was spent, and gives the line to send",
           "<code>" in ctx and "placeholder" in ctx and "no code was spent" in ctx and "PROCEED-PAST 1 " in ctx and
           len(E.ledger(p)) == n0, ctx)
    ctx = E.prompt(p, "APPROVE 1 12345")
    record(G, "a 5-digit code: the reply names the length", "5 digits" in ctx and len(E.ledger(p)) == n0, ctx)
    c = E.fresh()
    ctx = E.prompt(p, "`decide %s\nd-1 Wide`" % c)
    record(G, "a DECIDE in backticks with lower-case d and an upper-case key is recorded",
           " recorded (ledger seq" in ctx and len(E.ledger(p)) == n0 + 1, ctx[-400:])
    item(p, "b")
    file_items(p)
    n1 = len(E.ledger(p))
    c = E.fresh()
    ctx = E.prompt(p, "ok here:\nDECIDE %s\nD-2 wide" % c)
    record(G, "a command with other text is refused and its code is spent (the burn rule stays)",
           "NOT recorded" in ctx and "spent" in ctx and len(E.ledger(p)) == n1, ctx)
    ctx = E.prompt(p, "DECIDE %s\nD-2 wide" % c)
    record(G, "resending that code alone is refused: it was burnt", "NOT recorded" in ctx and len(E.ledger(p)) == n1,
           ctx[-300:])


# ------------------------------------------------------------------ metrics (codes per phase)
def codes_file(p):
    f = os.path.join(p, SD, "metrics", "codes.jsonl")
    return [json.loads(x) for x in open(f).read().splitlines() if x.strip()] if os.path.exists(f) else []


def test_metrics():
    G = "metrics"
    p, pid = product_at("mt")  # APPROVE 0 (a mandatory gate) through the stub
    item(p, "a")
    file_items(p)
    ctx = E.prompt(p, "DECIDE %s\nD-1 wide" % E.fresh())
    record(G, "fixture: one DECIDE recorded in phase 1", " recorded (ledger seq" in ctx, ctx[-300:])
    ctx = E.prompt(p, "DECIDE %s\nD-99 wide" % E.fresh())
    record(G, "fixture: a DECIDE naming an unknown item is refused by a rule", "NOT recorded" in ctx, ctx[-300:])
    E.prompt(p, "sure:\nDECIDE %s\nD-1 wide" % E.fresh())
    E.prompt(p, "APPROVE 1 <code>")
    rows = codes_file(p)
    outcomes = sorted(r.get("outcome") for r in rows)
    record(G, "codes.jsonl holds one line per typed command: recorded, refused, format, format",
           outcomes == ["format", "format", "recorded", "refused"], rows)
    raw = open(os.path.join(p, SD, "metrics", "codes.jsonl")).read() if rows else ""
    record(G, "codes.jsonl never holds a code or the message", rows and not opcmd.CODE_TOKEN.search(raw) and
           "sure:" not in raw and "D-99" not in raw, raw[:400])
    record(G, "each line names its verb and phase", rows and all(r.get("verb") and r.get("phase") == "1" for r in rows),
           rows)
    ctx = E.prompt(p, "STATUS")
    record(G, "STATUS has the codes-per-phase table", "Codes per phase" in ctx, ctx[-1500:])
    record(G, "phase 0: 1 gate code", "0: gate 1, other 0, refused 0, format 0" in ctx, ctx[-1500:])
    record(G, "phase 1: 1 other, 1 refused, 2 format", "1: gate 0, other 1, refused 1, format 2" in ctx, ctx[-1500:])
    record(G, "the day line marks a day with more than one non-gate code as over budget",
           "over budget" in ctx and "Non-gate codes per day" in ctx, ctx[-1500:])
    dec, why = E.pretool(p, "Write", {"file_path": os.path.join(p, SD, "metrics", "codes.jsonl"), "content": "{}\n"})
    record(G, "the agent cannot write .sdlc/metrics/", dec == "deny", (dec, why))
    n = len(codes_file(p))
    E.prompt(p, "STATUS")
    E.prompt(p, "what does DECIDE do?")
    record(G, "STATUS and plain chat add no line", len(codes_file(p)) == n, codes_file(p))


GROUPS = (("format", test_format), ("metrics", test_metrics))


def main():
    want = set(sys.argv[1:])
    for name, fn in GROUPS:
        if not want or name in want:
            try:
                fn()
            except Exception as e:  # a missing piece fails its group, not the suite
                import traceback
                record(name, "the group ran to the end", False, "%s: %s %s" % (
                    type(e).__name__, e, traceback.format_exc()[-600:]))
    groups = {}
    for g, _n, ok in RESULTS:
        groups.setdefault(g, [0, 0])
        groups[g][0 if ok else 1] += 1
    fails = sum(v[1] for v in groups.values())
    print("groups: %s" % ", ".join("%s %d/%d" % (g, v[0], v[0] + v[1]) for g, v in groups.items()))
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - fails, fails,
                                                                    time.time() - T0))
    E.remove()
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
