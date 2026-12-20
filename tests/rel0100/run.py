"""MOADIX 0.10 suite: operator load (docs/DESIGN-0.10-operator-load.md). Written before each fix and committed red.

Run: /usr/bin/python3 tests/rel0100/run.py [group ...]

Groups (one per design item; each is added red before its fix):
  format   item 10: commands forgive cosmetic formatting; placeholders and wrong-length codes get a reply naming
           the line to resend; the burn rule is unchanged
  metrics  STATUS counts codes per phase (gate, other, refused, format) and non-gate codes per day
  weaken   item 11 (MF-96): files under evidence/ are not check settings; a scope key whose value narrows nothing
           is not flagged
  lane     item 9: a fix-lane commit must also pass every unit target of product-tests.yaml at the commit
  redact   item 9 (MF-100): kept JUnit files are redacted field by field, stay well-formed and keep every case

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
import check_exec as X  # noqa: E402
from gate import inbox, lane, opcmd, pathmap, state, weakening  # noqa: E402

RESULTS = []
T0 = time.time()
SD = "." + "sdlc"
PASS = os.path.join(REPO, "tests", "exec", "double", "pass")
DBL = os.path.join(E.base, "engine-double")
PASSING_JUNIT = open(os.path.join(PASS, "tests", "junit.xml")).read()
FAILING_JUNIT = PASSING_JUNIT.replace(
    '<testcase name="refuses empty" time="0.000168" classname="test" file="/work/test/notes.test.js"/>',
    '<testcase name="refuses empty" time="0.000168" classname="test" file="/work/test/notes.test.js">'
    '<failure message="expected a refusal"/></testcase>')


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


# ------------------------------------------------------------------ weaken (item 11, MF-96)
def flags_of(p, files):
    for rel, text in files.items():
        E.write(p, rel, text)
    E.commit(p, "change")
    return weakening.commit_flags(p, head(p))


def test_weaken():
    G = "weaken"
    p = E.repo("wk")
    lh = ('{\n  "configSettings": {\n    "skipAudits": null,\n    "skipAboutBlank": false,\n'
          '    "skipSumming": [\n      "first-contentful-paint"\n    ],\n    "ignoreStatusCode": false\n  }\n}\n')
    f = flags_of(p, {"evidence/live/lighthouse/signin-lighthouse.json": lh})
    record(G, "a Lighthouse report committed under evidence/ raises no flag", f == [], f)
    f = flags_of(p, {"evidence/live/operator/browsers/results.json":
                     '{"config": {"testIgnore": [], "ignoreSnapshots": false}, "stats": {"skipped": 0}}\n'})
    record(G, "a Playwright results file under evidence/ raises no flag", f == [], f)
    f = flags_of(p, {".eslintrc.json": '{\n  "ignorePatterns": ["src/**"]\n}\n'})
    record(G, "an eslint ignorePatterns entry still raises scope-narrowed",
           [x["kind"] for x in f] == ["scope-narrowed"], f)
    f = flags_of(p, {"vitest.config.json": '{\n  "exclude": [],\n  "skipFull": false,\n  "ignoreX": null\n}\n'})
    record(G, "a scope key set to [], false or null narrows nothing and raises no flag", f == [], f)
    f = flags_of(p, {"knip.yaml": "ignore:\n  - src/legacy/**\n"})
    record(G, "a YAML scope key whose list follows still raises a flag", [x["kind"] for x in f] == ["scope-narrowed"], f)
    f = flags_of(p, {"tests/a.test.js": "it.skip('x', () => {});\n", "evidence/a.test.js": "it.skip('y', () => {});\n"})
    record(G, "a skipped test outside evidence/ is still flagged",
           [(x["path"], x["kind"]) for x in f] == [("tests/a.test.js", "test-skipped")], f)


# ------------------------------------------------------------------ lane (item 9)
LANE_FILES = {
    "package.json": json.dumps({"name": "lanefx", "version": "1.0.0", "scripts": {"test": "node --test"},
                                "devDependencies": {"vitest": "1.0.0"}}, indent=1) + "\n",
    "package-lock.json": json.dumps({"name": "lanefx", "lockfileVersion": 3, "packages": {}}) + "\n",
    "src/notes.js": "exports.store = (s) => s;\n",
    "tsconfig.json": "{\"compilerOptions\": {\"strict\": true, \"noEmit\": true}}\n",
    ".dependency-cruiser.json": "{\"forbidden\": []}\n",
    "src/.double-tests/junit.xml": FAILING_JUNIT,
    "src/.double-tests/run.rc": "1\n",
    "tests/notes.test.js": "it('stores', () => { expect(store('a')).toBe('a'); });\n",
}
LANE_FIX = {"src/notes.js": "exports.store = (s) => { if (!s) throw new Error('empty'); return s; };\n",
            "tests/notes.test.js": "it('stores', () => { expect(store('a')).toBe('a'); });\n"
                                   "it('refuses empty', () => { expect(() => store('')).toThrow(); });\n",
            "src/.double-tests/junit.xml": PASSING_JUNIT, "src/.double-tests/run.rc": "0\n"}
PTESTS = "targets:\n  - id: unit\n    level: unit\n    runner: custom\n    command: [npx, vitest, run]\n"


def lane_product(name, devtests=None):
    p = E.repo(name, docs=("00-brd.md",))
    with open(os.path.join(p, ".git", "info", "exclude"), "a") as f:
        f.write(SD + "/\n")
    E.init(p, name + "fx")
    for rel, text in LANE_FILES.items():
        E.write(p, rel, text)
    E.write(p, "sdlc/08-testing.md", "# Testing\n\n## Defect register\n\n### DEF-1 — store accepts an empty note\n")
    E.commit(p, "product files")
    E.write(p, SD + "/config/product-tools.yaml", "tests:\n  command: [npm, test]\n")
    E.write(p, SD + "/config/product-tests.yaml", PTESTS)
    approve_until(p, name + "fx", "8")
    fix = dict(LANE_FIX)
    if devtests is not None:
        fix["src/.double-devtests/junit.xml"] = devtests
        fix["src/.double-devtests/rc-unit"] = "0\n" if devtests == PASSING_JUNIT else "1\n"
    for rel, text in fix.items():
        E.write(p, rel, text)
    E.commit(p, "refuse empty notes\n\nFix-Lane: DEF-1")
    return p, head(p)


def check_lane(p, label="8"):
    import shutil
    shutil.rmtree(DBL, ignore_errors=True)
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_lane.py"), "--phase", label], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes", MOADIX_DOUBLE_OUTPUTS=PASS), timeout=600)
    return r.returncode, r.stdout + r.stderr


def test_lane():
    G = "lane"
    p, c = lane_product("ln1", devtests=FAILING_JUNIT)
    rc, out = check_lane(p)
    record(G, "tests.command passes at the commit but the unit target fails: check-lane fails, naming the target",
           rc == 1 and "target unit" in out and "refuses empty" in out, out[-900:])
    cached = json.load(open(lane.cache_path(p, c))) if os.path.exists(lane.cache_path(p, c)) else {}
    record(G, "... and the cached proof says so", cached.get("ok") is False and "unit" in cached.get("detail", ""),
           cached)
    q, c2 = lane_product("ln2", devtests=PASSING_JUNIT)
    rc, out = check_lane(q)
    record(G, "a commit that passes tests.command and every unit target is proven", rc == 0 and
           "OK fix lane %s (DEF-1)" % c2[:12] in out, out[-900:])
    cached = json.load(open(lane.cache_path(q, c2))) if os.path.exists(lane.cache_path(q, c2)) else {}
    record(G, "... and the proof names the full suite", "unit target" in cached.get("detail", ""), cached)


# ------------------------------------------------------------------ redact (item 9, MF-100)
JUNIT_AUTH = ('<?xml version="1.0" encoding="utf-8"?>\n<testsuites>\n'
              '  <testsuite name="LLD Endpoint authorization map" tests="3">\n'
              '    <testcase name="LLD Endpoint authorization map (AC-66, AC-67)" time="0.01" classname="a"/>\n'
              '    <testcase name="the authorization map covers every route" time="0.02" classname="a"/>\n'
              '    <testcase name="changePassword: the request&apos;s session already ended" time="0.03" '
              'classname="b">\n'
              '      <failure message="sent Authorization: Bearer abcdefgh12345678 and password=hunter2"/>\n'
              '    </testcase>\n  </testsuite>\n</testsuites>\n')


def keep(text, name="junit.xml"):
    import tempfile
    d = tempfile.mkdtemp(dir=E.base)
    k = tempfile.mkdtemp(dir=E.base)
    with open(os.path.join(d, name), "w") as f:
        f.write(text)
    got = X.keep_files(d, [], k)
    paths, probs = got if isinstance(got, tuple) else (got, [])
    files = {os.path.basename(x): open(x).read() for x in paths}
    return files, probs


def test_redact():
    G = "redact"
    import xml.dom.minidom
    files, probs = keep(JUNIT_AUTH)
    out = files.get("junit.xml", "")
    try:
        xml.dom.minidom.parseString(out)
        ok = True
    except Exception as e:  # noqa: BLE001
        ok = e
    record(G, "a JUnit file whose test names say 'authorization' stays well-formed", ok is True, (ok, out))
    try:
        n = X.junit_counts(out)["tests"]
    except Exception as e:  # noqa: BLE001 - MF-100: the redacted copy does not parse
        n = e
    record(G, "... with all 3 cases", n == 3, (n, out))
    record(G, "... and the test names keep their words", "LLD Endpoint authorization map (AC-66, AC-67)" in out and
           "the authorization map covers every route" in out, out)
    record(G, "'changePassword: the request's session' keeps its words", "changePassword: the request" in out, out)
    record(G, "a bearer token in a failure message is redacted", "abcdefgh12345678" not in out, out)
    record(G, "password=hunter2 in a failure message is redacted", "hunter2" not in out, out)
    record(G, "no problem is reported for a clean keep", probs == [], probs)
    files, probs = keep("<testsuites><testcase name='a'", "junit.xml")
    record(G, "a kept file that does not parse is kept as .unparsed and named as a problem",
           "junit.xml.unparsed" in files and probs and "junit.xml" in probs[0], (list(files), probs))
    pr = X.kept_problems("junit.xml", JUNIT_AUTH, JUNIT_AUTH.replace(
        '    <testcase name="the authorization map covers every route" time="0.02" classname="a"/>\n', "")) \
        if hasattr(X, "kept_problems") else None
    record(G, "a redacted copy that lost a case is a problem naming the file and both counts",
           pr and "junit.xml" in pr[0] and "3" in pr[0] and "2" in pr[0], pr)
    for secret in ("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
                   "token=ghp_" + "a" * 30, "postgres://u:pw@db/x", "Authorization: Basic dXNlcjpwYXNz"):
        record(G, "logs still redact %r" % secret[:24], "[redacted" in X.redact(secret), X.redact(secret))
    record(G, "logs still redact 'password: hunter2' (with a space)", "hunter2" not in X.redact("password: hunter2"),
           X.redact("password: hunter2"))


GROUPS = (("format", test_format), ("metrics", test_metrics), ("weaken", test_weaken), ("lane", test_lane),
          ("redact", test_redact))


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
