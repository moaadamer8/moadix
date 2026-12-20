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
  caps     item 3: critic.max_runs per phase, enforced at launch; the extra-run DECIDE effect; a reopened phase gets
           one scoped run
  converge item 2: runs after the first judge only the diff; an out-of-scope finding keeps its severity (MINOR to the
           MINOR file, MAJOR auto-carried as a MAJOR, BLOCKER blocks); at the cap a non-security MAJOR is carried and
           a BLOCKER or security finding goes to the inbox
  route    item 1: MINOR, low and info proposals are never filed as D-n; the gate journals an AUTO-CARRY with a
           target and a gate-computed class, renders .sdlc/carried.md, carries the validators' MINOR lines when a
           phase closes, and a protected carry stays open for phase 9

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
import contract_fixture  # noqa: E402
from gate import auto, critic, inbox, lane, opcmd, pathmap, state, verify, weakening  # noqa: E402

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


# ------------------------------------------------------------------ critic fixtures (items 2 and 3)
FIX_BRD = open(os.path.join(REPO, "tests", "fixtures", "product", "sdlc", "00-brd.md")).read()
NOTES = ("\n## Notes A\n\nThe fixture keeps a weekly summary of open items for its owner.\n"
         "\n## Notes B\n\nThe fixture sends no messages to anyone outside the team.\n")
BRD = "sdlc/00-brd.md"
SEC_FIX = "name the password policy for the owner's summary"


def critic_product(name, max_runs=None):
    p = E.repo(name, docs=())
    E.write(p, BRD, FIX_BRD + NOTES)
    E.commit(p, "brd")
    E.init(p, name + "fx")
    E.commit(p, "init")
    cst, size, ruling = contract_fixture.scope_of(p, E)
    contract_fixture.write(p, contract_fixture.files("0", cst, size, ruling))
    contract_fixture.commit(p, "contract files 0")
    if max_runs is not None:
        E.write(p, SD + "/config/autonomy.yaml", "auto_reopen: off\ncritic:\n  max_runs: %d\n" % max_runs)
    return p


def cur(p):
    return state.current_state(p)[0]


def run_of(p, label="0"):
    _ev, run, _sch = verify.current_critic(p, cur(p), label)
    return run or {}


def fnd(p, startswith, tid, sev, cid, **extra):
    lines = open(os.path.join(p, BRD)).read().splitlines()
    n = next(i for i, ln in enumerate(lines, 1) if ln.startswith(startswith))
    f = {"id": cid, "topic": tid, "severity": sev, "quote": lines[n - 1][:60], "citation": "%s:%d" % (BRD, n),
         "fix": "say more about it"}
    f.update(extra)
    return f


def check_verifiers(p, label="0"):
    r = fixtures.sh([fixtures.PY, "-I", os.path.join(E.home, "gate", "v1", "_launch.py"),
                     os.path.join(E.home, "gate", "v1", "check_verifiers.py"), "--phase", label], cwd=p,
                    env=E.env(MOADIX_PRODUCT_ROOT=p, MOADIX_GATE_RUN="yes"), timeout=300)
    return r.returncode, r.stdout + r.stderr


def change_notes_b(p, new):
    text = open(os.path.join(p, BRD)).read()
    old = next(ln for ln in text.splitlines() if ln.startswith("The fixture sends"))
    E.write(p, BRD, text.replace(old, "The fixture sends no messages to anyone outside the team, %s." % new))
    E.commit(p, "change Notes B")


# ------------------------------------------------------------------ caps (item 3)
def test_caps():
    G = "caps"
    p = critic_product("cp", max_runs=2)
    d1, _w, _pr = contract_fixture.critic(E, p, "0", findings=[fnd(p, "The fixture sends", "B9", "MAJOR", "R1")])
    change_notes_b(p, "ever")
    d2, _w, pr2 = contract_fixture.critic(E, p, "0", findings=[])
    record(G, "runs 1 and 2 launch under max_runs 2", d1 == "allow" and d2 == "allow", (d1, d2))
    change_notes_b(p, "not even by e-mail")
    d3, why3, _pr = contract_fixture.critic(E, p, "0", findings=[])
    record(G, "the third launch is refused, naming 2 of 2 runs used", d3 == "deny" and "2 of 2" in why3, (d3, why3))
    record(G, "... and the refusal says to file the at-cap items, not to launch again", "inbox" in why3, why3)
    item(p, "more", phase="0", kind="finding", check="gap-critic", severity="major",
         options=[{"key": "keep", "effect": "strict", "text": "no more runs; the finding stays open"},
                  {"key": "more", "effect": "extra-run", "text": "one more scoped run"}], recommendation="more")
    record(G, "an item offering extra-run on a critic finding is filed", file_items(p) and inbox.read(p),
           inbox.proposal_errors(p))
    did = (inbox.read(p) or [{}])[-1].get("id")
    ctx = E.prompt(p, "DECIDE %s\n%s more" % (E.fresh(), did))
    record(G, "DECIDE with extra-run is recorded (no ADOPT needed)", " recorded (ledger seq" in ctx, ctx[-400:])
    d4, why4, pr4 = contract_fixture.critic(E, p, "0", findings=[])
    record(G, "after extra-run, exactly one more run launches", d4 == "allow", (d4, why4))
    record(G, "... and it is scoped", pr4 and "## Scope of this run" in pr4, (pr4 or "")[-300:])
    d5, why5, _pr = contract_fixture.critic(E, p, "0", findings=[])
    record(G, "the run after it is refused again (3 of 3)", d5 == "deny" and "3 of 3" in why5, (d5, why5))
    try:
        inbox.validate({"phase": "0", "kind": "business", "what": "w", "evidence": [], "choice": "c",
                        "options": [{"key": "a", "effect": "strict", "text": "a"},
                                    {"key": "b", "effect": "extra-run", "text": "b"}],
                        "recommendation": "a", "why": "y", "blocks": "nothing"}, ["0"])
        bad = None
    except inbox.InboxError as e:
        bad = str(e)
    record(G, "extra-run on an item that is not a critic finding is refused at filing", bad and "extra-run" in bad,
           bad)
    try:
        auto.validate_settings({"auto_reopen": "off", "critic": {"phases": {"7": 9}}})
        bad = None
    except auto.SettingsError as e:
        bad = str(e)
    record(G, "critic.phases {7: 9} is refused at ADOPT (1 to 6)", bad and "1 to 6" in bad, bad)
    try:
        auto.validate_settings({"auto_reopen": "off", "critic": {"max_runs": 3, "phases": {"7": 4}}})
        ok = True
    except auto.SettingsError as e:
        ok = str(e)
    record(G, "critic.max_runs 3 with phases {7: 4} is adoptable", ok is True, ok)
    # a reopen starts a new epoch with one scoped run
    q = critic_product("cq", max_runs=2)
    contract_fixture.critic(E, q, "0", findings=[])
    change_notes_b(q, "ever")
    contract_fixture.critic(E, q, "0", findings=[])
    closed_at = head(q)
    stub_line(q, "cqfx", "APPROVE 0", {"phase": "0", "source_commit": closed_at, "validation": {
        "verdict": "pass", "results": [], "digest": "sha256:fixture"}})
    stub_line(q, "cqfx", "REOPEN 0", {"phase": "0", "reason": "one line"})
    change_notes_b(q, "not even by e-mail")
    d6, why6, pr6 = contract_fixture.critic(E, q, "0", findings=[])
    record(G, "after REOPEN, the phase gets one run although 2 runs were used before", d6 == "allow", (d6, why6))
    record(G, "... scoped to the diff since the last closed commit", pr6 and "## Scope of this run" in pr6 and
           closed_at[:12] in pr6.split("## Scope of this run")[1][:900], (pr6 or "")[-1200:])
    d7, why7, _pr = contract_fixture.critic(E, q, "0", findings=[])
    record(G, "the next launch in that epoch is refused (1 of 1)", d7 == "deny" and "1 of 1" in why7, (d7, why7))
    reg = critic.registry_path(q, cur(q), "0")
    dec, _why = E.pretool(q, "Write", {"file_path": reg, "content": "{}"})
    record(G, "the agent cannot write the critic registry", dec == "deny", dec)


# ------------------------------------------------------------------ converge (item 2)
def test_converge():
    G = "converge"
    p = critic_product("cv", max_runs=4)
    contract_fixture.critic(E, p, "0", findings=[fnd(p, "The fixture sends", "B9", "MAJOR", "R1")])
    change_notes_b(p, "ever")
    findings = [fnd(p, "The fixture keeps", "B10", "MINOR", "C1"),                                    # out of scope
                fnd(p, "The fixture keeps", "B11", "MAJOR", "C2"),                                    # auto-carried
                fnd(p, "The fixture keeps", "B13", "BLOCKER", "C3"),                                  # still blocks
                dict(fnd(p, "The fixture keeps", "B14", "MAJOR", "C4", exception="security"), fix=SEC_FIX)]  # counts
    _d, _w, pr = contract_fixture.critic(E, p, "0", findings=findings, extra={"reviewed": [BRD]})
    record(G, "run 2 gets the scoped brief", pr and "## Scope of this run (run 2)" in pr, (pr or "")[-500:])
    run = run_of(p)
    m, oos = run.get("map", {}), run.get("frozen") or {}
    record(G, "run 2: new findings on Notes A (unchanged since run 1) are out of scope, the security one is not",
           m.get("C1") in oos and m.get("C2") in oos and m.get("C3") in oos and m.get("C4") not in oos, (m, oos))
    rc, out = check_verifiers(p)
    minor_lines = [ln for ln in out.splitlines() if "out-of-scope" in ln and "MINOR" in ln]
    record(G, "the out-of-scope MINOR goes to the MINOR file, tagged out-of-scope", any("C1" in ln for ln in minor_lines),
           out[-1500:])
    record(G, "the out-of-scope MAJOR is never in the MINOR file", not any("C2" in ln and "MINOR" in ln.split("C2")[0]
                                                                       for ln in out.splitlines()), out[-1500:])
    record(G, "... it is auto-carried as a MAJOR", "AUTO-CARRY MAJOR C2" in out, out[-1500:])
    record(G, "the out-of-scope BLOCKER still blocks", rc == 1 and "BLOCKER C3" in out, out[-1500:])
    record(G, "the security MAJOR on unchanged text counts (blocks unwaived)", "MAJOR C4" in out and
           "AUTO-CARRY MAJOR C4" not in out, out[-1500:])
    record(G, "a scoped run that reviewed only the changed document is not refused for unreviewed paths",
           "required paths not reviewed" not in out, out[-1500:])
    st = cur(p)
    ev, run, _sch = verify.current_critic(p, st, "0")
    outc = critic.carries_out(p, st, "0", run, ev, verify.active_waivers(st))
    auto_c = [c for c in outc if c.get("gc") == m.get("C2")]
    record(G, "the closing line's carries include the auto-carried MAJOR with its severity",
           auto_c and auto_c[0].get("severity") == "MAJOR" and auto_c[0].get("rule") == "auto", outc)
    # at the cap
    q = critic_product("ca", max_runs=1)
    contract_fixture.critic(E, q, "0", findings=[
        fnd(q, "The fixture sends", "B9", "MAJOR", "C1"),
        fnd(q, "The fixture keeps", "B13", "BLOCKER", "C2"),
        dict(fnd(q, "The fixture keeps", "B14", "MAJOR", "C3", exception="security"), fix=SEC_FIX)])
    rc, out = check_verifiers(q)
    record(G, "at the cap a non-security MAJOR is auto-carried, not blocking", "AUTO-CARRY MAJOR C1" in out, out[-1500:])
    record(G, "at the cap the BLOCKER and the security MAJOR still block", rc == 1 and "BLOCKER C2" in out and
           "AUTO-CARRY MAJOR C3" not in out and "MAJOR C3" in out, out[-1500:])
    auto.advance(q)
    gate_items = [i for i in inbox.read(q) if i.get("source") == "gate" and i.get("kind") == "critic-cap"]
    run = run_of(q)
    record(G, "the gate files one critic-cap inbox item naming the BLOCKER and the security MAJOR",
           len(gate_items) == 1 and run["map"].get("C2") in gate_items[0]["what"] and
           run["map"].get("C3") in gate_items[0]["what"] and run["map"].get("C1") not in gate_items[0]["what"],
           gate_items)
    record(G, "... with the strict option first and extra-run", gate_items and
           [o["effect"] for o in gate_items[0]["options"]] == ["strict", "extra-run"], gate_items)
    auto.advance(q)
    record(G, "... filed once", len([i for i in inbox.read(q) if i.get("kind") == "critic-cap"]) == 1,
           inbox.read(q))


def finding_item(p, name, sev, what, phase="1", **extra):
    doc = dict({"kind": "finding", "check": "check-contract-%s" % phase, "what": what}, **extra)
    if sev is not None:
        doc["severity"] = sev
    item(p, name, phase=phase, **doc)


def left_only(p, names):
    E.stop(p)
    for _ in range(60):
        if sorted(os.path.basename(x) for x in inbox.proposals(p)) == sorted(names):
            return True
        time.sleep(0.25)
    return False


def journal(p):
    path = os.path.join(p, SD, "auto.jsonl")
    return [json.loads(ln) for ln in open(path)] if os.path.exists(path) else []


def auto_carries(p):
    return [j for j in journal(p) if str(j.get("action")).startswith("AUTO-CARRY")]


def carried_items(p):
    return [it for j in auto_carries(p) for it in (j.get("payload") or {}).get("items") or []]


def carried_md(p):
    path = os.path.join(p, SD, "carried.md")
    return open(path).read() if os.path.exists(path) else ""


def test_route():
    G = "route"
    p, pid = product_at("rt", "1")
    finding_item(p, "m1", "minor", "the research notes do not date the interview with the owner (sdlc/01-research.md:3)")
    finding_item(p, "l1", "low", "the BRD does not say how a password reset link expires (sdlc/00-brd.md:3)",
                 security=False)
    finding_item(p, "i1", "info", "the research notes repeat one sentence (sdlc/01-research.md:4)")
    finding_item(p, "n1", None, "the BRD names no owner for the archive (sdlc/00-brd.md:3)")
    finding_item(p, "j1", "major", "the BRD has no retention period for exports (sdlc/00-brd.md:3)")
    record(G, "the proposals are taken in, all but the one without severity", left_only(p, ["n1.yaml"]),
           inbox.proposals(p))
    items = inbox.read(p)
    whats = [i.get("what", "") for i in items]
    record(G, "a minor, a low and an info finding produce no D-n",
           not any(("interview" in w or "password" in w or "repeat one" in w) for w in whats), whats)
    record(G, "a major finding is still filed as D-n", any("retention period" in w for w in whats), whats)
    errs = json.load(open(inbox.errors_path(p))) if os.path.exists(inbox.errors_path(p)) else {}
    record(G, "a finding without severity is refused, the reason in inbox-errors.json",
           any("n1" in k and "severity" in v for k, v in errs.items()), errs)
    ci = carried_items(p)
    mi = next((c for c in ci if "interview" in c.get("what", "")), None)
    record(G, "the minor finding is journalled as an AUTO-CARRY with its phase, severity and a target",
           mi is not None and mi.get("from") == "1" and mi.get("severity") == "minor" and mi.get("to"), ci)
    record(G, "... class other (no protected keyword)", mi is not None and mi.get("class") == "other", mi)
    lo = next((c for c in ci if "password" in c.get("what", "")), None)
    record(G, "a low item marked security: false whose text names a security keyword is classed security by the gate",
           lo is not None and lo.get("class") == "security", lo)
    record(G, "the info finding is carried too", any("repeat one" in c.get("what", "") for c in ci), ci)
    md = carried_md(p)
    record(G, ".sdlc/carried.md lists each carry under its target phase",
           "interview" in md and "password" in md and "## " in md, md[:800])
    st = cur(p)
    prot = [c for _cid, c in critic.open_carries(st, verify.active_waivers(st))
            if c.get("rule") == "auto" and c.get("class") == "security"]
    record(G, "the security carry is an open protected carry (phase 9 cannot close while it is open)", len(prot) == 1,
           [c for _cid, c in critic.open_carries(st, [])])
    other = [c for _cid, c in critic.open_carries(st, []) if "interview" in str(c.get("what", ""))]
    record(G, "the class-other carry binds no later phase's critic (not an open carry)", not other, other)
    finding_item(p, "m2", "minor", "the research notes do not date the interview with the owner (sdlc/01-research.md:3)")
    left_only(p, ["n1.yaml"])
    auto.advance(p)
    record(G, "the same minor finding filed again is not carried twice",
           len([c for c in carried_items(p) if "interview" in c.get("what", "")]) == 1, carried_items(p))
    did = next(i["id"] for i in inbox.read(p) if "retention period" in i.get("what", ""))
    n0 = len(E.ledger(p))
    ctx = E.prompt(p, "DECIDE %s\n%s narrow" % (E.fresh(), did))
    _b, lpl = E.payload(p, n0 + 1) if len(E.ledger(p)) > n0 else ({}, {})
    cs = lpl.get("countersigned") or {}
    record(G, "the next operator line countersigns the AUTO-CARRY entries",
           any(str(a).startswith("AUTO-CARRY") for a in cs.get("actions") or []), (ctx[-400:], cs))
    # the validators' MINOR lines are carried when their phase closes
    q, qid = product_at("rv", "1")
    from gate import validation
    mf = validation.minor_file(q, "1", cur(q))
    os.makedirs(os.path.dirname(mf), exist_ok=True)
    with open(mf, "w") as f:
        f.write("# MINOR findings, phase 1 (product), commit x.\n- check-verifiers-1: MINOR moadix:gap-critic: "
                "[GC-1-1] the research cites no date for the survey\n")
    stub_line(q, qid, "APPROVE 1", {"phase": "1", "source_commit": head(q)})
    auto.advance(q)
    vi = [c for c in carried_items(q) if "survey" in c.get("what", "")]
    record(G, "a closed phase's MINOR file lines become AUTO-CARRY entries (source validator)",
           len(vi) == 1 and vi[0].get("source") == "validator" and vi[0].get("from") == "1", carried_items(q))
    auto.advance(q)
    record(G, "... once", len([c for c in carried_items(q) if "survey" in c.get("what", "")]) == 1, carried_items(q))


GROUPS = (("format", test_format), ("metrics", test_metrics), ("weaken", test_weaken), ("lane", test_lane),
          ("redact", test_redact), ("caps", test_caps), ("converge", test_converge), ("route", test_route))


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
