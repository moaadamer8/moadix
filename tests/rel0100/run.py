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
  waiver   item 7: an active waiver does not hold auto-close; an fyi item 3 days before expiry; an expired waiver of
           a closed phase files a gate item (strict or renew); waivers that expired before 0.10 first ran file one
           migration item, and nothing is reopened until it is answered
  clock    the gate's calendar day is fixed by MOADIX_FIXTURE_TODAY in a fixture's gate copy only, so a run that
           crosses midnight gives the same answers; an installable gate reads the system clock
  appetite item 4: risk appetite none, low or medium (INIT risk=..., ADOPT); residuals accepted as POLICY-ACCEPT plus
           an fyi item within the fixed limits; real users' data decided by the gate; revoke
  batch    item 5: the Stop hook blocks once per turn while work is left, allows the second stop (logged), and gives
           the operator the DECIDE message (one D-n line per open item); DECIDE takes up to 60 lines
  pins     item 8: packages follow a digest-pinned image; preflight-pins checks the digest; the index is fetched
           again before a pin is reported gone (MF-101); a build records its image's package list
  prompts  item 12: MOADIX's prompts (commands, agents, the briefs and hook messages) carry no release tags, amendment
           or finding references and no shouting; contract.py prompt-lint keeps it so
  reopen   item 6: REOPEN <ph> is a free preview of the price; a coded REOPEN needs it; the later closed phases are
           held, then restored, re-validated (SUSPECT) or reset by what changed in the target (the ID index)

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
# One calendar day for the whole run (gate/clock.py honours it in this fixture's gate copy only), so checks that
# compare dates with today give the same answer when the run crosses midnight.
import datetime  # noqa: E402
os.environ["MOADIX_FIXTURE_TODAY"] = datetime.date.today().isoformat()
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
    """A ledger line written straight through the stub checker (not through the prompt hook). Like an operator line,
    it countersigns the gate's pending journal entries."""
    ref, items = auto.countersign_prepare(p, len(E.ledger(p)) + 1)
    if ref:
        pl = dict(pl, countersigned=ref)
    r = E.checker("record", "--product", pid, "--action", action, "--code", E.fresh(),
                  "--payload-b64", base64.b64encode(json.dumps(pl, sort_keys=True).encode()).decode())
    assert r.returncode == 0, r.stdout + r.stderr
    state.append_line(p, r.stdout.strip())
    if items:
        auto.clear(p, items)
    state.write_phase(p, state.current_state(p)[0])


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
    # A forgiven command records the command it was parsed as, never the raw text: the replay only knows the exact
    # verbs, so a line recorded as 'approve 0' or '"APPROVE 0' would say "recorded" and change no phase.
    for label, form in (("0", "approve 0 %s"), ("1", '"APPROVE 1 %s"'), ("2", "```\nApprove 2 %s.\n```")):
        f = E.repo("fa" + label, docs=("00-brd.md", "01-research.md", "02-prd.md"))
        E.init(f, "fa%sfx" % label)
        if label != "0":
            approve_until(f, "fa%sfx" % label, label)
        E.review_until_fresh(f, label)
        ctx = E.prompt(f, form % E.fresh())
        body = json.loads(E.ledger(f)[-1]["body"])
        record(G, "forgiven %r is recorded as the action 'APPROVE %s'" % (form % "<code>", label),
               body["action"] == "APPROVE %s" % label, (ctx[-300:], body["action"]))
        record(G, "... and phase %s is approved" % label, phase_status(f, label) in state.DONE and
               cur(f)["current_phase"] != label, (phase_status(f, label), cur(f)["current_phase"]))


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
    from gate import validation
    o, oid = product_at("ro", "2")  # phase 1 closed, with a MINOR file, before 0.10 first ran
    omf = validation.minor_file(o, "1", cur(o))
    os.makedirs(os.path.dirname(omf), exist_ok=True)
    with open(omf, "w") as f:
        f.write("# MINOR findings\n- check-verifiers-1: MINOR moadix:gap-critic: [GC-1-1] an old minor line\n")
    auto.advance(o)
    auto.advance(o)
    record(G, "a MINOR file of a phase closed before 0.10 first ran is not carried", not carried_items(o),
           carried_items(o))
    q, qid = product_at("rv", "1")
    auto.advance(q)  # 0.10's first run marks where carrying starts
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


def days(n):
    """n days from the run's fixed day (MOADIX_FIXTURE_TODAY), the day the gate copy reads too."""
    fixed = datetime.date(*(int(x) for x in os.environ["MOADIX_FIXTURE_TODAY"].split("-")))
    return (fixed + datetime.timedelta(days=n)).isoformat()


def waive_line(p, pid, ids, expiry):
    stub_line(p, pid, "WAIVE %s" % ",".join(ids), {"ids": ids, "expiry": expiry, "owner": "operator",
                                                   "reason": "fixture", "source_commit": head(p)})


def kinds(p, kind):
    return [i for i in inbox.read(p) if i.get("kind") == kind]


def phase_status(p, label):
    return next((x["status"] for x in cur(p)["phases"] if x["label"] == label), None)


def set_install_day(p, day):
    path = os.path.join(p, SD, "cache", "route.json")
    doc = json.load(open(path))
    doc["day"] = day
    with open(path, "w") as f:
        json.dump(doc, f)


def test_waiver():
    G = "waiver"
    # the group runs on a day that is not the system's, so a waiver path that still reads the system clock fails
    run_day = os.environ["MOADIX_FIXTURE_TODAY"]
    os.environ["MOADIX_FIXTURE_TODAY"] = (datetime.date.today() + datetime.timedelta(days=3)).isoformat()
    try:
        _test_waiver(G)
    finally:
        os.environ["MOADIX_FIXTURE_TODAY"] = run_day


def test_clock():
    G = "clock"
    import importlib.util
    os.environ["MOADIX_FIXTURE_TODAY"], run_day = "2031-02-03", os.environ["MOADIX_FIXTURE_TODAY"]
    try:
        from gate import clock
        record(G, "a fixture's gate copy reads MOADIX_FIXTURE_TODAY", clock.today().isoformat() == "2031-02-03",
               clock.today())
        spec = importlib.util.spec_from_file_location("repo_clock", os.path.join(REPO, "gate", "clock.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        record(G, "the repository's gate (installable, no _testguard.py) ignores it and reads the system clock",
               mod.today() == datetime.date.today() and not mod.FIXTURE, (mod.today(), mod.FIXTURE))
        import waivers as W
        record(G, "the v1 waiver checks read the same day", W.today() == "2031-02-03" and
               W.days_until("2031-02-13") == 10, (W.today(), W.days_until("2031-02-13")))
        record(G, "... and the active-waiver check", verify.active_waivers({"waivers": [{"id": "a", "expiry": "2031-02-02"},
                                                                              {"id": "b", "expiry": "2031-02-03"}]})
               == {"b"}, "")
    finally:
        os.environ["MOADIX_FIXTURE_TODAY"] = run_day


def _test_waiver(G):
    p, pid = product_at("wv", "1")
    auto.advance(p)
    waive_line(p, pid, ["gap-critic.GC-1-1"], days(20))
    reasons, relied = auto.waiver_hold(cur(p), "1")
    record(G, "an active WAIVE waiver recorded in the phase does not hold auto-close", not reasons, reasons)
    record(G, "... and the close lists it with its expiry", relied == [{"id": "gap-critic.GC-1-1", "expiry": days(20)}],
           relied)
    waive_line(p, pid, ["gap-critic.GC-1-2"], days(3))
    auto.advance(p)
    fy = [i for i in kinds(p, "fyi") if "gap-critic.GC-1-2" in i.get("what", "")]
    record(G, "a waiver expiring in 3 days files one fyi item naming it and its expiry",
           len(fy) == 1 and days(3) in fy[0]["what"], inbox.read(p))
    auto.advance(p)
    record(G, "... once", len([i for i in kinds(p, "fyi") if "gap-critic.GC-1-2" in i.get("what", "")]) == 1,
           inbox.read(p))
    record(G, "... and the 20-day waiver files none", not [i for i in kinds(p, "fyi") if "GC-1-1" in i.get("what", "")],
           inbox.read(p))
    # an expiry after 0.10 first ran, on a closed phase
    q, qid = product_at("wx", "1")
    auto.advance(q)
    set_install_day(q, days(-10))
    waive_line(q, qid, ["gap-critic.GC-1-3"], days(-1))
    stub_line(q, qid, "APPROVE 1", {"phase": "1", "source_commit": head(q)})
    auto.advance(q)
    ex = kinds(q, "waiver-expired")
    record(G, "an expired waiver of a closed phase files one gate item, options strict and renew",
           len(ex) == 1 and "gap-critic.GC-1-3" in ex[0]["what"] and "1" in ex[0].get("phases", []) and
           [o["effect"] for o in ex[0]["options"]] == ["strict", "renew"], inbox.read(q))
    record(G, "... and nothing is reopened before the answer", phase_status(q, "1") in state.DONE, phase_status(q, "1"))
    auto.advance(q)
    record(G, "... filed once", len(kinds(q, "waiver-expired")) == 1, inbox.read(q))
    ctx = E.prompt(q, "DECIDE %s\n%s renew" % (E.fresh(), ex[0]["id"]))
    w = next((x for x in cur(q).get("waivers") or [] if x["id"] == "gap-critic.GC-1-3"), {})
    record(G, "D-n renew extends the waiver 30 days and reopens nothing",
           " recorded (ledger seq" in ctx and w.get("expiry") == days(30) and phase_status(q, "1") in state.DONE,
           (ctx[-300:], w, phase_status(q, "1")))
    # migration: waivers that expired before 0.10 first ran
    m, mid = product_at("wm", "1")
    ids = ["gap-critic.GC-1-%d" % i for i in range(1, 11)]
    waive_line(m, mid, ids, days(-5))
    for label in ("1", "2"):
        stub_line(m, mid, "APPROVE %s" % label, {"phase": label, "source_commit": head(m)})
    auto.advance(m)
    mg = kinds(m, "waiver-migration")
    record(G, "migration: 10 waivers expired before 0.10 file exactly one gate item listing all 10",
           len(mg) == 1 and all(i in mg[0]["what"] for i in ids) and
           [o["effect"] for o in mg[0]["options"]] == ["strict", "renew-all"], inbox.read(m))
    record(G, "... no per-waiver item and no fyi", not kinds(m, "waiver-expired") and not kinds(m, "fyi"), inbox.read(m))
    record(G, "... and nothing is reopened", phase_status(m, "1") in state.DONE and cur(m)["current_phase"] == "3",
           (phase_status(m, "1"), cur(m)["current_phase"]))
    record(G, "... a MIGRATE entry records the install day",
           any(str(j.get("action")).startswith("MIGRATE") for j in journal(m)) or
           any(str(a.get("action", "")).startswith("MIGRATE") for a in (cur(m).get("_records") or [])) or
           (cur(m).get("_migrations") or {}).get("0.10"), journal(m))
    auto.advance(m)
    record(G, "... a second run files nothing", len(kinds(m, "waiver-migration")) == 1 and not kinds(m, "waiver-expired"),
           inbox.read(m))
    ctx = E.prompt(m, "DECIDE %s\n%s strict" % (E.fresh(), mg[0]["id"]))
    record(G, "... strict reopens the affected closed phase after the answer",
           " recorded (ledger seq" in ctx and cur(m)["current_phase"] == "1", (ctx[-300:], cur(m)["current_phase"]))
    r, rid = product_at("wr", "2")
    E.write(r, "sdlc/09-security-report.md", "| ID | Severity | Title |\n|---|---|---|\n| SF-1 | high | x |\n")
    E.commit(r, "report")
    waive_line(r, rid, ["gap-critic.GC-1-1", "gap-critic.GC-1-2", "SF-1"], days(-5))
    auto.advance(r)
    rg = kinds(r, "waiver-migration")
    ctx = E.prompt(r, "DECIDE %s\n%s renew-all" % (E.fresh(), rg[0]["id"] if rg else "D-1"))
    ws = {x["id"]: x.get("expiry") for x in cur(r).get("waivers") or []}
    record(G, "renew-all renews each waiver 30 days through the waiver checks",
           ws.get("gap-critic.GC-1-1") == days(30) and ws.get("gap-critic.GC-1-2") == days(30), (ctx[-400:], ws))
    record(G, "... a high finding's waiver is refused there, named in the reply, and stays expired",
           ws.get("SF-1") == days(-5) and "SF-1" in ctx, (ctx[-400:], ws))


def residual(p, name, sev, what, phase, evidence=("sdlc/01-research.md:3",), security=False):
    doc = {"phase": phase, "kind": "finding", "what": what, "evidence": list(evidence), "severity": sev,
           "finding": "check-contract-%s.F9" % phase, "check": "check-contract-%s" % phase,
           "choice": "the finding stays open", "recommendation": "keep",
           "options": [{"key": "keep", "effect": "strict", "text": "the finding stays open"},
                       {"key": "waive", "effect": "waive", "text": "waive it for 30 days"}],
           "why": "two fixes failed", "blocks": "phase %s" % phase,
           "attempts": [{"fix": "reworded the section", "rerun": "check-verifiers", "failed": "the critic raised it again"}]}
    if security:
        doc["security"] = True
    E.write(p, ".sdlc-proposals/inbox/%s.yaml" % name, to_yaml(doc))


def accepted(p, what):
    return [j for j in journal(p) + [{"action": a.get("action"), "payload": a.get("payload")}
                                     for a in cur(p).get("_policy_accepts") or [] if isinstance(a, dict)]
            if str(j.get("action")).startswith("POLICY-ACCEPT") and what in json.dumps(j.get("payload"))]


def open_d(p, what):
    return [i for i in inbox.read(p) if what in i.get("what", "") and i.get("kind") != "fyi"]


def appetite_product(name, risk, phase="1", extra=""):
    p = E.repo(name, docs=("00-brd.md", "01-research.md"))
    ctx = E.prompt(p, "INIT %sfx %s risk=%s%s" % (name, E.fresh(), risk, extra))
    if phase != "1":
        approve_until(p, name + "fx", phase)
    else:
        approve_until(p, name + "fx", "1")
    return p, name + "fx", ctx


def test_appetite():
    G = "appetite"
    p, pid, ctx = appetite_product("ap", "low")
    record(G, "INIT risk=low is recorded and says the level", " recorded (ledger seq 1)" in ctx and "low" in ctx,
           ctx[-300:])
    record(G, "STATUS shows the risk appetite", "risk appetite: low" in E.prompt(p, "STATUS").lower(),
           E.prompt(p, "STATUS")[-600:])
    bad = E.repo("apbad", docs=("00-brd.md",))
    ctx = E.prompt(bad, "INIT apbadfx %s risk=high" % E.fresh())
    record(G, "INIT risk=high is refused, naming the allowed values (the code is spent: the burn rule)",
           "NOT recorded" in ctx and "none, low or medium" in ctx and not os.path.isdir(os.path.join(bad, SD)),
           ctx[-300:])
    residual(p, "r1", "major", "the research notes do not name the survey sample size (sdlc/01-research.md:3)", "1")
    left_only(p, [])
    record(G, "under low, before release, a non-security MAJOR residual is accepted: POLICY-ACCEPT and an fyi item",
           accepted(p, "survey sample size") and not open_d(p, "survey sample size") and
           any("survey sample size" in i.get("what", "") for i in kinds(p, "fyi")), (journal(p), inbox.read(p)))
    st = cur(p)
    record(G, "... and the acceptance works like a waiver of the finding",
           "check-contract-1.F9" in verify.active_waivers(st), st.get("waivers"))
    residual(p, "b1", "blocker", "the research notes contradict the BRD on the owner (sdlc/01-research.md:3)", "1")
    left_only(p, [])
    record(G, "a BLOCKER is never accepted", open_d(p, "contradict the BRD") and not accepted(p, "contradict the BRD"),
           inbox.read(p))
    fy = next(i for i in kinds(p, "fyi") if "survey sample size" in i.get("what", ""))
    ctx = E.prompt(p, "DECIDE %s\n%s revoke" % (E.fresh(), fy["id"]))
    auto.advance(p)
    record(G, "D-n revoke ends the acceptance and files the residual as an open item",
           " recorded (ledger seq" in ctx and "check-contract-1.F9" not in verify.active_waivers(cur(p)) and
           open_d(p, "survey sample size"), (ctx[-300:], inbox.read(p)))
    # real users' data: after the release the fixture's BRD does not rule out personal data, so the product holds it
    # (every phase after the release is a mandatory gate, so a residual there is never accepted anyway); before the
    # release, the operator's real-data=yes says so
    from gate import appetite, policy
    rr, rrid, _ = appetite_product("ar", "low", "12")
    record(G, "a released product whose phase 0 does not rule out personal data holds real users' data",
           appetite.holds_real_data(rr, cur(rr), policy.current(rr)) and
           not appetite.holds_real_data(p, cur(p), policy.current(p)), "")
    a, aid, _ = appetite_product("al", "low", extra=" real-data=yes")
    residual(a, "r2", "major", "the research notes do not list the owners of follow-ups (src/app.js:1)", "1",
             evidence=("src/app.js:1",))
    left_only(a, [])
    record(G, "under low, a residual that touches real users' data (real-data=yes, evidence in src/) is not accepted",
           open_d(a, "owners of follow-ups") and not accepted(a, "owners of follow-ups"), inbox.read(a))
    mm, mmid, _ = appetite_product("am", "medium", extra=" real-data=yes")
    residual(mm, "r3", "major", "the research notes do not list the owners of follow-ups (src/app.js:1)", "1",
             evidence=("src/app.js:1",))
    residual(mm, "r4", "major", "the session token is not rotated after a password change (src/app.js:2)", "1",
             evidence=("src/app.js:2",))
    left_only(mm, [])
    record(G, "under medium, a non-security residual on real users' data is accepted",
           accepted(mm, "owners of follow-ups") and not open_d(mm, "owners of follow-ups"), (journal(mm), inbox.read(mm)))
    record(G, "... and a security residual on real data is not (the gate classes it from its words)",
           open_d(mm, "session token") and not accepted(mm, "session token"), inbox.read(mm))
    s, sid, _ = appetite_product("as", "low", "10c")
    residual(s, "r5", "major", "the password reset link does not expire (sdlc/01-research.md:3)", "10c")
    left_only(s, [])
    record(G, "under low before release, a security residual off real data is accepted",
           accepted(s, "password reset link"), (journal(s), inbox.read(s)))
    stub_line(s, sid, "APPROVE 10c", {"phase": "10c", "source_commit": head(s)})
    ctx = E.prompt(s, "APPROVE 11 %s" % E.fresh())
    record(G, "APPROVE 11 before REVIEW 11 has shown the accepted security residuals is refused, naming them",
           "NOT recorded" in ctx and "password reset link" in ctx and "REVIEW 11" in ctx, ctx[-500:])
    rv = E.prompt(s, "REVIEW 11")
    record(G, "REVIEW 11 lists the accepted security residuals", "password reset link" in rv, rv[-800:])
    ctx = E.prompt(s, "APPROVE 11 %s" % E.fresh())
    record(G, "... after which APPROVE 11 is no longer refused for them",
           "password reset link" not in ctx.split("NOT recorded")[-1][:300] or " recorded (ledger seq" in ctx, ctx[-500:])
    f, fid, _ = appetite_product("af", "medium")
    E.write(f, ".sdlc-proposals/config/policies.yaml", "fix_all: on\nrisk_appetite:\n  level: medium\n")
    ctx = E.prompt(f, "ADOPT %s" % E.fresh())
    residual(f, "r6", "major", "the research notes do not name the survey sample size (sdlc/01-research.md:3)", "1")
    left_only(f, ["r6.yaml"])
    errs = inbox.proposal_errors(f)
    record(G, "a MAJOR under fix-all is never accepted (ADOPT set fix-all and medium): filing already refuses its "
              "waiver option", " recorded (ledger seq" in ctx and "never offered for waiver" in str(errs) and
           not accepted(f, "survey sample size"), (ctx[-300:], errs))
    n, nid, _ = appetite_product("an", "none")
    residual(n, "r7", "major", "the research notes do not name the survey sample size (sdlc/01-research.md:3)", "1")
    left_only(n, [])
    record(G, "under none, nothing is accepted (today's behaviour)", open_d(n, "survey sample size") and
           not accepted(n, "survey sample size"), inbox.read(n))


def stop_hook(p, active=False):
    return E.hook("stop", {"hook_event_name": "Stop", "session_id": "g2", "cwd": p, "stop_hook_active": active})


def stops_log(p):
    path = os.path.join(p, SD, "metrics", "stops.jsonl")
    return [json.loads(ln) for ln in open(path)] if os.path.exists(path) else []


def wait_fresh(p, label):
    for _ in range(120):
        rv = E.prompt(p, "REVIEW %s" % label)
        if "validators for phase %s: PASS" % label in rv or "validators for phase %s: FAIL" % label in rv:
            return rv
        time.sleep(0.5)
    return rv


def test_batch():
    G = "batch"
    p, pid = product_at("bt", "1")
    E.write(p, "sdlc/01-research.md", "# Research\n\n### RD-001 — Storage\n\n- **Status:** DECIDED\n")
    E.commit(p, "research a check fails on")
    item(p, "q1", what="the BRD does not say whether archived tasks count (sdlc/00-brd.md:3)")
    item(p, "q2", key="narrower", what="the BRD does not say who owns an export (sdlc/00-brd.md:3)")
    E.stop(p)
    rv = wait_fresh(p, "1")
    left_only(p, [])
    rc, out, _err = stop_hook(p)
    reason = str(out.get("reason") or "")
    record(G, "with open items that block nothing and a failing validator, the stop is blocked, naming it",
           "FAIL" in rv and out.get("decision") == "block" and "check-" in reason and "phase 1" in reason,
           (rv[-300:], out))
    rc, out2, _err = stop_hook(p, active=True)
    record(G, "the second stop in the turn is allowed and logged",
           out2.get("decision") != "block" and any(r.get("decision") == "allow" and r.get("second") for r in
                                                   stops_log(p)), (out2, stops_log(p)))
    msg = str(out2.get("systemMessage") or "")
    ids = [i["id"] for i in inbox.read(p)]
    record(G, "the stop shows the operator the DECIDE message: one `D-n <recommended key>` line per open item",
           "DECIDE <code>" in msg and all(("%s %s" % (i["id"], i["recommendation"])) in msg for i in inbox.read(p))
           and len(ids) == 2, (msg, ids))
    q, qid = product_at("bp", "1")
    E.write(q, "sdlc/01-research.md", "# Research\n\n### RD-001 — Storage\n\n- **Status:** DECIDED\n")
    E.commit(q, "research a check fails on")
    item(q, "b1", what="the research cannot settle storage without the operator (sdlc/01-research.md:3)",
         blocks="phase 1")
    E.stop(q)
    rv = wait_fresh(q, "1")
    left_only(q, [])
    rc, out, _err = stop_hook(q)
    record(G, "when an open item blocks the phase, every remaining path depends on the operator: the stop is allowed "
              "and shows the DECIDE message", "FAIL" in rv and out.get("decision") != "block" and
           "D-1 narrow" in str(out.get("systemMessage") or ""), (rv[-300:], out))
    n, nid = product_at("bn", "1")
    rc, out, _err = stop_hook(n)
    record(G, "with no fresh result yet (the gate starts the validators) and nothing open, the stop is allowed and "
              "says nothing", rc == 0 and not out, out)
    r, rid = product_at("bd", "1")
    for i in range(61):
        item(r, "x%02d" % i, what="question %d about the BRD (sdlc/00-brd.md:3)" % i)
    left_only(r, [])
    its = sorted(inbox.read(r), key=lambda i: i["n"])
    ctx = E.prompt(r, "DECIDE %s\n" % E.fresh() + "\n".join("%s narrow" % i["id"] for i in its))
    record(G, "a DECIDE with 61 lines is refused (at most 60)", "NOT recorded" in ctx and "60" in ctx, ctx[-300:])
    n0 = len(E.ledger(r))
    ctx = E.prompt(r, "DECIDE %s\n" % E.fresh() + "\n".join("%s narrow" % i["id"] for i in its[:45]))
    _b, pl = E.payload(r, n0 + 1) if len(E.ledger(r)) > n0 else ({}, {})
    record(G, "a DECIDE with 45 lines records all 45", " recorded (ledger seq" in ctx and len(pl.get("answers") or [])
           == 45, ctx[-300:])


HOLD_DOCS = {
    "sdlc/05-lld.md": "# LLD\n\n## Notes\n\nThe store is one file.\n\n## L-1 Store\n\nTasks are kept in one JSON file.\n",
    "sdlc/06-ux.md": "# UX\n\n## U-1 List screen\n\nThe list shows what L-1 stores.\n",
    "sdlc/06b-provisioning.md": "# Provisioning\n\n## Notes\n\nNothing is hosted.\n\n## V-1 Owner account\n\n"
                                "The owner signs in with a local account.\n",
    "sdlc/07-tasks.md": "# Tasks\n\n## T-1 Store tasks\n\nImplements L-1.\n",
    "sdlc/08-testing.md": "# Testing\n\n## TS-1 Owner sign-in\n\nTests V-1 and T-1.\n",
    "sdlc/09-security-report.md": "# Security\n\nNo finding.\n",
    "src/app.js": "module.exports = 1;\n",
}


def hold_product(name, at):
    p = E.repo(name, docs=("00-brd.md", "01-research.md"))
    for rel, text in HOLD_DOCS.items():
        if not rel.startswith("src/"):
            E.write(p, rel, text)
    E.commit(p, "phase documents")
    E.init(p, name + "fx")  # a greenfield product: its code comes after INIT
    E.write(p, "src/app.js", HOLD_DOCS["src/app.js"])
    E.commit(p, "code")
    approve_until(p, name + "fx", at)
    return p, name + "fx"


def statuses(p, labels):
    return {lab: phase_status(p, lab) for lab in labels}


def holds(p):
    return [str(j.get("action")) for j in journal(p) if str(j.get("action")).split(" ")[0] in
            ("RESTORE", "SUSPECT", "RESET")]


def edit(p, rel, old, new):
    E.write(p, rel, open(os.path.join(p, rel)).read().replace(old, new))
    E.commit(p, "edit %s" % rel)


def test_reopen():
    G = "reopen"
    from gate import hold, validation
    p, pid = hold_product("rh", "10a")
    n0 = len(E.ledger(p))
    pv = E.prompt(p, "REOPEN 6b")
    record(G, "REOPEN 6b without a code is a free preview naming the phases it would hold (7, 8, 9)",
           all("phase %s" % x in pv for x in ("7", "8", "9")) and "REOPEN 6b <reason> <code>" in pv and
           len(E.ledger(p)) == n0 and cur(p)["current_phase"] == "10a", pv[-700:])
    record(G, "... with each phase's closure and whether it can be affected", "APPROVED" in pv and
           ("can be affected" in pv or "keeps its closure" in pv), pv[-700:])
    E.reopen_preview = False
    try:
        q, qid = hold_product("rq", "10a")
        ctx = E.prompt(q, "REOPEN 6b the owner account changes %s" % E.fresh())
        record(G, "a coded REOPEN without a preview of that phase is refused (the code is spent: the burn rule)",
               "NOT recorded" in ctx and "REOPEN 6b" in ctx and "preview" in ctx and cur(q)["current_phase"] == "10a",
               ctx[-400:])
    finally:
        E.reopen_preview = True
    ctx = E.prompt(p, "REOPEN 6b the notes change %s" % E.fresh())
    record(G, "after the preview, REOPEN 6b is recorded; 7, 8 and 9 are held, not reset; 6b is current",
           " recorded (ledger seq" in ctx and statuses(p, ("7", "8", "9")) == {"7": "HELD", "8": "HELD", "9": "HELD"}
           and cur(p)["current_phase"] == "6b", (ctx[-300:], statuses(p, ("6b", "7", "8", "9"))))
    record(G, "... and its reply repeats the price", "7" in ctx and "HELD" in ctx.upper(), ctx[-500:])
    edit(p, "sdlc/06b-provisioning.md", "Nothing is hosted.", "Nothing is hosted. The app runs on one laptop.")
    stub_line(p, pid, "APPROVE 6b", {"phase": "6b", "source_commit": head(p)})
    auto.advance(p)
    record(G, "a change that alters no ID: 7, 8 and 9 are restored with RESTORE entries; 10a is current again",
           holds(p) == ["RESTORE 7", "RESTORE 8", "RESTORE 9"] and cur(p)["current_phase"] == "10a" and
           statuses(p, ("7", "8", "9")) == {"7": "APPROVED", "8": "APPROVED", "9": "APPROVED"},
           (holds(p), statuses(p, ("7", "8", "9", "10a"))))
    stub_line(p, pid, "WAIVE x.F1", {"ids": ["x.F1"], "expiry": days(10), "reason": "r", "source_commit": head(p)})
    last = E.payload(p, len(E.ledger(p)))[1]
    record(G, "the RESTORE entries are countersigned by the next line",
           [a for a in (last.get("countersigned") or {}).get("actions") or [] if a.startswith("RESTORE")] ==
           ["RESTORE 7", "RESTORE 8", "RESTORE 9"], last.get("countersigned"))
    from gate import auto as gauto
    ents = [json.loads(ln["body"]) for ln in E.ledger(p)]
    signed, _probs = gauto.load_signed(p, ents)
    again = state.replay(pid, ents, [], signed)
    record(G, "replay from the ledger and the signed journals gives the same phase states",
           [(x["label"], x["status"]) for x in again["phases"]] == [(x["label"], x["status"]) for x in cur(p)["phases"]],
           "")
    # an ID that phase 8 references changes
    r, rid = hold_product("ri", "10a")
    E.prompt(r, "REOPEN 6b the owner account changes %s" % E.fresh())
    edit(r, "sdlc/06b-provisioning.md", "with a local account", "with a passkey")
    stub_line(r, rid, "APPROVE 6b", {"phase": "6b", "source_commit": head(r)})
    auto.advance(r)
    record(G, "an ID phase 8 references changed: 7 (unaffected) is restored, 8 is SUSPECT",
           holds(r)[:2] == ["RESTORE 7", "SUSPECT 8"] and phase_status(r, "8") == "SUSPECT", holds(r))
    st = cur(r)
    record(G, "phase 9, held while anything changed, is never restored without its security validators",
           hold.classify(r, st, "9")[0] == "suspect", hold.classify(r, st, "9"))
    orig = validation.read
    try:
        validation.read = lambda root, label, st0: ("fresh", {"verdict": "pass", "results": []}, "")
        verdict = hold.decide_suspect(r, cur(r), "8")
    finally:
        validation.read = orig
    record(G, "a SUSPECT phase whose validators pass on the new commit is restored", verdict == "RESTORE", verdict)
    E.stop(r)
    wait_fresh(r, "8")
    auto.advance(r)
    record(G, "... and one whose validators fail returns to draft (RESET)", "RESET 8" in holds(r) and
           phase_status(r, "8") == "draft" and phase_status(r, "9") == "HELD", (holds(r), statuses(r, ("8", "9"))))
    # a reopen commit that touches src/
    c, cid = hold_product("rc", "10a")
    E.prompt(c, "REOPEN 6b the notes change %s" % E.fresh())
    edit(c, "src/app.js", "1;", "2;")
    stub_line(c, cid, "APPROVE 6b", {"phase": "6b", "source_commit": head(c)})
    st = cur(c)
    record(G, "a reopen commit touching src/ makes every held phase from 7 on directly affected",
           all(hold.classify(c, st, x)[0] == "suspect" for x in ("7", "8", "9")), [hold.classify(c, st, x)
                                                                               for x in ("7", "8", "9")])
    # a mandatory gate directly affected
    m, mid = hold_product("rm", "7")
    E.prompt(m, "REOPEN 5 the store changes %s" % E.fresh())
    edit(m, "sdlc/05-lld.md", "one JSON file", "one SQLite file")
    stub_line(m, mid, "APPROVE 5", {"phase": "5", "source_commit": head(m)})
    auto.advance(m)
    record(G, "REOPEN 5: phase 6, a mandatory gate whose ID reference changed, returns to draft and needs APPROVE",
           holds(m)[:1] == ["RESET 6"] and phase_status(m, "6") == "draft" and phase_status(m, "6b") == "HELD",
           (holds(m), statuses(m, ("5", "6", "6b"))))


def container_removals_without_volumes():
    """Every `<engine> rm` of a container in the repository's gate that does not pass --volumes: [file:line]. An image
    that declares a VOLUME gets an anonymous volume at `create`; `rm -f` without --volumes leaves it behind (the
    0.10 engine run found one per build from the package-list probe, the same fault 0.8.1 fixed for postgres)."""
    import re as _re
    out = []
    for dirpath, _dirs, files in os.walk(os.path.join(REPO, "gate")):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            for i, ln in enumerate(open(path), 1):
                if _re.search(r'\[\s*\w+\s*,\s*"rm"\s*,|\(\s*\[\s*"rm"\s*,', ln) and "--volumes" not in ln:
                    out.append("%s:%d" % (os.path.relpath(path, REPO), i))
    return out


def test_pins():
    G = "pins"
    bad = container_removals_without_volumes()
    record(G, "every container the gate removes is removed with its anonymous volumes (rm -f --volumes)", not bad, bad)
    import hashlib
    import io
    import re as _re
    import tarfile
    from gate import confined, pins
    dg = "sha256:" + "cd" * 32
    ok = "FROM alpine:3.20@%s\nRUN apk add --no-cache busybox curl\n" % dg
    record(G, "under a FROM pinned by digest, apk add without versions passes the confined check",
           confined.dockerfile_problems(ok) == [], confined.dockerfile_problems(ok))
    deb = ("FROM debian:bookworm-slim@%s\nRUN apt-get update && apt-get install -y --no-install-recommends "
           "ca-certificates\n" % dg)
    record(G, "... and so does apt-get install", confined.dockerfile_problems(deb) == [], confined.dockerfile_problems(deb))
    multi = "FROM alpine:3.20@%s AS base\nFROM base\nRUN apk add --no-cache tini\n" % dg
    record(G, "a stage built FROM an earlier digest-pinned stage follows the same image",
           confined.dockerfile_problems(multi) == [], confined.dockerfile_problems(multi))
    bad = confined.dockerfile_problems("FROM node:22-alpine\nRUN apk add --no-cache busybox\n")
    record(G, "the same install under a FROM without a digest still needs exact versions",
           any("not pinned to an exact version" in x for x in bad), bad)
    up = confined.dockerfile_problems("FROM alpine:3.20@%s\nRUN apk upgrade --no-cache\n" % dg)
    rp = confined.dockerfile_problems("FROM alpine:3.20@%s\nRUN apk add --no-cache --repository "
                                      "https://dl-cdn.alpinelinux.org/alpine/edge/main busybox\n" % dg)
    src = confined.dockerfile_problems("FROM debian:bookworm-slim@%s\nRUN echo 'deb http://x sid main' >> "
                                       "/etc/apt/sources.list && apt-get install -y curl\n" % dg)
    record(G, "apk upgrade, --repository and another package source are still refused",
           any("upgrade" in x for x in up) and any("repository" in x for x in rp) and
           any("source" in x for x in src), (up, rp, src))
    # preflight-pins and the registry double
    reg = os.path.join(E.base, "registry")
    os.makedirs(reg, exist_ok=True)
    os.environ["MOADIX_FIXTURE_REGISTRY"] = reg
    idx = os.path.join(E.base, "index0100")
    os.makedirs(idx, exist_ok=True)
    os.environ["MOADIX_FIXTURE_INDEX"] = idx

    def apkindex(pkgs):
        text = "".join("C:Q1x=\nP:%s\nV:%s\nA:aarch64\n\n" % (n, v) for n, v in pkgs).encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("APKINDEX")
            ti.size = len(text)
            tf.addfile(ti, io.BytesIO(text))
        return buf.getvalue()

    def product(name, df):
        q = E.repo(name, docs=())
        with open(os.path.join(q, ".git", "info", "exclude"), "a") as f:
            f.write(".sdlc/\n")
        E.write(q, "Dockerfile", df)
        E.commit(q, "dockerfile")
        return q
    q = product("pg", ok)
    probs, _notes = pins.preflight(q)
    record(G, "preflight-pins fails a FROM digest the registry no longer has",
           any("cd" * 8 in x and "registry" in x for x in probs), probs)
    open(os.path.join(reg, "cd" * 32), "w").close()
    probs, _notes = pins.preflight(q)
    record(G, "... and passes it once the registry has the digest", probs == [], probs)
    # MF-101: a cached index without the revision is fetched again before the pin is reported
    url = pins.index_urls("alpine", "v3.20")[0]
    for u in pins.index_urls("alpine", "v3.20"):
        with open(os.path.join(idx, _re.sub(r"[^A-Za-z0-9.-]", "_", u)), "wb") as f:
            f.write(apkindex([("busybox", "1.37.0-r35")] if u == url else []))
    os.environ["MOADIX_FIXTURE_INDEX_CACHE"] = "1"  # the fixture honours the on-disk cache for this test
    try:
        for u in pins.index_urls("alpine", "v3.20"):
            with open(pins.cache_file(u), "w") as f:
                json.dump({"at": time.time() - 60, "url": u, "index": {"busybox": ["1.37.0-r32"]} if u == url else {}}, f)
        r = product("pr", "FROM alpine:3.20@%s\nRUN apk add --no-cache busybox=1.37.0-r35\n" % dg)
        probs, notes = pins.preflight(r)
        record(G, "a pin missing from the cached index is checked against a fresh fetch, and passes",
               probs == [] and any("fetched" in n for n in notes), (probs, notes))
        bad = product("ps", "FROM alpine:3.20@%s\nRUN apk add --no-cache busybox=1.37.0-r30\n" % dg)
        probs, _n = pins.preflight(bad)
        record(G, "a pin the fresh index lacks fails, and the line names the index's fetch time",
               len(probs) == 1 and _re.search(r"index fetched \d\d:\d\dZ", probs[0]) is not None, probs)
    finally:
        os.environ.pop("MOADIX_FIXTURE_INDEX_CACHE", None)
    record(G, "the index cache lasts at most an hour", pins.INDEX_TTL_S <= 3600, pins.INDEX_TTL_S)
    log = "ERROR: unable to select packages:\n  busybox-1.37.0-r30:\n    breaks: world[busybox=1.37.0-r30]\n"
    text = pins.after_build_failure(bad, log)
    record(G, "a build that fails with `unable to select packages` fetches the index again and says what it has",
           text is not None and "fetched again" in text and "1.37.0-r35" in text, text)
    record(G, "... and a build that failed for another reason does not", pins.after_build_failure(bad, "exit 1") is None)
    inst = "C:Q1a=\nP:busybox\nV:1.37.0-r35\nA:aarch64\n\nC:Q1b=\nP:musl\nV:1.2.5-r10\n\n"
    status = "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u10\n\n"
    record(G, "the image's package list is read from its package database (apk and dpkg)",
           pins.parse_installed(inst, "apk") == ["busybox 1.37.0-r35", "musl 1.2.5-r10"] and
           pins.parse_installed(status, "dpkg") == ["libc6 2.36-9+deb12u10"],
           (pins.parse_installed(inst, "apk"), pins.parse_installed(status, "dpkg")))
    src = open(os.path.join(E.home, "gate", "v1", "check_exec.py")).read()
    record(G, "every gate build writes its image's package list into the run's evidence",
           "image_packages" in src and "pins.image_packages(" in src, "")
    _ = hashlib


def test_prompts():
    G = "prompts"  # the repository's prompts (the fixture's installed home holds the gate only)
    from gate import contract
    hits = contract.prompt_lint(REPO)
    record(G, "prompt-lint passes on every MOADIX prompt in scope (commands, agents, reflect-queue, and the strings the "
              "briefs, the session text and the hook messages are built from)", hits == [], hits[:12])
    files = contract.prompt_files(REPO)
    record(G, "... and its scope holds the commands, the agents and the gate modules that write briefs and refusals",
           any(f.startswith("commands/") for f in files) and any(f.startswith("agents/") for f in files) and
           all(m in files for m in ("gate/verify.py", "gate/critic.py", "gate/session.py", "gate/pretool.py")), files)
    bad = contract.prompt_lint_text("x.md", "**Small fixes (0.9.8).** Take the argument as given (MF-72).\n"
                                    "Follow Amendment 5 section 4. You MUST stop.\n")
    record(G, "it fails a planted line with a release tag and a finding id, an Amendment reference and shouting",
           len(bad) >= 3 and any("0.9.8" in h for h in bad) and any("Amendment" in h for h in bad) and
           any("MUST" in h for h in bad), bad)
    ok = contract.prompt_lint_text("x.md", "Bind 127.0.0.1 or 0.0.0.0; the Target Platform Ruling is read from B19; "
                                   "write `### SEC-1 §2`; confidence 0.85.\n")
    record(G, "addresses, a document's section sign, a BRD field and a plain decimal are not flagged", ok == [], ok)
    with open(os.path.join(REPO, "commands", "coverage.md")) as f:
        record(G, "commands/coverage.md is what the generator writes from the coverage topics",
               f.read() == contract.coverage_doc(), "")
    rc = subprocess.run([sys.executable, "-I", os.path.join(REPO, "gate", "contract.py"), "prompt-lint", REPO],
                        capture_output=True, text=True)
    record(G, "`contract.py prompt-lint` runs from the command line and passes", rc.returncode == 0,
           (rc.returncode, rc.stdout[-400:], rc.stderr[-400:]))


GROUPS = (("format", test_format), ("metrics", test_metrics), ("weaken", test_weaken), ("lane", test_lane),
          ("redact", test_redact), ("caps", test_caps), ("converge", test_converge), ("route", test_route),
          ("waiver", test_waiver), ("clock", test_clock), ("appetite", test_appetite), ("batch", test_batch),
          ("reopen", test_reopen), ("pins", test_pins), ("prompts", test_prompts))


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
