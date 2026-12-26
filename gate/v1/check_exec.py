#!/usr/bin/env python3
"""check-exec -- the gates that execute or load product code, through the confined runner
(increment 7d; docs/confinement-design.md 3.7, approved with rulings).

    check_exec.py --gate <name> --phase <label>

  pytm (4, B)           tm/model.py runs; the gate reads pytm's JSON (elements, flows, findings)
  likec4 (3, B)         `likec4 validate` and `export json`; JSON configuration only; a model with
                        no elements fails (LikeC4 exports an empty model with exit 0 on a parse error)
  dependency-cruiser (3, 7, B)  .dependency-cruiser.json only; JSON report, 0 errors
  knip (7, B)           JSON report; every issue fails unless product-tools.yaml knip.allow lists it with
                        a reason
  eslint (7)            the product's ESLint and config (executed only inside the container); JSON
                        report, 0 errors
  tsc (7)               the product's TypeScript, --noEmit; every `error TS` line fails
  stryker (8, B)        the product's Stryker (JSON config only), mutation.json; the gate computes the
                        score (killed + timeout over killed + timeout + survived + no coverage) and
                        compares it with the size rule's threshold (TS10: M 70%, L 80%); the same
                        gate-started services as the tests gate (tests.services), so database-backed
                        code is scored (0.7.6, MF-51)
  tests (8, B)          the product's test command (product-tools.yaml tests.command) writing JUnit to
                        /out/junit.xml; service containers the gate starts (tests.services: postgres)
                        on an internal network; failures, errors, skipped tests and zero tests fail
  schemathesis (8, 10b) against the app on the live network; JUnit, 0 failures
  zap (9)               passive baseline against the app with the gate-owned rules file
                        (gate/exec/zap-rules.tsv); any High alert, and any alert of a rule set to FAIL, fails
  lhci (10a)            Lighthouse in the pinned Chromium; the gate reads the LHR and checks LCP, CLS
                        and TBT against product-tools.yaml budgets (defaults 2500 ms, 0.1, 200 ms)
  axe (6, 8, 10a)       the gate's own axe runner (gate/exec/axe-run.js) on live.paths, every designed
                        screen of design/screen-states.csv and (10a) every LV-INVENTORY.csv row that is
                        not n/a, each by its `url` column; any critical or serious violation fails.
                        0.7.6: axe-core is evaluated through the browser automation, so a strict
                        Content-Security-Policy stays in force (MF-49); product-tools.yaml `axe:` may
                        declare a sign-in (axe.signin.steps), the paths visited without it (axe.public)
                        and designed screens with no URL that are checked another way
                        (axe.checked_elsewhere: screen, state, how) (MF-50)

A gate applies unless its coverage topic is N/A in the phase's COVERAGE.md (the gap critic judges the
reason). Every run goes through gate/confined.py: Docker is required (UNKNOWN without it), images are
digest-pinned and must be cleared, the product's code runs as uid 65534 (nobody) with no network (the install
step reaches only the package registries through the allowlisting proxy; live gates use an internal
network with no egress), and everything the run created is removed afterwards.

Exit 0 pass or N/A, 1 fail, 2 unknown.
"""
import contextlib
import csv
import io
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import xml.etree.ElementTree as ET  # noqa: N817,S405 (parses the run's own reports; size-capped first)

GATE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(GATE))
sys.path.insert(0, os.path.join(GATE, "v1"))

from gate import confined, contract, state  # noqa: E402
import lhci_plan  # noqa: E402
import st_refusal  # noqa: E402
import testimages  # noqa: E402
import toolrun  # noqa: E402

LOCKS = os.path.join(GATE, "config", "locks")
EXEC = os.path.join(GATE, "exec")
PROXY_ENV = {"HTTPS_PROXY": "http://%s:3128" % confined.PROXY_ALIAS, "HTTP_PROXY": "http://%s:3128" % confined.PROXY_ALIAS,
             "https_proxy": "http://%s:3128" % confined.PROXY_ALIAS, "http_proxy": "http://%s:3128" % confined.PROXY_ALIAS,
             "npm_config_proxy": "http://%s:3128" % confined.PROXY_ALIAS,
             "npm_config_https_proxy": "http://%s:3128" % confined.PROXY_ALIAS,
             "npm_config_cache": "/tmp/npm"}  # noqa: S108 (inside the container: its tmpfs)
WORK = "cp -a /src/. /tmp/work/ && cd /tmp/work"  # noqa: S108 (inside the container: its tmpfs)
# 0.7.7 (the 0.7.6 engine run, MF-53): node_modules is a real folder of the work copy whose entries link to the
# installed packages in /deps (read-only). It used to be one link to /deps/product/node_modules, so a tool that
# writes beside the packages failed: Vite bundles a configuration into <nearest node_modules>/.vite-temp, and
# Vitest under Stryker died with "ENOENT: mkdir '/tmp/work/node_modules/.vite-temp'" (reproduced on the real
# engine, and fixed this way there: 30 of 30 mutants killed). With a real folder Stryker also links it into its
# sandbox, so the sandbox resolves the packages itself.
LINK_PRODUCT = (" && mkdir node_modules && { for e in /deps/product/node_modules/* /deps/product/node_modules/.[!.]*; "
                "do [ -e \"$e\" ] && ln -s \"$e\" node_modules/; done; true; }")


# ------------------------------------------------------------------ parsers (raw output -> verdict)
def parse_eslint(text):
    fails, notes = [], []
    data = json.loads(text)
    errors = 0
    for f in data:
        errors += int(f.get("errorCount") or 0) + int(f.get("fatalErrorCount") or 0)
        for m in f.get("messages") or []:
            fp = re.sub(r"^/tmp/work/|^/work/", "", str(f.get("filePath") or "?"))
            line = "%s:%s %s: %s" % (fp, m.get("line"), m.get("ruleId"), str(m.get("message"))[:160])
            (fails if m.get("severity") == 2 or m.get("fatal") else notes).append("eslint " + line)
    notes.append("eslint: %d file(s), %d error(s)" % (len(data), errors))
    return fails, notes, {"errors": errors, "files": len(data)}


TSC = re.compile(r"^(?P<file>[^\s(][^(]*)\((?P<line>\d+),(?P<col>\d+)\): error (?P<code>TS\d+): (?P<msg>.*)$", re.M)


def parse_tsc(text, rc):
    errs = ["tsc %s:%s %s %s" % (m.group("file"), m.group("line"), m.group("code"), m.group("msg")[:160])
            for m in TSC.finditer(text or "")]
    if rc not in (0, None) and not errs:
        errs.append("tsc exited %s without a parseable error line: %s" % (rc, (text or "").strip()[-300:]))
    return errs, ["tsc: %d error(s)" % len(errs)], {"errors": len(errs)}


KNIP_KINDS = ("files", "dependencies", "devDependencies", "optionalPeerDependencies", "unlisted", "binaries",
              "unresolved", "exports", "types", "enumMembers", "duplicates", "namespaceMembers",
              # 0.11 (knip 6.55): kinds the JSON reporter added since 6.44
              "subpaths", "nsExports", "nsTypes", "catalog", "catalogReferences", "cycles")
KNIP_ROW_KEYS = ("file", "owners")  # every other list in a row is an issue kind, known or not


def _knip_name(item):
    if isinstance(item, dict):
        return item.get("name")
    if isinstance(item, list):  # duplicates and cycles: a group of symbols or files
        return " -> ".join(str(x.get("name") if isinstance(x, dict) else x) for x in item)
    return str(item)


def parse_knip(text, allow=()):
    data = json.loads(text)
    fails, notes, n = [], [], 0
    ok = {(a.get("file"), a.get("kind"), a.get("name")) for a in allow if len(str(a.get("reason") or "").split()) >= 4}
    for issue in data.get("issues") or []:
        f = issue.get("file")
        # 0.11: a kind knip adds later is counted too, not skipped because the gate does not name it yet
        kinds = list(KNIP_KINDS) + sorted(k for k, v in issue.items()
                                          if k not in KNIP_KINDS and k not in KNIP_ROW_KEYS and isinstance(v, list))
        for kind in kinds:
            for item in issue.get(kind) or []:
                name = _knip_name(item)
                n += 1
                if (f, kind, name) in ok:
                    notes.append("knip %s %s %s: allowed (product-tools.yaml knip.allow, with a reason)" % (f, kind, name))
                else:
                    fails.append("knip %s: unused or unlisted %s %s" % (f, kind, name))
    notes.append("knip: %d issue(s)" % n)
    return fails, notes, {"issues": n}


def parse_depcruise(text):
    data = json.loads(text)
    s = data.get("summary") or {}
    fails = ["dependency-cruiser %s: %s -> %s (%s)" % (v.get("rule", {}).get("severity"), v.get("from"), v.get("to"),
                                                     v.get("rule", {}).get("name"))
             for v in s.get("violations") or [] if (v.get("rule") or {}).get("severity") == "error"]
    if int(s.get("error") or 0) and not fails:
        fails.append("dependency-cruiser reports %s error(s)" % s.get("error"))
    return fails, ["dependency-cruiser: %s module(s), %s error(s), %s warning(s)" % (
        s.get("totalCruised", len(data.get("modules") or [])), s.get("error", 0), s.get("warn", 0))], {
        "errors": int(s.get("error") or 0), "modules": len(data.get("modules") or [])}


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def parse_likec4(validate_log, validate_rc, export_text):
    fails = []
    log = ANSI.sub("", validate_log or "")
    if validate_rc not in (0, "0") or re.search(r"\bInvalid\b|\bERROR\b", log):
        errs = [ln.strip() for ln in log.splitlines() if "Line " in ln or "ERROR" in ln][:6]
        fails.append("likec4 validate failed (exit %s): %s" % (validate_rc, " | ".join(errs) or log.strip()[-300:]))
    try:
        model = json.loads(export_text or "")
    except ValueError:
        return fails + ["likec4 export did not produce JSON"], [], {}
    n = len(model.get("elements") or {})
    if n == 0:
        fails.append("likec4 exported a model with no elements (an unparsable model exports empty with exit 0)")
    return fails, ["likec4: %d element(s), %d relation(s)" % (n, len(model.get("relations") or {}))], {
        "elements": n, "relations": len(model.get("relations") or {})}


def parse_pytm(text, rc):
    if rc not in (0, None):
        return ["pytm: tm/model.py exited %s (the model must run)" % rc], [], {}
    data = json.loads(text)
    els, flows = data.get("elements") or [], data.get("flows") or []
    fails = []
    if not els or not flows:
        fails.append("pytm model has %d element(s) and %d data flow(s); a threat model needs both" % (len(els), len(flows)))
    return fails, ["pytm: %d element(s), %d flow(s), %d finding(s)" % (len(els), len(flows), len(data.get("findings") or []))], {
        "elements": len(els), "flows": len(flows), "findings": len(data.get("findings") or [])}


def mutation_score(data):
    counts = {}
    for f in (data.get("files") or {}).values():
        for m in f.get("mutants") or []:
            counts[m.get("status")] = counts.get(m.get("status"), 0) + 1
    detected = counts.get("Killed", 0) + counts.get("Timeout", 0)
    valid = detected + counts.get("Survived", 0) + counts.get("NoCoverage", 0)
    return (100.0 * detected / valid if valid else None), counts


def parse_mutation(text, threshold):
    data = json.loads(text)
    score, counts = mutation_score(data)
    if score is None:
        return ["stryker: no mutant was tested"], [], {"counts": counts}
    fails = []
    if threshold and score + 1e-9 < threshold:
        fails.append("stryker mutation score %.1f%% is below the threshold %d%% (TS10)" % (score, threshold))
    return fails, ["stryker: score %.1f%% (%s)" % (score, ", ".join("%s %d" % kv for kv in sorted(counts.items())))], {
        "score": round(score, 2), "counts": counts, "threshold": threshold}


def junit_counts(text):
    root = ET.fromstring(text)  # noqa: S314 (the run's own report, size-capped by confined.check_output)
    cases = list(root.iter("testcase"))
    failed, skipped = [], []
    for c in cases:
        if c.find("failure") is not None or c.find("error") is not None or c.get("failure"):
            failed.append(c.get("name") or "?")
        elif c.find("skipped") is not None:
            skipped.append(c.get("name") or "?")
    comments = {}
    for m in re.finditer(r"<!--\s*(tests|pass|fail|skipped|todo|cancelled)\s+(\d+)\s*-->", text):
        comments[m.group(1)] = int(m.group(2))
    skipped_n = max(len(skipped), comments.get("skipped", 0) + comments.get("todo", 0))
    return {"tests": len(cases), "failed": failed, "skipped": skipped_n, "cancelled": comments.get("cancelled", 0)}


def parse_junit(text, what="tests"):
    c = junit_counts(text)
    fails = []
    if c["tests"] == 0:
        fails.append("%s: the report holds no test case (zero tests is not a pass)" % what)
    for n in c["failed"][:20]:
        fails.append("%s: failed: %s" % (what, n))
    if c["skipped"]:
        fails.append("%s: %d skipped test(s); a skipped test needs a waiver (TS13)" % (what, c["skipped"]))
    if c["cancelled"]:
        fails.append("%s: %d cancelled test(s)" % (what, c["cancelled"]))
    return fails, ["%s: %d case(s), %d failed, %d skipped" % (what, c["tests"], len(c["failed"]), c["skipped"])], c


ZAP_RULES = os.path.join(EXEC, "zap-rules.tsv")
ZAP_ACTIONS = ("IGNORE", "INFO", "WARN", "FAIL")


def load_zap_rules(path=ZAP_RULES):
    """The gate-owned ZAP rules file (zap-baseline.py -c format: <plugin id> TAB <action> TAB (<name>)).
    Returns {plugin id: action}; a malformed file raises ValueError (the gate is UNKNOWN, never a pass)."""
    rules = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) < 2 or not cols[0].isdigit() or cols[1] not in ZAP_ACTIONS:
                raise ValueError("zap-rules.tsv line %d is not <id> TAB IGNORE|INFO|WARN|FAIL TAB (name)" % n)
            if cols[0] in rules:
                raise ValueError("zap-rules.tsv line %d repeats rule %s" % (n, cols[0]))
            rules[cols[0]] = cols[1]
    return rules


def parse_zap(text, rules=None):
    """High (riskcode 3) always fails, whatever the rules say; a rule the gate's rules file sets to FAIL fails at
    any risk; IGNORE and the rest are reported."""
    data = json.loads(text)
    rules = rules or {}
    fails, notes, n, ignored = [], [], 0, 0
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            n += 1
            risk = int(a.get("riskcode") or 0)
            pid = str(a.get("pluginid") or "")
            act = rules.get(pid, "WARN")
            line = "zap [%s] %s %s (%s instance(s))" % (a.get("riskdesc"), pid, a.get("name") or a.get("alert"),
                                                       a.get("count") or len(a.get("instances") or []))
            if risk >= 3 or act == "FAIL":
                fails.append(line + ("" if risk >= 3 else " (FAIL in the gate's rules)"))
            elif act == "IGNORE":
                ignored += 1
            else:
                notes.append(line)
    notes.append("zap: %d alert(s), %d ignored by the gate's rules; High and rules set to FAIL fail" % (n, ignored))
    return fails, notes, {"alerts": n, "ignored": ignored}


def parse_lhr(text, budgets=None):
    data = json.loads(text)
    b = {"lcp_ms": 2500, "cls": 0.1, "tbt_ms": 200}
    b.update({k: float(v) for k, v in (budgets or {}).items() if k in b})
    a = data.get("audits") or {}
    got = {"lcp_ms": (a.get("largest-contentful-paint") or {}).get("numericValue"),
           "cls": (a.get("cumulative-layout-shift") or {}).get("numericValue"),
           "tbt_ms": (a.get("total-blocking-time") or {}).get("numericValue")}
    fails = []
    for k, v in got.items():
        if v is None:
            fails.append("lighthouse: no %s in the report" % k)
        elif float(v) > b[k]:
            fails.append("lighthouse: %s %.3g is above the budget %.3g (U16/H6)" % (k, float(v), b[k]))
    return fails, ["lighthouse %s: %s" % (data.get("lighthouseVersion"), ", ".join("%s %.3g" % (k, float(v)) for k, v in got.items()
                                                                                    if v is not None))], {"metrics": got, "budgets": b,
                                                                                               "url": data.get("finalDisplayedUrl") or data.get("finalUrl"),
                                                                                               "scores": lhci_plan.scores(data)}


def lh_thresholds(root):
    """quality-thresholds.yaml's `lighthouse` mapping (the gate's config, or the product's adopted one)."""
    import hlib
    p = hlib.config_path(root, "quality-thresholds.yaml")
    try:
        return ((hlib.load_yaml(p) or {}).get("lighthouse") or {}) if os.path.exists(p) else {}
    except Exception as e:  # noqa: BLE001 -- a threshold file that does not parse is the run's failure
        raise ValueError("quality-thresholds.yaml does not parse (%s)" % e) from None


def _page_of(url):
    """The app-relative page (path and query) of a URL, or None."""
    m = re.match(r"^[a-z]+://[^/?#]+(/[^#]*)?", str(url or ""))
    return (m.group(1) or "/") if m else None


def parse_lhrs(texts, pages, budgets=None):
    """0.9.15 (GF-3): the verdict over one LHR per declared page. A report whose final URL is another page than the one
    requested (the app redirected it, to its sign-in page say) is a failure that says so, never a score; a declared
    page with no report fails. With one page the messages are as before 0.9.15."""
    fails, notes, data = [], [], {"pages": []}
    left = list(pages)
    docs = []
    for t in texts:
        doc = json.loads(t)
        req = _page_of(doc.get("requestedUrl"))
        page = req if req in left else (left[0] if left and req is None else req)
        if page in left:
            left.remove(page)
        docs.append((page, doc))
    one = len(pages) == 1
    for page, doc in docs:
        final = _page_of(doc.get("finalDisplayedUrl") or doc.get("finalUrl"))
        if page is not None and final is not None and final.split("?")[0] != page.split("?")[0]:
            fails.append("lighthouse: %s redirected to %s, so Lighthouse measured %s, not the page asked for; the "
                         "result is not counted. Declare the pages users reach without a session in "
                         "product-tools.yaml lighthouse.urls (ADOPT)" % (page, final, final))
            data["pages"].append({"page": page, "redirected_to": final})
            continue
        f, n, dd = parse_lhr(json.dumps(doc), budgets)
        if not one:
            f = [x.replace("lighthouse:", "lighthouse page %s:" % page, 1) for x in f]
            n = [x.replace(":", " page %s:" % page, 1) for x in n]
        fails += f
        notes += n
        data["pages"].append(dict(dd, page=page))
        for k in ("metrics", "budgets", "url"):
            data.setdefault(k, dd.get(k))
    for page in left:
        fails.append("lighthouse: no report for %s (product-tools.yaml lighthouse.urls)" % page)
    return fails, notes, data


def _path_of(url):
    m = re.match(r"^[a-z]+://[^/]+(/[^?#]*)?", str(url or ""))
    return (m.group(1) or "/") if m else str(url or "")


def parse_axe(text):
    """0.7.6: the runner also reports its sign-in (signin: ok, error, page) and, per page, whether it was visited
    with the session, where it landed and its title. A failed sign-in fails; a page visited with the session that
    landed on the sign-in page fails (the session did not hold)."""
    data = json.loads(text)
    results = data.get("results") if "results" in data else [{"url": data.get("url"), "violations": data.get("violations")}]
    fails, notes = [], []
    si = data.get("signin")
    if isinstance(si, dict):
        if si.get("ok"):
            notes.append("axe: signed in through product-tools.yaml axe.signin (%s cookie(s) for the app)" % si.get("cookies"))
        else:
            fails.append("axe sign-in (product-tools.yaml axe.signin) failed: %s" % str(si.get("error") or "no reason")[:500])
    page = _path_of(si.get("page")) if isinstance(si, dict) and si.get("page") else None
    for r in results:
        if r.get("error"):
            fails.append("axe %s: the page could not be checked: %s" % (r.get("url"), r["error"]))
        elif r.get("session") and page and r.get("final") and _path_of(r["final"]) == page and \
                _path_of(r.get("url")) != page:
            fails.append("axe %s: visited with the session but landed on %s, the sign-in page: the session did not "
                         "hold, so the screen was not checked" % (r.get("url"), r["final"]))
        for v in r.get("violations") or []:
            line = "axe %s [%s] %s (%d node(s))" % (r.get("url"), v.get("impact"), v.get("id"), len(v.get("nodes") or []))
            (fails if v.get("impact") in ("critical", "serious") else notes).append(line)
    notes.append("axe: %d page(s), %d with the session" % (len(results), sum(1 for r in results if r.get("session"))))
    return fails, notes, {"pages": len(results), "signin": bool(isinstance(si, dict) and si.get("ok")),
                          "results": [{"path": r.get("path") or _path_of(r.get("url")), "session": bool(r.get("session")),
                                       "final": _path_of(r.get("final")) if r.get("final") else None,
                                       "title": str(r.get("title"))[:120] if r.get("title") is not None else None,
                                       "error": bool(r.get("error")), "violations": len(r.get("violations") or [])}
                                      for r in results]}


# ------------------------------------------------------------------ the gates
def _pt(root):
    return toolrun.product_tools(root) or {}


GATES = {
    "pytm": {"phases": {"4": "T3", "B": "BL11"}, "image": "python", "tier": "E-lint", "tool": ("py", "pytm"),
             "needs": ["tm/model.py"]},
    "likec4": {"phases": {"3": "H2", "B": "BL2"}, "image": "node", "tier": "E-lint", "tool": ("npm", "likec4"),
               "needs_glob": r"\.(c4|likec4)$", "refuse": r"(^|/)likec4\.config\.(js|mjs|cjs|ts|mts|cts)$"},
    "dependency-cruiser": {"phases": {"3": "H20", "7": "I6", "B": "BL3"}, "image": "node", "tier": "E-lint",
                           "tool": ("npm", "dependency-cruiser"), "needs": [".dependency-cruiser.json"],
                           "refuse": r"(^|/)\.dependency-cruiser\.(js|mjs|cjs|ts)$"},
    "knip": {"phases": {"7": "I7", "B": "BL4"}, "image": "node", "tier": "E-lint", "tool": ("npm", "knip"),
             "product": True, "needs": ["package.json"]},
    "eslint": {"phases": {"7": "I5"}, "image": "node", "tier": "E-lint", "product": True, "needs": ["package.json"]},
    "tsc": {"phases": {"7": "I4"}, "image": "node", "tier": "E-lint", "product": True, "needs": ["tsconfig.json"]},
    "stryker": {"phases": {"8": "TS10", "B": "BL8"}, "image": "node-full", "tier": "E-mutation", "product": True,
                "needs": ["stryker.config.json"], "refuse": r"(^|/)stryker\.(conf|config)\.(js|mjs|cjs|ts)$"},
    "tests": {"phases": {"8": "TS11", "B": "BL8", "HF": "HF4"}, "image": "node", "tier": "E-test", "product": True,
              "needs": ["package.json"]},
    "schemathesis": {"phases": {"8": "TS8", "10b": "RG3"}, "image": "python", "tier": "L-fuzz", "tool": ("py", "schemathesis"),
                     "live": True},
    "zap": {"phases": {"9": "SV7"}, "image": "zap", "tier": "L", "live": True},
    "lhci": {"phases": {"10a": "LV8"}, "image": "chromium", "tier": "L", "tool": ("npm", "lhci"), "live": True},
    "axe": {"phases": {"6": "U6", "8": "TS14", "10a": "LV7"}, "image": "chromium", "tier": "L", "tool": ("npm", "axe-runner"),
            "live": True},
}


# 0.9.9 (row 9): /moadix:run-tests's run (gate/testrun.py). Never a validator, so not in GATES (every GATES entry is a
# phase's validator); run_gate takes it by name.
DEV_GATES = {"dev-tests": {"phases": {}, "image": "node", "tier": "E-test", "product": True, "needs": ["package.json"]},
             # 0.11 (F9): the ui targets, against the app the gate starts (live.compose), in the Chromium image
             "dev-ui": {"phases": {}, "image": "chromium", "tier": "L", "product": True, "live": True,
                        "needs": ["package.json"]}}


def applies(root, st, gate, label):
    """(True, why) when the gate must run; (False, reason) when its topic is N/A in COVERAGE.md."""
    topic = GATES[gate]["phases"].get(str(label))
    if not topic:
        return False, "gate %s has no phase %s" % (gate, label)
    if str(label) == "HF":  # 0.9.11: a hotfix has no coverage contract; its tests always run (HF4 and HF6)
        return True, "a hotfix's tests (HF4) and regression (HF6): the product's whole suite runs"
    ents = contract.coverage_entries(root, st, label) or {}
    if gate == "pytm" and str(label) == "4":
        # 0.9.0 (task-tracker MF-30): the size rule turns pytm on at size M (and L, which builds on M). At S and XS
        # the gate runs it only when the phase chose it (tm/model.py exists); an undeclared size runs it.
        size, _ruling = contract.size_and_ruling(root, st)
        if size in ("S", "XS") and not os.path.isfile(os.path.join(root, "tm", "model.py")):
            return False, ("size %s: the size rule turns pytm on at size M and L; this phase has no tm/model.py, "
                           "so the gate does not run it" % size)
    e = ents.get(topic)
    if e is not None and e.get("na") is not None:
        return False, "%s is N/A in %s (%s); the gap critic judges that reason" % (
            topic, contract.coverage_rel(st, label), (e.get("na") or "")[:120])
    return True, "%s is covered in the phase, so the gate runs" % topic


def tracked(root):
    p = subprocess.run([state.GIT, "-C", root, "ls-files", "-z"], capture_output=True)
    return [x for x in p.stdout.decode("utf-8", "replace").split("\0") if x]


def preflight(root, gate, files):
    g = GATES[gate]
    fails = []
    if g.get("refuse"):
        bad = [f for f in files if re.search(g["refuse"], f)]
        if bad:
            fails.append("%s: a JS or TS configuration (%s) is refused; use the JSON form (ruling 4 on increment 7b)" % (
                gate, ", ".join(bad)))
    for n in g.get("needs") or []:
        if n not in files:
            fails.append("%s needs %s at HEAD" % (gate, n))
    if g.get("needs_glob") and not any(re.search(g["needs_glob"], f) for f in files):
        fails.append("%s needs model sources (%s) at HEAD" % (gate, g["needs_glob"]))
    if g.get("product") and "package.json" in files and "package-lock.json" not in files:
        fails.append("%s: package-lock.json is required (the install step runs npm ci from it)" % gate)
    return fails


def threshold(root, st):
    size, _ruling = contract.size_and_ruling(root, st)
    t = 0
    for item in contract.turned_on(size):
        if item.get("topic") == "TS10" and item.get("check") == "min_percent":
            t = max(t, int(float(item.get("arg"))))
    want = (_pt(root).get("mutation") or {}).get("threshold")
    if isinstance(want, int) or (isinstance(want, str) and want.isdigit()):
        t = max(t, int(want))
    return t


NO_SOURCE_DIR = ".moadix-no-source"
STRYKER_TMP = ".stryker-tmp"  # relative to the work folder /tmp/work (MF-53)
SERVICE_GATES = ("tests", "stryker", "dev-tests")  # 0.7.6 (MF-51): the gates that get tests.services


DEV_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")


def dev_targets(root, pt, level="unit"):
    """0.9.9 (row 9; MF-38, MF-39, MF-40): what /moadix:run-tests runs, as [(id, argv, workdir, junit name)] and
    the notes. product-tests.yaml's unit-level targets ({artifact} is the target's JUnit file under /out). With
    no product-tests.yaml targets, tests.command as one target. Every path stays inside the export.
    0.11 (F9): level "ui" gives the ui targets instead, for the second, live run (dev-ui: the app started in the
    confined runner, the browser in the gate's Chromium image); Playwright no longer runs outside the sandbox. A ui
    run with none is an empty list, never a refusal."""
    import hlib
    import product_tests
    out, notes = [], []
    cfg = {}
    with contextlib.suppress(Exception):
        cfg = hlib.load_yaml(hlib.config_path(root, "product-tests.yaml")) or {}
    for t in product_tests.normalise(cfg if isinstance(cfg, dict) else {}):
        tid = str(t.get("id") or "")
        if not DEV_ID.match(tid):
            raise confined.Refused("product-tests.yaml target id %r is not a name" % tid)
        if str(t.get("level") or "unit") != level:
            if level == "unit":
                notes.append("target %s (level %s) runs in the live run: the gate starts the app in the confined "
                             "runner and runs it there" % (tid, t.get("level")))
            continue
        junit = product_tests.artifact_name(tid)
        globs = t.get("test_globs") or t.get("test_glob") or []
        globs = [globs] if isinstance(globs, str) else [str(g) for g in globs]
        for g in globs:
            if g.startswith("/") or ".." in g.split("/"):
                raise confined.Refused("product-tests.yaml target %s: test glob %r leaves the product" % (tid, g))
        runner = str(t.get("runner") or "")
        if runner == "custom":
            argv = t.get("command")
            if not isinstance(argv, list) or not argv or not all(isinstance(x, (str, int)) for x in argv):
                raise confined.Refused("product-tests.yaml target %s: runner custom needs a command list" % tid)
            argv = [str(a).replace("{artifact}", "/out/" + junit) for a in argv]
        elif runner in product_tests.BUILTIN:
            argv = product_tests.BUILTIN[runner]({"_artifact": "/out/" + junit, "_globs": globs})
        else:
            raise confined.Refused("product-tests.yaml target %s: unknown runner %r" % (tid, runner))
        wd = str(t.get("workdir") or ".")
        if wd.startswith("/") or ".." in wd.split("/"):
            raise confined.Refused("product-tests.yaml target %s: workdir %r leaves the product" % (tid, wd))
        out.append((tid, argv, os.path.normpath(wd), junit))
    if level != "unit":
        return out, notes
    if not out and not any(n.startswith("target ") for n in notes):
        cmd = (pt.get("tests") or {}).get("command")
        if isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd):
            out.append(("tests", list(cmd), ".", "junit.xml"))
    if not out:
        raise confined.Refused("nothing to run: product-tests.yaml declares no unit-level target and product-tools.yaml "
                               "no tests.command (both are adopted by the operator)")
    return out, notes


def depcruise_paths(pt, files):
    """(configured scan paths, those with a tracked file at HEAD). 0.7.2 (task-tracker MF-26): phase 3
    writes the rules before any code exists; with no source yet the gate checks the configuration alone."""
    want = [str(p) for p in ((pt.get("depcruise") or {}).get("paths") or ["src"]) if re.match(r"^[\w./-]+$", str(p))]
    have = [p for p in want if any(f == p or f.startswith(p.rstrip("/") + "/") for f in files or [])]
    return want, have


def tool_script(gate, root, pt, files=None):
    if gate == "pytm":
        return WORK + " && PYTHONPATH=/deps/tool python tm/model.py --json /out/tm.json > /out/run.log 2>&1; echo $? > /out/run.rc"
    if gate == "likec4":
        cli = "node /deps/tool/node_modules/likec4/bin/likec4.mjs"
        return (WORK + " && %s validate . > /out/validate.log 2>&1; echo $? > /out/validate.rc; "
                "%s export json -o /out/model.json . > /out/export.log 2>&1; true" % (cli, cli))
    if gate == "dependency-cruiser":
        _want, have = depcruise_paths(pt, files if files is not None else tracked(root))
        # No source yet (phase 3, before phase 7 writes src/): load and validate the rules against an empty
        # folder, so a malformed .dependency-cruiser.json still fails; with source, cruise it.
        pre = "" if have else " && mkdir -p %s" % NO_SOURCE_DIR
        return (WORK + pre + " && node /deps/tool/node_modules/dependency-cruiser/bin/dependency-cruiser.mjs --config "
                ".dependency-cruiser.json --output-type json --output-to /out/depcruise.json %s > /out/run.log 2>&1; "
                "echo $? > /out/run.rc" % (" ".join(have) or NO_SOURCE_DIR))
    if gate == "knip":
        return (WORK + LINK_PRODUCT + " && node /deps/tool/node_modules/knip/bin/knip.js --reporter json > /out/knip.json "
                "2> /out/run.log; echo $? > /out/run.rc")
    if gate == "eslint":
        return (WORK + LINK_PRODUCT + " && node node_modules/eslint/bin/eslint.js -f json -o /out/eslint.json . > /out/run.log "
                "2>&1; echo $? > /out/run.rc")
    if gate == "tsc":
        return (WORK + LINK_PRODUCT + " && node node_modules/typescript/bin/tsc --noEmit -p tsconfig.json --pretty false "
                "> /out/tsc.txt 2>&1; echo $? > /out/run.rc")
    if gate == "stryker":
        # 0.7.6 (task-tracker MF-53): Stryker's sandbox is a copy of the project without node_modules (it makes no
        # link when node_modules is itself a link, as here), so packages resolve only by Node walking up from the
        # sandbox. Under /tmp/stryker-tmp nothing above it had them ("Cannot find package 'vitest'"); inside the
        # work folder Node finds its node_modules link. Stryker leaves its own temporary folder out of the copy.
        return (WORK + LINK_PRODUCT + " && node node_modules/@stryker-mutator/core/bin/stryker.js run --reporters json "
                "--tempDirName %s > /out/run.log 2>&1; echo $? > /out/run.rc; "
                "cp reports/mutation/mutation.json /out/mutation.json 2>/dev/null; true" % STRYKER_TMP)
    if gate == "dev-tests":
        import shlex
        parts = [WORK + LINK_PRODUCT + " && : > /out/run.log"]
        for tid, argv, wd, _junit in dev_targets(root, pt)[0]:
            parts.append("echo '== target %s ==' >> /out/run.log; (cd /tmp/work/%s && %s) >> /out/run.log 2>&1; "
                         "echo $? > /out/rc-%s" % (tid, shlex.quote(wd), " ".join(shlex.quote(x) for x in argv), tid))
        return "; ".join(parts) + "; true"
    if gate == "tests":
        cmd = (pt.get("tests") or {}).get("command")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            raise confined.Refused("product-tools.yaml tests.command must be a list of words (the test command)")
        import shlex
        return (WORK + LINK_PRODUCT + " && %s > /out/run.log 2>&1; echo $? > /out/run.rc" % " ".join(shlex.quote(x) for x in cmd))
    raise ValueError(gate)


def dev_ui_script(root, pt, port):
    """0.11 (F9): /moadix:run-tests's live run: wait for the app, then each ui target in the work copy with the app's
    origin as BASE_URL and PLAYWRIGHT_BASE_URL and the image's browsers (/ms-playwright), keeping each exit status."""
    import shlex
    url = confined.app_origin(port)
    parts = [wait_for(port) + WORK + LINK_PRODUCT + " && : > /out/run.log && export BASE_URL=%s PLAYWRIGHT_BASE_URL=%s "
             "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright CI=1" % (shlex.quote(url), shlex.quote(url))]
    for tid, argv, wd, _junit in dev_targets(root, pt, "ui")[0]:
        parts.append("echo '== target %s ==' >> /out/run.log; (cd /tmp/work/%s && %s) >> /out/run.log 2>&1; "
                     "echo $? > /out/rc-%s" % (tid, shlex.quote(wd), " ".join(shlex.quote(x) for x in argv), tid))
    return "; ".join(parts) + "; true"


def wait_for(port, out="/out"):
    """A bash loop (the live scripts run under bash -c: /dev/tcp is a bash feature, not dash's).
    0.7.5: the note goes to the gate's own output folder (/zap/wrk for ZAP: there is no /out in that run, and
    on the read-only root the failed write used to skip the exit, so the loop ran to the wall clock), and the
    exit no longer depends on the note being written."""
    return ("i=0; until (echo > /dev/tcp/%s/%d) 2>/dev/null; do i=$((i+1)); if [ $i -gt 90 ]; then echo 'the app "
            "never listened on port %d' > %s/wait.log; exit 3; fi; sleep 1; done; " % (confined.APP_HOST, port, port, out))


# 0.7.5 (the 0.7.4 engine run): the runner's PATH is fixed (/usr/local/bin:/usr/bin:/bin) and replaces the
# image's own, so a tool outside it is named by its absolute path. zap-baseline.py lives in /zap (the image's
# PATH adds /zap; the runner's does not); it starts ZAP as /zap/zap-x.sh and java is /usr/bin/java, so nothing
# else needs /zap on PATH. Its log zap.out goes to the working directory, so the script runs from /tmp (the
# image's /zap is on the read-only root). ZAP's start script sizes the Java heap from the host's memory, not
# the run's limit, so the heap is set to half the run's memory.
ZAP_BASELINE = "/zap/zap-baseline.py"


def browser_url(port):
    """The app's origin (0.7.8: the same for every live gate; confined.app_origin)."""
    return confined.app_origin(port)


def zap_origin_options(port):
    """ZAP's replacer adds the app's Origin header to every request (it adds the header when it is absent)."""
    o = "replacer.full_list(0)"
    return ("-config %s.description=moadix-origin -config %s.enabled=true -config %s.matchtype=REQ_HEADER "
            "-config %s.matchstr=Origin -config %s.regex=false -config %s.replacement=%s"
            % (o, o, o, o, o, o, confined.app_origin(port)))


def lhci_config(port, paths=None):
    """lighthouserc.json for the lhci gate (0.7.7): the app under .localhost and Chromium's resolver rule. A config
    file, because the rule holds spaces: Lighthouse parses chromeFlags with quoting, the shell would not. 0.9.15
    (GF-3): `paths`, the pages to measure (product-tools.yaml lighthouse.urls, gate/v1/lhci_plan.py); `/` by default."""
    flags = "--no-sandbox --headless=new --host-resolver-rules=\"%s\"" % confined.BROWSER_RULE
    return {"ci": {"collect": {"url": [browser_url(port) + p for p in (paths or ["/"])], "numberOfRuns": 1,
                               "settings": {"chromeFlags": flags}}}}


def live_script(gate, port, spec_rel, paths, memory_mb=2048, refusals=None):
    # 0.7.8: every live gate reaches the app at the one gate-owned origin (URL, Host, Origin); 0.7.7 sent
    # Schemathesis and ZAP to sut.moadix.test, so an app that accepts one host failed one gate whatever it set
    url = confined.app_origin(port)
    if gate == "schemathesis":
        # 0.8.1 (task-tracker MF-60): with the operator's adopted refusal statuses, the gate's own st_config.py (in /gx)
        # first writes Schemathesis's per-operation configuration from the contract: ST201 also accepts a listed
        # status for an operation whose responses document it. A configuration that cannot be written is the run's
        # failure (exit 97 in run.rc, its reason in run.log), never a run without it.
        cfg, sink = "", ">"
        if refusals:
            cfg = ("PYTHONPATH=/deps/tool python /gx/st_config.py /src/%s /tmp/st.toml '%s' > /out/run.log 2>&1 || "
                   "{ echo 97 > /out/run.rc; exit 0; }; " % (spec_rel, json.dumps([int(s) for s in refusals])))
            sink = ">>"
        return (wait_for(port) + cfg + "PYTHONPATH=/deps/tool python -m schemathesis.cli %srun /src/%s --url %s "
                "-H 'Origin: %s' --report junit --report-dir /out/st %s /out/run.log 2>&1; echo $? > /out/run.rc" % (
                    "--config-file /tmp/st.toml " if refusals else "", spec_rel, url, url, sink))
    if gate == "zap":
        return (wait_for(port, "/zap/wrk") + "cd /tmp && %s -t %s -c zap-rules.tsv -J zap.json -I -m 1 -z '-dir /tmp/zaphome "
                "-Xmx%dm %s' > /zap/wrk/run.log 2>&1; echo $? > /zap/wrk/run.rc" % (
                    ZAP_BASELINE, url, max(256, memory_mb // 2), zap_origin_options(port)))
    if gate == "lhci":
        return (wait_for(port) + "export CHROME_PATH=$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome | head -1) && "
                "cd /tmp && node /deps/tool/node_modules/@lhci/cli/src/cli.js collect --config=/gx/lighthouserc.json "
                "> /out/run.log 2>&1; echo $? > /out/run.rc; cp /tmp/.lighthouseci/lhr-*.json /out/ 2>/dev/null; true")
    if gate == "axe":
        return (wait_for(port) + "node /gx/axe-run.js %s /out/axe.json --paths-file /gx/paths.json > /out/run.log 2>&1; "
                "echo $? > /out/run.rc" % browser_url(port))
    raise ValueError(gate)


def install_script(kind, name, scripts):
    if kind == "npm-product":
        s = ("mkdir -p /deps/product && cp /src/package.json /src/package-lock.json /deps/product/ && cd /deps/product && "
             "npm ci --ignore-scripts --no-audit --no-fund")
        for p in scripts:
            s += " && npm rebuild %s" % p
        return s
    if kind == "npm":
        return ("mkdir -p /deps/tool && cp /tools/package.json /tools/package-lock.json /deps/tool/ && cd /deps/tool && "
                "npm ci --ignore-scripts --no-audit --no-fund")
    if kind == "py":
        return "pip install --no-cache-dir --require-hashes --only-binary :all: --target /deps/tool -r /tools/requirements.txt"
    raise ValueError(kind)


def _tar_of(files):
    """A tar (bytes) of {name: bytes}."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _rb(path):
    with open(path, "rb") as f:
        return f.read()


def _write(tmp, name, data):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


def lock_files(kind, name):
    d = os.path.join(LOCKS, name)
    want = ("package.json", "package-lock.json") if kind == "npm" else ("requirements.txt",)
    return {n: _rb(os.path.join(d, n)) for n in want}


def compose_doc(root, pt):
    live = pt.get("live") or {}
    rel = str(live.get("compose") or "")
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        raise confined.Refused("product-tools.yaml live.compose must name the product's compose file (repo-relative)")
    import hlib
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        raise confined.Refused("the compose file %s is not committed" % rel)
    try:
        return hlib.load_yaml(p)
    except Exception as e:
        raise confined.Refused("the compose file %s uses YAML the gate does not read (%s)" % (rel, e)) from None


def start_live(r, root, pt, export_tar, tmp, net):
    """Build and start the app's services from the gate-generated project (3.8) on the live network."""
    live = pt.get("live") or {}
    target, port = str(live.get("service") or ""), int(live.get("port") or 0)
    if not target or not port:
        raise confined.Refused("product-tools.yaml live.service and live.port name the app to scan")
    lim = confined.limits("L", pt)
    proj, notes = confined.compose_project(compose_doc(root, pt), r.id, lim, internal_network=net)
    if target not in proj["services"]:
        raise confined.Refused("live.service %s is not a service of the compose file" % target)
    doc = compose_doc(root, pt)
    for name, svc in proj["services"].items():
        src = doc["services"][name]
        if "build" in src:
            ctx, dockerfile, stage = compose_build(src["build"])
            build_image(r, pt, export_tar, tmp, name, ctx, dockerfile, svc["image"], target=stage)
        argv = svc.get("command") or []
        argv = argv if isinstance(argv, list) else str(argv).split()
        r.execute(svc["image"], [str(x) for x in argv], "L", [], network=net, env=svc.get("environment") or {},
                  aliases=[confined.APP_HOST, confined.SUT_ALIAS] if name == target else [name],
                  name="moadix-%s-svc-%s" % (r.id, name),
                  detach=True)
    return port, notes


def compose_build(build):
    """(context, dockerfile, target or None) of a compose service's `build:`. 0.9.7 (MF-67, MF-70): the target is
    kept, and every gate build passes it as --target."""
    b = build if isinstance(build, dict) else {"context": build}
    return str(b.get("context") or "."), str(b.get("dockerfile") or "Dockerfile"), \
        (str(b["target"]) if b.get("target") else None)


BUILT_PACKAGES: dict = {}  # 0.10 (item 8): service: ["name version"] of each image the run built


def build_image(r, pt, export_tar, tmp, name, ctx, dockerfile, tag, target=None):
    """Build one of the product's Dockerfiles from the HEAD export, tagged `tag`, in run `r` (section 3.9). 0.8.2:
    shared by the live gates and check-trivy's scan of the images the gate builds. Raises Refused (with .log on a
    failed build)."""
    text = _member(export_tar, os.path.normpath(os.path.join(ctx, dockerfile)))
    probs = confined.dockerfile_problems(text, pt)
    if target and str(target).lower() not in confined.stage_names(text):  # 0.9.7: as the engine would refuse it
        probs.append("build target %s is not a stage of %s (its stages: %s)" % (
            target, os.path.normpath(os.path.join(ctx, dockerfile)), ", ".join(confined.stage_names(text)) or "none named"))
    if probs:
        raise confined.Refused("%s's Dockerfile: %s" % (name, "; ".join(probs)))
    # 0.7.9: the engine builds the Dockerfile with the run's labels set first in every stage, so every image the
    # build makes (each step's, each earlier stage's, untagged) carries them, not only the tagged one
    ctx_tar = _context_tar(export_tar, ctx, tmp, dockerfile=dockerfile,
                           replace=confined.label_stages(text, r.id).encode("utf-8"))
    bnet, step = None, ([], [], [])
    if confined.build_network(pt) == "registry":
        # section 3.9: the classic builder on an internal network whose only way out is the allowlisting
        # proxy (0.7.4: the network used to be named but never created). 0.7.9: each built service is its own
        # step, with its own networks, proxy and volume (r.unique), removed when its build ends; the second
        # built service used to create the first one's build network again, which the engine refuses
        bnet, benet = r.network("build"), r.network("build-egress", internal=False)
        pvol = r.volume("build-proxy")
        step = ([], [bnet, benet], [pvol])
        try:
            r.load(pvol, _write(tmp, "bproxy.tar", _tar_of({"egress_proxy.py": _rb(os.path.join(GATE, "egress_proxy.py"))})),
                   confined.image("python"))
            step[0].append(r.proxy(bnet, benet, pvol, "build"))  # 0.7.6 (MF-54): not the install proxy's name
        except BaseException:
            r.end_step(*step)
            raise
    try:
        args, envb = confined.build_argv(r.id, tag, dockerfile, confined.limits("build", pt), pt, network=bnet,
                                         target=target)
        with open(ctx_tar, "rb") as f:
            p = subprocess.run([r.d] + args, stdin=f, capture_output=True,
                               timeout=confined.limits("build", pt)["wall_s"], env=dict(os.environ, **envb))
    finally:
        r.end_step(*step)  # the build's way out (proxy, networks, its volume) ends with the build
    if p.returncode == 0:
        with contextlib.suppress(Exception):  # 0.10 (item 8): what the build installed, for the run's evidence
            from gate import pins
            BUILT_PACKAGES[name] = pins.image_packages(r.d, tag)
    if p.returncode != 0:
        gone = confined.missing_pins(p.stdout.decode(errors="replace") + "\n" + p.stderr.decode(errors="replace"))
        err = confined.Refused("building %s failed (engine exit %s)%s" % (name, p.returncode, (
            ": a pinned OS package version is not on the package server (the gate never falls back to another "
            "version; pin one that exists): %s" % " | ".join(gone)) if gone else ""))
        err.log = (p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"), p.returncode)
        raise err


def _member(tar_path, rel):
    with tarfile.open(tar_path) as tf:
        m = tf.getmember(rel)
        return tf.extractfile(m).read().decode("utf-8", errors="replace")


def _context_tar(tar_path, ctx, tmp, dockerfile=None, replace=None):
    """The build context: the export's `ctx` subfolder, as a tar the engine reads from stdin. 0.7.4: written
    without PAX headers (git archive's global `comment` header used to be copied onto every member, so the
    first entry was a PAX header and the engine took the stream for a Dockerfile) and with a short-named
    entry first, so its first 512 bytes are a plain ustar header (confined.stdin_context_problem). 0.7.9: with
    `replace`, the context's `dockerfile` member is that text (the stage-labelled Dockerfile), and it must be there."""
    ctx = os.path.normpath(ctx)
    want = os.path.normpath(dockerfile) if replace is not None else None
    replaced = False
    out = os.path.join(tmp, "context.tar")
    with tarfile.open(tar_path) as src:
        keep = []
        for m in src.getmembers():
            name = os.path.normpath(m.name)
            if ctx != "." and not (name == ctx or name.startswith(ctx + "/")):
                continue
            if m.issym() or m.islnk() or name.startswith("/") or ".." in name.split("/") or not (m.isfile() or m.isdir()):
                continue
            rel = name if ctx == "." else os.path.relpath(name, ctx)
            if rel == ".":
                continue
            m.name, m.pax_headers = rel, {}
            m.uname = m.gname = ""
            m.mtime = int(m.mtime)
            keep.append(m)
        keep.sort(key=lambda m: len(m.name.encode("utf-8")) >= 100)  # stable: a short name first
        with tarfile.open(out, "w", format=tarfile.GNU_FORMAT) as dst:
            for m in keep:
                if want is not None and m.isfile() and os.path.normpath(m.name) == want:
                    m.size, replaced = len(replace), True
                    dst.addfile(m, io.BytesIO(replace))
                    continue
                dst.addfile(m, src.extractfile(m) if m.isfile() else None)
    if want is not None and not replaced:
        raise confined.Refused("the Dockerfile %s is not inside the build context %s" % (dockerfile, ctx))
    why = confined.stdin_context_problem(out)
    if why:
        raise confined.Refused("the build context cannot be streamed to the engine: %s" % why)
    return out


def start_services(r, pt, net, export=None, tmp=None, notes=None, used=None):
    """The gate's service containers of tests.services, started on `net`; {env var: URL}. 0.9.9 (MF-69, MF-45): a
    service declared with `build:` runs on the image the gate builds from the product's Dockerfile at HEAD (and
    `user:`, the image's own database user), keeping the gate service's alias, port, env and data volume; each
    service's image is named in `notes`, and `used["postgres"]` is set when the gate's own image ran."""
    env = {}
    known = set((confined.config().get("services") or {}))
    probs = []
    specs = testimages.services(pt, known, probs)
    if probs:
        raise confined.Refused("product-tools.yaml %s" % "; ".join(probs))
    for name, b, user_over in specs:
        svc = (confined.config().get("services") or {}).get(str(name))
        if b:
            img = "moadix/%s-svc%s:%s" % (r.id, re.sub(r"[^a-z0-9]", "", str(name)), r.id)
            build_image(r, pt, export, tmp, "test service %s" % name, b[0], b[1], img, target=b[2])
            if notes is not None:
                notes.append("service %s ran on the image built from %s%s (%s)" % (
                    name, os.path.normpath(os.path.join(b[0], b[1])), " target %s" % b[2] if b[2] else "",
                    _image_id(r, img)))
        else:
            img = confined.image(svc["image"])
            if notes is not None:
                notes.append("service %s ran on the gate's image %s" % (name, img))
            if used is not None and name == "postgres":
                used["postgres"] = img
        senv = dict(svc.get("env") or {})
        suser = user_over or svc.get("user")
        mounts = []
        if svc.get("data"):
            # 0.9.15 (task-tracker MF-83): where the image itself keeps its data, not a path fixed for PostgreSQL 17
            ddir, why = r.data_dir(img, svc["data"], str(svc.get("data_env") or "PGDATA"))
            dv = r.volume("svc-%s" % re.sub(r"[^a-z0-9]", "", str(name)))
            r.own(dv, img, uid=int(str(suser or str(confined.config().get("uid") or 65534)).split(":")[0]))
            mounts.append((dv, ddir, False))
            if notes is not None:
                notes.append("service %s keeps its data at %s (%s)" % (name, ddir, why))
        r.execute(img, [], "L", mounts, network=net, env=senv, user=suser, aliases=[svc["alias"]],
                  name="moadix-%s-svc-%s" % (r.id, name), detach=True, tmpfs=svc.get("tmpfs") or [],
                  path=None if b else svc.get("path"))
        env[svc["env_url"]] = "postgres://%s@%s:%d/%s" % (senv.get("POSTGRES_USER"), svc["alias"], svc["port"],
                                                          senv.get("POSTGRES_DB"))
    return env


def runner_image(r, pt, export, tmp, img):
    """(image, note) the tests gate and Stryker run on: tests.runner's image built at HEAD, else the gate's."""
    probs = []
    b = testimages.runner(pt, probs)
    if probs:
        raise confined.Refused("product-tools.yaml %s" % "; ".join(probs))
    if not b:
        return img, "ran on the gate's image %s" % img
    tag = "moadix/%s-runner:%s" % (r.id, r.id)
    build_image(r, pt, export, tmp, "the test runner", b[0], b[1], tag, target=b[2])
    return tag, "ran on the image built from %s%s (%s)" % (
        os.path.normpath(os.path.join(b[0], b[1])), " target %s" % b[2] if b[2] else "", _image_id(r, tag))


SHIPPED = re.compile(r"(^|/)([^/]*Dockerfile[^/]*|[^/]*\.Dockerfile|(docker-)?compose[^/]*\.ya?ml)$")


def shipped_majors(export):
    """The Node and PostgreSQL majors the product's Dockerfiles and compose files at HEAD name."""
    files = {}
    with tarfile.open(export) as tf:
        for m in tf.getmembers():
            if m.isfile() and SHIPPED.search(m.name) and m.size < (1 << 20) and not m.name.startswith(".sdlc/"):
                files[m.name] = tf.extractfile(m).read().decode("utf-8", errors="replace")
    return testimages.shipped_majors(files)


def _image_id(r, tag):
    try:
        return r._d(["image", "inspect", "--format", "{{.Id}}", tag]).stdout.decode().strip() or tag
    except Exception:  # noqa: BLE001 (a name for the evidence only)
        return tag


URL_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*$")


def _head_csv(root, rel):
    """Rows (lower-case keys) of a CSV as committed at HEAD, or None when it is not committed."""
    p = subprocess.run([state.GIT, "-C", root, "show", "HEAD:%s" % rel], capture_output=True)
    if p.returncode != 0:
        return None
    rows = [r for r in csv.reader(io.StringIO(p.stdout.decode("utf-8", "replace"))) if any(c.strip() for c in r)]
    if not rows:
        return []
    head = [c.strip().lower() for c in rows[0]]
    return [{head[i]: (r[i].strip() if i < len(r) else "") for i in range(len(head))} for r in rows[1:]]


def checked_elsewhere(pt):
    """{(screen, state) lower-case: (how, "screen, state" as written)} from product-tools.yaml
    axe.checked_elsewhere, and the problems."""
    out, probs = {}, []
    for n, e in enumerate((pt.get("axe") or {}).get("checked_elsewhere") or [], 1):
        if not isinstance(e, dict) or not str(e.get("screen") or "").strip() or not str(e.get("state") or "").strip():
            probs.append("product-tools.yaml axe.checked_elsewhere entry %d needs a screen and a state" % n)
            continue
        how = " ".join(str(e.get("how") or "").split())
        key = (str(e["screen"]).strip().lower(), str(e["state"]).strip().lower())
        if len(how.split()) < 4 or len(how) > 300:
            probs.append("product-tools.yaml axe.checked_elsewhere entry %d (%s %s): `how` must say, in four words or "
                         "more (300 characters at most), how the screen is checked" % (n, e["screen"], e["state"]))
            continue
        out[key] = (how, "%s, %s" % (str(e["screen"]).strip(), str(e["state"]).strip()))
    return out, probs


def axe_urls(root, st, pt, label, notes=None):
    """(paths, problems). axe visits product-tools.yaml live.paths, every designed row of design/screen-states.csv
    and, from phase 10a, every row of LV-INVENTORY.csv that is not n/a. A row gives its URL in a `url` column
    (an app-relative path) or names a path itself; a row that gives neither is a problem (the gate never guesses
    a screen's address), unless product-tools.yaml axe.checked_elsewhere declares, with a reason, how that
    screen and state are checked instead (0.7.6, task-tracker MF-50: an address that holds a random id, an error
    no plain GET produces; 0.9.16, MF-88: an inventory row's target and state as a screen row's); each such row is
    named in `notes`. A declaration that matches no designed row
    without a URL is a problem too."""
    paths, probs = [], []
    elsewhere, eprobs = checked_elsewhere(pt)
    probs += eprobs
    used = set()

    def add(p, where):
        if not URL_PATH.match(p) or "//" in p or "/../" in p + "/":
            probs.append("%s: %r is not an app-relative path (it must start with / and name no host)" % (where, p))
        elif p not in paths:
            paths.append(p)

    for p in (pt.get("live") or {}).get("paths") or ["/"]:
        add(str(p), "product-tools.yaml live.paths")
    sources = [("design/screen-states.csv", "screen", lambda r: r.get("status", "").lower() == "designed")]
    if label == "10a":
        sources.append(("%s/10a/LV-INVENTORY.csv" % contract.doc_dir(st), "target",
                        lambda r: r.get("result", "").lower() != "n/a"))
    for rel, key, wanted in sources:
        rows = _head_csv(root, rel)
        for n, r in enumerate(rows or [], 2):
            if not wanted(r):
                continue
            u = r.get("url") or (r.get(key) if (r.get(key) or "").startswith("/") else "")
            ek = ((r.get(key) or "").strip().lower(), (r.get("state") or "").strip().lower())
            if u:
                add(u, "%s line %d" % (rel, n))
            elif ek in elsewhere:  # 0.9.16 (task-tracker MF-88): an inventory row (target, state) as a screen row
                used.add(ek)
                if notes is not None:
                    notes.append("axe: %s line %d (%s, %s) is not visited; checked elsewhere: %s (product-tools.yaml "
                                 "axe.checked_elsewhere)" % (rel, n, r.get(key), r.get("state"), elsewhere[ek][0]))
            else:
                probs.append("%s line %d (%s %s, %s): no URL; give it a `url` column (an app-relative path such as "
                             "/notes) so axe can visit it, or declare how it is checked in product-tools.yaml "
                             "axe.checked_elsewhere" % (rel, n, key, r.get(key), r.get("state")))
    for ek in sorted(set(elsewhere) - used):
        probs.append("product-tools.yaml axe.checked_elsewhere (%s) matches no designed screen without a URL in "
                     "design/screen-states.csv%s" % (elsewhere[ek][1], " and no row without a URL in %s" % sources[1][0]
                                                     if len(sources) > 1 else ""))
    return paths, probs


AXE_ACTIONS = ("goto", "fill", "click", "wait_url")
AXE_MAX_STEPS = 20


def _app_path(p, where):
    p = str(p if p is not None else "")
    if not URL_PATH.match(p) or "//" in p or "/../" in p + "/":
        raise confined.Refused("%s: %r is not an app-relative path (it must start with / and name no host)" % (where, p))
    return p


def axe_plan(pt, paths):
    """The plan the gate hands the axe runner (0.7.6, task-tracker MF-50): the paths, the paths visited without a
    session (axe.public) and the sign-in steps (axe.signin.steps), each checked here before the engine is called.
    A step is one of goto: <path>, fill: <selector> with value: <text>, click: <selector>, wait_url: <path>; the
    first is a goto. Values are fixture text for the gate's throwaway stack: a value that looks like a secret or a
    token is refused (no secret enters a run)."""
    axe = pt.get("axe") or {}
    if not isinstance(axe, dict):
        raise confined.Refused("product-tools.yaml axe must be a mapping")
    doc = {"paths": list(paths)}
    if "public" in axe:
        pub = axe.get("public") or []
        if not isinstance(pub, list):
            raise confined.Refused("product-tools.yaml axe.public must be a list of app-relative paths")
        doc["public"] = [_app_path(p, "product-tools.yaml axe.public") for p in pub]
    signin = axe.get("signin")
    if signin is None:
        return doc
    steps = (signin or {}).get("steps") if isinstance(signin, dict) else None
    if not isinstance(steps, list) or not steps:
        raise confined.Refused("product-tools.yaml axe.signin.steps must be a list of steps")
    if len(steps) > AXE_MAX_STEPS:
        raise confined.Refused("product-tools.yaml axe.signin.steps has %d steps; at most 20" % len(steps))
    out = []
    for n, s in enumerate(steps, 1):
        where = "product-tools.yaml axe.signin.steps[%d]" % n
        acts = [k for k in (s or {}) if k in AXE_ACTIONS] if isinstance(s, dict) else []
        extra = [k for k in (s or {}) if k not in AXE_ACTIONS and k != "value"] if isinstance(s, dict) else []
        if len(acts) != 1 or extra:
            raise confined.Refused("%s: a step is exactly one of %s (%r is not one of them)" % (
                where, ", ".join(AXE_ACTIONS), sorted(s) if isinstance(s, dict) else s))
        act = acts[0]
        if n == 1 and act != "goto":
            raise confined.Refused("%s: the first step is a goto (the sign-in page)" % where)
        if ("value" in s) != (act == "fill"):
            raise confined.Refused("%s: `value` goes with fill, and only with fill" % where)
        if act in ("goto", "wait_url"):
            out.append({act: _app_path(s[act], where)})
            continue
        sel = s[act]
        if not isinstance(sel, str) or not sel.strip() or len(sel) > 200 or re.search(r"[\r\n\0]", sel):
            raise confined.Refused("%s: the selector must be one line of at most 200 characters" % where)
        step = {act: sel}
        if act == "fill":
            v = s.get("value")
            v = str(v) if isinstance(v, (str, int, float)) and not isinstance(v, bool) else None
            if v is None or len(v) > 200 or re.search(r"[\r\n\0]", v):
                raise confined.Refused("%s: the value must be one line of at most 200 characters" % where)
            if redact(v) != v:
                raise confined.Refused("%s: the value looks like a secret or a token; the sign-in uses fixture text "
                                       "for the gate's throwaway stack, never a credential" % where)
            step["value"] = v
        out.append(step)
    doc["signin"] = {"steps": out}
    return doc


# ------------------------------------------------------------------ 0.7.3: a run's logs are kept, bounded and redacted
LOG_LINES, LOG_BYTES, TAIL_LINES = 400, 64 << 10, 12
REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
     "[redacted private key]"),
    (re.compile(r"(?i)\b(authorization|bearer)\b[:=]?\s*\S+(\s+\S+)?"), r"\1 [redacted]"),
    (re.compile(r"(?i)([\w.-]*(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|credential|"
                r"DOTENV_PRIVATE_KEY)[\w.-]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2[redacted]"),
    (re.compile(r"(?i)(://[^/\s:@]+):[^@\s/]+@"), r"\1:[redacted]@"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|"
                r"xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{30,})\b"),
     "[redacted token]"),
    (re.compile(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*\d)"
                r"[A-Za-z0-9+/_-]{40,}={0,2}(?![A-Za-z0-9+/=_-])"), "[redacted long secret-looking string]"),
]


def redact(text):
    """Secret-looking text removed (keys, tokens, key=value secrets, URL credentials, long random strings)."""
    for rx, sub in REDACT:
        text = rx.sub(sub, text)
    return text


def bounded(text, lines=LOG_LINES, nbytes=LOG_BYTES):
    """The last `lines` lines and at most `nbytes` bytes, ANSI codes stripped, redacted."""
    t = ANSI.sub("", text or "")
    ls = t.splitlines()
    cut = len(ls) > lines
    t = "\n".join(ls[-lines:])
    raw = t.encode("utf-8", "replace")
    if len(raw) > nbytes:
        t, cut = raw[-nbytes:].decode("utf-8", "replace"), True
    return ("[... earlier output cut]\n" if cut else "") + redact(t)


def run_logs(dest, rc, so, se, services=None):
    """(text for the evidence file, one-line tail for the failure) from a run's output folder: every *.log and
    *.rc the script wrote, plus the container's own stdout and stderr, each bounded and redacted. 0.8.0 (task-tracker
    MF-56): `services`, [(name, state, stdout, stderr)] of the live stack's containers when the wait for the app gave
    up, each bounded and redacted the same way, and named in the one-line tail."""
    parts = ["container exit code: %s" % rc]
    rcs = {}
    logs = []
    written = []
    if dest and os.path.isdir(dest):
        for root_, _dirs, files in os.walk(dest):
            for fn in sorted(files):
                full = os.path.join(root_, fn)
                rel = os.path.relpath(full, dest)
                written.append("%s (%d bytes)" % (rel, os.lstat(full).st_size))
                if os.path.islink(full) or os.path.getsize(full) > (20 << 20):
                    continue
                if fn.endswith((".rc", ".log")):
                    with open(full, errors="replace") as fh:
                        text = fh.read()
                    if fn.endswith(".rc"):
                        rcs[rel] = text.strip()[:20]
                    else:
                        logs.append((rel, text))
    parts.append("files written: %s" % (", ".join(sorted(written)) or "none"))
    if rcs:
        parts.append("tool exit codes: %s" % ", ".join("%s=%s" % kv for kv in sorted(rcs.items())))
    for name, text in logs + [("container stderr", se or ""), ("container stdout", so or "")]:
        if (text or "").strip():
            parts += ["--- %s (last %d lines at most)" % (name, LOG_LINES), bounded(text)]
    svc_line = []
    # a stopped service first: it is the likely reason the app never listened
    for name, sstate, sso, sse in sorted(services or (), key=lambda x: (x[1] == "running", x[0])):
        text = "\n".join(x for x in ((sso or "").rstrip("\n"), (sse or "").rstrip("\n")) if x)
        parts += ["--- service %s (%s; its stdout then stderr, last %d lines at most)" % (name, sstate, LOG_LINES),
                  bounded(text) if text.strip() else "(no output)"]
        sfirst, stail = summary_lines(sse or sso or "")
        word = sstate.replace(", exit code ", " ") if sstate.startswith("exited") else sstate
        svc_line.append("%s %s%s" % (name, word, (" (%s)" % " | ".join(sfirst or stail[-2:])) if
                                     (sfirst or stail) and not sstate.startswith("running") else ""))
    main = next((t for n, t in logs if n.startswith(("run", "validate"))), "") or (logs[0][1] if logs else "") or se or ""
    first, tail = summary_lines(main)
    codes = ", ".join("%s=%s" % kv for kv in sorted(rcs.items())) or "none written"
    line = "container exit %s; tool exit %s; %slast lines: %s%s" % (
        rc, codes, ("first errors: %s; " % " | ".join(first)) if first else "", " | ".join(tail) or "(no output)",
        ("; services: %s" % ", ".join(svc_line)) if svc_line else "")
    return "\n".join(parts) + "\n", line[:3000]


ERROR_LINE = re.compile(r"(?i)\b(error|err_[a-z_]+|e[a-z]{3,6}:|exception|fatal|failed|cannot|not set|refused|denied)\b")
STACK_FRAME = re.compile(r"^\s*at\s|^\s*\^+\s*$|^\s*[{}]\s*$|^\s*innerError:")


def summary_lines(text):
    """(first error lines, last lines) of a run's main log, both without stack frames. 0.7.7 (the 0.7.6 engine
    run): the summary was the last 12 lines, which for a Node crash are the second copy of a stack trace; the line
    that said what failed (ENOENT: mkdir .../.vite-temp) was cut."""
    lines = [ln.strip() for ln in bounded(text, LOG_LINES, LOG_BYTES).splitlines() if ln.strip()]
    lines = [ln for ln in lines if not STACK_FRAME.match(ln) and not ln.startswith("[... earlier output cut]")]
    first = []
    for ln in lines:
        if ERROR_LINE.search(ln) and ln[:300] not in first:
            first.append(ln[:300])
        if len(first) == 3:
            break
    return first, [ln[:200] for ln in lines[-TAIL_LINES:]]


def keep_logs(root, label, gate, dest, rc, so, se, services=None):
    """Write the run's logs to the evidence folder (they used to go with the temporary directory)."""
    text, line = run_logs(dest, rc, so, se, services)
    rel, _digest = toolrun.record(root, label, "exec-%s-log" % gate, "confined", "exec-%s-run.log" % gate, text,
                                  "check-exec-%s" % gate)
    return rel, line


JUNIT_FILE = re.compile(r"^junit[A-Za-z0-9._-]*\.xml$")
KEEP_BYTES = 5 << 20
# A kept JUnit file is redacted field by field (attribute values, text, comments, CDATA), never across markup, so
# it stays well-formed (task-tracker MF-100). Test names are titles a developer wrote: the word rules that take the
# words after "authorization" or after "password:" would cut ordinary titles, so a name loses only what looks like
# a credential itself. Every other field, and every log, keeps the full rules.
XML_TOKEN = re.compile(r"(<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<![^>]*>|<[^>]*>)", re.S)
XML_ATTR = re.compile(r"""(\s)([\w:.-]+)(\s*=\s*)("[^"]*"|'[^']*')""")
NAME_ATTRS = ("name", "classname", "file")
NAME_REDACT = [REDACT[0], REDACT[3], REDACT[4], REDACT[5],
               (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
               (re.compile(r"(?i)([\w.-]*(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|credential|"
                           r"DOTENV_PRIVATE_KEY)[\w.-]*)(=|:(?=\S))(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2[redacted]")]


def _redact_name(text):
    for rx, sub in NAME_REDACT:
        text = rx.sub(sub, text)
    return text


def _xml_text(raw, fn=None):
    import html
    from xml.sax.saxutils import escape
    return escape((fn or redact)(html.unescape(raw)), {'"': "&quot;"})


def redact_junit(text):
    """`text` (a JUnit report) with each field redacted on its own and escaped again."""
    out, pos = [], 0
    for m in XML_TOKEN.finditer(text):
        out.append(_xml_text(text[pos:m.start()]) if text[pos:m.start()].strip() else text[pos:m.start()])
        tok = m.group(0)
        if tok.startswith("<!--"):
            out.append("<!--" + redact(tok[4:-3]).replace("--", "- -") + "-->")
        elif tok.startswith("<![CDATA["):
            out.append("<![CDATA[" + redact(tok[9:-3]).replace("]]>", "]] >") + "]]>")
        elif tok.startswith(("<?", "<!")):
            out.append(tok)
        else:
            out.append(XML_ATTR.sub(lambda a: a.group(1) + a.group(2) + a.group(3) + '"' + _xml_text(
                a.group(4)[1:-1], _redact_name if a.group(2) in NAME_ATTRS else None) + '"', tok))
        pos = m.end()
    rest = text[pos:]
    out.append(_xml_text(rest) if rest.strip() else rest)
    return "".join(out)


def kept_problems(name, original, redacted):
    """Why a redacted copy of a JUnit report is not a faithful copy: it must parse and hold every case."""
    try:
        want = junit_counts(original)["tests"]
    except Exception:  # noqa: BLE001
        return []
    try:
        got = junit_counts(redacted)["tests"]
    except Exception as e:  # noqa: BLE001
        return ["kept file %s: the redacted copy does not parse as XML (%s)" % (name, str(e)[:120])]
    if got != want:
        return ["kept file %s: the redacted copy holds %d case(s), the run's report %d" % (name, got, want)]
    return []


def keep_files(dest, services, keep_dir):
    """0.9.15 (task-tracker MF-84): copy a test run's JUnit files (from its /out) and each service container's output
    into `keep_dir`, before the run's directory and containers are removed. Each is redacted as the evidence is; a
    service log is bounded as the run log is. Returns (the files written as absolute paths, problems): a JUnit file
    that does not parse is kept as <name>.unparsed, and a redacted copy that does not parse or lost a case is a
    problem (task-tracker MF-100)."""
    os.makedirs(keep_dir, exist_ok=True)
    out, problems = [], []
    for fn in sorted(os.listdir(dest)) if dest and os.path.isdir(dest) else []:
        full = os.path.join(dest, fn)
        if not JUNIT_FILE.match(fn) or os.path.islink(full) or not os.path.isfile(full):
            continue
        if os.path.getsize(full) > KEEP_BYTES:
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        try:
            junit_counts(raw)
        except Exception as e:  # noqa: BLE001 - the run wrote a report that is not XML
            out.append(os.path.join(keep_dir, fn + ".unparsed"))
            with open(out[-1], "w") as fh:
                fh.write(redact(raw))
            problems.append("kept file %s does not parse as XML as the run wrote it (%s); kept as %s.unparsed" % (
                fn, str(e)[:120], fn))
            continue
        text = redact_junit(raw)
        problems += kept_problems(fn, raw, text)
        out.append(os.path.join(keep_dir, fn))
        with open(out[-1], "w") as fh:
            fh.write(text)
    for name, sstate, sso, sse in services or ():
        svc = re.sub(r"-\d+$", "", name)  # the runner's container names may carry a uniqueness suffix (Run.unique)
        out.append(os.path.join(keep_dir, "service-%s.log" % re.sub(r"[^A-Za-z0-9_-]", "", svc)))
        with open(out[-1], "w") as fh:
            fh.write("service %s (%s)\n--- stdout (last %d lines at most)\n%s\n--- stderr (last %d lines at most)\n%s\n" % (
                name, sstate, LOG_LINES, bounded(sso or ""), LOG_LINES, bounded(sse or "")))
    return out, problems


def run_gate(root, st, gate, label, run_id=None, treeish="HEAD", keep=None):
    """(fails, notes, data, dest). `run_id` lets the engine suite label the run with its own prefix. 0.9.2:
    `treeish` is what is exported (the fix lane runs the tests on its parent with the fix's tests, gate/lane.py).
    0.9.15 (MF-84): `keep`, a directory where the run's JUnit files and service logs are copied (keep_files); the
    data then holds `kept`, the files written."""
    g, pt = GATES.get(gate) or DEV_GATES[gate], _pt(root)
    run_id = run_id or "x" + secrets.token_hex(5)
    tmp = toolrun.mkdtemp("moadix-exec-")
    r = None
    pre_notes = []
    try:
        if gate == "axe":  # every URL is resolved, and the sign-in checked, before the engine is called
            paths, probs = axe_urls(root, st, pt, label, pre_notes)
            if probs:
                return ["axe: %s" % x for x in probs], [], {}, None
            plan = axe_plan(pt, paths)
        refusals = []
        if gate == "schemathesis":  # 0.8.1 (task-tracker MF-60): the operator's refusal statuses, checked before the engine
            refusals, rprobs = st_refusal.from_tools(pt)
            if rprobs:
                return ["schemathesis: product-tools.yaml %s" % x for x in rprobs], [], {}, None
            if refusals:
                pre_notes.append("schemathesis: ST201 also accepts %s for each operation whose contract documents it "
                                 "(product-tools.yaml schemathesis.refusal-statuses)" % ", ".join(map(str, refusals)))
        export = os.path.join(tmp, "export.tar")
        p = subprocess.run([state.GIT, "-C", root, "archive", "--format=tar", "-o", export, treeish],
                           capture_output=True)
        if p.returncode != 0:
            raise confined.Unavailable("git archive %s failed" % treeish)
        img = confined.image(g["image"])
        user = (confined.config().get("images") or {}).get(g["image"], {}).get("user")
        r = confined.Run(run_id, pt)
        swept = r.sweep_stale()  # 0.7.6: what an earlier gate run left (its process was stopped before its cleanup)
        if swept:
            pre_notes.append("removed what %d earlier gate run(s) left (their process is gone): %s" % (
                len(swept), ", ".join(swept)))
        src = r.volume("src")
        r.load(src, export, img)
        run_img, used = img, {}
        if gate in SERVICE_GATES:
            # 0.9.9 (MF-69, MF-45): the suite runs on the image the product declares (tests.runner), built from its
            # Dockerfile at HEAD under the gate's build rules; else on the gate's image, named in the notes, with a WARN
            # when the product ships another major version of Node or PostgreSQL
            run_img, rnote = runner_image(r, pt, export, tmp, img)
            pre_notes.append("%s: %s" % (gate, rnote))
            if run_img == img:
                used["node"] = img
        out = r.volume("out")
        out_path = "/zap/wrk" if gate == "zap" else "/out"
        if gate == "zap":
            load_zap_rules()  # a malformed gate rules file stops here (UNKNOWN), before anything runs
            r.load(out, _write(tmp, "zap.tar", _tar_of({"zap-rules.tsv": _rb(ZAP_RULES)})), img)
        r.own(out, img, uid=int(user.split(":")[0]) if user else None)
        mounts = [(src, "/src", True), (out, out_path, False)]
        if g.get("tool") or g.get("product"):
            deps = r.volume("deps")
            r.own(deps, img)
            inet, enet = r.network("install"), r.network("egress", internal=False)
            pyimg = confined.image("python")
            pvol = r.volume("proxy")
            r.load(pvol, _write(tmp, "proxy.tar", _tar_of({"egress_proxy.py": _rb(os.path.join(GATE, "egress_proxy.py"))})), pyimg)
            istep = ([], [inet, enet], [pvol])  # 0.7.9: the install step's own objects, removed when it ends
            try:
                istep[0].append(r.proxy(inet, enet, pvol, "install"))
            except BaseException:
                r.end_step(*istep)
                raise
            steps = []
            if g.get("product"):
                steps.append(("npm-product", None))
            if g.get("tool"):
                steps.append(g["tool"])
            try:
                for kind, name in steps:
                    imounts = [(src, "/src", True), (deps, "/deps", False)]
                    if name:
                        tvol = r.volume("lock-%s" % re.sub(r"[^a-z0-9]", "", name))
                        istep[2].append(tvol)
                        r.load(tvol, _write(tmp, "lock.tar", _tar_of(lock_files(kind, name))), img)
                        imounts.append((tvol, "/tools", True))
                    rc, so, se = r.execute(run_img, ["sh", "-c", install_script(kind if name else kind, name,
                                                                            confined.install_scripts(pt))],
                                           "install", imounts, network=inet, env=PROXY_ENV,
                                           name="moadix-%s-install-%s" % (run_id, (name or "product").replace("-", "")))
                    if rc != 0:
                        tail = (se or so)[-400:]
                        if re.search(r"ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|403 Not on the MOADIX|ProxyError", tail):
                            raise confined.Unavailable("the install step could not reach the registry: %s" % tail)
                        return ["%s: the install step failed (npm ci / pip from the lockfile): %s" % (gate, tail)], [], {}, None
            finally:
                r.end_step(*istep)  # 0.7.6 (MF-54), 0.7.9: the install step's way out ends with the install step
            mounts.append((deps, "/deps", True))
        net, env, svc_started = "none", {}, False
        if g.get("live"):
            net = r.network("live")
            try:
                port, _notes = start_live(r, root, pt, export, tmp, net)
            except confined.Refused as e:
                # 0.7.4: a failed build keeps the engine's output (bounded, redacted) and names its last lines
                if getattr(e, "log", None):
                    so_, se_, rc_ = e.log
                    rel, line = keep_logs(root, label, gate, None, rc_, so_, se_)
                    raise confined.Refused("%s; %s; the build log is kept at %s" % (e, line, rel)) from None
                raise
            spec = next((f for f in tracked(root) if re.match(r"^%s/05-lld/.*\.(ya?ml|json)$" % re.escape(contract.doc_dir(st)), f)), None)
            if gate == "schemathesis" and not spec:
                return ["schemathesis needs the OpenAPI description under %s/05-lld/" % contract.doc_dir(st)], [], {}, None
            if gate in ("axe", "lhci") or refusals:  # the gate's own files for the browser gates (and st_config.py)
                if gate == "axe":
                    files = {"axe-run.js": _rb(os.path.join(EXEC, "axe-run.js")),
                             "paths.json": json.dumps(dict(plan, host_rules=confined.BROWSER_RULE)).encode()}
                elif gate == "schemathesis":
                    files = {"st_config.py": _rb(os.path.join(EXEC, "st_config.py"))}
                else:
                    lpaths, lprobs = lhci_plan.from_tools(pt)
                    if lprobs:
                        raise confined.Refused("product-tools.yaml %s" % "; ".join(lprobs))
                    files = {"lighthouserc.json": json.dumps(lhci_config(port, lpaths)).encode()}
                gx = r.volume("gx")
                r.load(gx, _write(tmp, "gx.tar", _tar_of(files)), img)
                mounts.append((gx, "/gx", True))
            script = dev_ui_script(root, pt, port) if gate == "dev-ui" else live_script(
                gate, port, spec, (pt.get("live") or {}).get("paths") or ["/"],
                confined.limits(g["tier"], pt)["memory_mb"], refusals)
        else:
            if gate in SERVICE_GATES and (pt.get("tests") or {}).get("services"):
                net = r.network("svc")
                env.update(start_services(r, pt, net, export, tmp, pre_notes, used))
                svc_started = True
            if gate in SERVICE_GATES:
                pre_notes.extend(testimages.version_warnings(shipped_majors(export), used))
            env["MOADIX_JUNIT"] = "/out/junit.xml"
            script = tool_script(gate, root, pt)
        dest = os.path.join(tmp, "out")
        try:
            # 0.7.4 (the 0.7.3 engine run): a live script waits for the app with bash's /dev/tcp; /bin/sh is dash in
            # every pinned image, where /dev/tcp does not exist, so the wait could never succeed
            shell = "bash" if g.get("live") else "sh"
            rc, so, se = r.execute(run_img, [shell, "-c", script], g["tier"], mounts, network=net, env=env, user=user,
                                   name="moadix-%s-%s" % (run_id, gate.replace("-", "")))
        except confined.Refused as e:  # past its wall clock or memory: keep what it wrote, then refuse
            with contextlib.suppress(confined.Unavailable):
                r.copy_out(out, dest, img)
            rel, line = keep_logs(root, label, gate, dest, "killed", "", "")
            raise confined.Refused("%s; %s; the run's log is kept at %s" % (e, line, rel)) from None
        r.copy_out(out, dest, img)
        probs = confined.check_output(dest, confined.limits(g["tier"], pt)["out_mb"] << 20)
        services = None
        if g.get("live") and os.path.isfile(os.path.join(dest, "wait.log")):
            # 0.8.0 (task-tracker MF-56): the wait for the app gave up; keep why, from the stack's own containers (the
            # app's configuration error, a database that never started), before close() removes them
            services = r.service_output(LOG_LINES)
        elif svc_started:
            # 0.9.15 (task-tracker MF-84): the test database's log, kept with the run's log before close() removes it
            services = r.service_output(LOG_LINES)
        kept, kept_probs = keep_files(dest, services, keep) if keep else ([], [])
        rel, line = keep_logs(root, label, gate, dest, rc, so, se, services)
        if probs:
            return ["%s: the run's output was refused: %s (%s; log %s)" % (gate, "; ".join(probs), line, rel)], [], {}, None
        try:
            f, n, data = verdict(gate, dest, pt, root, st)
        except confined.Refused as e:
            raise confined.Refused("%s; %s; the run's log is kept at %s" % (e, line, rel)) from None
        f = list(f) + kept_probs
        if f:
            f = f + ["%s: %s (the run's log is kept at %s)" % (gate, line, rel)]
        if keep:
            data = dict(data or {}, kept=kept)
        return f, pre_notes + list(n) + ["run log %s" % rel], data, dest
    finally:
        if r is not None:
            r.close()
        shutil.rmtree(tmp, ignore_errors=True)


def _read(d, name, limit=20 << 20):
    p = os.path.join(d, name)
    if not os.path.isfile(p) or os.path.islink(p):
        raise confined.Refused("the run wrote no %s" % name)
    if os.path.getsize(p) > limit:
        raise confined.Refused("%s is larger than %d bytes" % (name, limit))
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _rc(d, name="run.rc"):
    try:
        return int(_read(d, name).strip() or "0")
    except (confined.Refused, ValueError):
        return None


def verdict(gate, d, pt, root, st):
    """The gate's own verdict from the raw output in d (a forged summary line is never believed)."""
    try:
        if gate == "pytm":
            return parse_pytm(_read(d, "tm.json") if _rc(d) == 0 else "{}", _rc(d))
        if gate == "likec4":
            # 0.7.3 (task-tracker MF-27): a crash of `likec4 validate` is reported as such, before the
            # missing model.json it leaves behind
            vrc = _rc(d, "validate.rc")
            if vrc not in (0, None) and not os.path.isfile(os.path.join(d, "model.json")):
                return ["likec4 validate exited %s and wrote no model.json" % vrc], [], {}
            return parse_likec4(_read(d, "validate.log"), vrc, _read(d, "model.json"))
        if gate == "dependency-cruiser":
            f, n, data = parse_depcruise(_read(d, "depcruise.json"))
            want, have = depcruise_paths(pt, tracked(root))
            if not have:
                n = ["dependency-cruiser: configuration only; no source in %s yet (the rules are cruised once code "
                     "exists, at phase 7)" % ", ".join(want)] + list(n)
            return f, n, data
        if gate == "knip":
            return parse_knip(_read(d, "knip.json"), (pt.get("knip") or {}).get("allow") or [])
        if gate == "eslint":
            return parse_eslint(_read(d, "eslint.json"))
        if gate == "tsc":
            return parse_tsc(_read(d, "tsc.txt"), _rc(d))
        if gate == "stryker":
            return parse_mutation(_read(d, "mutation.json"), threshold(root, st))
        if gate == "tests":
            return parse_junit(_read(d, "junit.xml"))
        if gate in ("dev-tests", "dev-ui"):
            fails, notes, data = [], [], {"targets": []}
            for tid, _a, _w, junit in dev_targets(root, pt, "ui" if gate == "dev-ui" else "unit")[0]:
                rc = _rc(d, "rc-%s" % tid)
                if not os.path.isfile(os.path.join(d, junit)):
                    fails.append("target %s exited %s and wrote no JUnit report (/out/%s)" % (tid, rc, junit))
                    data["targets"].append({"id": tid, "exit": rc, "junit": False})
                    continue
                f, n, c = parse_junit(_read(d, junit), "target %s" % tid)
                if rc not in (0, None) and not f:
                    f = ["target %s exited %s with no failed case in its report" % (tid, rc)]
                fails += f
                notes += n
                data["targets"].append({"id": tid, "exit": rc, "junit": True, "tests": c["tests"],
                                        "failed": len(c["failed"]), "skipped": c["skipped"]})
            return fails, notes, data
        if gate == "schemathesis":
            sd = os.path.join(d, "st")
            reports = sorted(x for x in os.listdir(sd) if x.startswith("junit")) if os.path.isdir(sd) else []
            if len(reports) != 1:
                raise confined.Refused("schemathesis wrote %d JUnit report(s), expected 1" % len(reports))
            return parse_junit(_read(sd, reports[0]), "schemathesis")
        if gate == "zap":
            return parse_zap(_read(d, "zap.json"), load_zap_rules())
        if gate == "lhci":
            reports = sorted(x for x in os.listdir(d) if re.match(r"^lhr-\d+(-\d+)?\.json$", x))  # 0.11: lhci 0.17 writes lhr-<ms>-<n>.json
            if not reports:
                raise confined.Refused("lighthouse wrote no LHR report")
            pages, lprobs = lhci_plan.from_tools(pt)
            if lprobs:
                return ["product-tools.yaml %s" % x for x in lprobs], [], {}
            f, n, data = parse_lhrs([_read(d, x) for x in reports], pages, pt.get("budgets") or {})
            # 0.9.16 (task-tracker MF-87): the category scores of quality-thresholds.yaml, judged here
            cf, cn = lhci_plan.judge([(x.get("page"), x.get("scores") or {}) for x in data.get("pages") or []
                                      if "redirected_to" not in x], lh_thresholds(root))
            return f + cf, n + cn, data
        if gate == "axe":
            return parse_axe(_read(d, "axe.json"))
    except ValueError as e:
        return ["%s: its report is not the tool's format (%s): never believed" % (gate, e)], [], {}
    raise ValueError(gate)


class Stopped(Exception):
    """0.7.6: the gate was stopped (SIGTERM); run_gate's cleanup still runs, and the result is UNKNOWN."""


def _stopped(signum, _frame):
    raise Stopped("the gate was stopped (signal %d) before the run ended; its run was removed" % signum)


def main(argv):
    with contextlib.suppress(ValueError):  # not the main thread: nothing to install
        signal.signal(signal.SIGTERM, _stopped)
    if len(argv) != 4 or argv[0] != "--gate" or argv[2] != "--phase" or argv[1] not in GATES:
        print("UNKNOWN usage: check_exec.py --gate <%s> --phase <label>" % "|".join(sorted(GATES)))
        return 2
    gate, label = argv[1], argv[3]
    root = os.environ.get("MOADIX_PRODUCT_ROOT") or os.getcwd()
    notes, errs, unknown = [], [], []
    try:
        st, problems = state.current_state(root)
        if problems:
            print("UNKNOWN gate state failed its integrity check: %s" % "; ".join(problems))
            return 2
        ok, why = applies(root, st, gate, label)
        if not ok:
            print("OK N/A: %s" % why)
            return 0
        notes.append(why)
        pre = preflight(root, gate, tracked(root))
        if pre:
            errs += pre
        else:
            f, n, data, _dest = run_gate(root, st, gate, label)
            errs += f
            notes += n
            if data and BUILT_PACKAGES:  # 0.10 (item 8): packages follow the image; the evidence names them
                data["image_packages"] = dict(sorted(BUILT_PACKAGES.items()))
            if data:
                rel, digest = toolrun.record(root, label, "exec-%s" % gate, "confined", "exec-%s.json" % gate,
                                             json.dumps({"gate": gate, "phase": label, "fails": f, "notes": n, "data": data},
                                                        indent=1, sort_keys=True), "check-exec-%s" % gate)
                notes.append("evidence %s (sha256 %s)" % (rel, digest[:12]))
    except confined.Unavailable as e:
        unknown.append("%s cannot run confined: %s" % (gate, e))
    except Stopped as e:
        unknown.append("%s: %s" % (gate, e))
    except confined.Refused as e:
        msg = "%s: %s" % (gate, e)
        with contextlib.suppress(Exception):  # 0.10 (MF-101): a pinned package the mirror lacks: ask the index again
            from gate import pins
            log = getattr(e, "log", None)
            again = pins.after_build_failure(root, "%s\n%s" % (log[0], log[1])) if log else None
            if again:
                msg += " (%s)" % again
        errs.append(msg)
    except Exception as e:  # unknown, never a pass
        unknown.append("%s: %s: %s" % (gate, type(e).__name__, e))
    return toolrun.report("check-exec-%s (phase %s, confined)" % (gate, label), notes, [], errs, unknown)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
