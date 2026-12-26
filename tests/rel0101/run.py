"""MOADIX 0.10.1 suite. Written before each fix and run red.

Run: /usr/bin/python3 tests/rel0101/run.py [group ...]

Groups:
  pins     managed/propose_pins.py proposes only a higher version than the pin: a GitHub project that publishes
           patch releases of an older major after a newer major (k6 1.8.3 after 2.3.0) is not a downgrade proposal,
           and neither is a pin newer than every release old enough to propose. No pin changes in 0.10.1.
  rules    the rules a ledger line replays under (gate/state.py recorded_rules): its own signed `rules`, else 0.10
           once a line only a 0.10 gate writes has come before it, else 0.9

The replay of whole ledgers written by released gates is tests/upgrade (kept for every release).
"""
import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "managed"))
sys.path.insert(0, REPO)

RESULTS = []
T0 = time.time()


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


TOOLS = """reviewed: 2026-11-14
tools:
  - name: k6
    version: 2.3.0
    kind: archive
    assets:
      linux-x64:
        url: https://github.com/grafana/k6/releases/download/v2.3.0/k6-v2.3.0-linux-amd64.tar.gz
  - name: lhci
    version: 0.15.1
    kind: npm
    package: "@lhci/cli"
  - name: pytm
    version: 1.4.0
    kind: pypi
  - name: youngpin
    version: 3.2.0
    kind: npm
"""


def gh(tag, day, pre=False):
    return {"tag_name": tag, "published_at": "%sT10:00:00Z" % day, "prerelease": pre, "draft": False}


def answers(k6):
    return {
        "https://api.github.com/repos/grafana/k6/releases?per_page=30": k6,
        "https://registry.npmjs.org/@lhci%2Fcli": {"time": {"0.15.0": "2026-06-01T00:00:00Z",
                                                          "0.15.1": "2026-08-01T00:00:00Z",
                                                          "0.16.1": "2026-11-01T00:00:00Z",
                                                          "0.17.0": "2026-12-20T00:00:00Z"}},
        "https://pypi.org/pypi/pytm/json": {"releases": {"1.3.9": [{"upload_time": "2026-01-01T00:00:00"}],
                                                         "1.4.0": [{"upload_time": "2026-05-01T00:00:00"}]}},
        # the pin was taken when 3.2.0 was new; the newest release old enough to propose is older than the pin
        "https://registry.npmjs.org/youngpin": {"time": {"3.1.0": "2026-10-01T00:00:00Z",
                                                        "3.2.0": "2026-12-20T00:00:00Z"}},
    }


def proposal(k6):
    import propose_pins as pp
    tmp = tempfile.mkdtemp(prefix="moadix-r0101-")
    os.makedirs(os.path.join(tmp, "gate", "config"))
    with open(os.path.join(tmp, "gate", "config", "tools.yaml"), "w") as f:
        f.write(TOOLS)
    ans = answers(k6)
    old_repo, old_get = pp.REPO, pp.get
    pp.REPO, pp.get = tmp, (lambda url: ans[url])
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            pp.main(["--today", "2026-12-24"])
    finally:
        pp.REPO, pp.get = old_repo, old_get
    rows = {}
    for ln in buf.getvalue().splitlines():
        cells = [c.strip() for c in ln.strip("|").split("|")]
        if len(cells) == 4 and cells[0] not in ("Tool", "---"):
            rows[cells[0]] = cells
    return rows, buf.getvalue()


def test_pins():
    G = "pins"
    # k6: 2.3.0 is pinned; the project then published 1.8.3, a patch of the old major, more recently than 2.3.0
    k6 = [gh("v1.8.3", "2026-12-01"), gh("v2.3.0", "2026-11-02"), gh("v1.8.2", "2026-10-20"), gh("v2.2.0", "2026-10-01"),
          gh("v2.4.0-rc1", "2026-12-02", pre=True)]
    rows, text = proposal(k6)
    k = rows.get("k6") or []
    record(G, "k6 2.3.0 with 1.8.3 released later: no downgrade is proposed (the pin is current)",
           k and "proposed" not in k[3] and k[2] != "1.8.3", text)
    k6b = k6 + [gh("v2.4.0", "2026-12-05")]
    rows2, text2 = proposal(k6b)
    record(G, "... and 2.4.0, released 19 days before, is proposed: the highest version, not the latest date",
           (rows2.get("k6") or [""] * 4)[2] == "2.4.0" and "proposed" in rows2["k6"][3], text2)
    k6c = k6 + [gh("v2.5.0", "2026-12-20")]
    rows3, text3 = proposal(k6c)
    record(G, "... while 2.5.0, released 4 days before, is too young to propose",
           "proposed" not in (rows3.get("k6") or [""] * 4)[3], text3)
    record(G, "npm: lhci 0.15.1 -> 0.16.1 is proposed (0.17.0 is too young)",
           rows.get("lhci", [""] * 4)[2] == "0.16.1" and "proposed" in rows["lhci"][3], text)
    record(G, "pypi: pytm 1.4.0 is current",
           rows.get("pytm", [""] * 4)[2] == "1.4.0" and rows["pytm"][3] == "current", text)
    y = rows.get("youngpin") or [""] * 4
    record(G, "a pin newer than every release old enough to propose (3.2.0; newest old enough 3.1.0) is no "
              "downgrade proposal", "proposed" not in y[3] and "3.2.0" == y[1], text)
    diff = subprocess.run(["/usr/bin/git", "-C", REPO, "diff", "--stat", "v0.10.0", "v0.10.1", "--", "gate/config/tools.yaml"],
                          capture_output=True, text=True).stdout.strip()
    record(G, "no pin changes in 0.10.1: gate/config/tools.yaml is as tagged in v0.10.0", diff == "", diff)


def test_rules():
    G = "rules"
    from gate import state
    rr = state.recorded_rules
    record(G, "a line with its own rules replays under them", rr("REOPEN", {"rules": "0.10"}, False) == "0.10" and
           rr("REOPEN", {"rules": "0.9"}, True) == "0.9", "")
    record(G, "a line without rules, with no 0.10 line before it, replays under the 0.9 rules",
           rr("REOPEN", {"phase": "6b"}, False) == "0.9", "")
    record(G, "... and under 0.10 once a 0.10 line came before it", rr("REOPEN", {"phase": "6b"}, True) == "0.10", "")
    record(G, "lines only a 0.10 gate writes are 0.10 lines (INIT with risk, AUTO-CARRY, MIGRATE, RESTORE, a DECIDE "
              "with revoked)", all(rr(v, pl, False) == "0.10" for v, pl in (
                  ("INIT", {"risk": "none"}), ("AUTO-CARRY", {}), ("MIGRATE", {}), ("RESTORE", {}),
                  ("DECIDE", {"revoked": []}))), "")
    record(G, "a 0.9 INIT (no risk) and a 0.9 DECIDE are not", rr("INIT", {"product": "x"}, False) == "0.9" and
           rr("DECIDE", {"answers": []}, False) == "0.9", "")
    record(G, "an unknown rules value is not trusted: the line falls back to what came before it",
           rr("REOPEN", {"rules": "9.9"}, False) == "0.9", "")


GROUPS = [("pins", test_pins), ("rules", test_rules)]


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
    fails = sum(1 for _g, _n, ok in RESULTS if not ok)
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - fails, fails,
                                                                    time.time() - T0))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
