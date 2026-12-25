"""MOADIX upgrade suite (0.10.1): ledgers written by released gates replay to the same state on this one.

Run: /usr/bin/python3 tests/upgrade/run.py [tag ...]

For each baseline release, the suite builds that release's gate from its git tag in a fixture, drives a product with
it (INIT and REOPEN through its own prompt hook; APPROVE with carries, WAIVE, DECIDE with a reopen and a renewed
waiver as signed lines through the stub checker; AUTO-REOPEN as the gate's own journal entries, one countersigned and
one left pending), and records the state that release replays to. It then installs this repository's gate over it,
as an update does, and requires:

  - STATUS: INTEGRITY OK, with the lines this release adds (codes per phase, risk appetite);
  - the same phase.yaml, byte for byte, and the same replayed state (phases, carries, waivers, decisions, reopen
    cycles, the pending journal entry);
  - the rules each line was recorded under: a waiver the operator recorded under the 0.9 rules still holds
    auto-close; runs the gap critic took before run caps existed count toward no allowance;
  - one migration item for the waivers that expired before the update;
  - a line this gate records follows its own rules (a REOPEN holds the later closed phases) and carries them;
  - a real drift still fails: a changed phase.yaml, and a signed line whose rules were edited.

The baselines: v0.9.18 (the last 0.9 release: the ledgers of every product started before 0.10), and the newest
release tag older than this version (.claude-plugin/plugin.json), so each future release is checked against the one
before it. A missing tag fails the suite. Keep this suite for every release.

Fixtures only: throwaway repos under $TMPDIR, the stub checker, the engine double.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import io
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "lib"))
import fixtures  # noqa: E402

FIXED_BASELINES = ("v0.9.18",)
# the rules this repository's gate writes on every new line (0.11: "0.11"); old lines keep the rules they carry
CURRENT_RULES = __import__("re").search(r'^RULES = "([0-9.]+)"', open(os.path.join(REPO, "gate", "state.py")).read(),
                                        __import__("re").M).group(1)
SD = "." + "sdlc"
DRIVE = os.path.join(HERE, "drive.py")
RESULTS = []
T0 = time.time()
# One calendar day for the whole run (gate/clock.py honours it in fixture gate copies only).
os.environ["MOADIX_FIXTURE_TODAY"] = datetime.date.today().isoformat()


def record(group, name, ok, evidence=""):
    RESULTS.append((group, name, bool(ok)))
    print("%s  [%s] %s" % ("PASS" if ok else "FAIL", group, name))
    if not ok:
        print("      %s" % " ".join(str(evidence).split())[:1500])


def version_tuple(v):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", v)
    return tuple(int(x) for x in m.groups()) if m else None


def baselines():
    """v0.9.18 and the newest release tag older than this version."""
    with open(os.path.join(REPO, ".claude-plugin", "plugin.json")) as f:
        me = version_tuple(json.load(f)["version"])
    tags = subprocess.run([fixtures.GIT, "-C", REPO, "tag", "--list", "v*"], capture_output=True,
                          text=True).stdout.split()
    older = sorted((t for t in tags if version_tuple(t) and version_tuple(t) < me), key=version_tuple)
    out = list(FIXED_BASELINES)
    if older and older[-1] not in out:
        out.append(older[-1])
    return out


def extract(tag, dest):
    """The tag's gate/ under dest (git archive: the released bytes, not the work tree)."""
    r = subprocess.run([fixtures.GIT, "-C", REPO, "archive", "--format=tar", tag, "gate"], capture_output=True)
    if r.returncode != 0:
        return r.stderr.decode()[-300:]
    with tarfile.open(fileobj=io.BytesIO(r.stdout)) as t:
        t.extractall(dest)  # noqa: S202 - our own repository's tagged tree
    return None


def days(n):
    fixed = datetime.date(*(int(x) for x in os.environ["MOADIX_FIXTURE_TODAY"].split("-")))
    return (fixed + datetime.timedelta(days=n)).isoformat()


class Upgrade(object):
    def __init__(self, tag):
        self.tag = tag
        self.legacy = version_tuple(tag) < (0, 10, 0)  # recorded under the 0.9 rules
        self.E = fixtures.Env("up" + re.sub(r"\D", "", tag))
        self.src = os.path.join(self.E.base, "src-" + tag)
        os.makedirs(self.src)
        why = extract(tag, self.src)
        if why:
            raise RuntimeError("tag %s cannot be read: %s" % (tag, why))
        self.E.build(src=self.src)

    def drive(self, *args):
        r = subprocess.run([fixtures.PY, "-I", DRIVE, self.E.home] + [str(a) for a in args], capture_output=True,
                           text=True, env=self.E.env(), timeout=300)
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "error": (r.stdout + r.stderr)[-800:]}

    def line(self, p, pid, action, pl):
        d = self.drive("line", p, pid, self.E.fresh(), action, json.dumps(pl))
        if not d.get("ok") or d.get("problems"):
            raise RuntimeError("%s: %s" % (action, d))
        return d

    def install_head(self):
        """What an update does to the gate: this repository's gate/ replaces the installed one; .sdlc/ stays."""
        g = os.path.join(self.E.home, "gate")
        trusted = open(os.path.join(g, "config", "trusted-bin.yaml")).read()
        shutil.rmtree(g)
        shutil.copytree(os.path.join(REPO, "gate"), g, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(fixtures.LIB, "_testguard.py"), os.path.join(g, "_testguard.py"))
        with open(os.path.join(g, "config", "trusted-bin.yaml"), "w") as f:
            f.write(trusted)


def head(p):
    return subprocess.run([fixtures.GIT, "-C", p, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def approve(U, p, pid, label, **extra):
    pl = {"phase": label, "source_commit": head(p),
          "validation": {"verdict": "pass", "results": [], "digest": "sha256:fixture"}}
    pl.update(extra)
    U.line(p, pid, "APPROVE %s" % label, pl)


def carry(cid, frm, to):
    return {"id": cid, "from": frm, "to": to, "rule": "fixture", "class": "general", "severity": "MAJOR",
            "topic": cid, "quote": "the fixture's carried item %s" % cid, "citation": "sdlc/00-brd.md:1",
            "fix": "settle it in phase %s" % to}


def auto_reopen(p, target, issue):
    return {"phase": target, "from_phase": "9", "finding": issue, "why": "fixture", "issue": issue,
            "paths": ["sdlc/07-tasks.md"], "source_commit": head(p), "closed_commit": head(p), "budget": 3,
            "attempts": []}


def statuses(dump, labels):
    return {x["label"]: x["status"] for x in dump["state"]["product_phases"] if x["label"] in labels}


def inbox_items(p):
    path = os.path.join(p, SD, "inbox.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(x) for x in open(path).read().splitlines() if x.strip()]


def drive_product(U, G):
    """The product a released gate writes; returns (path, pid)."""
    E = U.E
    p = E.repo("prod", docs=("00-brd.md", "01-research.md"))
    pid = "upfx"
    ctx = E.init(p, pid)
    record(G, "%s: INIT through the released gate's prompt hook" % U.tag, "recorded" in ctx, ctx[-300:])
    U.line(p, pid, "WAIVE W-OLD", {"ids": ["W-OLD"], "expiry": days(-10), "owner": "operator", "reason": "fixture",
                                   "scope": "sdlc/00-brd.md", "source_commit": head(p)})
    for label in ("0", "1", "2", "3", "4"):
        approve(U, p, pid, label)
    approve(U, p, pid, "5", carries=[carry("CARRY-5-1", "5", "8")])
    approve(U, p, pid, "6")
    approve(U, p, pid, "6b")
    approve(U, p, pid, "7", carries=[carry("CARRY-7-1", "7", "9")])
    approve(U, p, pid, "8", carries_closed=["CARRY-5-1"])
    approve(U, p, pid, "9")
    # the operator's REOPEN of 6b with 7, 8 and 9 closed: task-tracker's ledger seq 96
    ctx = E.prompt(p, "REOPEN 6b the owner account changes %s" % E.fresh())
    record(G, "%s: REOPEN 6b recorded through the released gate's prompt hook, with 7, 8 and 9 closed" % U.tag,
           " recorded (ledger seq" in ctx, ctx[-400:])
    approve(U, p, pid, "6b")
    approve(U, p, pid, "7", carries=[carry("CARRY-7-2", "7", "9")])
    approve(U, p, pid, "8")
    # a DECIDE whose answer reopens 7 with 8 closed, and a waiver given in the answer
    U.line(p, pid, "DECIDE D-1=strict D-2=accept", {
        "answers": [{"id": "D-1", "key": "strict", "effect": "strict", "kind": "finding", "phase": "7"},
                    {"id": "D-2", "key": "accept", "effect": "waive", "kind": "finding", "phase": "9"}],
        "waivers": [{"id": "GC-9-3", "owner": "operator", "scope": "sdlc/09-security.md", "expiry": days(20),
                     "reason": "fixture", "phase": "9", "decided": "D-2"}],
        "reopen": {"phase": "7", "items": ["D-1"], "issues": ["GC-7-1"]},
        "source_commit": head(p)})
    approve(U, p, pid, "7")
    approve(U, p, pid, "8")
    # the gate's own AUTO-REOPEN of 7 from 9 with 8 closed, countersigned by the next line
    d = U.drive("journal", p, "AUTO-REOPEN 7", json.dumps(auto_reopen(p, "7", "GC-9-1")))
    record(G, "%s: the released gate journals an AUTO-REOPEN" % U.tag, d.get("ok") and not d.get("problems"), d)
    approve(U, p, pid, "7")
    approve(U, p, pid, "8")
    # a waiver the operator records while 9 is current: under the 0.9 rules it holds 9's auto-close
    U.line(p, pid, "WAIVE W-NOW", {"ids": ["W-NOW"], "expiry": days(30), "owner": "operator", "reason": "fixture",
                                   "scope": "sdlc/09-security.md", "source_commit": head(p)})
    # and one more AUTO-REOPEN, left pending in the journal when the gate is updated
    d = U.drive("journal", p, "AUTO-REOPEN 7", json.dumps(auto_reopen(p, "7", "GC-9-2")))
    record(G, "%s: a second AUTO-REOPEN is left pending in the journal" % U.tag, d.get("ok") and not d.get("problems"),
           d)
    return p, pid


def run_baseline(tag):
    G = tag
    U = Upgrade(tag)
    E = U.E
    try:
        p, pid = drive_product(U, G)
        base = U.drive("dump", p)
        record(G, "%s: the released gate's own STATUS is clean on its ledger" % tag, base.get("problems") == [],
               base.get("problems"))
        if U.legacy:
            record(G, "%s: under the 0.9 rules REOPEN 6b reset 8 and 9, and the pending AUTO-REOPEN reset 8" % tag,
                   statuses(base, ("7", "8", "9")) == {"7": "REOPENED", "8": "draft", "9": "draft"},
                   statuses(base, ("6b", "7", "8", "9")))

        time.sleep(1.1)
        t_up = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())  # journal entries from here on are this gate's
        U.install_head()
        new = U.drive("dump", p)
        record(G, "%s -> this gate: INTEGRITY OK (no drift, no refused journal entry)" % tag,
               new.get("problems") == [], new.get("problems"))
        record(G, "%s -> this gate: phase.yaml is the same, byte for byte" % tag,
               new.get("phase_yaml") == base.get("phase_yaml"),
               "".join(__import__("difflib").unified_diff(
                   (base.get("phase_yaml") or "").splitlines(True), (new.get("phase_yaml") or "").splitlines(True),
                   "released", "this gate"))[:1200])
        for key in ("current_phase", "product_phases", "_carries", "waivers", "_decisions", "_reopen_cycles",
                    "_reopen_history", "_prior_commits", "_auto_pending", "_auto_rejected", "_auto_reopen"):
            a, b = (base.get("state") or {}).get(key), (new.get("state") or {}).get(key)
            record(G, "%s -> this gate: the same %s" % (tag, key.lstrip("_").replace("_", " ")), a == b,
                   "released %s | this gate %s" % (json.dumps(a, sort_keys=True)[:600],
                                                   json.dumps(b, sort_keys=True)[:600]))

        ctx = E.prompt(p, "STATUS")
        record(G, "%s -> this gate: STATUS says INTEGRITY OK" % tag, "INTEGRITY OK" in ctx, ctx[:400])
        record(G, "%s -> this gate: STATUS has the codes per phase and the risk appetite lines" % tag,
               "Codes per phase" in ctx and "Risk appetite" in ctx, ctx[-600:])

        wh = U.drive("waiver-hold", p, "9")
        if U.legacy:
            record(G, "%s -> this gate: W-NOW, recorded by WAIVE under the 0.9 rules, still holds 9's auto-close" % tag,
                   any("W-NOW" in r for r in wh.get("reasons") or []), wh)
        else:
            record(G, "%s -> this gate: W-NOW, recorded under the 0.10 rules, does not hold 9's auto-close" % tag,
                   not wh.get("reasons") and any(x.get("id") == "W-NOW" for x in wh.get("relied") or []), wh)
        record(G, "%s -> this gate: a DECIDE answer's waiver never holds auto-close" % tag,
               not any("GC-9-3" in r for r in wh.get("reasons") or []), wh)

        old_runs = {"runs": [{"n": 1}, {"n": 2}, {"n": 3}, {"n": 4}]}
        rc = U.drive("runcap", p, "9", json.dumps(old_runs))
        s = rc.get("status") or {}
        record(G, "%s -> this gate: 4 gap-critic runs taken before run caps existed count toward no allowance" % tag,
               s.get("used") == 0 and s.get("left") == s.get("allowance") and s.get("allowance", 0) >= 1, rc)
        rc1 = U.drive("runcap", p, "1", json.dumps(old_runs))
        s1 = rc1.get("status") or {}
        record(G, "%s -> this gate: ... in a phase never reopened too (phase 1, first epoch: none used, none at cap)" %
               tag, s1.get("first_epoch") is True and s1.get("used") == 0 and s1.get("left") == s1.get("allowance"),
               rc1)
        tagged = {"runs": old_runs["runs"] + [{"n": 5, "epoch": s.get("epoch")}]}
        rc2 = U.drive("runcap", p, "9", json.dumps(tagged))
        record(G, "%s -> this gate: ... while a run tagged with the current epoch counts" % tag,
               (rc2.get("status") or {}).get("used") == 1, rc2)

        E.stop(p)
        mig = []
        for _ in range(40):
            mig = [i for i in inbox_items(p) if i.get("kind") == "waiver-migration"]
            if mig:
                break
            time.sleep(0.25)
        record(G, "%s -> this gate: one migration item for the waivers that expired before the update (W-OLD)" % tag,
               len(mig) == 1 and mig[0].get("waivers") == ["W-OLD"], [(i.get("kind"), i.get("waivers")) for i in mig])

        # a line this gate records follows its own rules: REOPEN 5 holds the closed 6 and 6b
        ctx = E.prompt(p, "REOPEN 5 the store changes %s" % E.fresh())
        after = U.drive("dump", p)
        record(G, "%s -> this gate: a REOPEN it records holds the later closed phases (6, 6b HELD)" % tag,
               " recorded (ledger seq" in ctx and statuses(after, ("6", "6b")) == {"6": "HELD", "6b": "HELD"} and
               after.get("problems") == [], (ctx[-300:], statuses(after, ("5", "6", "6b", "7")), after.get("problems")))
        sys.path.insert(0, REPO)
        from gate import ledgersig  # 0.11 (item 4): lines the released gate wrote are countersigned after the update
        sigs = ledgersig.read_sigs(p)
        bad = ledgersig.verify_items([(i, ln["hash"], sigs.get(i)) for i, ln in enumerate(E.ledger(p), 1)],
                                     ledgersig.pems(p))
        record(G, "%s -> this gate: every line, the released gate's included, is countersigned and verifies by public "
                  "key" % tag, not ledgersig.missing(p) and not bad, (ledgersig.missing(p), bad[:3]))
        body, pl = E.payload(p, len(E.ledger(p)))
        record(G, "%s -> this gate: ... and the line carries its rules, signed with it" % tag,
               body["action"].startswith("REOPEN 5") and pl.get("rules") == CURRENT_RULES, (body["action"], pl.get("rules")))
        auto_dir = os.path.join(p, SD, "auto-signed")
        signed = []
        for name in sorted(os.listdir(auto_dir)) if os.path.isdir(auto_dir) else []:
            signed += [json.loads(x) for x in open(os.path.join(auto_dir, name)).read().splitlines() if x.strip()]
        d = U.drive("journal", p, "CLEAN", json.dumps({"commit": head(p), "removed": [], "restored": []}))
        jpath = os.path.join(p, SD, "auto.jsonl")
        pend = [json.loads(x) for x in open(jpath).read().splitlines() if x.strip()] if os.path.exists(jpath) else []
        mine = [j for j in signed + pend if str(j.get("ts")) >= t_up]
        record(G, "%s -> this gate: the journal entries it wrote after the update carry their rules too" % tag,
               d.get("ok") and not d.get("problems") and any(j.get("action") == "CLEAN" for j in mine) and
               all((j.get("payload") or {}).get("rules") == CURRENT_RULES for j in mine),
               (d, [(j.get("action"), j.get("ts"), (j.get("payload") or {}).get("rules")) for j in signed + pend][-6:]))

        # a real drift still fails
        phase = os.path.join(p, SD, "phase.yaml")
        good = open(phase).read()
        bad = good.replace("status: APPROVED", "status: draft", 1)
        with open(phase, "w") as f:
            f.write(bad)
        ctx = E.prompt(p, "STATUS")
        record(G, "%s -> this gate: a changed phase.yaml is still drift" % tag,
               bad != good and "INTEGRITY FAILURE" in ctx and "drift" in ctx, ctx[:300])
        with open(phase, "w") as f:
            f.write(good)
        # the rules of a signed line cannot be changed: line 3 (a 0.9-era line) claims the 0.10 rules
        led = os.path.join(p, SD, "ledger.jsonl")
        lines = open(led).read().splitlines(True)
        rec = json.loads(lines[2])
        body = json.loads(rec["body"])
        pl = json.loads(base64.b64decode(body["payload_b64"]).decode())
        body["payload_b64"] = base64.b64encode(json.dumps(dict(pl, rules="0.10"), sort_keys=True).encode()).decode()
        rec["body"] = json.dumps(body, separators=(",", ":"))
        rec["hash"] = hashlib.sha256(rec["body"].encode()).hexdigest()
        forged = list(lines)
        forged[2] = json.dumps(rec, separators=(",", ":")) + "\n"
        with open(led, "w") as f:
            f.write("".join(forged))
        ctx = E.prompt(p, "STATUS")
        record(G, "%s -> this gate: a signed line whose rules were edited fails the signature check" % tag,
               "INTEGRITY FAILURE" in ctx and "signature invalid" in ctx, ctx[:400])
        with open(led, "w") as f:
            f.write("".join(lines))
        ctx = E.prompt(p, "STATUS")
        record(G, "%s -> this gate: with the ledger and phase.yaml put back, INTEGRITY OK again" % tag,
               "INTEGRITY OK" in ctx, ctx[:300])
    finally:
        E.remove()


def main():
    want = sys.argv[1:] or None
    try:
        tags = baselines()
    except Exception as e:  # noqa: BLE001
        record("baselines", "the baselines can be listed", False, e)
        tags = []
    record("baselines", "the baselines: %s (v0.9.18 and the release before this one)" % ", ".join(tags),
           len(tags) >= 1 and tags[0] == "v0.9.18", tags)
    for tag in tags:
        if want and tag not in want:
            continue
        try:
            run_baseline(tag)
        except Exception as e:  # a missing piece fails its baseline, not the suite
            import traceback
            record(tag, "the baseline ran to the end", False, "%s: %s %s" % (type(e).__name__, e,
                                                                            traceback.format_exc()[-800:]))
    fails = sum(1 for _g, _n, ok in RESULTS if not ok)
    print("\n%d checks, %d passed, %d failed, 0 skipped (%d s)" % (len(RESULTS), len(RESULTS) - fails, fails,
                                                                    time.time() - T0))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
