#!/usr/bin/python3
"""Accept reviewed tool-pin bumps (0.11 item 6). Run by the operator in Terminal, from the MOADIX repo:

    /usr/bin/python3 managed/accept_pins.py name=version [name=version ...] [--today YYYY-MM-DD]

For each named tool in gate/config/tools.yaml:
  binary/archive  the version in its URLs is replaced and every asset's sha256 is taken from the release's OWN
                  checksum file (an asset named *checksums*.txt or *SHA256SUMS*); an asset the file does not list,
                  or a release without such a file, is refused and nothing is written
  npm             tools/npm/<name>/package.json pins the version; package-lock.json is regenerated with
                  `npm install --package-lock-only --ignore-scripts --before=<cutoff>` (integrity hashes from the
                  registry)
  pypi            tools/py/<name>/requirements.in pins the version; requirements.txt is regenerated with
                  `uv pip compile --generate-hashes --only-binary :all: --exclude-newer <cutoff> --python-version <py>`
The cutoff is today minus propose_pins' MIN_AGE_DAYS (14): it holds for the whole dependency tree, not only the named
package (the operator's review of 2026-12-26, point 5), so no package published in the last 14 days enters a lock. A
pinned version newer than the cutoff cannot be resolved, and the tool is refused.
Copies of a lock in gate/config/locks/<name>/ (the confined runner's) are replaced with the new lock. `reviewed:` is
set to today. Everything is computed first and written only if every tool succeeded. It never runs package code.
Afterwards: git diff, then the tool suite (tests/tools/run.py) as INSTALL says.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(REPO, "gate", "v1"))
import hlib  # noqa: E402

sys.path.insert(0, os.path.join(REPO, "managed"))
from propose_pins import MIN_AGE_DAYS  # noqa: E402  (one number for the proposal and the locks)

TOOLS_YAML = os.path.join(REPO, "gate", "config", "tools.yaml")
# Files that name a tool's install directory (<name>-<version>) or its pinned version; rewritten with the pins.
FOLLOW = ["managed/install.sh", ".claude-plugin/plugin.json", "tests/inc6/run.py", "tests/inc7/run.py",
          "tests/tools/run.py"]
UA = {"User-Agent": "moadix-accept-pins/1"}
CHECKSUM = re.compile(r"(checksums?(\.txt)?|sha256sums?(\.txt)?)$", re.I)


def get(url, as_json=False):
    req = urllib.request.Request(url, headers=dict(UA, Accept="application/vnd.github+json") if as_json else UA)
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (https URLs from tools.yaml and api.github.com)
        data = r.read()
    return json.loads(data) if as_json else data.decode()


def which(name):
    for d in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"):
        if os.path.exists(os.path.join(d, name)):
            return os.path.join(d, name)
    sys.exit("REFUSED: %s is not installed in a trusted directory" % name)


def block(text, name):
    """(start, end) of the tool's block in tools.yaml."""
    m = re.search(r"^  - name: %s\n" % re.escape(name), text, re.M)
    if not m:
        sys.exit("REFUSED: %s is not in tools.yaml" % name)
    n = re.search(r"^  - name: ", text[m.end():], re.M)
    return m.start(), (m.end() + n.start()) if n else len(text)


def accept_asset(t, new, blk, cutoff):
    """0.11 advisor review, point 6: a binary or archive release is held to the same cutoff as the npm and PyPI
    trees: its published_at, and the upload time of every asset used (the checksum file and each pinned file), since
    an asset can be added or replaced after the release was published."""
    old = str(t["version"])
    urls = [a["url"] for a in t["assets"].values()]
    m = re.match(r"^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/", urls[0])
    if not m:
        sys.exit("REFUSED: %s is not downloaded from GitHub releases; bump it by hand" % t["name"])
    repo, tag = m.group(1), m.group(2).replace(old, new)
    rel = get("https://api.github.com/repos/%s/releases/tags/%s" % (repo, tag), as_json=True)
    if rel.get("prerelease") or rel.get("draft"):
        sys.exit("REFUSED: %s %s is a prerelease or a draft" % (t["name"], new))

    def too_new(when, what):
        if not when or str(when)[:10] > cutoff:
            sys.exit("REFUSED: %s %s: %s at %s, after the cutoff %s (releases must be at least %d days old)" % (
                t["name"], new, what, when or "an unknown time", cutoff, MIN_AGE_DAYS))
    too_new(rel.get("published_at"), "published")
    sums = [a for a in rel.get("assets") or [] if CHECKSUM.search(a["name"])]
    for a in sums:
        too_new(max(str(a.get("created_at") or ""), str(a.get("updated_at") or "")) or None,
                "its checksum file %s was uploaded" % a["name"])
    by_name = {a["name"]: a for a in rel.get("assets") or []}
    if not sums:
        sys.exit("REFUSED: %s %s has no checksum file among its release assets" % (t["name"], new))
    table = {}
    for a in sums:
        for ln in get(a["browser_download_url"]).splitlines():
            parts = ln.split()
            if len(parts) == 2 and re.match(r"^[0-9a-f]{64}$", parts[0]):
                table[parts[1].lstrip("*")] = parts[0]
    out = blk.replace(old, new)
    for u in urls:
        nu = u.replace(old, new)
        fn = nu.rsplit("/", 1)[1]
        if fn not in table:
            sys.exit("REFUSED: %s: %s is not listed in the release's checksum file" % (t["name"], fn))
        if fn in by_name:
            a = by_name[fn]
            too_new(max(str(a.get("created_at") or ""), str(a.get("updated_at") or "")) or None,
                    "its asset %s was uploaded" % fn)
        out = re.sub(r"(url: %s\n\s+sha256: )[0-9a-f]{64}" % re.escape(nu), r"\g<1>" + table[fn], out)
        if table[fn] not in out:
            sys.exit("REFUSED: %s: could not place the sha256 of %s" % (t["name"], fn))
    return out, {}


def accept_npm(t, new, blk, work, cutoff):
    src = os.path.join(REPO, os.path.dirname(str(t["lock"])))
    d = os.path.join(work, "npm-" + t["name"])
    os.makedirs(d)
    pj = json.load(open(os.path.join(src, "package.json")))
    pj["dependencies"][t["package"]] = new
    with open(os.path.join(d, "package.json"), "w") as f:
        f.write(json.dumps(pj, indent=2) + "\n")
    r = subprocess.run([which("npm"), "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
                        "--before=%sT00:00:00Z" % cutoff], cwd=d, capture_output=True, text=True)
    if r.returncode:
        sys.exit("REFUSED: %s: npm could not lock %s@%s with nothing newer than %s: %s" % (
            t["name"], t["package"], new, cutoff, r.stderr[-400:]))
    return blk.replace("version: %s\n" % t["version"], "version: %s\n" % new, 1), {
        os.path.join(src, f): os.path.join(d, f) for f in ("package.json", "package-lock.json")}


def accept_pypi(t, new, blk, work, cutoff):
    lock = os.path.join(REPO, str(t["lock"]))
    src = os.path.dirname(lock)
    d = os.path.join(work, "py-" + t["name"])
    os.makedirs(d)
    pkg = t.get("package") or t["name"]
    with open(os.path.join(d, "requirements.in"), "w") as f:
        f.write("%s==%s\n" % (pkg, new))
    r = subprocess.run([which("uv"), "pip", "compile", "--generate-hashes", "--only-binary", ":all:", "--no-header",
                        "--exclude-newer", "%sT00:00:00Z" % cutoff, "--python-version", str(t.get("python") or "3.12"), "-o", os.path.join(d, "requirements.txt"),
                        os.path.join(d, "requirements.in")], capture_output=True, text=True)
    if r.returncode:
        sys.exit("REFUSED: %s: uv could not lock %s==%s with nothing newer than %s: %s" % (
            t["name"], pkg, new, cutoff, r.stderr[-400:]))
    return blk.replace("version: %s\n" % t["version"], "version: %s\n" % new, 1), {
        os.path.join(src, f): os.path.join(d, f) for f in ("requirements.in", "requirements.txt")}


def main(argv):
    today = datetime.date.today().isoformat()
    if "--today" in argv:
        k = argv.index("--today")
        today = argv[k + 1]
        del argv[k:k + 2]
    cutoff = (datetime.date.fromisoformat(today) - datetime.timedelta(days=MIN_AGE_DAYS)).isoformat()
    want = dict(a.split("=", 1) for a in argv)
    if not want:
        sys.exit(__doc__)
    tools = {t["name"]: t for t in hlib.load_yaml(TOOLS_YAML)["tools"]}
    text = open(TOOLS_YAML).read()
    files = {}
    with tempfile.TemporaryDirectory() as work:
        for name, new in want.items():
            if not re.match(r"^\d+(\.\d+)*$", new):
                sys.exit("REFUSED: %s: %r is not a release version" % (name, new))
            t = tools.get(name) or sys.exit("REFUSED: %s is not in tools.yaml" % name)
            a, b = block(text, name)
            kind = t["kind"]
            if kind in ("binary", "archive"):
                nb, fs = accept_asset(t, new, text[a:b], cutoff)
            elif kind == "npm":
                nb, fs = accept_npm(t, new, text[a:b], work, cutoff)
            elif kind == "pypi":
                nb, fs = accept_pypi(t, new, text[a:b], work, cutoff)
            else:
                sys.exit("REFUSED: %s: unknown kind %s" % (name, kind))
            text = text[:a] + nb + text[b:]
            for dst, srcf in fs.items():
                files[dst] = open(srcf).read()
                copy = os.path.join(REPO, "gate", "config", "locks", name, os.path.basename(dst))
                if os.path.exists(copy) and not dst.endswith(".in"):
                    files[copy] = files[dst]
            print("%-20s %s -> %s" % (name, t["version"], new))
        text = re.sub(r"^reviewed: \S+$", "reviewed: %s" % today, text, count=1, flags=re.M)
        with open(TOOLS_YAML + ".tmp", "w") as f:
            f.write(text)
        got = {t["name"]: str(t["version"]) for t in hlib.load_yaml(TOOLS_YAML + ".tmp")["tools"]}
        if any(got.get(n) != v for n, v in want.items()):
            os.unlink(TOOLS_YAML + ".tmp")
            sys.exit("REFUSED: the rewritten tools.yaml does not read back with the new versions; nothing written")
        for rel in FOLLOW:  # <name>-<old> install paths, "<name>": "<old>" pins, "<Name> <old>" in test titles
            fp = os.path.join(REPO, rel)
            if not os.path.exists(fp):
                continue
            body = files.get(fp) or open(fp).read()
            new_body = body
            for name, new in want.items():
                old = str(tools[name]["version"])
                new_body = new_body.replace("%s-%s" % (name, old), "%s-%s" % (name, new))
                new_body = new_body.replace('"%s": "%s"' % (name, old), '"%s": "%s"' % (name, new))
            if new_body != body:
                files[fp] = new_body
        for dst, data in files.items():
            with open(dst, "w") as f:
                f.write(data)
        os.replace(TOOLS_YAML + ".tmp", TOOLS_YAML)
    print("written: gate/config/tools.yaml (reviewed %s) and %d file(s):" % (today, len(files)))
    for dst in sorted(files):
        print("  " + os.path.relpath(dst, REPO))
    print("THIRD-PARTY.md is not rewritten: its licence rows come from the new locks (see INSTALL). Next: git diff, "
          "then the suites.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
