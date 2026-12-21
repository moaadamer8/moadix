"""0.9.4 (round 0.9 increment 4, ruled 2026-12-04; task-tracker MF-81, MF-82): pins.

Two parts.

The stale-pin preflight (the gate's). Before a validator run that builds an image (an executing gate, check-trivy),
the worker reads every `apk add name=version` and `apt-get install name=version` of the product's Dockerfiles at
HEAD and looks each one up in its branch's package index. A pin the index no longer has stops the run before
anything builds: the result names the package, the pinned version and the versions the index has now. The index
comes only from the hosts the build proxy allows (confined.OS_PACKAGE_HOSTS), over https, cached for a few hours.
The branch is read from the stage's FROM (alpine:3.20, node:22-alpine3.20, debian:bookworm-slim, ...) or, when
the tag does not say, from the image itself when the FROM is pinned by digest (its /etc/os-release, read without
running it; 0.9.8, GF-2), or from a `# moadix-os: alpine v3.20` / `# moadix-os: debian bookworm` line in the stage,
which overrides and must agree with the image. A pin
whose branch cannot be told, or an index that cannot be fetched, is noted and does not stop the run (the build
itself is the final check). The same run checks the helper's proposal below: a pin it names must be at its current
or its proposed version at HEAD.

The update helper (the agent's). `python3 -I "${CLAUDE_PLUGIN_ROOT}/gate/pins.py" propose .` writes
`.sdlc-proposals/pins.yaml`: for each OS package pin, each exact npm dependency in package.json and each FROM
pinned by digest, the current pin, the proposed one and its basis. It changes nothing else. The agent applies a
proposal in its own commit (the fix lane after phase 7); ADOPT does not write product files (ruled 2026-12-04).
Gate tool pins are MOADIX's: managed/propose_pins.py proposes those for a MOADIX release.
"""
import hashlib
import io
import json
import lzma
import os
import platform
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

GATE = os.path.dirname(os.path.realpath(__file__))
if os.path.dirname(GATE) not in sys.path:
    sys.path.insert(0, os.path.dirname(GATE))

from gate import confined, state  # noqa: E402

PROPOSAL = "pins.yaml"  # under .sdlc-proposals/: read by the gate, never adopted (gate/adopt.py pending)
INDEX_TTL_S = 3600  # 0.10 (item 8, MF-101): an hour, and a pin the cached index lacks is checked against a fresh one
FETCHED_AT: dict = {}  # url: when the index in use was fetched
MAX_INDEX_BYTES = 96 * 1024 * 1024
OS_DIRECTIVE = re.compile(r"(?im)^\s*#\s*moadix-os:\s*(alpine|debian)\s+(\S+)\s*$")
DEBIAN = ("buster", "bullseye", "bookworm", "trixie", "forky")
NPM_MIN_AGE_DAYS = 14  # as managed/propose_pins.py: a release at least two weeks old
UA = {"User-Agent": "moadix-pins/1"}


class Unavailable(Exception):
    pass


def _git(root, *args):
    p = subprocess.run([state.GIT, "-C", root] + list(args), capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise Unavailable("git %s failed" % args[0])
    return p.stdout


def dockerfiles(root):
    return [f for f in _git(root, "ls-files").splitlines()
            if re.search(r"(?:^|/)(?:Dockerfile[^/]*|[^/]+\.Dockerfile)$", f)]


# ---------------------------------------------------------------- the stage's OS
def _os_of_ref(ref):
    """(dist, branch) from an image reference's tag, else None."""
    ref = ref.split("@", 1)[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    base = name.rsplit("/", 1)[-1]
    m = re.search(r"alpine(\d+\.\d+)", tag)
    if m:
        return "alpine", "v" + m.group(1)
    if base == "alpine":
        m = re.match(r"^(\d+\.\d+)", tag)
        return ("alpine", "v" + m.group(1)) if m else None
    for code in DEBIAN:
        if re.search(r"(?:^|-)%s(?:-|$)" % code, tag):
            return "debian", code
    return None


def parse_os_release(text):
    """(dist, branch) from an os-release file (or /etc/alpine-release's bare version), else None."""
    kv = {}
    for ln in (text or "").splitlines():
        m = re.match(r'^\s*([A-Z_]+)\s*=\s*"?([^"\n]*)"?\s*$', ln)
        if m:
            kv[m.group(1)] = m.group(2).strip()
    if not kv:
        m = re.match(r"^\s*(\d+)\.(\d+)", text or "")  # /etc/alpine-release
        return ("alpine", "v%s.%s" % (m.group(1), m.group(2))) if m else None
    ids = {kv.get("ID", "").lower()} | set(kv.get("ID_LIKE", "").lower().split())
    if kv.get("ID", "").lower() == "alpine":
        m = re.match(r"^(\d+)\.(\d+)", kv.get("VERSION_ID", ""))
        return ("alpine", "v%s.%s" % (m.group(1), m.group(2))) if m else None
    if "debian" in ids and kv.get("VERSION_CODENAME", "") in DEBIAN and kv.get("ID", "").lower() == "debian":
        return "debian", kv["VERSION_CODENAME"]
    return None


IMAGE_OS: dict = {}  # digest -> (dist, branch) or None, for this process


def image_os(ref):
    """0.9.7+ (GF-2, 0.9.8): (dist, branch) read from a FROM pinned by digest, from the image's own /etc/os-release
    (else /usr/lib/os-release, else /etc/alpine-release), without running it: `docker create` (the engine pulls it;
    the build needs it anyway), `docker cp` of the file, `docker rm`. A pinned digest never changes, so the answer is
    cached on disk by digest with no expiry. None when it cannot be read (no engine, no such file). A fixture gate
    reads $MOADIX_FIXTURE_OSRELEASE/<digest hex> and never uses the engine."""
    m = re.search(r"@sha256:([0-9a-f]{64})$", ref or "")
    if not m:
        return None
    dg = m.group(1)
    if dg in IMAGE_OS:
        return IMAGE_OS[dg]
    if _fixture():
        d = os.environ.get("MOADIX_FIXTURE_OSRELEASE")
        p = os.path.join(d, dg) if d else None
        IMAGE_OS[dg] = None
        if p and os.path.exists(p):
            with open(p) as f:
                IMAGE_OS[dg] = parse_os_release(f.read())
        return IMAGE_OS[dg]
    cf = os.path.join(_cache_dir(), "os-" + dg + ".json")
    try:
        with open(cf) as f:
            got = json.load(f).get("os")
        IMAGE_OS[dg] = tuple(got) if got else None
        return IMAGE_OS[dg]
    except (OSError, ValueError):
        pass
    got = _read_os_release(ref)
    IMAGE_OS[dg] = got
    if got:
        with open(cf + ".tmp", "w") as f:
            json.dump({"ref": ref, "os": list(got)}, f)
        os.replace(cf + ".tmp", cf)
    return got


def _read_os_release(ref):
    d = confined.engine()
    if not d:
        return None
    lab = ["--label", "moadix.owner=gate", "--label", "moadix.pid=%d" % os.getpid(),
           "--label", "moadix.started=%d" % int(time.time())]
    try:
        p = subprocess.run([d, "create", "--network", "none"] + lab + [ref, "true"], capture_output=True, text=True,
                           timeout=600)
        cid = p.stdout.strip().splitlines()[-1] if p.returncode == 0 and p.stdout.strip() else None
        if not cid:
            return None
        try:
            for path in ("/etc/os-release", "/usr/lib/os-release", "/etc/alpine-release"):
                c = subprocess.run([d, "cp", "-L", "%s:%s" % (cid, path), "-"], capture_output=True, timeout=60)
                if c.returncode != 0:
                    continue
                with tarfile.open(fileobj=io.BytesIO(c.stdout)) as tf:
                    mem = next((x for x in tf.getmembers() if x.isfile()), None)
                    text = tf.extractfile(mem).read(65536).decode("utf-8", "replace") if mem else ""
                got = parse_os_release(text)
                if got:
                    return got
        finally:
            subprocess.run([d, "rm", "-f", "--volumes", cid], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError, tarfile.TarError):
        return None
    return None


def stages(text):
    """[(first line, last line, base ref, (dist, branch) or None, mismatch or None)] of a Dockerfile. 0.9.8 (GF-2):
    when the tag does not name the branch and the FROM is pinned by digest, the branch is read from the image's own
    os-release; a `# moadix-os:` line still overrides it, and one that disagrees with the image is the mismatch."""
    ins = confined.dockerfile_instructions(text)
    froms = [(ln, rest) for ln, kw, rest in ins if kw == "FROM"]
    lines = text.splitlines()
    out, alias = [], {}
    for i, (ln, rest) in enumerate(froms):
        m = re.match(r"(?i)(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", rest.strip())
        ref, name = (m.group(1), m.group(2)) if m else (rest.strip(), None)
        end = froms[i + 1][0] - 1 if i + 1 < len(froms) else len(lines)
        body = "\n".join(lines[ln - 1:end])
        d = OS_DIRECTIVE.search(body)
        inherited = alias.get(ref.lower())
        tagged = inherited or _os_of_ref(ref)
        seen = None if tagged else image_os(ref)
        mismatch = None
        if d:
            dist, br = d.group(1).lower(), d.group(2)
            osb = (dist, br if dist == "debian" or br.startswith("v") else "v" + br)
            if seen and tuple(seen) != osb:
                mismatch = "its `# moadix-os: %s %s` line says %s %s, but the pinned image's os-release says %s %s" % (
                    d.group(1), d.group(2), osb[0], osb[1], seen[0], seen[1])
        else:
            osb = tagged or seen
        if name:
            alias[name.lower()] = osb
        out.append((ln, end, ref, osb, mismatch))
    return out


def os_pins(root, rev="HEAD"):
    """[{file, line, family, name, version, os}] of every exactly pinned OS package at `rev`."""
    out = []
    for f in dockerfiles(root):
        text = _git(root, "show", "%s:%s" % (rev, f))
        pins = []
        confined.os_package_problems(text, None, pins)
        st = stages(text)
        for line, fam, name, ver in pins:
            s = next((s for s in st if s[0] <= line <= s[1]), None)
            osb, mismatch = (s[3], s[4]) if s else (None, None)
            if osb and osb[0] != ("alpine" if fam == "apk" else "debian"):
                osb = None  # an apk pin in a Debian stage (or the reverse): the branch is not known
            out.append({"file": f, "line": line, "family": fam, "name": name, "version": ver, "os": osb,
                        "mismatch": mismatch, "from": s[2] if s else None})
    return out


# ---------------------------------------------------------------- package indexes
def arch():
    m = platform.machine().lower()
    return {"apk": "aarch64", "apt": "arm64"} if m in ("arm64", "aarch64") else {"apk": "x86_64", "apt": "amd64"}


def index_urls(dist, branch):
    a = arch()
    if dist == "alpine":
        return ["https://dl-cdn.alpinelinux.org/alpine/%s/%s/%s/APKINDEX.tar.gz" % (branch, repo, a["apk"])
                for repo in ("main", "community")]
    return ["https://deb.debian.org/debian/dists/%s/main/binary-%s/Packages.xz" % (branch, a["apt"]),
            "https://deb.debian.org/debian/dists/%s-updates/main/binary-%s/Packages.xz" % (branch, a["apt"]),
            "https://security.debian.org/debian-security/dists/%s-security/main/binary-%s/Packages.xz" % (
                branch, a["apt"])]


def _fixture():
    return os.path.exists(os.path.join(GATE, "_testguard.py"))


def fetch(url, hosts=None):
    """The bytes at an https URL on an allowed host (the build proxy's list by default). A test fixture reads
    $MOADIX_FIXTURE_INDEX/<the URL with every other character made _> and never the network."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or u.hostname not in (hosts or confined.OS_PACKAGE_HOSTS):
        raise Unavailable("%s is not on the allowlist (%s)" % (u.hostname, ", ".join(hosts or
                                                                                   confined.OS_PACKAGE_HOSTS)))
    if _fixture():
        d = os.environ.get("MOADIX_FIXTURE_INDEX")
        p = os.path.join(d, re.sub(r"[^A-Za-z0-9.-]", "_", url)) if d else None
        if not p or not os.path.exists(p):
            raise Unavailable("fixture: no index for %s" % url)
        with open(p, "rb") as f:
            return f.read()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:  # noqa: S310
            data = r.read(MAX_INDEX_BYTES + 1)
    except (urllib.error.URLError, OSError) as e:
        raise Unavailable("%s could not be fetched: %s" % (url, e)) from None
    if len(data) > MAX_INDEX_BYTES:
        raise Unavailable("%s is larger than %d bytes" % (url, MAX_INDEX_BYTES))
    return data


def parse_apkindex(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        m = tf.extractfile("APKINDEX")
        text = m.read().decode("utf-8", "replace") if m else ""
    out, name = {}, None
    for ln in text.splitlines():
        if ln.startswith("P:"):
            name = ln[2:].strip()
        elif ln.startswith("V:") and name:
            out.setdefault(name, []).append(ln[2:].strip())
        elif not ln.strip():
            name = None
    return out


def parse_packages(data):
    text = lzma.decompress(data).decode("utf-8", "replace") if data[:6] == b"\xfd7zXZ\x00" else \
        data.decode("utf-8", "replace")
    out, name = {}, None
    for ln in text.splitlines():
        if ln.startswith("Package:"):
            name = ln.split(":", 1)[1].strip()
        elif ln.startswith("Version:") and name:
            out.setdefault(name, []).append(ln.split(":", 1)[1].strip())
        elif not ln.strip():
            name = None
    return out


def _cache_dir():
    sys.path.insert(0, os.path.join(GATE, "v1"))
    import toolrun
    return toolrun.cache_dir("os-index")


def cache_file(url):
    return os.path.join(_cache_dir(), hashlib.sha256(url.encode()).hexdigest()[:24] + ".json")


def _use_cache():
    return not _fixture() or bool(os.environ.get("MOADIX_FIXTURE_INDEX_CACHE"))


def fetched_text(entries):
    """`index fetched 16:20Z`: the oldest fetch time of the index entries in use."""
    ts = [FETCHED_AT[u] for u, _i in entries or [] if u in FETCHED_AT]
    return "index fetched %s" % time.strftime("%H:%MZ", time.gmtime(min(ts))) if ts else "index fetch time unknown"


def index(dist, branch, fresh=False):
    """[(url, {name: [versions]})] for the branch, newest source first (security, updates, main for Debian).
    Raises Unavailable when no source could be read. `fresh` skips the cache (0.10, MF-101)."""
    urls = index_urls(dist, branch)
    if dist == "debian":
        urls = list(reversed(urls))
    out, errs = [], []
    for url in urls:
        cf = cache_file(url)
        try:
            with open(cf) as f:
                c = json.load(f)
            if not fresh and time.time() - c["at"] < INDEX_TTL_S and _use_cache():
                out.append((url, c["index"]))
                FETCHED_AT[url] = c["at"]
                continue
        except (OSError, ValueError, KeyError):
            pass
        try:
            data = fetch(url)
            idx = parse_apkindex(data) if dist == "alpine" else parse_packages(data)
        except Unavailable as e:
            errs.append(str(e))
            continue
        except (tarfile.TarError, lzma.LZMAError, OSError, EOFError) as e:
            errs.append("%s could not be read: %s" % (url, e))
            continue
        now = time.time()
        with open(cf + ".tmp", "w") as f:
            json.dump({"at": now, "url": url, "index": idx}, f)
        os.replace(cf + ".tmp", cf)
        FETCHED_AT[url] = now
        out.append((url, idx))
    if not out:
        raise Unavailable("; ".join(errs) or "no index")
    return out


# ---------------------------------------------------------------- the preflight
def preflight(root, fresh=False):
    """(problems, notes). A problem is a pin the index does not have, or a pin the helper's proposal names at a
    version that is neither its current nor its proposed one, or (0.10, item 8) a FROM digest the registry no
    longer has. A pin the cached index lacks is looked up again in a freshly fetched index before it is reported
    (MF-101); each line names the index's fetch time."""
    problems, notes, cache, refetched = [], [], {}, set()
    problems += digest_problems(root, notes)
    for p in os_pins(root):
        where = "%s:%d %s %s=%s" % (p["file"], p["line"], "apk add" if p["family"] == "apk" else "apt-get install",
                                    p["name"], p["version"])
        if p.get("mismatch"):  # 0.9.8 (GF-2): a hand-kept marker that disagrees with the image is a problem
            problems.append("%s: the stage's FROM %s: %s; remove the line or correct it" % (where, p["from"],
                                                                                        p["mismatch"]))
        if not p["os"]:
            notes.append("%s: the stage's OS branch cannot be told: its FROM tag does not name it, and %s; pin the "
                         "FROM by digest, or add `# moadix-os: alpine v3.20` or `# moadix-os: debian bookworm` to the "
                         "stage" % (where, "the pinned image's os-release could not be read" if "@sha256:" in
                                    str(p.get("from") or "") else "the FROM is not pinned by digest"))
            continue
        key = tuple(p["os"])
        if key not in cache:
            try:
                cache[key] = index(*key, fresh=fresh)
                if fresh:
                    refetched.add(key)
            except Unavailable as e:
                cache[key] = None
                notes.append("the %s %s index could not be read, so its pins are not checked before the run: %s" % (
                    key[0], key[1], str(e)[:300]))
        if cache[key] is None:
            continue
        have = sorted({v for _u, idx in cache[key] for v in idx.get(p["name"], [])})
        if p["version"] not in have and key not in refetched:
            refetched.add(key)
            try:  # MF-101: the cached index may predate the revision; ask again before reporting
                cache[key] = index(*key, fresh=True)
                notes.append("the %s %s index was fetched again (%s) to look for %s=%s" % (
                    key[0], key[1], fetched_text(cache[key]), p["name"], p["version"]))
            except Unavailable as e:
                notes.append("the %s %s index could not be fetched again: %s" % (key[0], key[1], str(e)[:200]))
            have = sorted({v for _u, idx in cache[key] for v in idx.get(p["name"], [])})
        if p["version"] not in have:
            problems.append("%s: %s %s's index no longer has %s=%s (it has %s; %s); update the pin, then build "
                            "with --no-cache" % (where, key[0], key[1], p["name"], p["version"],
                                                 ", ".join(have) if have else "no such package",
                                                 fetched_text(cache[key])))
    problems += proposal_problems(root)
    return problems, notes


def digest_problems(root, notes):
    """0.10 (item 8): every FROM pinned by digest must still resolve in its registry (a manifest request). A
    registry that cannot be asked is a note; the build is the final check."""
    out = []
    for f in dockerfiles(root):
        text = _git(root, "show", "HEAD:%s" % f)
        for ln, kw, rest in confined.dockerfile_instructions(text):
            if kw != "FROM":
                continue
            m = re.match(r"(?i)(?:--platform=\S+\s+)?(\S+)", rest.strip())
            ref = m.group(1) if m else ""
            dm = re.search(r"@sha256:([0-9a-f]{64})$", ref)
            if not dm:
                continue
            try:
                ok = manifest_exists(ref)
            except Unavailable as e:
                notes.append("%s:%d FROM %s: the registry could not be asked whether it still has the digest: %s" % (
                    f, ln, ref.split("@", 1)[0], str(e)[:200]))
                continue
            if not ok:
                out.append("%s:%d FROM %s: the registry no longer has digest sha256:%s; pin a digest it has (pins.py "
                           "propose . names the tag's current one)" % (f, ln, ref.split("@", 1)[0], dm.group(1)[:16]))
    return out


def after_build_failure(root, log):
    """0.10 (MF-101): when a gate build fails because a pinned package is not on the package server, fetch the
    index again and run the preflight in the same run; the text for the failure, or None for another failure."""
    if not confined.missing_pins(log):
        return None
    try:
        probs, notes = preflight(root, fresh=True)
    except Exception as e:  # noqa: BLE001 (the build failure stands; this only explains it)
        return "the package index could not be fetched again: %s" % e
    fetched = ", ".join(n for n in notes if "index" in n)[:300]
    if probs:
        return "the package index was fetched again: %s" % " | ".join(probs)
    return ("the package index was fetched again and every pin resolves in it now (%s); the build failed on a "
            "version the mirror had not published yet: end the turn to run it again" % (fetched or "fresh index"))


def parse_installed(text, kind):
    """0.10 (item 8): ["name version"] from an image's package database: apk's /lib/apk/db/installed or dpkg's
    /var/lib/dpkg/status (installed packages only)."""
    out, name, ver, ok = [], None, None, True
    for ln in (text or "").splitlines() + [""]:
        if not ln.strip():
            if name and ver and ok:
                out.append("%s %s" % (name, ver))
            name, ver, ok = None, None, True
        elif kind == "apk" and ln.startswith("P:"):
            name = ln[2:].strip()
        elif kind == "apk" and ln.startswith("V:"):
            ver = ln[2:].strip()
        elif kind == "dpkg" and ln.startswith("Package:"):
            name = ln.split(":", 1)[1].strip()
        elif kind == "dpkg" and ln.startswith("Version:"):
            ver = ln.split(":", 1)[1].strip()
        elif kind == "dpkg" and ln.startswith("Status:"):
            ok = ln.split(":", 1)[1].strip().endswith(" installed")
    return sorted(out)


def image_packages(d, ref):
    """0.10 (item 8): the built image's package list, read without running it (docker create, docker cp of its
    package database, docker rm); [] when it has none the gate can read. A fixture reads
    $MOADIX_FIXTURE_PACKAGES/<ref with every other character made _>."""
    if _fixture():
        dd = os.environ.get("MOADIX_FIXTURE_PACKAGES")
        fp = os.path.join(dd, re.sub(r"[^A-Za-z0-9.-]", "_", ref)) if dd else None
        if fp and os.path.exists(fp):
            with open(fp) as f:
                text = f.read()
            return parse_installed(text, "apk") or parse_installed(text, "dpkg")
        return []
    if not d:
        return []
    try:
        p = subprocess.run([d, "create", "--network", "none", "--label", "moadix.owner=gate", ref, "true"],
                           capture_output=True, text=True, timeout=300)
        cid = p.stdout.strip().splitlines()[-1] if p.returncode == 0 and p.stdout.strip() else None
        if not cid:
            return []
        try:
            for path, kind in (("/lib/apk/db/installed", "apk"), ("/var/lib/dpkg/status", "dpkg")):
                c = subprocess.run([d, "cp", "-L", "%s:%s" % (cid, path), "-"], capture_output=True, timeout=60)
                if c.returncode != 0:
                    continue
                with tarfile.open(fileobj=io.BytesIO(c.stdout)) as tf:
                    mem = next((x for x in tf.getmembers() if x.isfile()), None)
                    text = tf.extractfile(mem).read(32 << 20).decode("utf-8", "replace") if mem else ""
                return parse_installed(text, kind)
        finally:
            subprocess.run([d, "rm", "-f", "--volumes", cid], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError, tarfile.TarError):
        return []
    return []


def proposal_problems(root):
    """A pin the helper's proposal names must be at its current or proposed version at HEAD (ruled 2026-12-04)."""
    path = os.path.join(root, ".sdlc-proposals", PROPOSAL)
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            doc = json.loads("".join(ln for ln in f if not ln.startswith("#")))
    except (OSError, ValueError, IndexError):
        doc = None
    if not isinstance(doc, dict) or not isinstance(doc.get("pins"), list):
        return [".sdlc-proposals/%s is not the helper's output (run gate/pins.py propose again)" % PROPOSAL]
    now = {}
    for p in os_pins(root):
        now.setdefault((p["file"], p["family"], p["name"]), set()).add(p["version"])
    for name, ver in npm_pins(root).items():
        now.setdefault(("package.json", "npm", name), set()).add(ver)
    for f, ref in image_pins(root):
        now.setdefault((f, "image", ref.split("@", 1)[0]), set()).add(ref.split("@", 1)[1])
    out = []
    for e in doc["pins"]:
        if not isinstance(e, dict):
            continue
        k = (e.get("file"), e.get("family"), e.get("name"))
        got = now.get(k)
        if got is None:
            continue  # the pin is gone at HEAD: nothing to compare
        bad = sorted(v for v in got if v not in (e.get("current"), e.get("proposed")))
        if bad:
            out.append("%s %s in %s is at %s, which the pin proposal does not name (current %s, proposed %s): "
                       "apply the proposal as written, or run gate/pins.py propose again" % (
                           e.get("family"), e.get("name"), e.get("file"), ", ".join(bad), e.get("current"),
                           e.get("proposed")))
    return out


# ---------------------------------------------------------------- the helper
def npm_pins(root):
    try:
        doc = json.loads(_git(root, "show", "HEAD:package.json"))
    except (Unavailable, ValueError):
        return {}
    out = {}
    for key in ("dependencies", "devDependencies"):
        for name, ver in (doc.get(key) or {}).items():
            if isinstance(ver, str) and re.match(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$", ver):
                out[name] = ver
    return out


def image_pins(root):
    out = []
    for f in dockerfiles(root):
        for _ln, kw, rest in confined.dockerfile_instructions(_git(root, "show", "HEAD:%s" % f)):
            m = re.match(r"(?i)(?:--platform=\S+\s+)?(\S+@sha256:[0-9a-f]{64})", rest.strip()) if kw == "FROM" else None
            if m:
                out.append((f, m.group(1)))
    return out


def npm_latest(name, cutoff):
    doc = json.loads(fetch("https://registry.npmjs.org/%s" % name.replace("/", "%2F"), confined.REGISTRIES))
    times = doc.get("time") or {}
    ok = [v for v, t in times.items() if re.match(r"^\d+\.\d+\.\d+$", v) and str(t)[:10] <= cutoff]
    if not ok:
        return None, None
    best = max(ok, key=lambda v: tuple(int(x) for x in v.split(".")))
    return best, str(times[best])[:10]


IMAGE_HOSTS = ("registry-1.docker.io", "auth.docker.io", "mcr.microsoft.com", "ghcr.io", "quay.io")


def manifest_exists(ref):
    """0.10 (item 8): True when the registry still has `ref`'s digest, False when it answers that it does not;
    raises Unavailable when it cannot be asked. A fixture reads $MOADIX_FIXTURE_REGISTRY/<digest hex>."""
    dg = ref.rsplit("@", 1)[-1]
    if _fixture():
        d = os.environ.get("MOADIX_FIXTURE_REGISTRY")
        if not d:
            raise Unavailable("fixture: no registry double")
        return os.path.exists(os.path.join(d, dg.split(":", 1)[-1]))
    try:
        return bool(_manifest_head(ref, dg))
    except Unavailable as e:
        if " 404" in str(e) or "Not Found" in str(e):
            return False
        raise


def image_digest(ref):
    """The digest the tag of `ref` points to now (the registry's Docker-Content-Digest)."""
    if _fixture():
        raise Unavailable("fixture: the helper asks no registry")
    return _manifest_head(ref, None)


def _manifest_head(ref, reference):
    """The registry's Docker-Content-Digest for `ref`'s tag, or for `reference` (a digest) when given."""
    name = ref.split("@", 1)[0]
    host, _, path = name.partition("/") if "." in name.split("/", 1)[0] else ("docker.io", "", name)
    if host == "docker.io":
        host = "registry-1.docker.io"
        if "/" not in path:
            path = "library/" + path
    repo, _, tag = path.rpartition(":") if ":" in path.rsplit("/", 1)[-1] else (path, "", "latest")
    url = "https://%s/v2/%s/manifests/%s" % (host, repo, reference or tag)
    if urllib.parse.urlparse(url).hostname not in IMAGE_HOSTS or _fixture():
        raise Unavailable("%s is not a registry the helper asks" % host)
    hdr = dict(UA, Accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest."
                          "list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
    req = urllib.request.Request(url, headers=hdr, method="HEAD")  # noqa: S310 (https, an allowlisted registry host)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.headers.get("Docker-Content-Digest")
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise Unavailable("%s: %s" % (url, e)) from None
        m = re.search(r'realm="([^"]+)",service="([^"]+)"', e.headers.get("WWW-Authenticate") or "")
        if not m or urllib.parse.urlparse(m.group(1)).hostname not in IMAGE_HOSTS:
            raise Unavailable("%s asks for a token this helper does not fetch" % url) from None
        turl = "%s?service=%s&scope=repository:%s:pull" % (m.group(1), m.group(2), repo)
        tok = json.loads(fetch(turl, IMAGE_HOSTS)).get("token")
        req = urllib.request.Request(url, headers=dict(hdr, Authorization="Bearer %s" % tok), method="HEAD")  # noqa: S310
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.headers.get("Docker-Content-Digest")
    except (urllib.error.URLError, OSError) as e:
        raise Unavailable("%s: %s" % (url, e)) from None


def propose(root, today=None):
    """(proposal dict, notes). Each entry: file, line, family, name, current, proposed, basis."""
    import datetime
    today = today or datetime.date.today()
    cutoff = (today - datetime.timedelta(days=NPM_MIN_AGE_DAYS)).isoformat()
    entries, notes, cache = [], [], {}
    for p in os_pins(root):
        if not p["os"]:
            notes.append("%s:%d %s: the stage's OS branch cannot be told (pin the FROM by digest, or add a moadix-os line)" % (
                p["file"], p["line"], p["name"]))
            continue
        key = tuple(p["os"])
        if key not in cache:
            try:
                cache[key] = index(*key)
            except Unavailable as e:
                cache[key] = None
                notes.append("%s %s: %s" % (key[0], key[1], e))
        for url, idx in cache[key] or []:
            vs = idx.get(p["name"])
            if vs:
                if p["version"] not in vs:
                    entries.append({"file": p["file"], "line": p["line"], "family": p["family"], "name": p["name"],
                                    "current": p["version"], "proposed": vs[-1], "basis": url})
                break
    for name, ver in sorted(npm_pins(root).items()):
        try:
            best, date = npm_latest(name, cutoff)
        except (Unavailable, ValueError) as e:
            notes.append("npm %s: %s" % (name, e))
            continue
        if best and best != ver and tuple(int(x) for x in best.split(".")) > tuple(
                int(x) for x in re.split(r"[-+]", ver)[0].split(".")):
            entries.append({"file": "package.json", "line": None, "family": "npm", "name": name, "current": ver,
                            "proposed": best, "basis": "registry.npmjs.org, released %s (at least %d days old)" % (
                                date, NPM_MIN_AGE_DAYS)})
    for f, ref in image_pins(root):
        try:
            dg = image_digest(ref)
        except Unavailable as e:
            notes.append("image %s: %s" % (ref.split("@")[0], e))
            continue
        cur = ref.split("@", 1)[1]
        if dg and dg != cur:
            entries.append({"file": f, "line": None, "family": "image", "name": ref.split("@", 1)[0],
                            "current": cur, "proposed": dg, "basis": "the registry's digest for the tag today"})
    notes.append("gate tool pins are MOADIX's: managed/propose_pins.py proposes them for a MOADIX release")
    return {"version": 1, "date": today.isoformat(), "pins": entries}, notes


def write_proposal(root, doc):
    d = os.path.join(root, ".sdlc-proposals")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, PROPOSAL)
    with open(path, "w") as f:
        f.write("# MOADIX pin proposal (gate/pins.py propose). Apply each pin in a commit; never ADOPT this file.\n")
        f.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return path


def main(argv):
    if len(argv) != 2 or argv[0] not in ("propose", "check"):
        print("usage: pins.py propose|check <product root>")
        return 2
    root = os.path.realpath(argv[1])
    if argv[0] == "check":
        probs, notes = preflight(root)
        for n in notes:
            print("note  %s" % n)
        for p in probs:
            print("FAIL  %s" % p)
        return 1 if probs else 0
    doc, notes = propose(root)
    path = write_proposal(root, doc)
    for n in notes:
        print("note  %s" % n)
    print("%d pin(s) proposed in %s; nothing else changed" % (len(doc["pins"]), os.path.relpath(path, root)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
