"""0.9.7 (round 0.9 row 6, ruled 2026-12-05; task-tracker MF-76, MF-77): the gate's own OSV queries.

check-trivy lists every package of what it scans (`--list-all-pkgs`) and asks osv.dev about each one:
- a distribution package by its **source** package and version (Trivy's SrcName and SrcVersion), in the OSV
  ecosystem of the image's OS (Alpine:v3.24, Debian:12, Ubuntu:24.04:LTS). OSV files distribution advisories under
  the source package, so asking for the binary name (libssl3) finds nothing where openssl has five CVEs (MF-77);
- a language package by its purl without qualifiers (pkg:npm/express@4.21.2).

A distribution package that cannot be asked about (no source name or version, or an OS with no OSV ecosystem) is
not counted as clean: `join` returns it as unmatched, and check-trivy fails it.

Each vulnerability is then joined with Trivy's by CVE and package, and the higher severity is taken (MF-76).
OSV's severity is the CVSS base score of the record's vector (v3.0/v3.1 computed here; a v4-only record falls back
to the record's own qualitative rating, else unknown). A finding only OSV knows is added with OSV's rating.

The queries go to https://api.osv.dev only, from the gate's own process (never from product code). A fixture gate
(with _testguard.py) never uses the network: it reads OSV records from $MOADIX_FIXTURE_OSV (a JSON list of records)
and matches them the way osv.dev does for an explicit `versions` list.
"""
import json
import math
import os
import re
import time
import urllib.error
import urllib.request

HOST = "api.osv.dev"
UA = {"User-Agent": "moadix-osvq/1", "Content-Type": "application/json"}
BATCH = 500
ORDER = ("unknown", "info", "low", "medium", "high", "critical")  # for "the higher one"; unknown is the lowest
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


class Unavailable(Exception):
    pass


def _fixture():
    return os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "_testguard.py"))


# ---------------------------------------------------------------- ecosystems
def ecosystem(family, name):
    """The OSV ecosystem of an image's OS (Trivy's Metadata.OS Family and Name), else None."""
    family, name = str(family or "").lower(), str(name or "")
    m = re.match(r"^(\d+)\.(\d+)", name)
    if family == "alpine" and m:
        return "Alpine:v%s.%s" % (m.group(1), m.group(2))
    if family == "debian":
        m = re.match(r"^(\d+)", name)
        return "Debian:%s" % m.group(1) if m else None
    if family == "ubuntu" and m:
        lts = int(m.group(1)) % 2 == 0 and m.group(2) == "04"
        return "Ubuntu:%s.%s%s" % (m.group(1), m.group(2), ":LTS" if lts else "")
    return None


def _plain_purl(purl):
    return str(purl or "").split("?", 1)[0].split("#", 1)[0]


# ---------------------------------------------------------------- CVSS
_V3 = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
       "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector):
    """The CVSS v3.0/v3.1 base score of a vector string, else None."""
    if not str(vector or "").startswith("CVSS:3."):
        return None
    try:
        m = dict(p.split(":", 1) for p in str(vector).split("/")[1:])
        scope = m["S"]
        pr = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.5 if scope == "C" else 0.27}[m["PR"]]
        c, i, a = (_V3["C"][m[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _V3["AV"][m["AV"]] * _V3["AC"][m["AC"]] * pr * _V3["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(impact + expl, 10)) if scope == "U" else _roundup(min(1.08 * (impact + expl), 10))


def band(score):
    if score is None:
        return "unknown"
    return "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else \
        "low" if score > 0 else "info"


def severity(rec):
    """(severity, basis) of one OSV record: the highest CVSS v3 base score among its vectors, else its own
    qualitative rating (database_specific.severity), else unknown."""
    vecs = [s.get("score") for s in rec.get("severity") or [] if isinstance(s, dict)]
    for aff in rec.get("affected") or []:
        vecs += [s.get("score") for s in aff.get("severity") or [] if isinstance(s, dict)]
    scores = [x for x in (cvss3_score(v) for v in vecs) if x is not None]
    if scores:
        return band(max(scores)), "CVSS %.1f" % max(scores)
    q = str(((rec.get("database_specific") or {}).get("severity")) or "").lower()
    q = {"moderate": "medium", "important": "high"}.get(q, q)
    if q in ORDER:
        return q, "OSV rating %s" % q
    return "unknown", "no CVSS v3 vector" + (" (CVSS v4 only)" if any(str(v).startswith("CVSS:4") for v in vecs)
                                             else "")


def fixed_in(rec, eco, name):
    """The first `fixed` version OSV gives for this package, else None."""
    for aff in rec.get("affected") or []:
        pk = aff.get("package") or {}
        if (pk.get("ecosystem") == eco and pk.get("name") == name) or (not eco and pk.get("purl") == name):
            for rg in aff.get("ranges") or []:
                for ev in rg.get("events") or []:
                    if ev.get("fixed"):
                        return str(ev["fixed"])
    return None


def cves(rec):
    """The CVE IDs a record stands for: its own id, its aliases and its upstream list."""
    ids = [rec.get("id") or ""] + list(rec.get("aliases") or []) + list(rec.get("upstream") or [])
    return sorted({m.group(0) for i in ids for m in [CVE.search(str(i))] if m})


# ---------------------------------------------------------------- the client
def _post(path, body):
    req = urllib.request.Request("https://%s%s" % (HOST, path), data=json.dumps(body).encode(), headers=UA)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (https, the one allowed host)
            return json.load(r)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Unavailable("osv.dev %s: %s" % (path, e)) from None


def _get(path):
    try:
        with urllib.request.urlopen(urllib.request.Request("https://%s%s" % (HOST, path), headers=UA),  # noqa: S310
                                    timeout=60) as r:
            return json.load(r)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Unavailable("osv.dev %s: %s" % (path, e)) from None


def _fixture_db():
    p = os.environ.get("MOADIX_FIXTURE_OSV")
    if not p or not os.path.exists(p):
        raise Unavailable("fixture: no OSV records (MOADIX_FIXTURE_OSV)")
    with open(p) as f:
        return json.load(f)


def _fixture_match(db, q):
    out = []
    for rec in db:
        for aff in rec.get("affected") or []:
            pk = aff.get("package") or {}
            same = (pk.get("purl") == q.get("purl")) if q.get("purl") else \
                (pk.get("ecosystem") == q["ecosystem"] and pk.get("name") == q["name"])
            if same and q["version"] in (aff.get("versions") or []):
                out.append(rec)
                break
    return out


def query(queries):
    """[[record]] for [{ecosystem, name, version} or {purl, version}], in order. Raises Unavailable."""
    if _fixture():
        db = _fixture_db()
        return [_fixture_match(db, q) for q in queries]
    ids = []
    for i in range(0, len(queries), BATCH):
        body = {"queries": [{"package": {"purl": q["purl"]}, "version": q["version"]} if q.get("purl") else
                            {"package": {"ecosystem": q["ecosystem"], "name": q["name"]}, "version": q["version"]}
                            for q in queries[i:i + BATCH]]}
        res = _post("/v1/querybatch", body).get("results") or []
        if len(res) != len(body["queries"]):
            raise Unavailable("osv.dev answered %d of %d queries" % (len(res), len(body["queries"])))
        for r in res:
            if r.get("next_page_token"):
                raise Unavailable("osv.dev paged its answer for one package; the gate does not follow pages")
            ids.append([v.get("id") for v in r.get("vulns") or [] if v.get("id")])
    recs = {}
    for vid in sorted({v for group in ids for v in group}):
        recs[vid] = _get("/v1/vulns/%s" % vid)
    return [[recs[v] for v in group] for group in ids]


# ---------------------------------------------------------------- the join
def inventory(doc):
    """(queries, unmatched) for one Trivy JSON report made with --list-all-pkgs. A query carries what the join needs
    back: the binary name, the source name and the target."""
    os_md = (doc.get("Metadata") or {}).get("OS") or {}
    eco = ecosystem(os_md.get("Family"), os_md.get("Name"))
    queries, unmatched, seen = [], [], set()
    for res in doc.get("Results") or []:
        cls, tgt = str(res.get("Class") or ""), str(res.get("Target") or "?")
        for p in res.get("Packages") or []:
            name, ver = str(p.get("Name") or ""), str(p.get("Version") or "")
            if cls == "os-pkgs":
                src = str(p.get("SrcName") or "")
                sv = str(p.get("SrcVersion") or "")
                if sv and p.get("SrcRelease"):
                    sv = "%s-%s" % (sv, p["SrcRelease"])
                if p.get("SrcEpoch"):
                    sv = "%s:%s" % (p["SrcEpoch"], sv)
                if not eco or not src or not sv:
                    unmatched.append({"package": name, "version": ver, "target": tgt,
                                      "why": "no OSV ecosystem for %s %s" % (os_md.get("Family") or "an unknown OS",
                                                                              os_md.get("Name") or "")
                                      if not eco else "Trivy gives no source package and version"})
                    continue
                key = (eco, src, sv)
                if key not in seen:
                    seen.add(key)
                    queries.append({"ecosystem": eco, "name": src, "version": sv, "binaries": [name], "target": tgt})
                else:
                    next(q for q in queries if (q.get("ecosystem"), q.get("name"), q.get("version")) == key)[
                        "binaries"].append(name)
            elif cls == "lang-pkgs":
                purl = _plain_purl(((p.get("Identifier") or {}).get("PURL")))
                if "@" not in purl:
                    continue  # a language package with no version cannot be asked about; Trivy still scans it
                base, _, v = purl.rpartition("@")
                if (base, v) not in seen:
                    seen.add((base, v))
                    queries.append({"purl": base, "version": v, "binaries": [name], "target": tgt})
    return queries, unmatched


def sbom_inventory(doc):
    """(queries, unmatched) for the distribution packages of a CycloneDX SBOM (check-osv reads the committed ones).
    The source package comes from Trivy's properties (aquasecurity:trivy:SrcName, SrcVersion, SrcRelease, SrcEpoch)
    or the purl's `upstream` qualifier; the OS from the purl's `distro` qualifier."""
    queries, unmatched, seen = [], [], set()
    for c in doc.get("components") or []:
        purl = str(c.get("purl") or "")
        m = re.match(r"^pkg:(apk|deb)/([^/]+)/([^@?]+)@([^?#]+)(?:\?([^#]*))?", purl)
        if not m:
            continue
        qual = dict(x.split("=", 1) for x in (m.group(5) or "").split("&") if "=" in x)
        props = {str(p.get("name")): str(p.get("value")) for p in c.get("properties") or [] if isinstance(p, dict)}
        fam = m.group(2).lower()
        d = urllib.request.unquote(qual.get("distro", ""))
        eco = ecosystem(fam, d.split("-", 1)[-1] if "-" in d else d)
        src = props.get("aquasecurity:trivy:SrcName") or urllib.request.unquote(qual.get("upstream", "")).split("@")[0]
        sv = props.get("aquasecurity:trivy:SrcVersion", "")
        if sv and props.get("aquasecurity:trivy:SrcRelease"):
            sv = "%s-%s" % (sv, props["aquasecurity:trivy:SrcRelease"])
        if sv and props.get("aquasecurity:trivy:SrcEpoch"):
            sv = "%s:%s" % (props["aquasecurity:trivy:SrcEpoch"], sv)
        name, ver = urllib.request.unquote(m.group(3)), urllib.request.unquote(m.group(4))
        sv = sv or (ver if src == name else "")
        if not eco or not src or not sv:
            unmatched.append({"package": name, "version": ver, "target": purl,
                              "why": "no OSV ecosystem for distro %r" % d if not eco else
                              "the SBOM gives no source package and version"})
            continue
        if (eco, src, sv) not in seen:
            seen.add((eco, src, sv))
            queries.append({"ecosystem": eco, "name": src, "version": sv, "binaries": [name], "target": purl})
        else:
            next(q for q in queries if (q["ecosystem"], q["name"], q["version"]) == (eco, src, sv))["binaries"].append(
                name)
    return queries, unmatched


def sbom_findings(doc, rel):
    """(findings, notes) for one committed CycloneDX SBOM: each OSV vulnerability of its distribution packages, asked
    by source package, as (severity, id, text); a package that cannot be asked about is a high finding."""
    queries, unmatched = sbom_inventory(doc)
    out = [("high", "osv:unmatched", "%s@%s in %s: %s, so osv.dev cannot be asked about it; it is not counted as "
            "clean" % (u["package"], u["version"], rel, u["why"])) for u in unmatched]
    for q, recs in zip(queries, query(queries) if queries else []):
        for rec in recs:
            sev, basis = severity(rec)
            fixed = fixed_in(rec, q["ecosystem"], q["name"])
            for n in q["binaries"]:
                out.append((sev, rec.get("id") or "?", "%s@%s in %s (source package %s %s; %s)%s" % (
                    n, q["version"], rel, q["name"], q["ecosystem"], basis, " (fixed in %s)" % fixed if fixed else "")))
    return out, ["osv.dev asked about %d distribution source package(s) of %s by source name%s" % (
        len(queries), rel, "; %d package(s) could not be asked about" % len(unmatched) if unmatched else "")]


def join(doc, label):
    """For one Trivy report: (osv, extra, unmatched, notes).
    - osv: {(CVE or OSV id, package name): (severity, basis, osv id, fixed)}, for the package's binary and source
      names, which split_unfixed uses to raise Trivy's severity;
    - extra: [vulnerability dicts in Trivy's shape] for what only OSV reports, `Severity` set from OSV;
    - unmatched: [dict] distribution packages OSV cannot be asked about.
    Raises Unavailable when osv.dev cannot be read."""
    queries, unmatched = inventory(doc)
    answers = query(queries) if queries else []
    trivy_has = set()
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            ids = {v.get("VulnerabilityID")} | set(CVE.findall(json.dumps(v.get("VendorIDs") or [])))
            for i in ids:
                trivy_has.add((i, v.get("PkgName")))
                if v.get("PkgID"):
                    trivy_has.add((i, str(v["PkgID"]).split("@", 1)[0]))
    osv, extra = {}, []
    for q, recs in zip(queries, answers):
        for rec in recs:
            sev, basis = severity(rec)
            fixed = fixed_in(rec, q.get("ecosystem"), q.get("name") or q.get("purl"))
            keys = cves(rec) or [rec.get("id")]
            names = q["binaries"] + ([q["name"]] if q.get("name") else [])
            for k in keys:
                for n in names:
                    old = osv.get((k, n))
                    if not old or ORDER.index(sev) > ORDER.index(old[0]):
                        osv[(k, n)] = (sev, basis, rec.get("id"), fixed)
            if not any((k, n) in trivy_has for k in keys for n in names):
                for n in q["binaries"]:
                    extra.append({"VulnerabilityID": keys[0], "PkgName": n,
                                  "InstalledVersion": q["version"] if q.get("purl") else "",
                                  "Severity": sev.upper(), "FixedVersion": fixed or "",
                                  "MoadixOSV": "%s (%s), reported by OSV only" % (rec.get("id"), basis),
                                  "Target": q["target"]})
    notes = ["osv.dev asked about %d package(s) of %s by %s%s" % (
        len(queries), label, "source package and purl",
        "; %d distribution package(s) could not be asked about" % len(unmatched) if unmatched else "")]
    return osv, extra, unmatched, notes


def merged(trivy_sev, osv_entry):
    """(severity, note) of one finding: the higher of Trivy's and OSV's. The note says so when they differ."""
    t = str(trivy_sev or "unknown").lower()
    t = t if t in ORDER else "unknown"
    if not osv_entry:
        return t, ""
    o, basis, oid, _fixed = osv_entry
    if o == t:
        return t, ""
    take = t if ORDER.index(t) >= ORDER.index(o) else o
    return take, "Trivy %s, OSV %s (%s %s); taken as %s" % (t.capitalize(), o.capitalize(), oid, basis, take.capitalize())


def stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
