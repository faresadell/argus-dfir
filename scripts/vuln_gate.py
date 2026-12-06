#!/usr/bin/env python3
"""Offline vulnerability gate for a CycloneDX SBOM (scripts/sbom.sh) against OSV advisory data. docs/SBOM.md, "Vulnerability gate".

  vuln_gate.py fetch --sbom SBOM.cdx.json --out DIR          download the public OSV export of each ecosystem the SBOM uses (no SBOM content sent)
  vuln_gate.py check --sbom SBOM.cdx.json --osv DIR [...]    match offline, apply waivers, write a JSON report, exit 0 (pass) / 1 (fail) / 2 (error)

Matching is done here, on this machine: the SBOM never leaves it. `fetch` only requests `<ecosystem>/all.zip` files from the public OSV bucket.

What the gate decides, and how (nothing is ever counted as clean without being evaluated):
  * a component is MATCHED against advisories of its ecosystem by name: PyPI (PEP 503 normalised), npm, and for Debian/Alpine the SOURCE
    package (purl `upstream` qualifier) as advisories are keyed by it, with the source version;
  * a version is AFFECTED when an advisory lists it explicitly, or when it falls in an ECOSYSTEM/SEMVER range (introduced / fixed /
    last_affected), compared with that ecosystem's own ordering (PEP 440, semver, dpkg, apk). GIT ranges need commits and are not used;
  * a component is UNEVALUATED when the advisory data has no file for its ecosystem, or when its version cannot be parsed. Unevaluated
    components fail the gate unless --allow-unevaluated is given, and that choice is written into the report;
  * pkg:generic runtimes (CPython, Node.js) are OUT OF SCOPE for OSV and listed as such;
  * severity is the advisory's own (GHSA `database_specific.severity`, else the CVSS v3 base score computed from the vector). An advisory
    with no severity counts as --unknown-as (default: high). The gate fails on findings at or above --fail-on (default: high);
  * advisory data older than --max-age-days (default 7, newest `modified` time) fails the gate: stale data cannot vouch for a release;
  * --ignore-unfixed moves findings with no fixed version (common for distro CVEs still under triage) out of the gate into their own list;
    the option is recorded in the report's policy;
  * a waiver ({id, package, reason, expires, approved_by}) suppresses one advisory for one package until it expires. Expired or malformed
    waivers are reported and do not apply."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import re
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
MAX_ENTRY = 8 << 20                      # bytes of one advisory file read at most
MAX_ADVISORIES = 2_000_000
SEVERITIES = ("low", "medium", "high", "critical")


class GateError(Exception):
    pass


# ---- version orderings ---------------------------------------------------------------------------------------------------------------
def _semver_key(v: str):
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$", v.strip())
    if not m:
        raise ValueError(f"not a semver version: {v!r}")
    pre = m.group(4)
    pk = (1,) if pre is None else (0,) + tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split("."))
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pk)


def _dpkg_order(a: str, i: int) -> int:
    if i >= len(a) or a[i].isdigit():
        return 0
    c = a[i]
    return -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    """dpkg's verrevcmp, line for line."""
    i = j = 0
    while i < len(a) or j < len(b):
        first = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac, bc = _dpkg_order(a, i), _dpkg_order(b, j)
            if ac != bc:
                return ac - bc
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first:
                first = ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def dpkg_cmp(a: str, b: str) -> int:
    """Debian version comparison (epoch:upstream-revision), following dpkg's verrevcmp."""
    def split(v):
        if not re.match(r"^(?:\d+:)?[0-9][A-Za-z0-9.+~:-]*$", v.strip()):
            raise ValueError(f"not a Debian version: {v!r}")
        v = v.strip()
        ep, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(ep or 0), up, rev
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _dpkg_part(ua, ub) or _dpkg_part(ra, rb)
    return (c > 0) - (c < 0)


_APK = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$")
_APK_SUF = {"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "": 4, "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9}


def _apk_key(v: str):
    m = _APK.match(v.strip())
    if not m:
        raise ValueError(f"not an apk version: {v!r}")
    nums = tuple(int(x) for x in m.group(1).split("."))
    sufs = tuple((_APK_SUF[n], int(d or 0)) for n, d in re.findall(r"_([a-z]+)(\d*)", m.group(3))) or ((4, 0),)
    return (nums, m.group(2), sufs, int(m.group(4) or 0))


def _apk_cmp(a: str, b: str) -> int:
    ka, kb = _apk_key(a), _apk_key(b)
    na, nb = ka[0], kb[0]
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    for x, y in zip(ka[1:], kb[1:]):
        if x != y:
            return -1 if x < y else 1
    return 0


def _pep440_cmp(a: str, b: str) -> int:
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:                                            # never guessed: without PEP 440 ordering PyPI ranges stay unevaluated
        raise ValueError("the 'packaging' module is needed to order PyPI versions")
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion as e:
        raise ValueError(str(e))
    return (va > vb) - (va < vb)


def compare(eco: str, a: str, b: str) -> int:
    base = eco.split(":", 1)[0]
    if base == "PyPI":
        return _pep440_cmp(a, b)
    if base == "npm":
        ka, kb = _semver_key(a), _semver_key(b)
        return (ka > kb) - (ka < kb)
    if base in ("Debian", "Ubuntu"):
        return dpkg_cmp(a, b)
    if base == "Alpine":
        return _apk_cmp(a, b)
    raise ValueError(f"no version ordering for ecosystem {eco}")


def affected(eco: str, version: str, aff: dict) -> bool:
    """OSV `affected` entry evaluation: explicit versions, then ECOSYSTEM/SEMVER ranges. Raises ValueError when a needed comparison fails."""
    if version in (aff.get("versions") or []):
        return True
    for rng in aff.get("ranges") or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        state = False
        for ev in rng.get("events") or []:
            if "introduced" in ev:
                if ev["introduced"] == "0" or compare(eco, version, ev["introduced"]) >= 0:
                    state = True
            elif "fixed" in ev:
                if compare(eco, version, ev["fixed"]) >= 0:
                    state = False
            elif "last_affected" in ev:
                if compare(eco, version, ev["last_affected"]) > 0:
                    state = False
            elif "limit" in ev:
                if compare(eco, version, ev["limit"]) >= 0:
                    state = False
        if state:
            return True
    return False


# ---- severity ------------------------------------------------------------------------------------------------------------------------
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62},
      "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0}, "A": {"H": 0.56, "L": 0.22, "N": 0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base(vector: str) -> float:
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    if not vector.startswith("CVSS:3"):
        raise ValueError("not a CVSS v3 vector")
    scope_changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))


def severity(adv: dict) -> tuple:
    """(severity or None, source)."""
    ds = (adv.get("database_specific") or {}).get("severity")
    if isinstance(ds, str) and ds.strip():
        s = ds.strip().lower().replace("moderate", "medium")
        if s in SEVERITIES:
            return s, "database_specific.severity"
    for sv in adv.get("severity") or []:
        if str(sv.get("type", "")).startswith("CVSS_V3"):
            try:
                score = cvss3_base(sv["score"])
            except (KeyError, ValueError):
                continue
            return ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"), f"CVSS v3 {score}"
    return None, "none"


# ---- inputs ----------------------------------------------------------------------------------------------------------------------------
def component_key(c: dict) -> dict:
    """{ecosystem, name, version, package} from a CycloneDX component purl. ecosystem None means out of scope."""
    purl = c.get("purl") or ""
    m = re.match(r"^pkg:([a-z]+)/(.+?)@([^?#]+)(?:\?([^#]*))?", purl)
    if not m:
        return {"ecosystem": None, "name": c.get("name"), "version": c.get("version"), "package": purl, "why": "no purl"}
    typ, path, ver, q = m.group(1), unquote(m.group(2)), unquote(m.group(3)), parse_qs(m.group(4) or "")
    package = f"pkg:{typ}/{m.group(2)}"
    props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
    if typ == "pypi":
        return {"ecosystem": "PyPI", "name": re.sub(r"[-_.]+", "-", path).lower(), "version": ver, "package": package}
    if typ == "npm":
        return {"ecosystem": "npm", "name": path, "version": ver, "package": package}
    if typ in ("deb", "apk"):
        distro = (q.get("distro") or [""])[0]
        ns, _, name = path.partition("/")
        src = (q.get("upstream") or [None])[0] or props.get("argus:source_package") or name
        sver = props.get("argus:source_version") or ver
        if typ == "deb":
            fam = "Ubuntu" if ns == "ubuntu" else "Debian"
            rel = distro.split("-", 1)[1] if "-" in distro else ""
            if fam == "Debian":
                rel = rel.split(".", 1)[0]
            eco = f"{fam}:{rel}" if rel else None
        else:
            rel = distro.split("-", 1)[1] if "-" in distro else ""
            eco = f"Alpine:v{'.'.join(rel.split('.')[:2])}" if rel else None
        if eco is None:
            return {"ecosystem": None, "name": src, "version": sver, "package": package, "why": "no distro release in the purl"}
        cands = [eco, f"{eco}:LTS"] if eco.startswith("Ubuntu:") else [eco]            # OSV names Ubuntu LTS releases 'Ubuntu:24.04:LTS'
        return {"ecosystem": eco, "candidates": cands, "name": src, "version": sver, "package": package}
    return {"ecosystem": None, "name": path, "version": ver, "package": package, "why": f"purl type '{typ}' is not covered by OSV"}


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def load_osv(src: Path, wanted=None) -> tuple:
    """Index of advisories by (ecosystem, normalised name), the ecosystems present, the newest `modified` time, and file digests. With `wanted`
    (a set of (ecosystem, normalised name) pairs), only the matching affected entries are kept, in compact form: the full exports of
    large ecosystems (Ubuntu is about 1 GB) never have to fit in memory. Zip members are parsed in memory and never
    extracted, so their names cannot write anywhere."""
    index: dict = {}
    ecos: set = set()
    newest = None
    digests = {}
    count = 0
    files = sorted(src.glob("**/*.zip")) + sorted(src.glob("**/*.json")) if src.is_dir() else [src]

    def add(raw: bytes):
        nonlocal newest, count
        adv = json.loads(raw)                                       # always parsed: a byte-level prefilter would miss renamed spellings
        count += 1
        if count > MAX_ADVISORIES:
            raise GateError("too many advisories in the input")
        mod = adv.get("modified")
        if isinstance(mod, str) and (newest is None or mod > newest):
            newest = mod
        for a in adv.get("affected") or []:
            pkg = a.get("package") or {}
            eco, name = pkg.get("ecosystem"), pkg.get("name")
            if isinstance(eco, str) and isinstance(name, str):
                ecos.add(eco)
                key = _norm(eco.split(":")[0], name)
                if wanted is None or (eco, key) in wanted:
                    slim = {k: adv[k] for k in ("id", "aliases", "withdrawn", "severity") if k in adv}         # only what a finding reports
                    slim["summary"] = str(adv.get("summary") or adv.get("details") or "")[:200]
                    slim["database_specific"] = {"severity": (adv.get("database_specific") or {}).get("severity")}
                    index.setdefault((eco, key), []).append((slim, {"versions": a.get("versions") or [], "ranges": a.get("ranges") or []}))

    for f in files:
        if f.name == "manifest.json":
            continue
        h = hashlib.sha256()
        with open(f, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        digests[str(f.relative_to(src) if src.is_dir() else f.name)] = h.hexdigest()
        if f.suffix == ".zip":
            with zipfile.ZipFile(f) as z:
                for info in z.infolist():
                    if info.is_dir() or not info.filename.endswith(".json"):
                        continue
                    if info.file_size > MAX_ENTRY:
                        raise GateError(f"{f.name}:{info.filename} is larger than {MAX_ENTRY} bytes")
                    add(z.read(info))
        else:
            if f.stat().st_size > MAX_ENTRY:
                raise GateError(f"{f.name} is larger than {MAX_ENTRY} bytes")
            add(f.read_bytes())
    if count == 0:
        raise GateError(f"no OSV advisories found in {src}")
    return index, ecos, newest, digests, count


def load_waivers(path, now: datetime) -> tuple:
    if not path:
        return {}, []
    raw = json.loads(Path(path).read_text())
    active, problems = {}, []
    for w in raw.get("waivers", []) if isinstance(raw, dict) else []:
        need = ("id", "package", "reason", "expires", "approved_by")
        if not isinstance(w, dict) or any(not isinstance(w.get(k), str) or not w[k].strip() for k in need):
            problems.append({"waiver": w, "problem": f"needs non-empty {', '.join(need)}"})
            continue
        try:
            exp = datetime.fromisoformat(w["expires"]).replace(tzinfo=timezone.utc)
        except ValueError:
            problems.append({"waiver": w, "problem": "expires is not an ISO date"})
            continue
        if exp <= now:
            problems.append({"waiver": w, "problem": "expired"})
            continue
        if exp > now + timedelta(days=366):
            problems.append({"waiver": w, "problem": "expires more than a year ahead; waivers must be revisited"})
            continue
        active[(w["id"], w["package"])] = w
    return active, problems


# ---- check -----------------------------------------------------------------------------------------------------------------------------
def check(sbom: dict, osv_dir: Path, *, waivers=None, fail_on="high", unknown_as="high", max_age_days=7, allow_unevaluated=False, ignore_unfixed=False,
          now=None) -> dict:
    now = now or datetime.now(timezone.utc)
    if sbom.get("bomFormat") != "CycloneDX":
        raise GateError("the SBOM is not a CycloneDX document")
    comps = sbom.get("components") or []
    keys = [component_key(c) for c in comps]
    wanted = {(e, _norm(k["ecosystem"].split(":")[0], k["name"])) for k in keys if k["ecosystem"] for e in k.get("candidates", [k["ecosystem"]])}
    index, ecos, newest, digests, count = load_osv(osv_dir, wanted)
    active, waiver_problems = load_waivers(waivers, now)
    findings, unevaluated, out_of_scope, waived = [], [], [], []
    seen = set()
    for c, k in zip(comps, keys):
        if k["ecosystem"] is None:
            out_of_scope.append({"component": c.get("purl") or c.get("name"), "reason": k.get("why")})
            continue
        eco = next((e for e in k.get("candidates", [k["ecosystem"]]) if e in ecos), None)
        if eco is None:
            unevaluated.append({"component": c.get("purl"), "reason": f"the advisory data has no {k['ecosystem']} advisories"})
            continue
        k = {**k, "ecosystem": eco}
        for adv, aff in index.get((eco, _norm(eco.split(":")[0], k["name"])), []):
            try:
                hit = affected(k["ecosystem"], k["version"], aff)
            except ValueError as e:
                u = {"component": c.get("purl"), "advisory": adv.get("id"), "reason": str(e)[:200]}
                if not any(x.get("advisory") == u["advisory"] and x["component"] == u["component"] for x in unevaluated):
                    unevaluated.append(u)                          # one entry per component and advisory, with the first reason
                continue
            if not hit or adv.get("withdrawn"):
                continue
            key = (adv.get("id"), k["package"], k["version"])
            if key in seen:
                continue
            seen.add(key)
            sev, src = severity(adv)
            ids = [adv.get("id")] + list(adv.get("aliases") or [])
            f = {"id": adv.get("id"), "aliases": list(adv.get("aliases") or [])[:10], "component": c.get("purl"), "package": k["package"],
                 "matched_as": f"{k['ecosystem']}/{k['name']}@{k['version']}", "severity": sev or unknown_as, "severity_source": src if sev else f"none (counted as {unknown_as})",
                 "summary": str(adv.get("summary") or adv.get("details") or "")[:200],
                 "fixed": sorted({e["fixed"] for r in aff.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e})[:5]}
            w = next((active[(i, k["package"])] for i in ids if (i, k["package"]) in active), None)
            if w:
                waived.append({**f, "waiver": {kk: w[kk] for kk in ("reason", "expires", "approved_by")}})
            else:
                findings.append(f)
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    unfixed = [f for f in findings if not f["fixed"]] if ignore_unfixed else []
    findings = [f for f in findings if f["fixed"]] if ignore_unfixed else findings
    blocking = [f for f in findings if rank[f["severity"]] >= rank[fail_on]]
    reasons = []
    if blocking:
        reasons.append(f"{len(blocking)} unwaived finding(s) at or above {fail_on}")
    stale = None
    if newest is None:
        reasons.append("the advisory data has no modification times")
    else:
        stale = now - datetime.fromisoformat(newest.replace("Z", "+00:00"))
        if stale > timedelta(days=max_age_days):
            reasons.append(f"the advisory data is {stale.days} day(s) old (limit {max_age_days})")
    if unevaluated and not allow_unevaluated:
        reasons.append(f"{len(unevaluated)} component(s) could not be evaluated")
    return {"format": "argus.vuln_gate/1", "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "result": "fail" if reasons else "pass", "reasons": reasons,
            "policy": {"fail_on": fail_on, "unknown_severity_counted_as": unknown_as, "max_age_days": max_age_days, "allow_unevaluated": allow_unevaluated,
                       "ignore_unfixed": ignore_unfixed},
            "sbom": {"serialNumber": sbom.get("serialNumber"), "components": len(comps), "version": (sbom.get("metadata") or {}).get("component", {}).get("version")},
            "advisories": {"count": count, "ecosystems": sorted(ecos), "newest_modified": newest, "files": digests},
            "counts": {"findings": len(findings), "blocking": len(blocking), "waived": len(waived), "unfixed_not_gated": len(unfixed),
                       "unevaluated": len(unevaluated), "out_of_scope": len(out_of_scope)},
            "findings": sorted(findings, key=lambda f: (-rank[f["severity"]], f["id"] or "")), "waived": waived, "unfixed_not_gated": sorted(unfixed, key=lambda f: (-rank[f["severity"]], f["id"] or ""))[:2000],
            "unevaluated": unevaluated[:500],
            "out_of_scope": out_of_scope, "waiver_problems": waiver_problems}


def ecosystems_of(sbom: dict) -> list:
    return sorted({k["ecosystem"] for k in map(component_key, sbom.get("components") or []) if k["ecosystem"]})


def fetch(sbom: dict, out: Path) -> dict:
    """Download the public OSV export of each ecosystem in the SBOM. Only the ecosystem names are sent (in the URL)."""
    import urllib.request
    from urllib.parse import quote
    out.mkdir(parents=True, exist_ok=True)
    got = {}
    for eco in sorted({e.split(":", 1)[0] for e in ecosystems_of(sbom)}):        # OSV publishes one export per base ecosystem (all releases)
        url = f"{OSV_BUCKET}/{quote(eco, safe='')}/all.zip"
        with urllib.request.urlopen(url, timeout=300) as r:          # noqa: S310 - fixed https host
            data = r.read()
        zipfile.ZipFile(io.BytesIO(data)).testzip()
        name = re.sub(r"[^A-Za-z0-9.]+", "_", eco) + ".zip"
        (out / name).write_bytes(data)
        got[name] = {"ecosystem": eco, "url": url, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    manifest = {"fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "files": got}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--sbom", required=True)
    f.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("--sbom", required=True)
    c.add_argument("--osv", required=True, help="directory (or one file) of OSV exports: all.zip files or advisory JSON")
    c.add_argument("--waivers", default=None)
    c.add_argument("--fail-on", choices=SEVERITIES, default="high")
    c.add_argument("--unknown-as", choices=SEVERITIES, default="high")
    c.add_argument("--max-age-days", type=int, default=7)
    c.add_argument("--allow-unevaluated", action="store_true")
    c.add_argument("--ignore-unfixed", action="store_true", help="do not gate on findings with no fixed version yet (they stay in the report)")
    c.add_argument("--report", default=None, help="write the JSON report here")
    a = ap.parse_args(argv)
    try:
        sbom = json.loads(Path(a.sbom).read_text())
        if a.cmd == "fetch":
            m = fetch(sbom, Path(a.out))
            print(f"fetched {len(m['files'])} ecosystem export(s) into {a.out}")
            return 0
        rep = check(sbom, Path(a.osv), waivers=a.waivers, fail_on=a.fail_on, unknown_as=a.unknown_as, max_age_days=a.max_age_days,
                    allow_unevaluated=a.allow_unevaluated, ignore_unfixed=a.ignore_unfixed)
    except (GateError, OSError, ValueError, zipfile.BadZipFile) as e:
        print(f"vuln gate error: {e}", file=sys.stderr)
        return 2
    if a.report:
        Path(a.report).parent.mkdir(parents=True, exist_ok=True)
        Path(a.report).write_text(json.dumps(rep, indent=2))
    n = rep["counts"]
    print(f"{n['findings']} finding(s) ({n['blocking']} blocking), {n['waived']} waived, {n['unfixed_not_gated']} unfixed not gated, "
          f"{n['unevaluated']} unevaluated, {n['out_of_scope']} out of scope; "
          f"advisories: {rep['advisories']['count']}, newest {rep['advisories']['newest_modified']}")
    for f in rep["findings"][:50]:
        print(f"  {f['severity'].upper():8} {f['id']:24} {f['matched_as']}  fixed in: {', '.join(f['fixed']) or 'none listed'}")
    for p in rep["waiver_problems"]:
        print(f"  waiver not applied ({p['problem']}): {json.dumps(p['waiver'])[:160]}")
    print("VULN GATE PASSED" if rep["result"] == "pass" else "VULN GATE FAILED: " + "; ".join(rep["reasons"]))
    return 0 if rep["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
