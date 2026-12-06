#!/usr/bin/env python3
"""Software bill of materials (CycloneDX 1.5 JSON) for an ARGUS release.

Two steps, so the SBOM lists what is really shipped and not what a requirements range would allow:

  inventory   run INSIDE an image (scripts/sbom.sh does this): prints the installed Python distributions
              (importlib.metadata) and Debian packages (/var/lib/dpkg/status) as JSON.
  build       combines one or more inventories with npm lockfiles (production dependencies only, with their
              integrity hashes) into one CycloneDX document.

Licences are copied as declared by each package. They are NOT verified here; docs/LICENSE_MATRIX.md records the reviewed ones.
A package that declares no licence gets none (never a guess). Standard library only."""
import argparse
import base64
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

SPEC = "1.5"


# ---- inventory (inside the image) -------------------------------------------------------------------------------------------------
def _py_license(md) -> dict:
    expr = md.get("License-Expression")
    if expr:
        return {"expression": expr.strip()}
    classifiers = [c.split("::")[-1].strip() for c in (md.get_all("Classifier") or []) if c.startswith("License ::")]
    classifiers = [c for c in classifiers if c not in ("OSI Approved",)]
    if classifiers:
        return {"names": sorted(set(classifiers))}
    lic = (md.get("License") or "").strip()
    if lic and lic.upper() != "UNKNOWN" and len(lic) <= 120 and "\n" not in lic:
        return {"names": [lic]}
    return {}


def inventory() -> dict:
    from importlib import metadata
    py = {}
    for d in metadata.distributions():
        name = d.metadata.get("Name")
        if not name:
            continue
        py[name.lower()] = {"name": name, "version": d.version, **_py_license(d.metadata)}
    deb = []
    status = Path("/var/lib/dpkg/status")
    if status.exists():
        for block in status.read_text(encoding="utf-8", errors="replace").split("\n\n"):
            f = dict(re.findall(r"^([A-Za-z-]+): (.*)$", block, re.M))
            if f.get("Package") and "installed" in f.get("Status", "").split():
                e = {"name": f["Package"], "version": f.get("Version", ""), "arch": f.get("Architecture", "")}
                m = re.match(r"^(\S+)(?:\s+\((\S+)\))?$", f.get("Source", "").strip())
                if m:                                  # 'Source: openssl (3.0.11-1)': security advisories are keyed by the SOURCE package
                    e["source"], e["source_version"] = m.group(1), m.group(2) or e["version"]
                deb.append(e)
    os_release = {}
    p = Path("/etc/os-release")
    if p.exists():
        os_release = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', p.read_text(), re.M))
    import platform
    return {"python": sorted(py.values(), key=lambda x: x["name"].lower()), "deb": sorted(deb, key=lambda x: x["name"]),
            "runtimes": [{"name": "cpython", "version": platform.python_version()}],
            "os": {"id": os_release.get("ID", ""), "version_id": os_release.get("VERSION_ID", "")}}


def apk_inventory(installed_db: str, os_release: str = "", runtimes=()) -> dict:
    """Alpine images have no Python: scripts/sbom.sh copies /lib/apk/db/installed out of the image and this parses it."""
    apk = []
    for block in installed_db.split("\n\n"):
        f = dict(re.findall(r"^([A-Za-z]):(.*)$", block, re.M))
        if f.get("P"):
            e = {"name": f["P"], "version": f.get("V", ""), "arch": f.get("A", "")}
            if f.get("o") and f["o"].strip() != f["P"]:   # origin (source) package: Alpine advisories are keyed by it
                e["source"], e["source_version"] = f["o"].strip(), e["version"]
            if f.get("L"):
                e["expression"] = f["L"].strip()
            apk.append(e)
    rel = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', os_release, re.M))
    return {"apk": sorted(apk, key=lambda x: x["name"]), "runtimes": list(runtimes),
            "os": {"id": rel.get("ID", "alpine"), "version_id": rel.get("VERSION_ID", "")}}


# ---- build ----------------------------------------------------------------------------------------------------------------------
def _upstream(e: dict) -> tuple:
    """purl `upstream` qualifier and CycloneDX properties for a distro package built from a differently named source package."""
    if not e.get("source") or e["source"] == e["name"]:
        return "", []
    return f"upstream={quote(e['source'], safe='')}", [{"name": "argus:source_package", "value": e["source"]},
                                                       {"name": "argus:source_version", "value": e.get("source_version") or e["version"]}]


def _licenses(entry: dict) -> list:
    if entry.get("expression"):
        return [{"expression": entry["expression"]}]
    return [{"license": {"name": n}} for n in entry.get("names", [])]


def _pypi_purl(name: str, version: str) -> str:
    return f"pkg:pypi/{re.sub(r'[-_.]+', '-', name).lower()}@{quote(version, safe='')}"


def _npm_purl(name: str, version: str) -> str:
    if name.startswith("@"):
        scope, _, base = name.partition("/")
        return f"pkg:npm/{quote(scope, safe='')}/{quote(base, safe='')}@{quote(version, safe='')}"
    return f"pkg:npm/{quote(name, safe='')}@{quote(version, safe='')}"


def _integrity_hashes(integrity: str) -> list:
    out = []
    for part in (integrity or "").split():
        alg, _, b64 = part.partition("-")
        cdx = {"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}.get(alg)
        if cdx:
            out.append({"alg": cdx, "content": base64.b64decode(b64).hex()})
    return out


def npm_components(lockfile: Path, group: str) -> list:
    lock = json.loads(lockfile.read_text(encoding="utf-8"))
    if lock.get("lockfileVersion", 0) < 2:
        raise SystemExit(f"{lockfile}: lockfileVersion {lock.get('lockfileVersion')} is not supported (need 2 or 3)")
    comps = {}
    for path, p in lock["packages"].items():
        if not path or p.get("dev") or p.get("link"):
            continue                                   # the root project, development-only packages, workspace links
        name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
        ver = p.get("version", "")
        purl = _npm_purl(name, ver)
        c = {"type": "library", "bom-ref": purl, "group": group, "name": name, "version": ver, "purl": purl, "scope": "required"}
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        h = _integrity_hashes(p.get("integrity", ""))
        if h:
            c["hashes"] = h
        if p.get("resolved"):
            c["externalReferences"] = [{"type": "distribution", "url": p["resolved"]}]
        if p.get("optional"):
            c["scope"] = "optional"
        comps[purl] = c
    return list(comps.values())


def inventory_components(inv: dict, group: str) -> list:
    comps = {}
    for e in inv.get("python", []):
        purl = _pypi_purl(e["name"], e["version"])
        c = {"type": "library", "bom-ref": f"{group}:{purl}", "group": group, "name": e["name"], "version": e["version"], "purl": purl}
        if _licenses(e):
            c["licenses"] = _licenses(e)
        comps[c["bom-ref"]] = c
    distro = inv.get("os", {}).get("id") or "debian"
    for e in inv.get("deb", []):
        q = f"?arch={quote(e['arch'])}" if e.get("arch") else ""
        if inv.get("os", {}).get("version_id"):
            q += ("&" if q else "?") + f"distro={distro}-{inv['os']['version_id']}"
        up, props = _upstream(e)
        q += ("&" if q else "?") + up if up else ""
        purl = f"pkg:deb/{distro}/{quote(e['name'], safe='')}@{quote(e['version'], safe='')}{q}"
        comps[f"{group}:{purl}"] = {"type": "library", "bom-ref": f"{group}:{purl}", "group": group, "name": e["name"],
                                    "version": e["version"], "purl": purl, **({"properties": props} if props else {})}
    for e in inv.get("apk", []):
        q = f"?arch={quote(e['arch'])}" if e.get("arch") else ""
        if inv.get("os", {}).get("version_id"):
            q += ("&" if q else "?") + f"distro={distro}-{inv['os']['version_id']}"
        up, props = _upstream(e)
        q += ("&" if q else "?") + up if up else ""
        purl = f"pkg:apk/{distro}/{quote(e['name'], safe='')}@{quote(e['version'], safe='')}{q}"
        c = {"type": "library", "bom-ref": f"{group}:{purl}", "group": group, "name": e["name"], "version": e["version"], "purl": purl,
             **({"properties": props} if props else {})}
        if _licenses(e):
            c["licenses"] = _licenses(e)
        comps[c["bom-ref"]] = c
    for e in inv.get("runtimes", []):
        purl = f"pkg:generic/{quote(e['name'], safe='')}@{quote(e['version'], safe='')}"
        comps[f"{group}:{purl}"] = {"type": "platform", "bom-ref": f"{group}:{purl}", "group": group, "name": e["name"],
                                    "version": e["version"], "purl": purl}
    return list(comps.values())


def build(name: str, version: str, inventories: list, lockfiles: list, timestamp: str) -> dict:
    comps = []
    for group, path in inventories:
        comps += inventory_components(json.loads(Path(path).read_text(encoding="utf-8")), group)
    for group, path in lockfiles:
        comps += npm_components(Path(path), group)
    comps.sort(key=lambda c: (c["group"], c["name"].lower(), c["version"]))
    seen = set()
    for c in comps:
        if c["bom-ref"] in seen:
            raise SystemExit(f"duplicate component {c['bom-ref']}")
        seen.add(c["bom-ref"])
    return {
        "bomFormat": "CycloneDX", "specVersion": SPEC, "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": timestamp,
                     "tools": {"components": [{"type": "application", "name": "argus scripts/sbom.py"}]},
                     "component": {"type": "application", "bom-ref": f"argus@{version}", "name": name, "version": version}},
        "components": comps,
    }


def _pair(s: str) -> tuple:
    group, sep, path = s.partition("=")
    if not sep or not group or not path:
        raise argparse.ArgumentTypeError("expected GROUP=PATH")
    return group, path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("inventory")
    k = sub.add_parser("apk-inventory")
    k.add_argument("--installed", required=True, help="a copy of /lib/apk/db/installed")
    k.add_argument("--os-release", default=None)
    k.add_argument("--runtime", action="append", default=[], metavar="NAME=VERSION")
    b = sub.add_parser("build")
    b.add_argument("--name", default="argus")
    b.add_argument("--version", required=True)
    b.add_argument("--inventory", action="append", type=_pair, default=[], metavar="GROUP=PATH")
    b.add_argument("--npm-lock", action="append", type=_pair, default=[], metavar="GROUP=PATH")
    b.add_argument("--timestamp", default=None, help="ISO 8601; default now (UTC)")
    b.add_argument("-o", "--output", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "inventory":
        json.dump(inventory(), sys.stdout, indent=1)
        return 0
    if a.cmd == "apk-inventory":
        rts = [{"name": n, "version": v.lstrip("v")} for n, _, v in (r.partition("=") for r in a.runtime)]
        rel = Path(a.os_release).read_text() if a.os_release else ""
        json.dump(apk_inventory(Path(a.installed).read_text(encoding="utf-8", errors="replace"), rel, rts), sys.stdout, indent=1)
        return 0
    if not a.inventory and not a.npm_lock:
        ap.error("give at least one --inventory or --npm-lock")
    ts = a.timestamp or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    doc = build(a.name, a.version, a.inventory, a.npm_lock, ts)
    Path(a.output).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"{a.output}: {len(doc['components'])} components")
    return 0


if __name__ == "__main__":
    sys.exit(main())
