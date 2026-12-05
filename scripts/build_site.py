#!/usr/bin/env python3
"""Build the ARGUS marketing website (static HTML, no JavaScript, no third-party requests).

Claims are tied to the launch ledger (docs/LAUNCH_PROGRAM.md): every feature claim in site/claims.json names a ledger row, and the
build FAILS if that row does not exist or its status is not V (implemented and verified by tests that ran). The "Current limits" page
is generated from the rows that are not V, so the site cannot say more than the ledger does.

  python3 scripts/build_site.py [--out dist/site]
  python3 scripts/build_site.py --release --release-manifest release.json     # refuses placeholders and unreviewed legal pages

release.json: {"version": "1.0.0", "date": "2027-01-15", "files": [{"platform": "Linux x86-64", "name": "...", "url": "https://...",
               "sha256": "<64 hex>", "size": 123}], "verify": "how to verify the signature (text)"}
Without a release manifest the download page says plainly that there is no public release."""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
LEDGER = ROOT / "docs" / "LAUNCH_PROGRAM.md"
CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'"  # frame-ancestors only works as an HTTP header (docs/WEBSITE.md)
NAV = [("index.html", "Product"), ("limits.html", "Current limits"), ("security.html", "Security"), ("pricing.html", "Pricing"),
       ("download.html", "Download"), ("contact.html", "Contact")]
PLACEHOLDER = re.compile(r"\[[^\]]+\]")
_SHA = re.compile(r"^[0-9a-f]{64}$")


class SiteError(Exception):
    pass


def e(s) -> str:
    return html.escape(str(s), quote=True)


def parse_ledger(text: str) -> list[dict]:
    """Rows of every table in the ledger: {section, capability, status, gap}."""
    rows, section = [], ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if not line.startswith("| ") or set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[1] in ("Status",):
            continue
        rows.append({"section": section, "capability": cells[0], "status": cells[1], "gap": cells[-1]})
    return rows


def check_claims(claims: list, rows: list) -> None:
    problems = []
    for group in claims:
        for c in group["items"]:
            hits = [r for r in rows if r["capability"].startswith(c["ledger"])]
            if len(hits) != 1:
                problems.append(f"claim {c['title']!r}: ledger key {c['ledger']!r} matches {len(hits)} rows (need exactly 1)")
            elif not hits[0]["status"].startswith("V"):
                problems.append(f"claim {c['title']!r}: ledger row {hits[0]['capability'][:60]!r} has status {hits[0]['status']!r}, not V")
    if problems:
        raise SiteError("claims not backed by the ledger:\n  " + "\n  ".join(problems))


def _md_inline(s: str) -> str:
    s = e(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)


def check_release(cfg: dict, manifest) -> None:
    problems = [f"site.json {k} is still a placeholder: {v}" for k, v in cfg.items() if isinstance(v, str) and PLACEHOLDER.search(v)]
    if not cfg.get("legal_reviewed"):
        problems.append("legal pages have not been reviewed (site.json legal_reviewed is false)")
    if manifest is None:
        problems.append("a release build needs --release-manifest")
    else:
        for f in manifest.get("files", []):
            if not str(f.get("url", "")).startswith("https://") or not _SHA.match(str(f.get("sha256", ""))):
                problems.append(f"release file {f.get('name')!r} needs an https URL and a SHA-256")
        if not manifest.get("files"):
            problems.append("release manifest lists no files")
    if problems:
        raise SiteError("not releasable:\n  " + "\n  ".join(problems))


class Site:
    def __init__(self, cfg: dict, claims: list, rows: list, manifest=None, draft=True) -> None:
        self.cfg, self.claims, self.rows, self.manifest, self.draft = cfg, claims, rows, manifest, draft

    def page(self, path: str, title: str, body: str) -> str:
        depth = path.count("/")
        up = "../" * depth
        nav = "".join(f'<a href="{up}{href}"{" aria-current=page" if href == path else ""}>{e(label)}</a>' for href, label in NAV)
        banner = ('<div class="wrap"><p class="notice" role="note"><strong>Preview build.</strong> Company details and legal texts are '
                  'placeholders and have not been reviewed.</p></div>') if self.draft else ""
        p = self.cfg["product"]
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<title>{e(title)} | {e(p)}</title>
<meta name="description" content="{e(self.cfg['tagline'])}">
<link rel="stylesheet" href="{up}style.css">
</head>
<body>
<header class="site"><div class="wrap"><a class="brand" href="{up}index.html">{e(p)}</a><nav aria-label="Main">{nav}</nav></div></header>
{banner}
<main>
{body}
</main>
<footer><div class="wrap">
<p><a href="{up}legal/privacy.html">Privacy</a><a href="{up}legal/terms.html">Terms</a><a href="{up}contact.html">Contact</a></p>
<p>&copy; {e(self.cfg['company'])}. Statements on this site are limited to capabilities verified by tests; see <a href="{up}limits.html">current limits</a>.</p>
</div></footer>
</body>
</html>
"""

    def index(self) -> str:
        groups = "".join(
            f'<section><div class="wrap"><h2>{e(g["group"])}</h2><div class="grid">'
            + "".join(f'<div class="card"><h3>{e(c["title"])}</h3><p>{e(c["text"])}</p></div>' for c in g["items"])
            + "</div></div></section>" for g in self.claims)
        return f"""<div class="wrap hero"><h1>{e(self.cfg['tagline'])}</h1>
<p>{e(self.cfg['product'])} is a self-hosted DFIR platform. It keeps evidence intact, runs analysis tools in confinement, and labels
every result with where it came from and how sure it is.</p>
<a class="btn" href="contact.html">Talk to sales</a><a class="btn secondary" href="limits.html">See current limits</a></div>
{groups}"""

    def limits(self) -> str:
        names = {"I": "Implemented, limited verification", "P": "Partial", "M": "Not built yet", "B": "Blocked", "D": "Deferred"}
        out = []
        for r in self.rows:
            code = r["status"].split()[0].rstrip(",") if r["status"] else ""
            if code not in names and code != "V":
                raise SiteError(f"ledger row {r['capability'][:60]!r} has an unknown status {r['status']!r}")
            if code in names:
                out.append(f"<tr><td>{_md_inline(r['capability'])}</td><td>{e(names[code])}</td><td>{_md_inline(r['gap'])}</td></tr>")
        return f"""<div class="wrap prose"><h1>Current limits</h1>
<p>This list is generated from our internal launch ledger at build time. Every capability below is either not built,
only partly built, or not yet verified to the standard we require before we advertise it. Nothing on this page is advertised elsewhere
on this site.</p></div>
<div class="wrap"><table><thead><tr><th scope="col">Capability</th><th scope="col">State</th><th scope="col">What is missing</th></tr></thead>
<tbody>{''.join(out)}</tbody></table></div>"""

    def security(self) -> str:
        return f"""<div class="wrap prose"><h1>Security</h1>
<h2>Your evidence stays with you</h2>
<p>{e(self.cfg['product'])} runs on infrastructure you control. Evidence is never sent to us. Licences are verified locally, and
support bundles are created on your side for you to read before you decide to send them. They contain no evidence.</p>
<h2>Analysis tools are confined</h2>
<p>Third-party analysis tools run on read-only private copies of the evidence, under Landlock file-system rules, a seccomp
filter, resource limits, an isolated network namespace and a timeout. Each result records the isolation that applied. Malware samples
are analysed statically and are never executed.</p>
<h2>Tamper evidence</h2>
<p>Actions are recorded in a hash-chained audit log. Case exports are signed, and a standalone verifier checks every file against the
signed manifest.</p>
<h2>Reporting a vulnerability</h2>
<p>Write to <a href="mailto:{e(self.cfg['support_email'])}">{e(self.cfg['support_email'])}</a>. Please do not include real case
evidence in reports.</p></div>"""

    def pricing(self) -> str:
        rows = "".join(f"<tr><th scope=row>{e(p['name'])}</th><td>{e(p['for'])}</td></tr>" for p in self.cfg["plans"])
        if self.cfg.get("pricing_mode") == "public":
            raise SiteError("public pricing is not implemented: keep pricing_mode 'contact' until prices are decided")
        return f"""<div class="wrap prose"><h1>Pricing</h1>
<p>{e(self.cfg['product'])} is licensed per deployment, by plan and examiner seats. Each customer runs their own installation.
Prices are quoted on request.</p>
<table><thead><tr><th scope="col">Plan</th><th scope="col">For</th></tr></thead><tbody>{rows}</tbody></table>
<p>Evaluation licences last up to 7 days. When a licence expires, the installation becomes read-only: your cases and evidence remain
available to read and export.</p>
<p><a class="btn" href="contact.html">Request a quote</a></p></div>"""

    def download(self) -> str:
        m = self.manifest
        if not m:
            return """<div class="wrap prose"><h1>Download</h1>
<p>There is no public release yet. Evaluation builds are provided on request.</p>
<p><a class="btn" href="contact.html">Request an evaluation</a></p></div>"""
        rows = "".join(f"<tr><td>{e(f['platform'])}</td><td><a href=\"{e(f['url'])}\">{e(f['name'])}</a></td><td><code>{e(f['sha256'])}</code></td></tr>"
                       for f in m["files"])
        return f"""<div class="wrap"><h1>Download {e(m['version'])}</h1><p class="muted">Released {e(m['date'])}.</p>
<table><thead><tr><th scope="col">Platform</th><th scope="col">File</th><th scope="col">SHA-256</th></tr></thead><tbody>{rows}</tbody></table>
<div class="prose"><h2>Verify before installing</h2><p>{e(m.get('verify', 'Compare the SHA-256 of the file you downloaded with the value above.'))}</p></div></div>"""

    def contact(self) -> str:
        c = self.cfg
        return f"""<div class="wrap prose"><h1>Contact</h1>
<p>Sales and evaluations: <a href="mailto:{e(c['contact_email'])}">{e(c['contact_email'])}</a></p>
<p>Support for customers: <a href="mailto:{e(c['support_email'])}">{e(c['support_email'])}</a></p>
<p class="muted">Please never send case evidence by email.</p></div>"""

    def legal(self, kind: str) -> str:
        title = {"privacy": "Privacy notice", "terms": "Terms"}[kind]
        if not self.cfg.get("legal_reviewed"):
            text = ("<p class=\"notice\" role=\"note\"><strong>Draft, requires legal review.</strong> This page is a placeholder. It is not "
                    "a legal document and creates no obligations.</p>")
            if kind == "privacy":
                text += ("<p>Facts a reviewed notice will need to reflect: this website sets no cookies and loads nothing from third parties. "
                         "The product runs on the customer's infrastructure; evidence is not transmitted to us. Billing is handled by our "
                         "payment provider.</p>")
            else:
                text += ("<p>Facts reviewed terms will need to reflect: licences are offline documents with an end date; an expired licence "
                         "makes the installation read-only; licences are not revoked remotely.</p>")
        else:
            src = SITE / "legal" / f"{kind}.html"
            if not src.exists():
                raise SiteError(f"legal_reviewed is true but site/legal/{kind}.html (the reviewed text) is missing")
            text = src.read_text(encoding="utf-8")
        return f'<div class="wrap prose"><h1>{title}</h1>{text}</div>'

    def build(self, out: Path) -> list[str]:
        pages = {"index.html": ("Product", self.index()), "limits.html": ("Current limits", self.limits()),
                 "security.html": ("Security", self.security()), "pricing.html": ("Pricing", self.pricing()),
                 "download.html": ("Download", self.download()), "contact.html": ("Contact", self.contact()),
                 "legal/privacy.html": ("Privacy", self.legal("privacy")), "legal/terms.html": ("Terms", self.legal("terms"))}
        if out.exists():
            shutil.rmtree(out)
        (out / "legal").mkdir(parents=True)
        for path, (title, body) in pages.items():
            (out / path).write_text(self.page(path, title, body), encoding="utf-8")
        shutil.copyfile(SITE / "style.css", out / "style.css")
        return sorted(pages)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "dist" / "site"))
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--release-manifest")
    a = ap.parse_args(argv)
    cfg = json.loads((SITE / "site.json").read_text(encoding="utf-8"))
    claims = json.loads((SITE / "claims.json").read_text(encoding="utf-8"))
    rows = parse_ledger(LEDGER.read_text(encoding="utf-8"))
    manifest = json.loads(Path(a.release_manifest).read_text(encoding="utf-8")) if a.release_manifest else None
    try:
        check_claims(claims, rows)
        if a.release:
            check_release(cfg, manifest)
        pages = Site(cfg, claims, rows, manifest, draft=not a.release).build(Path(a.out))
    except SiteError as ex:
        print(f"site build refused: {ex}", file=sys.stderr)
        return 1
    print(json.dumps({"out": a.out, "pages": pages, "claims": sum(len(g["items"]) for g in claims), "release": a.release}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
