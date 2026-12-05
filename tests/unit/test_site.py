"""Website build: every claim must be backed by a verified (V) ledger row, the limits page lists every row that is not V, pages
load nothing from third parties, and a release build refuses placeholders, unreviewed legal pages and download links without hashes."""
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build_site as B  # noqa: E402

LEDGER = """## 1. Things
| Capability | Status | Where | Gap |
|---|---|---|---|
| Alpha works | V | a.py | — |
| Beta half | P | b.py | needs `more` |
| Gamma | M | — | **B** owner |
"""


def cfg(**kw):
    c = json.loads((ROOT / "site" / "site.json").read_text())
    c.update(kw)
    return c


class Site(unittest.TestCase):
    def test_real_claims_are_all_backed_by_verified_rows(self):
        rows = B.parse_ledger((ROOT / "docs" / "LAUNCH_PROGRAM.md").read_text())
        B.check_claims(json.loads((ROOT / "site" / "claims.json").read_text()), rows)

    def test_claim_on_unverified_missing_or_ambiguous_row_fails(self):
        rows = B.parse_ledger(LEDGER)
        B.check_claims([{"group": "g", "items": [{"title": "t", "text": "x", "ledger": "Alpha"}]}], rows)
        for key in ("Beta", "Gamma", "Delta", ""):
            with self.assertRaises(B.SiteError, msg=key):
                B.check_claims([{"group": "g", "items": [{"title": "t", "text": "x", "ledger": key}]}], rows)

    def test_build_pages_limits_and_no_external_resources(self):
        rows = B.parse_ledger(LEDGER)
        claims = [{"group": "G", "items": [{"title": "Alpha <b>", "text": "works", "ledger": "Alpha"}]}]
        with tempfile.TemporaryDirectory() as d:
            pages = B.Site(cfg(), claims, rows).build(Path(d))
            self.assertIn("legal/terms.html", pages)
            limits = Path(d, "limits.html").read_text()
            self.assertIn("Beta half", limits)
            self.assertIn("Gamma", limits)
            self.assertNotIn("Alpha works", limits)
            self.assertIn("<code>more</code>", limits)
            index = Path(d, "index.html").read_text()
            self.assertIn("Alpha &lt;b&gt;", index)                         # escaped
            self.assertIn("Preview build", index)
            self.assertIn("no public release", Path(d, "download.html").read_text())
            self.assertIn("Draft, requires legal review", Path(d, "legal/privacy.html").read_text())
            for p in Path(d).rglob("*.html"):
                t = p.read_text()
                self.assertIn("Content-Security-Policy", t)
                self.assertNotIn("<script", t)
                self.assertFalse(re.search(r'(src|href)="(https?:)?//', t), f"{p.name} references a remote resource")

    def test_unknown_ledger_status_fails(self):
        rows = B.parse_ledger(LEDGER.replace("| P |", "| Q |"))
        with self.assertRaises(B.SiteError):
            B.Site(cfg(), [], rows).limits()

    def test_release_gate(self):
        good = {"version": "1.0.0", "date": "2027-01-15", "files": [{"platform": "Linux", "name": "a.tar.gz",
                                                                     "url": "https://downloads.example/a.tar.gz", "sha256": "a" * 64}]}
        with self.assertRaises(B.SiteError):
            B.check_release(cfg(), good)                                     # placeholders + unreviewed legal
        ok = cfg(company="Example Ltd", contact_email="sales@example.com", support_email="support@example.com", legal_reviewed=True)
        B.check_release(ok, good)
        for bad in (None, {**good, "files": []}, {**good, "files": [{**good["files"][0], "sha256": "x"}]},
                    {**good, "files": [{**good["files"][0], "url": "http://insecure/a"}]}):
            with self.assertRaises(B.SiteError):
                B.check_release(ok, bad)

    def test_public_pricing_is_refused_until_implemented(self):
        with self.assertRaises(B.SiteError):
            B.Site(cfg(pricing_mode="public"), [], []).pricing()


if __name__ == "__main__":
    unittest.main()
