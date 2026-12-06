"""Offline vulnerability gate (scripts/vuln_gate.py) on a SYNTHETIC SBOM and SYNTHETIC OSV advisories written here (no network). The dpkg ordering
was also checked by hand against `dpkg --compare-versions` on 400 random pairs of this host's installed versions (0 mismatches)."""
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("argus_vuln_gate", ROOT / "scripts" / "vuln_gate.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
sys.path.insert(0, str(ROOT / "scripts"))
import sbom as SB  # noqa: E402

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
FRESH = "2026-12-05T08:00:00Z"


def comp(purl, **props):
    c = {"type": "library", "name": purl.split("/")[-1].split("@")[0], "version": purl.split("@")[1].split("?")[0], "purl": purl}
    if props:
        c["properties"] = [{"name": k, "value": v} for k, v in props.items()]
    return c


SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:x", "components": [
    comp("pkg:pypi/jinja2@3.1.2"),
    comp("pkg:npm/%40scope/lib@1.4.0"),
    comp("pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.8&upstream=openssl", **{"argus:source_version": "3.0.11-1~deb12u1"}),
    comp("pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12.8"),
    comp("pkg:generic/cpython@3.13.1")]}


def adv(i, eco, name, events=None, versions=None, sev=None, cvss=None, modified=FRESH, **extra):
    a = {"id": i, "modified": modified, "summary": f"{i} summary", "affected": [{"package": {"ecosystem": eco, "name": name},
                                                                              "ranges": [{"type": "ECOSYSTEM", "events": events}] if events else [],
                                                                              "versions": versions or []}], **extra}
    if sev:
        a["database_specific"] = {"severity": sev}
    if cvss:
        a["severity"] = [{"type": "CVSS_V3", "score": cvss}]
    return a


def osv_dir(advs, as_zip=True):
    d = Path(tempfile.mkdtemp(prefix="osv-"))
    if as_zip:
        by: dict = {}
        for a in advs:
            by.setdefault(a["affected"][0]["package"]["ecosystem"].split(":")[0], []).append(a)
        for eco, lst in by.items():
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for a in lst:
                    z.writestr(f"../../evil/{a['id']}.json", json.dumps(a))          # hostile member names: parsed in memory, never extracted
            (d / f"{eco}.zip").write_bytes(buf.getvalue())
    else:
        for a in advs:
            (d / f"{a['id']}.json").write_text(json.dumps(a))
    return d


BASE = [adv("GHSA-jinja", "PyPI", "Jinja2", [{"introduced": "0"}, {"fixed": "3.1.3"}], sev="MODERATE"),
        adv("GHSA-npm", "npm", "@scope/lib", [{"introduced": "1.2.0"}, {"fixed": "1.4.1"}], cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        adv("DSA-ssl", "Debian:12", "openssl", [{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}]),
        adv("DSA-zlib-old", "Debian:12", "zlib", [{"introduced": "0"}, {"fixed": "1:1.2.13.dfsg-1"}]),
        adv("GHSA-gone", "PyPI", "jinja2", versions=["3.1.2"], sev="CRITICAL", withdrawn="2026-01-01T00:00:00Z")]


class Gate(unittest.TestCase):
    def run_check(self, advs=BASE, **kw):
        return V.check(SBOM, osv_dir(advs), now=NOW, **kw)

    def test_matches_severities_and_blocking(self):
        r = self.run_check()
        got = {f["id"]: (f["severity"], f["matched_as"]) for f in r["findings"]}
        self.assertEqual(got, {"GHSA-jinja": ("medium", "PyPI/jinja2@3.1.2"), "GHSA-npm": ("critical", "npm/@scope/lib@1.4.0"),
                               "DSA-ssl": ("high", "Debian:12/openssl@3.0.11-1~deb12u1")})       # zlib already fixed; withdrawn ignored
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "DSA-ssl")["severity_source"], "none (counted as high)")
        self.assertEqual(r["result"], "fail")
        self.assertEqual(r["counts"]["blocking"], 2)
        self.assertEqual(r["out_of_scope"], [{"component": "pkg:generic/cpython@3.13.1", "reason": "purl type 'generic' is not covered by OSV"}])
        self.assertEqual(r["unevaluated"], [])

    def test_waivers_apply_only_while_valid(self):
        w = Path(tempfile.mkdtemp()) / "w.json"
        w.write_text(json.dumps({"waivers": [
            {"id": "GHSA-npm", "package": "pkg:npm/%40scope/lib", "reason": "not reachable", "expires": "2027-01-31", "approved_by": "sec-lead"},
            {"id": "DSA-ssl", "package": "pkg:deb/debian/libssl3", "reason": "old", "expires": "2026-11-01", "approved_by": "sec-lead"},
            {"id": "X", "package": "pkg:pypi/x", "reason": "", "expires": "2027-01-01", "approved_by": "a"}]}))
        r = self.run_check(waivers=w)
        self.assertEqual([f["id"] for f in r["waived"]], ["GHSA-npm"])
        self.assertEqual(sorted(p["problem"] for p in r["waiver_problems"]), ["expired", "needs non-empty id, package, reason, expires, approved_by"])
        self.assertIn("DSA-ssl", [f["id"] for f in r["findings"]])
        self.assertEqual(r["result"], "fail")

    def test_pass_when_nothing_blocks(self):
        advs = [adv("GHSA-jinja", "PyPI", "jinja2", [{"introduced": "0"}, {"fixed": "3.1.3"}], sev="LOW"), BASE[3],
                adv("N-1", "npm", "other", [{"introduced": "0"}])]
        r = self.run_check(advs)
        self.assertEqual(r["unevaluated"], [])
        self.assertEqual((r["result"], r["counts"]["findings"]), ("pass", 1))

    def test_missing_ecosystem_is_unevaluated_and_fails_unless_allowed(self):
        advs = [a for a in BASE if not a["id"].startswith("DSA")] + [adv("N-1", "npm", "x", [{"introduced": "0"}], sev="LOW")]
        advs = [a for a in advs if a["id"] not in ("GHSA-npm",)]
        r = self.run_check(advs, fail_on="critical")
        self.assertEqual({u["reason"] for u in r["unevaluated"]}, {"the advisory data has no Debian:12 advisories"})
        self.assertEqual(r["reasons"], ["2 component(s) could not be evaluated"])
        r = self.run_check(advs, fail_on="critical", allow_unevaluated=True)
        self.assertEqual((r["result"], r["policy"]["allow_unevaluated"]), ("pass", True))

    def test_stale_data_and_unparsable_versions(self):
        old = [dict(a, modified="2026-10-01T00:00:00Z") for a in BASE]
        self.assertTrue(any("day(s) old" in x for x in self.run_check(old)["reasons"]))
        bad = [adv("N-bad", "npm", "@scope/lib", [{"introduced": "0"}, {"fixed": "not.a.version!"}], sev="LOW")] + BASE[2:4] + [adv("P", "PyPI", "z", versions=["1"])]
        r = self.run_check(bad)
        self.assertEqual([u["advisory"] for u in r["unevaluated"]], ["N-bad"])
        self.assertEqual(r["result"], "fail")

    def test_last_affected_and_plain_json_files(self):
        advs = [adv("L-1", "PyPI", "jinja2", [{"introduced": "3.0"}, {"last_affected": "3.1.2"}], sev="HIGH"),
                adv("L-2", "PyPI", "jinja2", [{"introduced": "3.0"}, {"last_affected": "3.1.1"}], sev="HIGH")] + BASE[1:4]
        r = V.check(SBOM, osv_dir(advs, as_zip=False), now=NOW)
        self.assertEqual(sorted(f["id"] for f in r["findings"] if f["id"].startswith("L-")), ["L-1"])

    def test_ignore_unfixed_is_explicit_and_reported(self):
        advs = BASE[:2] + [adv("DSA-open", "Debian:12", "openssl", [{"introduced": "0"}], sev="HIGH"), BASE[3]]
        r = self.run_check(advs, fail_on="critical")
        self.assertEqual(r["counts"]["blocking"], 1)                                      # GHSA-npm (critical)
        r = self.run_check(advs, fail_on="high", ignore_unfixed=True)
        self.assertEqual([f["id"] for f in r["unfixed_not_gated"]], ["DSA-open"])
        self.assertTrue(r["policy"]["ignore_unfixed"])
        self.assertNotIn("DSA-open", [f["id"] for f in r["findings"]])

    def test_ubuntu_lts_release_naming(self):
        sb = {"bomFormat": "CycloneDX", "components": [comp("pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-24.04&upstream=openssl",
                                                           **{"argus:source_version": "3.0.13-0ubuntu3.4"})]}
        advs = [adv("USN-1", "Ubuntu:24.04:LTS", "openssl", [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}], sev="HIGH"),
                adv("USN-2", "Ubuntu:Pro:24.04:LTS", "openssl", [{"introduced": "0"}, {"fixed": "9"}], sev="HIGH")]
        r = V.check(sb, osv_dir(advs), now=NOW)
        self.assertEqual([(f["id"], f["matched_as"]) for f in r["findings"]], [("USN-1", "Ubuntu:24.04:LTS/openssl@3.0.13-0ubuntu3.4")])

    def test_cli_exit_codes(self):
        d = Path(tempfile.mkdtemp())
        (d / "s.json").write_text(json.dumps(SBOM))
        osv = osv_dir(BASE)
        self.assertEqual(V.main(["check", "--sbom", str(d / "s.json"), "--osv", str(osv), "--max-age-days", "100000", "--report", str(d / "r.json")]), 1)
        self.assertEqual(json.loads((d / "r.json").read_text())["result"], "fail")
        self.assertEqual(V.main(["check", "--sbom", str(d / "s.json"), "--osv", str(d / "nothing")]), 2)
        self.assertEqual(V.main(["check", "--sbom", str(d / "s.json"), "--osv", str(osv), "--fail-on", "critical", "--max-age-days", "100000",
                                 "--allow-unevaluated"]), 1)                                     # GHSA-npm is critical


class SbomSource(unittest.TestCase):
    def test_source_package_is_recorded_for_advisory_matching(self):
        inv = {"python": [], "deb": [{"name": "libssl3", "version": "3.0.11-1~deb12u1", "arch": "amd64", "source": "openssl", "source_version": "3.0.11-1~deb12u1"},
                                     {"name": "zlib1g", "version": "1:1.2.13.dfsg-1", "arch": "amd64"}],
               "runtimes": [], "os": {"id": "debian", "version_id": "12"}}
        d = Path(tempfile.mkdtemp())
        (d / "inv.json").write_text(json.dumps(inv))
        doc = SB.build("argus", "1.0", [("api-image", str(d / "inv.json"))], [], "2026-12-06T00:00:00Z")
        c = {x["name"]: x for x in doc["components"]}
        self.assertEqual(c["libssl3"]["purl"], "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl")
        self.assertNotIn("upstream", c["zlib1g"]["purl"])
        self.assertEqual(V.component_key(c["libssl3"])["name"], "openssl")


if __name__ == "__main__":
    unittest.main()
