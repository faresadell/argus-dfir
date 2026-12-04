"""capa / FLOSS adapters (engine/flare.py) through API -> runner -> engine.

  FIXTURE - recorded, sanitised output of the REAL capa 10.0.0 / FLOSS 3.2.0 over the synthetic executable in tests/fixtures/flare/fixture_src.py:
            exercises the summarisers, the correlation rule and the "not configured" paths on any machine.
  REAL    - the same synthetic source compiled with gcc and analysed by the REAL capa and FLOSS (installed with scripts/install_flare_tools.sh and
            configured through ARGUS_CAPA_PATH / ARGUS_CAPA_RULES / ARGUS_CAPA_SIGS / ARGUS_FLOSS_PATH). Skipped (NOT passed) without them.
The sample is never executed by ARGUS or by these tests; FLOSS emulation (interpretation, not native execution) runs only where a test enables it."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "fixtures" / "flare")]
import fixture_src as FX  # noqa: E402
import test_engine_investigate as _ti  # noqa: E402
import test_engine_windows as _tw  # noqa: E402
from argus_core.engine import flare as F  # noqa: E402
from argus_core.engine.correlate import correlate  # noqa: E402
from argus_core.engine.report import verify_report  # noqa: E402
from argus_core.engine.tools import AVAILABLE, MISSING_DEPENDENCY, UNAVAILABLE  # noqa: E402
from test_engine_malware import build_pe  # noqa: E402

FIX = HERE.parent / "fixtures" / "flare"
HAVE_GCC = shutil.which("gcc") is not None
HAVE_CAPA = F.capa_state()[0] == AVAILABLE
HAVE_FLOSS = F.floss_state()[0] == AVAILABLE


def fixture_elf() -> bytes:
    with tempfile.TemporaryDirectory() as d:
        return FX.build(os.path.join(d, "fx.elf"))


class Summaries(unittest.TestCase):
    """FIXTURE: recorded real tool output -> bounded summaries."""

    def test_capa_summary_keeps_capabilities_with_mbc_and_drops_library_rules(self):
        s = F.summarise_capa(json.loads((FIX / "capa-10.0.0-fixture-elf.json").read_text()))
        names = {c["name"] for c in s["capabilities"]}
        self.assertEqual((s["format"], s["arch"], s["os"]), ("elf", "amd64", "linux"))
        self.assertTrue({"act as TCP client", "create TCP socket", "connect TCP socket", "send data on socket", "convert IP address from string"} <= names)
        self.assertNotIn("contain loop", names)                                   # capa marks it lib: true
        self.assertEqual(s["capabilities_total"], len(s["capabilities"]))
        tcp = next(c for c in s["capabilities"] if c["name"] == "act as TCP client")
        self.assertEqual((tcp["namespace"], tcp["mbc"]), ("communication/tcp/client", ["C0001.008"]))
        self.assertTrue(all(a.startswith("0x") for c in s["capabilities"] for a in c["addresses"]))

    def test_floss_summary_recovers_the_marker_and_literal_indicators(self):
        s = F.summarise_floss(json.loads((FIX / "floss-3.2.0-emulation-fixture-elf.json").read_text()))
        got = [x["string"] for v in s["recovered"].values() for x in v]
        self.assertEqual(got, [FX.MARKER])
        self.assertEqual(s["indicators"]["ips"], [FX.ADDRESS])
        self.assertIn(FX.URL, s["indicators"]["urls"])
        self.assertEqual(s["indicators"]["hosts"], [])                               # the URL host is an address, not a name

    def test_indicator_extraction_bounds_and_filters(self):
        ind = F._indicators(["connect to 0.0.0.0 and 224.0.0.1", "see https://c2.example.net/x?y=1", "ver 1.2.3.4.5", "10.1.2.3"])
        self.assertEqual(ind["ips"], ["10.1.2.3"])                                   # unspecified, multicast and dotted version strings dropped
        self.assertEqual(ind["hosts"], ["c2.example.net"])


class States(unittest.TestCase):
    """Availability is probed, never assumed: missing binary / rules / signatures each give their own state."""

    def test_missing_binary_rules_and_signatures(self):
        with mock.patch.dict(os.environ, {"ARGUS_CAPA_PATH": "/nonexistent-argus/capa", "ARGUS_FLOSS_PATH": "/nonexistent-argus/floss"}):
            self.assertEqual(F.capa_state()[0], UNAVAILABLE)
            self.assertEqual(F.floss_state()[0], UNAVAILABLE)
        if HAVE_CAPA:
            with tempfile.TemporaryDirectory() as d:
                gone = os.path.join(d, "absent")
                with mock.patch.dict(os.environ, {"ARGUS_CAPA_RULES": gone}):
                    self.assertEqual(F.capa_state()[0], MISSING_DEPENDENCY)
                with mock.patch.dict(os.environ, {"ARGUS_CAPA_SIGS": gone}):
                    self.assertEqual(F.capa_state()[0], MISSING_DEPENDENCY)

    def test_tree_hash_is_order_independent_and_content_sensitive(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "b").mkdir()
            (p / "a.yml").write_text("x")
            (p / "b" / "c.yml").write_text("y")
            (p / "ignored.txt").write_text("z")
            h1 = F.tree_sha256(p, (".yml",))
            self.assertEqual(h1[1], 2)
            (p / "b" / "c.yml").write_text("y2")
            self.assertNotEqual(F.tree_sha256(p, (".yml",))[0], h1[0])
            import importlib.util                                                   # the installer's stdlib-only twin must agree exactly
            spec = importlib.util.spec_from_file_location("flare_tree_hash", HERE.parents[1] / "scripts" / "flare_tree_hash.py")
            twin = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(twin)
            self.assertEqual(twin.tree_sha256(p, (".yml",)), F.tree_sha256(p, (".yml",)))


class Correlation(unittest.TestCase):
    """FIXTURE: the correlation rule over a consolidated result (pure function)."""

    def _cons(self, same_evidence=False):
        b = {"item_id": "b1", "basis": [{"evidence_id": "ev-bin", "sha256": "0" * 64}],
             "data": {"rule": "binary_embedded_network_indicators", "ips": [FX.ADDRESS], "urls": [FX.URL], "hosts": ["c2.example.net"]}}
        flow = {"item_id": "f1", "basis": [{"evidence_id": "ev-bin" if same_evidence else "ev-pcap", "sha256": "1" * 64}],
                "data": {"proto": "tcp", "src": FX.ADDRESS, "dst": "10.0.0.5", "packets": 2, "first_ts": "2025-01-01T00:00:00Z", "last_ts": "2025-01-01T00:00:01Z"}}
        dns = {"item_id": "d1", "basis": [{"evidence_id": "ev-pcap", "sha256": "1" * 64}], "data": {"qname": "C2.example.net."}}
        return {"observations": [b, flow, dns], "findings": [], "timeline": []}

    def test_embedded_address_and_host_seen_in_another_evidence_capture(self):
        by = {c["rule"]: c for c in correlate(self._cons())}
        self.assertEqual(set(by), {"binary_address_in_capture", "binary_host_in_dns"})
        self.assertEqual(sorted(by["binary_address_in_capture"]["members"]), ["b1", "f1"])
        self.assertIn("not proof", by["binary_address_in_capture"]["not_established"])

    def test_same_evidence_never_correlates_with_itself(self):
        self.assertNotIn("binary_address_in_capture", {c["rule"] for c in correlate(self._cons(same_evidence=True))})


class Engine(_ti.Investigate):
    def _go(self, *blobs, env=None):
        with mock.patch.dict(os.environ, env or {}):
            self.start()
            evs = [self.upload(b, f"item{i}.bin") for i, b in enumerate(blobs)]
            r = self.investigate(*evs)
            self.assertEqual(r.status_code, 202, r.text)
            rid = r.json()["id"]
            done = self.runner().run_request(rid)
            ts = self.tasks_of(rid)
        self.assertEqual(done["status"], "completed", {n: (t["state"], t.get("error_code")) for n, t in ts.items() if t["state"] not in ("completed", "cancelled")})
        rep = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice").json()
        self.assertTrue(verify_report(rep))
        return ts, rep

    def test_unconfigured_tools_are_reported_not_faked(self):
        """FIXTURE environment: both binaries point nowhere. The task is planned without them and says so; no capa/FLOSS item appears."""
        env = {"ARGUS_CAPA_PATH": "/nonexistent-argus/capa", "ARGUS_FLOSS_PATH": "/nonexistent-argus/floss"}
        ts, rep = self._go(build_pe(["ExitProcess"], section_flags=0x60000020), env=env)
        r = ts["e0.malware"]["result"]["result"]
        self.assertTrue(any(w.startswith("capa analysis not performed") for w in r["warnings"]))
        self.assertTrue(any(w.startswith("FLOSS string extraction not performed") for w in r["warnings"]))
        self.assertFalse([i for i in r["items"] if str(i.get("data", {}).get("rule", "")).startswith(("capa", "floss"))])

    @unittest.skipUnless(HAVE_CAPA and HAVE_FLOSS and HAVE_GCC, "capa, floss or gcc missing: NOT run")
    def test_real_capa_and_static_floss_over_the_synthetic_executable(self):
        ts, rep = self._go(fixture_elf())
        r = ts["e0.malware"]["result"]["result"]
        obs = {i["data"].get("rule"): i for i in r["items"] if i["kind"] == "observation"}
        c = obs["capa_summary"]["data"]
        names = {x["name"] for x in c["capabilities"]}
        self.assertTrue({"act as TCP client", "create TCP socket", "connect TCP socket", "send data on socket"} <= names)   # ground truth: the source does exactly this
        self.assertIn("C0001.008", c["mbc"])
        rules, sigs = F.capa_paths()
        self.assertEqual(c["rules_sha256"], F.tree_sha256(rules, (".yml", ".yaml"))[0])
        self.assertEqual(c["sigs_sha256"], F.tree_sha256(sigs, (".sig", ".pat"))[0])
        self.assertFalse(c["isolation"]["shell"])
        self.assertTrue(c["isolation"]["env_scrubbed"])
        self.assertEqual([f for f in r["items"] if f["kind"] == "finding" and f["data"].get("rule") == "capa"], [])     # benign networking is not a finding
        fl = obs["floss_summary"]["data"]
        self.assertEqual(fl["mode"], "static")
        self.assertTrue(any("FLOSS ran in static mode" in w for w in r["warnings"]))
        self.assertNotIn("floss_recovered_strings", obs)                         # no emulation, so the XOR-encoded marker is NOT recovered
        ind = obs["binary_embedded_network_indicators"]["data"]
        self.assertEqual(ind["ips"], [FX.ADDRESS])
        self.assertIn(FX.URL, ind["urls"])
        self.assertTrue(any("NOT done: native execution" in w and "emulation" in w for w in r["warnings"]))
        self.assertEqual(r["output"]["counts"]["capa_capabilities"], len(c["capabilities"]))

    @unittest.skipUnless(HAVE_FLOSS and HAVE_GCC, "floss or gcc missing: NOT run")
    def test_real_floss_emulation_recovers_the_encoded_marker_when_policy_allows(self):
        ts, rep = self._go(fixture_elf(), env={"ARGUS_FLOSS_EMULATION": "1"})
        r = ts["e0.malware"]["result"]["result"]
        obs = {i["data"].get("rule"): i for i in r["items"] if i["kind"] == "observation"}
        self.assertEqual(obs["floss_summary"]["data"]["mode"], "static+emulation")
        rec = [x["string"] for v in obs["floss_recovered_strings"]["data"].values() if isinstance(v, list) for x in v]
        self.assertIn(FX.MARKER, rec)
        self.assertNotIn(FX.MARKER.encode(), fixture_elf())                     # ground truth: the marker is not a plain string in the file
        self.assertIn("floss_obfuscated_strings", {f["data"].get("rule") for f in r["items"] if f["kind"] == "finding"})
        self.assertFalse(any("NOT done" in w and "emulation" in w for w in r["warnings"]))

    @unittest.skipUnless(HAVE_FLOSS and HAVE_GCC, "floss or gcc missing: NOT run")
    def test_real_embedded_address_correlates_with_a_capture_from_other_evidence(self):
        ts, rep = self._go(fixture_elf(), _tw.pcap_with(FX.ADDRESS))
        cor = [c for c in rep["correlations"] if c["rule"] == "binary_address_in_capture"]
        self.assertEqual(len(cor), 1)
        self.assertIn(FX.ADDRESS, cor[0]["title"])
        self.assertEqual(len(set(cor[0]["evidence_ids"])), 2)
        self.assertIn("binary_address_in_capture", {f["rule"] for f in rep["findings"] if f["rule"]})

    def test_timesketch_export_carries_every_placed_event_and_the_report_hash(self):
        """REAL engine over the synthetic EVTX (no external tool): the Timesketch JSONL is derived from the same report, one line per placed event."""
        ts, rep = self._go(_tw.evtx_bytes())
        rid = rep["request_id"]
        r = self.call("GET", f"/v1/engine/requests/{rid}/report", "alice", params={"format": "timesketch"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.headers["content-type"].startswith("application/x-ndjson"))
        self.assertEqual(r.headers["x-report-sha256"], rep["sha256"])
        self.assertIn(".jsonl", r.headers["content-disposition"])
        lines = [json.loads(x) for x in r.text.splitlines()]
        self.assertEqual(len(lines), len(rep["timeline"]))
        self.assertTrue(lines)
        for ln, ev in zip(lines, rep["timeline"]):
            self.assertTrue({"message", "datetime", "timestamp_desc", "timestamp"} <= set(ln))   # the fields Timesketch's importer requires
            self.assertEqual((ln["datetime"], ln["timestamp_desc"], ln["message"]), (ev["when_utc"], ev["kind"], ev["description"]))
            self.assertEqual(ln["argus_report_sha256"], rep["sha256"])
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{rid}/report", "alice", params={"format": "csv"}).status_code, 422)


for _n in dir(_ti.Investigate):                       # run only this module's tests here; the inherited ones run in their own module
    if _n.startswith("test_") and _n not in Engine.__dict__:
        setattr(Engine, _n, None)

if __name__ == "__main__":
    unittest.main()
