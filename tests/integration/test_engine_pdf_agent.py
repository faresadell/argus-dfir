"""PDF triage specialist (`pdf.agent`, capability `pdf.triage`).
  UNIT/FIXTURE - `derive` on literal observation dicts (no tool run).
  REAL         - real qpdf through the real worker queue, including a genuinely encrypted PDF made by `qpdf --encrypt`. Skipped (NOT passed) without qpdf.
  INTEGRATION  - registration/discovery over the real API."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import support_files  # noqa: E402
import test_engine_worker as tw  # noqa: E402

from argus_core.engine.specialists import derive  # noqa: E402


def triage(ev, **extra):
    t = {"node": "tri", "capability": "pdf.triage", "inputs": {"evidence_id": ev}, "tools": ["analysis.qpdf"],
         "permissions": ["analysis.run", "evidence.open_for_analysis"]}
    t.update(extra)
    return t


class Derive(unittest.TestCase):
    def test_facts_come_only_from_named_keys(self):
        """UNIT/FIXTURE"""
        d = derive([{"key": "qpdf:pdfversion", "value": '"1.7"'}, {"key": "Info:Producer", "value": '"X"'}, {"key": "Trailer:ID", "value": "[]"}])
        self.assertEqual((d["pdf_version"], d["encrypted"], d["info"], d["warning_count"]), ("1.7", False, {"Producer": "X"}, 0))
        self.assertTrue(derive([{"key": "Trailer:Encrypt", "value": '"5 0 R"'}])["encrypted"])
        self.assertEqual(derive([{"key": "qpdf:warnings", "value": json.dumps("w1\nw2\n")}])["warning_count"], 2)
        self.assertEqual(derive([])["pdf_version"], "")


class PdfAgent(tw.WorkerBackedEngine):
    def upload_bytes(self, data, name):
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=data, headers=tw.H, params={"filename": name})
        self.assertEqual(up.status_code, 201, up.text)
        return up.json()["id"]

    def run_triage(self, ev):
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice", json={"tasks": [triage(ev)], "evidence_ids": [ev]})
        self.assertEqual(r.status_code, 202, r.text)
        done = self.runner().run_request(r.json()["id"])
        return done, self.tasks_of(r.json()["id"])["tri"]

    def test_agent_is_discoverable_with_its_real_capability(self):
        """INTEGRATION"""
        agents = {a["id"]: a for a in self.call("GET", "/v1/engine/agents", "alice").json()}
        self.assertIn("pdf.agent", agents)
        self.assertEqual([c["name"] for c in agents["pdf.agent"]["capabilities"]], ["pdf.triage"])
        self.assertFalse(agents["pdf.agent"].get("ai_assisted", False))

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_real_qpdf_triage_of_a_plain_pdf(self):
        """REAL"""
        self.start()
        done, t = self.run_triage(self.ev)
        self.assertEqual(done["status"], "completed", done)
        res = t["result"]["result"]
        out = res["output"]
        self.assertFalse(out["encrypted"])
        self.assertRegex(out["pdf_version"], r"^\d\.\d$")
        self.assertIn("Producer", out["info"])
        kinds = [i["kind"] for i in res["items"]]
        self.assertNotIn("finding", kinds)
        self.assertTrue(all(i["basis"] for i in res["items"] if i["kind"] == "observation"))
        self.assertTrue(any("NOT examined" in w for w in res["warnings"]))
        self.assertEqual(res["provenance"][0]["tool"], "analysis.qpdf")
        self.assertEqual([j.status for j in self.jobs()], ["succeeded"])

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_real_encrypted_pdf_yields_an_evidence_supported_finding(self):
        """REAL: the PDF is encrypted by the real qpdf."""
        plain = support_files.make_pdf(self.tmp_src / "plain_for_enc.pdf")
        enc = self.tmp_src / "enc.pdf"
        subprocess.run(["qpdf", "--encrypt", "", "owner", "256", "--", str(plain), str(enc)], check=True, capture_output=True)
        ev = self.upload_bytes(enc.read_bytes(), "enc.pdf")
        self.start()
        done, t = self.run_triage(ev)
        self.assertEqual(done["status"], "completed", done)
        res = t["result"]["result"]
        self.assertTrue(res["output"]["encrypted"])
        f = [i for i in res["items"] if i["kind"] == "finding"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["confidence"], f[0]["severity"]), (1.0, "info"))
        self.assertTrue(f[0]["basis"])

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_real_pdf_dates_become_timeline_events_with_source_and_normalized_time(self):
        """REAL qpdf on a hand-written PDF whose Info dates are known exactly."""
        pdf = support_files.make_info_pdf(self.tmp_src / "dates.pdf", {"CreationDate": "D:20240501100000+02'00'", "ModDate": "D:20240502"})
        ev = self.upload_bytes(pdf.read_bytes(), "dates.pdf")
        self.start()
        done, t = self.run_triage(ev)
        self.assertEqual(done["status"], "completed", done)
        tl = {e["kind"]: e for e in t["result"]["result"]["timeline"]}
        c, m = tl["pdf.created"], tl["pdf.modified"]
        self.assertEqual((c["source_timestamp"], c["normalized_utc"], c["timezone_basis"], c["precision"]), ("D:20240501100000+02'00'", "2024-05-01T08:00:00Z", "offset", "second"))
        self.assertEqual((m["normalized_utc"], m["timezone_basis"], m["precision"], m["placed"]), (None, "unknown", "day", False))   # no offset: NOT assumed UTC
        self.assertTrue(all(e["basis"][0]["evidence_id"] == ev and e["basis"][0]["sha256"] for e in (c, m)))

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_missing_or_invalid_pdf_dates_create_no_event(self):
        """REAL: no date -> no event; garbage date -> an observation of the raw value, still no event."""
        none = self.upload_bytes(support_files.make_info_pdf(self.tmp_src / "nodate.pdf", {"Title": "t"}).read_bytes(), "nodate.pdf")
        bad = self.upload_bytes(support_files.make_info_pdf(self.tmp_src / "baddate.pdf", {"CreationDate": "yesterday"}).read_bytes(), "baddate.pdf")
        self.start()
        _, t1 = self.run_triage(none)
        self.assertEqual(t1["result"]["result"]["timeline"], [])
        _, t2 = self.run_triage(bad)
        r = t2["result"]["result"]
        self.assertEqual(r["timeline"], [])
        obs = [i for i in r["items"] if "not a valid PDF date" in i["title"]]
        self.assertEqual((len(obs), obs[0]["data"]["raw"]), (1, "yesterday"))

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_corrupt_pdf_fails_honestly_with_no_facts(self):
        """REAL: not a PDF at all -> the worker job fails, the task fails, nothing is invented."""
        ev = self.upload_bytes(b"%PDF-1.4\nthis is not a pdf\n" * 5, "bad.pdf")
        self.start()
        done, t = self.run_triage(ev)
        self.assertEqual(done["status"], "failed")
        self.assertEqual(t["state"], "failed")
        self.assertIsNone(t["result"])

    def test_worker_unavailable_rejects_the_triage_without_queueing(self):
        """INTEGRATION"""
        ttl, self.svc.worker_report_ttl_s = self.svc.worker_report_ttl_s, 0
        try:
            done, t = self.run_triage(self.ev)
        finally:
            self.svc.worker_report_ttl_s = ttl
        self.assertEqual((t["state"], t["error_code"]), ("failed", "task_rejected"))
        self.assertEqual(self.jobs(), [])


for _n in dir(tw.WorkerBackedEngine):
    if _n.startswith("test_"):
        setattr(PdfAgent, _n, None)

if __name__ == "__main__":
    unittest.main()
