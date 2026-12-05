"""One request -> an evidence-aware engine DAG, through the REAL API, the REAL engine runner and (for PDFs) the REAL worker queue with REAL qpdf.
  REAL     - PDF investigation: verify, classify, real qpdf triage; unknown evidence: classification only, no tool run.
  FIXTURE  - disk evidence is a real ext4/MBR image built with mke2fs; mmls output is the recorded real output (TSK is not installed here), so the disk
             branch is planned only where the tool really exists and is reported as unplanned otherwise. Skipped (NOT passed): the full real-TSK run."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import support_files  # noqa: E402
from support_api import PW  # noqa: E402
import test_engine_partition as tp  # noqa: E402
import test_engine_worker as tw  # noqa: E402


class Investigate(tp.PartitionEngine):
    def upload(self, data, name):
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=data, headers=tw.H, params={"filename": name})
        self.assertEqual(up.status_code, 201, up.text)
        return up.json()["id"]

    def jobs_for(self, ev):
        """Jobs of any tool for ONE evidence item (the database is shared between tests, so global counts would be wrong)."""
        return self.svc.repo.jobs_for_evidence(ev)

    def investigate(self, *evs, who="alice", case=None):
        return self.call("POST", f"/v1/cases/{case or self.case}/engine/investigations", who, json={"evidence_ids": list(evs)})

    def run_investigation(self, *evs):
        r = self.investigate(*evs)
        self.assertEqual(r.status_code, 202, r.text)
        rid = r.json()["id"]
        done = self.runner().run_request(rid)
        return r.json(), done, self.tasks_of(rid)

    # -- PDF ------------------------------------------------------------------------------------------------------------------------------
    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_pdf_runs_verify_classify_and_real_qpdf_and_skips_the_disk_branch(self):
        """REAL"""
        self.start()
        out, done, ts = self.run_investigation(self.ev)
        self.assertEqual(out["status"], "queued")
        self.assertEqual(done["status"], "completed", done)
        self.assertEqual(ts["e0.verify"]["state"], "completed")
        cls = ts["e0.classify"]["result"]["result"]
        self.assertEqual((cls["output"]["evidence_type"], cls["output"]["signature"]), ("pdf", "pdf_header"))
        sha = self.svc.repo.get_evidence(self.ev).sha256
        self.assertTrue(all(r["sha256"] == sha for r in cls["evidence_refs"]))
        pdf = ts["e0.pdf"]
        self.assertEqual(pdf["state"], "completed")
        self.assertTrue(pdf["result"]["result"]["output"]["run_id"])                      # a real analysis run exists
        self.assertEqual([j.job.tool for j in self.jobs_for(self.ev)], ["qpdf"])           # only the PDF tool ever ran on this evidence
        for n in ("mmls", "graph", "partitions", "fls0", "fls3"):
            if tp.HAVE_TSK:                                                                 # planned, but inapplicable to a PDF: skipped, never executed
                self.assertEqual(ts[f"e0.{n}"]["state"], "cancelled", n)
            else:                                                                           # never planned (no TSK) -> not in the graph at all
                self.assertNotIn(f"e0.{n}", ts)
        self.assertEqual(any(u["capability"] == "disk.partition pipeline" for u in out["plan"]["unplanned"]), not tp.HAVE_TSK)
        self.assertTrue(all(self.svc.repo.verify_engine_task_chain(t["id"]) for t in ts.values()))

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_result_keeps_facts_hypotheses_and_findings_apart_and_every_finding_has_evidence(self):
        """REAL"""
        self.start()
        out, done, ts = self.run_investigation(self.ev)
        res = self.call("GET", f"/v1/engine/requests/{out['id']}", "alice").json()["result"]
        self.assertTrue(res["observations"])
        for f in res["findings"]:
            self.assertTrue(f["basis"], f)
        self.assertTrue(set(res).issuperset({"findings", "hypotheses", "observations", "warnings", "errors"}))

    @unittest.skipUnless(tw.QPDF, "qpdf not installed: NOT run")
    def test_pdf_timeline_is_built_from_real_graph_artifacts_and_deduplicated(self):
        """REAL: real qpdf -> real graph worker -> graph.timestamps -> timeline.build; the same instant read by pdf.agent and the graph is ONE event"""
        self.start()
        out, done, ts = self.run_investigation(self.ev)
        self.assertEqual(done["status"], "completed", done["result"].get("errors"))
        tl = ts["e0.timeline"]
        self.assertEqual(tl["state"], "completed")
        o = tl["result"]["result"]["output"]
        self.assertEqual((o["skipped"], o["truncated"]), (0, False))
        self.assertGreaterEqual(o["events"], 2)                                      # CreationDate and ModDate
        sha = self.svc.repo.get_evidence(self.ev).sha256
        evs = tl["result"]["result"]["timeline"]
        for e in evs:
            self.assertEqual([b["sha256"] for b in e["basis"]], [sha])
            self.assertTrue(e["source_timestamp"])
            self.assertTrue(e["data"]["artifact_id"] and e["data"]["run_id"] and e["data"]["tool"] == "qpdf")
            self.assertEqual(e["timezone_basis"], "offset" if e["offset_minutes"] else "utc")
        res = self.call("GET", f"/v1/engine/requests/{out['id']}", "alice").json()["result"]
        ids = [e["event_id"] for e in res["timeline"]]
        self.assertEqual(len(ids), len(set(ids)), "same instant/field/evidence must be one event")
        self.assertEqual(res["findings"] and all(f["basis"] for f in res["findings"]), True)

    def assert_pdf_branch_skipped(self, ts, node="e0.pdf", out=None):
        """The PDF branch must not run on non-PDF evidence. Where qpdf is usable it is planned and then skipped by its condition; where it is
        not, it is never planned and the plan says why (the same rule the TSK branches follow). Either way it never executes."""
        if tw.QPDF:
            self.assertEqual((ts[node]["state"], ts[node]["error_code"]), ("cancelled", "condition_not_met"), node)
        else:
            self.assertNotIn(node, ts)
            if out is not None:
                self.assertIn("pdf.triage", [u["capability"] for u in out["plan"]["unplanned"]])

    def admin_principal(self):
        return self.svc.authenticator.login("root.admin", PW).principal

    # -- unsupported evidence ----------------------------------------------------------------------------------------------------------
    def test_unsupported_evidence_gets_only_integrity_metadata_and_classification(self):
        """REAL (no external tool is involved, which is the point)"""
        self.start()
        ev = self.upload(b"just some plain text, not a pdf and not a disk image\n" * 20, "notes.txt")
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed", done)
        self.assertEqual(ts["e0.classify"]["result"]["result"]["output"]["evidence_type"], "unknown")
        self.assert_pdf_branch_skipped(ts, out=out)                                         # skipped or never planned; never run
        self.assertEqual(self.jobs_for(ev), [])
        self.assertTrue(ts["e0.classify"]["result"]["result"]["warnings"])

    def test_disk_image_is_classified_and_never_sent_to_the_pdf_tool(self):
        """FIXTURE: a real MBR/ext4 image."""
        self.start()
        ev = self.upload_disk()
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed", done)
        c = ts["e0.classify"]["result"]["result"]["output"]
        self.assertEqual((c["evidence_type"], c["signature"]), ("disk_image", "mbr_partition_table"))
        self.assert_pdf_branch_skipped(ts, out=out)
        self.assertNotIn("qpdf", [j.job.tool for j in self.jobs_for(ev)])                      # a disk image never reaches the PDF tool
        if tp.HAVE_TSK:
            self.assertEqual(ts["e0.mmls"]["state"], "completed")                              # REAL mmls ran on it
        if not tp.HAVE_TSK:
            self.assertEqual(self.jobs_for(ev), [])
            self.assertNotIn("e0.mmls", ts)
            self.assertTrue(any("sleuthkit" in u["reason"] for u in out["plan"]["unplanned"]), out["plan"])

    @unittest.skipUnless(tp.HAVE_TSK, "TSK (mmls/fls) not installed: the full real disk pipeline is NOT run (skipped, not passed)")
    def test_full_disk_pipeline_with_real_tsk(self):
        """REAL"""
        self.start()
        ev = self.upload_disk(unique=True)
        out, done, ts = self.run_investigation(ev)
        self.assertEqual(done["status"], "completed", done)
        self.assertEqual(ts["e0.partitions"]["result"]["result"]["output"]["count"], 2)
        self.assertEqual((ts["e0.fls0"]["state"], ts["e0.fls1"]["state"], ts["e0.fls2"]["error_code"]), ("completed", "completed", "condition_not_met"))

    # -- conditional slots are driven by the real partition count -----------------------------------------------------------------------
    def test_fls_slots_beyond_the_real_partition_count_are_skipped_not_failed(self):
        """FIXTURE (recorded mmls + real graph worker): two partitions exist, so slots 0-1 are attempted and slots 2-3 are skipped."""
        if tp.HAVE_TSK:
            self.skipTest("fls is installed: slot outcomes differ (covered by the real-TSK test)")
        ev = self.disk_with_graph()
        tasks = [tp.discover(ev, node="p")] + [tp.entries(ev, k, node=f"f{k}", after="p", condition={"node": "p", "path": f"/output/partitions/{k}/artifact_id", "exists": True})
                                               for k in range(4)]
        rid = self.submit_for(ev, tasks)
        self.runner().run_request(rid)
        ts = self.tasks_of(rid)
        self.assertEqual(ts["p"]["result"]["result"]["output"]["count"], 2)
        for k in (2, 3):
            self.assertEqual((ts[f"f{k}"]["state"], ts[f"f{k}"]["error_code"]), ("cancelled", "condition_not_met"))
        for k in (0, 1):                                                                   # attempted for real partitions; no fls here -> honest failure
            self.assertEqual(ts[f"f{k}"]["state"], "failed")
            self.assertEqual(ts[f"f{k}"]["error_code"], "task_rejected")
        self.assertEqual(self.jobs(tp.FLS), [])

    def test_no_partitions_skips_every_slot_without_failing_the_request(self):
        """FIXTURE: a PDF has no partition artifacts."""
        tasks = [tp.discover(self.ev, node="p")] + [tp.entries(self.ev, k, node=f"f{k}", after="p", condition={"node": "p", "path": f"/output/partitions/{k}/artifact_id", "exists": True})
                                                    for k in range(2)]
        rid = self.submit(tasks)["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done)
        ts = self.tasks_of(rid)
        self.assertEqual(ts["p"]["result"]["result"]["status"], "partial")
        self.assertTrue(all(ts[f"f{k}"]["error_code"] == "condition_not_met" for k in range(2)))

    # -- boundaries ---------------------------------------------------------------------------------------------------------------------
    def test_authorization_scope_and_validation_at_the_api(self):
        """INTEGRATION"""
        self.assertEqual(self.investigate(self.ev, who="bob").status_code, 403)             # not a member of the case
        r = self.investigate("no-such-evidence")
        self.assertIn(r.status_code, (400, 404, 422), r.text)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/investigations", "alice", json={"evidence_ids": []}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/investigations", "alice", json={"evidence_ids": ["a"] * 2}).status_code in (400, 422), True)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/investigations", "alice", json={"evidence_ids": [self.ev], "tasks": []}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/investigations", None).status_code, 401)

    def test_foreign_case_evidence_cannot_be_investigated(self):
        other = self.call("POST", "/v1/cases", "alice", json={"name": "other", "description": ""}).json()["id"]
        up = self.call("POST", f"/v1/cases/{other}/evidence", "alice", data=b"x" * 100, headers=tw.H, params={"filename": "o.bin"})
        r = self.investigate(up.json()["id"])                                               # evidence of case B named under case A
        self.assertIn(r.status_code, (400, 404, 422), r.text)
        self.assertEqual(r.json()["error"]["message"], self.investigate("no-such-evidence").json()["error"]["message"])   # no existence oracle

    def test_requester_losing_permission_before_execution_fails_the_task_honestly(self):
        """INTEGRATION: access is re-checked when the tool runs, not only at submission. Uses its own throwaway account so the shared users stay usable."""
        adm = self.admin_principal()
        self.svc.create_user(adm, "carol.temp", "Quartz-lantern-meadow-31", "examiner")
        subject = self.svc.repo.get_user_by_name("carol.temp").subject_id
        self.svc.grant_case_access(self.case_owner(), self.case, subject)
        tok = self.login_token("carol.temp", "Quartz-lantern-meadow-31")
        r = self.call("POST", f"/v1/cases/{self.case}/engine/investigations", token=tok, json={"evidence_ids": [self.ev]})
        self.assertEqual(r.status_code, 202, r.text)
        rid = r.json()["id"]
        self.svc.set_user_disabled(adm, subject, True)
        done = self.runner().run_request(rid)
        self.assertNotEqual(done["status"], "completed", done)
        self.assertEqual(self.jobs_for(self.ev), [])

    def case_owner(self):
        from support_api import upw
        return self.svc.authenticator.login("alice", upw("alice")).principal


for _n in [n for n in dir(tp.PartitionEngine) if n.startswith("test_")]:
    if _n not in Investigate.__dict__:
        setattr(Investigate, _n, None)                       # inherited partition/worker tests are run by their own modules

if __name__ == "__main__":
    unittest.main()
