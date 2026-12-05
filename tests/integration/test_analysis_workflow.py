"""The first complete workflow, end to end through the service, with the REAL ExifTool on real synthetic files:
case -> ingest -> verify -> analyze (isolated, pre/post hash) -> observations -> findings -> review -> JSON/PDF report.
Skipped loudly when ExifTool is not installed. Test doubles are used ONLY for service-level failure paths."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402
import support_files  # noqa: E402
from support import ServiceTestCase, tamper_byte, write_synthetic  # noqa: E402

from argus_core import reporting  # noqa: E402
from argus_core.analysis import AdapterRegistry, Limits  # noqa: E402
from argus_core.analysis.adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo  # noqa: E402
from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.errors import (AuthorizationError, EvidenceIntegrityError, ToolUnavailableError,  # noqa: E402
                               ValidationError)
from argus_core.hashchain import verify_chain  # noqa: E402


class WorkflowBase(ServiceTestCase):
    def setUp(self):
        super().setUp()
        support_files.require_exiftool()

    def jpeg(self, name="photo.jpg", **kw):
        p = support_files.make_jpeg(self.src / name, **kw)
        return self.svc.ingest(self.examiner, self.case.id, p), p

    def actions(self, rec):
        return [e.action for e in self.svc.custody_log(self.examiner, rec.id)]

    def audit_actions(self):
        return [e.payload["action"] for e in self.svc.repo.audit_chain()]


class AnalysisTests(WorkflowBase):
    def test_run_records_full_provenance_and_real_observations(self):
        rec, src = self.jpeg(make="ARGUS-MAKE", comment="ARGUS-COMMENT")
        run = self.svc.run_analysis(self.examiner, rec.id, "exiftool")
        self.assertEqual(run.status, "completed")
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (rec.sha256, rec.sha256))
        self.assertRegex(run.tool_version, r"^\d+\.\d+$")
        self.assertEqual(run.detected_type["kind"], "jpeg")
        self.assertEqual(run.requested_by, self.examiner.actor_id)
        self.assertTrue(run.limits["network_isolated"])
        self.assertEqual(run.exit_code, 0)
        self.assertGreater(run.observation_count, 5)
        # the original path / filename never reaches the tool or the record
        joined = " ".join(run.command)
        self.assertNotIn(rec.storage_relpath, joined)
        self.assertNotIn("photo.jpg", joined)
        self.assertIn("<private-copy-dir>/input.jpg", joined)
        obs = {o.key: json.loads(o.value) for o in self.svc.get_observations(self.examiner, run.id)}
        self.assertEqual(obs["IFD0:Make"], "ARGUS-MAKE")
        self.assertIn("ARGUS-COMMENT", json.dumps(obs))
        self.assertEqual(obs["File:ImageWidth"], 16)

    def test_original_is_untouched_and_custody_shows_pre_and_post_verification(self):
        rec, _ = self.jpeg()
        stored = self.stored_path(rec)
        before = stored.read_bytes()
        mode = stored.stat().st_mode
        self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(stored.read_bytes(), before)
        self.assertEqual(stored.stat().st_mode, mode)
        self.assertEqual(self.actions(rec), ["uploaded", "verified", "verified", "analyzed"])
        ctx = [c["context"] for c in self.svc.repo.integrity_checks(rec.id)]
        self.assertEqual(ctx, ["pre_job", "post_job"])
        self.assertTrue(self.svc.verify_custody_chain(self.examiner, rec.id).ok)
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)

    def test_no_leftover_working_files(self):
        rec, _ = self.jpeg()
        work = Path(tempfile.mkdtemp(prefix="argus-work-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        self.svc.work_dir = str(work)
        self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(list(work.iterdir()), [])

    def test_hostile_filename_cannot_reach_the_tool(self):
        p = support_files.make_jpeg(self.src / "x.jpg")
        rec = self.svc.ingest(self.examiner, self.case.id, p, original_filename="-rf ; $(touch pwned) `id`.jpg")
        run = self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(run.status, "completed")
        self.assertFalse(Path("pwned").exists() or (self.tmp / "pwned").exists())
        self.assertNotIn("touch", " ".join(run.command))

    def test_png_and_pdf_are_supported(self):
        for name, maker in (("a.png", support_files.make_png), ("a.pdf", support_files.make_pdf)):
            p = maker(self.src / name)
            rec = self.svc.ingest(self.examiner, self.case.id, p)
            self.assertEqual(self.svc.run_analysis(self.examiner, rec.id).status, "completed", name)

    def test_unsupported_type_is_rejected_without_running_a_tool(self):
        rec, _, _ = self.ingest()  # synthetic binary
        with self.assertRaises(ValidationError):
            self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertIn("analysis_rejected", self.audit_actions())

    def test_archive_is_not_expanded_or_analyzed(self):
        z = self.src / "bomb.zip"
        with open(z, "wb") as f:
            f.write(b"PK\x03\x04")
            f.truncate(50 * 1024 * 1024)
        rec = self.svc.ingest(self.examiner, self.case.id, z)
        with self.assertRaises(ValidationError):
            self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])

    def test_extension_lies_do_not_choose_the_tool_input(self):
        p = support_files.make_jpeg(self.src / "liar.pdf")  # a JPEG named .pdf
        rec = self.svc.ingest(self.examiner, self.case.id, p)
        run = self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(run.detected_type["kind"], "jpeg")
        self.assertFalse(run.detected_type["extension_matches"])

    def test_planned_tool_is_refused_as_not_integrated(self):
        rec, _ = self.jpeg()
        for tool in ("volatility3", "yara", "nope"):
            with self.assertRaises(ValidationError):
                self.svc.run_analysis(self.examiner, rec.id, tool)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])

    def test_missing_tool_is_reported_and_nothing_is_faked(self):
        rec, _ = self.jpeg()
        old = os.environ["ARGUS_EXIFTOOL_PATH"]
        os.environ["ARGUS_EXIFTOOL_PATH"] = "/nonexistent/exiftool"
        try:
            with self.assertRaises(ToolUnavailableError):
                self.svc.run_analysis(self.examiner, rec.id)
        finally:
            os.environ["ARGUS_EXIFTOOL_PATH"] = old
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertIn("analysis_rejected", self.audit_actions())

    def test_tampered_evidence_is_refused_before_any_tool_runs(self):
        rec, _ = self.jpeg()
        tamper_byte(self.stored_path(rec), 3)
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "quarantined")
        with self.assertRaises(EvidenceIntegrityError):  # and it stays refused
            self.svc.run_analysis(self.examiner, rec.id)

    def test_change_between_verification_and_copy_is_caught(self):
        import argus_core.service as service_mod
        rec, _ = self.jpeg()
        real = service_mod.identify

        def tamper_then_identify(path, name=""):
            tamper_byte(self.stored_path(rec), 7)  # after pre-job verification, before the copy
            return real(path, name)
        service_mod.identify = tamper_then_identify
        self.addCleanup(setattr, service_mod, "identify", real)
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "quarantined")

    def test_reanalysis_adds_a_new_run_and_keeps_the_old_one(self):
        rec, _ = self.jpeg()
        r1 = self.svc.run_analysis(self.examiner, rec.id)
        r2 = self.svc.run_analysis(self.examiner2, rec.id)
        self.assertNotEqual(r1.id, r2.id)
        self.assertEqual([r.id for r in self.svc.list_runs(self.examiner, rec.id)], [r1.id, r2.id])
        self.assertEqual(r2.requested_by, self.examiner2.actor_id)


class _Echo(ToolAdapter):
    """Test double for service failure paths: runs a real harmless executable through the real runner."""
    name = "exiftool"
    adapter_version = "test"
    supported_kinds = frozenset({"jpeg"})
    limits = Limits(timeout_s=10, cpu_s=10)

    def __init__(self, argv, on_parse=None, limits=None):
        self._argv, self._on_parse = argv, on_parse
        if limits:
            self.limits = limits

    def probe(self):
        return ToolInfo(self._argv[0], "0.test", (self._argv[0],))

    def build_argv(self, info, input_path):
        return [*self._argv]

    def parse(self, result):
        if self._on_parse:
            self._on_parse()
        return ParsedOutput([ObservationData("metadata", "Test:Key", '"v"')])


class ServiceFailurePathTests(WorkflowBase):
    def with_adapter(self, adapter):
        self.svc.registry = AdapterRegistry([adapter])

    def test_evidence_changed_during_the_run_invalidates_results_and_quarantines(self):
        rec, _ = self.jpeg()
        # a (compromised) tool that rewrites the stored original while it runs; root here, so file modes do not stop it
        sp = self.stored_path(rec)
        self.with_adapter(_Echo(["/bin/sh", "-c", f"chmod 644 '{sp}' 2>/dev/null; printf Z | dd of='{sp}' bs=1 seek=4 "
                                                  "conv=notrunc 2>/dev/null"]))
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.run_analysis(self.examiner, rec.id)
        (run,) = self.svc.repo.runs_for_evidence(rec.id)
        self.assertEqual((run.status, run.observation_count), ("invalid_integrity", 0))
        self.assertNotEqual(run.evidence_sha256_before, run.evidence_sha256_after)
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "quarantined")

    def test_timeout_is_recorded_and_no_partial_results_are_kept(self):
        rec, _ = self.jpeg()
        self.with_adapter(_Echo(["/bin/sleep", "30"], limits=Limits(timeout_s=1, cpu_s=10)))
        run = self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual((run.status, run.observation_count), ("timeout", 0))
        self.assertIn("killed after", run.error)

    def test_tool_killed_by_signal_is_recorded(self):
        rec, _ = self.jpeg()
        self.with_adapter(_Echo(["/bin/sh", "-c", "kill -9 $$"]))
        run = self.svc.run_analysis(self.examiner, rec.id)
        self.assertEqual(run.status, "killed")
        self.assertEqual(run.observation_count, 0)


class FindingsAndReportTests(WorkflowBase):
    def setUp(self):
        super().setUp()
        self.rec, _ = self.jpeg(make="ARGUS-MAKE")
        self.run = self.svc.run_analysis(self.examiner, self.rec.id)
        self.obs = {o.key: o for o in self.svc.get_observations(self.examiner, self.run.id)}

    def finding(self, who=None, cls="observation", keys=("IFD0:Make",), title="Camera make recorded"):
        return self.svc.create_finding(who or self.examiner, self.case.id, title, "tool reported it", cls,
                                       [self.obs[k].id for k in keys] if keys else [])

    def test_verified_only_after_a_different_reviewer_confirms(self):
        f = self.finding()
        status = lambda: [x["status"] for x in self.svc.list_findings(self.examiner, self.case.id)][0]
        self.assertEqual(status(), "unreviewed")
        with self.assertRaises(AuthorizationError):
            self.svc.review_finding(self.examiner, f.id, "confirmed")  # author
        self.assertEqual(status(), "unreviewed")
        self.assertIn("author_cannot_review_own_finding",
                      [e.payload["details"].get("reason") for e in self.svc.repo.audit_chain()])
        self.assertEqual(self.svc.review_finding(self.examiner2, f.id, "confirmed", "agreed"), "verified")
        self.assertEqual(status(), "verified")
        self.assertEqual(self.svc.review_finding(self.examiner2, f.id, "rejected", "changed mind"), "rejected")

    def test_hypothesis_is_never_verified(self):
        f = self.finding(cls="hypothesis", keys=())
        self.assertEqual(self.svc.review_finding(self.examiner2, f.id, "confirmed"), "hypothesis")

    def test_observation_findings_must_cite_real_observations_in_the_same_case(self):
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.examiner, self.case.id, "t", "d", "observation", [])
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.examiner, self.case.id, "t", "d", "observation", ["ghost"])
        other = self.svc.create_case(self.examiner, "another")
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.examiner, other.id, "t", "d", "observation", [self.obs["IFD0:Make"].id])
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.examiner, self.case.id, "t", "d", "conclusion", [])
        with self.assertRaises(ValidationError):
            self.svc.create_finding(self.examiner, self.case.id, "  ", "d", "hypothesis")

    def test_json_report_content(self):
        f = self.finding()
        self.svc.review_finding(self.examiner2, f.id, "confirmed")
        h = self.finding(cls="hypothesis", keys=(), title="Maybe edited")
        rp = self.svc.generate_report(self.examiner, self.case.id)
        self.assertEqual(reporting.sha256_text(rp.content_json), rp.content_sha256)
        c = json.loads(self.svc.get_report(self.examiner, rp.id).content_json)
        (ev,) = c["evidence"]
        self.assertEqual((ev["id"], ev["sha256"], ev["sha1"], ev["md5"]), (self.rec.id, self.rec.sha256, self.rec.sha1, self.rec.md5))
        self.assertEqual(ev["analysis_status"], "analyzed")
        self.assertTrue(ev["custody_chain_verification"]["ok"])
        self.assertEqual([e["action"] for e in ev["custody_history"]], ["uploaded", "verified", "verified", "analyzed"])
        (run,) = ev["analysis_runs"]
        self.assertEqual((run["tool"], run["tool_version"]), ("exiftool", self.run.tool_version))
        self.assertEqual(c["tools"][0]["tool"], "exiftool")
        by_id = {x["id"]: x for x in c["findings"]}
        self.assertEqual(by_id[f.id]["status"], "verified")
        self.assertEqual(by_id[f.id]["observations"][0]["key"], "IFD0:Make")
        self.assertEqual(by_id[f.id]["observations"][0]["value"], "ARGUS-MAKE")
        self.assertEqual(by_id[h.id]["status"], "hypothesis")
        self.assertEqual(c["summary"]["findings_verified"], 1)
        self.assertTrue(any("not a full sandbox" in x for x in c["limitations"]))
        self.assertTrue(any("DEVELOPMENT identity" in x for x in c["limitations"]))
        self.assertEqual(c["case"]["id"], self.case.id)

    def test_unanalyzed_evidence_and_empty_findings_are_never_called_clean(self):
        extra, _, _ = self.ingest("other.bin")
        c = json.loads(self.svc.get_report(self.examiner, self.svc.generate_report(self.examiner, self.case.id).id).content_json)
        st = {e["id"]: e["analysis_status"] for e in c["evidence"]}
        self.assertEqual(st[extra.id], "not_analyzed")
        text = " ".join(c["limitations"])
        self.assertIn("NO completed analysis", text)
        self.assertIn("does not mean the evidence is clean", text)
        self.assertNotIn("clean", json.dumps(c["findings"]).lower())

    def test_report_reflects_failed_runs_and_quarantine(self):
        tamper_byte(self.stored_path(self.rec), 2)
        self.svc.verify(self.examiner, self.rec.id)
        c = json.loads(self.svc.generate_report(self.examiner, self.case.id).content_json)
        text = " ".join(c["limitations"])
        self.assertIn("QUARANTINED", text)
        self.assertEqual(c["evidence"][0]["state"], "quarantined")

    def test_stored_report_tampering_is_detected(self):
        rp = self.svc.generate_report(self.examiner, self.case.id)
        real = self.svc.repo.get_report
        from argus_core.models import ReportRecord
        self.svc.repo.get_report = lambda i: ReportRecord(rp.id, rp.case_id, rp.generated_by, rp.generated_at,
                                                          rp.content_json.replace("exiftool", "evil"), rp.content_sha256)
        try:
            with self.assertRaises(EvidenceIntegrityError):
                self.svc.get_report(self.examiner, rp.id)
            with self.assertRaises(EvidenceIntegrityError):
                self.svc.render_report_pdf(self.examiner, rp.id)
        finally:
            self.svc.repo.get_report = real

    def test_pdf_is_rendered_from_the_stored_report(self):
        f = self.finding()
        self.svc.review_finding(self.examiner2, f.id, "confirmed")
        self.finding(cls="hypothesis", keys=(), title="Maybe edited")
        rp = self.svc.generate_report(self.examiner, self.case.id)
        pdf = self.svc.render_report_pdf(self.examiner, rp.id)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertEqual(pdf, self.svc.render_report_pdf(self.examiner, rp.id), "rendering must be deterministic")
        if not shutil.which("pdftotext"):
            self.skipTest("pdftotext not installed: PDF TEXT content was NOT checked (only the %PDF header)")
        pdf_path = self.tmp / "r.pdf"
        pdf_path.write_bytes(pdf)
        text = subprocess.run(["pdftotext", "-layout", str(pdf_path), "-"], capture_output=True, text=True).stdout
        flat = " ".join(text.split())
        for needle in (self.rec.sha256[:40], "exiftool", self.run.tool_version, "Camera make recorded",
                       "Verified observations", "Hypotheses (NOT established facts)", "Maybe edited",
                       "Limitations", rp.content_sha256[:40], "IFD0:Make", "ARGUS-MAKE"):
            self.assertIn(needle, flat)

    def test_every_workflow_step_is_in_the_audit_chain(self):
        f = self.finding()
        self.svc.review_finding(self.examiner2, f.id, "confirmed")
        self.svc.generate_report(self.examiner, self.case.id)
        acts = self.audit_actions()
        for a in ("case_created", "case_access_granted", "evidence_ingested", "analysis_access_granted",
                  "analysis_recorded", "finding_created", "finding_reviewed", "report_generated"):
            self.assertIn(a, acts)
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)


if __name__ == "__main__":
    unittest.main()
