"""Report format v3 (adds the `capabilities` section): content with the registry present and absent, `unverified` run labels that never alter a run,
PDF rendering, and that reports stored as version 1 and 2 remain readable, verifiable and renderable (the v2 text is a fixture captured in Phase 18)."""
import json
import os
import shutil
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_graph import GraphCase  # noqa: E402

from argus_core import reporting  # noqa: E402
from argus_core.models import ReportRecord  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CAP = ROOT / "capabilities"
V2 = json.loads((ROOT / "tests" / "fixtures" / "reports" / "report_v2_phase18.json").read_text())


class ReportV3(GraphCase):
    def setUp(self):
        super().setUp()
        self.old = os.environ.get("ARGUS_CAPABILITY_DIR")
        self.d = self.tmp / "capdir"
        shutil.copytree(CAP, self.d)
        os.environ["ARGUS_CAPABILITY_DIR"] = str(self.d)

    def tearDown(self):
        if self.old is None:
            os.environ.pop("ARGUS_CAPABILITY_DIR", None)
        else:
            os.environ["ARGUS_CAPABILITY_DIR"] = self.old
        super().tearDown()

    def content(self, report):
        return json.loads(report.content_json)

    def adapter_version(self, tool):
        from argus_core.analysis import default_registry
        return default_registry().get(tool).adapter_version

    def run_with(self, tool, tool_version, adapter_version):
        from argus_core.models import AnalysisRun
        rec = self.rec
        run_id, now = str(uuid.uuid4()), self.clock()
        run = AnalysisRun(run_id, rec.case_id, rec.id, tool, tool_version, "/t", adapter_version, "completed", "user:alice", now, now, rec.sha256,
                          rec.sha256, ["x"], 0, {"kind": "jpeg"}, {"network_isolated": True}, "", "", None, 0, False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, []))
        return run

    def test_v3_has_a_capabilities_section_for_the_tools_used(self):
        self.run_with("exiftool", "13.59", self.adapter_version("exiftool"))
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        self.assertEqual(c["report_format_version"], 3)
        cp = c["capabilities"]
        self.assertEqual((cp["status"], cp["registry"]["state"]), ("available", "available"))
        self.assertEqual([x["capability"] for x in cp["capabilities"]], ["metadata.exiftool.extract"])
        self.assertEqual(cp["capabilities"][0]["status"], "tested")
        self.assertEqual([(x["tool"], x["status"], x["reasons"]) for x in cp["run_labels"]], [("exiftool", "tested", [])])
        self.assertTrue(any("not independent validation" in x for x in c["limitations"]))
        self.assertEqual(len(cp["registry"]["registry_sha256"]), 64)

    def test_report_describes_the_evidence_basis_and_does_not_claim_partial(self):
        self.run_with("exiftool", "13.59", self.adapter_version("exiftool"))
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        cap = c["capabilities"]["capabilities"][0]
        self.assertEqual((cap["status"], cap["derived_status"]), ("tested", "tested"))
        self.assertIn("no_parity_test", cap["reason_codes"])
        self.assertNotIn("ceiling_applied", cap["reason_codes"])
        b = cap["evidence_basis"]
        self.assertEqual((b["golden_regression"], b["parity"], b["independent_ground_truth"]), (1, 0, 0))
        self.assertTrue(cap["observed_tool_versions"])
        text = " ".join(c["limitations"])
        self.assertIn("0 parity test(s) against an independent implementation", text)
        self.assertIn("ground-truth test(s) over builder-written inputs", text)
        self.assertNotIn("partial", json.dumps(c["capabilities"]))

    def test_a_run_outside_the_recorded_versions_is_labelled_unverified_and_nothing_else_changes(self):
        run = self.run_with("exiftool", "99.0", "other-adapter-version")
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        lab = c["capabilities"]["run_labels"][0]
        self.assertEqual(lab["status"], "unverified")
        self.assertEqual(len(lab["reasons"]), 2)
        self.assertTrue(any("UNVERIFIED" in x and run.id in x for x in c["limitations"]))
        stored = [r for e in c["evidence"] for r in e["analysis_runs"]][0]
        self.assertEqual((stored["status"], stored["tool_version"], stored["adapter_version"]), ("completed", "99.0", "other-adapter-version"))   # the run is untouched
        self.assertEqual(c["evidence"][0]["analysis_status"], "analyzed")

    def test_a_tool_without_a_registered_capability_is_unverified(self):
        self.seed_run(self.rec, [{"a": 1}])      # the test-double tool
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        self.assertEqual(c["capabilities"]["run_labels"][0]["status"], "unverified")
        self.assertEqual(c["capabilities"]["capabilities"], [])

    def test_report_without_the_registry_is_still_generated_and_says_so(self):
        self.run_with("exiftool", "13.59", self.adapter_version("exiftool"))
        shutil.rmtree(self.d)
        rp = self.svc.generate_report(self.alice, self.case.id)
        c = self.content(rp)
        self.assertEqual(c["report_format_version"], 3)
        cp = c["capabilities"]
        self.assertEqual((cp["status"], cp["capabilities"], cp["run_labels"]), ("unavailable", [], []))
        self.assertTrue(cp["registry"]["problems"])
        self.assertTrue(any("Capability Registry is UNAVAILABLE" in x for x in c["limitations"]))
        self.assertEqual(c["evidence"][0]["analysis_status"], "analyzed")        # analysis content unaffected
        self.assertEqual(self.svc.get_report(self.alice, rp.id).content_sha256, rp.content_sha256)
        self.assertNotIn(str(self.d), rp.content_json)                            # no server path in the report

    def test_corrupt_registry_is_treated_like_an_absent_one(self):
        (self.d / "registry.json").write_text((self.d / "registry.json").read_text().replace('"tested"', '"supported"', 1))
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        self.assertEqual((c["capabilities"]["status"], c["capabilities"]["capabilities"]), ("unavailable", []))
        self.assertNotIn('"supported"', json.dumps(c["capabilities"]))             # no unverified claim leaks

    def test_pdf_renders_with_and_without_the_registry(self):
        try:
            import reportlab  # noqa: F401
        except ImportError:
            self.skipTest("reportlab not installed")
        self.run_with("exiftool", "99.0", "x")
        rp = self.svc.generate_report(self.alice, self.case.id)
        self.assertTrue(self.svc.render_report_pdf(self.alice, rp.id).startswith(b"%PDF"))
        shutil.rmtree(self.d)
        rp = self.svc.generate_report(self.alice, self.case.id)
        self.assertTrue(self.svc.render_report_pdf(self.alice, rp.id).startswith(b"%PDF"))

    def test_generation_is_deterministic_apart_from_the_stamp(self):
        self.run_with("exiftool", "13.59", self.adapter_version("exiftool"))
        a = self.content(self.svc.generate_report(self.alice, self.case.id))
        b = self.content(self.svc.generate_report(self.alice, self.case.id))
        a.pop("generated_at"), b.pop("generated_at")
        self.assertEqual(a, b)

    def store(self, text, sha):
        rp = ReportRecord(str(uuid.uuid4()), self.case.id, self.alice.actor_id, self.clock(), text, sha)
        self.wsvc._anchor(self.svc.repo.record_report(rp))
        return rp

    def test_stored_v2_report_stays_readable_verifiable_and_renderable(self):
        self.assertEqual(reporting.sha256_text(V2["content_json"]), V2["content_sha256"])      # the fixture itself is intact
        rp = self.store(V2["content_json"], V2["content_sha256"])
        got = self.svc.get_report(self.alice, rp.id)
        self.assertEqual((got.content_json, got.content_sha256), (V2["content_json"], V2["content_sha256"]))   # never rewritten
        old = json.loads(got.content_json)
        self.assertEqual(old["report_format_version"], 2)
        self.assertNotIn("capabilities", old)
        try:
            import reportlab  # noqa: F401
        except ImportError:
            self.skipTest("reportlab not installed (v2 JSON verified; PDF not run)")
        self.assertTrue(self.svc.render_report_pdf(self.alice, rp.id).startswith(b"%PDF"))

    def test_v1_shape_is_still_renderable(self):
        try:
            import reportlab  # noqa: F401
        except ImportError:
            self.skipTest("reportlab not installed")
        old = json.loads(V2["content_json"])
        old.pop("correlations")
        old["report_format_version"] = 1
        self.assertTrue(reporting.render_pdf(old, "0" * 64).startswith(b"%PDF"))

    def test_stored_report_with_a_changed_byte_is_still_refused(self):
        from argus_core.errors import EvidenceIntegrityError
        rp = self.store(V2["content_json"], "0" * 64)
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.get_report(self.alice, rp.id)


class StaticLimitationText(GraphCase):
    """U3: two blanket sentences of report format <= 2 were wrong (Sleuth Kit listed as NOT integrated; 'not a full sandbox (no seccomp/container)' for
    every run although worker runs use the runc sandbox). v3 states both from facts. Stored v1/v2 reports are not rewritten."""

    def setUp(self):
        super().setUp()
        self.old = os.environ.get("ARGUS_CAPABILITY_DIR")
        os.environ["ARGUS_CAPABILITY_DIR"] = str(self.tmp / "none")

    def tearDown(self):
        if self.old is None:
            os.environ.pop("ARGUS_CAPABILITY_DIR", None)
        else:
            os.environ["ARGUS_CAPABILITY_DIR"] = self.old
        super().tearDown()

    def lims(self):
        return json.loads(self.svc.generate_report(self.alice, self.case.id).content_json)["limitations"]

    def test_integrated_and_planned_tools_come_from_the_registry(self):
        from argus_core.analysis.registry import PLANNED, default_registry
        line = [x for x in self.lims() if x.startswith("Only the tools listed")][0]
        for n in default_registry().names():
            self.assertIn(n, line)
        planned = line.split("Planned tools (")[1].split(")")[0]
        self.assertEqual(planned.split(", "), sorted(PLANNED))
        self.assertNotIn("Sleuth Kit", planned)
        self.assertNotIn("sleuthkit", planned)

    def test_the_false_blanket_sandbox_sentence_is_gone(self):
        self.assertFalse([x for x in self.lims() if "no seccomp/container" in x and x.startswith("Tool execution")])

    def test_runs_without_provenance_are_named_as_not_a_full_sandbox(self):
        run, _ = self.exif_run(self.rec, **{"IFD0:Make": "x"})
        lim = [x for x in self.lims() if "no worker/sandbox provenance" in x]
        self.assertEqual(len(lim), 1)
        self.assertIn(run.id, lim[0])
        self.assertIn("not a full sandbox", lim[0])

    def test_no_run_no_sandbox_claim(self):
        self.assertFalse([x for x in self.lims() if "provenance (" in x])

    def test_the_stored_v2_text_is_unchanged(self):
        old = json.loads(V2["content_json"])["limitations"]
        self.assertTrue(any("Sleuth Kit" in x and "NOT integrated" in x for x in old))
        self.assertTrue(any("no seccomp/container" in x for x in old))


if __name__ == "__main__":
    unittest.main()
