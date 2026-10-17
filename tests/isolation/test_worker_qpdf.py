"""WORKER + REAL runc + REAL qpdf, end to end: queue -> sandboxed qpdf -> persisted run, observations, raw output, provenance.
Skips LOUDLY when runc or qpdf is unusable (then the integration is NOT verified)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
import support_files  # noqa: E402

from argus_core.analysis.qpdf import QpdfAdapter  # noqa: E402

INFO = {"Title": "T", "CreationDate": "D:20240501100000+02'00'", "ModDate": "D:20240501120000Z"}


class QpdfInRunc(WorkerCase):
    seccomp_mode = "denylist"

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_qpdf()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        self.pdf = support_files.make_info_pdf(self.tmp / "c.pdf", INFO)
        self.pdf_rec = self.svc.ingest(self.alice, self.case.id, self.pdf)

    def run_job(self, rec):
        v = self.submit(rec=rec, tool="qpdf")
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def test_real_qpdf_job_persists_run_observations_raw_output_and_provenance(self):
        w, j = self.run_job(self.pdf_rec)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        host = subprocess.run([support_files.qpdf_path(), "--version"], capture_output=True, text=True).stdout.split()[2]
        self.assertEqual((run.tool, run.status, run.tool_version), ("qpdf", "completed", host))     # version INSIDE the container == host install
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (self.pdf_rec.sha256,) * 2)
        obs = {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run.id)}
        self.assertEqual(obs["Info:CreationDate"], "u:D:20240501100000+02'00'")
        self.assertEqual(obs["Info:ModDate"], "u:D:20240501120000Z")
        raws = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        raw = w.raw.read(raws["stdout"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), run.raw_output_sha256)
        host_out = subprocess.run([support_files.qpdf_path(), "--json", "--json-key=qpdf", str(self.pdf)], capture_output=True).stdout
        self.assertEqual(raw, host_out)                                                              # container output == host output
        prov = self.svc.repo.get_provenance(run.id)
        self.assertEqual(prov.backend, "runc")
        self.assertEqual(len(prov.rootfs_sha256), 64)
        self.assertEqual((prov.isolation["user"]["uid"], prov.isolation["no_new_privileges"], prov.isolation["rootfs_readonly"]), (65534, True, True))
        self.assertIn("network", prov.isolation["namespaces"])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])

    def test_tool_status_lists_qpdf_available_and_sandboxed_with_its_version(self):
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "qpdf"][0]
        self.assertEqual((row["state"], row["sandboxed"], row["backend"]), ("available", True, "runc"))
        self.assertRegex(row["version"], r"^\d+\.\d+\.\d+$")

    def test_damaged_pdf_fails_the_run_honestly_and_keeps_the_raw_streams(self):
        bad = self.tmp / "bad.pdf"
        bad.write_bytes(self.pdf.read_bytes()[:-40])
        rec = self.svc.ingest(self.alice, self.case.id, bad)
        w, j = self.run_job(rec)
        run = self.svc.repo.get_run(j.run_id) if j.run_id else None
        self.assertTrue(run is not None and run.status == "failed", (j.state, j.detail))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertIn("unable to find trailer dictionary", run.error)
        self.assertEqual(run.evidence_sha256_before, run.evidence_sha256_after)

    def test_a_jpeg_is_not_given_to_qpdf(self):
        w, j = self.run_job(self.rec)                                                                # self.rec is a JPEG: kind not accepted
        self.assertEqual(j.state, "failed", j.detail)
        self.assertEqual(j.detail, {"detected": "jpeg", "reason": "unsupported_file_type"})
        self.assertIsNone(j.run_id)


class QpdfInRuncAllowlist(QpdfInRunc):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
