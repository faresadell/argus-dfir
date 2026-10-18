"""WORKER + REAL runc + REAL Sleuth Kit `fls`, end to end on REAL ext4 images: queue -> sandboxed fls -> persisted run, observations, raw output,
provenance. Skips LOUDLY when runc, fls or e2fsprogs is unusable (then the integration is NOT verified)."""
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


class FlsInRunc(WorkerCase):
    seccomp_mode = "denylist"

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_fls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        self.img = support_files.make_ext_image(self.tmp / "d.img", delete=("big.bin",), links={"link": "docs/a.txt"})
        self.img_rec = self.svc.ingest(self.alice, self.case.id, self.img)

    def run_job(self, rec):
        v = self.submit(rec=rec, tool="sleuthkit")
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def test_real_fls_job_persists_run_observations_raw_output_and_provenance(self):
        w, j = self.run_job(self.img_rec)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        host = subprocess.run([support_files.fls_path(), "-V"], capture_output=True, text=True).stdout.split()[-1]
        self.assertEqual((run.tool, run.status, run.tool_version), ("sleuthkit", "completed", host))   # version INSIDE the container == host build
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (self.img_rec.sha256,) * 2)
        entries = {json.loads(o.value)["path"]: json.loads(o.value) for o in self.svc.repo.observations_for_run(run.id) if o.key.startswith("fls:entry:")}
        self.assertEqual(entries["/docs/a.txt"]["mtime"], 1714557600)
        self.assertTrue(entries["/big.bin"]["deleted_marker"])
        raws = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        raw = w.raw.read(raws["stdout"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), run.raw_output_sha256)
        host_out = subprocess.run([support_files.fls_path(), "-f", "ext", "-r", "-p", "-m", "/", str(self.img)], capture_output=True).stdout
        self.assertEqual(raw, host_out)                                                                  # container output == host output
        prov = self.svc.repo.get_provenance(run.id)
        self.assertEqual(prov.backend, "runc")
        self.assertEqual(len(prov.rootfs_sha256), 64)
        self.assertEqual((prov.isolation["user"]["uid"], prov.isolation["no_new_privileges"], prov.isolation["rootfs_readonly"]), (65534, True, True))
        self.assertEqual(prov.isolation["capabilities"]["effective"], [])
        self.assertIn("network", prov.isolation["namespaces"])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual(self.svc.repo.get_evidence(self.img_rec.id).sha256, self.img_rec.sha256)        # evidence untouched

    def test_tool_status_lists_sleuthkit_available_and_sandboxed_with_its_version(self):
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "sleuthkit"][0]
        self.assertEqual((row["state"], row["sandboxed"], row["backend"]), ("available", True, "runc"))
        self.assertRegex(row["version"], r"^\d+\.\d+\.\d+$")

    def test_an_image_with_a_valid_magic_but_no_filesystem_fails_the_run_honestly(self):
        bad = bytearray(4096)
        bad[1080:1082] = b"\x53\xef"
        p = self.tmp / "magic-only.img"
        p.write_bytes(bytes(bad))
        rec = self.svc.ingest(self.alice, self.case.id, p)
        w, j = self.run_job(rec)
        run = self.svc.repo.get_run(j.run_id) if j.run_id else None
        self.assertTrue(run is not None and run.status == "failed", (j.state, j.detail))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertEqual(run.evidence_sha256_before, run.evidence_sha256_after)

    def test_damaged_image_quality_observation_is_persisted_from_the_sandboxed_run(self):
        """REAL damaged image (zeroed directory block, fls still exits 0): the worker must persist `fls:quality` computed from the WORKING COPY
        via parse_with_input, marked known_incomplete, never verified complete."""
        import tempfile
        import shutil
        import support_fls_fixtures as fx
        d = Path(tempfile.mkdtemp(prefix="argus-wq-"))
        try:
            imgs = fx.build_quality(d)
            rec = self.svc.ingest(self.alice, self.case.id, imgs["zero_dir"])
        finally:
            shutil.rmtree(d, ignore_errors=True)
        w, j = self.run_job(rec)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        q = [o for o in self.svc.repo.observations_for_run(run.id) if o.key == "fls:quality"]
        self.assertEqual(len(q), 1)
        qd = json.loads(q[0].value)
        self.assertEqual(qd["listing_quality"], "known_incomplete")
        self.assertIs(qd["completeness_verified"], False)
        self.assertTrue(any(r["severity"] == "incomplete" for r in qd["reasons"]))

    def test_healthy_image_quality_observation_is_persisted_and_never_claims_completeness(self):
        w, j = self.run_job(self.img_rec)
        run = self.svc.repo.get_run(j.run_id)
        q = [json.loads(o.value) for o in self.svc.repo.observations_for_run(run.id) if o.key == "fls:quality"]
        self.assertEqual(len(q), 1)
        self.assertIs(q[0]["completeness_verified"], False)
        self.assertNotEqual(q[0]["listing_quality"], "known_incomplete")

    def test_other_evidence_kinds_are_not_given_to_the_tool(self):
        for rec in (self.rec, self.svc.ingest(self.alice, self.case.id, support_files.make_info_pdf(self.tmp / "p.pdf", {"Title": "x"}))):
            w, j = self.run_job(rec)
            self.assertEqual(j.state, "failed")
            self.assertEqual(j.detail["reason"], "unsupported_file_type")
            self.assertIsNone(j.run_id)

    def test_tampered_evidence_is_never_given_to_the_tool(self):
        from support import tamper_byte
        v = self.submit(rec=self.img_rec, tool="sleuthkit")
        tamper_byte(self.svc.store.path_for(self.img_rec.storage_relpath), 5000)
        w = self.worker()
        w.run_once()
        j = self.state(v.job.id)
        self.assertNotEqual(j.state, "succeeded")
        self.assertEqual(self.svc.repo.get_evidence(self.img_rec.id).state, "quarantined")


class FlsInRuncAllowlist(FlsInRunc):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
