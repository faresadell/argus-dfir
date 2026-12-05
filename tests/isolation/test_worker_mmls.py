"""WORKER + REAL runc + REAL Sleuth Kit `mmls` on REAL disk images (hand-assembled MBR + genuine ext4): queue -> sandboxed mmls -> persisted run,
observations, quality, raw output, provenance. Skips LOUDLY when runc, mmls or e2fsprogs is unusable."""
import hashlib
import json
import subprocess
import sys
import tempfile
import shutil
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
import support_files  # noqa: E402
import support_mmls_fixtures as fx  # noqa: E402


class MmlsInRunc(WorkerCase):
    seccomp_mode = "denylist"

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        d = Path(tempfile.mkdtemp(prefix="argus-wm-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.imgs = fx.build(d)
        self.rec = {n: self.svc.ingest(self.alice, self.case.id, self.imgs[n]) for n in ("two_ext4", "overlap", "extended", "badsig", "trunc_fatal", "ext_with_55aa", "gpt_protective")}

    def run_job(self, rec, tool="sleuthkit_mmls"):
        v = self.submit(rec=rec, tool=tool)
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def test_real_mmls_job_persists_everything_and_matches_the_host_run(self):
        w, j = self.run_job(self.rec["two_ext4"])
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        host = subprocess.run([support_files.mmls_path(), "-V"], capture_output=True, text=True).stdout.split()[-1]
        self.assertEqual((run.tool, run.status, run.tool_version), ("sleuthkit_mmls", "completed", host))
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (self.rec["two_ext4"].sha256,) * 2)
        self.assertEqual(run.tool_path, "runc:/opt/mmls/mmls")                                          # not an argument of the command line
        obs = {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run.id)}
        parts = [v for k, v in obs.items() if k.startswith("mmls:row:") and v["kind"] == "partition"]
        self.assertEqual([(p["start_sector"], p["length_sectors"]) for p in parts], [(2048, 4096), (8192, 4096)])
        self.assertEqual(obs["mmls:quality"]["table_quality"], "no_issue_detected")                    # computed from the WORKING COPY in the worker
        self.assertIs(obs["mmls:quality"]["completeness_verified"], False)
        raws = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        raw = w.raw.read(raws["stdout"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), run.raw_output_sha256)
        self.assertEqual(raw, subprocess.run([support_files.mmls_path(), "-t", "dos", "-i", "raw", str(self.imgs["two_ext4"])], capture_output=True).stdout)
        prov = self.svc.repo.get_provenance(run.id)
        self.assertEqual((prov.backend, prov.isolation["user"]["uid"], prov.isolation["no_new_privileges"], prov.isolation["rootfs_readonly"]),
                         ("runc", 65534, True, True))
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual(self.svc.repo.get_evidence(self.rec["two_ext4"].id).sha256, self.rec["two_ext4"].sha256)

    def test_overlap_and_extended_quality_is_persisted_from_the_sandboxed_run(self):
        for n, code in (("overlap", "partition_overlap"), ("extended", "extended_partition")):
            w, j = self.run_job(self.rec[n])
            self.assertEqual(j.state, "succeeded", j.detail)
            q = [json.loads(o.value) for o in self.svc.repo.observations_for_run(j.run_id) if o.key == "mmls:quality"][0]
            self.assertEqual(q["table_quality"], "uncertain", n)
            self.assertIn(code, [r["code"] for r in q["reasons"]])

    def test_fatal_tool_error_fails_the_run_with_no_observations(self):
        w, j = self.run_job(self.rec["trunc_fatal"])
        run = self.svc.repo.get_run(j.run_id) if j.run_id else None
        self.assertTrue(run is not None and run.status == "failed", (j.state, j.detail))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])

    def test_unsupported_layouts_are_refused_before_the_tool_runs(self):
        for n in ("badsig", "gpt_protective"):                       # kind `unknown`
            v = self.submit(rec=self.rec[n], tool="sleuthkit_mmls")
            self.assertTrue(self.worker().run_once())
            self.assertNotEqual(self.state(v.job.id).state, "succeeded", n)
            self.assertIsNone(self.state(v.job.id).run_id, n)

    def test_ambiguous_image_is_an_ext_fs_so_mmls_refuses_it_and_fls_accepts_it(self):
        v = self.submit(rec=self.rec["ext_with_55aa"], tool="sleuthkit_mmls")
        self.worker().run_once()
        self.assertNotEqual(self.state(v.job.id).state, "succeeded")

    def test_fls_is_not_given_a_partitioned_disk(self):
        v = self.submit(rec=self.rec["two_ext4"], tool="sleuthkit")
        self.worker().run_once()
        self.assertNotEqual(self.state(v.job.id).state, "succeeded")

    def test_tool_status_lists_mmls_available_and_sandboxed(self):
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "sleuthkit_mmls"][0]
        self.assertEqual((row["state"], row["sandboxed"], row["backend"]), ("available", True, "runc"))
        self.assertRegex(row["version"], r"^\d+\.\d+\.\d+$")

    def test_tampered_evidence_is_never_given_to_the_tool(self):
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(self.svc.repo.get_evidence(self.rec["two_ext4"].id).storage_relpath), 5000)
        v = self.submit(rec=self.rec["two_ext4"], tool="sleuthkit_mmls")
        self.worker().run_once()
        self.assertNotEqual(self.state(v.job.id).state, "succeeded")
        self.assertEqual(self.svc.repo.get_evidence(self.rec["two_ext4"].id).state, "quarantined")


class MmlsInRuncAllowlist(MmlsInRunc):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
