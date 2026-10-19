"""Partition jobs through the WORKER with a TEST-DOUBLE sandbox (FakeBackend, not a sandbox): queue/lifecycle/failure logic only. The disk image, the
mmls artifacts and the bounded view are REAL; the tool result of each scenario is either produced by running the REAL `fls` on the real view (so
`run_real`) or SYNTHETIC (labelled) to reach failure paths. Isolation properties are asserted in tests/isolation/test_worker_partition.py (real runc)."""
import json
import subprocess
import sys
import tempfile
import shutil
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402
from support_partition_jobs import PartitionJobs  # noqa: E402
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402

from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.sandbox.backend import SandboxRun  # noqa: E402

TOOL = "sleuthkit_fls_partition"


class PartitionFake(PartitionJobs, WorkerCase):
    def setUp(self):
        super().setUp()
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        d = Path(tempfile.mkdtemp(prefix="argus-p12f-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.imgs = pf.build(d)
        self.rec_d, self.arts = self.disk_with_partitions(self.imgs["multi"])
        self.seen = []

    def run_real(self, input_dir, cancel):
        """Run the REAL fls on the view the worker built (the FakeBackend has no container): returns the RunResult of the real tool."""
        p = Path(input_dir) / "partition.img"
        self.seen.append((p.name, p.stat().st_mode & 0o777, p.stat().st_size))
        fmt = ["-l"] if "-l" in self.backend.last_argv else ["-m", "/"]        # Phase 13: the worker runs fls twice (body format, then long format)
        r = subprocess.run([support_files.fls_path(), "-f", "ext", "-r", "-p", *fmt, str(p)], capture_output=True)
        return SandboxRun(RunResult(["fls"], r.returncode, None, r.stdout, r.stderr, False, False, 0.1, True), {"backend": "fake", "rootfs_sha256": "f" * 64})

    def go(self, art=None):
        v = self.svc.submit_analysis(self.alice, self.rec_d.id, TOOL, (art or self.arts[0]).id)
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def test_success_with_the_real_tool_on_the_real_view(self):
        self.backend.on_run = self.run_real
        w, j = self.go()
        self.assertEqual(j.state, "succeeded", j.detail)
        view = ("partition.img", 0o444, self.arts[0].attrs["length_sectors"] * 512)
        self.assertEqual(self.seen, [view, view])             # one bounded view, read by both executions (body format, long format); never anything else
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])

    def failing(self, stdout=b"", stderr=b"", exit_code=0, **kw):
        """SYNTHETIC tool results."""
        def on_run(input_dir, cancel):
            return SandboxRun(RunResult(["fls"], exit_code, None, stdout, stderr, kw.get("timed_out", False), kw.get("output_limit", False), 0.1, True),
                              {"backend": "fake", "rootfs_sha256": "f" * 64})
        self.backend.on_run = on_run

    def assert_no_listing(self, j, status):
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual(run.status, status)
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])                    # a failed or partial run publishes nothing
        self.assertEqual(run.evidence_sha256_before, run.evidence_sha256_after)

    def test_synthetic_failures_record_a_run_without_observations_and_clean_up(self):
        cases = (("non-zero exit", dict(exit_code=1, stderr=b"boom"), "failed"), ("timeout", dict(timed_out=True, exit_code=0), "timeout"),
                 ("output cap", dict(output_limit=True, stdout=b"x" * 10), "output_limit"),
                 ("empty output", dict(stdout=b""), "failed"),
                 ("malformed line", dict(stdout=b"0|/a|1|r/rrwxrwxrwx|0|0|1|1|1|1\n"), "failed"),
                 ("truncated (no newline)", dict(stdout=b"0|/a|12|r/rrwxrwxrwx|0|0|1|1|1|1|1"), "failed"))
        for n, kw, status in cases:
            with self.subTest(case=n):
                self.failing(**kw)
                w, j = self.go()
                self.assertEqual((j.state, j.detail.get("run_status")), ("failed", status))       # the job fails AND the failed run is recorded
                self.assert_no_listing(j, status)
                self.assertEqual(list(w.cfg.work_dir.iterdir()), [])

    def test_a_failed_rerun_does_not_erase_or_replace_the_earlier_valid_result(self):
        self.backend.on_run = self.run_real
        w, j1 = self.go()
        self.assertEqual(self.compute_graph()["state"], "succeeded")
        ids = sorted(a.id for a in self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp"))
        self.assertTrue(ids)
        n_obs = len(self.svc.repo.observations_for_run(j1.run_id))
        self.failing(exit_code=1, stderr=b"synthetic failure")
        w, j2 = self.go()
        self.assert_no_listing(j2, "failed")
        self.assertEqual(len(self.svc.repo.observations_for_run(j1.run_id)), n_obs)                  # history intact
        self.assertEqual(self.compute_graph(wid="w2")["state"], "succeeded")
        self.assertEqual(sorted(a.id for a in self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp")), ids)   # nothing replaced
        runs = [r for r in self.svc.repo.runs_for_evidence(self.rec_d.id) if r.tool == TOOL]
        self.assertEqual(sorted(r.status for r in runs), ["completed", "failed"])

    def test_concurrent_identical_submissions_make_one_job(self):
        ids, errs = [], []

        def go():
            try:
                ids.append(self.svc.submit_analysis(self.alice, self.rec_d.id, TOOL, self.arts[0].id).job.id)
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        ts = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual((errs, len(set(ids))), ([], 1))
        self.assertEqual(len([j for j in self.svc.repo.jobs_for_evidence(self.rec_d.id) if j.job.tool == TOOL]), 1)

    def test_repeating_a_finished_request_gives_a_new_job_and_identical_output(self):
        # a request repeated after the first job finished is a new job with its own run; the raw output is identical (determinism)
        self.backend.on_run = self.run_real
        _, j1 = self.go()
        _, j2 = self.go()
        self.assertNotEqual(j1.job.id, j2.job.id)
        self.assertEqual((j1.state, j2.state), ("succeeded", "succeeded"))
        self.assertNotEqual(j1.run_id, j2.run_id)
        r1, r2 = self.svc.repo.get_run(j1.run_id), self.svc.repo.get_run(j2.run_id)
        self.assertEqual(r1.raw_output_sha256, r2.raw_output_sha256)                                  # deterministic

    def test_cross_case_and_unauthorized_requests(self):
        from argus_core.errors import AuthorizationError, NotFoundError, ValidationError
        bob_ev = self.svc.ingest(self.bob, self.bob_case.id, self.imgs["multi"]) if hasattr(self, "bob_case") else None
        carol_case = self.svc.create_case(self.bob, "bob case")
        bev = self.svc.ingest(self.bob, carol_case.id, self.imgs["multi"])
        with self.assertRaises((AuthorizationError, NotFoundError, ValidationError)):
            self.svc.submit_analysis(self.bob, self.rec_d.id, TOOL, self.arts[0].id)                      # bob has no access to alice's case
        with self.assertRaises(ValidationError):
            self.svc.submit_analysis(self.bob, bev.id, TOOL, self.arts[0].id)                             # alice's artifact against bob's evidence
        with self.assertRaises(ValidationError):
            self.svc.submit_analysis(self.alice, self.rec_d.id, TOOL, "00000000-0000-0000-0000-000000000000")
        self.assertEqual([j for j in self.svc.repo.jobs_for_evidence(bev.id)], [])


if __name__ == "__main__":
    unittest.main()
