"""Phase 13: failure and lifecycle behaviour of the SECOND tool execution (cross-check) through the WORKER with a TEST-DOUBLE sandbox (FakeBackend, not a
sandbox). The image and the first execution are REAL (the real `fls` is run on the worker's working copy); only the second execution's outcome is scripted
where a failure has to be reached (SYNTHETIC, labelled). Real isolation is asserted in tests/isolation/test_worker_fs_states.py."""
import json
import subprocess
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402
import support_files  # noqa: E402

from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.sandbox.backend import SandboxRun, SandboxUnavailable  # noqa: E402


class SecondExecution(WorkerCase):
    def setUp(self):
        super().setUp()
        support_files.require_fls()
        support_files.require_ext_tools()
        img = support_files.make_ext_image(self.tmp / "e.img", delete=("big.bin",))
        self.rec_e = self.svc.ingest(self.alice, self.case.id, img)
        self.second = None                       # None: real fls long format; callable(real_result) -> RunResult override (SYNTHETIC)

    def hook(self, input_dir, cancel):
        argv = self.backend.last_argv
        long = "-l" in argv
        files = [p for p in Path(input_dir).iterdir() if p.is_file()]
        r = subprocess.run([support_files.fls_path(), "-f", "ext", "-r", "-p", *(["-l"] if long else ["-m", "/"]), str(files[0])], capture_output=True)
        real = RunResult(argv, r.returncode, None, r.stdout, r.stderr, False, False, 0.1, True)
        if long and self.second is not None:
            out = self.second(real)
            if isinstance(out, SandboxRun):
                return out
            real = out
        return SandboxRun(real, {"backend": "fake", "rootfs_sha256": "f" * 64})

    def go(self):
        self.backend.on_run = self.hook
        v = self.svc.submit_analysis(self.alice, self.rec_e.id, "sleuthkit")
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def obs(self, run_id):
        return {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run_id)}

    def test_normal_job_executes_the_tool_exactly_twice_with_fixed_argv(self):
        w, j = self.go()
        self.assertEqual(j.state, "succeeded", j.detail)
        self.assertEqual(len(self.backend.calls), 2)
        o = self.obs(j.run_id)
        self.assertEqual(o["fls:crosscheck"]["status"], "confirmed")
        self.assertEqual(o["fls:crosscheck"]["argv"][:6], ["/opt/fls/fls", "-f", "ext", "-r", "-p", "-l"])
        self.assertEqual(sorted(r.stream for r in self.svc.repo.raw_outputs_for_run(j.run_id)), ["stderr", "stdout", "stdout_crosscheck"])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])

    def test_second_execution_failures_never_produce_confirmed_entries(self):
        """SYNTHETIC outcomes of the second execution (the first is the real tool)."""
        cases = {"non-zero exit": lambda r: RunResult(r.argv, 2, None, r.stdout, b"boom", False, False, 0.1, True),
                 "timeout": lambda r: RunResult(r.argv, None, 9, b"", b"", True, False, 120.0, True),
                 "output cap": lambda r: RunResult(r.argv, 0, None, r.stdout, b"", False, True, 0.1, True),
                 "killed by signal": lambda r: RunResult(r.argv, None, 11, b"", b"", False, False, 0.1, True),
                 "cut off": lambda r: RunResult(r.argv, 0, None, r.stdout[:-3], b"", False, False, 0.1, True),
                 "garbage": lambda r: RunResult(r.argv, 0, None, b"not an fls listing\n" * 3, b"", False, False, 0.1, True),
                 "empty": lambda r: RunResult(r.argv, 0, None, b"", b"", False, False, 0.1, True)}
        for label, fn in cases.items():
            with self.subTest(label):
                self.second = fn
                w, j = self.go()
                self.assertEqual(j.state, "succeeded", (label, j.detail))
                o = self.obs(j.run_id)
                self.assertEqual(o["fls:crosscheck"]["status"], "not_available", label)
                ents = [v for k, v in o.items() if k.startswith("fls:entry:")]
                self.assertTrue(ents and all(e["crosscheck"] == "not_available" for e in ents), label)
                self.assertIn("crosscheck_not_available", [c["code"] for c in o["fls:quality"]["reasons"]])
                self.assertNotEqual(o["fls:quality"]["listing_quality"], "no_issue_detected")
                self.assertEqual(list(w.cfg.work_dir.iterdir()), [], label)

    def test_a_failed_first_execution_never_starts_the_second(self):
        self.backend.on_run = lambda d, c: SandboxRun(RunResult([], 1, None, b"", b"fls: cannot open", False, False, 0.1, True), {})
        v = self.svc.submit_analysis(self.alice, self.rec_e.id, "sleuthkit")
        w = self.worker()
        self.assertTrue(w.run_once())
        self.assertEqual(len(self.backend.calls), 1)
        j = self.state(v.job.id)
        self.assertEqual(j.state, "failed")
        raws = self.svc.repo.raw_outputs_for_run(j.run_id) if j.run_id else []
        self.assertNotIn("stdout_crosscheck", [r.stream for r in raws])      # nothing was executed a second time, so nothing is stored for it

    def test_cancel_during_the_second_execution_records_nothing(self):
        entered = threading.Event()

        def block(input_dir, cancel):
            if "-l" in self.backend.last_argv:
                entered.set()
                assert cancel.wait(20), "cancel was never signalled to the second execution"
                return SandboxRun(RunResult([], None, 9, b"", b"", False, False, 0.1, True), {"cancelled": True})
            return self.hook(input_dir, cancel)
        self.backend.on_run = block
        v = self.svc.submit_analysis(self.alice, self.rec_e.id, "sleuthkit")
        w = self.worker()
        t = threading.Thread(target=w.run_once)
        t.start()
        self.assertTrue(entered.wait(20))
        self.assertEqual(self.svc.cancel_job(self.alice, v.job.id).state, "cancel_requested")
        t.join(30)
        self.assertFalse(t.is_alive())
        self.assertEqual(self.state(v.job.id).state, "cancelled")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec_e.id), [])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual(list(w.raw.root.iterdir()), [])                       # no raw output of a cancelled job stays behind

    def test_sandbox_lost_between_the_two_executions_requeues_the_job_without_a_result(self):
        def flaky(input_dir, cancel):
            if "-l" in self.backend.last_argv:
                raise SandboxUnavailable("runc vanished (SYNTHETIC)")
            return self.hook(input_dir, cancel)
        self.backend.on_run = flaky
        v = self.svc.submit_analysis(self.alice, self.rec_e.id, "sleuthkit")
        w = self.worker()
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertNotEqual(j.state, "succeeded")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec_e.id), [])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual(list(w.raw.root.iterdir()), [])

    def test_tampering_with_the_working_copy_during_the_second_execution_discards_the_results(self):
        def tamper(real):
            for p in Path(self.backend.calls[-1][1]).iterdir():
                if p.is_file():
                    p.chmod(0o600)
                    with open(p, "r+b") as f:
                        f.seek(5000)
                        f.write(b"\xff")
            return real
        self.second = tamper
        w, j = self.go()
        run = self.svc.repo.get_run(j.run_id) if j.run_id else None
        self.assertTrue(run is not None and run.status == "invalid_integrity", (j.state, j.detail))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertEqual(run.evidence_sha256_before, self.rec_e.sha256)


if __name__ == "__main__":
    unittest.main()
