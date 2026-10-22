"""Artifact and lifecycle RELIABILITY: orphan raw outputs, partial writes, storage quota, cleanup failures, repeated cancellation,
retry exhaustion, and audit integrity afterwards. Logic tests over a scripted backend double (FakeBackend); the same bodies are
re-run on real PostgreSQL 16 by test_worker_postgres.py."""
import os
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402

from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.errors import QuotaExceededError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.sandbox.backend import SandboxRun  # noqa: E402


def files(root: Path) -> list:
    """Stream/temp files under a raw-output root. The per-run `owner` record (Phase 17 bookkeeping, removed together with its run directory) is not output."""
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p.name != "owner")


class Reliability(WorkerCase):
    def raw_root(self) -> Path:
        return self.tmp / "raw"

    def assert_chains_intact(self, *recs):
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)
        for r in recs:
            self.assertTrue(self.svc.verify_custody_chain(self.alice, r.id).ok)

    # ---- quota ---------------------------------------------------------------------------------------------------
    def test_raw_quota_exhaustion_is_an_infrastructure_failure_that_leaves_nothing_behind(self):
        w = self.worker(raw_quota_bytes=10)             # smaller than any real output
        v = self.submit()
        for attempt in range(1, self.max_attempts + 1):
            self.clock.advance(1000)
            self.assertTrue(w.run_once())
            j = self.state(v.job.id)
            if attempt < self.max_attempts:
                self.assertEqual((j.state, j.attempt), ("queued", attempt), j.detail)
        self.assertEqual(self.state(v.job.id).state, "failed")
        self.assertIn("QuotaExceededError", str(self.state(v.job.id).detail))
        self.assertEqual(files(self.raw_root()), [])                                      # no partial/orphan output
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])                # and no findings
        self.assertEqual(os.listdir(self.tmp / "work"), [])                               # workspace cleaned

    def test_quota_is_per_store_total_and_frees_with_the_sweep(self):
        from argus_worker.rawstore import RawStore
        s = RawStore(self.tmp / "q", max_total_bytes=100)
        s.write("r1", "stdout", b"x" * 60, False)
        with self.assertRaises(QuotaExceededError):
            s.write("r2", "stdout", b"y" * 60, False)
        self.assertEqual(files(self.tmp / "q"), ["r1/stdout.bin"])                        # the refused write left nothing
        s.write("r2", "stdout", b"y" * 40, False)                                         # exactly at the limit is fine
        self.assertEqual(s.usage_bytes(), 100)
        s.sweep_orphans(lambda rid: rid == "r2", min_age_s=0, now=time.time() + 10)      # r1 is unreferenced -> removed
        s.write("r3", "stdout", b"z" * 60, False)

    # ---- partial writes / orphans -------------------------------------------------------------------------------
    def test_failure_while_recording_leaves_no_raw_output_and_the_job_is_retried(self):
        w = self.worker()
        v = self.submit()
        real = w.repo.record_job_result
        calls = {"n": 0}

        def boom(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("simulated database failure while recording")
            return real(*a, **k)
        with mock.patch.object(w.repo, "record_job_result", boom):
            w.run_once()
            self.assertEqual(files(self.raw_root()), [])                                  # first attempt: discarded
            j = self.state(v.job.id)
            self.assertEqual((j.state, j.detail["reason"]), ("queued", "worker_error:RuntimeError"))
            self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])
            self.clock.advance(1000)
            w.run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 2))
        self.assertEqual(len(self.svc.repo.runs_for_evidence(self.rec.id)), 1)             # exactly one run, from the second attempt
        self.assertEqual(len(files(self.raw_root())), 2)

    def test_partial_write_of_the_second_stream_is_cleaned_up(self):
        w = self.worker()
        v = self.submit()
        real = w.raw.write

        def second_fails(run_id, stream, data, truncated):
            if stream == "stderr":
                raise OSError(28, "No space left on device")
            return real(run_id, stream, data, truncated)
        with mock.patch.object(w.raw, "write", second_fails):
            w.run_once()
        self.assertEqual(files(self.raw_root()), [])
        self.assertEqual(self.state(v.job.id).state, "queued")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])

    def test_crash_between_raw_write_and_commit_leaves_an_orphan_that_only_an_aged_sweep_removes(self):
        w = self.worker()
        self.submit()
        # simulate a hard crash: raw files exist, no database row ever references them
        w.raw.write("00000000-0000-4000-8000-00000000dead", "stdout", b"orphan", False)
        (self.raw_root() / "00000000-0000-4000-8000-00000000dead" / ".stderr.tmp").write_bytes(b"half")
        self.assertEqual(w.sweep()["raw"]["removed"], [])                                 # too young: might be an in-flight write
        self.assertEqual(len(files(self.raw_root())), 2)
        old = time.time() - 7200
        for p in [self.raw_root() / "00000000-0000-4000-8000-00000000dead"]:
            os.utime(p, (old, old))
        out = w.sweep()
        self.assertEqual(out["raw"]["removed"], ["00000000-0000-4000-8000-00000000dead"])
        self.assertEqual(files(self.raw_root()), [])

    def test_sweep_never_removes_referenced_raw_output_or_foreign_entries(self):
        w = self.worker()
        v = self.submit()
        w.run_once()
        run_id = self.state(v.job.id).run_id
        (self.raw_root() / "stray-file").write_bytes(b"not ours")
        (self.raw_root() / "link").symlink_to(self.tmp)
        old = time.time() - 10 * 86400                                                    # "retention" is not a deletion reason
        for p in self.raw_root().iterdir():
            if not p.is_symlink():
                os.utime(p, (old, old))
        out = w.sweep()
        self.assertEqual(out["raw"]["removed"], [])
        self.assertEqual(out["raw"]["errors"], 0)
        raws = self.svc.repo.raw_outputs_for_run(run_id)
        self.assertEqual(len(raws), 2)
        for r in raws:
            self.assertEqual(w.raw.read(r) is not None, True)                             # still present and hash-verified
        self.assertTrue((self.raw_root() / "stray-file").exists())
        self.assertTrue(self.tmp.exists())                                                # the symlink target was never followed/removed

    def test_sweep_removes_stale_workspaces_but_not_young_ones(self):
        w = self.worker()
        work = self.tmp / "work"
        old, young = work / "job-old", work / "job-young"
        for d in (old, young):
            (d / "input").mkdir(parents=True)
            (d / "input" / "x").write_bytes(b"leftover")
        t = time.time() - 7200
        os.utime(old, (t, t))
        out = w.sweep()
        self.assertEqual(out["workspaces"], ["job-old"])
        self.assertFalse(old.exists())
        self.assertTrue(young.exists())

    # ---- cleanup failures ----------------------------------------------------------------------------------------
    def test_workspace_cleanup_failure_does_not_lose_the_result_and_is_swept_later(self):
        w = self.worker()
        v = self.submit()
        import shutil
        real = shutil.rmtree

        def deny(path, *a, **k):
            if "job-" in str(path):
                raise PermissionError("simulated cleanup failure")
            return real(path, *a, **k)
        with mock.patch("argus_worker.worker.shutil.rmtree", deny), self.assertLogs("argus.worker", level="ERROR") as cm:
            w.run_once()
        self.assertEqual(self.state(v.job.id).state, "succeeded")                         # the result is still recorded
        self.assertTrue(any("could not remove job workspace" in m for m in cm.output))
        left = os.listdir(self.tmp / "work")
        self.assertEqual(len(left), 1)
        t = time.time() - 7200
        os.utime(self.tmp / "work" / left[0], (t, t))
        self.assertEqual(w.sweep()["workspaces"], left)
        self.assertEqual(os.listdir(self.tmp / "work"), [])

    # ---- cancellation --------------------------------------------------------------------------------------------
    def test_repeated_cancellation_is_idempotent_for_queued_and_running_jobs(self):
        v = self.submit()
        self.svc.cancel_job(self.alice, v.job.id)
        self.assertEqual(self.state(v.job.id).state, "cancelled")
        for _ in range(3):
            with self.assertRaises(ValidationError):                                      # already final: refused, nothing appended
                self.svc.cancel_job(self.alice, v.job.id)
        self.assertEqual([e["state"] for e in self.svc.repo.job_events(v.job.id)], ["queued", "cancelled"])
        self.assertFalse(self.worker().run_once())                                        # never claimed

        # running: repeated cancel requests are harmless and the run ends cancelled with no findings
        entered = threading.Event()

        def block(input_dir, cancel):
            entered.set()
            cancel.wait(20)
            return SandboxRun(RunResult([], None, 9, b"", b"", False, False, 0.1, True), {"backend": "fake"})
        self.backend.on_run = block
        rec2 = self.new_evidence("second.jpg", make="X")
        v2 = self.submit(rec=rec2)
        w = self.worker()
        t = threading.Thread(target=w.run_once)
        t.start()
        self.assertTrue(entered.wait(10))
        for _ in range(3):
            try:
                self.svc.cancel_job(self.alice, v2.job.id)
            except ValidationError:
                pass
        t.join(20)
        self.assertEqual(self.state(v2.job.id).state, "cancelled")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec2.id), [])
        self.assertEqual(files(self.raw_root()), [])

    # retry exhaustion / expired leases are covered in test_worker_lifecycle.CrashRecovery and Retries (and on PostgreSQL)
    def test_unauthorized_job_creates_no_findings_and_no_raw_output(self):
        self.svc.grant_case_access(self.alice, self.case.id, self.bob.subject_id)
        v = self.submit(who=self.bob)
        self.svc.revoke_case_access(self.alice, self.case.id, self.bob.subject_id)
        self.worker().run_once()
        self.assertEqual(self.state(v.job.id).state, "failed")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])
        self.assertEqual(files(self.raw_root()), [])

    # ---- audit integrity -----------------------------------------------------------------------------------------
    def test_audit_and_custody_chains_stay_intact_through_failures_retries_and_cancellations(self):
        w = self.worker()
        a = self.submit()
        b = self.submit(rec=self.new_evidence("b.jpg", make="B"))
        self.svc.cancel_job(self.alice, b.job.id)
        real = w.repo.record_job_result
        n = {"i": 0}

        def flaky(*x, **k):
            n["i"] += 1
            if n["i"] == 1:
                raise RuntimeError("boom")
            return real(*x, **k)
        with mock.patch.object(w.repo, "record_job_result", flaky):
            w.run_once()
            self.clock.advance(1000)
            w.run_once()
        self.assertEqual(self.state(a.job.id).state, "succeeded")
        self.assertEqual(self.state(b.job.id).state, "cancelled")
        self.assert_chains_intact(self.rec, self.svc.repo.get_evidence(b.job.evidence_id))


if __name__ == "__main__":
    unittest.main()
