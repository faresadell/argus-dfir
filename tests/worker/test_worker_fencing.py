"""Phase 16: a worker must not act on an attempt it no longer owns, even when the NEWER attempt of the job is held under the SAME worker id (a worker
restarted with a fixed ARGUS_WORKER_ID, or a paused process that wakes up). The attempt number is a fencing token on heartbeat, release, fail, cancel
and result recording. Logic tests over the scripted FakeBackend on SQLite (re-run on PostgreSQL 16 and split roles by test_worker_postgres*.py); the
same property with REAL processes and real runc: tests/isolation/test_multiprocess_reliability.py (…SAME_worker_id…)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402

from argus_core.errors import LeaseLostError  # noqa: E402


class Fencing(WorkerCase):
    def two_attempts(self):
        v = self.submit()
        r = self.wsvc.repo
        first, _ = r.claim_job("same", self.clock(), 30)
        self.assertEqual((first.job.id, first.attempt), (v.job.id, 1))
        self.clock.advance(31)                                         # attempt 1's lease expires ...
        self.assertIsNone(r.claim_job("same", self.clock(), 30, backoff_base_s=10)[0])    # ... the job is requeued (back-off) ...
        self.clock.advance(11)
        second, _ = r.claim_job("same", self.clock(), 30, backoff_base_s=10)             # ... and taken again under the SAME worker id
        self.assertEqual((second.job.id, second.attempt, second.worker), (v.job.id, 2, "same"))
        return v.job.id, r

    def test_every_queue_operation_refuses_a_stale_attempt_of_the_same_worker_id(self):
        jid, r = self.two_attempts()
        now = self.clock()
        for name, call in (("heartbeat", lambda: r.heartbeat_job(jid, "same", now, 30, attempt=1)),
                           ("release", lambda: r.release_job(jid, "same", now, retryable=True, reason="x", detail={}, attempt=1)),
                           ("fail", lambda: r.fail_job(jid, "same", now, "x", {}, attempt=1)),
                           ("cancel", lambda: r.finish_cancelled(jid, "same", now, {}, attempt=1))):
            with self.assertRaises(LeaseLostError, msg=name):
                call()
        self.assertEqual((self.state(jid).state, self.state(jid).attempt), ("running", 2))
        self.assertEqual([e["state"] for e in r.job_events(jid)], ["queued", "running", "queued", "running"])
        r.heartbeat_job(jid, "same", now, 30, attempt=2)               # the current attempt still works
        r.heartbeat_job(jid, "same", now, 30)                          # and callers that pass no token keep the Phase 15 behaviour

    def test_a_result_produced_for_an_old_attempt_is_not_recorded(self):
        """the worker's own flow: attempt 1 is still executing when the job is re-claimed (same id) as attempt 2"""
        v = self.submit()
        w = self.worker(wid="same")

        def takeover(input_dir, cancel):
            self.clock.advance(31)
            self.wsvc.repo.claim_job("same", self.clock(), 30, backoff_base_s=10)      # expires attempt 1 -> queued (back-off)
            self.clock.advance(11)
            self.wsvc.repo.claim_job("same", self.clock(), 30, backoff_base_s=10)      # attempt 2, same worker id
            return None
        self.backend.on_run = takeover
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt, j.run_id), ("running", 2, None), "attempt 1 must not have recorded anything over attempt 2")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])
        self.assertEqual(list(w.raw.root.iterdir()), [], "the discarded attempt left no raw output")


class ReapDeadOwners(WorkerCase):
    """Worker.reap_dead_owners over a scripted backend: workspaces of dead owners are reclaimed at once, others are never touched."""
    def test_workspaces_are_reclaimed_only_for_provably_dead_owners(self):
        import json
        import socket
        import subprocess
        from argus_core.sandbox import owner
        w = self.worker()
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        dead = {"host": socket.gethostname(), "pid": p.pid, "start": owner._starttime(p.pid)}
        p.kill()
        p.wait()
        mk = lambda n, rec: (lambda d: (d.mkdir(parents=True), rec is not None and (d / "owner").write_text(json.dumps(rec)), d)[2])(w.cfg.work_dir / n)
        gone = mk("job-dead", dead)
        keep = [mk("job-alive", owner.current()), mk("job-norecord", None), mk("job-other", {"host": "elsewhere", "pid": 1, "start": "1"})]
        out = w.reap_dead_owners(force=True)
        self.assertEqual(out["workspaces"], ["job-dead"])
        self.assertFalse(gone.exists())
        self.assertTrue(all(d.exists() for d in keep))
        self.assertEqual(w.reap_dead_owners(), {}, "throttled")


if __name__ == "__main__":
    unittest.main()
