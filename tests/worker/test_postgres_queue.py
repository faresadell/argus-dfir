"""REAL PostgreSQL 16 + psycopg queue tests that SQLite cannot reproduce: the advisory lock really serializes every queue
mutation, claims are exclusive across separate OS processes, a SIGKILLed process neither wedges the queue nor leaves a
half-applied claim, and a connection lost in the middle of recording a result leaves nothing behind."""
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from test_repository_contract import make_case, make_evidence  # noqa: E402

from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import AnalysisJob, AnalysisRun, Observation, RawOutput, RunProvenance  # noqa: E402

try:
    import psycopg
    HAVE = True
except ImportError:
    HAVE = False

HELPER = Path(__file__).with_name("pg_proc_helper.py")
T0 = "2026-03-01T00:00:00.000000+00:00"


def ts(sec: int) -> str:
    return f"2026-03-01T00:{sec // 60:02d}:{sec % 60:02d}.000000+00:00"


class PgQueueCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAVE:
            skip_or_fail("psycopg is not installed: PostgresRepository was NOT exercised")
        cls.pg = get_cluster()

    def setUp(self):
        from argus_core.repository_pg import PostgresRepository
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.dsn = self.pg.dsn(self.db)
        self.repo = PostgresRepository(self.dsn)
        self.case = make_case()
        self.repo.create_case(self.case)

    def job(self, n=0, at=0, attempts=3):
        ev = make_evidence(self.case.id, n)
        self.repo.register_evidence(ev)
        j = AnalysisJob(str(uuid.uuid4()), self.case.id, ev.id, "exiftool", "exiftool-metadata", "user:u1", ts(at), attempts)
        self.repo.submit_job(j, max_queued=1000)
        return ev, j

    def result_for(self, ev, job, status="completed"):
        rid = str(uuid.uuid4())
        run = AnalysisRun(rid, self.case.id, ev.id, job.tool, "13", "/x", "1", status, job.requested_by, ts(2), ts(3),
                          ev.sha256, ev.sha256, ["a"], 0, {}, {}, "", "", "0" * 64, 1, False)
        obs = [Observation(str(uuid.uuid4()), rid, self.case.id, ev.id, "metadata", "k", '"v"', ts(3))]
        prov = RunProvenance(rid, job.id, "w1", 1, "runc", "a" * 64, job.profile, {})
        return run, obs, prov, [RawOutput(rid, "stdout", f"{rid}/stdout.bin", 1, "b" * 64, False)]

    def child(self, *args, **kw):
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        return subprocess.Popen([sys.executable, str(HELPER), *args], stdout=subprocess.PIPE, text=True, env=env, **kw)


class AdvisoryLock(PgQueueCase):
    def blocked_while_locked(self, fn):
        """Holds the queue advisory lock in a separate session; `fn` must not complete until it is released."""
        holder = psycopg.connect(self.dsn, autocommit=True)
        holder.execute("BEGIN")
        holder.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("argus:jobs",))
        done, err = threading.Event(), []

        def run():
            try:
                fn()
            except Exception as e:  # pragma: no cover
                err.append(e)
            done.set()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        blocked = not done.wait(1.0)
        holder.execute("COMMIT")
        holder.close()
        self.assertTrue(done.wait(10), "operation never completed after the lock was released")
        self.assertEqual(err, [])
        return blocked

    def test_every_queue_mutation_waits_for_the_advisory_lock(self):
        ev0, j0 = self.job(0)
        c, _ = self.repo.claim_job("w1", ts(1), 30)
        ev1, j1 = self.job(1, at=2)
        ev2, j2 = self.job(2, at=3)
        cases = {
            "submit_job": lambda: self.repo.submit_job(AnalysisJob(str(uuid.uuid4()), self.case.id, self.register_ev().id,
                                                                 "exiftool", "p", "user:u1", ts(9), 3), max_queued=99),
            "claim_job": lambda: self.repo.claim_job("w2", ts(5), 30),
            "heartbeat_job": lambda: self.repo.heartbeat_job(j0.id, "w1", ts(6), 30),
            "request_cancel": lambda: self.repo.request_cancel(j2.id, "user:u1", ts(7)),
            "release_job": lambda: self.repo.release_job(j0.id, "w1", ts(8), retryable=True, reason="x", detail={}),
        }
        for name, fn in cases.items():
            with self.subTest(op=name):
                self.assertTrue(self.blocked_while_locked(fn), f"{name} did not wait for the advisory lock")
        # a state that makes the remaining mutators legal, then check them too
        c, _ = self.repo.claim_job("w3", ts(100), 30)
        self.assertIsNotNone(c)
        for name, fn in {"fail_job": lambda: self.repo.fail_job(c.job.id, "w3", ts(101), "x", {}),
                         }.items():
            with self.subTest(op=name):
                self.assertTrue(self.blocked_while_locked(fn), f"{name} did not wait for the advisory lock")

    def register_ev(self):
        ev = make_evidence(self.case.id, 900 + int(time.monotonic() * 1000) % 100000)
        self.repo.register_evidence(ev)
        return ev

    def test_result_recording_and_finish_cancel_wait_for_the_advisory_lock(self):
        ev, j = self.job(0)
        self.repo.claim_job("w1", ts(1), 30)
        run, obs, prov, raw = self.result_for(ev, j)
        self.assertTrue(self.blocked_while_locked(lambda: self.repo.record_job_result(j.id, "w1", ts(2), run, obs, prov, raw)))
        self.assertEqual(self.repo.get_job(j.id).state, "succeeded")
        ev2, j2 = self.job(1, at=3)
        self.repo.claim_job("w1", ts(4), 30)
        self.repo.request_cancel(j2.id, "user:u1", ts(5))
        self.assertTrue(self.blocked_while_locked(lambda: self.repo.finish_cancelled(j2.id, "w1", ts(6), {})))

    def test_lock_is_released_when_a_session_dies_holding_it(self):
        self.job(0)
        p = self.child("hold-lock", self.dsn)
        self.assertEqual(p.stdout.readline().strip(), "LOCKED")
        done = threading.Event()
        threading.Thread(target=lambda: (self.repo.claim_job("w1", ts(5), 30), done.set()), daemon=True).start()
        self.assertFalse(done.wait(1.0))
        p.send_signal(signal.SIGKILL)                       # the holder is killed mid-transaction
        p.wait()
        self.assertTrue(done.wait(15), "queue stayed wedged after the lock holder died")


class MultiProcess(PgQueueCase):
    def test_separate_processes_claim_every_job_exactly_once(self):
        ids = {self.job(n, at=n)[1].id for n in range(40)}
        procs = [self.child("claim-loop", self.dsn, f"proc{i}") for i in range(4)]
        claimed = []
        for p in procs:
            out, _ = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0)
            claimed += out.split()
        self.assertEqual(len(claimed), 40)
        self.assertEqual(set(claimed), ids)                  # nothing lost, nothing claimed twice
        for jid in ids:
            states = [e["state"] for e in self.repo.job_events(jid)]
            self.assertEqual(states, ["queued", "running", "failed"], jid)
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)

    def test_a_process_killed_after_claiming_is_recovered_by_lease_expiry(self):
        ev, j = self.job(0)
        p = self.child("claim-then-die", self.dsn, "doomed", ts(10), "30")
        out, _ = p.communicate(timeout=60)
        self.assertEqual(out.strip(), j.id)
        self.assertEqual(p.returncode, -signal.SIGKILL)
        v = self.repo.get_job(j.id)
        self.assertEqual((v.state, v.worker, v.attempt), ("running", "doomed", 1))     # the claim was durable
        self.assertIsNone(self.repo.claim_job("w2", ts(20), 30)[0])                  # lease still valid: not stolen
        self.assertIsNone(self.repo.claim_job("w2", ts(41), 30)[0])                  # expired -> requeued with back-off
        self.assertEqual(self.repo.get_job(j.id).state, "queued")
        c, _ = self.repo.claim_job("w2", ts(60), 30)
        self.assertEqual((c.job.id, c.attempt, c.worker), (j.id, 2, "w2"))
        run, obs, prov, raw = self.result_for( ev, j)
        prov = RunProvenance(run.id, j.id, "w2", 2, "runc", "a" * 64, j.profile, {})
        self.repo.record_job_result(j.id, "w2", ts(61), run, obs, prov, raw)
        self.assertEqual(self.repo.get_job(j.id).state, "succeeded")
        # the dead process's late result is refused
        late_run, late_obs, late_prov, late_raw = self.result_for( ev, j)
        from argus_core.errors import LeaseLostError
        with self.assertRaises(LeaseLostError):
            self.repo.record_job_result(j.id, "doomed", ts(62), late_run, late_obs, late_prov, late_raw)
        self.assertEqual(len(self.repo.runs_for_evidence(ev.id)), 1)


class ConnectionLossDuringResult(PgQueueCase):
    def test_backend_terminated_mid_transaction_leaves_nothing_behind(self):
        from argus_core.repository_pg import PostgresRepository
        ev, j = self.job(0)
        self.repo.claim_job("w1", ts(1), 30)
        run, obs, prov, raw = self.result_for( ev, j)
        audit_before = len(self.repo.audit_chain())
        custody_before = len(self.repo.custody_chain(ev.id))
        repo = PostgresRepository(self.dsn)
        orig = repo._insert_run

        def insert_then_lose_connection(tx, r, o):
            orig(tx, r, o)                                   # run + observations + custody + audit are now written...
            try:
                tx.conn.execute("SELECT pg_terminate_backend(pg_backend_pid())")   # ...then the session is killed
            except Exception:
                pass
        repo._insert_run = insert_then_lose_connection
        with self.assertRaises(Exception):
            repo.record_job_result(j.id, "w1", ts(2), run, obs, prov, raw)
        self.assertEqual(self.repo.runs_for_evidence(ev.id), [])                       # atomic: nothing was committed
        self.assertEqual(self.repo.observations_for_run(run.id), [])
        self.assertEqual(self.repo.raw_outputs_for_run(run.id), [])
        self.assertIsNone(self.repo.get_provenance(run.id))
        self.assertEqual((len(self.repo.audit_chain()), len(self.repo.custody_chain(ev.id))), (audit_before, custody_before))
        v = self.repo.get_job(j.id)
        self.assertEqual((v.state, v.worker), ("running", "w1"))                      # still held; the worker can retry
        self.repo.record_job_result(j.id, "w1", ts(3), run, obs, prov, raw)             # retry after reconnect succeeds
        self.assertEqual(self.repo.get_job(j.id).state, "succeeded")
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)
        self.assertTrue(verify_chain(self.repo.custody_chain(ev.id)).ok)


if __name__ == "__main__":
    unittest.main()
