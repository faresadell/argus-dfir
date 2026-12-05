"""The persistent engine runner (`EngineRunner.serve`): bounded concurrency, fairness, backpressure, stale-lease recovery, graceful shutdown with
worker-job adoption after restart. REAL service, REAL queue/SQL, REAL engine runner threads; qpdf tests use the real Worker. No mocks.
INTEGRATION unless a docstring says REAL (real qpdf through the worker). qpdf tests are SKIPPED (not passed) when qpdf is missing."""
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_engine_worker as tw  # noqa: E402

QPDF = tw.QPDF


class Serve(tw.WorkerBackedEngine):
    def setUp(self):
        super().setUp()
        for (rid,) in self.svc.repo._fetchall("SELECT id FROM engine_requests WHERE status IN ('queued','running')"):
            self.svc.repo.request_engine_cancel(rid, at=self.svc.clock(), actor="test-cleanup")      # leftovers of earlier tests must not skew counts

    def serve_bg(self, **kw):
        stop = threading.Event()
        out = {}
        kw.setdefault("idle_poll_s", 0.05)
        th = threading.Thread(target=lambda: out.update(self.runner().serve(stop, **kw)), daemon=True)
        th.start()
        self.addCleanup(lambda: (stop.set(), th.join(30)))
        return stop, th, out

    def status_of(self, rid):
        return self.svc.repo.get_engine_request(rid)["status"]

    def describe_req(self, case=None, who="alice", ev=None):
        r = self.call("POST", f"/v1/cases/{case or self.case}/engine/requests", who,
                      json={"tasks": [tw.describe_task(ev or self.ev)], "evidence_ids": [ev or self.ev]})
        self.assertEqual(r.status_code, 202, r.text)
        return r.json()["id"]

    # -- throughput / lifecycle --------------------------------------------------------------------------------------------------------
    def test_serve_drains_the_queue_and_stops_cleanly(self):
        ids = [self.describe_req() for _ in range(4)]
        stop, th, out = self.serve_bg(max_requests=2)
        self.wait_for(lambda: all(self.status_of(i) == "completed" for i in ids), "all requests to complete")
        stop.set()
        th.join(20)
        self.assertFalse(th.is_alive())
        self.assertGreaterEqual(out["claimed"], 4)
        self.assertEqual((out["released"], out["errors"]), (0, 0))

    def test_idle_serve_does_not_busy_loop(self):
        calls = []
        real = self.svc.repo.claim_engine_request
        self.svc.repo.claim_engine_request = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
        try:
            stop, th, _ = self.serve_bg(max_requests=1, idle_poll_s=0.2)
            time.sleep(1.0)
            stop.set()
            th.join(10)
        finally:
            self.svc.repo.claim_engine_request = real
        self.assertLessEqual(len(calls), 8, "an idle runner must sleep between polls")          # ~5 expected for 1.0 s at 0.2 s

    def test_concurrency_is_bounded_by_max_requests(self):
        if not QPDF:
            self.skipTest("qpdf not installed: NOT run")
        self.stale_worker_report()                                              # each request holds its runner for ~2 s (task timeout)
        ev2 = self.second_evidence()
        ids = [self.submit_one(self.ev), self.submit_one(ev2)]
        peak = self.observe_peak(ids, max_requests=1)
        self.assertEqual(peak, 1)

    def test_two_runners_in_parallel_when_allowed(self):
        if not QPDF:
            self.skipTest("qpdf not installed: NOT run")
        self.stale_worker_report()
        ev2 = self.second_evidence()
        ids = [self.submit_one(self.ev), self.submit_one(ev2)]
        self.assertEqual(self.observe_peak(ids, max_requests=2), 2)

    def second_evidence(self):
        import support_files
        pdf = support_files.make_pdf(self.tmp_src / f"e{time.monotonic_ns()}.pdf")
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=Path(pdf).read_bytes(), headers=tw.H, params={"filename": "e.pdf"})
        self.assertEqual(up.status_code, 201, up.text)
        return up.json()["id"]

    def submit_one(self, ev):
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice",
                      json={"tasks": [tw.qpdf_task(ev, timeout_s=2, max_attempts=1)], "evidence_ids": [ev]})
        self.assertEqual(r.status_code, 202, r.text)
        return r.json()["id"]

    def observe_peak(self, ids, **kw):
        stop, th, out = self.serve_bg(**kw)
        peak = 0
        end = time.monotonic() + 40
        while time.monotonic() < end and not all(self.status_of(i) in ("completed", "failed") for i in ids):
            peak = max(peak, sum(1 for i in ids if self.status_of(i) == "running"))
            time.sleep(0.05)
        stop.set()
        th.join(20)
        self.assertTrue(all(self.status_of(i) in ("completed", "failed") for i in ids))
        return peak

    # -- fairness / backpressure -------------------------------------------------------------------------------------------------------
    def test_a_busy_case_does_not_starve_another_case(self):
        a1, a2, a3 = (self.describe_req() for _ in range(3))
        other = self.call("POST", "/v1/cases", "alice", json={"name": "B", "description": ""}).json()["id"]
        import support_files
        pdf = support_files.make_pdf(self.tmp_src / "b.pdf")
        ev_b = self.call("POST", f"/v1/cases/{other}/evidence", "alice", data=Path(pdf).read_bytes(), headers=tw.H, params={"filename": "b.pdf"}).json()["id"]
        b1 = self.describe_req(case=other, ev=ev_b)
        now = self.svc.clock()
        exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        order = [self.svc.repo.claim_engine_request(f"o{i}", now=now, expires_at=exp) for i in range(4)]
        self.assertEqual(order[0], a1)                        # nothing running yet: oldest first
        self.assertEqual(order[1], b1)                        # case A already holds one lease: case B goes before A's 2nd and 3rd
        self.assertEqual(order[2:], [a2, a3])

    def test_per_case_backpressure_rejects_with_503_and_other_cases_still_accept(self):
        for _ in range(25):
            self.describe_req()
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice", json={"tasks": [tw.describe_task(self.ev)], "evidence_ids": [self.ev]})
        self.assertEqual(r.status_code, 503, r.text)                          # the API maps QueueFullError to 503 (existing convention)
        other = self.call("POST", "/v1/cases", "alice", json={"name": "C", "description": ""}).json()["id"]
        import support_files
        pdf = support_files.make_pdf(self.tmp_src / "c.pdf")
        ev_c = self.call("POST", f"/v1/cases/{other}/evidence", "alice", data=Path(pdf).read_bytes(), headers=tw.H, params={"filename": "c.pdf"}).json()["id"]
        self.describe_req(case=other, ev=ev_c)

    # -- recovery ----------------------------------------------------------------------------------------------------------------------
    def test_expired_lease_of_a_dead_runner_is_recovered(self):
        rid = self.describe_req()
        past = "2000-01-01T00:00:00.000000Z"
        self.assertEqual(self.svc.repo.claim_engine_request("dead-runner", now=self.svc.clock(), expires_at=past), rid)
        self.assertEqual(self.svc.repo.get_engine_request(rid)["lease_owner"], "dead-runner")
        stop, th, out = self.serve_bg(max_requests=1)
        self.wait_for(lambda: self.status_of(rid) == "completed", "the stale request to be recovered and finished")
        stop.set()
        th.join(10)

    def test_live_lease_of_another_runner_is_respected(self):
        rid = self.describe_req()
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.assertEqual(self.svc.repo.claim_engine_request("other-runner", now=self.svc.clock(), expires_at=future), rid)
        stop, th, out = self.serve_bg(max_requests=1)
        time.sleep(0.8)
        stop.set()
        th.join(10)
        self.assertEqual(out["claimed"], 0)
        self.assertEqual(self.status_of(rid), "running")

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_graceful_shutdown_releases_the_request_and_the_restarted_runner_adopts_the_worker_job(self):
        """REAL (second phase uses the real worker + qpdf): shutdown must not cancel the queued job nor fail the task; the next runner adopts it."""
        self.stale_worker_report()
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice",
                      json={"tasks": [tw.qpdf_task(self.ev, timeout_s=300, max_attempts=2)], "evidence_ids": [self.ev]})
        rid = r.json()["id"]
        stop, th, out = self.serve_bg(max_requests=1, drain_s=0.5)
        self.wait_for(lambda: self.jobs(), "the engine to queue its job")
        stop.set()
        th.join(30)
        self.assertFalse(th.is_alive())
        self.assertEqual(out["released"], 1)
        req = self.svc.repo.get_engine_request(rid)
        self.assertEqual((req["status"], req["lease_owner"]), ("running", None))          # released, not finished
        task = self.tasks_of(rid)["pdf"]
        self.assertNotIn(task["state"], ("failed", "cancelled", "timed_out", "completed"))
        self.assertEqual([j.status for j in self.jobs()], ["queued"])                         # the job was NOT cancelled by the shutdown
        self.start()                                                                          # a real worker is back; so is a runner
        stop2, th2, out2 = self.serve_bg(max_requests=1)
        self.wait_for(lambda: self.status_of(rid) == "completed", "the restarted runner to finish the request", 60)
        stop2.set()
        th2.join(20)
        self.assertEqual(len(self.jobs()), 1)                                                 # adopted, never duplicated
        self.assertEqual([j.status for j in self.jobs()], ["succeeded"])
        self.assertIn("tool.job_adopted", self.events(self.tasks_of(rid)["pdf"]))


for _n in dir(tw.WorkerBackedEngine):
    if _n.startswith("test_"):
        setattr(Serve, _n, None)

if __name__ == "__main__":
    unittest.main()
