"""Engine tools through the REAL durable worker queue (Phase 23 continuation).

Execution class per test (stated in each docstring):
  REAL        - a real Worker thread claims the real job from the real queue and runs the real qpdf binary (unsafe-local backend unless
                runc is usable: that is a process runner, NOT a sandbox; the backend name is asserted/recorded).
  INTEGRATION - real service, real queue and real engine runner; the worker is deliberately absent/stopped (no mock of any of them).
No test here substitutes a mock for the worker. Tests that need qpdf are SKIPPED (reported as skipped, never as passed) when it is missing."""
import os
import shutil
import stat
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

# Worker tools run only inside a network namespace (analysis.runner refuses otherwise), so a tool on PATH is usable only with `unshare --net`.
from argus_core.analysis.runner import network_isolation_available  # noqa: E402
NETNS = network_isolation_available()
QPDF = shutil.which("qpdf") is not None and NETNS
H = {"Content-Type": "application/octet-stream"}


def qpdf_task(ev, node="pdf", **extra):
    t = {"node": node, "capability": "pdf.structure.inspect", "inputs": {"evidence_id": ev}, "tools": ["analysis.qpdf"],
         "permissions": ["analysis.run", "evidence.open_for_analysis"]}
    t.update(extra)
    return t


def describe_task(ev, depends=()):
    return {"node": "describe", "capability": "evidence.describe", "inputs": {"evidence_id": ev}, "tools": ["evidence.describe"],
            "permissions": ["case.read"], "depends_on": list(depends)}


class WorkerBackedEngine(ApiTestCase):
    with_worker = False

    def setUp(self):
        self.stop_worker()                       # every test controls the worker itself
        self.tmp_src = Path(self.tmp) / "src"
        self.tmp_src.mkdir(exist_ok=True)
        pdf = support_files.make_pdf(self.tmp_src / f"d{time.monotonic_ns()}.pdf")
        self.case = self.call("POST", "/v1/cases", "alice", json={"name": "W", "description": ""}).json()["id"]
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=Path(pdf).read_bytes(), headers=H, params={"filename": "d.pdf"})
        self.assertEqual(up.status_code, 201, up.text)
        self.ev = up.json()["id"]
        self.alice = "user:" + self.svc.repo.get_user_by_name("alice").subject_id

    def tearDown(self):
        self.stop_worker()
        self.__class__.worker = None

    # -- helpers ----------------------------------------------------------------------------------------------------------------------
    def start(self):
        type(self).start_worker()

    def submit(self, tasks, who="alice", **kw):
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", who, json={"tasks": tasks, "evidence_ids": [self.ev], **kw})
        self.assertEqual(r.status_code, 202, r.text)
        return r.json()

    def runner(self):
        return EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="wt-runner", clock=self.svc.clock,
                            retry_backoff_s=0.01)

    def run_bg(self, rid):
        out = {}
        th = threading.Thread(target=lambda: out.update(self.runner().run_request(rid)), daemon=True)
        th.start()
        return th, out

    def jobs(self, tool="qpdf"):
        rows = self.svc.repo._fetchall("SELECT id FROM analysis_jobs WHERE evidence_id=? AND tool=?", (self.ev, tool))
        return [self.svc.repo.get_job(r[0]) for r in rows]

    def wait_for(self, pred, what, t=15.0):
        end = time.monotonic() + t
        while time.monotonic() < end:
            v = pred()
            if v:
                return v
            time.sleep(0.05)
        self.fail(f"timed out waiting for {what}")

    def tasks_of(self, rid):
        return {t["node"]: t for t in self.svc.repo.list_engine_tasks(rid)}

    def events(self, task):
        return [e["event"] for e in self.svc.repo.engine_task_events(task["id"])]

    def stale_worker_report(self, tool: "str | None" = "qpdf"):
        """A worker that reported and then stopped: the status stays fresh for the report TTL, so the engine dispatches while nothing runs the
        job (a real crash window). Used for timeout/cancel tests. `tool`: the adapter the caller's test needs to be reported available; callers
        that need no adapter (graph computation) pass None and assert their own precondition."""
        self.start()
        self.stop_worker()
        if tool:
            self.assertEqual(self.svc.engine_tool_state(tool)[0], "available")

    # -- availability -------------------------------------------------------------------------------------------------------------------
    def test_worker_unavailable_is_reported_and_nothing_is_queued(self):
        """INTEGRATION"""
        ttl, self.svc.worker_report_ttl_s = self.svc.worker_report_ttl_s, 0          # reports from earlier tests in this DB are stale: no live worker
        try:
            r = self.call("GET", "/v1/engine/tools/analysis.qpdf/status", "alice").json()
            self.assertEqual(r["status"], "worker_unavailable")
            rid = self.submit([qpdf_task(self.ev)])["id"]
            done = self.runner().run_request(rid)
        finally:
            self.svc.worker_report_ttl_s = ttl
        self.assertEqual(done["status"], "failed")
        t = self.tasks_of(rid)["pdf"]
        self.assertEqual((t["state"], t["error_code"]), ("failed", "task_rejected"))
        self.assertIsNone(t["result"])
        self.assertEqual(self.jobs(), [])

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_available_only_once_a_worker_reported(self):
        """REAL"""
        self.start()
        r = self.call("GET", "/v1/engine/tools/analysis.qpdf/status", "alice").json()
        self.assertEqual(r["status"], "available", r)

    # -- real execution ----------------------------------------------------------------------------------------------------------------
    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_real_qpdf_through_the_worker_queue(self):
        """REAL: engine -> queue -> Worker thread -> real qpdf -> run + observations -> unified result."""
        self.start()
        rid = self.submit([qpdf_task(self.ev)])["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done)
        t = self.tasks_of(rid)["pdf"]
        self.assertEqual(t["state"], "completed")
        res = t["result"]["result"]
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["items"])
        self.assertEqual(res["provenance"][0]["tool"], "analysis.qpdf")
        sha = self.svc.repo.get_evidence(self.ev).sha256
        self.assertTrue(all(r["sha256"] == sha for r in res["evidence_refs"]))
        jobs = self.jobs()
        self.assertEqual([j.status for j in jobs], ["succeeded"])
        self.assertEqual(jobs[0].job.requested_by, self.alice)              # the job belongs to the requesting user, not to the engine
        self.assertEqual(res["output"]["run_id"], jobs[0].run_id)
        self.assertEqual(self.svc.repo.get_run(jobs[0].run_id).status, "completed")
        ev = self.svc.repo.engine_task_events(t["id"])
        sub = [e for e in ev if e["event"] == "tool.job_submitted"]
        self.assertEqual(len(sub), 1)
        self.assertTrue(sub[0]["details"]["created"])
        self.assertTrue(self.svc.repo.verify_engine_task_chain(t["id"]))
        self.assertIn(self.worker_backend, ("runc", "unsafe-local"))

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_worker_failure_is_never_reported_as_success_and_propagates(self):
        """REAL: the stored evidence is corrupted (temp data), the worker's own integrity gate fails the job."""
        rec = self.svc.repo.get_evidence(self.ev)
        p = self.svc.store.path_for(rec.storage_relpath)
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
        with open(p, "ab") as f:
            f.write(b"tamper")
        self.start()
        rid = self.submit([qpdf_task(self.ev), describe_task(self.ev, ["pdf"])])["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "failed")
        ts = self.tasks_of(rid)
        self.assertEqual(ts["pdf"]["state"], "failed")
        self.assertIsNone(ts["pdf"]["result"])
        self.assertEqual(ts["pdf"]["error_code"], "worker_job_failed")
        self.assertEqual(ts["describe"]["error_code"], "dependency_failed")
        self.assertEqual({j.status for j in self.jobs()}, {"failed"})

    # -- timeout / cancellation / duplicates --------------------------------------------------------------------------------------------
    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_timeout_cancels_the_job_this_task_created(self):
        """INTEGRATION: dispatched while nothing executes the job -> task times out, its own queued job is cancelled (no orphan)."""
        self.stale_worker_report()
        rid = self.submit([qpdf_task(self.ev, timeout_s=2, max_attempts=1)])["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "failed")
        t = self.tasks_of(rid)["pdf"]
        self.assertEqual(t["state"], "timed_out")
        self.assertIsNone(t["result"])
        self.assertEqual([j.status for j in self.jobs()], ["cancelled"])
        self.assertIn("tool.job_cancel_requested", self.events(t))

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_request_cancel_propagates_to_the_job(self):
        """INTEGRATION"""
        self.stale_worker_report()
        rid = self.submit([qpdf_task(self.ev, timeout_s=120)])["id"]
        th, out = self.run_bg(rid)
        self.wait_for(lambda: self.jobs(), "the engine to queue its job")
        self.assertEqual(self.call("POST", f"/v1/engine/requests/{rid}/cancel", "alice", json={}).status_code, 202)
        th.join(20)
        self.assertFalse(th.is_alive())
        self.assertEqual(self.tasks_of(rid)["pdf"]["state"], "cancelled")
        self.assertEqual([j.status for j in self.jobs()], ["cancelled"])

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_existing_identical_job_is_attached_not_duplicated_and_not_cancelled(self):
        """INTEGRATION then REAL: a job someone else already queued is adopted (queue dedup); our timeout must not cancel it; the worker then completes it."""
        self.stale_worker_report()
        view, created = self.svc._submit_analysis_as(self.alice, self.ev, "qpdf")
        self.assertTrue(created)
        rid = self.submit([qpdf_task(self.ev, timeout_s=2, max_attempts=1)])["id"]
        self.runner().run_request(rid)
        t = self.tasks_of(rid)["pdf"]
        self.assertEqual(t["state"], "timed_out")
        sub = [e for e in self.svc.repo.engine_task_events(t["id"]) if e["event"] == "tool.job_submitted"]
        self.assertFalse(sub[0]["details"]["created"])
        self.assertEqual(len(self.jobs()), 1)
        self.assertEqual(self.jobs()[0].status, "queued")                  # not cancelled by the engine
        self.assertNotIn("tool.job_cancel_requested", self.events(t))
        self.start()
        self.wait_for(lambda: self.jobs()[0].status == "succeeded", "the real worker to finish the shared job", 30)
        self.assertEqual(len(self.jobs()), 1)

    @unittest.skipUnless(QPDF, "qpdf not installed: NOT run")
    def test_recovery_adopts_the_job_a_previous_attempt_submitted(self):
        """REAL: a runner that died after submitting leaves a tool.job_submitted event; the next runner adopts that job instead of submitting a second one."""
        rid = self.submit([qpdf_task(self.ev)])["id"]
        task = self.tasks_of(rid)["pdf"]
        self.stale_worker_report()
        view, created = self.svc._submit_analysis_as(self.alice, self.ev, "qpdf")
        self.assertTrue(created)
        self.svc.repo.engine_log_event(task["id"], at=self.svc.clock(), actor="engine:previous-runner", event="tool.job_submitted",
                                       details={"tool": "qpdf", "job_id": view.job.id, "created": True, "evidence_id": self.ev, "partition": None})
        self.start()
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done)
        self.assertEqual(len(self.jobs()), 1)
        self.assertIn("tool.job_adopted", self.events(self.tasks_of(rid)["pdf"]))

    # -- authorization ------------------------------------------------------------------------------------------------------------------
    def test_non_member_cannot_submit_and_no_job_exists(self):
        """INTEGRATION"""
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "bob", json={"tasks": [qpdf_task(self.ev)], "evidence_ids": [self.ev]})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.jobs(), [])

    def test_evidence_of_another_case_is_refused_before_any_dispatch(self):
        """INTEGRATION"""
        other = self.call("POST", "/v1/cases", "alice", json={"name": "O", "description": ""}).json()["id"]
        r = self.call("POST", f"/v1/cases/{other}/engine/requests", "alice", json={"tasks": [qpdf_task(self.ev)], "evidence_ids": [self.ev]})
        self.assertGreaterEqual(r.status_code, 400)
        self.assertEqual(self.jobs(), [])


if __name__ == "__main__":
    unittest.main()
