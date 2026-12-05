"""Phase 16: worker reliability with independent OS PROCESSES (real `python -m argus_worker run`, or tests/isolation/mp_worker_main.py where a fault
must be injected), a real SQLite database file shared between processes, real runc and real Sleuth Kit. Phase 15 used threads of one process;
nothing here is a thread. PostgreSQL 16 with split roles: test_multiprocess_reliability_pg.py (same scenarios).

REAL: worker processes, the Worker/RuncBackend/rootfs/containers, fls, the repository, the raw store, SIGKILL/SIGSTOP/SIGTERM sent by the test.
TEST-ONLY FAULT INJECTION (confined to mp_worker_main.py, selected by ARGUS_TEST_FAULT): a hung tool (a `perl` process inside the real sandbox stands
in for a hung `fls`), and self-inflicted SIGKILL/SIGSTOP at one exact point of the job lifecycle. Waits poll observable state; assertions are about
invariants, never about which process wins a race. The lease is the smallest the configuration allows (15 s), so recovery scenarios take 15-40 s each.

Not covered (also in docs/spec/PHASE16_REVIEW.md): OOM/cgroup kills, kernel resource exhaustion, rootless runc, several hosts, power loss."""
import signal
import sys
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_mp as m  # noqa: E402


class Helpers:
    """Shared helpers (mixin; the concrete classes at the bottom add m.MpCase)."""

    def disturb_database(self, seconds):
        import sqlite3
        import threading
        locked, errors = threading.Event(), []

        def hold():                                                # connection created, used and closed in ONE thread
            c = sqlite3.connect(self.data / "argus-dev.sqlite3", timeout=30, isolation_level=None)
            try:
                c.execute("BEGIN IMMEDIATE")                       # the file's write lock is held by ANOTHER process (this one)
                try:
                    probe = sqlite3.connect(self.data / "argus-dev.sqlite3", timeout=0.2, isolation_level=None)
                    probe.execute("BEGIN IMMEDIATE")
                    errors.append("the write lock was not effective")
                except sqlite3.OperationalError:
                    pass                                           # expected: the lock really blocks other writers
                locked.set()
                time.sleep(seconds)
                c.execute("ROLLBACK")
            finally:
                c.close()
                locked.set()
        t = threading.Thread(target=hold, daemon=True)
        t.start()
        self.assertTrue(locked.wait(30))
        self.addCleanup(t.join, 60)
        self.addCleanup(lambda: self.assertEqual(errors, []))

    # ---- helpers -------------------------------------------------------------------------------------------------------------------
    def settle(self, rec):
        """evidence immutability: store bytes, recorded hash, and every run's before/after hash agree"""
        self.assertEqual(self.sha(rec), rec.sha256)
        for r in self.svc.repo.runs_for_evidence(rec.id):
            self.assertEqual((r.evidence_sha256_before, r.evidence_sha256_after), (rec.sha256, rec.sha256))

    def finish(self, *wids):
        for w in wids:
            if self.procs[w].poll() is None:
                self.assertEqual(self.stop_worker(w), 0, self.worker_log(w)[-800:])

    def times(self, job_id):
        ev = self.events(job_id)
        return next(e["at"] for e in ev if e["state"] == "running"), next((e["at"] for e in reversed(ev) if e["state"] in ("succeeded", "failed", "cancelled")), None)


class CoreScenarios:
    """Scenarios run in BOTH seccomp modes."""

    # ---- 1. several real processes share one queue -----------------------------------------------------------------------------------
    def test_three_worker_processes_run_nine_jobs_each_exactly_once(self):
        names = [f"n{i}" for i in range(9)]
        recs = [self.image(n) for n in names]
        wids = ["w1", "w2", "w3"]
        for w in wids:
            self.start_worker(w)                                   # the real CLI entry point
        views = [self.submit(r) for r in recs]
        done = [self.wait_state(v.job.id, ("succeeded", "failed")) for v in views]
        self.finish(*wids)
        by_worker: dict = {}
        for n, rec, v, j in zip(names, recs, views, done):
            self.assertEqual(j.state, "succeeded", j.detail)
            self.assertEqual([e["state"] for e in self.events(v.job.id)], ["queued", "running", "succeeded"], "one claim, no requeue")
            runs = self.svc.repo.runs_for_evidence(rec.id)
            self.assertEqual([r.id for r in runs], [j.run_id])
            paths = {o["path"] for k, o in self.obs(j.run_id).items() if k.startswith("fls:entry:")}
            self.assertIn(f"/u/{n}-only.txt", paths)
            self.assertEqual({p for p in paths if p.startswith("/u/")} - {f"/u/{n}-only.txt", "/u"}, set(), "another job's file leaked in")
            prov = self.svc.repo.get_provenance(j.run_id)
            self.assertEqual((prov.job_id, prov.backend, prov.attempt), (v.job.id, "runc", 1))
            self.assertIn(prov.worker, wids)
            by_worker.setdefault(prov.worker, []).append(self.times(v.job.id))
            self.settle(rec)
        for w, spans in by_worker.items():                         # a worker process runs ONE job at a time
            spans.sort()
            for (s1, e1), (s2, e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2, f"{w} ran two jobs at the same time")
        self.assertEqual(len({r.id for rec in recs for r in self.svc.repo.runs_for_evidence(rec.id)}), 9)
        self.assertEqual(len({self.raws(j.run_id)["stdout"].relpath for j in done}), 9)
        self.assert_nothing_left()
        self.assertEqual(self.orphan_raw_runs(), [])

    # ---- 2. two processes really overlap; each enforces its own timeout -------------------------------------------------------------------------
    def test_two_processes_hold_two_real_containers_at_once_and_each_enforces_its_timeout(self):
        marker = f"mp-{uuid.uuid4().hex}"
        recs = [self.image("ov-a"), self.image("ov-b")]
        for w in ("w1", "w2"):
            self.start_worker(w, fault=f"hang_second:{marker}:8")
        self.wait_for(lambda: all("starting" in self.worker_log(w) for w in ("w1", "w2")), "both processes to be up")
        views = [self.submit(r) for r in recs]
        self.wait_for(lambda: len(self.marker_pids(marker)) >= 2, "two hung tool processes (two containers) alive at the same time")
        done = [self.wait_state(v.job.id, ("succeeded", "failed")) for v in views]
        self.finish("w1", "w2")
        workers = set()
        for rec, v, j in zip(recs, views, done):
            self.assertEqual(j.state, "succeeded", j.detail)
            o = self.obs(j.run_id)
            self.assertEqual(o["fls:crosscheck"]["status"], "not_available")
            self.assertEqual(o["fls:quality"]["listing_quality"], "uncertain")
            self.assertEqual(self.raws(j.run_id)["stdout_crosscheck"].size_bytes, len(f"PARTIAL-{marker}\n"))
            start, end = self.times(v.job.id)
            from datetime import datetime
            took = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
            self.assertGreaterEqual(took, 8, "the timeout is the configured one")
            self.assertLess(took, 60, "and it was enforced")
            workers.add(self.svc.repo.get_provenance(j.run_id).worker)
            self.settle(rec)
        self.assertEqual(workers, {"w1", "w2"}, "each process held exactly one of the two jobs")
        self.assert_nothing_left(marker)

    # ---- 4. SIGKILL with a live container -------------------------------------------------------------------------------------------------
    def test_sigkill_of_a_worker_with_a_live_container_is_recovered_and_nothing_is_left_behind(self):
        marker = f"mp-{uuid.uuid4().hex}"
        rec = self.image("kill")
        v = self.submit(rec)
        w1 = self.start_worker("w1", fault=f"hang_second:{marker}:300")
        self.wait_for(lambda: self.marker_pids(marker) and self.containers(), "the hung tool in a live container")
        self.assertEqual(self.job(v.job.id).worker, "w1")
        w1.send_signal(signal.SIGKILL)
        w1.wait(timeout=20)
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "succeeded", j.detail)
        self.assertEqual([(e["state"], e["worker"]) for e in self.events(v.job.id)][:2], [("queued", None), ("running", "w1")])
        self.assertEqual([e["state"] for e in self.events(v.job.id)], ["queued", "running", "queued", "running", "succeeded"])
        self.assertEqual(self.events(v.job.id)[2]["detail"]["reason"], "lease_expired")
        prov = self.svc.repo.get_provenance(j.run_id)
        self.assertEqual((prov.worker, prov.attempt), ("w2", 2))
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1, "the killed attempt recorded no run")
        self.assertEqual(self.obs(j.run_id)["fls:crosscheck"]["status"], "confirmed")
        self.settle(rec)
        self.assert_nothing_left(marker)                      # the dead worker's container, bundle and workspace were reclaimed
        self.assertEqual(self.orphan_raw_runs(), [])

    # ---- 8. graceful stop of a real process ---------------------------------------------------------------------------------------------------
    def test_sigterm_releases_the_job_stops_the_container_and_another_process_finishes_it(self):
        marker = f"mp-{uuid.uuid4().hex}"
        rec = self.image("term")
        v = self.submit(rec)
        w1 = self.start_worker("w1", fault=f"hang_second:{marker}:300")
        self.wait_for(lambda: self.marker_pids(marker), "the hung tool")
        t0 = time.monotonic()
        w1.send_signal(signal.SIGTERM)
        self.assertEqual(w1.wait(timeout=45), 0, self.worker_log("w1")[-800:])
        self.assertLess(time.monotonic() - t0, 30)
        j = self.job(v.job.id)
        self.assertEqual((j.state, j.attempt), ("queued", 1))
        self.assertEqual(self.events(v.job.id)[-1]["detail"]["reason"], "worker_shutdown")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assert_nothing_left(marker)
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"))
        self.finish("w2")
        self.assertEqual((j.state, self.svc.repo.get_provenance(j.run_id).attempt), ("succeeded", 2))
        self.settle(rec)
        self.assert_nothing_left()


class ExtraScenarios:
    """The remaining scenarios (denylist mode only; the seccomp mode does not touch queue or lease logic)."""

    # ---- 3. dedup across processes ---------------------------------------------------------------------------------------------------------
    def test_identical_submissions_from_separate_client_processes_resolve_to_one_job_and_run_once(self):
        rec = self.image("dup")
        b_case = self.svc.create_case(self.bob, "bob case")
        b_rec = self.image("dup", who=self.bob, case=b_case)          # the same bytes in ANOTHER case
        out = self.submitters([(rec.id, None)] * 5)
        ids = {o["job_id"] for o in out}
        self.assertEqual(len(ids), 1, out)
        self.assertEqual(len(self.svc.repo.jobs_for_evidence(rec.id)), 1)
        bob_out = self.submitters([(b_rec.id, None)], user="bob")
        self.assertNotEqual(bob_out[0]["job_id"], next(iter(ids)))        # another case never shares a job
        self.assertEqual(self.submitters([(rec.id, None)], user="bob")[0].get("error"), "AuthorizationError", "bob cannot submit for alice's evidence")
        for w in ("w1", "w2"):
            self.start_worker(w)
        ja = self.wait_state(next(iter(ids)), ("succeeded", "failed"))
        jb = self.wait_state(bob_out[0]["job_id"], ("succeeded", "failed"))
        self.finish("w1", "w2")
        self.assertEqual((ja.state, jb.state), ("succeeded", "succeeded"))
        self.assertEqual([len(self.svc.repo.runs_for_evidence(r.id)) for r in (rec, b_rec)], [1, 1])
        self.assertEqual({r.case_id for r in self.svc.repo.runs_for_evidence(b_rec.id)}, {b_case.id})
        self.assertEqual([e["state"] for e in self.events(ja.job.id)], ["queued", "running", "succeeded"])
        self.settle(rec)
        self.assertEqual(self.sha(b_rec), b_rec.sha256)
        self.assert_nothing_left()

    # ---- 5. crash points around the state transitions -------------------------------------------------------------------------------------------
    def _crash_then_recover(self, mode):
        rec = self.image(mode.replace("_", "-"))
        v = self.submit(rec)
        w1 = self.start_worker("w1", fault=f"{mode}:x:1")
        w1.wait(timeout=90)
        self.assertEqual(w1.returncode, -signal.SIGKILL)
        return rec, v

    def test_crash_right_after_claiming_the_job_is_recovered_after_the_lease(self):
        rec, v = self._crash_then_recover("die_after_claim")
        self.assertEqual(self.job(v.job.id).state, "running")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual((j.state, self.svc.repo.get_provenance(j.run_id).attempt), ("succeeded", 2))
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
        self.settle(rec)
        self.assert_nothing_left()

    def test_crash_after_the_raw_files_were_written_but_before_the_result_transaction_leaves_no_run(self):
        rec, v = self._crash_then_recover("die_before_commit")
        self.assertEqual(self.job(v.job.id).state, "running")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [], "nothing was recorded by the dead attempt")
        orphans = self.orphan_raw_runs()
        self.assertEqual(len(orphans), 1, "the dead attempt's raw files exist but no database row refers to them")
        dead_run = orphans[0]
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual((j.state, self.svc.repo.get_provenance(j.run_id).attempt), ("succeeded", 2))
        runs = self.svc.repo.runs_for_evidence(rec.id)
        self.assertEqual([r.id for r in runs], [j.run_id])
        self.assertNotIn(runs[0].id, orphans, "the retry made a NEW run; the dead attempt's files are never attached to it")
        # Phase 17 (was: "left in place until the age-gated sweep"): the worker's pre-claim reconciliation sees the dead owner and moves the run
        # directory into the retained quarantine; it is kept, never deleted, and never attached to the retry's run
        self.assertEqual(self.orphan_raw_runs(), [".quarantine"])
        kept = list((self.raw_dir / ".quarantine").glob(f"{dead_run}.*"))
        self.assertEqual(len(kept), 1)
        self.assertTrue(any(p.suffix == ".bin" for p in kept[0].iterdir()))
        for r in self.raws(j.run_id).values():
            self.assertTrue((self.raw_dir / r.relpath).is_file())
        self.settle(rec)
        self.assert_nothing_left()

    def test_crash_right_after_the_result_committed_leaves_the_job_succeeded_and_never_reruns_it(self):
        rec, v = self._crash_then_recover("die_after_commit")
        j = self.job(v.job.id)
        self.assertEqual(j.state, "succeeded")
        run_id = j.run_id
        self.start_worker("w2")                                   # runs lease expiry on every claim cycle
        time.sleep(m.LEASE_S + 6)                                 # NEGATIVE check: long enough for any (wrong) requeue to have happened
        self.finish("w2")
        self.assertEqual([e["state"] for e in self.events(v.job.id)], ["queued", "running", "succeeded"])
        self.assertEqual([r.id for r in self.svc.repo.runs_for_evidence(rec.id)], [run_id])
        self.settle(rec)
        self.assert_nothing_left()

    # ---- 6. a stale worker that wakes up after losing its lease -------------------------------------------------------------------------------------
    def test_a_resumed_stale_worker_cannot_commit_after_another_process_took_over(self):
        rec = self.image("stale")
        v = self.submit(rec)
        w1 = self.start_worker("w1", fault="pause_before_commit:x:1")
        self.wait_for(lambda: self.proc_state(w1.pid) == "T", "w1 stopped right before its result transaction")
        self.assertEqual(self.job(v.job.id).worker, "w1")
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.assertEqual((j.state, self.svc.repo.get_provenance(j.run_id).worker), ("succeeded", "w2"))
        good_run = j.run_id
        w1.send_signal(signal.SIGCONT)                            # the stale worker resumes and now tries to commit attempt 1
        self.wait_for(lambda: "lease lost before the result could be recorded" in self.worker_log("w1"), "w1 to be refused")
        self.finish("w1", "w2")
        self.assertEqual([r.id for r in self.svc.repo.runs_for_evidence(rec.id)], [good_run])
        self.assertEqual(self.job(v.job.id).state, "succeeded")
        self.assertEqual(self.svc.repo.get_provenance(good_run).attempt, 2)
        self.assertEqual(self.orphan_raw_runs(), [], "the refused attempt discarded its raw files")
        self.settle(rec)
        self.assert_nothing_left()

    def test_a_resumed_stale_worker_with_the_SAME_worker_id_cannot_commit_over_the_new_attempt(self):
        marker = f"mp-{uuid.uuid4().hex}"
        rec = self.image("same-id")
        v = self.submit(rec)
        w1 = self.start_worker("wsame-1", fault="pause_before_commit:x:1", ARGUS_WORKER_ID="wsame")
        self.wait_for(lambda: self.proc_state(w1.pid) == "T", "the first process stopped before its commit")
        w2 = self.start_worker("wsame-2", fault=f"hang_second:{marker}:300", ARGUS_WORKER_ID="wsame")
        self.wait_for(lambda: self.marker_pids(marker) and self.job(v.job.id).attempt == 2, "attempt 2 running under the SAME worker id")
        w1.send_signal(signal.SIGCONT)
        self.wait_for(lambda: "lease lost before the result could be recorded" in self.worker_log("wsame-1") or self.job(v.job.id).state != "running",
                      "the resumed attempt-1 process to be refused (or, if it is not, to commit)")
        j = self.job(v.job.id)
        self.assertEqual(j.state, "running", f"a stale attempt committed over the running attempt 2: {self.events(v.job.id)}")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.finish("wsame-1", "wsame-2")
        self.assertEqual(self.orphan_raw_runs(), [])
        self.assert_nothing_left(marker)

    # ---- 7. cancellation across processes ---------------------------------------------------------------------------------------------------------
    def test_cancel_requested_through_the_api_stops_the_container_in_another_process(self):
        marker = f"mp-{uuid.uuid4().hex}"
        rec = self.image("cancel")
        v = self.submit(rec)
        self.start_worker("w1", fault=f"hang_second:{marker}:300")
        self.wait_for(lambda: self.marker_pids(marker), "the hung tool")
        self.svc.cancel_job(self.alice, v.job.id)
        j = self.wait_state(v.job.id, "cancelled", 60)
        self.wait_for(lambda: not self.marker_pids(marker), "the container to be stopped")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertEqual(self.procs["w1"].poll(), None, "the worker process survives a cancellation")
        self.finish("w1")
        self.settle(rec)
        self.assert_nothing_left(marker)

    # ---- 10. the database becomes temporarily unavailable ------------------------------------------------------------------------------------------------
    def test_a_temporary_database_outage_does_not_duplicate_or_lose_the_job(self):
        marker = f"mp-{uuid.uuid4().hex}"
        rec = self.image("outage")
        v = self.submit(rec)
        self.start_worker("w1", fault=f"hang_second:{marker}:10")
        self.wait_for(lambda: self.marker_pids(marker), "the job to be running")
        self.disturb_database(6)
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w1")
        self.assertEqual(j.state, "succeeded", (j.detail, self.worker_log("w1")[-1500:]))
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
        self.assertEqual([e["state"] for e in self.events(v.job.id)].count("succeeded"), 1)
        self.settle(rec)
        self.assert_nothing_left(marker)


class LoopScenarios:
    # ---- 9. a crash loop is bounded ---------------------------------------------------------------------------------------------------------------------
    def test_workers_that_keep_dying_cannot_cause_unbounded_execution(self):
        rec = self.image("loop")
        v = self.submit(rec)
        for i in (1, 2):
            p = self.start_worker(f"dies-{i}", fault="die_after_claim:x:1")
            self.wait_for(lambda: p.poll() is not None, f"dies-{i} to die", 90)
            self.assertEqual(self.job(v.job.id).attempt, i)
        self.start_worker("w3")
        j = self.wait_state(v.job.id, ("failed", "succeeded"), 120)
        self.finish("w3")
        self.assertEqual(j.state, "failed", "attempts are exhausted after the second dead claim")
        self.assertEqual(self.events(v.job.id)[-1]["detail"]["reason"], "lease_expired_max_attempts")
        self.assertEqual([e["attempt"] for e in self.events(v.job.id) if e["state"] == "running"], [1, 2], "never more claims than max_attempts")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.settle(rec)
        self.assert_nothing_left()


class MultiProcessDenylist(CoreScenarios, ExtraScenarios, Helpers, m.MpCase):
    seccomp_mode = "denylist"


class MultiProcessAllowlist(CoreScenarios, Helpers, m.MpCase):
    seccomp_mode = "allowlist"


class MultiProcessCrashLoop(LoopScenarios, Helpers, m.MpCase):
    max_attempts = 2                  # the job may be claimed twice; a third claim would be a defect


if __name__ == "__main__":
    unittest.main()
