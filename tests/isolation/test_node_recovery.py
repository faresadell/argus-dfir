"""Phase 17: INDEPENDENT NODE RECOVERY with real OS processes. Everything Phase 16 could only do through a second JOB worker is done here by the
node reconciler (`python -m argus_worker reconcile`), with NO job-processing worker alive: a real worker process is SIGKILLed while its real runc
container runs a real Sleuth Kit pass, then the reconciler (a separate OS process, one-shot or the --loop supervisor) reclaims the container, the
sandbox bundle, the job workspace and the abandoned raw output. PostgreSQL 16 with split roles: test_node_recovery_pg.py (same scenarios).

REAL: worker/reconciler processes, runc containers, fls, the repository, the raw store, the audit chain, SIGKILL/SIGTERM/SIGSTOP sent by the test.
TEST-ONLY FAULT INJECTION (tests/isolation/mp_worker_main.py, mp_reconciler_main.py): a hung tool; a worker that SIGKILLs itself at one exact point
(after claim, before/after the result commit, in the middle of bundle or workspace cleanup); a reconciler that SIGKILLs itself at a named point of a sweep.
SIMULATED (labelled): a REBOOT is simulated by rewriting the boot id inside ownership records (no VM is rebooted); a different host / PID namespace
is simulated the same way (records are rewritten, no second machine or namespace exists); the database outage is real for PostgreSQL (role LOGIN
withdrawn) and a held write lock for SQLite.
Not covered (see docs/spec/PHASE17_REVIEW.md): power loss, OOM/cgroup kills, several hosts, rootless runc, a real reboot."""
import json
import os
import signal
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_mp as m  # noqa: E402
import test_multiprocess_reliability as mp  # noqa: E402

from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.sandbox import owner  # noqa: E402


class NodeScenarios:
    # ---- helpers ------------------------------------------------------------------------------------------------------------------------
    def hung_worker_killed(self, marker, wid="w1", rec=None):
        """A worker holds a live container (hung tool) and is SIGKILLed. Returns the job view. No other worker exists afterwards."""
        rec = rec or self.image("node")
        v = self.submit(rec)
        w = self.start_worker(wid, fault=f"hang_second:{marker}:300")
        self.wait_for(lambda: self.marker_pids(marker) and self.containers() and self.bundles() and self.workspaces(), "a live container with its bundle and workspace")
        w.send_signal(signal.SIGKILL)
        w.wait(timeout=20)
        self.assertTrue(self.containers() and self.bundles() and self.workspaces(), "the SIGKILL left everything behind (that is the premise)")
        return v

    def journal(self):
        p = self.state_dir / "reconcile-journal.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

    def node_audit(self):
        return [e.payload for e in self.svc.repo.audit_chain() if str(e.payload.get("action", "")).startswith("node_")]

    def summary(self, cp):
        self.assertEqual(cp.returncode, 0, cp.stderr[-1500:])
        return json.loads(cp.stdout)

    def chains_ok(self, *recs):
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        for r in recs:
            self.assertTrue(self.svc.verify_custody_chain(self.alice, r.id).ok)

    def make_record(self, d: Path, **over):
        d.mkdir(parents=True)
        rec = {**owner.current(), **over}
        (d / "owner").write_text(json.dumps(rec))
        (d / "payload").write_bytes(b"x")
        return d

    # ---- A1. SIGKILL, live container, NO other worker ---------------------------------------------------------------------------------------
    def test_sigkill_with_a_live_container_and_no_other_worker_is_reclaimed_by_the_reconciler_alone(self):
        marker = f"nr-{uuid.uuid4().hex}"
        rec = self.image("alone")
        v = self.hung_worker_killed(marker, rec=rec)
        before = self.events(v.job.id)
        s = self.summary(self.reconciler("--once"))
        self.assert_nothing_left(marker)                       # container, bundle, workspace and the tool process are gone
        self.assertGreaterEqual(s["reclaimed"], 2)               # the bundle (with its container) and the workspace
        self.assertEqual(s["errors"], 0)
        j = self.job(v.job.id)
        self.assertEqual((j.state, j.attempt), ("running", 1), "the reconciler never changes job state: the lease decides")
        self.assertEqual(self.events(v.job.id), before)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        # the job is still recovered by the normal path (lease expiry), with fencing intact
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "succeeded", j.detail)
        self.assertEqual(self.svc.repo.get_provenance(j.run_id).attempt, 2)
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
        self.settle(rec)
        self.assert_nothing_left()
        # custody: the reconciler's actions reached the audit chain, which still verifies
        self.assertTrue(any(e["action"] == "node_reclaimed" for e in self.node_audit()))
        self.chains_ok(rec)

    # ---- A2. the supervisor (--loop), duplicate prevention, health, graceful stop ----------------------------------------------------------------
    def test_supervisor_loop_reclaims_without_workers_refuses_a_duplicate_reports_health_and_stops_gracefully(self):
        marker = f"nr-{uuid.uuid4().hex}"
        self.assertEqual(self.reconciler("--status").returncode, 2, "no supervisor has ever run on this node")
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        self.wait_for(lambda: (self.state_dir / "reconciler-status.json").exists(), "the supervisor's first status")
        dup = self.reconciler("--loop", wid="dup", timeout=30)
        self.assertEqual(dup.returncode, 75, dup.stderr[-500:])
        self.assertIsNone(sup.poll(), "the first supervisor is unaffected by the refused duplicate")
        v = self.hung_worker_killed(marker)
        self.wait_for(lambda: not self.containers() and not self.bundles() and not self.workspaces() and not self.marker_pids(marker),
                      "the supervisor to reclaim the dead worker's resources", 60)
        st = self.reconciler("--status")
        self.assertEqual(st.returncode, 0, st.stdout)
        doc = json.loads(st.stdout)
        self.assertTrue(doc["healthy"])
        self.assertEqual(doc["pid"], sup.pid)
        self.assertEqual(self.job(v.job.id).state, "running", "job state untouched")
        sup.send_signal(signal.SIGTERM)
        self.assertEqual(sup.wait(timeout=30), 0, self.worker_log("sup")[-800:])
        self.assertEqual(self.reconciler("--status").returncode, 1, "a status written by a process that is gone is not 'healthy'")
        again = self.start_reconciler("sup2", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")    # the lock died with the process: a new one starts
        self.wait_for(lambda: self.reconciler("--status").returncode == 0, "the restarted supervisor to report healthy")
        again.send_signal(signal.SIGTERM)
        self.assertEqual(again.wait(timeout=30), 0)

    # ---- A3. a SIGKILLed supervisor leaves a lock that does not block the next one ----------------------------------------------------------------
    def test_a_sigkilled_supervisor_never_blocks_its_replacement(self):
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        self.wait_for(lambda: (self.state_dir / "reconciler-status.json").exists(), "status")
        sup.send_signal(signal.SIGKILL)
        sup.wait(timeout=20)
        self.assertEqual(self.reconciler("--status").returncode, 1)
        new = self.start_reconciler("sup2", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        self.wait_for(lambda: self.reconciler("--status").returncode == 0, "the replacement to be healthy")
        self.assertEqual(json.loads(self.reconciler("--status").stdout)["pid"], new.pid)
        new.send_signal(signal.SIGTERM)
        new.wait(timeout=30)

    # ---- B. termination at every point of the lifecycle -------------------------------------------------------------------------------------------
    def test_worker_killed_right_after_claim_leaves_nothing_the_reconciler_cannot_handle_and_the_job_is_retried(self):
        rec = self.image("claim")
        v = self.submit(rec)
        w = self.start_worker("w1", fault="die_after_claim:x:1")
        w.wait(timeout=60)
        self.assertEqual(w.returncode, -signal.SIGKILL)
        s = self.summary(self.reconciler("--once"))
        self.assertEqual(s["errors"], 0)
        self.assert_nothing_left()
        self.assertEqual(self.job(v.job.id).state, "running")
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual((j.state, self.svc.repo.get_provenance(j.run_id).attempt), ("succeeded", 2))
        self.settle(rec)
        self.assert_nothing_left()

    def test_worker_killed_before_the_result_commit_leaves_raw_output_that_is_quarantined_not_deleted(self):
        rec = self.image("precommit")
        v = self.submit(rec)
        w = self.start_worker("w1", fault="die_before_commit:x:1")
        w.wait(timeout=90)
        self.assertEqual(w.returncode, -signal.SIGKILL)
        orphans = self.orphan_raw_runs()
        self.assertTrue([o for o in orphans if not o.startswith(".")], "the premise: raw output written, no database row")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        s = self.summary(self.reconciler("--once"))
        self.assertGreaterEqual(s["reclaimed"], 1)
        self.assertEqual([o for o in self.orphan_raw_runs() if not o.startswith(".")], [], "no abandoned run directory is left in the live raw store")
        q = [d for d in (self.raw_dir / ".quarantine").iterdir()]
        self.assertEqual(len(q), 1, "kept, not deleted")
        manifest = json.loads((q[0] / "QUARANTINE.json").read_text())
        self.assertEqual(manifest["reason"], "dead_owner_no_database_row")
        self.assertTrue(any(p.name.endswith(".bin") for p in q[0].iterdir()), "the tool output itself is retained")
        self.assert_nothing_left()
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "succeeded", j.detail)
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1, "exactly one run: the retry's")
        self.assertNotEqual(j.run_id, manifest["run_id"])
        self.settle(rec)
        self.chains_ok(rec)

    def test_worker_killed_right_after_the_commit_leaves_a_valid_result_the_reconciler_does_not_touch(self):
        rec = self.image("postcommit")
        v = self.submit(rec)
        w = self.start_worker("w1", fault="die_after_commit:x:1")
        w.wait(timeout=90)
        self.assertEqual(w.returncode, -signal.SIGKILL)
        j = self.job(v.job.id)
        self.assertEqual(j.state, "succeeded")
        raws_before = {k: (r.relpath, r.sha256) for k, r in self.raws(j.run_id).items()}
        self.assertTrue(raws_before)
        s = self.summary(self.reconciler("--once"))
        self.assertEqual(s["errors"], 0)
        self.assertEqual({k: (r.relpath, r.sha256) for k, r in self.raws(j.run_id).items()}, raws_before, "referenced raw output untouched")
        self.assertTrue((self.raw_dir / j.run_id).is_dir(), "and still in the live store, not quarantined")
        self.assertFalse((self.raw_dir / ".quarantine").exists())
        self.assert_nothing_left()
        self.assertEqual(self.job(v.job.id).state, "succeeded")
        self.settle(rec)
        self.chains_ok(rec)

    def test_worker_killed_while_deleting_the_container_state_is_finished_by_the_reconciler(self):
        rec = self.image("cleanup")
        v = self.submit(rec)
        w = self.start_worker("w1", fault="die_in_cleanup:x:1")
        w.wait(timeout=90)
        self.assertEqual(w.returncode, -signal.SIGKILL)
        self.assertTrue(self.bundles(), "the premise: the bundle directory was left behind")
        self.summary(self.reconciler("--once"))
        self.assert_nothing_left()
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "succeeded", j.detail)
        self.settle(rec)
        self.assert_nothing_left()

    def test_worker_killed_in_the_middle_of_workspace_cleanup_leaves_a_partial_directory_that_is_resumed(self):
        rec = self.image("wscleanup")
        v = self.submit(rec)
        w = self.start_worker("w1", fault="die_in_workspace_cleanup:x:1")
        w.wait(timeout=90)
        self.assertEqual(w.returncode, -signal.SIGKILL)
        left = self.workspaces()
        self.assertEqual(len(left), 1)
        ws = self.work_dir / left[0]
        self.assertTrue((ws / "owner").exists(), "the record is removed last, so the half-removed workspace still names its dead owner")
        self.assertFalse((ws / "input").exists())
        self.summary(self.reconciler("--once"))
        self.assert_nothing_left()
        j = self.job(v.job.id)
        self.assertIn(j.state, ("succeeded", "queued", "running"))
        if j.state == "succeeded":
            self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
        self.settle(rec)

    # ---- C. the reconciler itself crashes mid-sweep -------------------------------------------------------------------------------------------------
    def test_reconciler_killed_mid_sweep_is_finished_idempotently_by_the_next_one(self):
        for point in ("after_kill", "before_remove"):
            with self.subTest(point=point):
                marker = f"nr-{uuid.uuid4().hex}"
                v = self.hung_worker_killed(marker, wid=f"w-{point}", rec=self.image(f"mid-{point}"))
                cp = self.reconciler("--once", fault=point, wid=f"rc-{point}")
                self.assertEqual(cp.returncode, -signal.SIGKILL, cp.stderr[-800:])
                self.assertTrue(self.bundles() or self.workspaces(), "the crash left work for the next reconciler")
                s = self.summary(self.reconciler("--once", wid=f"rc2-{point}"))
                self.assertEqual(s["errors"], 0)
                self.assert_nothing_left(marker)
                again = self.summary(self.reconciler("--once", wid=f"rc3-{point}"))
                self.assertEqual((again["reclaimed"], again["errors"]), (0, 0), "a repeated sweep finds nothing to do")
                self.assertEqual(self.job(v.job.id).state, "running")
                # make the job finish so the next sub-test starts clean
                self.svc.cancel_job(self.alice, v.job.id)

    def test_repeated_sweeps_and_a_torn_journal_line_do_not_duplicate_or_lose_audit_entries(self):
        marker = f"nr-{uuid.uuid4().hex}"
        self.hung_worker_killed(marker)
        self.summary(self.reconciler("--once"))
        n1 = len(self.node_audit())
        self.assertGreaterEqual(n1, 2)
        with open(self.state_dir / "reconcile-journal.jsonl", "ab") as f:
            f.write(b'{"torn": ')                                  # what a crash in the middle of an append leaves
        for i in range(3):
            self.summary(self.reconciler("--once", wid=f"again{i}"))
        self.assertEqual(len(self.node_audit()), n1, "replay is idempotent: nothing is appended twice")
        ids = [e.get("object_id") for e in self.node_audit()]
        self.assertTrue(all(i == os.uname().nodename for i in ids))
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)

    # ---- D. reboot (SIMULATED), PID reuse, stale / missing / corrupt / foreign records ---------------------------------------------------------------
    def test_simulated_reboot_pid_reuse_and_ambiguous_records(self):
        """SIMULATED: no machine is rebooted; ownership records are written the way a previous boot / another host / another PID namespace would leave them."""
        me = owner.current()
        w = self.work_dir
        w.mkdir(parents=True, exist_ok=True)
        cases = {
            "job-reboot": (dict(boot="00000000-0000-4000-8000-000000000000"), True),                       # previous boot; the pid is now LIVE (the test)
            "job-pidreuse": (dict(start=str(int(me["start"]) + 12345)), True),                             # same pid, other start time
            "job-gone": (dict(pid=2 ** 22 - 3, start="1"), True),                                          # no such process
            "job-alive": ({}, False),                                                                      # a live owner (the test process)
            "job-otherhost": (dict(host="another-host.invalid"), False),
            "job-otherns": (dict(pidns="pid:[4026539999]"), False),
        }
        for name, (over, _) in cases.items():
            self.make_record(w / name, **over)
        bad = w / "job-corrupt"
        bad.mkdir()
        (bad / "owner").write_text("{not json")
        (bad / "payload").write_bytes(b"x")
        none = w / "job-norecord"
        none.mkdir()
        (none / "payload").write_bytes(b"x")
        link_target = self.tmp / "precious"
        link_target.mkdir()
        (link_target / "keep").write_bytes(b"keep")
        dead_with_link = self.make_record(w / "job-withlink", pid=2 ** 22 - 5, start="1")
        (dead_with_link / "escape").symlink_to(link_target)
        s = self.summary(self.reconciler("--once"))
        for name, (_, reclaimed) in cases.items():
            self.assertEqual(not (w / name).exists(), reclaimed, name)
        for name in ("job-corrupt", "job-norecord"):
            self.assertTrue((w / name / "payload").exists(), f"{name}: no usable record means ambiguous, so untouched")
        self.assertFalse(dead_with_link.exists())
        self.assertEqual((link_target / "keep").read_bytes(), b"keep", "removal never follows a symlink out of the directory")
        self.assertEqual(s["errors"], 0)
        self.assertEqual(s["left_alone"], 4)            # other host, other PID namespace, corrupt and missing records (the live one is not an item)
        again = self.summary(self.reconciler("--once", wid="rc2"))
        self.assertEqual((again["reclaimed"], again["errors"]), (0, 0), "nothing more to reclaim; the ambiguous ones are still left alone")
        self.assertTrue(all((w / n / "payload").exists() for n in ("job-alive", "job-otherhost", "job-otherns", "job-corrupt", "job-norecord")))

    def test_forged_record_cannot_make_the_reconciler_kill_someone_elses_container(self):
        """A dead-owner record whose cid names a container that is NOT this directory's bundle must never lead to a kill."""
        marker = f"nr-{uuid.uuid4().hex}"
        rec = self.image("forge")
        self.submit(rec)
        live = self.start_worker("wl", fault=f"hang_second:{marker}:300")
        self.wait_for(lambda: self.marker_pids(marker) and self.containers() and self.bundles(), "a live container owned by a LIVE worker")
        cid = self.containers()[0]
        forged = self.make_record(self.state_dir / "job-forged", pid=2 ** 22 - 7, start="1", cid=cid)
        self.summary(self.reconciler("--once"))
        self.assertIn(cid, self.containers(), "the live worker's container survived")
        self.assertTrue(self.marker_pids(marker))
        self.assertEqual([e["action"] for e in self.journal() if e["name"] == "job-forged"], ["left_alone_bundle_mismatch"])
        self.assertTrue(forged.exists())
        self.assertIsNone(live.poll())

    # ---- E. concurrency with live workers -----------------------------------------------------------------------------------------------------------
    def test_a_running_supervisor_never_touches_live_workers_and_nine_jobs_complete_exactly_once(self):
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        names = [f"cc{i}" for i in range(9)]
        recs = [self.image(n) for n in names]
        wids = ["w1", "w2", "w3"]
        for w in wids:
            self.start_worker(w)
        views = [self.submit(r) for r in recs]
        done = [self.wait_state(v.job.id, ("succeeded", "failed")) for v in views]
        self.finish(*wids)
        for rec, v, j in zip(recs, views, done):
            self.assertEqual(j.state, "succeeded", j.detail)
            self.assertEqual([e["state"] for e in self.events(v.job.id)], ["queued", "running", "succeeded"], "never requeued: nothing live was reclaimed")
            self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
            self.settle(rec)
        sup.send_signal(signal.SIGTERM)
        self.assertEqual(sup.wait(timeout=30), 0)
        self.assertEqual([e for e in self.journal() if e.get("action") in ("reclaimed", "quarantined")], [], "nothing was alive-but-reclaimed")
        self.assert_nothing_left()
        self.assertEqual(self.orphan_raw_runs(), [])
        self.chains_ok(*recs)

    def test_supervisor_and_a_worker_that_is_killed_mid_job_the_job_is_retried_and_fenced(self):
        marker = f"nr-{uuid.uuid4().hex}"
        rec = self.image("fence")
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        v = self.hung_worker_killed(marker, rec=rec)
        self.wait_for(lambda: not self.containers() and not self.bundles() and not self.workspaces(), "supervisor reclaim", 60)
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "succeeded", j.detail)
        self.assertEqual([e["state"] for e in self.events(v.job.id)], ["queued", "running", "queued", "running", "succeeded"])
        self.assertEqual(self.svc.repo.get_provenance(j.run_id).attempt, 2)
        sup.send_signal(signal.SIGTERM)
        sup.wait(timeout=30)
        self.settle(rec)
        self.assert_nothing_left()

    def test_cancellation_of_a_job_whose_worker_died_races_with_reconciliation(self):
        marker = f"nr-{uuid.uuid4().hex}"
        rec = self.image("cancel")
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        v = self.hung_worker_killed(marker, rec=rec)
        try:
            self.svc.cancel_job(self.alice, v.job.id)
        except Exception:                                      # noqa: BLE001 - either outcome of the race is legitimate; the invariants below are what matter
            pass
        self.wait_for(lambda: not self.containers() and not self.bundles() and not self.workspaces(), "supervisor reclaim", 60)
        self.start_worker("w2")
        j = self.wait_state(v.job.id, ("cancelled", "succeeded", "failed"), 120)
        self.finish("w2")
        self.assertEqual(j.state, "cancelled", j.detail)
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [], "a cancelled job records no findings")
        sup.send_signal(signal.SIGTERM)
        sup.wait(timeout=30)
        self.assert_nothing_left()
        self.settle(rec)
        self.chains_ok(rec)

    # ---- F. database outage -----------------------------------------------------------------------------------------------------------------------------
    def test_database_outage_defers_raw_and_audit_but_never_stops_local_reclamation_and_recovers(self):
        marker = f"nr-{uuid.uuid4().hex}"
        sup = self.start_reconciler("sup", ARGUS_RECONCILE_INTERVAL_SECONDS="0.5")
        self.wait_for(lambda: (self.state_dir / "reconciler-status.json").exists(), "status")
        v = self.hung_worker_killed(marker)
        self.disturb_database(12)
        self.wait_for(lambda: not self.containers() and not self.bundles() and not self.workspaces() and not self.marker_pids(marker),
                      "local reclamation during the outage", 60)
        self.assertIsNone(sup.poll(), "the supervisor survived the outage")
        # after the outage the audit journal is replayed
        self.wait_for(lambda: self.node_audit(), "the journal to reach the audit chain after the outage", 90)
        doc = json.loads((self.state_dir / "reconciler-status.json").read_text())
        self.assertIsNone(doc.get("last_error") or None)
        sup.send_signal(signal.SIGTERM)
        sup.wait(timeout=30)
        self.assertEqual(self.job(v.job.id).state, "running")
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)

    # ---- G. retention + case isolation + evidence integrity -----------------------------------------------------------------------------------------------
    def test_quarantine_is_retained_until_its_retention_and_other_cases_and_live_owners_are_never_touched(self):
        w = self.raw_dir
        w.mkdir(parents=True, exist_ok=True)
        dead_run = str(uuid.uuid4())
        d = self.make_record(w / dead_run, pid=2 ** 22 - 9, start="1")
        (d / "stdout.bin").write_bytes(b"what the killed tool printed")
        live_run = str(uuid.uuid4())                                  # belongs to a LIVE owner (the test process): another case's running job
        live = self.make_record(w / live_run)
        other_case = self.svc.create_case(self.bob, "bob case")
        rec_b = self.image("bob-ev", who=self.bob, case=other_case)
        sha_before = self.sha(rec_b)
        self.summary(self.reconciler("--once"))
        qd = list((w / ".quarantine").iterdir())
        self.assertEqual(len(qd), 1)
        self.assertEqual((qd[0] / "stdout.bin").read_bytes(), b"what the killed tool printed")
        self.assertTrue(live.exists(), "a live owner's output is never moved")
        self.assertEqual(self.sha(rec_b), sha_before, "evidence untouched")
        self.summary(self.reconciler("--once", wid="again"))
        self.assertEqual(len(list((w / ".quarantine").iterdir())), 1, "still retained")
        man = qd[0] / "QUARANTINE.json"
        doc = json.loads(man.read_text())
        doc["moved_at"] = int(time.time()) - 15 * 86400                 # simulate 15 days passing (the manifest says when it was moved)
        man.write_text(json.dumps(doc))
        s = self.summary(self.reconciler("--once", wid="later"))
        self.assertEqual(s["purged"], 1)
        self.assertEqual(list((w / ".quarantine").iterdir()), [])
        self.assertTrue(live.exists())
        self.assertTrue(self.svc.verify_custody_chain(self.bob, rec_b.id).ok)
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)

    def test_without_the_database_local_resources_are_reclaimed_and_raw_decisions_wait(self):
        """The reconciler process starts while the database is unreachable (SIMULATED by a database URL that cannot connect)."""
        d = self.make_record(self.work_dir / "job-dead", pid=2 ** 22 - 11, start="1")
        run = str(uuid.uuid4())
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.make_record(self.raw_dir / run, pid=2 ** 22 - 13, start="1")
        blocker = self.tmp / "a-file-not-a-directory"
        blocker.write_text("x")
        cp = self.reconciler("--once", wid="nodb", ARGUS_DATA_DIR=str(blocker / "data"), ARGUS_DB_BACKEND="sqlite")
        self.assertEqual(cp.returncode, 0, cp.stderr[-800:])
        self.assertFalse(d.exists(), "the workspace was reclaimed without a database")
        self.assertTrue((self.raw_dir / run).exists(), "the raw decision waited for the database")
        s = self.summary(self.reconciler("--once", wid="withdb"))
        self.assertFalse((self.raw_dir / run).exists())
        self.assertEqual(len(list((self.raw_dir / ".quarantine").iterdir())), 1)
        self.assertEqual(s["errors"], 0)


class NodeRecovery(NodeScenarios, mp.Helpers, m.MpCase):
    seccomp_mode = "denylist"


class NodeRecoveryAllowlist(mp.Helpers, m.MpCase):
    """The core node-recovery scenarios under the allowlist seccomp profile."""
    seccomp_mode = "allowlist"
    test_sigkill_with_a_live_container_and_no_other_worker_is_reclaimed_by_the_reconciler_alone = NodeScenarios.test_sigkill_with_a_live_container_and_no_other_worker_is_reclaimed_by_the_reconciler_alone
    test_worker_killed_before_the_result_commit_leaves_raw_output_that_is_quarantined_not_deleted = NodeScenarios.test_worker_killed_before_the_result_commit_leaves_raw_output_that_is_quarantined_not_deleted
    test_reconciler_killed_mid_sweep_is_finished_idempotently_by_the_next_one = NodeScenarios.test_reconciler_killed_mid_sweep_is_finished_idempotently_by_the_next_one
    hung_worker_killed = NodeScenarios.hung_worker_killed
    journal = NodeScenarios.journal
    node_audit = NodeScenarios.node_audit
    summary = NodeScenarios.summary
    chains_ok = NodeScenarios.chains_ok
    make_record = NodeScenarios.make_record


if __name__ == "__main__":
    unittest.main()
