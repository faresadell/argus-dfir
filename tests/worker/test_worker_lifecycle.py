"""Worker and queue LIFECYCLE tests. These are logic tests: the sandbox is a scripted test double (FakeBackend), so
nothing here proves any isolation property (see tests/isolation for real container boundaries). They use a real
service, real SQLite repository, real sessions/users, real evidence files and the real ExifTool-shaped parser."""
import hashlib
import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import tamper_byte  # noqa: E402
from support_worker import (FakeBackend, WorkerCase, exif_json, upw, Clock)  # noqa: E402

from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.errors import (AuthorizationError, EvidenceIntegrityError, NotFoundError, ToolUnavailableError,  # noqa: E402
                               ValidationError)
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.sandbox.backend import SandboxRun  # noqa: E402


class HappyPath(WorkerCase):
    def test_job_runs_in_worker_and_records_everything(self):
        v = self.submit()
        self.assertEqual((v.status, v.attempt), ("queued", 0))
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])       # the API side executed nothing
        w = self.worker()
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 1))
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((run.status, run.tool, run.tool_version), ("completed", "exiftool", "13.59"))
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (self.rec.sha256, self.rec.sha256))
        obs = {o.key: o.value for o in self.svc.repo.observations_for_run(run.id)}
        self.assertEqual(obs["IFD0:Make"], '"ARGUS-FAKE"')
        prov = self.svc.repo.get_provenance(run.id)
        self.assertEqual((prov.job_id, prov.worker, prov.attempt, prov.backend), (v.job.id, "w1", 1, "fake"))
        raws = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        self.assertEqual(w.raw.read(raws["stdout"]), self.backend.stdout)               # raw output kept verbatim, hash-checked
        self.assertEqual(run.raw_output_sha256, hashlib.sha256(self.backend.stdout).hexdigest())
        # evidence verified before and after, custody and audit are intact
        ctx = [c["context"] for c in self.svc.repo.integrity_checks(self.rec.id)]
        self.assertIn("pre_job", ctx)
        self.assertIn("post_job", ctx)
        a = self.audit_actions()
        for x in ("job_submitted", "job_claimed", "analysis_access_granted", "analysis_recorded", "job_succeeded"):
            self.assertIn(x, a)
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        self.assertTrue(verify_chain(self.svc.repo.custody_chain(self.rec.id)).ok)
        self.assertEqual([e["state"] for e in self.svc.repo.job_events(v.job.id) if e["state"] != "heartbeat"],   # heartbeats depend on timing
                         ["queued", "running", "succeeded"])
        self.assertFalse(list(w.cfg.work_dir.iterdir()))                              # workspace cleaned up

    def test_nothing_to_claim(self):
        self.assertFalse(self.worker().run_once())

    def test_unavailable_backend_claims_nothing_and_fails_closed(self):
        v = self.submit()
        self.backend.ok = False
        w = self.worker()
        self.assertFalse(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("queued", 0))                          # not burned through attempts
        self.assertEqual(self.backend.calls, [])


class Integrity(WorkerCase):
    def test_tampered_evidence_before_job_blocks_execution_and_quarantines(self):
        v = self.submit()
        tamper_byte(self.svc.store.path_for(self.rec.storage_relpath), 10)
        self.worker().run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["reason"]), ("failed", "evidence_integrity_failed"))
        self.assertEqual(self.backend.calls, [])                                         # the tool never saw it
        self.assertEqual(self.svc.repo.get_evidence(self.rec.id).state, "quarantined")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])
        with self.assertRaises(EvidenceIntegrityError):                                  # and new jobs are refused
            self.submit()

    def test_original_changed_during_run_discards_results(self):
        v = self.submit()
        path = self.svc.store.path_for(self.rec.storage_relpath)
        self.backend.on_run = lambda d, c: tamper_byte(path, 12)
        self.worker().run_once()
        j = self.state(v.job.id)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((j.state, run.status), ("failed", "invalid_integrity"))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])                 # nothing from the tool survives
        self.assertEqual(self.svc.repo.get_evidence(self.rec.id).state, "quarantined")

    def test_working_copy_modified_during_run_discards_results(self):
        v = self.submit()

        def hook(input_dir, cancel):
            f = next(Path(input_dir).iterdir())
            os.chmod(f, 0o644)
            with open(f, "r+b") as fh:
                fh.write(b"\x00")
        self.backend.on_run = hook
        self.worker().run_once()
        j = self.state(v.job.id)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((j.state, run.status), ("failed", "invalid_integrity"))
        self.assertIn("working copy", run.error)
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertEqual(self.svc.repo.get_evidence(self.rec.id).state, "available")     # the ORIGINAL was fine

    def test_tool_gets_a_copy_never_the_original(self):
        v = self.submit()
        seen = {}

        def hook(input_dir, cancel):
            seen["dir"] = input_dir
            seen["files"] = os.listdir(input_dir)
        self.backend.on_run = hook
        self.worker().run_once()
        store_root = str(self.svc.store.path_for(self.rec.storage_relpath).parent)
        self.assertNotIn(store_root, seen["dir"])
        self.assertEqual(seen["files"], ["input.jpg"])                                   # fixed safe name, no client filename

    def test_unsupported_file_type_is_final(self):
        p = self.tmp / "blob.bin"
        p.write_bytes(os.urandom(2000))
        rec = self.svc.ingest(self.alice, self.case.id, p)
        v = self.submit(rec=rec)
        self.worker().run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["reason"]), ("failed", "unsupported_file_type"))
        self.assertEqual(self.backend.calls, [])


class FailureSemantics(WorkerCase):
    """A job that did not produce a clean result must never look successful."""
    def run_job(self, **backend_attrs):
        for k, val in backend_attrs.items():
            setattr(self.backend, k, val)
        v = self.submit()
        self.worker().run_once()
        j = self.state(v.job.id)
        run = self.svc.repo.get_run(j.run_id)
        return j, run

    def assert_failed_clean(self, j, run, status):
        self.assertEqual((j.state, run.status), ("failed", status))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])
        self.assertEqual(run.observation_count, 0)

    def test_timeout(self):
        self.assert_failed_clean(*self.run_job(timed_out=True, stdout=exif_json(**{"IFD0:Make": "partial"})), "timeout")

    def test_output_limit(self):
        self.assert_failed_clean(*self.run_job(output_limit=True), "output_limit")

    def test_killed_by_signal_oom_or_otherwise(self):
        self.assert_failed_clean(*self.run_job(signal=9, stdout=b""), "killed")

    def test_nonzero_exit_with_unparsable_output(self):
        j, run = self.run_job(exit_code=2, stdout=b"Segmentation fault \x00\x1b[31m<script>alert(1)</script>", stderr=b"boom\x00\x07")
        self.assert_failed_clean(j, run, "failed")
        self.assertNotIn("\x00", run.stderr_excerpt)
        self.assertNotIn("\x07", run.stderr_excerpt)

    def test_incomplete_output_is_failed_not_success(self):
        j, run = self.run_job(stdout=b'[{"SourceFile": "/input/input.jpg", "IFD0:Make": "ARG')   # cut off mid-document
        self.assert_failed_clean(j, run, "failed")
        self.assertIn("parse", run.error)

    def test_tool_error_message_is_failed(self):
        j, run = self.run_job(stdout=exif_json(**{"ExifTool:Error": "File format error"}))
        self.assert_failed_clean(j, run, "failed")

    def test_raw_output_is_stored_even_when_the_run_failed(self):
        j, run = self.run_job(stdout=b"garbage", exit_code=1)
        raw = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        self.assertEqual(raw["stdout"].size_bytes, 7)
        self.assertEqual(run.raw_output_sha256, hashlib.sha256(b"garbage").hexdigest())


class MaliciousOutput(WorkerCase):
    def test_huge_observation_count_is_bounded(self):
        rows = {f"G:K{i:05d}": i for i in range(9000)}
        self.backend.stdout = exif_json(**rows)
        v = self.submit()
        self.worker().run_once()
        j = self.state(v.job.id)
        run = self.svc.repo.get_run(j.run_id)
        self.assertLessEqual(run.observation_count, 5000)
        self.assertTrue(run.truncated)

    def test_huge_value_is_truncated_and_markup_is_inert_data(self):
        self.backend.stdout = exif_json(**{"XMP:Description": "<script>alert(1)</script>" + "A" * 100000})
        v = self.submit()
        self.worker().run_once()
        run = self.svc.repo.get_run(self.state(v.job.id).run_id)
        o = [x for x in self.svc.repo.observations_for_run(run.id) if x.key == "XMP:Description"][0]
        self.assertLessEqual(len(o.value), 16384)
        json.loads(o.value)                                                              # still valid JSON, stored as text

    def test_observation_kinds_and_keys_are_validated(self):
        from argus_core.analysis.adapter import ObservationData, ParsedOutput
        from argus_worker.worker import Worker
        bad = [ObservationData("shell_command", "k", '"v"')]
        self.assertTrue(Worker._validate(ParsedOutput(bad)))
        self.assertTrue(Worker._validate(ParsedOutput([ObservationData("metadata", "", '"v"')])))
        self.assertTrue(Worker._validate(ParsedOutput([ObservationData("metadata", "k", "{not json")])))
        self.assertTrue(Worker._validate(ParsedOutput([ObservationData("metadata", "k" * 600, '"v"')])))
        self.assertEqual(Worker._validate(ParsedOutput([ObservationData("metadata", "k", '"v"')])), "")

    def test_parser_crash_on_hostile_output_is_a_failed_run(self):
        for payload in (b"[]", b"[1,2,3]", b'{"a":1}', b"null", b"\xff\xfe\x00[", b"[" * 50000):
            with self.subTest(payload=payload[:12]):
                ev = self.new_evidence(f"m{abs(hash(payload))}.jpg", comment=str(payload[:5]))
                self.backend.stdout = payload
                v = self.submit(rec=ev)
                self.worker().run_once()
                j = self.state(v.job.id)
                self.assertEqual(j.state, "failed")
                self.assertEqual(self.svc.repo.get_run(j.run_id).status, "failed")


class Retries(WorkerCase):
    max_attempts = 2

    def test_infrastructure_failure_is_retried_with_backoff_then_final(self):
        v = self.submit()
        self.backend.start_error = "runc: cannot create container"
        w = self.worker()
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt, j.detail["reason"]), ("queued", 1, "sandbox_start_failed"))
        self.assertFalse(w.run_once())                                                   # still backing off
        self.clock.advance(11)
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("failed", 2))                           # bounded: 2 attempts, then final
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])               # a start failure is not a result
        self.assertIn("job_requeued", self.audit_actions())

    def test_tool_outcomes_are_not_retried(self):
        self.backend.timed_out = True
        v = self.submit()
        w = self.worker()
        w.run_once()
        self.assertEqual(self.state(v.job.id).state, "failed")
        self.assertEqual(self.state(v.job.id).attempt, 1)
        self.assertFalse(w.run_once())

    def test_unexpected_worker_error_is_retried_not_lost(self):
        def boom(d, c):
            raise RuntimeError("worker bug")
        self.backend.on_run = boom
        v = self.submit()
        self.worker().run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["reason"]), ("queued", "worker_error:RuntimeError"))

    def test_success_after_a_transient_failure(self):
        self.backend.start_error = "transient"
        v = self.submit()
        w = self.worker()
        w.run_once()
        self.backend.start_error = None
        self.clock.advance(11)
        w.run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 2))


class Cancellation(WorkerCase):
    def test_cancel_while_queued_never_executes(self):
        v = self.submit()
        self.assertEqual(self.svc.cancel_job(self.alice, v.job.id).state, "cancelled")
        self.assertFalse(self.worker().run_once())
        self.assertEqual(self.backend.calls, [])
        self.assertIn("job_cancelled", self.audit_actions())

    def test_cancel_while_running_stops_the_tool_and_records_no_result(self):
        entered = threading.Event()

        def block(input_dir, cancel):
            entered.set()
            assert cancel.wait(20), "cancel was never signalled to the backend"
            return SandboxRun(RunResult([], None, 9, b"", b"", False, False, 0.1, True), {"cancelled": True})
        self.backend.on_run = block
        v = self.submit()
        w = self.worker()
        t = threading.Thread(target=w.run_once)
        t.start()
        self.assertTrue(entered.wait(10))
        self.assertEqual(self.svc.cancel_job(self.alice, v.job.id).state, "cancel_requested")
        t.join(20)
        self.assertFalse(t.is_alive())
        j = self.state(v.job.id)
        self.assertEqual(j.state, "cancelled")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])               # a cancelled job yields no findings

    def test_only_authorized_users_can_cancel(self):
        v = self.submit()
        with self.assertRaises(AuthorizationError):
            self.svc.cancel_job(self.bob, v.job.id)
        self.assertEqual(self.state(v.job.id).state, "queued")

    def test_cancel_finished_job_is_refused(self):
        v = self.submit()
        self.worker().run_once()
        with self.assertRaises(ValidationError):
            self.svc.cancel_job(self.alice, v.job.id)

    def test_shutdown_during_run_requeues_the_job(self):
        entered = threading.Event()
        w = self.worker()

        def block(input_dir, cancel):
            entered.set()
            cancel.wait(20)
            return SandboxRun(RunResult([], None, 9, b"", b"", False, False, 0.1, True), {})
        self.backend.on_run = block
        v = self.submit()
        t = threading.Thread(target=w.run_once)
        t.start()
        self.assertTrue(entered.wait(10))
        w.stop.set()                                                                      # SIGTERM equivalent
        t.join(20)
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["reason"]), ("queued", "worker_shutdown"))
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])


class Authorization(WorkerCase):
    def test_submit_requires_case_membership_and_hides_existence(self):
        with self.assertRaises(AuthorizationError) as a:
            self.svc.submit_analysis(self.bob, self.rec.id, "exiftool")
        with self.assertRaises(AuthorizationError) as b:
            self.svc.submit_analysis(self.bob, "no-such-evidence", "exiftool")
        self.assertEqual(str(a.exception), str(b.exception))
        self.assertEqual(self.svc.repo.jobs_for_evidence(self.rec.id), [])

    def test_admin_cannot_submit_analysis(self):
        with self.assertRaises(AuthorizationError):
            self.svc.submit_analysis(self.admin, self.rec.id, "exiftool")

    def test_job_visibility_is_case_scoped(self):
        v = self.submit()
        for call in (lambda: self.svc.get_job(self.bob, v.job.id), lambda: self.svc.get_job_events(self.bob, v.job.id),
                     lambda: self.svc.list_jobs(self.bob, self.rec.id)):
            with self.assertRaises(AuthorizationError):
                call()
        self.svc.grant_case_access(self.alice, self.case.id, self.bob.subject_id)
        self.assertEqual(self.svc.get_job(self.bob, v.job.id).job.id, v.job.id)

    def test_access_revoked_after_submission_stops_the_job(self):
        self.svc.grant_case_access(self.alice, self.case.id, self.bob.subject_id)
        v = self.submit(who=self.bob)
        self.svc.revoke_case_access(self.alice, self.case.id, self.bob.subject_id)
        self.worker().run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["reason"], j.detail["why"]), ("failed", "not_authorized_at_execution", "case_access_revoked"))
        self.assertEqual(self.backend.calls, [])
        self.assertIn("analysis_rejected", self.audit_actions())

    def test_user_disabled_after_submission_stops_the_job(self):
        v = self.submit()
        self.svc.set_user_disabled(self.admin, self.alice.subject_id, True)
        self.worker().run_once()
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail["why"]), ("failed", "requester_disabled"))
        self.assertEqual(self.backend.calls, [])

    def test_cross_case_isolation_between_jobs(self):
        case2 = self.svc.create_case(self.bob, "Bob case")
        p = self.tmp / "b.jpg"
        import support_files
        support_files.make_jpeg(p, make="BOB")
        rec2 = self.svc.ingest(self.bob, case2.id, p)
        va, vb = self.submit(), self.submit(who=self.bob, rec=rec2)
        w = self.worker()
        w.run_once()
        w.run_once()
        ra = self.svc.repo.get_run(self.state(va.job.id).run_id)
        rb = self.svc.repo.get_run(self.state(vb.job.id).run_id)
        self.assertEqual((ra.case_id, ra.evidence_id), (self.case.id, self.rec.id))
        self.assertEqual((rb.case_id, rb.evidence_id), (case2.id, rec2.id))
        with self.assertRaises(AuthorizationError):
            self.svc.get_job(self.alice, vb.job.id)

    def test_client_cannot_choose_tool_profile_or_arguments(self):
        import inspect
        # Phase 12: the only addition is a REFERENCE (partition_artifact_id: an existing, case-scoped artifact id that is validated); still no
        # profile, argument list, command or offset parameter exists. (Signature changed for a documented technical reason, not weakened.)
        self.assertEqual(list(inspect.signature(self.svc.submit_analysis).parameters), ["principal", "evidence_id", "tool", "partition_artifact_id"])
        for bad in ("exiftool; rm -rf /", "/usr/bin/perl", "../exiftool", "", "yara", "volatility3"):
            with self.assertRaises(ValidationError):
                self.svc.submit_analysis(self.alice, self.rec.id, bad)
        v = self.submit()
        self.assertEqual(v.job.profile, "exiftool-metadata")                             # chosen by the server

    def test_in_process_execution_is_disabled_in_a_worker_deployment(self):
        with self.assertRaises(ToolUnavailableError):
            self.svc.run_analysis(self.alice, self.rec.id, "exiftool")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])


class DuplicatesAndConcurrency(WorkerCase):
    def test_duplicate_submission_returns_the_same_active_job(self):
        a = self.submit()
        b = self.submit()
        self.assertEqual(a.job.id, b.job.id)
        self.assertEqual(len(self.svc.repo.jobs_for_evidence(self.rec.id)), 1)

    def test_finished_job_allows_a_new_one(self):
        a = self.submit()
        self.worker().run_once()
        b = self.submit()
        self.assertNotEqual(a.job.id, b.job.id)

    def test_queue_back_pressure(self):
        from argus_core.errors import QueueFullError
        self.svc.max_queued_jobs = 2
        self.submit()
        self.submit(rec=self.new_evidence("a.jpg", comment="a"))
        with self.assertRaises(QueueFullError):
            self.submit(rec=self.new_evidence("b.jpg", comment="b"))

    def test_concurrent_workers_run_each_job_exactly_once(self):
        recs = [self.new_evidence(f"c{i}.jpg", comment=f"c{i}") for i in range(6)]
        views = [self.submit(rec=r) for r in recs]
        errs = []

        def loop(name):
            try:
                w = self.worker(wid=name)
                while w.run_once():
                    pass
            except Exception as e:  # pragma: no cover
                errs.append(e)
        ts = [threading.Thread(target=loop, args=(f"w{i}",)) for i in range(4)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        self.assertEqual(errs, [])
        for r, v in zip(recs, views):
            self.assertEqual(self.state(v.job.id).state, "succeeded")
            self.assertEqual(len(self.svc.repo.runs_for_evidence(r.id)), 1)               # no duplicate execution
        self.assertEqual(len(self.backend.calls), 6)


class CrashRecovery(WorkerCase):
    def test_dead_worker_lease_expires_and_another_worker_finishes_the_job(self):
        v = self.submit()
        claimed, ap = self.wsvc.repo.claim_job("dead-worker", self.clock(), 30)            # claims, then "crashes"
        self.assertEqual(claimed.worker, "dead-worker")
        w2 = self.worker(wid="w2")
        self.assertFalse(w2.run_once())                                                   # lease still valid: nobody steals it
        self.clock.advance(31)
        self.assertFalse(w2.run_once())                                                   # recovered -> queued with backoff
        self.assertEqual(self.state(v.job.id).state, "queued")
        self.clock.advance(20)
        self.assertTrue(w2.run_once())
        j = self.state(v.job.id)
        prov = self.svc.repo.get_provenance(j.run_id)
        self.assertEqual((j.state, prov.worker, prov.attempt), ("succeeded", "w2", 2))
        self.assertIn("job_requeued", self.audit_actions())

    def test_crashed_job_with_attempts_exhausted_fails_and_never_succeeds(self):
        v = self.submit()
        for n in range(3):
            self.wsvc.repo.claim_job(f"dead{n}", self.clock(), 30)
            self.clock.advance(31)
            self.wsvc.repo.claim_job("recover", self.clock(), 30)
            self.clock.advance(1000)
        j = self.state(v.job.id)
        self.assertEqual(j.state, "failed")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])

    def test_stale_worker_result_is_discarded_after_its_lease_was_taken(self):
        v = self.submit()
        repo = self.wsvc.repo

        def steal(input_dir, cancel):
            self.clock.advance(31)                                                         # lease of w1 runs out mid-run
            repo.claim_job("w2", self.clock(), 30)                                         # recovery requeues it...
            self.clock.advance(30)
            repo.claim_job("w2", self.clock(), 30)                                         # ...and w2 takes it
        self.backend.on_run = steal
        self.worker().run_once()                                                           # w1 finishes its run late
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.worker), ("running", "w2"))
        self.assertEqual(repo.runs_for_evidence(self.rec.id), [])                          # w1's result was not recorded
        self.assertEqual(os.listdir(self.tmp / "raw") if (self.tmp / "raw").exists() else [], [])  # nor kept as raw output

    def test_jobs_survive_a_service_restart(self):
        v = self.submit()
        self.svc = self.open_service()                                                    # new process view of the same data
        self.wsvc = self.open_worker_service()
        j = self.svc.repo.get_job(v.job.id)
        self.assertEqual((j.state, j.job.tool), ("queued", "exiftool"))
        self.worker(svc=self.wsvc).run_once()
        self.assertEqual(self.svc.repo.get_job(v.job.id).state, "succeeded")

    def test_worker_restart_between_claim_and_result(self):
        v = self.submit()
        self.wsvc.repo.claim_job("w1", self.clock(), 30)                                     # w1 dies right after claiming
        self.svc = self.open_service()
        self.wsvc = self.open_worker_service()
        w = self.worker(svc=self.wsvc, wid="w1")                                     # same id restarts
        self.assertFalse(w.run_once())                                                    # the old lease is honoured, not stolen
        self.clock.advance(60)
        w.run_once()
        self.clock.advance(60)
        w.run_once()
        self.assertEqual(self.svc.repo.get_job(v.job.id).state, "succeeded")


class StatusReporting(WorkerCase):
    def test_tool_status_comes_from_worker_reports_only(self):
        row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
        self.assertEqual((row["state"], row["available"]), ("unknown", False))             # nobody has reported: not "available"
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
        self.assertEqual((row["state"], row["available"], row["version"], row["sandboxed"]), ("available", True, "13.59", False))
        self.clock.advance(self.svc.worker_report_ttl_s + 1)
        row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
        self.assertEqual(row["state"], "unknown")                                          # stale reports expire

    def test_unusable_backend_is_reported_unavailable_and_blocks_submission(self):
        self.backend.ok = False
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
        self.assertEqual((row["state"], row["available"]), ("unavailable", False))
        with self.assertRaises(ToolUnavailableError):
            self.submit()

    def test_planned_tools_are_never_available(self):
        self.worker()
        rows = {r["tool"]: r for r in self.svc.tool_status()}
        for n in ("volatility3", "yara", "tshark", "autopsy", "plaso"):
            self.assertEqual((rows[n]["integrated"], rows[n]["available"]), (False, False))
        self.assertTrue(rows["sleuthkit"]["integrated"])               # Phase 10: no longer planned (real runs are tested in tests/isolation)


class ReportsReflectJobs(WorkerCase):
    def report(self):
        return json.loads(self.svc.get_report(self.alice, self.svc.generate_report(self.alice, self.case.id).id).content_json)

    def test_failed_cancelled_and_pending_jobs_never_look_like_results(self):
        self.backend.start_error = None
        v = self.submit()
        c = self.report()
        self.assertTrue(any("still queued" in x for x in c["limitations"]))
        self.assertEqual(c["evidence"][0]["analysis_status"], "not_analyzed")
        self.svc.cancel_job(self.alice, v.job.id)
        c = self.report()
        self.assertTrue(any("without a recorded run" in x and "cancelled" in x for x in c["limitations"]))
        self.backend.timed_out = True
        v2 = self.submit()
        self.worker().run_once()
        c = self.report()
        self.assertEqual(c["evidence"][0]["analysis_status"], "analysis_incomplete")
        self.assertTrue(any("'timeout'" in x for x in c["limitations"]))
        self.assertEqual(c["summary"]["evidence_analyzed"], 0)

    def test_successful_run_report_carries_provenance_and_unsandboxed_warning(self):
        self.submit()
        self.worker().run_once()
        c = self.report()
        run = c["evidence"][0]["analysis_runs"][0]
        self.assertEqual((run["provenance"]["backend"], run["provenance"]["sandboxed"]), ("fake", False))
        self.assertTrue(any("NOT a sandbox" in x for x in c["limitations"]))


class SettingsTests(unittest.TestCase):
    def cfg(self, **env):
        import support_worker  # noqa: F401
        from argus_worker.settings import WorkerSettings
        return lambda e=env, mode="development": WorkerSettings.from_env(Path("/tmp/x"), mode, e)

    def test_userns_flag_is_strict_and_only_for_runc(self):
        from argus_core.errors import ConfigError
        self.assertFalse(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r")().user_namespace)
        self.assertTrue(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", ARGUS_WORKER_USERNS="1")().user_namespace)
        for bad in ("true", "2", "yes"):
            with self.assertRaises(ConfigError):
                self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", ARGUS_WORKER_USERNS=bad)()
        with self.assertRaises(ConfigError):
            self.cfg(ARGUS_WORKER_BACKEND="unsafe-local", ARGUS_WORKER_ALLOW_UNSAFE="1", ARGUS_WORKER_USERNS="1")()

    def test_seccomp_mode_is_strict_and_only_for_runc(self):
        from argus_core.errors import ConfigError
        self.assertEqual(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r")().seccomp_mode, "denylist")
        self.assertEqual(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", ARGUS_WORKER_SECCOMP="allowlist")().seccomp_mode, "allowlist")
        with self.assertRaises(ConfigError):
            self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", ARGUS_WORKER_SECCOMP="off")()
        with self.assertRaises(ConfigError):
            self.cfg(ARGUS_WORKER_BACKEND="unsafe-local", ARGUS_WORKER_ALLOW_UNSAFE="1", ARGUS_WORKER_SECCOMP="allowlist")()

    def test_raw_quota_and_sweep_age_are_bounded(self):
        from argus_core.errors import ConfigError
        c = self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r")()
        self.assertEqual((c.raw_quota_bytes, c.sweep_min_age_s), (10240 * 1024 * 1024, 3600))
        self.assertIsNone(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", ARGUS_WORKER_RAW_QUOTA_MB="0")().raw_quota_bytes)
        for k, bad in (("ARGUS_WORKER_RAW_QUOTA_MB", "-1"), ("ARGUS_WORKER_SWEEP_MIN_AGE_SECONDS", "5"), ("ARGUS_WORKER_RAW_QUOTA_MB", "x")):
            with self.assertRaises(ConfigError):
                self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r", **{k: bad})()

    def test_runc_needs_a_rootfs(self):
        from argus_core.errors import ConfigError
        with self.assertRaises(ConfigError):
            self.cfg()()
        self.assertEqual(self.cfg(ARGUS_WORKER_ROOTFS_DIR="/r")().backend, "runc")

    def test_unsafe_backend_is_explicit_and_never_in_production(self):
        from argus_core.errors import ConfigError
        c = self.cfg(ARGUS_WORKER_BACKEND="unsafe-local")
        with self.assertRaises(ConfigError):
            c()
        with self.assertRaises(ConfigError):
            c({"ARGUS_WORKER_BACKEND": "unsafe-local", "ARGUS_WORKER_ALLOW_UNSAFE": "1"}, "production")
        self.assertEqual(c({"ARGUS_WORKER_BACKEND": "unsafe-local", "ARGUS_WORKER_ALLOW_UNSAFE": "1"}).backend, "unsafe-local")

    def test_bounds_and_unknown_backend(self):
        from argus_core.errors import ConfigError
        for env in ({"ARGUS_WORKER_BACKEND": "docker"}, {"ARGUS_WORKER_ROOTFS_DIR": "/r", "ARGUS_WORKER_LEASE_SECONDS": "1"},
                    {"ARGUS_WORKER_ROOTFS_DIR": "/r", "ARGUS_WORKER_CPUS": "x"},
                    {"ARGUS_WORKER_ROOTFS_DIR": "/r", "ARGUS_WORKER_ID": "bad\nid"}):
            with self.assertRaises(ConfigError):
                self.cfg()(env)


class CliFailsClosed(unittest.TestCase):
    def run_cli(self, *args, **env):
        import subprocess, tempfile
        root = Path(__file__).resolve().parents[2]
        e = {"PATH": os.environ["PATH"], "PYTHONPATH": f"{root}/packages/core:{root}/services/worker",
             "ARGUS_DATA_DIR": tempfile.mkdtemp(), "ARGUS_AUTH": "session", **env}
        return subprocess.run([sys.executable, "-m", "argus_worker", *args], capture_output=True, text=True, env=e, cwd=root)

    def test_check_and_once_refuse_when_the_sandbox_is_not_usable(self):
        r = self.run_cli("check", ARGUS_WORKER_ROOTFS_DIR="/nonexistent/rootfs")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn('"ok": false', r.stdout)
        r = self.run_cli("once", ARGUS_WORKER_ROOTFS_DIR="/nonexistent/rootfs")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("refusing to claim", r.stderr)

    def test_unsafe_backend_needs_explicit_opt_in(self):
        r = self.run_cli("check", ARGUS_WORKER_BACKEND="unsafe-local")
        self.assertEqual(r.returncode, 2)
        self.assertIn("NOT a sandbox", r.stderr)


if __name__ == "__main__":
    unittest.main()
