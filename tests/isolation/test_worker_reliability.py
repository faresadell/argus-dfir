"""Phase 15: execution reliability with the REAL worker, REAL runc and REAL Sleuth Kit `fls`/`mmls` binaries (closing the Phase 13 gap that the
second-pass timeout and concurrency had only fake-backend coverage). Both seccomp modes.

What is real here: the Worker class, the RuncBackend (rootful runc 1.x, the verified rootfs, the container self-test), the container processes
(`fls` inside the sandbox; a `perl` process inside the same sandbox stands in for a HUNG second execution, because real `fls` finishes in
milliseconds and cannot be made to hang on demand), the repository (queue, leases, results), the raw-output store and the evidence store.
What is a test double: `Spy` wraps the real backend to hold executions at a barrier / inject ONE start failure; the adapters below only change
the argument vector of one pass. No isolation claim rests on a fake backend. Skips LOUDLY without runc / fls / mmls / e2fsprogs (then none of this was verified).

Limits of what is shown: single host, rootful runc, the thread-per-worker model of one Python process (several worker PROCESSES share the same
queue code but are not started here), SQLite here and PostgreSQL 16 split roles in tests/worker/test_worker_postgres_split_roles.py."""
import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
from support_partition_jobs import PartitionJobs  # noqa: E402
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402

from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.analysis.registry import AdapterRegistry  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter  # noqa: E402
from argus_core.sandbox.backend import SandboxStartError  # noqa: E402

MiB = 1024**2
FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "b/other.txt": (b"BBB\n", 1700000002), "c/dgone.txt": (b"CC\n", 1700000003)}


class SlowSecondPass(SleuthKitFlsAdapter):
    """REAL first pass (the real fls). The SECOND pass is a perl process in the same sandbox that prints a marker line and then hangs: the timeout,
    kill, partial-output and cleanup paths of the second execution are exercised with the real runc. `limits` bounds BOTH passes."""
    def __init__(self, marker: str, timeout_s: float = 4):
        self.marker = marker
        self.limits = dataclasses.replace(SleuthKitFlsAdapter.limits, timeout_s=timeout_s)

    def crosscheck_container_argv(self, input_path):
        return ["/usr/bin/perl", "-e", f'$|=1; print "PARTIAL-{self.marker}\\n"; sleep 600;', input_path]


class SlowFirstPass(SleuthKitFlsAdapter):
    """The FIRST pass hangs after printing a marker line (same stand-in as above); the second pass is never reached."""
    def __init__(self, marker: str, timeout_s: float = 4):
        self.marker = marker
        self.limits = dataclasses.replace(SleuthKitFlsAdapter.limits, timeout_s=timeout_s)

    def container_argv(self, input_path):
        return ["/usr/bin/perl", "-e", f'$|=1; print "PARTIAL-{self.marker}\\n"; sleep 600;', input_path]


class Spy:
    """Wraps the REAL runc backend. Counts executions and the maximum in flight; can hold each caller's first tool execution at a barrier (so the
    real containers overlap) and can raise a start failure for the first N tool executions. Version probes (`-V`) pass through untouched."""
    def __init__(self, real, *, barrier=None, fail_first=0):
        self.real, self.barrier, self.fail_first = real, barrier, fail_first
        self.lock = threading.Lock()
        self.inflight = self.max_inflight = self.tool_runs = 0
        self.seen = set()
        self.argvs = []

    def __getattr__(self, name):
        return getattr(self.real, name)

    def run(self, *, run_id, argv, input_dir, limits, cancel=None):
        if not any(str(a).startswith("/input/") for a in argv):      # version probes of the registered tools
            return self.real.run(run_id=run_id, argv=argv, input_dir=input_dir, limits=limits, cancel=cancel)
        first_pass = "-m" in argv
        with self.lock:
            self.argvs.append(list(argv))
            self.tool_runs += 1
            fail = first_pass and self.fail_first > 0
            if fail:
                self.fail_first -= 1
        if fail:
            raise SandboxStartError("test: injected start failure")
        if first_pass and self.barrier is not None and threading.get_ident() not in self.seen:
            self.seen.add(threading.get_ident())
            self.barrier.wait(timeout=60)
        with self.lock:
            self.inflight += 1
            self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            return self.real.run(run_id=run_id, argv=argv, input_dir=input_dir, limits=limits, cancel=cancel)
        finally:
            with self.lock:
                self.inflight -= 1


class Reliability(PartitionJobs, WorkerCase):
    seccomp_mode = "denylist"
    max_attempts = 3

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        self.imgs = {}
        self.recs = {}
        self.real_registry = self.svc.registry

    # ---- helpers ------------------------------------------------------------------------------------------------------
    def image(self, name, extra=None):
        files = dict(FILES)
        files[f"u/{name}-only.txt"] = (f"unique to {name}\n".encode(), 1700000100)
        files.update(extra or {})
        p = support_files.make_ext_image(self.tmp / f"{name}.img", files)
        self.imgs[name] = p
        self.recs[name] = self.svc.ingest(self.alice, self.case.id, p)
        return self.recs[name]

    def set_registry(self, *adapters):
        reg = AdapterRegistry([ExifToolAdapter(), *adapters]) if adapters else self.real_registry
        self.svc.registry = reg
        self.wsvc.registry = reg

    def sha(self, rec):
        return hashlib.sha256(self.svc.store.path_for(rec.storage_relpath).read_bytes()).hexdigest()

    def containers(self):
        r = subprocess.run(["runc", "--root", str(self.backend.state / "root"), "list", "-q"], capture_output=True, text=True)
        return r.stdout.split()

    def marker_processes(self, marker):
        out = []
        for d in Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    if marker.encode() in (d / "cmdline").read_bytes():
                        out.append(d.name)
                except OSError:
                    pass
        return out

    def assert_clean(self, w, marker=None):
        """After every job: no container, no process of the test tool, no job workspace, no sandbox bundle directory."""
        self.assertEqual(self.containers(), [])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual([d.name for d in self.backend.state.glob("job-*")], [])
        if marker:
            self.assertEqual(self.marker_processes(marker), [])

    def submit_run(self, rec, w=None, tool="sleuthkit"):
        v = self.submit(rec=rec, tool=tool)
        w = w or self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def obs(self, run_id):
        return {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run_id)}

    def raws(self, run_id):
        return {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run_id)}

    def host_fls(self, img, flags):
        return subprocess.run([support_files.fls_path(), *flags, str(img)], capture_output=True).stdout

    def thread_run(self, w):
        out = {}

        def go():
            try:
                out["ran"] = w.run_once()
            except BaseException as e:      # noqa: BLE001 - reported by the test
                out["error"] = e
        t = threading.Thread(target=go)
        t.start()
        return t, out

    def wait_for(self, cond, what, seconds=60):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if cond():
                return
            time.sleep(0.05)
        self.fail(f"timed out waiting for {what}")

    # ---- 1. the second pass completes ------------------------------------------------------------------------------------
    def test_second_pass_completes_in_the_real_sandbox_and_nothing_is_left_behind(self):
        rec = self.image("one")
        w, j = self.submit_run(rec)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        o = self.obs(run.id)
        self.assertEqual(o["fls:crosscheck"]["status"], "confirmed")
        raws = self.raws(run.id)
        self.assertEqual(sorted(raws), ["stderr", "stdout", "stdout_crosscheck"])
        first = w.raw.read(raws["stdout"])
        self.assertIn(b"a/keep.txt", first)
        self.assertIn(b"u/one-only.txt", first)
        self.assertEqual(hashlib.sha256(first).hexdigest(), raws["stdout"].sha256)
        self.assertEqual(hashlib.sha256(w.raw.read(raws["stdout_crosscheck"])).hexdigest(), o["fls:crosscheck"]["stdout_sha256"])
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after, self.sha(rec)), (rec.sha256,) * 3)
        self.assert_clean(w)

    # ---- 2. the second pass hangs -> bounded timeout ---------------------------------------------------------------------------
    def test_second_pass_timeout_is_bounded_keeps_partial_output_and_leaves_no_process_or_file(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowSecondPass(marker, timeout_s=4))
        rec = self.image("two")
        t0 = time.monotonic()
        w, j = self.submit_run(rec)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 40, "the hung second execution must be killed at its timeout, not run on")
        self.assertGreaterEqual(elapsed, 3.5, "the timeout is the configured one, not shortened")
        self.assertEqual(j.state, "succeeded", j.detail)                                 # the FIRST pass is a complete, valid listing
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual(run.status, "completed")
        o = self.obs(run.id)
        xc = o["fls:crosscheck"]
        self.assertEqual(xc["status"], "not_available")                                  # no agreement is claimed from a killed process
        self.assertIn("timed_out=True", xc["reason"] if "reason" in xc else json.dumps(xc))
        self.assertEqual(o["fls:quality"]["listing_quality"], "uncertain")
        self.assertIs(o["fls:quality"]["completeness_verified"], False)
        raws = self.raws(run.id)
        partial = w.raw.read(raws["stdout_crosscheck"])
        self.assertEqual(partial, f"PARTIAL-{marker}\n".encode())                        # what was emitted before the kill is preserved verbatim
        self.assertEqual(hashlib.sha256(partial).hexdigest(), xc["stdout_sha256"])
        self.assertEqual(raws["stdout_crosscheck"].sha256, xc["stdout_sha256"])
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after, self.sha(rec)), (rec.sha256,) * 3)
        self.assert_clean(w, marker)
        # downstream: the graph says "cross-check not available" instead of inventing a confirmation
        self.assertEqual(self.compute_graph()["state"], "succeeded")
        ents = self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_entry")
        self.assertTrue(ents and {a.attrs["crosscheck"] for a in ents} == {"not_available"})

    # ---- 3. the first pass hangs after partial output ----------------------------------------------------------------------------
    def test_first_pass_timeout_records_a_timeout_run_with_the_partial_raw_output_and_fails_the_job(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowFirstPass(marker, timeout_s=3))
        rec = self.image("three")
        w, j = self.submit_run(rec)
        self.assertEqual(j.state, "failed")
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual(run.status, "timeout")
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])               # nothing parsed from a killed run
        raws = self.raws(run.id)
        self.assertEqual(sorted(raws), ["stderr", "stdout"])                             # no second pass after a failed first pass
        self.assertEqual(w.raw.read(raws["stdout"]), f"PARTIAL-{marker}\n".encode())
        self.assertEqual(self.sha(rec), rec.sha256)
        self.assert_clean(w, marker)

    # ---- 4. retry after a timeout = a new job; the failed run is kept untouched --------------------------------------------------
    def test_resubmitting_after_a_timeout_creates_a_new_job_and_keeps_the_failed_run_unchanged(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowFirstPass(marker, timeout_s=3))
        rec = self.image("four")
        w, j1 = self.submit_run(rec)
        bad = self.svc.repo.get_run(j1.run_id)
        bad_raw = {k: (v.sha256, w.raw.read(v)) for k, v in self.raws(bad.id).items()}
        self.set_registry()                                                              # the real adapter again
        w2, j2 = self.submit_run(rec, w=w)
        self.assertNotEqual(j1.job.id, j2.job.id)                                        # a finished job is never reused or reopened
        self.assertEqual((j1.state, j2.state), ("failed", "succeeded"))
        runs = {r.id: r for r in self.svc.repo.runs_for_evidence(rec.id)}
        self.assertEqual(set(runs), {j1.run_id, j2.run_id})
        self.assertEqual((runs[j1.run_id].status, runs[j2.run_id].status), ("timeout", "completed"))
        self.assertEqual({k: (v.sha256, w.raw.read(v)) for k, v in self.raws(bad.id).items()}, bad_raw)    # the old outputs were not overwritten
        self.assertEqual(self.svc.repo.get_run(bad.id), bad)
        self.assertNotEqual(self.raws(j1.run_id)["stdout"].relpath, self.raws(j2.run_id)["stdout"].relpath)
        self.assert_clean(w)

    # ---- 5. a failed re-analysis never removes the earlier valid result ----------------------------------------------------------
    def test_failed_reanalysis_preserves_the_previous_valid_result_in_graph_timeline_and_report(self):
        rec = self.image("five")
        w, j1 = self.submit_run(rec)
        self.assertEqual(self.compute_graph()["state"], "succeeded")
        before_ids = {a.id: a.fingerprint for a in self.svc.repo.artifacts_for_case(self.case.id)}
        tl_before = [e["artifact_id"] for e in self.svc.graph_timeline(self.alice, self.case.id, limit=1000)["entries"]]
        self.assertTrue(before_ids and tl_before)
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowFirstPass(marker, timeout_s=3))
        w, j2 = self.submit_run(rec, w=w)
        self.assertEqual((j2.state, self.svc.repo.get_run(j2.run_id).status), ("failed", "timeout"))
        # the failed run contributes nothing: the earlier graph is still shown, unchanged
        st = self.svc.graph_timeline(self.alice, self.case.id, limit=1000)
        self.assertEqual({e["freshness"] for e in st["entries"]}, {"current"})   # a failed run adds no observations: nothing became outdated
        self.assertEqual([e["artifact_id"] for e in st["entries"]], tl_before)
        # recomputation uses completed runs only: the same artifacts (same ids and fingerprints), the failed run is reported as not used
        res = self.compute_graph()
        self.assertEqual(res["state"], "succeeded")
        self.assertEqual({a.id: a.fingerprint for a in self.svc.repo.artifacts_for_case(self.case.id)}, before_ids)
        notes = json.dumps(self.svc.repo.graph_runs_for_case(self.case.id)[-1].notes)
        self.assertIn(f"run {j2.run_id} ended 'timeout': not used", notes)
        self.assertEqual([e["artifact_id"] for e in self.svc.graph_timeline(self.alice, self.case.id, limit=1000)["entries"]], tl_before)
        self.assertEqual({e["freshness"] for e in self.svc.graph_timeline(self.alice, self.case.id, limit=1000)["entries"]}, {"current"})
        self.assertEqual(self.svc.repo.get_run(j1.run_id).status, "completed")
        self.assert_clean(w, marker)

    # ---- 6. concurrent duplicate submissions ---------------------------------------------------------------------------------------
    def test_concurrent_duplicate_submissions_share_one_job_and_run_once_then_a_new_job_after_it_finished(self):
        rec = self.image("six")
        barrier = threading.Barrier(5)
        ids, errors = [], []

        def submit():
            try:
                barrier.wait(timeout=30)
                ids.append(self.submit(rec=rec, tool="sleuthkit").job.id)
            except BaseException as e:      # noqa: BLE001
                errors.append(e)
        ts = [threading.Thread(target=submit) for _ in range(5)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        self.assertEqual(errors, [])
        self.assertEqual(len(set(ids)), 1, "all concurrent identical requests must resolve to the one active job")
        spy = Spy(self.backend)
        w1, w2 = self.worker(backend=spy, wid="w1"), self.worker(backend=spy, wid="w2")
        t1, o1 = self.thread_run(w1)
        t2, o2 = self.thread_run(w2)
        t1.join(120), t2.join(120)
        self.assertEqual([o.get("error") for o in (o1, o2)], [None, None])
        self.assertEqual(sorted([o1["ran"], o2["ran"]]), [False, True], "exactly one worker may claim the single job")
        self.assertEqual(spy.tool_runs, 2, spy.argvs)                                                 # first pass + second pass of ONE execution
        j = self.state(ids[0])
        self.assertEqual(j.state, "succeeded")
        first_run = j.run_id
        first_raw = {k: v.sha256 for k, v in self.raws(first_run).items()}
        # the job is finished: the same request now creates a NEW job and a NEW run; the first run's outputs are untouched
        v2 = self.submit(rec=rec, tool="sleuthkit")
        self.assertNotEqual(v2.job.id, ids[0])
        self.assertTrue(w1.run_once())
        j2 = self.state(v2.job.id)
        self.assertEqual(j2.state, "succeeded")
        self.assertNotEqual(j2.run_id, first_run)
        self.assertEqual({k: v.sha256 for k, v in self.raws(first_run).items()}, first_raw)
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 2)
        self.assertEqual(self.sha(rec), rec.sha256)
        self.assert_clean(w1)

    def test_deduplication_does_not_cross_evidence_case_or_partition_boundaries(self):
        a = self.image("seven-a")
        b_case = self.svc.create_case(self.bob, "Bob's case")
        b = self.svc.ingest(self.bob, b_case.id, self.imgs["seven-a"])                      # the SAME bytes in another case
        va, vb = self.submit(rec=a, tool="sleuthkit"), self.svc.submit_analysis(self.bob, b.id, "sleuthkit")
        self.assertNotEqual(va.job.id, vb.job.id)
        self.assertEqual((va.job.case_id, vb.job.case_id), (self.case.id, b_case.id))
        self.assertEqual(self.submit(rec=a, tool="sleuthkit").job.id, va.job.id)            # same evidence + tool: the active job
        d = Path(self.tmp / "disk")
        d.mkdir()
        imgs = pf.build(d)
        rec, parts = self.disk_with_partitions(imgs["multi"])
        j0 = self.svc.submit_analysis(self.alice, rec.id, "sleuthkit_fls_partition", parts[0].id)
        j0b = self.svc.submit_analysis(self.alice, rec.id, "sleuthkit_fls_partition", parts[0].id)
        j1 = self.svc.submit_analysis(self.alice, rec.id, "sleuthkit_fls_partition", parts[1].id)
        self.assertEqual(j0.job.id, j0b.job.id)                                              # same partition: one job
        self.assertNotEqual(j0.job.id, j1.job.id)                                            # another partition of the same disk: its own job
        w = self.worker()
        for _ in range(5):
            if not w.run_once():
                break
        for v in (va, vb, j0, j1):
            self.assertEqual(self.state(v.job.id).state, "succeeded", v.job.id)
        self.assertEqual({r.case_id for r in self.svc.repo.runs_for_evidence(b.id)}, {b_case.id})
        self.assertEqual({r.case_id for r in self.svc.repo.runs_for_evidence(a.id)}, {self.case.id})
        pr = {self.state(v.job.id).run_id: self.obs(self.state(v.job.id).run_id)["fs:partition"]["start_sector"] for v in (j0, j1)}
        self.assertEqual(sorted(pr.values()), [pf.P1, pf.P2])                                # each partition job listed only its own partition
        self.assert_clean(w)

    # ---- 7. concurrent executions of different evidence ------------------------------------------------------------------------------
    def test_three_workers_execute_different_evidence_at_the_same_time_without_mixing_results(self):
        names = ["par-a", "par-b", "par-c"]
        recs = [self.image(n) for n in names]
        views = [self.submit(rec=r, tool="sleuthkit") for r in recs]
        barrier = threading.Barrier(3)
        spy = Spy(self.backend, barrier=barrier)
        ws = [self.worker(backend=spy, wid=f"w{i}") for i in range(3)]
        threads = [self.thread_run(w) for w in ws]
        [t.join(180) for t, _ in threads]
        self.assertEqual([o.get("error") for _, o in threads], [None] * 3)
        self.assertEqual([o["ran"] for _, o in threads], [True] * 3)
        self.assertEqual(spy.max_inflight, 3, "the three real containers must have been alive at the same time")
        runs = []
        for n, r, v in zip(names, recs, views):
            j = self.state(v.job.id)
            self.assertEqual(j.state, "succeeded", j.detail)
            run = self.svc.repo.get_run(j.run_id)
            paths = {e["path"] for k, e in self.obs(run.id).items() if k.startswith("fls:entry:")}
            self.assertIn(f"/u/{n}-only.txt", paths)
            self.assertEqual({p for p in paths if p.startswith("/u/")} - {f"/u/{n}-only.txt", "/u"}, set(), "another job's file leaked into this result")
            self.assertEqual((run.evidence_id, run.evidence_sha256_before, run.evidence_sha256_after), (r.id, r.sha256, r.sha256))
            self.assertEqual(self.sha(r), r.sha256)
            prov = self.svc.repo.get_provenance(run.id)
            self.assertEqual((prov.job_id, prov.backend, prov.attempt), (j.job.id, "runc", 1))
            runs.append((run, prov))
        self.assertEqual(len({p.worker for _, p in runs}), 3)                                  # three different workers
        self.assertEqual(len({r.id for r, _ in runs}), 3)
        self.assertEqual(len({self.raws(r.id)["stdout"].relpath for r, _ in runs}), 3)         # separate raw-output locations
        self.assertEqual(len({self.raws(r.id)["stdout"].sha256 for r, _ in runs}), 3)          # and different content (each listing is of its own image)
        self.assert_clean(ws[0])

    # ---- 8. retries, bounded ---------------------------------------------------------------------------------------------------------------
    def test_an_infrastructure_failure_is_retried_with_backoff_and_provenance_shows_the_attempt(self):
        rec = self.image("eight")
        spy = Spy(self.backend, fail_first=1)
        w = self.worker(backend=spy)
        v = self.submit(rec=rec, tool="sleuthkit")
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("queued", 1))                                    # released, not failed, not lost
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertFalse(w.run_once(), "the retry is not offered before its back-off has passed")
        self.clock.advance(11)
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 2))
        self.assertEqual(self.svc.repo.get_provenance(j.run_id).attempt, 2)
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)
        states = [e["state"] for e in self.svc.repo.job_events(v.job.id) if e["state"] != "heartbeat"]
        self.assertEqual(states, ["queued", "running", "queued", "running", "succeeded"])
        self.assert_clean(w)

    def test_retries_are_bounded_by_max_attempts_and_the_job_then_fails_for_good(self):
        rec = self.image("nine")
        spy = Spy(self.backend, fail_first=99)
        w = self.worker(backend=spy)
        v = self.submit(rec=rec, tool="sleuthkit")
        runs = 0
        for _ in range(10):
            self.clock.advance(1000)
            if not w.run_once():
                break
            runs += 1
        j = self.state(v.job.id)
        self.assertEqual(runs, self.max_attempts)
        self.assertEqual((j.state, j.attempt), ("failed", self.max_attempts))
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertEqual(spy.tool_runs, self.max_attempts)
        self.clock.advance(1000)
        self.assertFalse(w.run_once())                                                            # nothing left to claim: no unbounded retry loop
        self.assert_clean(w)

    # ---- 9. worker crash / restart ----------------------------------------------------------------------------------------------------------
    def test_a_job_abandoned_by_a_crashed_worker_is_requeued_after_its_lease_and_runs_once_elsewhere(self):
        rec = self.image("ten")
        v = self.submit(rec=rec, tool="sleuthkit")
        view, ap = self.wsvc.repo.claim_job("crashed-worker", self.clock(), 30)               # claimed, then the process "dies": no heartbeat, no result
        self.wsvc._anchor(ap)
        self.assertEqual((view.job.id, view.state), (v.job.id, "running"))
        stale = self.tmp / "work" / "job-left-by-the-crash"
        stale.mkdir(parents=True)
        os.utime(stale, (time.time() - 7200, time.time() - 7200))
        w = self.worker(wid="w-after-crash")
        self.assertFalse(w.run_once(), "the lease is still valid: the job must not be taken over early")
        self.clock.advance(31)
        self.assertFalse(w.run_once())                                                            # requeued, waiting for its back-off
        self.assertEqual(self.state(v.job.id).state, "queued")
        self.clock.advance(11)
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 2))
        prov = self.svc.repo.get_provenance(j.run_id)
        self.assertEqual((prov.worker, prov.attempt), ("w-after-crash", 2))
        self.assertEqual(len(self.svc.repo.runs_for_evidence(rec.id)), 1)                         # the crashed attempt recorded nothing
        self.assertIn("lease_expired", json.dumps(self.svc.repo.job_events(v.job.id)))
        swept = w.sweep()
        self.assertIn("job-left-by-the-crash", swept["workspaces"])                               # leftovers of the crash are removed (age-gated)
        self.assert_clean(w)

    def test_sweeping_never_removes_the_workspace_of_a_job_that_is_still_running(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowSecondPass(marker, timeout_s=6))
        rec = self.image("eleven")
        v = self.submit(rec=rec, tool="sleuthkit")
        w = self.worker()
        t, out = self.thread_run(w)
        self.wait_for(lambda: self.containers() and any(w.cfg.work_dir.iterdir()), "the second pass to be running")
        live = [d.name for d in w.cfg.work_dir.iterdir()]
        old = w.cfg.work_dir / "job-stale"
        old.mkdir()
        os.utime(old, (time.time() - 7200, time.time() - 7200))
        swept = w.sweep()                                                                          # default age gate (one hour)
        self.assertEqual(swept["workspaces"], ["job-stale"])
        self.assertEqual([d.name for d in w.cfg.work_dir.iterdir()], live)                       # the live job's workspace is untouched
        t.join(60)
        self.assertEqual(out.get("error"), None)
        self.assertEqual(self.state(v.job.id).state, "succeeded")
        self.assert_clean(w, marker)

    def test_cancelling_during_the_second_pass_kills_the_container_and_records_no_run(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowSecondPass(marker, timeout_s=120))
        rec = self.image("twelve")
        v = self.submit(rec=rec, tool="sleuthkit")
        w = self.worker()
        t, out = self.thread_run(w)
        self.wait_for(lambda: self.marker_processes(marker), "the hung second pass to be running")
        t0 = time.monotonic()
        self.svc.cancel_job(self.alice, v.job.id)
        t.join(60)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 20)
        self.assertEqual(out.get("error"), None)
        self.assertEqual(self.state(v.job.id).state, "cancelled")
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assertEqual(self.sha(rec), rec.sha256)
        self.assert_clean(w, marker)

    def test_worker_shutdown_during_the_second_pass_releases_the_job_and_another_worker_finishes_it(self):
        marker = f"p15-{uuid.uuid4().hex}"
        self.set_registry(SlowSecondPass(marker, timeout_s=120))
        rec = self.image("thirteen")
        v = self.submit(rec=rec, tool="sleuthkit")
        w = self.worker(wid="w-old")
        t, out = self.thread_run(w)
        self.wait_for(lambda: self.marker_processes(marker), "the hung second pass to be running")
        w.stop.set()                                                                                 # the shutdown signal handler's effect
        t.join(60)
        self.assertFalse(t.is_alive())
        self.assertEqual(out.get("error"), None)
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("queued", 1))
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])
        self.assert_clean(w, marker)
        self.set_registry(SleuthKitFlsAdapter())
        self.clock.advance(11)
        w2 = self.worker(wid="w-new")
        self.assertTrue(w2.run_once())
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("succeeded", 2))
        self.assertEqual(self.svc.repo.get_provenance(j.run_id).worker, "w-new")
        self.assert_clean(w2)

    # ---- 10. raw-output store failure for the third stream -------------------------------------------------------------------------------------
    def test_raw_store_quota_exhaustion_leaves_no_run_no_raw_file_and_a_bounded_retry(self):
        rec = self.image("fourteen")
        w = self.worker()
        w.raw.max_total_bytes = 16                                                          # far below what one listing needs: the first write is refused (the store is checked before anything is committed)
        v = self.submit(rec=rec, tool="sleuthkit")
        for _ in range(6):
            self.clock.advance(1000)
            if not w.run_once():
                break
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.attempt), ("failed", self.max_attempts))
        self.assertEqual(self.svc.repo.runs_for_evidence(rec.id), [])                               # the database transaction never happened
        self.assertEqual(list(w.raw.root.iterdir()), [])                                            # and no orphan raw file stays behind
        self.assertIn("QuotaExceededError", json.dumps(self.svc.repo.job_events(v.job.id)))
        self.assertEqual(self.sha(rec), rec.sha256)
        self.assert_clean(w)


class ReliabilityAllowlist(Reliability):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
