"""Partition analysis through the engine (Phase 23 continuation).

Execution class per test (stated in each docstring):
  FIXTURE     - a genuine MBR/ext4 disk image is built (mke2fs, hand-assembled MBR); the RECORDED real `mmls` output of that image
                (tests/fixtures/mmls, Sleuth Kit 4.14.0) is replayed through the REAL adapter parser and recorded as an analysis run; the REAL graph worker
                computes the disk_partition artifacts. Nothing here ran mmls/fls: TSK is not installed in this environment.
  INTEGRATION - real service, real queue, real Worker thread, real engine runner. The worker has no fls, so a partition job fails for real.
  REAL-TSK    - needs real mmls + fls; SKIPPED (not passed) when they are missing.
No mock replaces the worker, the queue, the graph engine or the engine runner."""
import json
import shutil
import os
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import support_files  # noqa: E402
import support_mmls_fixtures as fx  # noqa: E402
import test_engine_worker as tw  # noqa: E402
H = tw.H

from argus_core.analysis.mmls import SleuthKitMmlsAdapter  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.engine.contracts import CancelToken, Scope, ToolFailed  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "mmls"
FLS, MMLS = "sleuthkit_fls_partition", "sleuthkit_mmls"
from argus_core.analysis.runner import network_isolation_available  # noqa: E402
HAVE_TSK = shutil.which("mmls") is not None and shutil.which("fls") is not None and network_isolation_available()   # usable through the worker


def discover(ev, node="disc", **extra):
    t = {"node": node, "capability": "disk.partitions.discover", "inputs": {"evidence_id": ev}, "tools": ["graph.partitions"],
         "permissions": ["graph.read"]}
    t.update(extra)
    return t


def entries(ev, ref_index, node="fls", after="disc", **extra):
    t = {"node": node, "capability": "disk.partition.entries.list", "inputs": {"evidence_id": ev}, "depends_on": [after],
         "input_refs": {"partition_artifact_id": {"node": after, "path": f"/output/partitions/{ref_index}/artifact_id"}},
         "tools": ["analysis.sleuthkit_fls_partition"], "permissions": ["analysis.run", "evidence.open_for_analysis"]}
    t.update(extra)
    return t


class PartitionEngine(tw.WorkerBackedEngine):
    def setUp(self):
        support_files.require_ext_tools()
        super().setUp()
        d = Path(self.tmp) / f"img{uuid.uuid4().hex[:6]}"
        d.mkdir()
        self.imgs = fx.build(d)

    # -- fixtures ------------------------------------------------------------------------------------------------------------------------
    def upload_disk(self, name="two_ext4", case=None, who="alice", unique=False):
        """unique=True appends 32 random bytes AFTER the last partition (mmls/fls ignore them): the evidence graph merges by content hash, so a REAL-tool test
        must not share its hash with tests that recorded other mmls runs for the same bytes."""
        case = case or self.case
        data = self.imgs[name].read_bytes() + (os.urandom(32) if unique else b"")
        up = self.call("POST", f"/v1/cases/{case}/evidence", who, data=data, headers=H, params={"filename": f"{name}.img"})
        self.assertEqual(up.status_code, 201, up.text)
        return up.json()["id"]

    def record_recorded_mmls(self, ev, name="two_ext4"):
        """FIXTURE: replay the recorded real mmls output of `name` through the real adapter, then record it as the analysis run."""
        ad = SleuthKitMmlsAdapter()
        out, code = (FIX / f"{name}.out").read_bytes(), int((FIX / f"{name}.exit").read_text().strip())
        res = RunResult(["mmls", "-t", "dos", "-i", "raw", "<IMG>"], code, None, out, (FIX / f"{name}.stderr").read_bytes(), False, False, 0.0, True)
        parsed = ad.parse_with_input(res, str(self.imgs[name]))
        self.assertFalse(parsed.failed, parsed.error)
        rec = self.svc.repo.get_evidence(ev)
        run_id, now = str(uuid.uuid4()), self.svc.clock()
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in parsed.observations]
        run = AnalysisRun(run_id, rec.case_id, rec.id, ad.name, "4.14.0 (recorded fixture)", "recorded", ad.adapter_version, "completed", self.alice, now, now,
                          rec.sha256, rec.sha256, list(res.argv), code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))

    def compute_graph(self, case=None, who="alice"):
        case = case or self.case
        self.start()
        r = self.call("POST", f"/v1/cases/{case}/graph/requests", who, json={})
        self.assertEqual(r.status_code, 202, r.text)
        st = self.wait_for(lambda: (lambda s: s if s["state"] != "pending" else None)(self.call("GET", f"/v1/graph/requests/{r.json()['id']}", who).json()),
                           "the graph worker", 30)
        self.assertEqual(st["state"], "succeeded", st)
        self.stop_worker()

    def partitions_of(self, ev, case=None):
        arts = self.svc.repo.artifacts_for_case(case or self.case, type="disk_partition", evidence_id=ev)
        return sorted(arts, key=lambda a: a.attrs["start_sector"])

    def disk_with_graph(self):
        ev = self.upload_disk()
        self.record_recorded_mmls(ev)
        self.compute_graph()
        return ev

    def fake_call(self, requested_by=None, case=None):
        return SimpleNamespace(requested_by=requested_by or self.alice, scope=Scope(case or self.case), task_id="", emit=None,
                               cancel=CancelToken(), deadline=10 ** 12, services=None)

    # -- discovery and selection -------------------------------------------------------------------------------------------------------
    def test_discover_lists_the_graph_partitions_as_traceable_observations(self):
        """FIXTURE (recorded real mmls + real graph worker + real engine runner)"""
        ev = self.disk_with_graph()
        rid = self.submit_for(ev, [discover(ev)])
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done)
        t = self.tasks_of(rid)["disc"]
        res = t["result"]["result"]
        self.assertEqual(res["status"], "ok")
        got = res["output"]["partitions"]
        self.assertEqual([p["start_sector"] for p in got], [fx.P1, fx.P2])
        self.assertEqual([p["artifact_id"] for p in got], [a.id for a in self.partitions_of(ev)])
        self.assertEqual(len(res["items"]), 2)
        sha = self.svc.repo.get_evidence(ev).sha256
        self.assertTrue(all(r["sha256"] == sha for r in res["evidence_refs"]))
        self.assertEqual(res["provenance"][0]["tool"], "graph.partitions")
        self.assertTrue(self.svc.repo.verify_engine_task_chain(t["id"]))

    def test_non_partitioned_evidence_yields_no_partitions_and_the_dependent_task_fails_honestly(self):
        """FIXTURE: a PDF has no partition artifacts; nothing is invented; the dependent fls task cannot resolve its input and does not run."""
        rid = self.submit([discover(self.ev), entries(self.ev, 0)])["id"]
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "failed")
        ts = self.tasks_of(rid)
        self.assertEqual(ts["disc"]["result"]["result"]["status"], "partial")
        self.assertEqual(ts["disc"]["result"]["result"]["output"]["count"], 0)
        self.assertTrue(ts["disc"]["result"]["result"]["warnings"])
        self.assertEqual(ts["fls"]["state"], "failed")
        self.assertIsNone(ts["fls"]["result"])
        self.assertEqual(self.jobs(FLS), [])

    def test_dependency_ordering_discover_runs_before_the_partition_task_and_a_missing_tool_is_reported(self):
        """FIXTURE + INTEGRATION: the fls task consumes discover's output; with no fls on the worker it is rejected as unavailable and NO job is created."""
        if HAVE_TSK:
            self.skipTest("fls is installed: this environment-specific outcome is covered by the REAL-TSK test")
        ev = self.disk_with_graph()
        self.start()                                                        # a worker reports: fls is missing_dependency (not worker_unavailable)
        rid = self.submit_for(ev, [discover(ev), entries(ev, 1)])
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "failed")
        ts = self.tasks_of(rid)
        self.assertEqual(ts["disc"]["state"], "completed")
        self.assertEqual((ts["fls"]["state"], ts["fls"]["error_code"]), ("failed", "task_rejected"))
        self.assertLess(ts["disc"]["finished_at"], ts["fls"]["finished_at"] + "z")
        self.assertEqual(self.jobs(FLS), [])
        st = self.call("GET", "/v1/engine/tools/analysis.sleuthkit_fls_partition/status", "alice").json()
        self.assertEqual(st["status"], "missing_dependency")

    # -- validation / scope / authorization -------------------------------------------------------------------------------------------
    def test_partition_artifact_scope_is_enforced_by_the_submission_validation(self):
        """FIXTURE + the real validation `submit` runs once the tool is available: another case, another evidence item, missing, malformed,
        a non-partition tool. (Calling the validator directly: without fls the submit path stops earlier, at tool availability.)"""
        ev = self.disk_with_graph()
        mine = self.partitions_of(ev)[0]
        other_case = self.call("POST", "/v1/cases", "bob", json={"name": "B", "description": ""}).json()["id"]
        bob_ev = self.upload_disk(case=other_case, who="bob")
        self.record_recorded_mmls(bob_ev)
        self.compute_graph(other_case, "bob")
        bobs = self.partitions_of(bob_ev, other_case)[0]
        other_ev = self.upload_disk("two_ext4")                           # same bytes, second evidence item in the SAME case
        self.record_recorded_mmls(other_ev)
        rec, rec2 = self.svc.repo.get_evidence(ev), self.svc.repo.get_evidence(other_ev)
        self.svc._check_partition_request(self.alice, rec, FLS, mine.id)                       # the valid one passes
        for art, r in ((bobs.id, rec), (mine.id, rec2), ("nope", rec), ("../x", rec), (None, rec), ("x" * 200, rec)):
            with self.assertRaises(ValidationError, msg=str((art, r.id))):
                self.svc._check_partition_request(self.alice, r, FLS, art)

    def test_executor_reports_an_unavailable_partition_tool_as_failure_and_queues_nothing(self):
        """INTEGRATION: the engine executor against the real service when no worker has fls: tool_unavailable, no job, never success."""
        if HAVE_TSK:
            self.skipTest("fls is installed: this outcome does not apply")
        ev = self.disk_with_graph()
        self.start()
        from argus_core.engine.builtin import _via_worker
        with self.assertRaises(ToolFailed) as cm:
            _via_worker(self.svc, self.fake_call(), {"evidence_id": ev, "partition_artifact_id": self.partitions_of(ev)[0].id}, FLS, True)
        self.assertEqual(cm.exception.code, "tool_unavailable")
        self.assertEqual(self.jobs(FLS), [])

    def test_requester_without_access_is_refused_by_the_discovery_tool(self):
        """FIXTURE: the engine re-checks the requesting user at the tool boundary."""
        ev = self.disk_with_graph()
        bob = "user:" + self.svc.repo.get_user_by_name("bob").subject_id
        spec = self.svc.engine_registries()[1].get("graph.partitions")
        with self.assertRaises(ToolFailed) as cm:
            spec.executor(self.fake_call(requested_by=bob), {"evidence_id": ev})
        self.assertEqual(cm.exception.code, "requester_not_authorized")

    def test_partition_jobs_are_deduplicated_per_partition_by_the_real_queue(self):
        """INTEGRATION (real queue/SQL, repository level because the service refuses to queue a tool no worker has): same partition twice -> one
        active job; another partition -> a second job. This is the guard the engine's adoption logic relies on."""
        from argus_core.models import AnalysisJob
        ev = self.disk_with_graph()
        p1, p2 = self.partitions_of(ev)
        rec = self.svc.repo.get_evidence(ev)

        def submit(art):
            job = AnalysisJob(str(uuid.uuid4()), rec.case_id, ev, FLS, self.svc.registry.get(FLS).profile, self.alice, self.svc.clock(), 3, art)
            view, created, _ = self.svc.repo.submit_job(job, max_queued=100)
            return view, created
        (v1, c1), (v1b, c1b), (v2, c2) = submit(p1.id), submit(p1.id), submit(p2.id)
        self.assertEqual((c1, c1b, c2), (True, False, True))
        self.assertEqual(v1.job.id, v1b.job.id)
        self.assertNotEqual(v1.job.id, v2.job.id)
        self.assertEqual({j.job.partition_artifact_id for j in self.jobs(FLS)}, {p1.id, p2.id})

    # -- real Sleuth Kit -----------------------------------------------------------------------------------------------------------------
    @unittest.skipUnless(HAVE_TSK, "mmls/fls (The Sleuth Kit) are NOT installed: REAL-TSK partition chain NOT run")
    def test_real_tsk_chain_mmls_graph_discover_fls(self):
        """REAL-TSK: engine mmls task -> graph -> discover -> engine fls task per partition, all through the worker queue."""
        self.start()
        ev = self.upload_disk(unique=True)
        rid = self.submit_for(ev, [{"node": "mm", "capability": "disk.partitions.list", "inputs": {"evidence_id": ev},
                                    "tools": ["analysis.sleuthkit_mmls"], "permissions": ["analysis.run", "evidence.open_for_analysis"]}])
        self.assertEqual(self.runner().run_request(rid)["status"], "completed")
        self.stop_worker()
        self.compute_graph()
        self.start()
        rid = self.submit_for(ev, [discover(ev), entries(ev, 0), entries(ev, 1, node="fls2")])
        self.assertEqual(self.runner().run_request(rid)["status"], "completed")
        ts = self.tasks_of(rid)
        names = {i["data"]["key"] for t in ("fls", "fls2") for i in ts[t]["result"]["result"]["items"] if "data" in i}
        self.assertTrue(names, "fls reported no entries")
        self.assertEqual(len([j for j in self.svc.repo.jobs_for_evidence(ev) if j.job.tool == FLS]), 2)      # per evidence: the database is shared between tests

    # -- helper --------------------------------------------------------------------------------------------------------------------------
    def submit_for(self, ev, tasks):
        r = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice", json={"tasks": tasks, "evidence_ids": [ev]})
        self.assertEqual(r.status_code, 202, r.text)
        return r.json()["id"]

    def jobs(self, tool=FLS):
        return [self.svc.repo.get_job(r[0]) for r in self.svc.repo._fetchall("SELECT id FROM analysis_jobs WHERE tool=?", (tool,))]


for _n in dir(tw.WorkerBackedEngine):          # inherited helpers only: the qpdf/worker tests live (and run) in test_engine_worker
    if _n.startswith("test_"):
        setattr(PartitionEngine, _n, None)

if __name__ == "__main__":
    unittest.main()
