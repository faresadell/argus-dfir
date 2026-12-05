"""Graph computation as an ENGINE task (`graph.agent` / `graph.compute`) inside the mmls -> graph -> discover -> fls DAG.
Execution classes:
  FIXTURE     - recorded real mmls output replayed through the real adapter parser and recorded as an analysis run (TSK is not installed here);
                everything after that is real: engine runner, real graph worker thread computing the graph, real graph tables.
  INTEGRATION - real service/queue/runner; where a worker OUTCOME must be forced (graph failure) it is written through the real repository API
                exactly as the worker writes it - marked in the docstring.
  REAL-TSK    - needs mmls+fls; SKIPPED (not passed) here.
No mock replaces the engine, the graph pipeline or the repositories."""
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_engine_partition as tp  # noqa: E402
import test_engine_worker as tw  # noqa: E402

from argus_core.engine.contracts import CancelToken, Scope, ToolFailed  # noqa: E402
from argus_core.graph.model import GraphRun  # noqa: E402

FLS = tp.FLS


def graph(ev, node="graph", **extra):
    t = {"node": node, "capability": "graph.compute", "inputs": {"evidence_id": ev}, "tools": ["graph.compute"], "permissions": ["graph.request"]}
    t.update(extra)
    return t


def discover_after(ev, graph_node="graph", **extra):
    t = tp.discover(ev, depends_on=[graph_node], input_refs={"graph_run_id": {"node": graph_node, "path": "/output/run_id"}})
    t.update(extra)
    return t


class GraphTask(tp.PartitionEngine):
    def graph_requests(self, case=None):
        return [r[0] for r in self.svc.repo._fetchall("SELECT id FROM graph_requests WHERE case_id=?", (case or self.case,))]

    def stale_worker(self):
        self.stale_worker_report(tool=None)                      # a worker reported (graph computation is 'available') and then stopped: nothing
                                                                 # computes. No PDF adapter is involved, so qpdf's presence is irrelevant here.
        self.assertEqual(self.svc.engine_graph_state()[0], "available")

    # -- contract ----------------------------------------------------------------------------------------------------------------------
    def test_contract_agent_tool_and_schema(self):
        """INTEGRATION"""
        agents = {a["id"]: a for a in self.call("GET", "/v1/engine/agents", "alice").json()}
        a = agents["graph.agent"]
        self.assertEqual([c["name"] for c in a["capabilities"]], ["graph.compute"])
        self.assertIn("tool.invoke:graph.compute", a["permissions"])
        self.assertFalse(a["ai_assisted"])
        self.assertEqual(a["capabilities"][0]["input_schema"]["required"], ["evidence_id"])
        tools = {t["id"]: t for t in self.call("GET", "/v1/engine/tools", "alice").json()}
        self.assertIn("graph.compute", tools)
        self.assertIn("graph.request", tools["graph.compute"]["permissions"])
        bad = self.call("POST", f"/v1/cases/{self.case}/engine/requests", "alice",
                        json={"tasks": [graph(self.ev, inputs={"evidence_id": self.ev, "params": {"x": 1}})], "evidence_ids": [self.ev]})
        self.assertGreaterEqual(bad.status_code, 400)            # additionalProperties are refused, not ignored
        self.assertEqual(self.graph_requests(), [])

    # -- the real DAG ------------------------------------------------------------------------------------------------------------------
    def test_graph_runs_in_the_engine_between_recorded_mmls_and_discover(self):
        """FIXTURE + real graph worker + real engine runner: graph -> discover, with discover consuming graph's run id by output reference."""
        ev = self.upload_disk()
        self.record_recorded_mmls(ev)
        self.start()
        rid = self.submit_for(ev, [graph(ev), discover_after(ev)])
        done = self.runner().run_request(rid)
        self.assertEqual(done["status"], "completed", done)
        ts = self.tasks_of(rid)
        g, d = ts["graph"]["result"]["result"], ts["disc"]["result"]["result"]
        self.assertEqual(g["status"], "ok")
        self.assertEqual(d["output"]["graph_run_id"], g["output"]["run_id"])              # the validated output reference
        self.assertEqual(g["output"]["evidence_partition_artifacts"], 2)
        self.assertEqual([p["start_sector"] for p in d["output"]["partitions"]], [tp.fx.P1, tp.fx.P2])
        self.assertLessEqual(ts["graph"]["finished_at"], ts["disc"]["started_at"])        # real dependency order
        self.assertEqual(len(self.graph_requests()), 1)
        st = self.svc.repo.graph_request_state(g["output"]["request_id"])
        self.assertEqual((st["state"], st["run"].id), ("succeeded", g["output"]["run_id"]))
        self.assertIn("tool.graph_requested", self.events(ts["graph"]))
        sha = self.svc.repo.get_evidence(ev).sha256
        self.assertTrue(all(r["sha256"] == sha for r in g["evidence_refs"]))
        self.assertTrue(self.svc.repo.verify_engine_task_chain(ts["graph"]["id"]))

    def test_full_chain_without_fls_stops_honestly_at_the_missing_tool(self):
        """FIXTURE + INTEGRATION: graph -> discover -> fls; fls is missing on the worker so that task is rejected, no fls job exists."""
        if tp.HAVE_TSK:
            self.skipTest("fls installed: covered by the REAL-TSK test")
        ev = self.upload_disk()
        self.record_recorded_mmls(ev)
        self.start()
        rid = self.submit_for(ev, [graph(ev), discover_after(ev), tp.entries(ev, 1, after="disc")])
        self.assertEqual(self.runner().run_request(rid)["status"], "failed")
        ts = self.tasks_of(rid)
        self.assertEqual((ts["graph"]["state"], ts["disc"]["state"]), ("completed", "completed"))
        self.assertEqual((ts["fls"]["state"], ts["fls"]["error_code"]), ("failed", "task_rejected"))
        self.assertEqual(self.jobs(FLS), [])

    def test_missing_partitions_are_reported_honestly(self):
        """FIXTURE: a PDF: the graph computes, no partition artifact exists, discover is partial with a warning, fls cannot resolve its input."""
        self.start()
        rid = self.submit([graph(self.ev), discover_after(self.ev), tp.entries(self.ev, 0, after="disc")])["id"]
        self.assertEqual(self.runner().run_request(rid)["status"], "failed")
        ts = self.tasks_of(rid)
        self.assertEqual(ts["graph"]["result"]["result"]["output"]["evidence_partition_artifacts"], 0)
        d = ts["disc"]["result"]["result"]
        self.assertEqual((d["status"], d["output"]["count"]), ("partial", 0))
        self.assertTrue(d["warnings"])
        self.assertEqual(ts["fls"]["state"], "failed")
        self.assertEqual(self.jobs(FLS), [])

    # -- references / scope / authorization -------------------------------------------------------------------------------------------
    def test_discover_rejects_a_foreign_or_unknown_graph_run_reference(self):
        """FIXTURE: a graph run of ANOTHER case, and a made-up id, are refused as invalid input."""
        ev = self.disk_with_graph()
        other = self.call("POST", "/v1/cases", "bob", json={"name": "B", "description": ""}).json()["id"]
        bob_ev = self.upload_disk(case=other, who="bob")
        self.record_recorded_mmls(bob_ev)
        self.compute_graph(other, "bob")
        foreign = self.svc.repo.graph_runs_for_case(other)[0].id
        spec = self.svc.engine_registries()[1].get("graph.partitions")
        for bad in (foreign, str(uuid.uuid4()), "../x"):
            with self.assertRaises(ToolFailed) as cm:
                spec.executor(self.fake_call(), {"evidence_id": ev, "graph_run_id": bad})
            self.assertEqual(cm.exception.code, "invalid_input", bad)
        good = self.svc.repo.graph_runs_for_case(self.case)[-1].id
        self.assertEqual(spec.executor(self.fake_call(), {"evidence_id": ev, "graph_run_id": good})["count"], 2)

    def test_requester_without_access_cannot_make_a_graph_request(self):
        """INTEGRATION: the tool re-checks the requesting user; nothing is queued."""
        ev = self.upload_disk()
        bob = "user:" + self.svc.repo.get_user_by_name("bob").subject_id
        spec = self.svc.engine_registries()[1].get("graph.compute")
        with self.assertRaises(ToolFailed) as cm:
            spec.executor(self.fake_call(requested_by=bob), {"evidence_id": ev})
        self.assertEqual(cm.exception.code, "requester_not_authorized")
        self.assertEqual(self.graph_requests(), [])

    def test_evidence_outside_the_case_scope_is_refused(self):
        """INTEGRATION"""
        other = self.call("POST", "/v1/cases", "alice", json={"name": "O", "description": ""}).json()["id"]
        r = self.call("POST", f"/v1/cases/{other}/engine/requests", "alice", json={"tasks": [graph(self.ev)], "evidence_ids": [self.ev]})
        self.assertGreaterEqual(r.status_code, 400)
        self.assertEqual(self.graph_requests(other), [])

    # -- failures ----------------------------------------------------------------------------------------------------------------------
    def test_tool_unavailable_without_a_worker_and_nothing_is_requested(self):
        """INTEGRATION"""
        ttl, self.svc.worker_report_ttl_s = self.svc.worker_report_ttl_s, 0
        try:
            rid = self.submit([graph(self.ev)])["id"]
            self.assertEqual(self.runner().run_request(rid)["status"], "failed")
        finally:
            self.svc.worker_report_ttl_s = ttl
        t = self.tasks_of(rid)["graph"]
        self.assertEqual((t["state"], t["error_code"]), ("failed", "task_rejected"))
        self.assertEqual(self.graph_requests(), [])

    def test_graph_failure_fails_the_task_and_its_dependents(self):
        """INTEGRATION (worker outcome written through the real repository API, exactly as the worker records a final failure)"""
        self.stale_worker()
        rid = self.submit([graph(self.ev), discover_after(self.ev)])["id"]
        th, out = self.run_bg(rid)
        req = self.wait_for(lambda: self.graph_requests(), "the graph request")[0]
        now = self.svc.clock()
        self.svc._anchor(self.svc.repo.record_graph_failure(GraphRun(str(uuid.uuid4()), req, self.case, "w", "failed", now, now, {}, "0" * 64, {}, {}, [],
                                                                  "final:test_forced_failure")))
        th.join(30)
        self.assertFalse(th.is_alive())
        ts = self.tasks_of(rid)
        self.assertEqual((ts["graph"]["state"], ts["graph"]["error_code"]), ("failed", "graph_failed"))
        self.assertIsNone(ts["graph"]["result"])
        self.assertEqual(ts["disc"]["error_code"], "dependency_failed")

    def test_cancellation_stops_waiting_and_is_recorded_honestly(self):
        """INTEGRATION: graph requests cannot be cancelled once queued; the engine stops waiting and records that."""
        self.stale_worker()
        rid = self.submit([graph(self.ev)])["id"]
        th, out = self.run_bg(rid)
        self.wait_for(lambda: self.graph_requests(), "the graph request")
        self.assertEqual(self.call("POST", f"/v1/engine/requests/{rid}/cancel", "alice", json={}).status_code, 202)
        th.join(30)
        t = self.tasks_of(rid)["graph"]
        self.assertEqual(t["state"], "cancelled")
        self.assertIn("tool.graph_wait_abandoned", self.events(t))
        self.assertEqual(len(self.graph_requests()), 1)

    def test_timeout(self):
        """INTEGRATION"""
        self.stale_worker()
        rid = self.submit([graph(self.ev, timeout_s=2, max_attempts=1)])["id"]
        self.assertEqual(self.runner().run_request(rid)["status"], "failed")
        t = self.tasks_of(rid)["graph"]
        self.assertEqual(t["state"], "timed_out")
        self.assertIn("tool.graph_wait_abandoned", self.events(t))

    def test_recovery_adopts_the_request_a_previous_attempt_made(self):
        """INTEGRATION then real graph worker: no second graph request."""
        ev = self.upload_disk()
        self.record_recorded_mmls(ev)
        rid = self.submit_for(ev, [graph(ev)])
        task = self.tasks_of(rid)["graph"]
        gr = self.svc._request_graph_as(self.alice, self.case)["request"].id
        self.svc.repo.engine_log_event(task["id"], at=self.svc.clock(), actor="engine:previous-runner", event="tool.graph_requested",
                                       details={"request_id": gr, "case_id": self.case})
        self.start()
        self.assertEqual(self.runner().run_request(rid)["status"], "completed")
        self.assertEqual(self.graph_requests(), [gr])
        self.assertIn("tool.graph_adopted", self.events(self.tasks_of(rid)["graph"]))

    # -- real TSK ----------------------------------------------------------------------------------------------------------------------
    @unittest.skipUnless(tp.HAVE_TSK, "mmls/fls (The Sleuth Kit) are NOT installed: REAL-TSK mmls -> graph -> discover -> fls NOT run")
    def test_real_tsk_one_request_mmls_graph_discover_fls(self):
        """REAL-TSK: the whole chain is ONE engine request."""
        self.start()
        ev = self.upload_disk()
        mm = {"node": "mm", "capability": "disk.partitions.list", "inputs": {"evidence_id": ev}, "tools": ["analysis.sleuthkit_mmls"],
              "permissions": ["analysis.run", "evidence.open_for_analysis"]}
        rid = self.submit_for(ev, [mm, graph(ev, depends_on=["mm"]), discover_after(ev), tp.entries(ev, 0, after="disc"), tp.entries(ev, 1, node="fls2", after="disc")])
        self.assertEqual(self.runner().run_request(rid)["status"], "completed")
        ts = self.tasks_of(rid)
        self.assertTrue(ts["fls"]["result"]["result"]["items"])
        self.assertEqual(len(self.jobs(FLS)), 2)


for _n in dir(tp.PartitionEngine):
    if _n.startswith("test_"):
        setattr(GraphTask, _n, None)

if __name__ == "__main__":
    unittest.main()
