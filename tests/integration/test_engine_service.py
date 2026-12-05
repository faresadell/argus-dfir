"""Engine through EvidenceService: RBAC, case scoping, requester re-check, and REAL execution of the evidence tools and the qpdf adapter."""
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402
import support_files  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402
from argus_core.errors import AuthenticationError, AuthorizationError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402

from argus_core.analysis.runner import network_isolation_available  # noqa: E402
QPDF = shutil.which("qpdf") is not None and network_isolation_available()   # usable = on PATH and the worker can isolate it


def evidence_tasks(ev, with_qpdf=False):
    t = [{"node": "describe", "capability": "evidence.describe", "inputs": {"evidence_id": ev}, "tools": ["evidence.describe"],
          "permissions": ["case.read"]},
         {"node": "verify", "capability": "evidence.verify_integrity", "inputs": {"evidence_id": ev}, "depends_on": ["describe"],
          "tools": ["evidence.verify"], "permissions": ["evidence.verify"]}]
    if with_qpdf:
        t.append({"node": "pdf", "capability": "pdf.structure.inspect", "inputs": {"evidence_id": ev}, "depends_on": ["verify"],
                  "tools": ["analysis.qpdf"], "permissions": ["analysis.run", "evidence.open_for_analysis"],
                  "condition": {"node": "verify", "path": "/output/result", "equals": "match"}})
    return t


class EngineServiceBase(support.ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.pdf = support_files.make_pdf(self.src / "doc.pdf")
        self.rec = self.svc.ingest(self.examiner, self.case.id, self.pdf)
        self.runner = EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="runner-t", clock=self.svc.clock,
                                   max_parallel=2, retry_backoff_s=0.01)

    def submit(self, tasks, principal=None, evidence=None, **kw):
        return self.svc.submit_engine_request(principal or self.examiner, self.case.id,
                                              {"tasks": tasks, "evidence_ids": [self.rec.id] if evidence is None else evidence, **kw})

    def run_it(self, view):
        return self.runner.run_request(view["id"])


class DiscoveryAndRbac(EngineServiceBase):
    def test_discovery(self):
        agents = {a["id"]: a for a in self.svc.engine_list_agents(self.examiner)}
        registered = {a.spec.id for a in self.svc.engine_registries()[0].all()}
        self.assertEqual(set(agents), registered)                       # discovery is the registry, whatever is registered
        self.assertTrue({"evidence.agent", "analysis.agent"} <= registered)        # and the built-ins may not silently disappear
        self.assertEqual([c["name"] for c in agents["evidence.agent"]["capabilities"]], ["evidence.describe", "evidence.classify", "evidence.verify_integrity"])
        tools = {t["id"]: t for t in self.svc.engine_list_tools(self.examiner)}
        self.assertIn("evidence.verify", tools)
        self.assertEqual(tools["evidence.describe"]["availability"], "available")
        self.assertEqual({t["id"] for t in self.svc.engine_list_tools(self.examiner, "pdf.structure.inspect")}, {"analysis.qpdf"})
        self.assertEqual(self.svc.engine_tool_status(self.examiner, "analysis.qpdf")["status"], "available" if QPDF else "missing_dependency")
        self.assertEqual(self.svc.engine_tool_status(self.examiner, "analysis.exiftool")["status"],
                         "available" if shutil.which("exiftool") and network_isolation_available() else "missing_dependency")
        # partition adapters are reported by their real probe: available only where mmls is actually installed
        self.assertEqual(self.svc.engine_tool_status(self.examiner, "analysis.sleuthkit_mmls")["status"], "available" if shutil.which("mmls") and network_isolation_available() else "missing_dependency")

    def test_unauthenticated_and_unauthorised_roles_denied(self):
        for who in (self.admin, self.auth.authenticate({"username": "norole"})):
            with self.assertRaises(AuthorizationError):
                self.svc.engine_list_agents(who)
            with self.assertRaises(AuthorizationError):
                self.svc.submit_engine_request(who, self.case.id, {"tasks": evidence_tasks(self.rec.id)})
        with self.assertRaises(AuthenticationError):
            self.svc.engine_list_tools(None)
        with self.assertRaises(AuthenticationError):
            self.svc.submit_engine_request("examiner1", self.case.id, {"tasks": evidence_tasks(self.rec.id)})

    def test_case_membership_is_enforced(self):
        view = self.submit(evidence_tasks(self.rec.id))
        other_case = self.svc.create_case(self.examiner2, "other")
        stranger = self.auth.authenticate({"username": "examiner2"})
        self.svc.revoke_case_access(self.examiner, self.case.id, "u-ex2")
        with self.assertRaises(AuthorizationError):
            self.svc.get_engine_request(stranger, view["id"])
        with self.assertRaises(AuthorizationError):
            self.svc.cancel_engine_request(stranger, view["id"])
        with self.assertRaises(AuthorizationError):
            self.svc.submit_engine_request(stranger, self.case.id, {"tasks": evidence_tasks(self.rec.id)})
        with self.assertRaises(AuthorizationError):
            self.svc.get_engine_task(stranger, view["tasks"][0]["id"])
        self.assertEqual(self.svc.list_engine_requests(self.examiner2, other_case.id), [])

    def test_foreign_evidence_rejected_at_submission(self):
        other = self.svc.create_case(self.examiner2, "other")
        p = self.src / "other.pdf"
        support_files.make_pdf(p, title="other")
        foreign = self.svc.ingest(self.examiner2, other.id, p)
        with self.assertRaisesRegex(ValidationError, "not found in this case"):
            self.submit(evidence_tasks(foreign.id), evidence=[foreign.id])
        acts = [e.payload["action"] for e in self.svc.repo.audit_chain()]
        self.assertIn("engine_request_rejected", acts)

    def test_requester_cannot_delegate_permissions_it_lacks(self):
        with self.assertRaises(ValidationError):
            self.submit([{"node": "x", "capability": "evidence.describe", "inputs": {"evidence_id": self.rec.id}, "permissions": ["user.manage"]}])

    def test_unknown_tool_and_unavailable_capability(self):
        with self.assertRaises(ValidationError):
            self.submit([{"node": "x", "capability": "evidence.describe", "inputs": {"evidence_id": self.rec.id}, "tools": ["evidence.nope"]}])
        with self.assertRaises(ValidationError):
            self.submit([{"node": "x", "capability": "memory.process.list", "inputs": {}}])     # no such agent: nothing pretends to exist


class RealExecution(EngineServiceBase):
    def test_describe_verify_and_qpdf_end_to_end(self):
        if not QPDF:
            self.skipTest("qpdf not installed")
        view = self.submit(evidence_tasks(self.rec.id, with_qpdf=True))
        self.assertEqual(view["status"], "queued")
        done = self.run_it(view)
        self.assertEqual(done["status"], "completed", done["result"]["errors"])
        r = self.svc.get_engine_request(self.examiner, view["id"])
        self.assertEqual({t["node"]: t["state"] for t in r["tasks"]}, {"describe": "completed", "verify": "completed", "pdf": "completed"})
        res = r["result"]
        fnd = res["findings"]
        self.assertEqual(len(fnd), 1)
        self.assertEqual(fnd[0]["source"]["agent"], "evidence.agent")
        self.assertEqual(fnd[0]["basis"][0], {"evidence_id": self.rec.id, "sha256": self.rec.sha256})
        self.assertEqual(res["hypotheses"], [])                       # nothing here is an AI hypothesis, and none is invented
        pdf_obs = [o for o in res["observations"] if o["source"]["node"] == "pdf"]
        self.assertTrue(pdf_obs)
        self.assertTrue(all(o["basis"][0]["evidence_id"] == self.rec.id for o in pdf_obs))
        # the adapter really ran through the existing pipeline: an analysis run row exists and carries the engine actor
        runs = self.svc.list_runs(self.examiner, self.rec.id)
        self.assertEqual([(x.tool, x.status) for x in runs], [("qpdf", "completed")])
        self.assertTrue(runs[0].requested_by.startswith("engine:user:"))
        # provenance names the tool and version
        pdf_task = [t for t in self.svc.repo.list_engine_tasks(view["id"]) if t["node"] == "pdf"][0]
        prov = pdf_task["result"]["result"]["provenance"]
        self.assertEqual((prov[0]["tool"], prov[0]["version"]), ("analysis.qpdf", "1.1.0"))
        # history: every state change and tool call is in the task's chain and in the global audit chain
        task = self.svc.get_engine_task(self.examiner, pdf_task["id"])
        self.assertTrue(task["event_chain_valid"])
        names = [e["event"] for e in task["events"]]
        for needed in ("task.created", "task.validated", "task.assigned", "task.started", "tool.authorization", "tool.started", "tool.completed",
                       "task.completed"):
            self.assertIn(needed, names)
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        self.assertIn("engine.task.completed", [e.payload["action"] for e in self.svc.repo.audit_chain()])

    def test_tampered_evidence_is_reported_as_integrity_finding_and_blocks_analysis(self):
        if not QPDF:
            self.skipTest("qpdf not installed")
        support.tamper_byte(self.stored_path(self.rec), 5)
        view = self.submit(evidence_tasks(self.rec.id, with_qpdf=True))
        done = self.run_it(view)
        by = {t["node"]: t for t in self.svc.repo.list_engine_tasks(view["id"])}
        self.assertEqual(by["verify"]["state"], "completed")
        self.assertEqual(by["pdf"]["state"], "cancelled")             # condition verify==match not met: the adapter never ran on altered evidence
        self.assertEqual(by["pdf"]["error_code"], "condition_not_met")
        f = done["result"]["findings"][0]
        self.assertEqual((f["severity"], f["data"]["state"]), ("high", "quarantined"))
        self.assertEqual(self.svc.list_runs(self.examiner, self.rec.id), [])
        self.assertEqual(done["status"], "completed")

    def test_revoked_requester_gets_nothing_done(self):
        view = self.submit(evidence_tasks(self.rec.id), principal=self.examiner2)      # examiner2 is a granted member, not the creator
        self.svc.revoke_case_access(self.examiner, self.case.id, "u-ex2")
        done = self.run_it(view)
        self.assertEqual(done["status"], "failed")
        self.assertEqual({t["error_code"] for t in self.svc.repo.list_engine_tasks(view["id"])}, {"access_denied", "dependency_failed"})
        self.assertEqual(self.svc.repo.list_engine_tasks(view["id"])[0]["result"], None)

    def test_disabled_requester_gets_nothing_done(self):
        view = self.submit(evidence_tasks(self.rec.id))
        self.auth.disable("examiner1")
        done = self.run_it(view)
        self.assertEqual(done["status"], "failed")

    def test_cancel_before_run(self):
        view = self.submit(evidence_tasks(self.rec.id))
        v = self.svc.cancel_engine_request(self.examiner, view["id"])
        self.assertTrue(v["cancel_requested"])
        done = self.run_it(view)
        self.assertEqual(done["status"], "cancelled")
        self.assertEqual({t["state"] for t in self.svc.repo.list_engine_tasks(view["id"])}, {"cancelled"})

    def test_missing_tool_is_rejected_not_faked(self):
        if shutil.which("exiftool") and network_isolation_available():
            self.skipTest("exiftool is usable here")
        view = self.submit([{"node": "x", "capability": "file.metadata.extract", "inputs": {"evidence_id": self.rec.id}, "tools": ["analysis.exiftool"],
                             "permissions": ["analysis.run", "evidence.open_for_analysis"]}])
        done = self.run_it(view)
        self.assertEqual(done["status"], "failed")
        self.assertEqual(self.svc.repo.list_engine_tasks(view["id"])[0]["error_code"], "task_rejected")        # the agent refuses a task whose tool is unavailable


if __name__ == "__main__":
    unittest.main()


class RunPendingAndCli(EngineServiceBase):
    def test_run_pending_is_bounded_and_runs_real_work(self):
        a = self.submit(evidence_tasks(self.rec.id))
        b = self.submit(evidence_tasks(self.rec.id))
        done = self.svc.engine_run_pending(self.examiner, 1)
        self.assertEqual([d["status"] for d in done], ["completed"])
        self.assertEqual(self.svc.get_engine_request(self.examiner, b["id"])["status"], "queued")          # the bound was respected
        self.assertEqual(len(self.svc.engine_run_pending(self.examiner, 5)), 1)
        self.assertEqual(self.svc.engine_run_pending(self.examiner, 5), [])
        for bad in (0, 101, True, "1"):
            with self.assertRaises(ValidationError):
                self.svc.engine_run_pending(self.examiner, bad)
        with self.assertRaises(AuthorizationError):
            self.svc.engine_run_pending(self.admin, 1)
