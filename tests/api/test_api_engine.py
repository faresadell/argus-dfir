"""Agent & tool engine over REAL HTTP (uvicorn, real password sessions): discovery, submission, execution by a real EngineRunner, results,
cancellation, history and authorization. Execution is done by the runner (the API never executes), exactly as in deployment."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

H = {"Content-Type": "application/octet-stream"}


def tasks(ev):
    return [{"node": "describe", "capability": "evidence.describe", "inputs": {"evidence_id": ev}, "tools": ["evidence.describe"],
             "permissions": ["case.read"]},
            {"node": "verify", "capability": "evidence.verify_integrity", "inputs": {"evidence_id": ev}, "depends_on": ["describe"],
             "tools": ["evidence.verify"], "permissions": ["evidence.verify"]}]


class EngineApi(ApiTestCase):
    def setUp(self):
        r = self.call("POST", "/v1/cases", "alice", json={"name": "E", "description": ""})
        self.case = r.json()["id"]
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=b"engine api evidence " * 500, headers=H, params={"filename": "e.bin"})
        self.assertEqual(up.status_code, 201, up.text)
        self.ev = up.json()["id"]
        self.sha = up.json()["sha256"]

    def runner(self):
        return EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="api-test-runner",
                            clock=self.svc.clock, retry_backoff_s=0.01)

    def submit(self, who="alice", body=None):
        return self.call("POST", f"/v1/cases/{self.case}/engine/requests", who,
                         json=body if body is not None else {"tasks": tasks(self.ev), "evidence_ids": [self.ev]})

    def test_discovery(self):
        r = self.call("GET", "/v1/engine/agents", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        registered = {a.spec.id for a in self.svc.engine_registries()[0].all()}
        self.assertEqual({a["id"] for a in r.json()}, registered)       # API discovery == the registry
        self.assertTrue({"evidence.agent", "analysis.agent", "pdf.agent"} <= registered)
        self.assertEqual({a["id"] for a in self.call("GET", "/v1/engine/agents", "alice", params={"capability": "evidence.describe"}).json()},
                         {"evidence.agent"})
        t = self.call("GET", "/v1/engine/tools", "alice").json()
        self.assertIn("evidence.verify", {x["id"] for x in t})
        st = self.call("GET", "/v1/engine/tools/analysis.qpdf/status", "alice")
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.json()["status"], "worker_unavailable")           # worker mode, and no worker has reported
        self.assertIn("no worker has reported", st.json()["detail"])
        self.assertEqual(self.call("GET", "/v1/engine/tools/nope/status", "alice").status_code, 404)
        self.assertEqual(self.call("GET", "/v1/engine/tools/evidence.verify/status", "alice").json()["status"], "available")

    def test_authentication_and_roles(self):
        for path in ("/v1/engine/agents", "/v1/engine/tools", "/v1/engine/tools/evidence.verify/status"):
            self.assertEqual(self.call("GET", path).status_code, 401, path)
            self.assertEqual(self.call("GET", path, "root.admin").status_code, 403, path)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/requests", json={"tasks": tasks(self.ev)}).status_code, 401)
        self.assertEqual(self.submit("root.admin").status_code, 403)
        self.assertEqual(self.submit("bob").status_code, 403)                  # bob is not a member of alice's case

    def test_strict_validation(self):
        base = {"tasks": tasks(self.ev), "evidence_ids": [self.ev]}
        bad = [{}, {"tasks": []}, {**base, "extra": 1}, {"tasks": [{"node": "a", "capability": "evidence.describe", "bogus": 1}]},
               {"tasks": [{"node": "a", "capability": "evidence.describe", "timeout_s": 100000}]},
               {"tasks": [{"node": "a", "capability": "evidence.describe", "max_attempts": 9}]},
               {"tasks": [{"node": "a", "capability": "evidence.describe", "inputs": "x"}]}]
        for b in bad:
            self.assertEqual(self.submit(body=b).status_code, 422, b)
        # semantic rejections: 4xx with a stable error, nothing recorded
        sem = [{"tasks": [{"node": "a", "capability": "memory.process.list"}]},
               {"tasks": [{"node": "a", "capability": "evidence.describe", "inputs": {"evidence_id": "x"}, "tools": ["evidence.nope"]}]},
               {"tasks": [{"node": "a", "capability": "evidence.describe", "inputs": {"evidence_id": self.ev}, "permissions": ["user.manage"]}],
                "evidence_ids": [self.ev]},
               {"tasks": tasks(self.ev), "evidence_ids": ["not-a-real-evidence-id"]}]
        for b in sem:
            r = self.submit(body=b)
            self.assertEqual(r.status_code, 422, (b, r.text))
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/engine/requests", "alice").json(), [])

    def test_submit_run_results_history(self):
        r = self.submit()
        self.assertEqual(r.status_code, 202, r.text)
        req = r.json()
        self.assertEqual((req["status"], req["case_id"], len(req["tasks"])), ("queued", self.case, 2))
        self.assertNotIn("lease_owner", r.text)
        # the API process did not execute anything
        self.assertEqual({t["state"] for t in self.call("GET", f"/v1/engine/requests/{req['id']}", "alice").json()["tasks"]}, {"queued"})
        done = self.runner().run_request(req["id"])
        self.assertEqual(done["status"], "completed")
        got = self.call("GET", f"/v1/engine/requests/{req['id']}", "alice").json()
        self.assertEqual(got["status"], "completed")
        self.assertEqual([f["basis"][0]["sha256"] for f in got["result"]["findings"]], [self.sha])
        self.assertEqual(got["result"]["hypotheses"], [])
        self.assertNotIn("storage", self.call("GET", f"/v1/engine/requests/{req['id']}", "alice").text.lower().replace("storage_", "x"))
        task_id = [t["id"] for t in got["tasks"] if t["node"] == "verify"][0]
        t = self.call("GET", f"/v1/engine/tasks/{task_id}", "alice").json()
        self.assertEqual((t["state"], t["agent_id"], t["event_chain_valid"]), ("completed", "evidence.agent", True))
        self.assertEqual(t["result"]["result"]["provenance"][0]["tool"], "evidence.verify")
        self.assertIn("tool.authorization", [e["event"] for e in t["events"]])
        hist = self.call("GET", f"/v1/cases/{self.case}/engine/requests", "alice").json()
        self.assertEqual([h["id"] for h in hist], [req["id"]])
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/engine/requests", "alice", params={"limit": "0"}).status_code, 422)
        # authorization on reads
        for path in (f"/v1/engine/requests/{req['id']}", f"/v1/engine/tasks/{task_id}", f"/v1/cases/{self.case}/engine/requests"):
            self.assertEqual(self.call("GET", path, "bob").status_code, 403, path)
            self.assertEqual(self.call("GET", path, "root.admin").status_code, 403, path)
            self.assertEqual(self.call("GET", path).status_code, 401, path)

    def test_cancel(self):
        req = self.submit().json()
        self.assertEqual(self.call("POST", f"/v1/engine/requests/{req['id']}/cancel", "bob").status_code, 403)
        r = self.call("POST", f"/v1/engine/requests/{req['id']}/cancel", "alice", json={})
        self.assertEqual(r.status_code, 202, r.text)
        self.assertTrue(r.json()["cancel_requested"])
        self.assertEqual(self.runner().run_request(req["id"])["status"], "cancelled")
        final = self.call("GET", f"/v1/engine/requests/{req['id']}", "alice").json()
        self.assertEqual({t["state"] for t in final["tasks"]}, {"cancelled"})
        self.assertEqual(self.call("POST", f"/v1/engine/requests/{req['id']}/cancel", "alice", json={}).json()["status"], "cancelled")
        self.assertEqual(self.call("POST", "/v1/engine/requests/does-not-exist/cancel", "alice", json={}).status_code, 403)   # unknown ids look like forbidden ones: no enumeration

    def test_openapi_lists_engine_operations(self):
        spec = self.call("GET", "/v1/openapi.json").json()
        ops = {o["operationId"] for p in spec["paths"].values() for o in p.values()}
        self.assertTrue({"engine_agents", "engine_tools", "engine_tool_status", "engine_submit", "engine_requests", "engine_request_get",
                         "engine_cancel", "engine_task_get", "engine_investigate", "engine_report", "engine_finding_review", "engine_finding_reviews"} <= ops)


if __name__ == "__main__":
    unittest.main()
