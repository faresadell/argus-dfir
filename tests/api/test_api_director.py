"""Rule-based Director over REAL HTTP (uvicorn, real password sessions): goals, goal submission, budget refusal, progress, authorization.
Execution is done by the runner, as in deployment."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

H = {"Content-Type": "application/octet-stream"}
AUTH_LOG = (b"2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            b"2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n")


class DirectorApi(ApiTestCase):
    def setUp(self):
        r = self.call("POST", "/v1/cases", "alice", json={"name": "D", "description": ""})
        self.case = r.json()["id"]
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=AUTH_LOG, headers=H, params={"filename": "auth.log"})
        self.assertEqual(up.status_code, 201, up.text)
        self.ev = up.json()["id"]

    def runner(self):
        return EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="api-test-runner",
                            clock=self.svc.clock, retry_backoff_s=0.01)

    def submit(self, who="alice", **body):
        return self.call("POST", f"/v1/cases/{self.case}/engine/director", who, json={"evidence_ids": [self.ev], **body})

    def test_full_triage_verifies_multi_source_report(self):
        from synthetic_evidence import LOG, PCAP
        ids = []
        for name, data in (("synthetic-auth.log", LOG.encode()), ("synthetic-capture.pcap", PCAP)):
            r = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=data, headers=H, params={"filename": name})
            self.assertEqual(r.status_code, 201, r.text)
            ids.append(r.json()["id"])
        run = self.call("POST", f"/v1/cases/{self.case}/engine/director", "alice",
                        json={"evidence_ids": ids, "goal": "full_triage", "budget": {"max_tasks": 78}}).json()
        self.assertEqual(self.runner().run_request(run["id"])["status"], "completed")
        check = self.call("GET", f"/v1/engine/requests/{run['id']}/verification", "alice").json()
        self.assertGreater(check["checked"], 0)
        self.assertEqual(check["verdict"], "passed", check["problems"])

    def test_preview_is_case_scoped_and_never_queues(self):
        base = f"/v1/cases/{self.case}/engine"
        path = base + "/director/preview"
        body = {"evidence_ids": [self.ev], "objective": "Linux authentication", "budget": {"max_attempts": 3}}
        r = self.call("POST", path, "alice", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        preview = r.json()
        self.assertEqual(preview["goal"], "linux_triage")
        self.assertTrue(preview["tasks"])
        self.assertTrue(all(t["agents"] for t in preview["tasks"]))
        self.assertEqual(self.call("POST", path, "alice", json=dict(body, budget={"max_tasks": 1})).status_code, 422)
        self.assertIn(self.call("POST", path, "bob", json=body).status_code, (403, 404))
        self.assertEqual(self.call("GET", base + "/requests", "alice").json(), [])
        actual = self.submit(**{k: v for k, v in body.items() if k != "evidence_ids"}).json()
        self.assertEqual({t["node"] for t in actual["tasks"]}, {t["node"] for t in preview["tasks"]})
        self.assertEqual(actual["plan"]["director"]["budget"]["worst_case_serial_seconds"], preview["seconds"])
        self.assertEqual(preview["seconds"], sum(t["timeout_s"] * t["max_attempts"] for t in actual["tasks"]))

    def test_executive_review_is_budgeted_and_read_only(self):
        from synthetic_evidence import LOG
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=LOG.encode(), headers=H, params={"filename": "ssh.log"})
        self.ev = up.json()["id"]
        path = f"/v1/cases/{self.case}/engine/director/preview"
        base = self.call("POST", path, "alice", json={"evidence_ids": [self.ev]}).json()
        self.assertEqual(self.submit(team_review=True, budget={"max_tasks": len(base["tasks"])}).status_code, 422)
        self.assertIn(self.submit(who="bob", team_review=True).status_code, (403, 404))
        before = self.call("GET", "/v1/collections", "alice")
        self.assertEqual(before.status_code, 200)
        r = self.submit(team_review=True, budget={"max_tasks": 78})
        self.assertEqual(r.status_code, 202, r.text)
        req = r.json()
        self.assertEqual(len(req["tasks"]), len(base["tasks"]) + 6)
        self.runner().run_request(req["id"])
        tasks = self.svc.repo.list_engine_tasks(req["id"])
        self.assertFalse([(t["node"], t["error_code"], t["error_message"]) for t in tasks if t["state"] in ("failed", "timed_out")])
        team = {t["node"]: t for t in tasks if t["node"].startswith("team.")}
        self.assertEqual(team["team.brief"]["agent_id"], "executive.agent")
        self.assertEqual(team["team.brief"]["state"], "completed")
        for key in ("hunting", "endpoint", "incident"):
            task = team["team." + key]
            self.assertEqual(task["state"], "completed")
            self.assertEqual(task["spec"]["grant"]["tools"], ["catalog." + key])
            out = task["result"]["result"]
            self.assertEqual(out["items"], [])
            self.assertTrue(all(row["proposed_only"] for row in out["output"]["recommendations"]))
        self.assertGreater(team["team.brief"]["result"]["result"]["output"]["counts"]["hunting"], 0)
        self.assertEqual(self.call("GET", "/v1/collections", "alice").json(), before.json())

    def test_upload_can_submit_one_scoped_executive_run(self):
        from unittest.mock import patch
        from argus_core.errors import ValidationError
        url = f"/v1/cases/{self.case}/evidence"
        def upload(mode="full", who="alice", **opts):
            return self.call("POST", url, who, data=AUTH_LOG, headers=H, params={"filename": "auth.log", "triage": mode, **opts})
        self.assertEqual(upload("other").status_code, 422)
        self.assertIn(upload(who="bob").status_code, (403, 404))
        self.assertEqual(len(self.call("GET", url, "alice").json()), 1)
        self.assertEqual(self.svc.repo.list_engine_requests(self.case), [])
        with patch.object(self.svc, "submit_director", side_effect=ValidationError("budget")):
            saved = upload()
            self.assertEqual(saved.status_code, 201)
            self.assertEqual(saved.json()["triage_status"], "refused")
            self.assertEqual(self.svc.repo.list_engine_requests(self.case), [])
        ev = upload().json()
        self.assertEqual(ev["triage_status"], "submitted")
        rid = ev["triage_request_id"]
        self.assertEqual([r["id"] for r in self.svc.repo.list_engine_requests(self.case)], [rid])
        self.assertEqual(self.svc.repo.get_engine_request(rid)["params"]["scope"]["evidence_ids"], [ev["id"]])
        self.assertEqual(self.runner().run_request(rid)["status"], "completed")
        self.assertIn("team.brief", [t["node"] for t in self.svc.repo.list_engine_tasks(rid)])

    def test_goals_are_listed(self):
        r = self.call("GET", "/v1/engine/director/goals", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("full_triage", {g["id"] for g in r.json()})

    def test_goal_submission_progress_and_audit_over_http(self):
        r = self.submit(goal="linux_triage", budget={"max_tasks": 20})
        self.assertEqual(r.status_code, 202, r.text)
        body = r.json()
        d = body["plan"]["director"]
        self.assertEqual((d["goal"], d["rule_based"], d["ai_assisted"]), ("linux_triage", True, False))
        self.assertIn("linux.artifacts.analyze", {t["capability"] for t in body["tasks"]})
        self.assertNotIn("windows.artifacts.analyze", {t["capability"] for t in body["tasks"]})
        before = self.call("GET", f"/v1/engine/requests/{body['id']}/progress", "alice").json()
        self.assertEqual((before["total"], before["completed"]), (len(body["tasks"]), 0))
        self.assertEqual(self.runner().run_request(body["id"])["status"], "completed")
        p = self.call("GET", f"/v1/engine/requests/{body['id']}/progress", "alice")
        self.assertEqual(p.status_code, 200, p.text)
        self.assertEqual((p.json()["percent"], p.json()["failed"]), (100, []))
        self.assertGreaterEqual(p.json()["completed"], 3)
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{body['id']}/progress", "bob").status_code, 403)

    def test_the_verifier_record_is_served_and_guarded(self):
        body = self.submit(goal="linux_triage").json()
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{body['id']}/verification", "alice").status_code, 422)      # not finished yet
        self.assertEqual(self.runner().run_request(body["id"])["status"], "completed")
        v = self.call("GET", f"/v1/engine/requests/{body['id']}/verification", "alice")
        self.assertEqual(v.status_code, 200, v.text)
        self.assertEqual((v.json()["verdict"], v.json()["problem_count"]), ("passed", 0))
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{body['id']}/verification", "bob").status_code, 403)
        self.assertEqual(self.call("GET", f"/v1/engine/requests/{body['id']}/report", "alice").json()["verification"]["verdict"], "passed")

    def test_advice_is_proposals_only_and_guarded(self):
        body = self.submit(goal="linux_triage").json()
        u = f"/v1/engine/requests/{body['id']}/advice"
        self.assertEqual(self.call("GET", u, "alice").status_code, 422)                       # not finished yet
        self.assertEqual(self.runner().run_request(body["id"])["status"], "completed")
        r = self.call("GET", u, "alice")
        self.assertEqual(r.status_code, 200, r.text)
        j = r.json()
        self.assertFalse(j["ai_assisted"])
        self.assertTrue(all(p["proposed_only"] for k in ("hunts", "playbooks", "collections") for p in j[k]))
        self.assertEqual(self.call("GET", u, "bob").status_code, 403)
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/hunts", "alice").json(), [])      # nothing was created

    def test_objective_is_mapped_by_rules(self):
        r = self.submit(objective="who used sudo over ssh?")
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual(r.json()["plan"]["director"]["goal"], "linux_triage")

    def test_budget_and_validation_errors_are_refused(self):
        self.assertEqual(self.submit(goal="full_triage", budget={"max_tasks": 3}).status_code, 422)
        self.assertEqual(self.submit(goal="no_such_goal").status_code, 422)
        self.assertEqual(self.submit(goal="linux_triage", budget={"max_tasks": 0}).status_code, 422)
        self.assertEqual(self.submit(goal="linux_triage", budget={"bogus": 1}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/engine/director", "alice", json={"evidence_ids": []}).status_code, 422)

    def test_another_user_cannot_use_the_case_and_anonymous_is_refused(self):
        self.assertIn(self.submit(who="bob", goal="linux_triage").status_code, (403, 404))
        self.assertEqual(self.call("GET", "/v1/engine/director/goals").status_code, 401)


if __name__ == "__main__":
    unittest.main()
