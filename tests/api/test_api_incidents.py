"""Incident response through the real HTTP API: lifecycle, playbooks, two-person approval, same-case links, closing rules, report, timeline,
membership isolation and the audit trail. Methods run in name order on one server."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, upw  # noqa: E402

S = {}


class IncidentApi(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = cls.call("POST", "/v1/users", "root.admin", json={"username": "carol", "password": upw("carol"), "role": "examiner"})
        assert r.status_code == 201, r.text
        cls.tokens["carol"] = cls.login_token("carol", upw("carol"))
        S["case"] = cls.call("POST", "/v1/cases", "alice", json={"name": "IR case"}).json()["id"]
        S["other_case"] = cls.call("POST", "/v1/cases", "carol", json={"name": "carol's case"}).json()["id"]
        bob = next(u for u in cls.call("GET", "/v1/users", "root.admin").json() if u["username"] == "bob")
        S["bob"] = "user:" + bob["subject_id"]            # actor id as recorded in the audit chain
        assert cls.call("POST", f"/v1/cases/{S['case']}/members", "alice", json={"subject_id": bob["subject_id"]}).status_code in (200, 201, 204)
        r = cls.call("POST", f"/v1/cases/{S['other_case']}/evidence?filename=x.bin", "carol", data=b"ARGUS-SYNTHETIC-TEST-DATA\nforeign",
                     headers={"Content-Type": "application/octet-stream"})
        assert r.status_code == 201, r.text
        S["foreign_evidence"] = r.json()["id"]
        r = cls.call("POST", f"/v1/cases/{S['case']}/evidence?filename=note.txt", "alice", data=b"ARGUS-SYNTHETIC-TEST-DATA\nransom note",
                     headers={"Content-Type": "application/octet-stream"})
        assert r.status_code == 201, r.text
        S["evidence"] = r.json()["id"]

    def task(self, inc, step):
        return next(t for t in inc["tasks"] if t["step_id"] == step)

    def test_01_playbooks_are_listed_with_hashes(self):
        r = self.call("GET", "/v1/playbooks", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        ids = {p["id"] for p in r.json()}
        self.assertTrue({"ransomware", "account_compromise", "malware", "network_intrusion", "endpoint_investigation", "containment_recovery",
                         "threat_hunt"} <= ids)
        for p in r.json():
            self.assertRegex(p["sha256"], r"^[0-9a-f]{64}$")
            for st in p["steps"]:
                if st["kind"] in ("contain", "recover") and (st["action"] or "recommend.").split(".")[0] != "recommend":
                    self.assertTrue(st["requires_approval"], f"{p['id']}/{st['id']} changes systems without approval")

    def test_02_create_and_apply_playbook(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/incidents", "alice",
                      json={"title": "Encryption on file servers", "category": "ransomware", "severity": "critical", "priority": "p1"})
        self.assertEqual(r.status_code, 201, r.text)
        inc = r.json()
        S["inc"] = inc["id"]
        self.assertEqual((inc["status"], inc["severity"]), ("new", "critical"))
        r = self.call("POST", f"/v1/incidents/{S['inc']}/playbooks", "alice", json={"playbook_id": "ransomware"})
        self.assertEqual(r.status_code, 200, r.text)
        inc = r.json()
        self.assertEqual(len(inc["tasks"]), 9)
        self.assertEqual(inc["playbooks"][0]["id"], "ransomware")
        self.assertEqual(self.call("POST", f"/v1/incidents/{S['inc']}/playbooks", "alice", json={"playbook_id": "ransomware"}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/incidents/{S['inc']}/playbooks", "alice", json={"playbook_id": "nope"}).status_code, 422)

    def test_03_non_members_and_admins_cannot_see_or_act(self):
        for who in ("carol", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/incidents/{S['inc']}", who).status_code, 403, who)
            self.assertEqual(self.call("POST", f"/v1/incidents/{S['inc']}/lessons", who, json={"kind": "lesson", "text": "x"}).status_code, 403)
        self.assertEqual(self.call("GET", "/v1/incidents/does-not-exist", "alice").status_code, 403)     # unknown == foreign
        self.assertNotIn(S["inc"], [i["id"] for i in self.call("GET", "/v1/incidents", "carol").json()])
        self.assertIn(S["inc"], [i["id"] for i in self.call("GET", "/v1/incidents", "bob").json()])

    def test_04_two_person_rule_for_containment(self):
        inc = self.call("GET", f"/v1/incidents/{S['inc']}", "alice").json()
        iso = self.task(inc, "isolate-hosts")
        self.assertTrue(iso["requires_approval"])
        ev = lambda who, **b: self.call("POST", f"/v1/incident-tasks/{iso['id']}/events", who, json=b)  # noqa: E731
        dec = lambda who, **b: self.call("POST", f"/v1/incident-tasks/{iso['id']}/decision", who, json=b)  # noqa: E731
        r = ev("alice", kind="executed")
        self.assertEqual(r.status_code, 422)
        self.assertIn("approval", r.json()["error"]["message"])
        self.assertEqual(ev("alice", kind="status", status="done").status_code, 422)
        self.assertEqual(dec("bob", decision="approve").status_code, 422)                     # nothing requested yet
        self.assertEqual(ev("alice", kind="approval_requested", note="isolate FS01, FS02").status_code, 200)
        r = dec("alice", decision="approve")
        self.assertEqual(r.status_code, 422)
        self.assertIn("two-person", r.json()["error"]["message"])
        self.assertEqual(dec("carol", decision="approve").status_code, 403)                  # not a member
        r = dec("bob", decision="approve", note="scope confirmed")
        self.assertEqual((r.status_code, r.json()["approval"], r.json()["approved_by"]), (200, "approved", S["bob"]))
        self.assertEqual(ev("alice", kind="executed", note="isolated via EDR").status_code, 200)
        r = ev("alice", kind="verified")
        self.assertEqual(r.status_code, 422)
        self.assertIn("executor cannot verify", r.json()["error"]["message"])
        self.assertEqual(ev("bob", kind="verified", note="no traffic from FS01/FS02").status_code, 200)
        r = ev("alice", kind="status", status="done")
        self.assertEqual((r.status_code, r.json()["status"]), (200, "done"))

    def test_05_rejection_blocks_the_action(self):
        inc = self.call("GET", f"/v1/incidents/{S['inc']}", "alice").json()
        t = self.task(inc, "disable-accounts")
        self.call("POST", f"/v1/incident-tasks/{t['id']}/events", "alice", json={"kind": "approval_requested"})
        self.assertEqual(self.call("POST", f"/v1/incident-tasks/{t['id']}/decision", "bob", json={"decision": "reject"}).status_code, 422)  # reason
        r = self.call("POST", f"/v1/incident-tasks/{t['id']}/decision", "bob", json={"decision": "reject", "note": "service account; scope first"})
        self.assertEqual((r.json()["approval"], r.json()["status"]), ("rejected", "blocked"))
        self.assertEqual(self.call("POST", f"/v1/incident-tasks/{t['id']}/events", "alice", json={"kind": "executed"}).status_code, 422)

    def test_06_links_only_to_records_of_the_same_case(self):
        inc = self.call("GET", f"/v1/incidents/{S['inc']}", "alice").json()
        t = self.task(inc, "preserve-logs")
        r = self.call("POST", f"/v1/incident-tasks/{t['id']}/events", "alice", json={"kind": "link", "link_kind": "evidence", "link_id": S["foreign_evidence"]})
        self.assertEqual(r.status_code, 422)
        r = self.call("POST", f"/v1/incident-tasks/{t['id']}/events", "alice", json={"kind": "link", "link_kind": "evidence", "link_id": S["evidence"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["links"], [{"kind": "evidence", "id": S["evidence"]}])

    def test_07_closing_requires_finished_tasks_and_a_lesson(self):
        u = lambda **b: self.call("POST", f"/v1/incidents/{S['inc']}/update", "alice", json=b)  # noqa: E731
        self.assertEqual(u(status="containing", note="isolation started").status_code, 200)
        r = u(status="closed")
        self.assertEqual(r.status_code, 422)
        self.assertIn("not done or skipped", r.json()["error"]["message"])
        inc = self.call("GET", f"/v1/incidents/{S['inc']}", "alice").json()
        for t in inc["tasks"]:
            if t["status"] not in ("done", "skipped"):
                if t["status"] == "blocked":
                    pass
                r = self.call("POST", f"/v1/incident-tasks/{t['id']}/events", "alice", json={"kind": "status", "status": "skipped", "note": "test"})
                self.assertEqual(r.status_code, 200, (t["step_id"], r.text))
        r = u(status="closed")
        self.assertIn("lesson", r.json()["error"]["message"])
        self.assertEqual(self.call("POST", f"/v1/incidents/{S['inc']}/lessons", "bob", json={"kind": "lesson", "text": "Backups were untested"}).status_code, 200)
        self.call("POST", f"/v1/incidents/{S['inc']}/lessons", "bob", json={"kind": "followup", "text": "Quarterly restore test"})
        self.assertEqual(u(status="closed", note="recovered").status_code, 200)
        self.assertEqual(self.call("GET", f"/v1/incidents/{S['inc']}", "alice").json()["status"], "closed")
        self.assertEqual(u(assignee="carol-not-member").status_code, 422)

    def test_08_report_and_timeline_from_recorded_data(self):
        rep = self.call("GET", f"/v1/incidents/{S['inc']}/report", "bob")
        self.assertEqual(rep.status_code, 200, rep.text)
        rep = rep.json()
        self.assertEqual(rep["format"], "argus-incident-report/1")
        iso = next(t for t in rep["response"] if t["title"].startswith("Isolate"))
        self.assertEqual((iso["approved_by"], iso["verified_by"]), (S["bob"], S["bob"]))
        self.assertEqual([e["id"] for e in rep["evidence"]], [S["evidence"]])
        self.assertEqual(rep["lessons_learned"][0]["text"], "Backups were untested")
        h = self.call("GET", f"/v1/incidents/{S['inc']}/report?format=html", "bob")
        self.assertEqual(h.status_code, 200)
        self.assertIn("text/html", h.headers["content-type"])
        self.assertRegex(h.headers["x-report-sha256"], r"^[0-9a-f]{64}$")
        self.assertIn("Backups were untested", h.text)
        tl = self.call("GET", f"/v1/incidents/{S['inc']}/timeline", "alice").json()
        kinds = [i["kind"] for i in tl]
        self.assertEqual(kinds[0], "incident.created")
        for k in ("playbook.applied", "task.approval_requested", "task.approved", "task.executed", "task.verified", "task.rejected", "review.lesson"):
            self.assertIn(k, kinds)
        self.assertEqual([i["at"] for i in tl], sorted(i["at"] for i in tl))

    def test_09_every_response_action_is_in_the_audit_chain(self):
        acts = [e["action"] for e in self.call("GET", f"/v1/cases/{S['case']}/activity?limit=500", "alice").json()]
        for a in ("incident.created", "incident.playbook", "incident.task.approved", "incident.task.executed", "incident.task.verified",
                  "incident.task.rejected", "incident.lesson", "incident.update"):
            self.assertIn(a, acts)
        self.assertEqual(self.call("GET", "/v1/audit/verification", "root.admin").json().get("ok", True), True)


if __name__ == "__main__":
    unittest.main()
