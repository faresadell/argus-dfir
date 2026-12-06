"""Threat hunting through the real HTTP API: library, IOC import, hunts over a REAL engine investigation (executed by a real EngineRunner),
no_data vs matches, strict request validation, case scoping, conclusion, escalation to an incident, ATT&CK coverage and the audit trail.
Methods run in name order on one server. Synthetic data only."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

AUTH_LOG = (b"2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            b"2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n"
            b"2025-11-28T10:01:00+00:00 web1 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash\n"
            b"2025-11-28T10:02:00+00:00 web1 useradd[99]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash\n")
OCTET = {"Content-Type": "application/octet-stream"}
S = {}


class HuntingApi(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        S["case"] = cls.call("POST", "/v1/cases", "alice", json={"name": "Hunt API case"}).json()["id"]
        r = cls.call("POST", f"/v1/cases/{S['case']}/evidence?filename=auth.log", "alice", data=AUTH_LOG, headers=OCTET)
        assert r.status_code == 201, r.text
        S["ev"] = r.json()["id"]

    def test_01_library(self):
        r = self.call("GET", "/v1/hunt-library", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        ids = {h["id"] for h in r.json()}
        self.assertTrue({"sudo_use", "log_cleared", "account_created"} <= ids)
        self.assertTrue(all(len(h["sha256"]) == 64 and h["attack"] for h in r.json()))
        self.assertEqual(self.call("GET", "/v1/hunt-library").status_code, 401)
        self.assertEqual(self.call("GET", "/v1/hunt-library", "root.admin").status_code, 403)

    def test_02_no_data_before_investigation(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/hunts", "alice", json={"kind": "library", "library_id": "sudo_use"})
        self.assertEqual(r.status_code, 201, r.text)
        S["hunt"] = r.json()["id"]
        run = self.call("POST", f"/v1/hunts/{S['hunt']}/runs", "alice")
        self.assertEqual(run.status_code, 201, run.text)
        self.assertEqual(run.json()["status"], "no_data")

    def test_03_matches_after_real_investigation(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/engine/investigations", "alice", json={"evidence_ids": [S["ev"]]})
        self.assertEqual(r.status_code, 202, r.text)
        EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="api-test-runner", clock=self.svc.clock,
                     retry_backoff_s=0.01).run_next()
        run = self.call("POST", f"/v1/hunts/{S['hunt']}/runs", "alice")
        self.assertEqual((run.json()["status"], run.json()["match_count"]), ("matches", 1), run.text)
        S["run"] = run.json()["id"]
        full = self.call("GET", f"/v1/hunt-runs/{S['run']}", "alice").json()
        self.assertEqual(full["result"]["matches"][0]["evidence_ids"], [S["ev"]])
        listed = self.call("GET", f"/v1/hunts/{S['hunt']}/runs", "alice").json()
        self.assertEqual(len(listed), 2)
        self.assertNotIn("matches", listed[0]["result"])                       # summaries only

    def test_04_ioc_import_and_hunt(self):
        bad = self.call("POST", f"/v1/cases/{S['case']}/ioc-sets", "alice", json={"name": "x", "format": "csv", "content": "colour,blue\n"})
        self.assertEqual(bad.status_code, 422)
        r = self.call("POST", f"/v1/cases/{S['case']}/ioc-sets", "alice",
                      json={"name": "feed", "format": "csv", "content": "ip,203.0.113.7\nuser,backdoor\nregkey,HKLM\\x\n"})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual((len(r.json()["iocs"]), len(r.json()["unsupported"])), (2, 1))
        S["set"] = r.json()["id"]
        sets = self.call("GET", f"/v1/cases/{S['case']}/ioc-sets", "alice").json()
        self.assertEqual((sets[0]["ioc_count"], sets[0]["unsupported_count"]), (2, 1))
        h = self.call("POST", f"/v1/cases/{S['case']}/hunts", "alice", json={"kind": "ioc", "title": "Feed sweep", "ioc_set_id": S["set"]})
        self.assertEqual(h.status_code, 201, h.text)
        run = self.call("POST", f"/v1/hunts/{h.json()['id']}/runs", "alice").json()
        self.assertEqual((run["status"], run["result"]["iocs_matched"]), ("matches", 2))

    def test_05_strict_validation(self):
        p = f"/v1/cases/{S['case']}/hunts"
        for body in ({"kind": "library", "library_id": "sudo_use", "extra": 1},
                     {"kind": "query", "title": "q", "query": {"source": "event", "type": "x", "all": [{"field": "kind", "op": "regex", "value": "."}]}},
                     {"kind": "library", "library_id": "../etc"},
                     {"kind": "shell", "title": "x"}):
            with self.subTest(body=body):
                self.assertEqual(self.call("POST", p, "alice", json=body).status_code, 422)

    def test_06_scoping(self):
        for path in (f"/v1/hunts/{S['hunt']}", f"/v1/hunt-runs/{S['run']}", f"/v1/ioc-sets/{S['set']}", f"/v1/cases/{S['case']}/hunts",
                     f"/v1/cases/{S['case']}/attack-coverage"):
            with self.subTest(path=path):
                self.assertIn(self.call("GET", path, "bob").status_code, (403, 404))
                self.assertEqual(self.call("GET", path, "root.admin").status_code, 403)
        self.assertIn(self.call("POST", f"/v1/hunts/{S['hunt']}/runs", "bob").status_code, (403, 404))
        self.assertEqual(self.call("GET", "/v1/hunts", "bob").json(), [])

    def test_07_conclude_escalate_and_coverage(self):
        r = self.call("POST", f"/v1/hunts/{S['hunt']}/conclude", "alice", json={"conclusion": "confirmed", "note": "deploy elevated to root"})
        self.assertEqual((r.status_code, r.json()["state"]), (200, "concluded"), r.text)
        self.assertEqual(self.call("POST", f"/v1/hunts/{S['hunt']}/runs", "alice").status_code, 422)
        e = self.call("POST", f"/v1/hunts/{S['hunt']}/escalate", "alice", json={"severity": "high", "priority": "p2"})
        self.assertEqual(e.status_code, 200, e.text)
        inc = self.call("GET", f"/v1/incidents/{e.json()['incident_id']}", "alice").json()
        self.assertEqual(inc["category"], "hunt")
        cov = self.call("GET", f"/v1/cases/{S['case']}/attack-coverage", "alice").json()
        self.assertIn("T1548.003", cov["techniques"])
        acts = [x["action"] for x in self.call("GET", "/v1/audit/events?limit=500", "root.admin").json()]
        for a in ("hunt.created", "hunt.run", "hunt.ioc_set_imported", "hunt.concluded", "hunt.escalated", "incident.created"):
            self.assertIn(a, acts)


if __name__ == "__main__":
    unittest.main()
