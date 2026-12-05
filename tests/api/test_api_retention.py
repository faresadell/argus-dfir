"""Legal hold, retention and disposal through the real HTTP API: admin-only management, metadata-only overview, holds, two-person disposal,
410 for disposed evidence, the certificate and the audit trail. Methods run in name order on one server. Synthetic data only."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, upw  # noqa: E402


class Clock:
    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return (datetime.now(timezone.utc) + self.offset).isoformat()


CLOCK = Clock()
S = {}


class RetentionApi(ApiTestCase):
    @classmethod
    def make_api_service(cls):
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        return EvidenceService.open(cls.tmp / "data", lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher), inprocess_analysis=False,
                                    clock=CLOCK, retention_days=30)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = cls.call("POST", "/v1/users", "root.admin", json={"username": "second.admin", "password": upw("second.admin"), "role": "admin"})
        assert r.status_code == 201, r.text
        cls.tokens["second.admin"] = cls.login_token("second.admin", upw("second.admin"))
        S["case"] = cls.call("POST", "/v1/cases", "alice", json={"name": "Confidential matter name"}).json()["id"]
        r = cls.call("POST", f"/v1/cases/{S['case']}/evidence?filename=a.bin", "alice", data=b"ARGUS-SYNTHETIC-TEST-DATA\nretention",
                     headers={"Content-Type": "application/octet-stream"})
        assert r.status_code == 201, r.text
        S["ev"] = r.json()["id"]

    def test_01_overview_is_admin_only_and_metadata_only(self):
        self.assertEqual(self.call("GET", "/v1/retention", "alice").status_code, 403)
        r = self.call("GET", "/v1/retention", "root.admin")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["retention_days"], r.json()["disposal_enabled"]), (30, True))
        self.assertNotIn("Confidential matter name", r.text)
        row = next(c for c in r.json()["cases"] if c["case_id"] == S["case"])
        self.assertFalse(row["eligible"])
        self.assertIn("case is not closed", row["blocking_reasons"])

    def test_02_legal_hold(self):
        h = lambda who, **b: self.call("POST", f"/v1/cases/{S['case']}/legal-hold", who, json=b)  # noqa: E731
        self.assertEqual(h("alice", action="place", reason="x").status_code, 403)
        self.assertEqual(h("root.admin", action="place", reason="").status_code, 422)
        r = h("root.admin", action="place", reason="litigation expected", matter_ref="M-17")
        self.assertEqual((r.status_code, r.json()["on_hold"]), (200, True), r.text)
        g = self.call("GET", f"/v1/cases/{S['case']}/legal-hold", "alice")
        self.assertEqual((g.status_code, g.json()["on_hold"], g.json()["events"][0]["matter_ref"]), (200, True, "M-17"))
        self.assertEqual(self.call("GET", f"/v1/cases/{S['case']}/legal-hold", "bob").status_code, 403)     # not a member
        self.call("POST", f"/v1/cases/{S['case']}/update", "alice", json={"status": "closed", "note": "done"})
        CLOCK.offset = timedelta(days=31)
        r = self.call("POST", f"/v1/cases/{S['case']}/disposals", "root.admin", json={"reason": "retention elapsed"})
        self.assertEqual(r.status_code, 422)
        self.assertIn("on legal hold", r.json()["error"]["message"])
        self.assertEqual(h("second.admin", action="release", reason="matter settled").status_code, 200)

    def test_03_two_person_disposal_and_410(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/disposals", "root.admin", json={"reason": "retention elapsed"})
        self.assertEqual(r.status_code, 201, r.text)
        rid = r.json()["id"]
        self.assertEqual(r.json()["state"], "pending")
        self.assertEqual(r.json()["basis"]["retention_days"], 30)
        dec = lambda who, **b: self.call("POST", f"/v1/disposals/{rid}/decision", who, json=b)  # noqa: E731
        r = dec("root.admin", decision="approve")
        self.assertEqual(r.status_code, 422)
        self.assertIn("two-person", r.json()["error"]["message"])
        self.assertEqual(dec("alice", decision="approve").status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/disposals/{rid}/execute", "root.admin").status_code, 422)
        self.assertEqual(dec("second.admin", decision="approve", note="verified closure").json()["state"], "approved")
        r = self.call("POST", f"/v1/disposals/{rid}/execute", "root.admin")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["state"], d["bytes_remaining"]), ("executed", []))
        self.assertEqual([i["evidence_id"] for i in d["certificate"]["items"]], [S["ev"]])
        self.assertRegex(d["certificate"]["sha256"], r"^[0-9a-f]{64}$")
        S["rid"] = rid
        r = self.call("POST", f"/v1/evidence/{S['ev']}/verify", "alice", json={})
        self.assertEqual(r.status_code, 410, r.text)
        self.assertEqual(r.json()["error"]["code"], "evidence_disposed")
        self.assertEqual(self.call("GET", f"/v1/evidence/{S['ev']}", "alice").status_code, 200)       # the record remains

    def test_04_listing_and_audit(self):
        r = self.call("GET", "/v1/disposals", "second.admin")
        self.assertEqual(r.status_code, 200)
        self.assertIn(S["rid"], [d["id"] for d in r.json()])
        self.assertEqual(self.call("GET", "/v1/disposals", "alice").status_code, 403)
        acts = [e["action"] for e in self.call("GET", "/v1/audit/events?limit=500", "root.admin").json()]
        for a in ("legal_hold.place", "legal_hold.release", "retention.disposal_requested", "retention.disposal_approved", "evidence.disposed",
                  "retention.disposal_executed", "evidence_access_refused"):
            self.assertIn(a, acts)


if __name__ == "__main__":
    unittest.main()
