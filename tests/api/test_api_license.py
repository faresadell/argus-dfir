"""Licence enforcement through the real HTTP API (production licensing: a licence is mandatory). Ephemeral test keys only.
Tests run in name order on one server: unlicensed -> install -> limits -> expiry -> clock rollback."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, upw  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


class Clock:
    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return (datetime.now(timezone.utc) + self.offset).isoformat()


KEY = Ed25519PrivateKey.generate()
CLOCK = Clock()


def doc(plan="team", days=30, start_offset=timedelta(0), **kw):
    import json
    from argus_core import licensing
    t = datetime.now(timezone.utc) + start_offset
    p = {"license_id": f"L-{plan}-{days}", "customer": "Example Corp", "plan": plan, "deployment": "self_hosted",
         "issued_at": t.isoformat(), "not_before": t.isoformat(), "not_after": (t + timedelta(days=days)).isoformat(), **kw}
    return json.dumps(licensing.sign(p, KEY, "test-key"))


class LicenseApi(ApiTestCase):
    @classmethod
    def make_api_service(cls):
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        return EvidenceService.open(cls.tmp / "data", lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher), inprocess_analysis=False,
                                    clock=CLOCK, license_keys={"test-key": KEY.public_key()}, license_required=True)

    def test_01_unlicensed_production_is_read_only(self):
        r = self.call("GET", "/v1/license", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["state"], r.json()["writable"]), ("unlicensed", False))
        r = self.call("POST", "/v1/cases", "alice", json={"name": "c"})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(r.json()["error"]["code"], "license_unlicensed")
        self.assertEqual(self.call("GET", "/v1/cases", "alice").status_code, 200)        # reading still works

    def test_02_only_admins_install_and_only_valid_documents(self):
        self.assertEqual(self.call("POST", "/v1/license", "alice", json={"document": doc()}).status_code, 403)
        bad = doc().replace('"team"', '"enterprise"')
        r = self.call("POST", "/v1/license", "root.admin", json={"document": bad})
        self.assertEqual(r.status_code, 422)
        self.assertIn("signature", r.json()["error"]["message"])
        other = Ed25519PrivateKey.generate()
        import json
        from argus_core import licensing
        forged = licensing.sign(json.loads(doc())["payload"], other, "test-key")
        self.assertEqual(self.call("POST", "/v1/license", "root.admin", json={"document": json.dumps(forged)}).status_code, 422)
        r = self.call("POST", "/v1/license", "root.admin", json={"document": doc(days=10, start_offset=timedelta(days=-20))})
        self.assertEqual(r.status_code, 422, r.text)                                    # already expired: refused, not recorded
        self.assertEqual(self.call("GET", "/v1/license", "alice").json()["state"], "unlicensed")

    def test_03_valid_licence_enables_writes_and_is_audited(self):
        r = self.call("POST", "/v1/license", "root.admin", json={"document": doc(plan="trial", days=7)})
        self.assertEqual(r.status_code, 200, r.text)
        st = r.json()
        self.assertEqual((st["state"], st["license"]["plan"], st["usage"]["seats_used"], st["usage"]["seats_licensed"]), ("active", "trial", 2, 3))
        self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": "licensed"}).status_code, 201)
        acts = [e["action"] for e in self.call("GET", "/v1/audit/events", "root.admin").json()]
        self.assertIn("license_installed", acts)
        self.assertIn("license_denied", acts)                                           # test_01's refusal was recorded

    def test_04_seat_limit_refuses_new_examiners_but_not_admins(self):
        r = self.call("POST", "/v1/users", "root.admin", json={"username": "carol", "password": upw("carol"), "role": "examiner"})
        self.assertEqual(r.status_code, 201, r.text)                                     # 3 of 3
        r = self.call("POST", "/v1/users", "root.admin", json={"username": "dave", "password": upw("dave"), "role": "examiner"})
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (402, "license_seats"))
        r = self.call("POST", "/v1/users", "root.admin", json={"username": "erin", "password": upw("erin"), "role": "admin"})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(self.call("GET", "/v1/license", "alice").json()["usage"]["seats_used"], 3)
        # the analysis runner's service account takes no seat, and can never be given case access
        r = self.call("POST", "/v1/users", "root.admin", json={"username": "runner-svc", "password": upw("runner-svc"), "role": "service"})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(self.call("GET", "/v1/license", "alice").json()["usage"]["seats_used"], 3)
        sid = r.json()["subject_id"]
        case = self.call("POST", "/v1/cases", "alice", json={"name": "seat test"}).json()["id"]
        g = self.call("POST", f"/v1/cases/{case}/members", "alice", json={"subject_id": sid})
        self.assertEqual(g.status_code, 422, g.text)
        self.assertIn("service account", g.json()["error"]["message"])
        r = self.call("POST", f"/v1/users/{sid}/role", "root.admin", json={"role": "examiner"})
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (402, "license_seats"))       # service -> examiner needs a seat

    def test_05_expiry_turns_the_instance_read_only_without_hiding_data(self):
        CLOCK.offset = timedelta(days=8)
        try:
            st = self.call("GET", "/v1/license", "alice").json()
            self.assertEqual((st["state"], st["writable"]), ("expired", False))
            r = self.call("POST", "/v1/cases", "alice", json={"name": "after expiry"})
            self.assertEqual((r.status_code, r.json()["error"]["code"]), (403, "license_expired"))
            cases = self.call("GET", "/v1/cases", "alice").json()
            self.assertIn("licensed", [c["name"] for c in cases])
            self.assertEqual(self.call("GET", "/v1/audit/verification", "root.admin").status_code, 200)
            r = self.call("POST", "/v1/license", "root.admin", json={"document": doc(plan="team", days=400)})
            self.assertEqual(r.status_code, 200, r.text)                                 # renewal restores writes
            self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": "renewed"}).status_code, 201)
        finally:
            CLOCK.offset = timedelta(0)

    def test_06_clock_rollback_is_detected(self):
        CLOCK.offset = timedelta(days=8)
        self.call("POST", "/v1/cases", "alice", json={"name": "late entry"})          # newest audit entry at +8 days
        CLOCK.offset = timedelta(days=-1)
        try:
            st = self.call("GET", "/v1/license", "alice").json()
            self.assertEqual(st["state"], "clock_rollback")
            self.assertEqual(self.call("POST", "/v1/cases", "alice", json={"name": "x"}).status_code, 403)
        finally:
            CLOCK.offset = timedelta(days=8)
        self.assertEqual(self.call("GET", "/v1/license", "alice").json()["state"], "active")


if __name__ == "__main__":
    unittest.main()
