"""Support bundle through the REAL HTTP API: administrators only, audited, and free of case content, evidence identifiers, usernames,
paths and credentials. The test seeds recognisable values and searches the whole bundle for each of them."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import PW, ApiTestCase, upw  # noqa: E402

H = {"Content-Type": "application/octet-stream"}
CASE_NAME = "Operation Quiet Heron 4471"
CASE_DESC = "board member laptop, privileged and confidential"
FILENAME = "heron-ceo-mailbox-export.pst"
CONTENT = b"SECRET-EVIDENCE-PAYLOAD-0f3a9c" * 50


class SupportBundleApi(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = cls.call("POST", "/v1/cases", "alice", json={"name": CASE_NAME, "description": CASE_DESC})
        assert r.status_code == 201, r.text
        cls.case = r.json()["id"]
        up = cls.call("POST", f"/v1/cases/{cls.case}/evidence", "alice", data=CONTENT, headers=H, params={"filename": FILENAME})
        assert up.status_code == 201, up.text
        cls.evidence = up.json()

    def bundle(self):
        r = self.call("POST", "/v1/support-bundle", "root.admin")
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_01_examiner_is_refused(self):
        r = self.call("POST", "/v1/support-bundle", "alice")
        self.assertEqual(r.status_code, 403)

    def test_02_contents_are_diagnostic_only(self):
        out = self.bundle()
        b = out["bundle"]
        self.assertEqual(b["format"], "argus-support-bundle/1")
        self.assertEqual(b["usage"]["cases"], 1)
        self.assertEqual(b["usage"]["evidence_items"], 1)
        self.assertEqual(b["usage"]["evidence_bytes"], len(CONTENT))
        self.assertEqual(b["usage"]["accounts"]["by_role"], {"admin": 1, "examiner": 2})
        self.assertTrue(b["integrity"]["audit_chain"]["ok"])
        self.assertTrue(b["integrity"]["store"]["consistent"])
        self.assertIn("usernames and account identifiers", b["excluded"])

    def test_03_nothing_sensitive_appears_anywhere(self):
        text = json.dumps(self.bundle())
        sensitive = [CASE_NAME, CASE_DESC, FILENAME, "heron", self.case, self.evidence["id"], self.evidence["sha256"],
                     self.evidence.get("sha1", "x" * 40), CONTENT[:20].decode(), "alice", "bob", "root.admin", PW, upw("alice"),
                     self.tokens["root.admin"], self.tokens["alice"], str(self.tmp)]
        for value in sensitive:
            self.assertNotIn(value.lower(), text.lower(), f"support bundle leaks {value[:12]!r}")
        uids = [u["subject_id"] for u in self.call("GET", "/v1/users", "root.admin").json()]
        self.assertTrue(uids)
        for uid in uids:
            self.assertNotIn(uid, text)

    def test_04_creation_is_audited_with_the_hash(self):
        out = self.bundle()
        ev = self.call("GET", "/v1/audit/events", "root.admin", params={"action": "support_bundle_created"}).json()
        hashes = [e["details"].get("sha256") for e in ev]
        self.assertIn(out["sha256"], hashes)


if __name__ == "__main__":
    unittest.main()
