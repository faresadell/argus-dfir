"""Signed case export through the REAL HTTP API: members only, admins refused, unconfigured deployments refuse instead of producing
an unsigned file, the bundle verifies with the deployment's fingerprint, contains no evidence bytes, and is audited."""
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

H = {"Content-Type": "application/octet-stream"}
CONTENT = b"EVIDENCE-BYTES-MUST-NOT-BE-EXPORTED-7c1d" * 40


class CaseExportApi(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = cls.call("POST", "/v1/cases", "alice", json={"name": "Export case", "description": "d"})
        assert r.status_code == 201, r.text
        cls.case = r.json()["id"]
        up = cls.call("POST", f"/v1/cases/{cls.case}/evidence", "alice", data=CONTENT, headers=H, params={"filename": "disk.bin"})
        assert up.status_code == 201, up.text
        cls.evidence = up.json()

    def test_01_unconfigured_refuses(self):
        self.assertEqual(self.call("GET", "/v1/export/status", "alice").json(), {"configured": False, "fingerprint_sha256": None})
        r = self.call("POST", f"/v1/cases/{self.case}/export", "alice")
        self.assertEqual(r.status_code, 422)
        self.assertIn("ARGUS_EXPORT_SIGNING_KEY_FILE", r.json()["error"]["message"])

    def test_02_member_exports_a_verifiable_bundle(self):
        from argus_core import export as X
        signer = X.ExportSigner(Ed25519PrivateKey.generate())
        type(self).svc.export_signer = signer
        self.assertEqual(self.call("GET", "/v1/export/status", "bob").json()["fingerprint_sha256"], signer.fingerprint)
        self.call("POST", f"/v1/cases/{self.case}/reports", "alice")
        r = self.call("POST", f"/v1/cases/{self.case}/export", "alice")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.headers["content-type"], "application/zip")
        self.assertEqual(r.headers["X-Signing-Key-Fingerprint"], signer.fingerprint)
        rep = X.verify(r.content, expected_fingerprint=signer.fingerprint)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["manifest_sha256"], r.headers["X-Manifest-SHA256"])
        names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
        for want in ("case.json", "evidence.json", f"custody/{self.evidence['id']}.json", "activity.json", "findings.json", "VERIFY.txt"):
            self.assertIn(want, names)
        self.assertTrue(any(n.startswith("reports/") for n in names))
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            for n in names:
                self.assertNotIn(CONTENT[:24], z.read(n), f"{n} contains evidence bytes")
        with tempfile.TemporaryDirectory() as d:
            Path(d, "copy").write_bytes(CONTENT)
            self.assertTrue(X.verify(r.content, expected_fingerprint=signer.fingerprint, evidence_dir=d)["ok"])
        ev = self.call("GET", f"/v1/cases/{self.case}/activity", "alice").json()
        exported = [e for e in ev if e["action"] == "case_exported"]
        self.assertTrue(exported and exported[0]["details"]["manifest_sha256"] == rep["manifest_sha256"])

    def test_03_non_member_and_admin_refused(self):
        self.assertIn(self.call("POST", f"/v1/cases/{self.case}/export", "bob").status_code, (403, 404))
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/export", "root.admin").status_code, 403)


if __name__ == "__main__":
    unittest.main()
