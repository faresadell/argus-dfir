"""Licence verification and evaluation (licensing.py). Keys here are EPHEMERAL test keys generated per run; no vendor key exists in the repo."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from argus_core import licensing as L  # noqa: E402
from argus_core.errors import ConfigError, ValidationError  # noqa: E402

NOW = "2027-03-01T12:00:00+00:00"


def payload(**kw):
    p = {"license_id": "L-1", "customer": "Example Corp", "plan": "team", "deployment": "self_hosted",
         "issued_at": "2027-01-01T00:00:00+00:00", "not_before": "2027-01-01T00:00:00+00:00", "not_after": "2028-01-01T00:00:00+00:00"}
    p.update(kw)
    return {k: v for k, v in p.items() if v is not None}


class Verify(unittest.TestCase):
    def setUp(self):
        self.k = Ed25519PrivateKey.generate()
        self.keys = {"test-1": self.k.public_key()}

    def doc(self, **kw):
        return L.sign(payload(**kw), self.k, "test-1")

    def test_valid_document_verifies_with_plan_defaults(self):
        lic = L.verify(json.dumps(self.doc()), self.keys)
        self.assertEqual((lic.plan, lic.seats, lic.customer), ("team", 10, "Example Corp"))
        self.assertIn("incident_response", lic.features)
        self.assertNotIn("sso", lic.features)

    def test_tampered_payload_is_refused(self):
        d = self.doc()
        d["payload"]["plan"] = "enterprise"
        with self.assertRaisesRegex(ValidationError, "signature is invalid"):
            L.verify(d, self.keys)

    def test_tampered_seats_and_expiry_are_refused(self):
        for field, value in (("seats", 9999), ("not_after", "2099-01-01T00:00:00+00:00")):
            d = self.doc()
            d["payload"][field] = value
            with self.assertRaisesRegex(ValidationError, "signature"):
                L.verify(d, self.keys)

    def test_untrusted_key_is_refused(self):
        other = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(ValidationError, "does not trust"):
            L.verify(L.sign(payload(), other, "test-1"), {"test-2": self.k.public_key()})
        with self.assertRaisesRegex(ValidationError, "signature is invalid"):        # same key id, different key
            L.verify(L.sign(payload(), other, "test-1"), self.keys)

    def test_structure_is_strict(self):
        d = self.doc()
        d["extra"] = 1
        self.assertRaises(ValidationError, L.verify, d, self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(plan="platinum"), self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(features=["dfir", "time_travel"]), self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(seats=0), self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(seats=True), self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(not_after="2026-01-01T00:00:00+00:00"), self.keys)
        self.assertRaises(ValidationError, L.verify, self.doc(not_after="2028-01-01T00:00:00"), self.keys)    # naive time
        self.assertRaises(ValidationError, L.verify, "x" * (L.MAX_DOC + 1), self.keys)
        self.assertRaises(ValidationError, L.verify, "{not json", self.keys)

    def test_trial_is_capped_at_seven_days_and_seat_limited(self):
        ok = self.doc(plan="trial", not_after="2027-01-08T00:00:00+00:00")
        self.assertEqual(L.verify(ok, self.keys).seats, 3)
        with self.assertRaisesRegex(ValidationError, "7 days"):
            L.verify(self.doc(plan="trial", not_after="2027-01-08T00:00:01+00:00"), self.keys)
        with self.assertRaisesRegex(ValidationError, "seat-limited"):
            d = payload(plan="trial", not_after="2027-01-05T00:00:00+00:00")
            d["seats"] = None
            L.verify(L.sign(d, self.k, "test-1"), self.keys)


class Evaluate(unittest.TestCase):
    def setUp(self):
        k = Ed25519PrivateKey.generate()
        self.lic = L.verify(L.sign(payload(), k, "t"), {"t": k.public_key()})

    def test_states(self):
        self.assertEqual(L.evaluate(self.lic, now=NOW, newest_audit_at=None, production=True)["state"], "active")
        st = L.evaluate(self.lic, now="2028-01-01T00:00:00+00:00", newest_audit_at=None, production=True)
        self.assertEqual((st["state"], st["writable"]), ("expired", False))
        self.assertEqual(L.evaluate(self.lic, now="2026-12-31T00:00:00+00:00", newest_audit_at=None, production=True)["state"], "invalid")
        self.assertEqual(L.evaluate(None, now=NOW, newest_audit_at=None, production=True)["state"], "unlicensed")
        dev = L.evaluate(None, now=NOW, newest_audit_at=None, production=False)
        self.assertEqual((dev["state"], dev["writable"]), ("development", True))
        self.assertEqual(L.evaluate(self.lic, now=NOW, newest_audit_at=None, production=True, error="bad")["state"], "invalid")

    def test_clock_rollback_makes_the_instance_read_only(self):
        st = L.evaluate(self.lic, now=NOW, newest_audit_at="2027-03-03T12:00:00+00:00", production=True)
        self.assertEqual((st["state"], st["writable"]), ("clock_rollback", False))
        st = L.evaluate(self.lic, now=NOW, newest_audit_at="2027-03-02T11:00:00+00:00", production=True)   # within 24 h skew
        self.assertEqual(st["state"], "active")

    def test_check_gates_writes_and_features_only(self):
        active = L.evaluate(self.lic, now=NOW, newest_audit_at=None, production=True)
        L.check(active, "case.create")
        L.check(active, "incident.write")
        L.check(active, "endpoint.collect")                       # team includes endpoints
        expired = L.evaluate(self.lic, now="2029-01-01T00:00:00+00:00", newest_audit_at=None, production=True)
        for p in ("case.read", "evidence.verify", "audit.verify", "custody.read", "report.read", "user.manage", "license.manage",
                  "case.export", "support.bundle"):    # the website promises read and export after expiry
            L.check(expired, p)                                   # reading and integrity work never stop
        with self.assertRaises(L.LicenseError) as cm:
            L.check(expired, "evidence.ingest")
        self.assertEqual(cm.exception.code, "license_expired")

    def test_plan_without_feature_is_refused(self):
        k = Ed25519PrivateKey.generate()
        lic = L.verify(L.sign(payload(plan="individual"), k, "t"), {"t": k.public_key()})
        st = L.evaluate(lic, now=NOW, newest_audit_at=None, production=True)
        L.check(st, "hunt.run")
        with self.assertRaises(L.LicenseError) as cm:
            L.check(st, "endpoint.collect")
        self.assertEqual(cm.exception.code, "license_feature")


class TrustAnchors(unittest.TestCase):
    def test_embedded_key_refuses_operator_override(self):
        k = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as d:
            emb = Path(d) / "license_keys.txt"
            emb.write_text("# vendor\n" + L.public_key_line("vendor-1", k.public_key()) + "\n")
            other = Path(d) / "mine.txt"
            other.write_text(L.public_key_line("mine", Ed25519PrivateKey.generate().public_key()) + "\n")
            with mock.patch.object(L, "EMBEDDED_KEYS", emb):
                self.assertEqual(set(L.trusted_keys(None)), {"vendor-1"})
                with self.assertRaisesRegex(ConfigError, "refused"):
                    L.trusted_keys(str(other))
            empty = Path(d) / "empty.txt"
            empty.write_text("# no keys\n")
            with mock.patch.object(L, "EMBEDDED_KEYS", empty):
                self.assertEqual(set(L.trusted_keys(str(other))), {"mine"})

    def test_repository_ships_no_vendor_key(self):
        self.assertEqual(L.load_public_keys(str(L.EMBEDDED_KEYS)), {})

    def test_malformed_key_file_is_a_config_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "k.txt"
            p.write_text("id notbase64!!\n")
            self.assertRaises(ConfigError, L.load_public_keys, str(p))
            self.assertRaises(ConfigError, L.load_public_keys, str(Path(d) / "missing"))


class IssuingTool(unittest.TestCase):
    TOOL = Path(__file__).resolve().parents[2] / "scripts" / "license_issue.py"

    def test_refuses_to_write_a_private_key_inside_the_repository(self):
        out = Path(__file__).resolve().parents[2] / "should-not-exist.pem"
        r = subprocess.run([sys.executable, str(self.TOOL), "keygen", "--key-id", "x", "--out", str(out)], capture_output=True, text=True,
                           env={"ARGUS_LICENSE_KEY_PASSPHRASE": "a-long-test-passphrase", "PATH": "/usr/bin:/bin"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("inside a git working tree", r.stderr)
        self.assertFalse(out.exists())

    def test_keygen_and_issue_round_trip_outside_the_repository(self):
        env = {"ARGUS_LICENSE_KEY_PASSPHRASE": "a-long-test-passphrase", "PATH": "/usr/bin:/bin"}
        with tempfile.TemporaryDirectory() as d:
            key = Path(d) / "k.pem"
            r = subprocess.run([sys.executable, str(self.TOOL), "keygen", "--key-id", "t1", "--out", str(key)], capture_output=True,
                               text=True, env=env, check=True)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertIn(b"ENCRYPTED PRIVATE KEY", key.read_bytes())
            self.assertNotIn("PRIVATE", r.stdout)                       # only the public line is printed
            (Path(d) / "pub.txt").write_text(r.stdout)
            r2 = subprocess.run([sys.executable, str(self.TOOL), "trial", "--key", str(key), "--key-id", "t1", "--license-id", "T-1",
                                 "--customer", "Prospect"], capture_output=True, text=True, env=env, check=True)
            lic = L.verify(r2.stdout, L.load_public_keys(str(Path(d) / "pub.txt")))
            self.assertEqual(lic.plan, "trial")
            self.assertLessEqual(lic.not_after - lic.not_before, L.TRIAL_MAX)


if __name__ == "__main__":
    unittest.main()
