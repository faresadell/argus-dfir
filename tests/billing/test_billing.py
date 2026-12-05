"""Vendor billing service: Paddle signature verification (with the official SDK's test vector), idempotent append-only ledger,
licence issuance only from the price map, and the webhook HTTP endpoint."""
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "billing")]
from argus_billing import paddle  # noqa: E402
from argus_billing.billing import Billing, Issuer, load_price_map  # noqa: E402
from argus_billing.provider import PayloadError, SignatureError  # noqa: E402
from argus_billing.store import Ledger  # noqa: E402
from argus_core import licensing  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,  # noqa: E402
)

SECRET = "pdl_ntf_test_secret_not_real_0123456789"
NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
PRICES = {"pri_team": {"plan": "team", "seats_per_unit": 1}, "pri_pro": {"plan": "professional"},
          "pri_ent": {"plan": "enterprise", "max_cases": 500, "deployment": "cloud"}}


def event(event_id="evt_1", etype="subscription.activated", status="active", items=(("pri_team", 5),), ends="2027-01-05T00:00:00Z",
          custom=None, sub="sub_01abc"):
    return json.dumps({"event_id": event_id, "event_type": etype, "occurred_at": "2026-12-05T11:59:00Z",
                       "data": {"id": sub, "status": status, "customer_id": "ctm_01xyz", "custom_data": custom,
                                "items": [{"status": "active", "quantity": q, "price": {"id": p}} for p, q in items],
                                "current_billing_period": {"starts_at": "2026-12-05T00:00:00Z", "ends_at": ends} if ends else None}}).encode()


def signed(body, secret=SECRET, ts=None):
    ts = int(NOW.timestamp()) if ts is None else ts
    return {"Paddle-Signature": f"ts={ts};h1={paddle.sign(secret, ts, body)}"}


class Signature(unittest.TestCase):
    def test_official_sdk_vector(self):
        # From paddle-python-sdk 1.20.0 tests (Apache-2.0): a dummy h1 first, the valid one second.
        hdr = {"Paddle-Signature": "ts=1696195954;h1=dummy;h1=d96299976a6eb066f484d7fde011ac56fc32b38fc9940bc419d6e537fdc6ef02"}
        paddle.verify(hdr, b"hello-world", ["pdl_ntf_01hbpjmytsa32fhr36nqgc3kgb_WvRO0eL4Bj9rgYYIBZY6wZhG4EHy9jzh"], 1696195954, 5)
        with self.assertRaises(SignatureError):
            paddle.verify(hdr, b"hello-world!", ["pdl_ntf_01hbpjmytsa32fhr36nqgc3kgb_WvRO0eL4Bj9rgYYIBZY6wZhG4EHy9jzh"], 1696195954, 5)

    def test_rejections(self):
        body, now = b"{}", NOW.timestamp()
        for headers in ({}, {"Paddle-Signature": "garbage"}, {"Paddle-Signature": "ts=1;ts=2;h1=a"}, {"Paddle-Signature": "ts=x;h1=a"},
                        {"Paddle-Signature": f"ts={int(now)}"}, {"Paddle-Signature": f"ts={int(now)};h1=a;v2=b"},
                        signed(body, "wrong-secret"), signed(body, ts=int(now) - 301), signed(body, ts=int(now) + 301)):
            with self.assertRaises(SignatureError, msg=headers):
                paddle.verify(headers, body, [SECRET], now, 300)

    def test_rotation_and_header_case(self):
        body = b"x"
        h = {"paddle-signature": signed(body, "old-secret")["Paddle-Signature"]}
        paddle.verify(h, body, ["new-secret", "old-secret"], NOW.timestamp(), 300)

    def test_parse_checks_signature_before_json(self):
        p = paddle.PaddleProvider([SECRET])
        with self.assertRaises(SignatureError):
            p.parse({"Paddle-Signature": "ts=1;h1=00"}, b"not json", NOW.timestamp())
        with self.assertRaises(PayloadError):
            p.parse(signed(b"not json"), b"not json", NOW.timestamp())
        self.assertNotIn(SECRET, repr(p))


class Issuance(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.ledger = Ledger(":memory:")
        self.b = Billing(self.ledger, Issuer(self.key, "test-key"), load_price_map(PRICES), clock=lambda: NOW)
        self.p = paddle.PaddleProvider([SECRET])
        self.addCleanup(self.ledger.close)

    def run_event(self, body):
        return self.b.handle(self.p.parse(signed(body), body, NOW.timestamp()), body)

    def test_active_subscription_issues_a_verifiable_licence(self):
        r = self.run_event(event(custom={"argus_customer": "Example Labs"}))
        self.assertEqual(r["outcome"], "issued")
        doc = json.loads(self.ledger.licence_document(r["license_id"]))
        lic = licensing.verify(doc, {"test-key": self.key.public_key()})
        p = doc["payload"]
        self.assertEqual((p["plan"], p["seats"], p["customer"], p["deployment"]), ("team", 5, "Example Labs", "self_hosted"))
        self.assertEqual(p["not_after"], "2027-01-12T00:00:00+00:00")       # period end + 7 days grace
        self.assertTrue(lic)

    def test_duplicates_and_redeliveries_issue_once(self):
        r1 = self.run_event(event())
        self.assertEqual(self.run_event(event())["outcome"], "duplicate")
        r3 = self.run_event(event(event_id="evt_2", etype="subscription.updated"))      # same terms, new event id
        self.assertEqual(r3["outcome"], "recorded")
        self.assertEqual([x["license_id"] for x in self.ledger.licences()], [r1["license_id"]])
        renewal = self.run_event(event(event_id="evt_3", etype="subscription.updated", ends="2027-02-05T00:00:00Z"))
        self.assertEqual(renewal["outcome"], "issued")
        upgrade = self.run_event(event(event_id="evt_4", etype="subscription.updated", items=(("pri_team", 8),), ends="2027-02-05T00:00:00Z"))
        self.assertEqual(upgrade["outcome"], "issued")
        self.assertEqual(len(self.ledger.licences("sub_01abc")), 3)

    def test_never_guesses(self):
        self.assertEqual(self.run_event(event(event_id="u", items=(("pri_unknown", 1),)))["outcome"], "unmapped")
        self.assertEqual(self.run_event(event(event_id="a", items=(("pri_team", 1), ("pri_pro", 1))))["outcome"], "ambiguous")
        self.assertEqual(self.run_event(event(event_id="s", ends="2026-11-01T00:00:00Z"))["outcome"], "stale")
        self.assertEqual(self.run_event(event(event_id="n", ends=None))["outcome"], "rejected")
        for st in ("canceled", "paused", "past_due", "trialing"):
            self.assertEqual(self.run_event(event(event_id=st, status=st))["outcome"], "recorded")
        tx = json.dumps({"event_id": "t", "event_type": "transaction.completed", "occurred_at": "x", "data": {"id": "txn_1"}}).encode()
        self.assertEqual(self.run_event(tx)["outcome"], "recorded")
        self.assertEqual(self.ledger.licences(), [])
        self.assertEqual(len(self.ledger.events(100)), 9)

    def test_customer_fallback_and_plan_options(self):
        r = self.run_event(event(event_id="e", items=(("pri_ent", 1),), custom={"argus_customer": ""}))
        p = json.loads(self.ledger.licence_document(r["license_id"]))["payload"]
        self.assertEqual((p["customer"], p["plan"], p["max_cases"], p["deployment"]), ("ctm_01xyz", "enterprise", 500, "cloud"))
        self.assertNotIn("seats", p)

    def test_ledger_is_append_only(self):
        self.run_event(event())
        for sql in ("UPDATE events SET outcome='x'", "DELETE FROM events", "UPDATE licences SET plan='enterprise'", "DELETE FROM licences"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.ledger._db.execute(sql)

    def test_price_map_validation(self):
        for bad in ({"pri": {"plan": "trial"}}, {"pri": {"plan": "gold"}}, {"pri": {"plan": "team", "seats": 0}},
                    {"pri": {"plan": "team", "seats": 2, "seats_per_unit": 1}}, {"pri": {"plan": "team", "extra": 1}},
                    {"bad id!": {"plan": "team"}}, {"pri": {"plan": "team", "deployment": "moon"}}):
            with self.assertRaises(ValueError, msg=bad):
                load_price_map(bad)


class Http(unittest.TestCase):
    def test_endpoint(self):
        from argus_billing.app import create_app
        from starlette.testclient import TestClient
        key = Ed25519PrivateKey.generate()
        led = Ledger(":memory:")
        self.addCleanup(led.close)
        b = Billing(led, Issuer(key, "k"), load_price_map(PRICES), clock=lambda: NOW)
        c = TestClient(create_app(paddle.PaddleProvider([SECRET]), b, clock=lambda: NOW.timestamp()))
        body = event()
        self.assertEqual(c.post("/webhooks/paddle", content=body, headers={"Paddle-Signature": "ts=1;h1=00"}).status_code, 401)
        r = c.post("/webhooks/paddle", content=body, headers=signed(body))
        self.assertEqual((r.status_code, r.json()), (200, {"outcome": "issued"}))
        self.assertEqual(c.post("/webhooks/paddle", content=body, headers=signed(body)).json(), {"outcome": "duplicate"})
        self.assertEqual(c.post("/webhooks/paddle", content=b"[]", headers=signed(b"[]")).status_code, 400)
        big = b"x" * (1024 * 1024 + 1)
        self.assertEqual(c.post("/webhooks/paddle", content=big, headers=signed(big)).status_code, 413)
        self.assertEqual(c.get("/webhooks/paddle").status_code, 405)
        self.assertEqual(c.get("/healthz").json(), {"status": "ok"})


class Config(unittest.TestCase):
    def test_build_requires_encrypted_key_and_private_files(self):
        from argus_billing.config import BillingConfigError, build
        from cryptography.hazmat.primitives.serialization import (
            BestAvailableEncryption,
            Encoding,
            NoEncryption,
            PrivateFormat,
        )
        with tempfile.TemporaryDirectory() as d:
            def w(name, data, mode=0o600):
                p = os.path.join(d, name)
                Path(p).write_bytes(data if isinstance(data, bytes) else data.encode())
                os.chmod(p, mode)
                return p
            k = Ed25519PrivateKey.generate()
            env = {"ARGUS_BILLING_DB": os.path.join(d, "ledger.db"),
                   "ARGUS_BILLING_PADDLE_SECRETS_FILE": w("secrets", f"# current\n{SECRET}\n"),
                   "ARGUS_BILLING_VENDOR_KEY_FILE": w("key.pem", k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                                                                 BestAvailableEncryption(b"correct horse battery"))),
                   "ARGUS_BILLING_VENDOR_KEY_PASSPHRASE_FILE": w("pass", "correct horse battery\n"),
                   "ARGUS_BILLING_VENDOR_KEY_ID": "vendor-test", "ARGUS_BILLING_PRICE_MAP": w("prices.json", json.dumps(PRICES), 0o644)}
            provider, billing = build(env)
            billing.ledger.close()
            self.assertEqual(stat.S_IMODE(os.stat(env["ARGUS_BILLING_DB"]).st_mode), 0o600)
            self.assertNotIn(SECRET, repr(provider) + repr(billing.issuer))
            os.chmod(env["ARGUS_BILLING_PADDLE_SECRETS_FILE"], 0o644)
            with self.assertRaises(BillingConfigError):
                build(env)
            os.chmod(env["ARGUS_BILLING_PADDLE_SECRETS_FILE"], 0o600)
            plain = w("plain.pem", k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
            with self.assertRaises(BillingConfigError):
                build({**env, "ARGUS_BILLING_VENDOR_KEY_FILE": plain})
            with self.assertRaises(BillingConfigError):
                build({**env, "ARGUS_BILLING_VENDOR_KEY_PASSPHRASE_FILE": w("badpass", "wrong passphrase!!")})


if __name__ == "__main__":
    unittest.main()
