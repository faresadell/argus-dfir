"""Cloud, SaaS and identity audit logs on SYNTHETIC fixtures (tests/fixtures/cloudfix.py): parser and classifier FIXTURE tests, no real tenant data."""
import json
import random
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import cloudfix as F  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import cloudlogs as C  # noqa: E402

ALL = {"cloudtrail": "aws_cloudtrail", "entra_signin": "entra_signin", "entra_audit": "entra_audit", "okta": "okta_system", "gcp": "gcp_audit",
       "workspace": "google_workspace", "azure_activity": "azure_activity", "m365_json": "m365_audit", "m365_csv": "m365_audit"}


def cls(b):
    return classify_head(b[:2048], len(b))


class Classify(unittest.TestCase):
    def test_every_source_is_recognised_by_content(self):
        for fn, src in ALL.items():
            c = cls(getattr(F, fn)())
            self.assertEqual((c["evidence_type"], c["signature"]), ("cloud_audit_log", f"cloud_{src}"), fn)

    def test_other_json_and_text_are_not_cloud_logs(self):
        for b in (b'{"name": "x", "version": 1}', b"[1, 2, 3]", b"eventSource eventVersion as prose\n", b'{"eventSource": "only one key"}'):
            self.assertNotEqual(cls(b)["evidence_type"], "cloud_audit_log", b)

    def test_linux_auth_log_is_unaffected(self):
        a = b"Mar  5 12:00:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\nMar  5 12:00:02 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"
        self.assertEqual(cls(a)["evidence_type"], "linux_auth_log")


class Parse(unittest.TestCase):
    def test_containers_and_counts(self):
        exp = {"cloudtrail": ("json_object.Records", 34), "entra_signin": ("json_object.value", 6), "entra_audit": ("json_lines", 2), "okta": ("json_array", 4),
               "gcp": ("json_lines", 2), "workspace": ("json_object.items", 2), "azure_activity": ("json_array", 1), "m365_json": ("json_array", 3),
               "m365_csv": ("m365_csv", 1)}
        for fn, (cont, n) in exp.items():
            p = C.parse(getattr(F, fn)())
            self.assertEqual((p["container"], len(p["events"]), p["by_source"]), (cont, n, {ALL[fn]: n}), fn)

    def test_cloudtrail_normalisation(self):
        es = C.parse(F.cloudtrail())["events"]
        spray = [e for e in es if e["ip"] == F.SPRAY_IP]
        self.assertEqual([e["outcome"] for e in spray], ["failure"] * 6 + ["success"])
        self.assertTrue(all(e["category"] == "signin" and e["mfa"] is False for e in spray))
        att = next(e for e in es if e["action"] == "AttachUserPolicy")
        self.assertEqual((att["target"], att["params"]["policyArn"]), ("backup-svc", "arn:aws:iam::aws:policy/AdministratorAccess"))
        root = [e for e in es if e["actor_type"] == "Root"]
        self.assertEqual(len(root), 2)
        self.assertEqual(es[0]["record"], 1)

    def test_time_zones_are_never_guessed(self):
        es = C.parse(F.m365_json())["events"]
        self.assertTrue(all(e["time_zone"] == "utc_documented" for e in es))     # documented UTC, labelled as such
        ok = C.parse(json.dumps({"Records": [{"eventVersion": "1", "eventSource": "s", "eventName": "X", "eventTime": "2026-01-01T00:00:00"}]}).encode())["events"][0]
        self.assertEqual(ok["time_zone"], "none")                              # CloudTrail without a zone: not assumed
        bad = C.parse(json.dumps({"Records": [{"eventVersion": "1", "eventSource": "s", "eventName": "X", "eventTime": "yesterday"}]}).encode())["events"][0]
        self.assertEqual((bad["time"], bad["time_zone"]), (None, "missing"))
        self.assertEqual(C.parse(F.gcp())["events"][0]["time"], "2026-03-08T07:00:00.123456Z")   # nanoseconds cut to microseconds

    def test_signin_semantics_per_source(self):
        en = C.parse(F.entra_signin())["events"]
        self.assertEqual([(e["outcome"], e["mfa"]) for e in en][-2:], [("success", False), ("success", True)])
        self.assertTrue(en[0]["error"].startswith("500121"))
        ws = C.parse(F.workspace())["events"]
        self.assertEqual((ws[0]["category"], ws[0]["mfa"], ws[1]["action"]), ("signin", False, "ASSIGN_ROLE"))
        m = C.parse(F.m365_json())["events"]
        self.assertEqual((m[0]["ip"], m[0]["params"]["ForwardTo"], m[1]["category"]), ("192.0.2.50", "drop@exfil.test", "signin"))

    def test_bad_lines_and_unknown_records_are_counted_not_interpreted(self):
        b = b'{"eventVersion":"1","eventSource":"s","eventName":"A","eventTime":"2026-01-01T00:00:00Z"}\nnot json\n{"foo": 1}\n[1]\n'
        p = C.parse(b)
        self.assertEqual((len(p["events"]), p["not_json"], p["unrecognised_records"]), (1, 1, 2))
        self.assertEqual(C.parse(F.m365_csv())["not_json"], 1)

    def test_request_bodies_are_not_copied(self):
        r = {"eventVersion": "1", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "eventTime": "2026-01-01T00:00:00Z",
             "requestParameters": {"userName": "x", "password": "Sup3rSecretValue", "passwordResetRequired": False}}
        e = C.parse(json.dumps({"Records": [r]}).encode())["events"][0]
        self.assertNotIn("Sup3rSecretValue", repr(e))
        self.assertEqual(e["params"], {"userName": "x"})

    def test_values_are_bounded(self):
        r = {"eventVersion": "1", "eventSource": "s", "eventName": "A" * 5000, "eventTime": "2026-01-01T00:00:00Z", "userAgent": "u" * 9000}
        e = C.parse(json.dumps([r]).encode())["events"][0]
        self.assertLessEqual(max(len(e["action"]), len(e["user_agent"])), 200)

    def test_fuzz_never_raises(self):
        rnd = random.Random(7)
        seeds = [getattr(F, fn)() for fn in ALL]
        for _ in range(300):
            b = bytearray(rnd.choice(seeds))
            for _ in range(rnd.randint(1, 30)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            C.parse(bytes(b[:rnd.randint(0, len(b))]))
            C.detect(bytes(b[:2048]))


if __name__ == "__main__":
    unittest.main()
