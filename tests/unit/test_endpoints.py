"""Endpoint fleet: profile validation, path matching, signed jobs, enrollment, governed collection and its audit trail, at the service level.
Files are uploaded through the real ingest path; nothing is executed. Synthetic data only."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import DEV_USERS, force_remove  # noqa: E402

from argus_core import fleet as F  # noqa: E402
from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.errors import AuthenticationError, AuthorizationError, ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

import hashlib  # noqa: E402

BASE = {"id": "t_prof", "version": 1, "title": "t", "platform": "linux", "description": "d", "requires_approval": False, "max_files": 5,
        "max_file_bytes": 1000, "max_total_bytes": 2000, "items": [{"glob": "/var/log/auth.log*", "description": "x"}]}


class Profiles(unittest.TestCase):
    def test_shipped_catalogue_loads(self):
        cat = F.load_catalog()
        self.assertGreaterEqual(len(cat), 8)
        for pid, e in cat.items():
            self.assertRegex(e["sha256"], r"^[0-9a-f]{64}$")
            self.assertIn(e["profile"]["platform"], F.PLATFORMS)
        self.assertTrue(cat["linux_shell_history"]["profile"]["requires_approval"])
        self.assertTrue(cat["browser_history"]["profile"]["requires_approval"])

    def test_no_shipped_profile_reaches_secrets(self):
        cat = F.load_catalog()
        for e in cat.values():
            for p in ("/etc/shadow", "/etc/gshadow", "/root/.ssh/id_rsa", "/home/alice/.ssh/id_ed25519", "C:/Windows/System32/config/SAM"):
                self.assertFalse(F.path_allowed(e["profile"], p), (e["profile"]["id"], p))

    def test_glob_refusals(self):
        for g, plat in (("var/log/x", "linux"), ("/var/../etc/shadow", "linux"), ("/var/**/x", "linux"), ("/*/x", "linux"),
                        ("/var//x", "linux"), ("C:\\Windows\\x", "windows"), ("/Windows/x", "windows"), ("/", "linux")):
            with self.subTest(g=g), self.assertRaises(ValidationError):
                F.validate_glob(g, plat)
        self.assertEqual(F.validate_glob("C:/Windows/Prefetch/*.pf", "windows"), "C:/Windows/Prefetch/*.pf")

    def test_profile_refusals(self):
        for bad in ({**BASE, "command": "rm -rf /"}, {**BASE, "max_files": 0}, {**BASE, "requires_approval": "no"}, {**BASE, "platform": "bsd"},
                    {**BASE, "items": [{"glob": "/x", "run": "y"}]}, {k: v for k, v in BASE.items() if k != "items"}):
            with self.subTest(bad=sorted(bad)), self.assertRaises(ValidationError):
                F.validate_profile(bad, "t")

    def test_path_matching_is_per_segment(self):
        p = F.validate_profile({**BASE, "items": [{"glob": "/home/*/.bash_history"}, {"glob": "/var/log/auth.log*"}]}, "t")
        self.assertTrue(F.path_allowed(p, "/home/alice/.bash_history"))
        self.assertTrue(F.path_allowed(p, "/var/log/auth.log.1"))
        for bad in ("/home/a/b/.bash_history", "/home/../etc/.bash_history", "/var/log/../log/auth.log", "/var/log/auth.log\x00",
                    "/var/log\\auth.log", "/var/log//auth.log", "/etc/shadow", 5, None):
            self.assertFalse(F.path_allowed(p, bad), bad)
        w = F.validate_profile({**BASE, "platform": "windows", "items": [{"glob": "C:/Windows/Prefetch/*.pf"}]}, "t")
        self.assertTrue(F.path_allowed(w, "c:/windows/prefetch/CMD.EXE-1234.PF"))


class Signing(unittest.TestCase):
    def test_sign_verify_and_tamper(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(force_remove, d)
        s = F.JobSigner(d / "k" / "job.key")
        body = F.job_body("j1", "e1", {"profile": BASE, "sha256": "a" * 64}, "2026-01-01T00:00:00", "2026-01-02T00:00:00")
        sig = s.sign(body)
        self.assertTrue(F.verify_job(s.public_key_b64(), body, sig))
        self.assertFalse(F.verify_job(s.public_key_b64(), {**body, "profile_id": "linux_shell_history"}, sig))
        self.assertFalse(F.verify_job(s.public_key_b64(), body, "AAAA"))
        self.assertEqual(os.stat(d / "k" / "job.key").st_mode & 0o777, 0o600)
        self.assertEqual(F.JobSigner(d / "k" / "job.key").public_key_b64(), s.public_key_b64())        # stable across restarts
        os.chmod(d / "k" / "job.key", 0o644)
        with self.assertRaisesRegex(ValidationError, "chmod 600"):
            F.JobSigner(d / "k" / "job.key").public_key_b64()

    def test_secrets(self):
        t = F.new_secret(F.ENROLL_PREFIX)
        self.assertTrue(F.looks_like(F.ENROLL_PREFIX, t))
        self.assertFalse(F.looks_like(F.CRED_PREFIX, t))
        self.assertNotEqual(t, F.new_secret(F.ENROLL_PREFIX))
        self.assertEqual(len(F.secret_hash(t)), 64)


class FleetService(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-fleet-"))
        self.addCleanup(force_remove, self.tmp)
        self.auth = DevIdentityAuthenticator([dict(u) for u in DEV_USERS])
        self.svc = EvidenceService.open(self.tmp / "data", self.auth)
        a = self.auth.authenticate
        self.ex, self.ex2, self.ad = a({"username": "examiner1"}), a({"username": "examiner2"}), a({"username": "admin1"})
        self.case = self.svc.create_case(self.ex, "Fleet case")
        self.svc.grant_case_access(self.ex, self.case.id, self.ex2.subject_id)

    def enroll(self, os_name="linux", host="web1"):
        t = self.svc.create_enrollment_token(self.ad, "web servers", 2)
        return self.svc.enroll_endpoint(t["token"], host, os_name, "x86_64", "1.0.0")

    def file(self, data: bytes) -> str:
        fd, p = tempfile.mkstemp(dir=self.tmp)
        os.write(fd, data)
        os.close(fd)
        return p

    def test_enrollment_is_single_use_and_secrets_are_hashed(self):
        t = self.svc.create_enrollment_token(self.ad, "batch", 1)
        self.assertNotIn("token", self.svc.list_enrollment_tokens(self.ad)[0])
        e = self.svc.enroll_endpoint(t["token"], "web1", "linux", "x86_64", "1.0.0")
        self.assertEqual(e["job_public_key"], t["job_public_key"])
        with self.assertRaises(AuthenticationError):
            self.svc.enroll_endpoint(t["token"], "web2", "linux", "x86_64", "1.0.0")
        self.assertEqual(self.svc.list_enrollment_tokens(self.ad)[0]["state"], "used")
        db = sqlite3.connect(self.svc.repo.db_path)
        self.addCleanup(db.close)
        dump = "\n".join(db.iterdump())
        self.assertNotIn(t["token"], dump)
        self.assertNotIn(e["credential"], dump)
        self.assertIn(F.secret_hash(e["credential"]), dump)
        acts = [x.payload for x in self.svc.repo.audit_chain()]
        self.assertIn("endpoint.enrollment_refused", [x["action"] for x in acts])
        self.assertNotIn(t["token"], json.dumps(acts))

    def test_revoked_or_expired_tokens_and_revoked_endpoints(self):
        t = self.svc.create_enrollment_token(self.ad, "x", 1)
        self.svc.revoke_enrollment_token(self.ad, t["id"])
        with self.assertRaises(AuthenticationError):
            self.svc.enroll_endpoint(t["token"], "h", "linux", "x86_64", "1")
        with self.assertRaises(AuthenticationError):
            self.svc.enroll_endpoint("aet_" + "x" * 43, "h", "linux", "x86_64", "1")
        e = self.enroll()
        ep = self.svc.authenticate_endpoint(e["credential"])
        self.assertEqual(self.svc.get_endpoint(self.ex, ep["id"])["status"], "online")
        job = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "triage")
        self.svc.revoke_endpoint(self.ad, ep["id"], "decommissioned")
        with self.assertRaises(AuthenticationError):
            self.svc.authenticate_endpoint(e["credential"])
        self.assertEqual(self.svc.get_endpoint(self.ex, ep["id"])["status"], "revoked")
        with self.assertRaises(ValidationError):
            self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "again")
        self.assertEqual(self.svc.get_collection(self.ex, job["id"])["state"], "ready")         # never delivered

    def test_request_validation(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        for prof in ("windows_prefetch", "nope"):
            with self.subTest(prof=prof), self.assertRaises(ValidationError):
                self.svc.request_collection(self.ex, self.case.id, ep["id"], prof, "x")
        with self.assertRaises(ValidationError):
            self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "")
        other = self.svc.create_case(self.ad if False else self.ex2, "Not shared")
        with self.assertRaises(AuthorizationError):
            self.svc.request_collection(self.ex, other.id, ep["id"], "linux_auth_logs", "x")
        with self.assertRaises(AuthorizationError):
            self.svc.request_collection(self.ad, self.case.id, ep["id"], "linux_auth_logs", "x")     # admins do not collect

    def test_full_collection_with_custody_and_manifest(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        job = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "suspected SSH brute force")
        self.assertEqual(job["state"], "ready")
        jobs = self.svc.endpoint_jobs(ep)
        self.assertEqual(len(jobs), 1)
        self.assertTrue(F.verify_job(self.svc.job_signer().public_key_b64(), jobs[0]["job"], jobs[0]["signature"]))
        self.assertEqual(jobs[0]["job"]["profile_sha256"], self.svc.collection_catalog()["linux_auth_logs"]["sha256"])
        self.assertEqual(self.svc.get_collection(self.ex, job["id"])["state"], "delivered")
        data = b"Nov 28 10:00:01 web1 sshd[11]: Failed password for root from 203.0.113.7\n"
        sha = hashlib.sha256(data).hexdigest()
        with self.assertRaises(ValidationError):                                    # not part of the profile
            self.svc.endpoint_upload(ep, job["id"], "/etc/shadow", sha, self.file(data))
        with self.assertRaises(Exception):                                          # declared hash must match the bytes
            self.svc.endpoint_upload(ep, job["id"], "/var/log/auth.log", "0" * 64, self.file(data))
        r = self.svc.endpoint_upload(ep, job["id"], "/var/log/auth.log", sha, self.file(data), mtime="2025-11-28T10:00:00+00:00")
        self.assertEqual(r["sha256"], sha)
        with self.assertRaises(ValidationError):
            self.svc.endpoint_upload(ep, job["id"], "/var/log/auth.log", sha, self.file(data))           # duplicate path
        ev = self.svc.get_evidence(self.ex, r["evidence_id"])
        self.assertEqual(ev.case_id, self.case.id)
        custody = self.svc.custody_log(self.ex, r["evidence_id"])
        self.assertEqual(custody[0].actor, f"endpoint:{ep['id']}")
        acq = custody[0].details.get("acquisition") or {}
        self.assertEqual((acq.get("method"), acq.get("source_path"), acq.get("profile_id")),
                         ("endpoint_collection", "/var/log/auth.log", "linux_auth_logs"))
        done = self.svc.endpoint_complete(ep, job["id"], {"collected": [{"path": "/var/log/auth.log", "sha256": sha}],
                                                          "skipped": [{"glob": "/var/log/secure*", "reason": "no matching file"}], "errors": []})
        self.assertEqual(done["state"], "completed")
        full = self.svc.get_collection(self.ex, job["id"])
        self.assertEqual(full["manifest"]["skipped"][0]["reason"], "no matching file")
        self.assertEqual([e["kind"] for e in full["events"]], ["delivered", "artifact", "completed"])
        self.assertEqual(self.svc.endpoint_jobs(ep), [])
        with self.assertRaises(ValidationError):
            self.svc.endpoint_upload(ep, job["id"], "/var/log/auth.log.1", sha, self.file(data))         # finished
        acts = {x.payload["action"] for x in self.svc.repo.audit_chain()}
        for a in ("endpoint.collection_requested", "endpoint.collection_delivered", "endpoint.collection_artifact", "endpoint.collection_completed",
                  "endpoint.upload_refused", "endpoint.enrolled"):
            self.assertIn(a, acts)
        self.assertTrue(self.svc.verify_audit_chain(self.ad).ok)

    def test_manifest_mismatch_fails_the_job(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        job = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x")
        self.svc.endpoint_jobs(ep)
        r = self.svc.endpoint_complete(ep, job["id"], {"collected": [{"path": "/var/log/auth.log", "sha256": "a" * 64}]})
        self.assertEqual((r["state"], r["failure"]), ("failed", "manifest_mismatch"))

    def test_another_endpoint_cannot_touch_the_job(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        ep2 = self.svc.authenticate_endpoint(self.enroll(host="web2")["credential"])
        job = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x")
        self.assertEqual(self.svc.endpoint_jobs(ep2), [])
        self.svc.endpoint_jobs(ep)
        with self.assertRaises(AuthorizationError):
            self.svc.endpoint_upload(ep2, job["id"], "/var/log/auth.log", "a" * 64, self.file(b"x"))
        with self.assertRaises(AuthorizationError):
            self.svc.endpoint_complete(ep2, job["id"], {})

    def test_approval_two_person_rule(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        job = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_shell_history", "attacker commands")
        self.assertEqual(job["state"], "pending_approval")
        self.assertEqual(self.svc.endpoint_jobs(ep), [])                            # not delivered before approval
        with self.assertRaises(ValidationError):
            self.svc.decide_collection(self.ex, job["id"], "approve")              # requester
        with self.assertRaises(ValidationError):
            self.svc.decide_collection(self.ex2, job["id"], "reject")              # rejection needs a note
        self.assertEqual(self.svc.decide_collection(self.ex2, job["id"], "approve", "scope agreed with legal")["approved_by"], self.ex2.actor_id)
        self.assertEqual(len(self.svc.endpoint_jobs(ep)), 1)
        j2 = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_shell_history", "again")
        self.assertEqual(self.svc.decide_collection(self.ex2, j2["id"], "reject", "not proportionate")["state"], "rejected")
        j3 = self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x")
        self.assertEqual(self.svc.cancel_collection(self.ex2, j3["id"], "duplicate")["state"], "cancelled")
        with self.assertRaises(ValidationError):
            self.svc.cancel_collection(self.ex2, j3["id"], "again")

    def test_requester_losing_access_blocks_upload(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        job = self.svc.request_collection(self.ex2, self.case.id, ep["id"], "linux_auth_logs", "x")
        self.svc.endpoint_jobs(ep)
        self.svc.revoke_case_access(self.ex, self.case.id, self.ex2.subject_id)
        data = b"line\n"
        with self.assertRaises(AuthorizationError):
            self.svc.endpoint_upload(ep, job["id"], "/var/log/auth.log", hashlib.sha256(data).hexdigest(), self.file(data))
        self.assertEqual(self.svc.list_evidence(self.ex, self.case.id), [])

    def test_case_scoping_of_collections(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        other = self.svc.create_case(self.ex2, "Other")
        job = self.svc.request_collection(self.ex2, other.id, ep["id"], "linux_auth_logs", "x")
        with self.assertRaises(AuthorizationError):
            self.svc.get_collection(self.ex, job["id"])
        with self.assertRaises(AuthorizationError):
            self.svc.get_collection(self.ad, job["id"])
        self.assertNotIn(job["id"], [c["id"] for c in self.svc.list_my_collections(self.ex)])

    def test_append_only(self):
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        self.svc.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x")
        self.svc.endpoint_jobs(ep)                                                  # one event row
        con = sqlite3.connect(self.svc.repo.db_path)
        self.addCleanup(con.close)
        for sql in ("UPDATE endpoints SET hostname='x'", "DELETE FROM endpoint_enrollment_tokens", "DELETE FROM collection_jobs",
                    "UPDATE collection_job_events SET kind='completed'"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                con.execute(sql)

    def test_licence_gating(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from argus_core import licensing as L
        from argus_core.licensing import LicenseError
        ep = self.svc.authenticate_endpoint(self.enroll()["credential"])
        k = Ed25519PrivateKey.generate()
        doc = L.sign({"license_id": "L-ind", "customer": "Example", "plan": "individual", "deployment": "self_hosted",
                      "issued_at": "2026-01-01T00:00:00+00:00", "not_before": "2026-01-01T00:00:00+00:00",
                      "not_after": "2030-01-01T00:00:00+00:00"}, k, "t")
        ind = EvidenceService.open(self.tmp / "data", self.auth, license_required=True, license_keys={"t": k.public_key()})
        for call in (lambda: ind.create_enrollment_token(self.ad, "x", 1),
                     lambda: ind.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x")):
            with self.assertRaises(LicenseError):
                call()
        ind.install_license(self.ad, json.dumps(doc))
        st = ind.license_state()
        self.assertEqual((st["state"], st["license"]["plan"]), ("active", "individual"))
        self.assertNotIn("endpoints", st["features"])
        for call in (lambda: ind.create_enrollment_token(self.ad, "x", 1),
                     lambda: ind.request_collection(self.ex, self.case.id, ep["id"], "linux_auth_logs", "x"),
                     lambda: ind.enroll_endpoint("aet_" + "y" * 43, "h", "linux", "x86_64", "1")):
            with self.assertRaises(LicenseError):
                call()
        self.assertTrue(ind.list_endpoints(self.ex))                                # reads stay available


if __name__ == "__main__":
    unittest.main()
