"""The whole evidence -> analysis -> finding -> review -> report workflow over REAL HTTP against a real uvicorn server,
real session authentication, the real service/repository and the real ExifTool (skipped loudly if it is missing)."""
import hashlib
import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase, PW, upw  # noqa: E402
import support_files  # noqa: E402


class Workflow(ApiTestCase):
    with_worker = True
    def test_auth_cycle_and_session_status(self):
        r = self.http.post(self.base + "/v1/auth/login", json={"username": "alice", "password": upw("alice")})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["token_type"], "Bearer")
        self.assertEqual(body["user"]["roles"], ["examiner"])
        self.assertTrue(body["token"].startswith("argus1_"))
        tok = body["token"]
        me = self.call("GET", "/v1/auth/session", token=tok)
        self.assertEqual((me.status_code, me.json()["username"]), (200, "alice"))
        self.assertEqual(self.call("POST", "/v1/auth/logout", token=tok).status_code, 204)
        r = self.call("GET", "/v1/auth/session", token=tok)
        self.assertEqual((r.status_code, self.error_code(r)), (401, "authentication_required"))

    def test_health_ready_tools_and_openapi_need_no_secrets(self):
        for path in ("/healthz", "/readyz"):
            r = self.http.get(self.base + path)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(set(r.json()), {"status"})
        self.assertEqual(self.call("GET", "/v1/tools").status_code, 401)
        r = self.call("GET", "/v1/tools", "alice")
        rows = {t["tool"]: t for t in r.json()}
        self.assertTrue(rows["exiftool"]["integrated"])
        self.assertTrue(rows["sleuthkit"]["integrated"])               # Phase 10: integrated (real runs: tests/api/test_api_sleuthkit.py)
        for name in ("volatility3", "yara", "tshark", "autopsy", "plaso", "kape", "ftk-imager"):
            self.assertFalse(rows[name]["integrated"])
            self.assertFalse(rows[name]["available"])
        self.assertEqual((rows["exiftool"]["state"], rows["exiftool"]["available"]), ("available", True))  # worker-reported
        self.assertEqual(rows["exiftool"]["sandboxed"], self.worker_backend == "runc")
        self.assertNotIn("reason", rows["exiftool"])  # error text (may name server paths) is admin-only
        self.assertEqual(self.http.get(self.base + "/v1/openapi.json").json()["openapi"], "3.1.0")

    def test_users_admin_only_and_never_expose_verifiers(self):
        self.assertEqual(self.call("GET", "/v1/users", "alice").status_code, 403)
        r = self.call("GET", "/v1/users", "root.admin")
        self.assertEqual(r.status_code, 200)
        self.assertEqual({u["username"] for u in r.json()} >= {"alice", "bob", "root.admin"}, True)
        self.assertNotIn("password", r.text.lower().replace("password_changed", ""))
        self.assertNotIn("argon2", r.text)

    def test_full_workflow(self):
        support_files.require_exiftool()
        import os
        self.svc.registry.get("exiftool")  # the service already holds the registry
        os.environ["ARGUS_EXIFTOOL_PATH"] = support_files.exiftool_path()
        photo = support_files.make_jpeg(self.tmp / "api.jpg", make="ARGUS-API-TEST")
        data = photo.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        h = {"Content-Type": "application/octet-stream"}

        r = self.call("POST", "/v1/cases", "alice", json={"name": "API case", "description": "d"})
        self.assertEqual(r.status_code, 201)
        case = r.json()["id"]
        self.assertEqual([c["id"] for c in self.call("GET", "/v1/cases", "alice").json()], [case])
        self.assertEqual(self.call("GET", "/v1/cases", "bob").json(), [])

        # ingest: declared hash is enforced
        r = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=data, headers=h,
                      params={"filename": "../../etc/api.jpg", "declared_sha256": "0" * 64})
        self.assertEqual((r.status_code, self.error_code(r)), (409, "integrity_failure"))
        r = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=data, headers=h,
                      params={"filename": "../../etc/api.jpg", "declared_sha256": digest, "source_description": "test"})
        self.assertEqual(r.status_code, 201, r.text)
        ev = r.json()
        self.assertEqual((ev["sha256"], ev["size_bytes"], ev["original_filename"]), (digest, len(data), "api.jpg"))
        self.assertNotIn("storage_relpath", ev)
        self.assertEqual(self.call("GET", f"/v1/evidence/{ev['id']}", "alice").json()["sha256"], digest)
        self.assertEqual(len(self.call("GET", f"/v1/cases/{case}/evidence", "alice").json()), 1)

        # integrity + custody
        v = self.call("POST", f"/v1/evidence/{ev['id']}/verify", "alice").json()
        self.assertEqual((v["result"], v["state_after"]), ("match", "available"))
        actions = [e["action"] for e in self.call("GET", f"/v1/evidence/{ev['id']}/custody", "alice").json()]
        self.assertEqual(actions[:2], ["uploaded", "verified"])
        self.assertTrue(self.call("GET", f"/v1/evidence/{ev['id']}/custody/verification", "alice").json()["ok"])
        self.assertTrue(self.call("GET", f"/v1/evidence/{ev['id']}/custody/verification", "root.admin").json()["ok"])

        # analysis job
        r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": "exiftool"})
        self.assertEqual(r.status_code, 202, r.text)
        job = r.json()
        self.assertEqual(self.call("GET", f"/v1/jobs/{job['id']}", "bob").status_code, 403)  # not a member
        for _ in range(100):
            job = self.call("GET", f"/v1/jobs/{job['id']}", "alice").json()
            if job["status"] in ("succeeded", "failed"):
                break
            time.sleep(0.1)
        self.assertEqual(job["status"], "succeeded", job)
        runs = self.call("GET", f"/v1/evidence/{ev['id']}/analyses", "alice").json()
        self.assertEqual([x["id"] for x in runs], [job["run_id"]])
        self.assertEqual((runs[0]["status"], runs[0]["tool"]), ("completed", "exiftool"))
        self.assertEqual(runs[0]["evidence_sha256_before"], runs[0]["evidence_sha256_after"])
        self.assertNotIn("tool_path", runs[0])
        page = self.call("GET", f"/v1/analyses/{job['run_id']}/observations", "alice", params={"limit": 5}).json()
        self.assertEqual((len(page["items"]), page["total"] > 5), (5, True))
        allobs = self.call("GET", f"/v1/analyses/{job['run_id']}/observations", "alice").json()["items"]
        make = [o for o in allobs if o["key"] == "IFD0:Make"][0]
        self.assertEqual(make["value"], "ARGUS-API-TEST")

        # findings + independent review
        r = self.call("POST", f"/v1/cases/{case}/findings", "alice",
                      json={"title": "Maker", "classification": "observation", "observation_ids": [make["id"]]})
        self.assertEqual((r.status_code, r.json()["status"]), (201, "unreviewed"))
        fid = r.json()["finding"]["id"]
        self.assertEqual(self.call("POST", f"/v1/findings/{fid}/reviews", "alice", json={"decision": "confirmed"}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/findings/{fid}/reviews", "bob", json={"decision": "confirmed"}).status_code, 403)
        bob_id = self.call("GET", "/v1/auth/session", "bob").json()["subject_id"]
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/members", "bob", json={"subject_id": bob_id}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/members", "alice", json={"subject_id": bob_id}).status_code, 204)
        self.assertIn(bob_id.replace("user:", ""), " ".join(self.call("GET", f"/v1/cases/{case}/members", "alice").json()["members"]))
        r = self.call("POST", f"/v1/findings/{fid}/reviews", "bob", json={"decision": "confirmed", "comment": "ok"})
        self.assertEqual((r.status_code, r.json()["status"]), (201, "verified"))
        fl = self.call("GET", f"/v1/cases/{case}/findings", "alice").json()
        self.assertEqual((fl[0]["status"], fl[0]["reviews"][0]["decision"]), ("verified", "confirmed"))
        # hypotheses stay hypotheses
        r = self.call("POST", f"/v1/cases/{case}/findings", "alice", json={"title": "Guess", "classification": "hypothesis"})
        self.assertEqual(r.json()["status"], "hypothesis")
        r = self.call("POST", f"/v1/cases/{case}/findings", "alice", json={"title": "x", "classification": "observation"})
        self.assertEqual(r.status_code, 422)  # an "observation" must cite tool observations

        # report: generate, fetch, download JSON and PDF
        r = self.call("POST", f"/v1/cases/{case}/reports", "alice")
        self.assertEqual(r.status_code, 201)
        rid = r.json()["id"]
        rep = self.call("GET", f"/v1/reports/{rid}", "alice").json()
        self.assertEqual(rep["content"]["summary"]["findings_verified"], 1)
        d = self.call("GET", f"/v1/reports/{rid}/download", "alice")
        self.assertEqual(hashlib.sha256(d.content).hexdigest(), rep["content_sha256"])
        self.assertIn("attachment", d.headers["Content-Disposition"])
        p = self.call("GET", f"/v1/reports/{rid}/download", "alice", params={"format": "pdf"})
        self.assertTrue(p.content.startswith(b"%PDF"))
        self.assertEqual(p.headers["Content-Type"], "application/pdf")
        self.assertEqual(self.call("GET", f"/v1/reports/{rid}/download", "root.admin").status_code, 403)

        # audit chain (admin) includes everything above and verifies
        a = self.call("GET", "/v1/audit/verification", "root.admin").json()
        self.assertTrue(a["ok"], a)
        self.assertEqual(self.call("GET", "/v1/audit/verification", "alice").status_code, 403)

    def test_planned_or_unknown_tool_is_rejected_at_submission(self):
        support_files.require_exiftool()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "t"}).json()["id"]
        data = support_files.make_jpeg(self.tmp / "t.jpg").read_bytes()
        ev = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=data,
                       headers={"Content-Type": "application/octet-stream"}, params={"filename": "t.jpg"}).json()
        for tool in ("volatility3", "nonexistent-tool"):
            r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": tool})
            self.assertEqual((r.status_code, self.error_code(r)), (422, "validation_error"), tool)
        self.assertEqual(self.call("GET", f"/v1/evidence/{ev['id']}/jobs", "alice").json(), [])  # nothing was queued
        for bad in ("/usr/bin/perl", "exiftool;id", "../x"):
            r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": bad})
            self.assertEqual(r.status_code, 422, bad)
        r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice",
                      json={"tool": "exiftool", "image": "evil", "args": ["-x"], "profile": "p"})
        self.assertEqual(r.status_code, 422)  # clients cannot send images, arguments or profiles

    def test_job_lifecycle_durable_cancel_and_isolation(self):
        support_files.require_exiftool()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "jobs"}).json()["id"]
        data = support_files.make_jpeg(self.tmp / "j.jpg", make="JOBS").read_bytes()
        ev = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=data,
                       headers={"Content-Type": "application/octet-stream"}, params={"filename": "j.jpg"}).json()
        # unauthenticated / non-member / admin cannot enqueue; the answer does not reveal whether the evidence exists
        self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", json={"tool": "exiftool"}).status_code, 401)
        a = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "bob", json={"tool": "exiftool"})
        b = self.call("POST", "/v1/evidence/no-such/analyses", "bob", json={"tool": "exiftool"})
        self.assertEqual((a.status_code, b.status_code, a.json()["error"]["message"]), (403, 403, b.json()["error"]["message"]))
        self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "root.admin", json={"tool": "exiftool"}).status_code, 403)
        self.assertEqual(self.call("GET", f"/v1/evidence/{ev['id']}/jobs", "bob").status_code, 403)
        # the API process itself runs nothing: stop the worker, submit, and the job stays queued
        self.stop_worker()
        try:
            r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": "exiftool"})
            self.assertEqual(r.status_code, 202, r.text)
            job = r.json()
            self.assertEqual((job["status"], job["attempt"], job["profile"]), ("queued", 0, "exiftool-metadata"))
            time.sleep(1.0)
            self.assertEqual(self.call("GET", f"/v1/jobs/{job['id']}", "alice").json()["status"], "queued")
            self.assertEqual(self.call("GET", f"/v1/evidence/{ev['id']}/analyses", "alice").json(), [])
            self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": "exiftool"}).json()["id"], job["id"])  # no duplicate
            # authorization on job endpoints
            self.assertEqual(self.call("GET", f"/v1/jobs/{job['id']}", "bob").status_code, 403)
            self.assertEqual(self.call("GET", "/v1/jobs/nonexistent", "bob").status_code, 403)
            self.assertEqual(self.call("POST", f"/v1/jobs/{job['id']}/cancel", "bob").status_code, 403)
            # durability: a new service object over the same database still has the job
            self.assertEqual(self.svc.repo.get_job(job["id"]).state, "queued")
            c = self.call("POST", f"/v1/jobs/{job['id']}/cancel", "alice")
            self.assertEqual((c.status_code, c.json()["status"]), (202, "cancelled"))
            self.assertEqual(self.call("POST", f"/v1/jobs/{job['id']}/cancel", "alice").status_code, 422)  # already final
            r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json={"tool": "exiftool"})
            job2 = r.json()
            self.assertNotEqual(job2["id"], job["id"])
        finally:
            self.start_worker()                                                              # a (re)started worker picks it up
        for _ in range(150):
            j = self.call("GET", f"/v1/jobs/{job2['id']}", "alice").json()
            if j["status"] in ("succeeded", "failed", "cancelled"):
                break
            time.sleep(0.2)
        self.assertEqual(j["status"], "succeeded", j)
        self.assertEqual(j["attempt"], 1)
        runs = self.call("GET", f"/v1/evidence/{ev['id']}/analyses", "alice").json()
        self.assertEqual([x["id"] for x in runs], [j["run_id"]])


if __name__ == "__main__":
    unittest.main()
