"""Endpoint enrollment and governed collection through the real HTTP API, driven by the REAL reference agent
(apps/endpoint-agent/argus_endpoint.py) run as a subprocess against a file tree built under a temporary --root. Covers single-use enrollment,
credential separation (a user token is refused on agent routes and vice versa), signed jobs, profile path enforcement, symlinks not followed,
evidence + custody, the approval rule, refusal of tampered or misaddressed jobs, and revocation. Methods run in name order on one server.
Synthetic data only; nothing is executed by the agent."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "apps" / "endpoint-agent" / "argus_endpoint.py"
AUTH_LOG = b"Nov 28 10:00:01 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
ROTATED = b"Nov 27 09:00:00 web1 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash\n"
S = {}


def load_agent_module():
    spec = importlib.util.spec_from_file_location("argus_endpoint_under_test", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EndpointsApi(ApiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        S["case"] = cls.call("POST", "/v1/cases", "alice", json={"name": "Endpoint case"}).json()["id"]
        assert cls.call("POST", f"/v1/cases/{S['case']}/members", "alice", json={"subject_id": cls.subject("bob")}).status_code == 204
        cls.state = cls.tmp / "agent-state"
        cls.fsroot = cls.tmp / "endpoint-root"
        (cls.fsroot / "var" / "log").mkdir(parents=True)
        (cls.fsroot / "var" / "log" / "auth.log").write_bytes(AUTH_LOG)
        (cls.fsroot / "var" / "log" / "auth.log.1").write_bytes(ROTATED)
        os.symlink("/etc/passwd", cls.fsroot / "var" / "log" / "auth.log.2")           # must not be followed
        (cls.fsroot / "etc").mkdir()
        (cls.fsroot / "etc" / "shadow").write_text("root:!:1::::::\n")                 # outside the profile: never requested

    @classmethod
    def subject(cls, name):
        return next(u["subject_id"] for u in cls.call("GET", "/v1/users", "root.admin").json() if u["username"] == name)

    def agent(self, *args):
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        return subprocess.run([sys.executable, "-I", str(AGENT), *args], capture_output=True, text=True, timeout=120, env=env)

    def test_01_enrollment_token_shown_once(self):
        r = self.call("POST", "/v1/endpoint-enrollment-tokens", "root.admin", json={"label": "web tier", "ttl_hours": 2})
        self.assertEqual(r.status_code, 201, r.text)
        S["token"], S["pub"] = r.json()["token"], r.json()["job_public_key"]
        self.assertTrue(S["token"].startswith("aet_"))
        listed = self.call("GET", "/v1/endpoint-enrollment-tokens", "root.admin").json()
        self.assertEqual(listed[0]["state"], "active")
        self.assertNotIn(S["token"], json.dumps(listed))
        self.assertEqual(self.call("POST", "/v1/endpoint-enrollment-tokens", "alice", json={"label": "x"}).status_code, 403)

    def test_02_agent_enrolls_once(self):
        r = self.agent("enroll", "--server", self.base, "--token", S["token"], "--job-key", S["pub"], "--hostname", "web1",
                       "--state", str(self.state))
        self.assertEqual(r.returncode, 0, r.stderr)
        st = json.loads((self.state / "agent-state.json").read_text())
        self.assertEqual(os.stat(self.state / "agent-state.json").st_mode & 0o777, 0o600)
        S["endpoint"], S["cred"] = st["endpoint_id"], st["credential"]
        again = self.agent("enroll", "--server", self.base, "--token", S["token"], "--state", str(self.tmp / "other-state"))
        self.assertEqual(again.returncode, 1)
        self.assertIn("HTTP 401", again.stderr)
        ep = self.call("GET", f"/v1/endpoints/{S['endpoint']}", "alice").json()
        self.assertEqual((ep["hostname"], ep["os"], ep["status"]), ("web1", "linux", "online"))
        self.assertNotIn("credential", json.dumps(ep))

    def test_03_credentials_are_not_interchangeable(self):
        self.assertEqual(self.call("GET", "/v1/agent/jobs", "alice").status_code, 401)                 # user session on an agent route
        self.assertEqual(self.call("GET", "/v1/agent/jobs").status_code, 401)
        self.assertEqual(self.call("GET", "/v1/endpoints", token=S["cred"]).status_code, 401)          # endpoint credential on a user route
        self.assertEqual(self.call("GET", "/v1/agent/jobs", token=S["cred"]).json(), [])
        self.assertEqual(self.call("GET", "/v1/agent/jobs", token="aep_" + "x" * 43).status_code, 401)
        spec = self.call("GET", "/v1/openapi.json").json()
        self.assertEqual(spec["paths"]["/v1/agent/jobs"]["get"]["security"], [{"endpointCredential": []}])

    def test_04_collection_end_to_end(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_auth_logs", "reason": "suspected SSH brute force"})
        self.assertEqual(r.status_code, 201, r.text)
        S["job"] = r.json()["id"]
        self.assertEqual(r.json()["state"], "ready")
        run = self.agent("run", "--once", "--state", str(self.state), "--root", str(self.fsroot))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("completed (2 file(s))", run.stdout)
        c = self.call("GET", f"/v1/collections/{S['job']}", "alice").json()
        self.assertEqual(c["state"], "completed")
        got = {a["path"]: a for a in c["artifacts"]}
        self.assertEqual(set(got), {"/var/log/auth.log", "/var/log/auth.log.1"})
        self.assertEqual(got["/var/log/auth.log"]["sha256"], hashlib.sha256(AUTH_LOG).hexdigest())
        reasons = {i.get("path") or i.get("glob"): i["reason"] for i in c["manifest"]["skipped"]}
        self.assertEqual(reasons["/var/log/auth.log.2"], "symbolic link (not followed)")
        self.assertEqual(reasons["/var/log/secure"], "no matching file")
        ev = self.call("GET", f"/v1/evidence/{got['/var/log/auth.log']['evidence_id']}", "alice").json()
        self.assertEqual(ev["sha256"], hashlib.sha256(AUTH_LOG).hexdigest())
        custody = self.call("GET", f"/v1/evidence/{ev['id']}/custody", "alice").json()
        self.assertEqual(custody[0]["actor"], f"endpoint:{S['endpoint']}")
        self.assertEqual(len(self.call("GET", f"/v1/cases/{S['case']}/evidence", "alice").json()), 2)
        self.assertIn(S["job"], [x["id"] for x in self.call("GET", "/v1/collections", "bob").json()])
        self.assertEqual(self.call("GET", f"/v1/collections/{S['job']}", "root.admin").status_code, 403)       # case content

    def test_05_upload_outside_the_profile_is_refused(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_auth_logs", "reason": "second pass"})
        jid = r.json()["id"]
        self.assertEqual(len(self.call("GET", "/v1/agent/jobs", token=S["cred"]).json()), 1)                  # now delivered
        data = b"root:!:1::::::\n"
        bad = self.call("POST", f"/v1/agent/jobs/{jid}/artifacts?path=/etc/shadow&declared_sha256={hashlib.sha256(data).hexdigest()}",
                        token=S["cred"], data=data, headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(bad.status_code, 422, bad.text)
        nohash = self.call("POST", f"/v1/agent/jobs/{jid}/artifacts?path=/var/log/auth.log", token=S["cred"], data=data,
                           headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(nohash.status_code, 422)
        unknown = self.call("POST", f"/v1/agent/jobs/{jid}/artifacts?path=/var/log/auth.log&cmd=id", token=S["cred"], data=data,
                            headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(unknown.status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/collections/{jid}/cancel", "bob", json={"note": "not needed"}).json()["state"], "cancelled")

    def test_06_approval_required_profile(self):
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_shell_history", "reason": "attacker commands"})
        jid = r.json()["id"]
        self.assertEqual(r.json()["state"], "pending_approval")
        self.assertEqual(self.call("GET", "/v1/agent/jobs", token=S["cred"]).json(), [])
        self.assertEqual(self.call("POST", f"/v1/collections/{jid}/decision", "alice", json={"decision": "approve"}).status_code, 422)
        self.assertEqual(self.call("POST", f"/v1/collections/{jid}/decision", "bob", json={"decision": "reject"}).status_code, 422)
        d = self.call("POST", f"/v1/collections/{jid}/decision", "bob", json={"decision": "reject", "note": "not proportionate"})
        self.assertEqual(d.json()["state"], "rejected")

    def test_06b_process_list_snapshot_from_the_live_system(self):
        """REAL: the agent subprocess reads this container's own /proc. Needs a second examiner's approval; refused under --root."""
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_process_list", "reason": "running processes during the incident"})
        jid = r.json()["id"]
        self.assertEqual(r.json()["state"], "pending_approval")
        self.assertEqual(self.call("POST", f"/v1/collections/{jid}/decision", "bob", json={"decision": "approve", "note": "proportionate"}).json()["state"], "ready")
        under_root = self.agent("run", "--once", "--state", str(self.state), "--root", str(self.fsroot))
        self.assertEqual(under_root.returncode, 0, under_root.stderr)
        c = self.call("GET", f"/v1/collections/{jid}", "alice").json()
        self.assertEqual((c["state"], c["artifacts"]), ("completed", []))
        self.assertIn("not taken with --root", c["manifest"]["errors"][0]["reason"])
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_process_list", "reason": "live snapshot"})
        jid = r.json()["id"]
        self.call("POST", f"/v1/collections/{jid}/decision", "bob", json={"decision": "approve", "note": "ok"})
        live = self.agent("run", "--once", "--state", str(self.state))
        self.assertEqual(live.returncode, 0, live.stderr)
        c = self.call("GET", f"/v1/collections/{jid}", "alice").json()
        self.assertEqual(c["state"], "completed", c)
        self.assertEqual([a["path"] for a in c["artifacts"]], ["snapshot:process_list.json"])
        ev = self.call("GET", f"/v1/evidence/{c['artifacts'][0]['evidence_id']}", "alice").json()
        self.assertEqual(ev["original_filename"], "process_list.json")
        self.assertEqual(ev["sha256"], c["artifacts"][0]["sha256"])
        self.assertGreater(ev["size_bytes"], 100)
        self.assertEqual(c["manifest"]["collected"], [{"path": "snapshot:process_list.json", "sha256": ev["sha256"]}])

    def test_06c_network_connections_snapshot_from_the_live_system(self):
        """REAL: the agent subprocess reads this container's /proc/net after a second examiner's approval."""
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_network_connections", "reason": "connections during the incident"})
        jid = r.json()["id"]
        self.assertEqual(r.json()["state"], "pending_approval")
        self.call("POST", f"/v1/collections/{jid}/decision", "bob", json={"decision": "approve", "note": "ok"})
        live = self.agent("run", "--once", "--state", str(self.state))
        self.assertEqual(live.returncode, 0, live.stderr)
        c = self.call("GET", f"/v1/collections/{jid}", "alice").json()
        self.assertEqual(c["state"], "completed", c)
        self.assertEqual([a["path"] for a in c["artifacts"]], ["snapshot:network_connections.json"])
        ev = self.call("GET", f"/v1/evidence/{c['artifacts'][0]['evidence_id']}", "alice").json()
        self.assertEqual((ev["original_filename"], ev["sha256"]), ("network_connections.json", c["artifacts"][0]["sha256"]))

    def test_07_agent_refuses_tampered_or_misaddressed_jobs(self):
        mod = load_agent_module()
        st = json.loads((self.state / "agent-state.json").read_text())
        st["_root_override"] = True
        catalog = mod.load_catalog(mod.DEFAULT_CATALOG)
        r = self.call("POST", f"/v1/cases/{S['case']}/collections", "alice",
                      json={"endpoint_id": S["endpoint"], "profile_id": "linux_auth_logs", "reason": "tamper check"})
        item = self.call("GET", "/v1/agent/jobs", token=S["cred"]).json()[0]
        self.assertEqual(item["job"]["job_id"], r.json()["id"])
        self.assertEqual(mod.check_job(st, catalog, item)["profile"]["id"], "linux_auth_logs")
        for mutate, msg in ((lambda j: j.update(profile_id="linux_shell_history"), "signature"),
                            (lambda j: j.update(endpoint_id="someone-else"), "signature")):
            bad = json.loads(json.dumps(item))
            mutate(bad["job"])
            with self.subTest(msg=msg), self.assertRaisesRegex(mod.AgentError, msg):
                mod.check_job(st, catalog, bad)
        other = dict(st, job_public_key="A" * 43 + "=")
        with self.assertRaises(mod.AgentError):
            mod.check_job(other, catalog, item)
        changed = {k: dict(v) for k, v in catalog.items()}
        changed["linux_auth_logs"]["sha256"] = "0" * 64                              # agent's copy differs from the server's
        with self.assertRaisesRegex(mod.AgentError, "differs"):
            mod.check_job(st, changed, item)
        self.call("POST", f"/v1/collections/{r.json()['id']}/cancel", "alice", json={"note": "tamper check done"})

    def test_08_plain_http_to_a_remote_host_is_refused(self):
        r = self.agent("enroll", "--server", "http://argus.example", "--token", "aet_" + "x" * 43, "--state", str(self.tmp / "s3"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("plain HTTP", r.stderr)

    def test_09_revocation_stops_the_agent(self):
        r = self.call("POST", f"/v1/endpoints/{S['endpoint']}/revoke", "root.admin", json={"reason": "host rebuilt"})
        self.assertEqual(r.json()["status"], "revoked")
        run = self.agent("run", "--once", "--state", str(self.state), "--root", str(self.fsroot))
        self.assertEqual(run.returncode, 1)
        self.assertIn("HTTP 401", run.stderr)
        acts = {e["action"] for e in self.call("GET", "/v1/audit/events?limit=500", "root.admin").json()}
        for a in ("endpoint.enrolled", "endpoint.enrollment_refused", "endpoint.collection_completed", "endpoint.upload_refused",
                  "endpoint.collection_rejected", "endpoint.revoked"):
            self.assertIn(a, acts)
        self.assertEqual(self.call("GET", "/v1/audit/verification", "root.admin").json()["ok"], True)


if __name__ == "__main__":
    unittest.main()
