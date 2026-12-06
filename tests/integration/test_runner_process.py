"""The engine runner SERVICE as a REAL OS process (`python -m argus_runner serve`) over a real SQLite database file shared with the test process.
REAL: real subprocess, real signals (SIGTERM, SIGKILL), real session login with the credential file, real engine runner, real database rows.
FAULT-INJECTION (labelled): one test wraps the claim call of an in-process runner to raise, to prove the loop survives a database outage.
Nothing here uses systemd (not run on this host). Describe-only tasks: no worker or external tool is involved."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "runner"), str(ROOT / "tests")]
import support_files  # noqa: E402
from support_api import make_service  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

PW = "Tall-orchard-signal-77"
SVC_PW = "Quiet-harbor-lantern-91"


def describe_task(ev):
    return {"node": "describe", "capability": "evidence.describe", "inputs": {"evidence_id": ev}, "tools": ["evidence.describe"],
            "permissions": ["case.read"], "depends_on": []}


class RunnerProcess(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-runner-"))
        self.svc = make_service(self.tmp)
        auth = self.svc.authenticator
        auth.bootstrap_admin("root.admin", PW)
        self.admin = auth.login("root.admin", PW).principal
        self.svc.create_user(self.admin, "alice.examiner", "Brisk-meadow-compass-55", "examiner")
        self.svc.create_user(self.admin, "svc-engine", SVC_PW, "service")   # the role a real deployment uses
        self.alice = auth.login("alice.examiner", "Brisk-meadow-compass-55").principal
        self.case = self.svc.create_case(self.alice, "runner", "").id
        self.state = self.tmp / "run"
        self.state.mkdir(mode=0o755)
        self.pwfile = self.tmp / "svc_pw"
        self.pwfile.write_text(SVC_PW + "\n")
        self.pwfile.chmod(0o400)
        self.env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.pathsep.join([str(ROOT / "packages" / "core"), str(ROOT / "services" / "runner")]),
                    "ARGUS_ENV": "development", "ARGUS_DATA_DIR": str(self.tmp / "data"), "ARGUS_AUTH": "session",
                    "ARGUS_ARGON2_MEMORY_KIB": "64", "ARGUS_ARGON2_ITERATIONS": "1", "ARGUS_ARGON2_LANES": "1",
                    "ARGUS_RUNNER_USERNAME": "svc-engine", "ARGUS_RUNNER_PASSWORD_FILE": str(self.pwfile), "ARGUS_RUNNER_STATE_DIR": str(self.state),
                    "ARGUS_RUNNER_IDLE_POLL_S": "0.1", "ARGUS_RUNNER_LEASE_S": "5", "ARGUS_RUNNER_DRAIN_S": "5"}
        self.procs = []
        src = support_files.make_pdf(self.tmp / "d.pdf")
        self.ev = self.svc.ingest(self.alice, self.case, str(src), source_description="runner test").id

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait(10)
            for s in (p.stdout, p.stderr):
                if s:
                    s.close()

    # -- helpers ------------------------------------------------------------------------------------------------------------------------
    def spawn(self, cmd="serve", **env):
        p = subprocess.Popen([sys.executable, "-m", "argus_runner", cmd], env={**self.env, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def run_cmd(self, cmd, **env):
        r = subprocess.run([sys.executable, "-m", "argus_runner", cmd], env={**self.env, **env}, capture_output=True, text=True, timeout=120)
        return r

    def submit(self, n=1):
        return [self.svc.submit_engine_request(self.alice, self.case, {"tasks": [describe_task(self.ev)], "evidence_ids": [self.ev]})["id"] for _ in range(n)]

    def status(self, rid):
        return self.svc.repo.get_engine_request(rid)["status"]

    def wait_for(self, pred, what, t=60.0):
        end = time.monotonic() + t
        while time.monotonic() < end:
            v = pred()
            if v:
                return v
            time.sleep(0.05)
        self.fail(f"timed out waiting for {what}")

    def wait_healthy(self, p):
        def ok():
            self.assertIsNone(p.poll(), "the runner exited early")
            return self.status_code() == 0
        self.wait_for(ok, "the runner to report healthy", 30)

    def status_code(self):
        return self.run_cmd("status").returncode

    def events(self, rid):
        out = {}
        for t in self.svc.repo.list_engine_tasks(rid):
            out[t["node"]] = [e["event"] for e in self.svc.repo.engine_task_events(t["id"])]
        return out

    # -- check --------------------------------------------------------------------------------------------------------------------------
    def test_waits_for_a_licence_instead_of_crashing(self):
        """A licence-enforcing deployment (here ARGUS_ENV=workstation) with no licence is read-only: the runner must stay up, report
        that it is waiting, take no work, and start serving by itself once a licence is installed."""
        from datetime import datetime, timedelta, timezone

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from argus_core import licensing
        key = Ed25519PrivateKey.generate()
        keys = self.tmp / "keys.txt"
        keys.write_text(licensing.public_key_line("runner-test", key.public_key()) + "\n")
        rid = self.submit()[0]
        p = self.spawn(ARGUS_ENV="workstation", ARGUS_ARGON2_MEMORY_KIB="19456", ARGUS_ARGON2_ITERATIONS="2",
                       ARGUS_LICENSE_PUBLIC_KEYS=str(keys), ARGUS_RUNNER_LICENCE_RETRY_S="0.3")
        self.wait_for(lambda: '"waiting_for_licence"' in (self.state / "heartbeat.json").read_text()
                      if (self.state / "heartbeat.json").exists() else False, "the runner to report it is waiting for a licence", 30)
        time.sleep(1)
        self.assertIsNone(p.poll(), "the runner must not exit without a licence")
        self.assertEqual(self.status_code(), 3)
        self.assertEqual(self.status(rid), "queued", "no work is taken while read-only")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.svc.license_keys = {"runner-test": key.public_key()}
        self.svc.install_license(self.admin, json.dumps(licensing.sign(
            {"license_id": "RUN-1", "customer": "test", "plan": "individual", "deployment": "workstation", "issued_at": now.isoformat(),
             "not_before": (now - timedelta(minutes=1)).isoformat(), "not_after": (now + timedelta(days=1)).isoformat()}, key, "runner-test")))
        self.wait_for(lambda: self.status(rid) == "completed", "the queued request to complete after the licence was installed", 60)
        self.assertEqual(self.status_code(), 0)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 0)

    def test_check_validates_database_login_and_permission_without_serving(self):
        r = self.run_cmd("check")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertTrue(d["ok"])
        self.assertIn("evidence.describe", d["tools"])
        self.assertNotIn(SVC_PW, r.stdout + r.stderr)
        self.assertFalse((self.state / "heartbeat.json").exists())

    def test_check_exit_codes_for_bad_configuration_and_bad_credentials(self):
        self.assertEqual(self.run_cmd("check", ARGUS_AUTH="none").returncode, 2)
        bad = self.tmp / "bad_pw"
        bad.write_text("not-the-password-0000\n")
        bad.chmod(0o400)
        r = self.run_cmd("check", ARGUS_RUNNER_PASSWORD_FILE=str(bad))
        self.assertEqual(r.returncode, 4, r.stderr)
        self.assertNotIn("not-the-password", r.stdout + r.stderr)
        self.assertEqual(self.run_cmd("serve", ARGUS_RUNNER_USERNAME="alice.examiner").returncode, 4)            # wrong password for that account
        admin_pw = self.tmp / "admin_pw"
        admin_pw.write_text(PW + "\n")
        admin_pw.chmod(0o400)
        r = self.run_cmd("check", ARGUS_RUNNER_USERNAME="root.admin", ARGUS_RUNNER_PASSWORD_FILE=str(admin_pw))
        self.assertEqual(r.returncode, 5, r.stderr)                                                               # an admin lacks engine.submit

    # -- serve --------------------------------------------------------------------------------------------------------------------------
    def test_serve_executes_requests_reports_health_and_stops_on_sigterm(self):
        p = self.spawn()
        self.wait_healthy(p)
        rid = self.submit()[0]
        self.wait_for(lambda: self.status(rid) == "completed", "the request to complete")
        doc = json.loads(self.run_cmd("status").stdout)
        self.assertEqual(doc["status"], "healthy")
        self.assertGreaterEqual(doc["last"]["claimed"], 1)
        self.assertEqual(self.events(rid)["describe"].count("task.completed"), 1)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 0)
        self.assertFalse((self.state / "heartbeat.json").exists())                     # a clean stop leaves nothing claiming to be alive
        self.assertEqual(self.run_cmd("status").returncode, 1)                          # ... and `status` says so
        self.assertIn('"event": "stopped"', p.stderr.read())

    def test_a_second_runner_on_the_same_state_directory_is_refused(self):
        p = self.spawn()
        self.wait_healthy(p)
        r = self.run_cmd("serve")
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertEqual(self.status_code(), 0)                                         # the first one is untouched
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 0)

    def test_two_runners_with_separate_state_dirs_execute_every_request_exactly_once(self):
        """The lease model, not the lock, is what makes several runners safe."""
        s2 = self.tmp / "run2"
        s2.mkdir(mode=0o755)
        ids = self.submit(12)
        a, b = self.spawn(), self.spawn(ARGUS_RUNNER_STATE_DIR=str(s2))
        self.wait_for(lambda: all(self.status(i) == "completed" for i in ids), "all requests to complete")
        for p in (a, b):
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(30), 0)
        for i in ids:
            self.assertEqual(self.events(i)["describe"].count("task.completed"), 1, i)
            self.assertEqual(self.events(i)["describe"].count("task.started"), 1, i)

    def test_disabling_the_service_account_stops_the_runner_and_hands_work_back(self):
        p = self.spawn()
        self.wait_healthy(p)
        subject = self.svc.repo.get_user_by_name("svc-engine").subject_id
        self.svc.set_user_disabled(self.admin, subject, True)
        self.assertEqual(p.wait(30), 4, "a runner whose identity was revoked must exit 4")
        rid = self.submit()[0]
        time.sleep(1.0)
        self.assertEqual(self.status(rid), "queued")                                    # nothing ran without a valid service identity
        self.assertEqual(self.run_cmd("serve").returncode, 4)                           # and it cannot start again

    # -- crash / restart ----------------------------------------------------------------------------------------------------------------
    def test_sigkill_then_restart_completes_everything_without_duplicate_execution(self):
        ids = self.submit(20)
        p = self.spawn(ARGUS_RUNNER_MAX_REQUESTS="1")
        self.wait_for(lambda: any(self.status(i) == "completed" for i in ids), "some progress before the crash", 30)
        p.send_signal(signal.SIGKILL)
        p.wait(10)
        done_before = [i for i in ids if self.status(i) == "completed"]
        if len(done_before) == len(ids):
            self.skipTest("the runner finished everything before it could be killed (skipped, NOT passed)")
        self.assertEqual(self.run_cmd("status").returncode, 1)                           # a dead runner is reported dead, its heartbeat file notwithstanding
        q = self.spawn()
        self.wait_for(lambda: all(self.status(i) == "completed" for i in ids), "everything to complete after the restart", 90)
        q.send_signal(signal.SIGTERM)
        self.assertEqual(q.wait(30), 0)
        for i in ids:
            ev = self.events(i)["describe"]
            self.assertEqual(ev.count("task.completed"), 1, (i, ev))                      # no task finished twice
            self.assertTrue(all(self.svc.repo.verify_engine_task_chain(t["id"]) for t in self.svc.repo.list_engine_tasks(i)), i)
        for i in done_before:                                                             # what was done before the crash was not redone
            self.assertEqual(self.events(i)["describe"].count("task.started"), 1, i)

    def test_a_request_held_by_a_dead_runner_is_not_taken_before_its_lease_expires_and_is_afterwards(self):
        rid = self.submit()[0]
        from argus_core.engine.runtime import _iso_plus
        now = self.svc.clock()
        self.assertEqual(self.svc.repo.claim_engine_request("dead-runner", now=now, expires_at=_iso_plus(now, 4)), rid)     # a runner that then died
        p = self.spawn()
        self.wait_healthy(p)
        time.sleep(1.5)
        self.assertEqual(self.status(rid), "running")                                     # still the dead runner's: not stolen early
        self.wait_for(lambda: self.status(rid) == "completed", "recovery after the lease expired", 30)
        self.assertEqual(self.events(rid)["describe"].count("task.completed"), 1)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 0)


class DatabaseOutage(unittest.TestCase):
    """FAULT-INJECTION: the claim call raises for a while (what a restarting database looks like to the loop)."""
    def test_the_loop_survives_reports_degraded_and_recovers(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-outage-"))
        svc = make_service(tmp)
        svc.authenticator.bootstrap_admin("root.admin", PW)
        admin = svc.authenticator.login("root.admin", PW).principal
        svc.create_user(admin, "alice.examiner", "Brisk-meadow-compass-55", "examiner")
        alice = svc.authenticator.login("alice.examiner", "Brisk-meadow-compass-55").principal
        case = svc.create_case(alice, "c", "").id
        ev = svc.ingest(alice, case, str(support_files.make_pdf(tmp / "d.pdf")), source_description="t").id
        rid = svc.submit_engine_request(alice, case, {"tasks": [describe_task(ev)], "evidence_ids": [ev]})["id"]
        real, fails = svc.repo.claim_engine_request, {"n": 3}

        def flaky(*a, **k):
            if fails["n"] > 0:
                fails["n"] -= 1
                raise RuntimeError("simulated database outage")
            return real(*a, **k)
        svc.repo.claim_engine_request = flaky
        runner = EngineRunner(svc.repo, *svc.engine_registries(), svc.engine_services(), owner="outage", clock=svc.clock)
        ticks, stop, out = [], threading.Event(), {}
        th = threading.Thread(target=lambda: out.update(runner.serve(stop, idle_poll_s=0.05, on_tick=ticks.append)), daemon=True)
        th.start()
        end = time.monotonic() + 30
        while time.monotonic() < end and svc.repo.get_engine_request(rid)["status"] != "completed":
            time.sleep(0.05)
        stop.set()
        th.join(30)
        self.assertEqual(svc.repo.get_engine_request(rid)["status"], "completed")
        self.assertIn("degraded", [t["state"] for t in ticks])
        self.assertEqual(out["claim_errors"], 3)
        self.assertEqual(ticks[-1]["state"], "draining")
        self.assertTrue(any(t["state"] == "serving" and t["consecutive_claim_errors"] == 0 for t in ticks))

    def test_a_guard_that_fails_or_raises_stops_serving_closed(self):
        tmp = Path(tempfile.mkdtemp(prefix="argus-guard-"))
        svc = make_service(tmp)
        runner = EngineRunner(svc.repo, *svc.engine_registries(), svc.engine_services(), owner="g", clock=svc.clock)
        for guard, needle in ((lambda: "identity revoked", "identity revoked"), (lambda: 1 / 0, "could not verify")):
            out = runner.serve(threading.Event(), idle_poll_s=0.05, guard=guard, guard_interval_s=0.05)
            self.assertIn(needle, out["stopped_by"])


if __name__ == "__main__":
    unittest.main()
