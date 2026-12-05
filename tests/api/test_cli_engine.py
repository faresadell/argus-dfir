"""`engine-submit` / `engine-status` against a REAL uvicorn API server with real password sessions (no mocks). The runner that executes the
request is the real EngineRunner. CLI is invoked in-process through argus_core.cli.main with stdout/stderr captured."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "client"))
from argus_core import cli  # noqa: E402
from argus_core.engine.runtime import EngineRunner  # noqa: E402


class CliEngine(ApiTestCase):
    with_worker = False

    def setUp(self):
        self.case = self.call("POST", "/v1/cases", "alice", json={"name": "C", "description": ""}).json()["id"]
        import support_files
        pdf = support_files.make_pdf(Path(self.tmp) / "cli.pdf")
        up = self.call("POST", f"/v1/cases/{self.case}/evidence", "alice", data=Path(pdf).read_bytes(),
                       headers={"Content-Type": "application/octet-stream"}, params={"filename": "cli.pdf"})
        self.ev = up.json()["id"]

    def cli(self, *argv, who="alice", token=None, url=None, env=None):
        out, err = io.StringIO(), io.StringIO()
        e = {"ARGUS_SESSION_TOKEN": token if token is not None else self.tokens[who], "ARGUS_API_URL": url or self.base}
        e.update(env or {})
        old = {k: os.environ.get(k) for k in set(e) | {"ARGUS_SESSION_FILE"}}
        os.environ.update({k: v for k, v in e.items() if v is not None})
        for k, v in e.items():
            if v is None:
                os.environ.pop(k, None)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(list(argv))
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        return rc, out.getvalue(), err.getvalue()

    def single(self, **kw):
        return ["engine-submit", "--case", self.case, "--capability", "evidence.describe", "--evidence", self.ev,
                "--tool", "evidence.describe", "--permission", "case.read"]

    def run_engine(self, rid):
        return EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="cli-test", clock=self.svc.clock).run_request(rid)

    # -- submit ------------------------------------------------------------------------------------------------------------------------
    def test_submit_single_task_prints_the_servers_request_id_and_state(self):
        rc, out, err = self.cli(*self.single())
        self.assertEqual(rc, 0, err)
        d = json.loads(out)
        rec = self.svc.repo.get_engine_request(d["request_id"])                  # it really exists on the server
        self.assertEqual((rec["status"], d["server_status"], d["http_status"]), ("queued", "queued", 202))
        self.assertEqual(d["case_id"], self.case)
        self.assertEqual([t["capability"] for t in d["tasks"]], ["evidence.describe"])
        self.assertNotIn(self.tokens["alice"], out + err)                          # the token is never echoed

    def test_submit_full_request_from_file_and_stdin(self):
        body = {"tasks": [{"node": "d", "capability": "evidence.describe", "inputs": {"evidence_id": self.ev}, "tools": ["evidence.describe"],
                           "permissions": ["case.read"]}], "evidence_ids": [self.ev]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(body, f)
        self.addCleanup(os.unlink, f.name)
        rc, out, err = self.cli("engine-submit", "--case", self.case, "--request", f.name)
        self.assertEqual(rc, 0, err)
        old = sys.stdin
        sys.stdin = io.StringIO(json.dumps(body))
        try:
            rc2, out2, err2 = self.cli("engine-submit", "--case", self.case, "--request", "-")
        finally:
            sys.stdin = old
        self.assertEqual(rc2, 0, err2)
        self.assertNotEqual(json.loads(out)["request_id"], json.loads(out2)["request_id"])

    def count(self):
        return len(self.svc.repo.list_engine_requests(self.case, 500))

    def test_invalid_local_input_sends_nothing(self):
        before = self.count()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{not json")
        self.addCleanup(os.unlink, f.name)
        for argv, code in ((["engine-submit", "--case", self.case, "--request", f.name], 2),
                           (["engine-submit", "--case", self.case], 2),
                           (["engine-submit", "--case", self.case, "--request", "/nonexistent/x.json"], 2),
                           (["engine-submit", "--case", self.case, "--request", f.name, "--capability", "x.y.z"], 2),
                           (["engine-submit", "--case", self.case, "--capability", "evidence.describe", "--input", "novalue"], 2)):
            rc, out, err = self.cli(*argv)
            self.assertEqual(rc, code, (argv, err))
            self.assertEqual(out, "")                                              # nothing is claimed
            self.assertTrue(err.strip(), (argv, rc, out))
            self.assertIn("error", json.loads(err.strip().splitlines()[-1]), (argv, err))
            self.assertEqual(len(err.strip().splitlines()), 1, (argv, err))
        self.assertEqual(self.count(), before)

    def test_server_side_validation_error_is_exit_2_and_nothing_queued(self):
        before = self.count()
        rc, out, err = self.cli("engine-submit", "--case", self.case, "--capability", "no.such.capability", "--evidence", self.ev)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(self.count(), before)

    def test_unauthorized_user_and_bad_session(self):
        before = self.count()
        rc, out, err = self.cli(*self.single(), who="bob")                          # not a member of the case
        self.assertEqual((rc, out), (5, ""))
        self.assertEqual(json.loads(err)["error"], "not_authorized")
        rc, out, err = self.cli(*self.single(), token="x" * 43)
        self.assertEqual((rc, out), (4, ""))
        rc, out, err = self.cli(*self.single(), token="", env={"ARGUS_SESSION_FILE": "/nonexistent/session"})
        self.assertEqual((rc, out), (4, ""))
        self.assertEqual(self.count(), before)

    def test_connection_failure_never_claims_queued(self):
        rc, out, err = self.cli(*self.single(), url="http://127.0.0.1:9", env={"ARGUS_ALLOW_HTTP": None})
        self.assertEqual((rc, out), (8, ""))
        self.assertEqual(json.loads(err)["error"], "connection_failed")

    def test_cleartext_http_to_a_remote_host_is_refused(self):
        rc, out, err = self.cli(*self.single(), url="http://argus.example.invalid:8080")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("cleartext", err)
        rc, out, err = self.cli(*self.single(), url="ftp://x")
        self.assertEqual(rc, 2)
        rc, out, err = self.cli(*self.single(), url=" ")
        self.assertEqual(rc, 2)

    def test_queue_saturation_is_reported_and_nothing_extra_is_queued(self):
        for _ in range(25):
            rc, _o, err = self.cli(*self.single())
            self.assertEqual(rc, 0, err)
        before = self.count()
        rc, out, err = self.cli(*self.single())
        self.assertEqual((rc, out), (7, ""))
        d = json.loads(err)
        self.assertEqual((d["error"], d["http_status"]), ("saturated", 503))
        self.assertIn("NOTHING was queued", d["detail"])
        self.assertEqual(self.count(), before)

    # -- status ------------------------------------------------------------------------------------------------------------------------
    def test_status_before_and_after_execution_with_events_and_result(self):
        rid = json.loads(self.cli(*self.single())[1])["request_id"]
        rc, out, err = self.cli("engine-status", "--request", rid)
        self.assertEqual(rc, 0, err)
        d = json.loads(out)
        self.assertEqual((d["status"], d["tasks"][0]["state"], d["tasks"][0]["capability"]), ("queued", "queued", "evidence.describe"))
        self.assertIn("still queued", d["note"])
        self.assertNotIn("result", d)
        self.assertEqual(self.run_engine(rid)["status"], "completed")
        rc, out, err = self.cli("engine-status", "--request", rid, "--events", "--result")
        self.assertEqual(rc, 0, err)
        d = json.loads(out)
        t = d["tasks"][0]
        self.assertEqual((d["status"], t["state"], t["agent"], t["attempt"]), ("completed", "completed", "evidence.agent", "1/1"))
        self.assertIn("tool.completed", t["events"])
        self.assertEqual(d["result"]["status"], "completed")
        self.assertTrue(d["result"]["evidence_refs"] or d["result"]["observations"])

    def test_status_reports_failures_with_task_errors(self):
        body = {"tasks": [{"node": "bad", "capability": "evidence.describe", "inputs": {"evidence_id": self.ev}, "tools": [], "permissions": ["case.read"]}],
                "evidence_ids": [self.ev]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(body, f)
        self.addCleanup(os.unlink, f.name)
        rid = json.loads(self.cli("engine-submit", "--case", self.case, "--request", f.name)[1])["request_id"]
        self.run_engine(rid)
        d = json.loads(self.cli("engine-status", "--request", rid)[1])
        self.assertEqual(d["status"], "failed")
        self.assertIn("error", d["tasks"][0])
        self.assertTrue(d["errors"])

    def test_status_wait_returns_when_finished_and_is_bounded_otherwise(self):
        rid = json.loads(self.cli(*self.single())[1])["request_id"]
        import threading
        threading.Timer(0.8, lambda: self.run_engine(rid)).start()
        rc, out, err = self.cli("engine-status", "--request", rid, "--wait", "20")
        self.assertEqual((rc, json.loads(out)["status"]), (0, "completed"))
        rid2 = json.loads(self.cli(*self.single())[1])["request_id"]
        import time
        t0 = time.monotonic()
        rc, out, err = self.cli("engine-status", "--request", rid2, "--wait", "1")
        self.assertLess(time.monotonic() - t0, 8)
        self.assertEqual(json.loads(out)["status"], "queued")

    def test_status_unknown_and_foreign_ids(self):
        rc, out, err = self.cli("engine-status", "--request", "00000000-0000-4000-8000-000000000000")
        self.assertEqual((rc, out), (5, ""))                                        # the API answers 403 for unknown ids (existing convention)
        self.assertIn("does not distinguish", err)
        rid = json.loads(self.cli(*self.single())[1])["request_id"]
        rc, out, err = self.cli("engine-status", "--request", rid, who="bob")
        self.assertEqual((rc, out), (5, ""))
        rc, out, err = self.cli("engine-status", "--request", rid, token="bad")
        self.assertEqual(rc, 4)

    # -- engine-investigate ------------------------------------------------------------------------------------------------------------
    def test_investigate_confirms_only_what_the_server_recorded_and_status_shows_skips_honestly(self):
        rc, out, err = self.cli("engine-investigate", "--case", self.case, "--evidence", self.ev)
        self.assertEqual(rc, 0, err)
        d = json.loads(out)
        rec = self.svc.repo.get_engine_request(d["request_id"])
        self.assertEqual((rec["status"], d["server_status"], d["http_status"]), ("queued", "queued", 202))
        caps = [t["capability"] for t in d["tasks"]]
        self.assertTrue({"evidence.verify_integrity", "evidence.classify"} <= set(caps))
        self.assertIn("unplanned", d["plan"])
        self.assertEqual(self.run_engine(d["request_id"])["status"], "completed")
        rc, out, err = self.cli("engine-status", "--request", d["request_id"])
        self.assertEqual(rc, 0, err)
        st = {t["node"]: t for t in json.loads(out)["tasks"]}
        self.assertEqual(st["e0.classify"]["state"], "completed")
        if "e0.pdf" in st:                                                              # planned only where qpdf is available to this service
            self.assertIn(st["e0.pdf"]["state"], ("completed", "failed", "skipped"))
        self.assertNotIn("error", {k for t in st.values() if t["state"] == "skipped" for k in t})

    def test_investigate_rejects_bad_input_without_asking_the_server_and_maps_server_errors(self):
        before = self.count()
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", self.ev, "--evidence", self.ev)[0], 2)
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", " ")[0], 2)
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", "no-such-evidence")[0], 2)
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", self.ev, who="bob")[0], 5)
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", self.ev, token="bad")[0], 4)
        self.assertEqual(self.cli("engine-investigate", "--case", self.case, "--evidence", self.ev, url="http://127.0.0.1:9")[0], 8)
        self.assertEqual(self.count(), before)

    def test_help(self):
        for cmd in ("engine-submit", "engine-status"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
                cli.main([cmd, "--help"])
            self.assertEqual(cm.exception.code, 0)
            self.assertIn("--api-url", out.getvalue())
        self.assertIn("confirms", self.help_text("engine-submit"))

    def help_text(self, cmd):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main([cmd, "--help"])
        return " ".join(out.getvalue().split())



import shutil  # noqa: E402
import subprocess  # noqa: E402


def _can_build() -> bool:
    try:
        import setuptools  # noqa: F401
        import pip  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(_can_build(), "pip/setuptools missing: the install test cannot run (skipped, NOT passed)")
class InstalledClient(ApiTestCase):
    """REAL `pip install` of packages/client into a scratch target (no network, no build isolation), then the REAL console scripts as subprocesses
    against the REAL API server. PYTHONPATH contains ONLY the install target: nothing from the repository."""
    with_worker = False

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.target = tempfile.mkdtemp(prefix="argus-client-")
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--no-deps", "--no-build-isolation", "--no-index",
                            "--disable-pip-version-check", "--root-user-action=ignore", "--target", cls.target,
                            str(Path(__file__).resolve().parents[2] / "packages" / "client")], capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, r.stdout + r.stderr
        shutil.rmtree(Path(__file__).resolve().parents[2] / "packages" / "client" / "build", ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.target, ignore_errors=True)
        super().tearDownClass()

    def script(self, name, *argv, token=None, **env):
        e = {"PATH": os.environ["PATH"], "PYTHONPATH": self.target, "ARGUS_API_URL": self.base,
             "ARGUS_SESSION_TOKEN": token if token is not None else self.tokens["alice"], "HOME": self.target}
        e.update(env)
        return subprocess.run([sys.executable, str(Path(self.target) / "bin" / name), *argv], capture_output=True, text=True, env=e, timeout=60)

    def case_with_evidence(self):
        import support_files
        case = self.call("POST", "/v1/cases", "alice", json={"name": "I", "description": ""}).json()["id"]
        pdf = support_files.make_pdf(Path(self.tmp) / "inst.pdf")
        up = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=Path(pdf).read_bytes(),
                       headers={"Content-Type": "application/octet-stream"}, params={"filename": "inst.pdf"})
        return case, up.json()["id"]

    def test_the_package_is_standalone_and_declares_no_dependencies(self):
        info = next(Path(self.target).glob("argus_client-*.dist-info"))
        self.assertNotIn("Requires-Dist", (info / "METADATA").read_text())
        self.assertEqual(sorted(p.name for p in (Path(self.target) / "bin").iterdir()), ["argus-engine", "argus-engine-investigate", "argus-engine-status", "argus-engine-submit"])
        r = subprocess.run([sys.executable, "-c", "import sys, argus_client.cli as c; print(c.__file__); print('argus_core' in sys.modules)"],
                           capture_output=True, text=True, env={"PATH": os.environ["PATH"], "PYTHONPATH": self.target})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.splitlines()[0].startswith(self.target))
        self.assertEqual(r.stdout.splitlines()[1], "False")                       # the client never imports argus_core

    def test_installed_entry_points_submit_and_status_against_the_real_api(self):
        case, ev = self.case_with_evidence()
        r = self.script("argus-engine-submit", "--case", case, "--capability", "evidence.describe", "--evidence", ev,
                        "--tool", "evidence.describe", "--permission", "case.read")
        self.assertEqual(r.returncode, 0, r.stderr)
        rid = json.loads(r.stdout)["request_id"]
        self.assertEqual(self.svc.repo.get_engine_request(rid)["status"], "queued")
        self.assertNotIn(self.tokens["alice"], r.stdout + r.stderr)
        r = self.script("argus-engine", "status", "--request", rid)
        self.assertEqual((r.returncode, json.loads(r.stdout)["server_status"] if "server_status" in r.stdout else json.loads(r.stdout)["status"]), (0, "queued"))
        r = self.script("argus-engine-status", "--request", rid, "--events")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.script("argus-engine", "submit", "--case", case, "--capability", "evidence.describe", "--evidence", ev, "--tool", "evidence.describe",
                        "--permission", "case.read")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_installed_entry_points_keep_the_safety_rules_and_exit_codes(self):
        case, ev = self.case_with_evidence()
        a = ("--case", case, "--capability", "evidence.describe", "--evidence", ev)
        self.assertEqual(self.script("argus-engine-submit", *a, token="bad").returncode, 4)
        self.assertEqual(self.script("argus-engine-submit", *a, token=self.tokens["bob"]).returncode, 5)
        r = self.script("argus-engine-submit", *a, ARGUS_API_URL="http://argus.example.invalid:8080")
        self.assertEqual(r.returncode, 2)
        self.assertIn("cleartext", r.stderr)
        r = self.script("argus-engine-submit", *a, ARGUS_API_URL="http://127.0.0.1:9")
        self.assertEqual(r.returncode, 8)
        self.assertEqual(r.stdout, "")
        r = self.script("argus-engine-submit", *a, ARGUS_SESSION_TOKEN="", ARGUS_SESSION_FILE=str(Path(self.target) / "nope"))
        self.assertEqual(r.returncode, 4)
        sess = Path(self.target) / "sess"                                         # a group-readable session file is refused
        sess.write_text(self.tokens["alice"])
        sess.chmod(0o640)
        r = self.script("argus-engine-submit", *a, ARGUS_SESSION_TOKEN="", ARGUS_SESSION_FILE=str(sess))
        self.assertEqual(r.returncode, 4)
        self.assertNotIn(self.tokens["alice"], r.stdout + r.stderr)
        sess.chmod(0o600)
        self.assertEqual(self.script("argus-engine-submit", *a, ARGUS_SESSION_TOKEN="", ARGUS_SESSION_FILE=str(sess)).returncode, 0)

    def test_argus_core_cli_hands_the_commands_over_and_stays_free_of_networking(self):
        r = subprocess.run([sys.executable, "-m", "argus_core.cli", "engine-status", "--help"], capture_output=True, text=True,
                           env={"PATH": os.environ["PATH"], "PYTHONPATH": os.pathsep.join([str(Path(__file__).resolve().parents[2] / "packages" / "core"), self.target])})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--request", r.stdout)
        r = subprocess.run([sys.executable, "-m", "argus_core.cli", "engine-status", "--request", "x"], capture_output=True, text=True,
                           env={"PATH": os.environ["PATH"], "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "packages" / "core")})
        self.assertEqual(r.returncode, 2)                                           # without the client package: a clear error, no traceback
        self.assertIn("pip install", r.stderr)


if __name__ == "__main__":
    unittest.main()
