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


if __name__ == "__main__":
    unittest.main()
