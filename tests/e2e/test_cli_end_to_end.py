import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import CORE, DEV_USERS, force_remove, tamper_byte, write_synthetic  # noqa: E402
import support_files  # noqa: E402


class CliEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-e2e-"))
        self.data = self.tmp / "data"
        self.ids = self.tmp / "identities.json"
        self.ids.write_text(json.dumps({"users": DEV_USERS}))
        self.dev = {"ARGUS_DEV_AUTH": "1", "ARGUS_DEV_IDENTITIES_FILE": str(self.ids)}
        self.env = {**os.environ, "PYTHONPATH": str(CORE), "PYTHONDONTWRITEBYTECODE": "1"}

    def tearDown(self):
        force_remove(self.tmp)

    def run_cli(self, *args):
        # -P: do not add cwd to sys.path; PYTHONPATH (which -I would ignore) supplies the package.
        p = subprocess.run([sys.executable, "-P", "-m", "argus_core.cli", "--data-dir", str(self.data), *args],
                           capture_output=True, text=True, env={**self.env, **self.dev}, cwd=str(self.tmp))
        return p.returncode, p.stdout, p.stderr

    def test_full_workflow(self):
        src = self.tmp / "synthetic-e2e.bin"
        digest = write_synthetic(src, 2_000_000)

        rc, out, err = self.run_cli("case-create", "--name", "E2E synthetic", "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        case_id = json.loads(out)["id"]

        rc, out, err = self.run_cli("ingest", "--case", case_id, "--file", str(src), "--as", "examiner1",
                                    "--source-description", "synthetic e2e", "--declared-sha256", digest)
        self.assertEqual(rc, 0, err)
        rec = json.loads(out)
        self.assertEqual(rec["sha256"], digest)

        rc, _, _ = self.run_cli("verify", "--evidence", rec["id"], "--as", "examiner2")
        self.assertEqual(rc, 5)  # not a member of the case yet
        rc, _, err = self.run_cli("grant-access", "--case", case_id, "--subject", "u-ex2", "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        rc, out, err = self.run_cli("verify", "--evidence", rec["id"], "--as", "examiner2")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["result"], "match")

        rc, out, _ = self.run_cli("custody", "--evidence", rec["id"], "--as", "examiner1")
        self.assertEqual([e["action"] for e in json.loads(out)], ["uploaded", "verified"])

        rc, out, err = self.run_cli("verify-chain", "--evidence", rec["id"], "--as", "examiner1")
        self.assertEqual(rc, 0, err)

        tamper_byte(self.data / "store" / rec["storage_relpath"], 5000)
        rc, out, _ = self.run_cli("verify", "--evidence", rec["id"], "--as", "examiner2")
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["state_after"], "quarantined")

        rc, _, _ = self.run_cli("verify-chain", "--evidence", rec["id"], "--as", "examiner1")
        self.assertEqual(rc, 0)  # records of the failure are themselves intact

    def test_evidence_to_report_workflow(self):
        et = support_files.require_exiftool()
        self.env["ARGUS_EXIFTOOL_PATH"] = et
        jpg = support_files.make_jpeg(self.tmp / "e2e.jpg", make="E2E-MAKE")
        rc, out, err = self.run_cli("tools", "--as", "examiner1")
        tools = {t["tool"]: t for t in json.loads(out)}
        self.assertTrue(tools["exiftool"]["integrated"] and tools["exiftool"]["available"])
        self.assertFalse(tools["volatility3"]["integrated"])
        case_id = json.loads(self.run_cli("case-create", "--name", "E2E", "--as", "examiner1")[1])["id"]
        ev = json.loads(self.run_cli("ingest", "--case", case_id, "--file", str(jpg), "--as", "examiner1")[1])
        rc, out, err = self.run_cli("analyze", "--evidence", ev["id"], "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        run = json.loads(out)
        self.assertEqual((run["status"], run["tool"]), ("completed", "exiftool"))
        rc, _, _ = self.run_cli("analyze", "--evidence", ev["id"], "--tool", "yara", "--as", "examiner1")
        self.assertEqual(rc, 2)  # planned, not integrated
        obs = json.loads(self.run_cli("observations", "--run", run["id"], "--as", "examiner1")[1])
        make = [o for o in obs if o["key"] == "IFD0:Make"][0]
        self.assertEqual(json.loads(make["value"]), "E2E-MAKE")
        fid = json.loads(self.run_cli("finding-create", "--case", case_id, "--title", "Make", "--classification",
                                      "observation", "--observation", make["id"], "--as", "examiner1")[1])["id"]
        rc, _, _ = self.run_cli("finding-review", "--finding", fid, "--decision", "confirmed", "--as", "examiner1")
        self.assertEqual(rc, 5)  # author cannot review
        self.run_cli("grant-access", "--case", case_id, "--subject", "u-ex2", "--as", "examiner1")
        rc, out, err = self.run_cli("finding-review", "--finding", fid, "--decision", "confirmed", "--as", "examiner2")
        self.assertEqual((rc, json.loads(out)["status"]), (0, "verified"))
        outdir = self.tmp / "reports"
        rc, out, err = self.run_cli("report", "--case", case_id, "--out", str(outdir), "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        rep = json.loads(out)
        files = {Path(f).suffix: Path(f) for f in rep["files"]}
        import hashlib
        self.assertEqual(hashlib.sha256(files[".json"].read_bytes()).hexdigest(), rep["content_sha256"])
        self.assertTrue(files[".pdf"].read_bytes().startswith(b"%PDF-"))
        self.assertEqual(json.loads(files[".json"].read_text())["summary"]["findings_verified"], 1)
        rc, _, _ = self.run_cli("report", "--case", case_id, "--out", str(outdir), "--as", "admin1")
        self.assertEqual(rc, 5)
        rc, out, _ = self.run_cli("verify-chain", "--as", "admin1")
        self.assertEqual(rc, 0)

    def run_cli_env(self, extra_env, *args):
        env = {k: v for k, v in self.env.items() if not k.startswith("ARGUS_")}
        env.update({**self.dev, **extra_env} if extra_env.get("_dev", True) else extra_env)
        env.pop("_dev", None)
        p = subprocess.run([sys.executable, "-P", "-m", "argus_core.cli", *args],
                           capture_output=True, text=True, env=env, cwd=str(self.tmp))
        return p.returncode, p.stdout, p.stderr

    def test_environment_configured_mode(self):
        env = {"ARGUS_DATA_DIR": str(self.data), "ARGUS_DB_BACKEND": "sqlite"}
        rc, out, err = self.run_cli_env(env, "case-create", "--name", "env case", "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        self.assertTrue((self.data / "argus-dev.sqlite3").exists())

    def test_unsafe_or_missing_configuration_fails_closed(self):
        rc, _, err = self.run_cli_env({}, "case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 2)
        self.assertIn("ARGUS_DATA_DIR", err)
        rc, _, err = self.run_cli_env({"ARGUS_ENV": "production", "ARGUS_DATA_DIR": str(self.data),
                                       "ARGUS_DB_BACKEND": "sqlite"}, "case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 2)
        self.assertIn("development-only", err)
        self.assertFalse(self.data.exists())  # refused before touching storage

    def test_rejections_use_nonzero_exit_codes(self):
        src = self.tmp / "synthetic-e2e.bin"
        write_synthetic(src, 1000)
        rc, out, _ = self.run_cli("case-create", "--name", "c", "--as", "examiner1")
        case_id = json.loads(out)["id"]
        rc, _, err = self.run_cli("ingest", "--case", case_id, "--file", str(src), "--as", "examiner1",
                                  "--declared-sha256", "0" * 64)
        self.assertEqual(rc, 2)
        self.assertIn("declared_sha256_mismatch", err)
        rc, _, _ = self.run_cli("ingest", "--case", "nope", "--file", str(src), "--as", "examiner1")
        self.assertEqual(rc, 5)  # unknown case == no access
        rc, _, _ = self.run_cli("ingest", "--case", case_id, "--file", str(src), "--as", "")
        self.assertEqual(rc, 4)

    def test_no_actor_flag_and_identity_comes_from_principal(self):
        rc, _, _ = self.run_cli("case-create", "--name", "x", "--actor", "root")
        self.assertEqual(rc, 2)  # argparse rejects: there is no caller-supplied actor
        rc, out, err = self.run_cli("case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["created_by"], "user:u-ex1")
        self.assertIn("NOT authenticated", err)

    def test_authentication_and_authorization_exit_codes(self):
        rc, _, err = self.run_cli("case-create", "--name", "x")  # no --as
        self.assertEqual(rc, 4)
        rc, _, _ = self.run_cli("case-create", "--name", "x", "--as", "mallory")
        self.assertEqual(rc, 4)
        rc, _, err = self.run_cli("case-create", "--name", "x", "--as", "admin1")  # admin may not create cases
        self.assertEqual(rc, 5, err)
        rc, _, _ = self.run_cli("case-create", "--name", "x", "--as", "norole")
        self.assertEqual(rc, 5)
        rc, _, _ = self.run_cli("verify-chain", "--as", "admin1")
        self.assertEqual(rc, 0)
        rc, _, _ = self.run_cli("verify-chain", "--as", "examiner1")  # audit verification is admin-only
        self.assertEqual(rc, 5)

    def test_without_dev_auth_nothing_runs(self):
        env = {"ARGUS_DATA_DIR": str(self.data), "ARGUS_DB_BACKEND": "sqlite", "_dev": False}
        rc, _, err = self.run_cli_env(env, "case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 4)
        self.assertIn("no authentication backend", err)

    def test_dev_identity_mode_refused_in_production(self):
        env = {"ARGUS_ENV": "production", "ARGUS_DATA_DIR": str(self.data), "ARGUS_DB_BACKEND": "postgres",
               "ARGUS_DATABASE_URL": "postgresql://u@h.example/db?sslmode=verify-full"}
        rc, _, err = self.run_cli_env(env, "case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 2)
        self.assertIn("refused", err)
        rc, _, err = self.run_cli_env({**env, "_dev": False}, "case-create", "--name", "x", "--as", "examiner1")
        self.assertEqual(rc, 4)
        self.assertFalse(self.data.exists())


if __name__ == "__main__":
    unittest.main()
