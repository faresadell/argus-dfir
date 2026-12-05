"""CLI end-to-end with REAL authentication (ARGUS_AUTH=session): separate processes, token file, revocation."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import CORE, force_remove, write_synthetic  # noqa: E402
import support_files  # noqa: E402

PW = "correct horse battery staple"


class CliAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-e2e-auth-"))
        self.addCleanup(force_remove, self.tmp)
        self.data = self.tmp / "data"
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.base = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        self.base.update({"PYTHONPATH": str(CORE), "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(self.home),
                          "ARGUS_AUTH": "session", "ARGUS_ARGON2_MEMORY_KIB": "64", "ARGUS_ARGON2_ITERATIONS": "1",
                          "ARGUS_ARGON2_LANES": "1"})

    def cli(self, *args, stdin="", env=None, session=None):
        e = {**self.base, **(env or {})}
        if session:
            e["ARGUS_SESSION_FILE"] = str(session)
        p = subprocess.run([sys.executable, "-P", "-m", "argus_core.cli", "--data-dir", str(self.data), *args],
                           input=stdin, capture_output=True, text=True, env=e, cwd=str(self.tmp))
        return p.returncode, p.stdout, p.stderr

    def sess(self, name):
        return self.tmp / f"{name}.session"

    def bootstrap(self):
        rc, out, err = self.cli("bootstrap-admin", "--username", "root.admin", stdin=PW + "\n")
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def login(self, user, pw):
        return self.cli("login", "--username", user, stdin=pw + "\n", session=self.sess(user))

    def setup_users(self):
        self.bootstrap()
        rc, out, err = self.login("root.admin", PW)
        self.assertEqual(rc, 0, err)
        for name in ("alice", "bob"):
            rc, out, err = self.cli("user-create", "--username", name, "--role", "examiner",
                                    stdin=f"{PW} {name[::-1]}\n", session=self.sess("root.admin"))
            self.assertEqual(rc, 0, err)
            self.assertNotIn("argon2", out)
            rc, _, err = self.login(name, f"{PW} {name[::-1]}")
            self.assertEqual(rc, 0, err)

    def test_nothing_works_without_authentication_configured(self):
        rc, _, err = self.cli("case-create", "--name", "x", env={"ARGUS_AUTH": "none"})
        self.assertEqual(rc, 4)
        self.assertIn("no authentication backend", err)
        self.assertFalse(self.data.exists())

    def test_bootstrap_login_whoami_logout_flow(self):
        info = self.bootstrap()
        self.assertEqual(info["roles"], ["admin"])
        rc, _, _ = self.cli("bootstrap-admin", "--username", "second", stdin=PW + "\n")
        self.assertEqual(rc, 2)  # only while no user exists
        rc, _, err = self.cli("whoami", session=self.sess("root.admin"))
        self.assertEqual(rc, 4)  # not logged in
        rc, out, err = self.login("root.admin", "wrong password 123")
        self.assertEqual(rc, 4)
        self.assertEqual(json.loads(err)["detail"], "invalid credentials")
        self.assertFalse(self.sess("root.admin").exists())
        rc, out, err = self.login("root.admin", PW)
        self.assertEqual(rc, 0, err)
        token = self.sess("root.admin").read_text().strip()
        self.assertTrue(token.startswith("argus1_"))
        self.assertNotIn(token, out + err)  # never printed
        self.assertEqual(stat.S_IMODE(os.stat(self.sess("root.admin")).st_mode), 0o600)
        rc, out, _ = self.cli("whoami", session=self.sess("root.admin"))
        self.assertEqual((rc, json.loads(out)["username"]), (0, "root.admin"))
        rc, _, _ = self.cli("logout", session=self.sess("root.admin"))
        self.assertEqual(rc, 0)
        self.assertFalse(self.sess("root.admin").exists())
        # the stolen/copied token is dead server-side, from another process
        rc, _, err = self.cli("whoami", env={"ARGUS_SESSION_TOKEN": token})
        self.assertEqual(rc, 4)

    def test_caller_supplied_identity_is_rejected(self):
        self.setup_users()
        rc, _, err = self.cli("whoami", "--as", "root.admin", session=self.sess("alice"))
        self.assertEqual(rc, 2)
        self.assertIn("never trusts", err)

    def test_insecure_secret_and_session_files_are_refused(self):
        self.bootstrap()
        pwfile = self.tmp / "pw"
        pwfile.write_text(PW + "\n")
        os.chmod(pwfile, 0o644)
        rc, _, err = self.cli("login", "--username", "root.admin", env={"ARGUS_PASSWORD_FILE": str(pwfile)},
                              session=self.sess("root.admin"))
        self.assertEqual(rc, 2)
        os.chmod(pwfile, 0o600)
        rc, _, err = self.cli("login", "--username", "root.admin", env={"ARGUS_PASSWORD_FILE": str(pwfile)},
                              session=self.sess("root.admin"))
        self.assertEqual(rc, 0, err)
        os.chmod(self.sess("root.admin"), 0o644)
        rc, _, err = self.cli("whoami", session=self.sess("root.admin"))
        self.assertEqual(rc, 4)
        link = self.tmp / "link"
        os.symlink(self.sess("root.admin"), link)
        os.chmod(self.sess("root.admin"), 0o600)
        rc, _, _ = self.cli("whoami", session=link)
        self.assertEqual(rc, 4)  # symlinked session files are refused

    def test_roles_and_case_isolation_across_processes(self):
        self.setup_users()
        a, b, root = self.sess("alice"), self.sess("bob"), self.sess("root.admin")
        rc, out, err = self.cli("case-create", "--name", "alice case", session=a)
        self.assertEqual(rc, 0, err)
        case_id = json.loads(out)["id"]
        src = self.tmp / "e.bin"
        digest = write_synthetic(src, 200_000)
        rc, out, err = self.cli("ingest", "--case", case_id, "--file", str(src), "--declared-sha256", digest, session=a)
        self.assertEqual(rc, 0, err)
        ev = json.loads(out)["id"]
        self.assertEqual(self.cli("verify", "--evidence", ev, session=b)[0], 5)  # not a member
        self.assertEqual(self.cli("case-create", "--name", "x", session=root)[0], 5)  # admin cannot do evidence work
        self.assertEqual(self.cli("users", session=a)[0], 5)  # examiner cannot administer accounts
        rc, out, _ = self.cli("whoami", session=b)
        bob_id = json.loads(out)["subject_id"]
        self.assertEqual(self.cli("grant-access", "--case", case_id, "--subject", bob_id, session=a)[0], 0)
        rc, out, err = self.cli("verify", "--evidence", ev, session=b)
        self.assertEqual((rc, json.loads(out)["result"]), (0, "match"))
        self.assertEqual(self.cli("verify-chain", session=root)[0], 0)  # audit chain incl. all auth events verifies
        self.assertEqual(self.cli("verify-chain", session=a)[0], 5)

    def test_admin_revokes_and_disables_users_effective_immediately(self):
        self.setup_users()
        a, root = self.sess("alice"), self.sess("root.admin")
        rc, out, _ = self.cli("whoami", session=a)
        alice_id = json.loads(out)["subject_id"]
        self.assertEqual(self.cli("user-disable", "--subject", alice_id, session=root)[0], 0)
        self.assertEqual(self.cli("whoami", session=a)[0], 4)
        self.assertEqual(self.login("alice", f"{PW} ecila")[0], 4)
        self.assertEqual(self.cli("user-enable", "--subject", alice_id, session=root)[0], 0)
        self.assertEqual(self.cli("whoami", session=a)[0], 4)  # old session stays dead
        self.assertEqual(self.login("alice", f"{PW} ecila")[0], 0)
        rc, out, _ = self.cli("user-role", "--subject", alice_id, "--role", "admin", session=root)
        self.assertEqual(rc, 0)
        self.assertEqual(self.cli("whoami", session=a)[0], 4)  # role change forces re-login
        rc, _, err = self.cli("user-role", "--subject", json.loads(self.cli("whoami", session=root)[1])["subject_id"],
                              "--role", "examiner", session=root)
        self.assertEqual(rc, 5)  # no self-demotion/escalation

    def test_support_bundle_admin_only_and_without_secrets(self):
        self.setup_users()
        rc, out, err = self.cli("support-bundle", session=self.sess("alice"))
        self.assertEqual(rc, 5, err)                      # examiners are refused (authorization error)
        self.assertIn("support.bundle", err)
        rc, out, err = self.cli("support-bundle", session=self.sess("root.admin"))
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["bundle"]["format"], "argus-support-bundle/1")
        self.assertEqual(doc["bundle"]["usage"]["accounts"]["by_role"], {"admin": 1, "examiner": 2})
        token = self.sess("root.admin").read_text().strip()
        for value in ("alice", "bob", "root.admin", PW, token, str(self.tmp)):
            self.assertNotIn(value, out)

    def test_case_export_writes_a_verifiable_bundle(self):
        from argus_core import export as X
        self.setup_users()
        key = self.tmp / "export.pem"
        fp = X.keygen(str(key))
        rc, out, err = self.cli("case-create", "--name", "exported", session=self.sess("alice"))
        self.assertEqual(rc, 0, err)
        case = json.loads(out)["id"]
        rc, out, err = self.cli("case-export", "--case", case, "--out", str(self.tmp / "b.zip"), session=self.sess("alice"))
        self.assertNotEqual(rc, 0)                         # no key configured: refused, nothing written
        self.assertFalse((self.tmp / "b.zip").exists())
        env = {"ARGUS_EXPORT_SIGNING_KEY_FILE": str(key)}
        rc, out, err = self.cli("case-export", "--case", case, "--out", str(self.tmp / "b.zip"), session=self.sess("alice"), env=env)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["fingerprint_sha256"], fp)
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / "b.zip").st_mode), 0o600)
        self.assertTrue(X.verify((self.tmp / "b.zip").read_bytes(), expected_fingerprint=fp)["ok"])
        rc, out, err = self.cli("case-export", "--case", case, "--out", str(self.tmp / "b.zip"), session=self.sess("alice"), env=env)
        self.assertNotEqual(rc, 0)                         # never overwrites
        rc, out, err = self.cli("case-export", "--case", case, "--out", str(self.tmp / "c.zip"), session=self.sess("bob"), env=env)
        self.assertNotEqual(rc, 0)                         # not a member
        p = subprocess.run([sys.executable, "-P", "-m", "argus_core.export", "verify", str(self.tmp / "b.zip"), "--fingerprint", fp],
                           capture_output=True, text=True, env={**self.base})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_passwd_flow(self):
        self.setup_users()
        a = self.sess("alice")
        rc, _, err = self.cli("passwd", stdin="wrong old password\nanother long passphrase\n", session=a)
        self.assertEqual(rc, 4)
        rc, out, err = self.cli("passwd", stdin=f"{PW} ecila\nanother long passphrase\n", session=a)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.cli("whoami", session=a)[0], 4)
        self.assertEqual(self.login("alice", f"{PW} ecila")[0], 4)
        self.assertEqual(self.login("alice", "another long passphrase")[0], 0)

    def test_phase3_workflow_end_to_end_under_session_authentication(self):
        """Regression: evidence -> real ExifTool -> finding -> independent review -> report, every step through real
        sessions in separate processes; a non-member and a revoked session get nothing."""
        support_files.require_exiftool()
        self.setup_users()
        a, b, root = self.sess("alice"), self.sess("bob"), self.sess("root.admin")
        env = {"ARGUS_EXIFTOOL_PATH": os.environ["ARGUS_EXIFTOOL_PATH"]}
        case_id = json.loads(self.cli("case-create", "--name", "P3", session=a)[1])["id"]
        photo = support_files.make_jpeg(self.tmp / "p.jpg", make="ARGUS-AUTH-TEST")
        ev = json.loads(self.cli("ingest", "--case", case_id, "--file", str(photo), session=a)[1])
        self.assertEqual(self.cli("analyze", "--evidence", ev["id"], env=env, session=b)[0], 5)  # not a member
        rc, out, err = self.cli("analyze", "--evidence", ev["id"], env=env, session=a)
        self.assertEqual(rc, 0, err)
        run = json.loads(out)
        self.assertEqual(run["status"], "completed")
        obs = json.loads(self.cli("observations", "--run", run["id"], session=a)[1])
        make = [o for o in obs if o["key"] == "IFD0:Make"][0]
        rc, out, err = self.cli("finding-create", "--case", case_id, "--title", "Maker", "--classification",
                                "observation", "--observation", make["id"], session=a)
        self.assertEqual(rc, 0, err)
        fid = json.loads(out)["id"]
        self.assertEqual(self.cli("finding-review", "--finding", fid, "--decision", "confirmed", session=a)[0], 5)
        bob_id = json.loads(self.cli("whoami", session=b)[1])["subject_id"]
        self.assertEqual(self.cli("finding-review", "--finding", fid, "--decision", "confirmed", session=b)[0], 5)
        self.assertEqual(self.cli("grant-access", "--case", case_id, "--subject", bob_id, session=a)[0], 0)
        rc, out, err = self.cli("finding-review", "--finding", fid, "--decision", "confirmed", session=b)
        self.assertEqual(rc, 0, err)
        outdir = self.tmp / "out"
        rc, out, err = self.cli("report", "--case", case_id, "--out", str(outdir), "--format", "both", session=a)
        self.assertEqual(rc, 0, err)
        files = sorted(p.name for p in outdir.iterdir())
        self.assertEqual(len(files), 2, files)
        report = json.loads(next(p for p in outdir.iterdir() if p.suffix == ".json").read_text())
        self.assertEqual(report["summary"]["findings_verified"], 1)
        self.assertTrue(next(p for p in outdir.iterdir() if p.suffix == ".pdf").read_bytes().startswith(b"%PDF"))
        self.assertEqual(self.cli("report", "--case", case_id, "--out", str(self.tmp / "o2"), session=root)[0], 5)
        # revoking alice's sessions kills her access at once, from another process
        alice_id = json.loads(self.cli("whoami", session=a)[1])["subject_id"]
        self.assertEqual(self.cli("user-revoke-sessions", "--subject", alice_id, session=root)[0], 0)
        self.assertEqual(self.cli("findings", "--case", case_id, session=a)[0], 4)
        self.assertEqual(self.cli("verify-chain", session=root)[0], 0)

    def test_production_configuration_is_strict(self):
        prod = {"ARGUS_ENV": "production", "ARGUS_DB_BACKEND": "postgres", "ARGUS_DATA_DIR": str(self.data),
                "ARGUS_DATABASE_URL": "postgresql://u@h.example/db?sslmode=verify-full"}
        for extra, frag in (({"ARGUS_DEV_AUTH": "1"}, "refused"),
                            ({}, "production floor")):  # the cheap test parameters are below the production floor
            env = {**self.base, **prod, **extra}
            p = subprocess.run([sys.executable, "-P", "-m", "argus_core.cli", "whoami"], capture_output=True,
                               text=True, env=env, cwd=str(self.tmp))
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn(frag, p.stderr)
        self.assertFalse(self.data.exists())


if __name__ == "__main__":
    unittest.main()


class CliSecondFactor(unittest.TestCase):
    setUp, cli, sess, bootstrap, login = CliAuth.setUp, CliAuth.cli, CliAuth.sess, CliAuth.bootstrap, CliAuth.login

    def test_login_with_a_second_factor(self):
        key = self.tmp / "mfa.key"
        key.write_text(os.urandom(32).hex() + "\n")
        os.chmod(key, 0o600)
        self.base["ARGUS_MFA_KEY_FILE"] = str(key)
        info = self.bootstrap()
        sys.path.insert(0, str(CORE))
        from datetime import datetime, timezone
        from argus_core import mfa as M
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.passwords import Argon2idHasher, Argon2Params
        box = M.SecretBox.from_file(str(key))
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        svc = EvidenceService.open(self.data, lambda r: PasswordSessionAuthenticator(r, hasher=hasher, mfa_box=box), inprocess_analysis=False)
        auth = svc.authenticator
        p = auth.login("root.admin", PW).principal
        secret = auth.mfa_enroll(p, PW)["secret"]
        auth.mfa_activate(p, M.totp(secret, datetime.now(timezone.utc).timestamp()))
        rc, out, err = self.login("root.admin", PW)                      # stdin is a pipe, no ARGUS_OTP
        self.assertNotEqual(rc, 0)
        self.assertIn("second factor", err + out)
        later = datetime.now(timezone.utc).timestamp() + 30                 # the activation step is spent
        rc, out, err = self.cli("login", "--username", "root.admin", stdin=PW + "\n", session=self.sess("root.admin"),
                                env={"ARGUS_OTP": M.totp(secret, later)})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["username"], "root.admin")
        self.assertEqual(info["username"], "root.admin")
