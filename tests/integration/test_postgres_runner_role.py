"""The engine runner's own database role (deploy/postgres/grants_runner.sql) on a REAL PostgreSQL 16 server, driven with `psql`.

The runner logs in with a password like any client, so its LOGIN role is a member of argus_worker (engine leasing, task events) AND
argus_runner (only its own authentication). This proves argus_runner can do exactly the authentication writes and nothing of the API's
casework: no cases, no evidence, no engine submission, no user rows. Skipped loudly without a server. Nothing is mocked."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402

SUBJECT = "22222222-2222-4222-8222-222222222222"
USER = ("INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) "
        f"VALUES ('{SUBJECT}','runner','runner','t','system:test')")
DENIED = "permission denied"


class RunnerRole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.pg = get_cluster()
        except unittest.SkipTest:
            raise
        except Exception as e:  # noqa: BLE001
            skip_or_fail(f"no PostgreSQL server: {e}")

    def setUp(self):
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        self.pg.apply_roles_and_grants(self.db)
        r = self.pg.psql(self.db, USER)
        self.assertEqual(r.returncode, 0, r.stderr)

    def would_succeed(self, stmt):
        r = self.pg.psql(self.db, f"BEGIN; {stmt}; ROLLBACK;", role="argus_runner")
        self.assertEqual(r.returncode, 0, f"expected success: {stmt}\n{r.stderr}")

    def denied(self, stmt):
        r = self.pg.psql(self.db, f"BEGIN; {stmt}; ROLLBACK;", role="argus_runner")
        self.assertNotEqual(r.returncode, 0, f"expected rejection: {stmt}")
        self.assertIn(DENIED, r.stderr, stmt)

    def test_own_login_writes_are_allowed(self):
        self.would_succeed("SELECT subject_id FROM auth_users")
        self.would_succeed("SELECT password_hash FROM auth_user_events")
        self.would_succeed("INSERT INTO auth_login_attempts(username_norm,subject_id,success,at,detail) VALUES ('runner',NULL,0,'t','x')")
        self.would_succeed(f"INSERT INTO auth_sessions(token_hash,subject_id,issued_at,expires_at,event_watermark) "
                           f"VALUES (repeat('a',64),'{SUBJECT}','t','t',0)")
        self.would_succeed("SELECT token_hash FROM auth_session_revocations")

    def test_no_casework_or_account_administration(self):
        for stmt in ("SELECT id FROM cases",
                     "INSERT INTO cases VALUES ('11111111-1111-4111-8111-111111111111','c','d','user:u','t')",
                     "SELECT id FROM evidence_items",
                     "SELECT id FROM engine_requests",
                     "INSERT INTO engine_requests(id,case_id,requested_by,requested_at,status,params_json) "
                     "VALUES ('r','11111111-1111-4111-8111-111111111111','u','t','queued','{}')",
                     "SELECT seq FROM audit_log",
                     f"INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) "
                     f"VALUES ('33333333-3333-4333-8333-333333333333','x','x','t','system:test')",
                     "UPDATE auth_sessions SET expires_at='z'",
                     "DELETE FROM auth_login_attempts"):
            self.denied(stmt)


if __name__ == "__main__":
    unittest.main()
