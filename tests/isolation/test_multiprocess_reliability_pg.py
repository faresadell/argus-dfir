"""Phase 16: the multi-process scenarios of test_multiprocess_reliability.py on PostgreSQL 16 with SPLIT ROLES: the worker OS processes connect as
`argus_worker`, API-side client processes and the test's service as `argus_api`, each with only its own grants (deploy/postgres/*.sql). Denylist
seccomp mode (the mode does not touch queue/lease logic; both modes run on SQLite). Skips LOUDLY without PostgreSQL 16 / psycopg.
The database outage is a real one: the worker role's LOGIN is withdrawn and its sessions terminated for a few seconds while a job runs."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_mp as m  # noqa: E402
from support_pg import get_cluster, skip_or_fail  # noqa: E402
import test_multiprocess_reliability as mp  # noqa: E402

try:
    import psycopg  # noqa: F401
    HAVE_DRIVER = True
except ImportError:
    HAVE_DRIVER = False


class PgSplit:
    BACKEND = "postgresql16-split-roles"

    @classmethod
    def setUpClass(cls):
        if not HAVE_DRIVER:
            skip_or_fail("psycopg is not installed: multi-process PostgreSQL tests did NOT run")
        cls.pg = get_cluster()

    def open_api_service(self):
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.repository_pg import PostgresRepository
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.anchors import AnchorLog
        from argus_core.store import EvidenceStore
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        r = self.pg.migrate(self.db)
        assert r.returncode == 0, r.stderr
        self.pg.apply_roles_and_grants(self.db)
        self.api_role = self.pg.login_role(self.db, "argus_api")
        self.worker_role = self.pg.login_role(self.db, "argus_worker")
        self.addCleanup(self.pg.drop_login_role, self.db, self.worker_role)
        self.addCleanup(self.pg.drop_login_role, self.db, self.api_role)
        self.data.mkdir(parents=True, exist_ok=True)
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        repo = PostgresRepository(self.pg.dsn(self.db, self.api_role))
        return EvidenceService(repo, EvidenceStore(self.data / "store"), AnchorLog(self.data / "anchors"),
                               PasswordSessionAuthenticator(repo, hasher=hasher), job_max_attempts=self.max_attempts, inprocess_analysis=False)

    def db_env(self):
        return {"ARGUS_DB_BACKEND": "postgres", "ARGUS_DATABASE_URL": self.pg.dsn(self.db, self.worker_role)}

    def api_db_env(self):
        return {"ARGUS_DB_BACKEND": "postgres", "ARGUS_DATABASE_URL": self.pg.dsn(self.db, self.api_role)}

    def disturb_database(self, seconds):
        """A real outage for the worker role: its LOGIN is withdrawn (new connections are refused) and its live sessions are terminated, then restored."""
        import time
        self.assertEqual(self.pg.psql("postgres", f"ALTER ROLE {self.worker_role} NOLOGIN").returncode, 0)
        try:
            r = self.pg.psql("postgres", f"SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename='{self.worker_role}'")
            self.assertEqual(r.returncode, 0, r.stderr)
            time.sleep(seconds)
        finally:
            self.assertEqual(self.pg.psql("postgres", f"ALTER ROLE {self.worker_role} LOGIN").returncode, 0)


class PgDenylist(PgSplit, mp.CoreScenarios, mp.ExtraScenarios, mp.Helpers, m.MpCase):
    seccomp_mode = "denylist"


class PgCrashLoop(PgSplit, mp.LoopScenarios, mp.Helpers, m.MpCase):
    max_attempts = 2


if __name__ == "__main__":
    unittest.main()
