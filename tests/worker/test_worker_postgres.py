"""The worker/queue lifecycle tests, re-run against a REAL PostgreSQL 16 server THROUGH the psycopg driver
(`PostgresRepository` -> psycopg -> libpq -> server). Same test bodies as test_worker_lifecycle.py (claim, lease, heartbeat,
retry, cancel, crash recovery, result persistence, reports, authorization); only the repository differs.
Skipped loudly (failed when ARGUS_REQUIRE_POSTGRES=1) when psycopg or a server is missing.
Real OS-process concurrency and the advisory lock itself are tested in test_postgres_queue.py."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401  (locates psycopg)
import support_worker  # noqa: E402
from support_pg import get_cluster  # noqa: E402

import test_worker_lifecycle as base  # noqa: E402

try:
    import psycopg  # noqa: F401
    HAVE_DRIVER = True
except ImportError:
    HAVE_DRIVER = False

TEST_CLASSES = [base.HappyPath, base.Integrity, base.FailureSemantics, base.MaliciousOutput, base.Retries,
                base.Cancellation, base.Authorization, base.DuplicatesAndConcurrency, base.CrashRecovery,
                base.StatusReporting, base.ReportsReflectJobs]


class PgMixin:
    """Replaces the SQLite repository with PostgresRepository on a freshly migrated database (one per test)."""
    @classmethod
    def setUpClass(cls):
        if not HAVE_DRIVER:
            from support_pg import skip_or_fail
            skip_or_fail("psycopg is not installed: PostgresRepository was NOT exercised")
        cls.pg = get_cluster()

    def open_service(self):
        from argus_core.anchors import AnchorLog
        from argus_core.repository_pg import PostgresRepository
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.store import EvidenceStore
        if not hasattr(self, "db"):
            self.db = self.pg.create_db()
            self.addCleanup(self.pg.drop_db, self.db)
            r = self.pg.migrate(self.db)
            assert r.returncode == 0, r.stderr
        repo = PostgresRepository(self.pg.dsn(self.db))
        self.data.mkdir(parents=True, exist_ok=True)
        return EvidenceService(repo, EvidenceStore(self.data / "store"), AnchorLog(self.data / "anchors"),
                               PasswordSessionAuthenticator(repo, hasher=self.hasher), clock=self.clock,
                               job_max_attempts=self.max_attempts, inprocess_analysis=False)


class RepositoryIsReallyPostgres(PgMixin, base.WorkerCase):
    def test_service_under_test_uses_postgresrepository_through_psycopg(self):
        from argus_core.repository_pg import PostgresRepository
        self.assertIsInstance(self.svc.repo, PostgresRepository)
        import psycopg
        conn = self.svc.repo._connect()
        try:
            self.assertIsInstance(conn, psycopg.Connection)
            self.assertTrue(conn.execute("SHOW server_version").fetchone()[0].startswith("16."))
        finally:
            conn.close()


def _build():
    g = globals()
    for c in TEST_CLASSES:
        g[f"Pg{c.__name__}"] = type(f"Pg{c.__name__}", (PgMixin, c), {"__module__": __name__})


_build()
del base  # keep the original classes out of this module's discovery namespace

if __name__ == "__main__":
    unittest.main()
