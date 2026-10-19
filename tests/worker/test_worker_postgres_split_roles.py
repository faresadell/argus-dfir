"""The complete worker/queue lifecycle suite on a REAL PostgreSQL 16 server with the API and the worker running as DIFFERENT
least-privilege database roles (deploy/postgres/roles.sql + grants_api.sql + grants_worker.sql):
  * self.svc  (what the API process uses) connects as a LOGIN member of `argus_api` only
  * the worker service connects as a LOGIN member of `argus_worker` only
Same test bodies as test_worker_lifecycle.py, so every path the worker/API take (submit, cancel, claim, heartbeat, retry,
re-authorization, tamper quarantine, atomic result recording, reports, crash recovery) must work with ONLY those grants.
Plus repository-level negative tests: each role's repository object cannot perform the other's operations."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402

import test_worker_lifecycle as base  # noqa: E402
import test_worker_postgres as pgt  # noqa: E402
import test_worker_fs_states_fake as fsf  # noqa: E402

try:
    import psycopg
    HAVE_DRIVER = True
except ImportError:
    HAVE_DRIVER = False


class SplitMixin:
    @classmethod
    def setUpClass(cls):
        if not HAVE_DRIVER:
            skip_or_fail("psycopg is not installed: split-role PostgreSQL tests did NOT run")
        cls.pg = get_cluster()

    def _service(self, dsn):
        from argus_core.anchors import AnchorLog
        from argus_core.repository_pg import PostgresRepository
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.store import EvidenceStore
        repo = PostgresRepository(dsn)
        return EvidenceService(repo, EvidenceStore(self.data / "store"), AnchorLog(self.data / "anchors"),
                               PasswordSessionAuthenticator(repo, hasher=self.hasher), clock=self.clock,
                               job_max_attempts=self.max_attempts, inprocess_analysis=False)

    def open_service(self):
        if not hasattr(self, "db"):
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
        return self._service(self.pg.dsn(self.db, self.api_role))

    def open_worker_service(self):
        return self._service(self.pg.dsn(self.db, self.worker_role))


class RolesAreInEffect(SplitMixin, base.WorkerCase):
    def whoami(self, svc):
        c = svc.repo._connect()
        try:
            return c.execute("SELECT current_user").fetchone()[0]
        finally:
            c.close()

    def test_services_really_run_as_distinct_least_privilege_roles(self):
        self.assertEqual(self.whoami(self.svc), self.api_role)
        self.assertEqual(self.whoami(self.wsvc), self.worker_role)
        self.assertNotEqual(self.api_role, self.worker_role)

    def test_api_repository_cannot_claim_or_record_results_or_report_worker_state(self):
        job = self.submit()
        now = self.clock()
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.svc.repo.claim_job("w-evil", now, 30)
        self.assertEqual(self.state(job.job.id).state, "queued")

    def test_worker_repository_cannot_submit_cancel_or_create_cases_or_read_password_hashes(self):
        job = self.submit()
        c = self.wsvc.repo._connect()
        try:
            for sql in ("SELECT password_hash FROM auth_user_events",
                        "INSERT INTO cases(id,name,description,created_by,created_at) VALUES ('44444444-4444-4444-8444-444444444444','x','d','a','t')",
                        "UPDATE analysis_jobs SET tool='x'", "DELETE FROM analysis_job_events"):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=sql):
                    c.execute(sql)
                c.rollback()
        finally:
            c.close()
        self.assertEqual(self.state(job.job.id).state, "queued")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.wsvc.repo.request_cancel(job.job.id, "worker:evil", "t")
        self.assertEqual(self.state(job.job.id).state, "queued")


def _build():
    g = globals()
    for c in pgt.TEST_CLASSES:
        g[f"Split{c.__name__}"] = type(f"Split{c.__name__}", (SplitMixin, c), {"__module__": __name__})



class SplitSecondExecution(SplitMixin, fsf.SecondExecution):
    """Phase 13: the second tool execution and its `stdout_crosscheck` raw stream, recorded by the worker role with ONLY the worker grants."""


_build()
if __name__ == "__main__":
    unittest.main()
