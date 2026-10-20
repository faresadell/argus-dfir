"""The real-HTTP workflow and no-execution suites, with the API server on PostgreSQL as the `argus_api` role and the worker
thread on a separate connection as the `argus_worker` role (real PostgreSQL 16, real psycopg, real least-privilege grants).
Skipped loudly when psycopg / a server / the HTTP stack is missing."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402

import test_api_workflow as wf  # noqa: E402
import test_api_graph as gr  # noqa: E402
import test_api_graph_freshness as gf  # noqa: E402
import test_api_sleuthkit as sk  # noqa: E402
import test_api_mmls as mm  # noqa: E402
import test_api_partition as pa  # noqa: E402
import test_api_timeline as tl  # noqa: E402

try:
    import psycopg  # noqa: F401
    HAVE_DRIVER = True
except ImportError:
    HAVE_DRIVER = False


class SplitPgMixin:
    @classmethod
    def _svc(cls, role):
        from argus_core.anchors import AnchorLog
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.repository_pg import PostgresRepository
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.store import EvidenceStore
        repo = PostgresRepository(cls.pg.dsn(cls.db, role))
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        (cls.tmp / "data").mkdir(parents=True, exist_ok=True)
        return EvidenceService(repo, EvidenceStore(cls.tmp / "data" / "store"), AnchorLog(cls.tmp / "data" / "anchors"),
                               PasswordSessionAuthenticator(repo, hasher=hasher), inprocess_analysis=False)

    @classmethod
    def make_api_service(cls):
        if not HAVE_DRIVER:
            skip_or_fail("psycopg is not installed: split-role PostgreSQL API tests did NOT run")
        cls.pg = get_cluster()
        cls.db = cls.pg.create_db()
        r = cls.pg.migrate(cls.db)
        assert r.returncode == 0, r.stderr
        cls.pg.apply_roles_and_grants(cls.db)
        cls.api_role = cls.pg.login_role(cls.db, "argus_api")
        cls.worker_role = cls.pg.login_role(cls.db, "argus_worker")
        return cls._svc(cls.api_role)

    @classmethod
    def make_worker_service(cls):
        return cls._svc(cls.worker_role)

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            cls.pg.drop_login_role(cls.db, cls.worker_role)
            cls.pg.drop_login_role(cls.db, cls.api_role)
            cls.pg.drop_db(cls.db)


class SplitPgWorkflow(SplitPgMixin, wf.Workflow):
    def test_api_and_worker_are_different_database_roles(self):
        def who(svc):
            c = svc.repo._connect()
            try:
                return c.execute("SELECT current_user").fetchone()[0]
            finally:
                c.close()
        self.assertEqual(who(self.svc), self.api_role)
        self.assertEqual(who(self.wsvc), self.worker_role)


class SplitPgGraph(SplitPgMixin, gr.GraphApi):
    """Graph request -> worker -> reads over real HTTP with API and worker as different least-privilege database roles."""


class SplitPgGraphFreshness(SplitPgMixin, gf.GraphFreshnessApi):
    """Freshness (current/stale/superseded/source_unavailable) over real HTTP with split roles on PostgreSQL 16."""


class SplitPgSleuthKit(SplitPgMixin, sk.SleuthKitApi):
    """Real Sleuth Kit images -> worker -> graph -> API over real HTTP with split API/worker roles on PostgreSQL 16."""


class SplitPgMmls(SplitPgMixin, mm.MmlsApi):
    """Real MBR disk images -> mmls in the worker -> graph -> API over real HTTP with split API/worker roles on PostgreSQL 16."""


class SplitPgPartition(SplitPgMixin, pa.PartitionApi):
    """Partition-aware analysis (mmls -> graph -> partition job -> fls on a bounded view -> graph) over real HTTP, split API/worker roles, PostgreSQL 16."""


class SplitPgFsStates(SplitPgMixin, sk.FsStatesApi):
    """Phase 13 (states, cross-check raw stream, filesystem_entry artifacts) over real HTTP, split API/worker roles, PostgreSQL 16."""


class SplitPgTimeline(SplitPgMixin, tl.TimelineApi):
    """Phase 14 (timeline v2, fs_entry_identity / partition_membership, bounded paging, provenance, freshness) over real HTTP with REAL tools, split API/worker roles, PostgreSQL 16."""


del wf, gr, gf, sk, mm, pa, tl
if __name__ == "__main__":
    unittest.main()
