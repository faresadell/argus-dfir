"""Phase 18: the real-process store crash tests of test_store_crash.py on PostgreSQL 16 with SPLIT ROLES: the ingesting processes connect as `argus_api`,
the reconciler (`python -m argus_core.storecheck`) as `argus_worker` (proving the existing grants suffice: SELECT on evidence and chains, INSERT on the
audit chain). Skips LOUDLY without PostgreSQL 16 / psycopg. The 'database unavailable' case is a REAL outage: the worker role's LOGIN is withdrawn and its
sessions are terminated while the reconciler runs."""
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_multiprocess_reliability_pg as pgmod  # noqa: E402
import test_store_crash as sc  # noqa: E402


class PgStoreMixin(pgmod.PgSplit):
    def unavailable_run(self, *args):
        out = {}

        def run():
            time.sleep(3)                                    # the outage is already in effect
            out["cp"] = self.storecheck(*args)
        t = threading.Thread(target=run)
        t.start()
        self.disturb_database(14)
        t.join(120)
        return out["cp"]


class PgBoundaries(PgStoreMixin, sc.Boundaries, sc.StoreProcCase):
    pass


class PgRepairProcess(PgStoreMixin, sc.RepairProcess, sc.StoreProcCase):
    pass


if __name__ == "__main__":
    unittest.main()
