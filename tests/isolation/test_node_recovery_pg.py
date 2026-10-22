"""Phase 17: the node-recovery scenarios of test_node_recovery.py on PostgreSQL 16 with SPLIT ROLES (workers and reconcilers connect as
`argus_worker`; the test's service as `argus_api`). Denylist seccomp mode. Skips LOUDLY without PostgreSQL 16 / psycopg. The database outage is a real
one: the worker role's LOGIN is withdrawn and its sessions terminated (see test_multiprocess_reliability_pg.py)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_mp as m  # noqa: E402
import test_multiprocess_reliability as mp  # noqa: E402
import test_multiprocess_reliability_pg as pgmod  # noqa: E402
import test_node_recovery as nr  # noqa: E402


class PgNodeRecovery(pgmod.PgSplit, nr.NodeScenarios, mp.Helpers, m.MpCase):
    seccomp_mode = "denylist"


if __name__ == "__main__":
    unittest.main()
