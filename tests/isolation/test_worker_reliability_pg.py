"""Phase 15: the real-runc reliability tests (test_worker_reliability.py, same tests) on PostgreSQL 16 with SPLIT ROLES: the API service connects as
`argus_api`, the worker as `argus_worker`, each with only its own grants. Real worker, real runc, real Sleuth Kit; denylist seccomp mode (the
allowlist mode is covered on SQLite in test_worker_reliability.py: the seccomp mode does not touch the database layer). Skips loudly without PG16/psycopg."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_worker_reliability as rel  # noqa: E402
import test_worker_postgres_split_roles as split  # noqa: E402


class ReliabilityPgSplitRoles(split.SplitMixin, rel.Reliability):
    pass


if __name__ == "__main__":
    unittest.main()
