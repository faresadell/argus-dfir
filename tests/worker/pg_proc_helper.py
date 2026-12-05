"""Child-process helper for test_postgres_queue.py (a separate OS process = a separate database session).
  claim-loop <dsn> <worker>    : claim jobs until none are left, finishing each with fail_job(reason=test_done); prints job ids
  claim-then-die <dsn> <worker> <now> <lease> : claim one job at time <now>, print its id, then SIGKILL itself
  hold-lock <dsn>              : BEGIN, take the queue advisory lock, print LOCKED, sleep (killed by the parent)
"""
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
import support  # noqa: F401,E402  (locates psycopg)

from argus_core.repository_pg import PostgresRepository  # noqa: E402


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def main() -> None:
    cmd, dsn = sys.argv[1], sys.argv[2]
    if cmd == "hold-lock":
        import psycopg
        c = psycopg.connect(dsn, autocommit=True)
        c.execute("BEGIN")
        c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("argus:jobs",))
        print("LOCKED", flush=True)
        time.sleep(120)
        return
    repo = PostgresRepository(dsn)
    worker = sys.argv[3]
    if cmd == "claim-loop":
        while True:
            v, _ = repo.claim_job(worker, now(), 60)
            if v is None:
                return
            print(v.job.id, flush=True)
            repo.fail_job(v.job.id, worker, now(), "test_done", {"by": worker})
    elif cmd == "claim-then-die":
        v, _ = repo.claim_job(worker, sys.argv[4], int(sys.argv[5]))
        print(v.job.id if v else "NONE", flush=True)
        os.kill(os.getpid(), signal.SIGKILL)


main()
