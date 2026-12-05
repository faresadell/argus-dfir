"""TEST-ONLY entry point of a reconciler OS process: exactly `python -m argus_worker reconcile ...` (same configuration, same Reconciler, same
RuncBackend) EXCEPT that the reconciler's test hooks can make it SIGKILL itself at one named point inside a sweep.
ARGUS_TEST_RECONCILE_FAULT = after_validate | after_kill | before_remove   (the arguments after the script are the CLI's: --once / --loop)
Not imported by product code; it lives under tests/ and is never installed."""
import logging
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "worker"),
                os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")]

import argparse  # noqa: E402

from argus_core.config import Config  # noqa: E402
from argus_worker.cli import reconcile_main  # noqa: E402
from argus_worker.settings import WorkerSettings  # noqa: E402


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()
    core = Config.from_env()
    ws = WorkerSettings.from_env(core.data_dir, core.env)
    point = os.environ.get("ARGUS_TEST_RECONCILE_FAULT")
    hooks = {point: (lambda *_: os.kill(os.getpid(), signal.SIGKILL))} if point else None
    return reconcile_main(core, ws, a, hooks=hooks)


if __name__ == "__main__":
    sys.exit(main())
