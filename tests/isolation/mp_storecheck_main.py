"""TEST-ONLY entry point of the store reconciler OS process: exactly `python -m argus_core.storecheck ...` EXCEPT that ARGUS_TEST_STORECHECK_KILL can make it
SIGKILL itself at one point of a repair: after_audit_started (the 'started' audit entry is written, the action not yet done) or after_quarantine_rename
(the orphan object was moved into the quarantine, its ownership record not yet removed). Never imported by product code."""
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")]

import argus_core.store as store_mod  # noqa: E402
from argus_core import storecheck  # noqa: E402

point = os.environ.get("ARGUS_TEST_STORECHECK_KILL")


def die():
    os.kill(os.getpid(), signal.SIGKILL)


if point == "after_audit_started":
    real = storecheck.StoreChecker._audit

    def audit(self, action, object_id, details):
        real(self, action, object_id, details)
        if action.endswith("_started"):
            die()
    storecheck.StoreChecker._audit = audit
elif point == "after_quarantine_rename":
    real_rename = os.rename

    def rename(a, b, *x, **k):
        out = real_rename(a, b, *x, **k)
        if "quarantine" in str(b):
            die()
        return out
    store_mod.os.rename = rename

if __name__ == "__main__":
    sys.exit(storecheck.main(sys.argv[1:]))
