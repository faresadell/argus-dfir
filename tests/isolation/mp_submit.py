"""TEST-ONLY: one API-side client OS process. Logs in with a real session, waits for the go-file (so several clients submit at the same moment),
then submits one analysis through the real service and prints the job id as JSON. Used to prove deduplication across PROCESS boundaries."""
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
import support  # noqa: E402,F401

from argus_core.config import Config  # noqa: E402
from argus_core.errors import ArgusError  # noqa: E402
from argus_core.passwords import Argon2idHasher, Argon2Params  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402
from argus_core.session_auth import PasswordSessionAuthenticator  # noqa: E402


def main() -> int:
    ev, tool, go = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    part = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "-" else None
    hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
    svc = EvidenceService.from_config(Config.from_env(), lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher),
                                      inprocess_analysis=False, job_max_attempts=int(os.environ.get("ARGUS_TEST_MAX_ATTEMPTS", "3")))
    who = svc.authenticator.login(os.environ["ARGUS_TEST_USER"], os.environ["ARGUS_TEST_PASS"]).principal
    print("READY", flush=True)
    while not go.exists():
        time.sleep(0.01)
    try:
        v = svc.submit_analysis(who, ev, tool, part) if part else svc.submit_analysis(who, ev, tool)
        print(json.dumps({"job_id": v.job.id, "state": v.state}), flush=True)
    except ArgusError as e:
        print(json.dumps({"error": type(e).__name__, "message": str(e)}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
