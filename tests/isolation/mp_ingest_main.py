"""TEST-ONLY entry point of an ingesting OS process (an API-side client calling the real `EvidenceService.ingest`). ARGUS_TEST_INGEST_KILL selects ONE
point at which the process SIGKILLs itself (a real kill, not an exception), or pauses:
  stage         inside staging, after the first block was written (a partial `.part` exists)
  pre_rename    object directory created, the staged file not yet moved into it
  post_rename   file moved into the object directory, nothing registered yet
  post_register the database registration has COMMITTED, nothing else happened
  mid_anchor    custody anchor written, audit anchor not yet
  post_anchor   both anchors written (the ingest is complete except for returning)
  hold_stage    NOT a kill: blocks inside staging until the file ARGUS_TEST_GO exists (a live, in-flight ingest)
argv: case_id source_path. Prints {"evidence_id": ...} on success. Never imported by product code."""
import json
import os
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests"), os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")]
import support  # noqa: E402,F401

from argus_core.config import Config  # noqa: E402
from argus_core.passwords import Argon2idHasher, Argon2Params  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402
from argus_core.session_auth import PasswordSessionAuthenticator  # noqa: E402
import argus_core.store as store_mod  # noqa: E402


def die():
    os.kill(os.getpid(), signal.SIGKILL)


class Source:
    """A file-like source that delivers the data in 512-byte blocks and can kill/pause the process while the service is staging it."""
    def __init__(self, path, point):
        self.f, self.point, self.n = open(path, "rb"), point, 0

    def read(self, size=-1):
        self.n += 1
        if self.point == "stage" and self.n == 2:
            die()
        if self.point == "hold_stage" and self.n == 2:
            go = Path(os.environ["ARGUS_TEST_GO"])
            print("STAGING", flush=True)
            while not go.exists():
                time.sleep(0.05)
        return self.f.read(512)


def main() -> int:
    case_id, src = sys.argv[1], sys.argv[2]
    point = os.environ.get("ARGUS_TEST_INGEST_KILL", "")
    hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
    svc = EvidenceService.from_config(Config.from_env(), lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher), inprocess_analysis=False)
    who = svc.authenticator.login(os.environ["ARGUS_TEST_USER"], os.environ["ARGUS_TEST_PASS"]).principal
    real_rename = os.rename

    def rename(a, b, *x, **k):
        if point == "pre_rename" and str(b).endswith("original"):
            die()
        out = real_rename(a, b, *x, **k)
        if point == "post_rename" and str(b).endswith("original"):
            die()
        return out
    store_mod.os.rename = rename
    if point == "post_register":
        real = svc.repo.register_evidence

        def reg(rec):
            out = real(rec)
            die()
        svc.repo.register_evidence = reg
    if point in ("mid_anchor", "post_anchor"):
        real_a, calls = svc.anchors.append, {"n": 0}

        def anc(chain, seq, h):
            real_a(chain, seq, h)
            calls["n"] += 1
            if calls["n"] == (1 if point == "mid_anchor" else 2):
                die()
        svc.anchors.append = anc
    source = Source(src, point) if point in ("stage", "hold_stage") else src
    rec = svc.ingest(who, case_id, source, original_filename="crash-test.bin")
    print(json.dumps({"evidence_id": rec.id}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
