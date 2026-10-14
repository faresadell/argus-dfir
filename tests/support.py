"""Shared test helpers.

All files produced here are SYNTHETIC TEST DATA. They start with SYNTHETIC_MARK and must never
be presented as real forensic evidence. Nothing here is executed.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "packages" / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))



def _locate_psycopg() -> None:
    """psycopg is optional. When it is not installed (PyPI is policy-blocked in the development sandbox) a checkout of the
    official source at ARGUS_PSYCOPG_PATH (default /home/claude/thirdparty/psycopg/psycopg, pure-Python implementation over the
    system libpq) is added to sys.path. Provenance and pin: docs/spec/POSTGRES.md. Nothing is vendored into this repository."""
    try:
        import psycopg  # noqa: F401
        return
    except ImportError:
        pass
    p = os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")
    if os.path.isdir(os.path.join(p, "psycopg")) and p not in sys.path:
        sys.path.append(p)


_locate_psycopg()

from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

SYNTHETIC_MARK = b"ARGUS-SYNTHETIC-TEST-DATA\n"


def write_synthetic(path: Path, size: int) -> str:
    """Deterministic pseudo-random bytes written in chunks. Returns the file's sha256."""
    h = hashlib.sha256()
    counter = 0
    with open(path, "wb") as f:
        first = True
        written = 0
        while written < size:
            block = hashlib.sha256(str(counter).encode()).digest() * 2048  # 64 KiB
            if first:
                block = SYNTHETIC_MARK + block
                first = False
            block = block[: size - written]
            f.write(block)
            h.update(block)
            written += len(block)
            counter += 1
    return h.hexdigest()


def force_remove(path: Path) -> None:
    for dirpath, dirnames, _ in os.walk(path):
        os.chmod(dirpath, 0o700)
    shutil.rmtree(path, ignore_errors=True)


def tamper_byte(path: Path, offset: int = 0) -> None:
    os.chmod(path.parent, 0o700)
    os.chmod(path, 0o644)
    with open(path, "r+b") as f:
        f.seek(offset)
        b = f.read(1)
        f.seek(offset)
        f.write(bytes([b[0] ^ 0xFF]))


DEV_USERS = [
    {"username": "examiner1", "subject_id": "u-ex1", "roles": ["examiner"]},
    {"username": "examiner2", "subject_id": "u-ex2", "roles": ["examiner"]},
    {"username": "admin1", "subject_id": "u-ad1", "roles": ["admin"]},
    {"username": "norole", "subject_id": "u-nr", "roles": []},
]


def dev_auth() -> DevIdentityAuthenticator:
    """Test-only identity source (asserts identity; see argus_core/devauth.py)."""
    return DevIdentityAuthenticator([dict(u) for u in DEV_USERS])


class FakeClock:
    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"2026-01-01T00:00:{self.n % 60:02d}.{self.n:06d}+00:00"


class ServiceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-test-"))
        self.data = self.tmp / "data"
        self.src = self.tmp / "src"
        self.src.mkdir()
        self.auth = dev_auth()
        self.svc = EvidenceService.open(self.data, self.auth, clock=FakeClock(), chunk_size=64 * 1024)
        self.examiner = self.auth.authenticate({"username": "examiner1"})
        self.examiner2 = self.auth.authenticate({"username": "examiner2"})
        self.admin = self.auth.authenticate({"username": "admin1"})
        self.case = self.svc.create_case(self.examiner, "Synthetic case")
        # Case membership is enforced (Phase 3): examiner2 works on this case only because it is granted here.
        self.svc.grant_case_access(self.examiner, self.case.id, "u-ex2")

    def tearDown(self) -> None:
        force_remove(self.tmp)

    def add_phase3_fixtures(self):
        """Rows for authorization/isolation tests only: a run + observation written straight to the repository (no tool
        is executed; nothing here is presented as an analysis result), a finding by examiner2, a real report."""
        from argus_core.models import AnalysisRun, Observation
        self.rec, self.src_file, _ = self.ingest()
        t = "2026-01-01T00:10:00.000001+00:00"
        self.run = AnalysisRun("run-fixture", self.case.id, self.rec.id, "exiftool", "0", "/x", "1", "completed",
                               self.examiner.actor_id, t, t, self.rec.sha256, self.rec.sha256, [], 0, {}, {}, "", "",
                               None, 1, False)
        self.svc.repo.record_analysis(self.run, [Observation("obs-fixture", "run-fixture", self.case.id, self.rec.id,
                                                             "metadata", "k", '"v"', t)])
        self.finding = self.svc.create_finding(self.examiner2, self.case.id, "fixture finding", "d", "observation",
                                               ["obs-fixture"])
        self.report = self.svc.generate_report(self.examiner, self.case.id)

    def make_source(self, name: str = "synthetic-sample.bin", size: int = 300_000) -> tuple[Path, str]:
        p = self.src / name
        return p, write_synthetic(p, size)

    def ingest(self, name="synthetic-sample.bin", size=300_000, **kw):
        p, digest = self.make_source(name, size)
        return self.svc.ingest(self.examiner, self.case.id, p, **kw), p, digest

    def stored_path(self, rec) -> Path:
        return self.svc.store.path_for(rec.storage_relpath)
