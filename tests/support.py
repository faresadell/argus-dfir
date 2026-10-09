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
        self.svc = EvidenceService.open(self.data, clock=FakeClock(), chunk_size=64 * 1024)
        self.case = self.svc.create_case("Synthetic case", "tester")

    def tearDown(self) -> None:
        force_remove(self.tmp)

    def make_source(self, name: str = "synthetic-sample.bin", size: int = 300_000) -> tuple[Path, str]:
        p = self.src / name
        return p, write_synthetic(p, size)

    def ingest(self, name="synthetic-sample.bin", size=300_000, **kw):
        p, digest = self.make_source(name, size)
        return self.svc.ingest(self.case.id, p, "examiner1", **kw), p, digest

    def stored_path(self, rec) -> Path:
        return self.svc.store.path_for(rec.storage_relpath)
