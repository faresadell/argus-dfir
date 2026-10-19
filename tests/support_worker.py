"""Shared fixtures for worker tests: a real service (SQLite, real session authentication, cheap Argon2), real users,
a controllable clock, and a TEST-DOUBLE sandbox backend used ONLY for queue/lifecycle logic tests. Anything that claims
an isolation property uses the real runc backend instead (tests/isolation)."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "packages" / "core", ROOT / "services" / "worker", ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import support_files  # noqa: E402
from support import force_remove  # noqa: E402

from argus_core.analysis.runner import Limits, RunResult  # noqa: E402
from argus_core.sandbox.backend import BackendStatus, SandboxRun, SandboxStartError  # noqa: E402

PW = "correct horse battery staple"


def upw(name: str) -> str:
    return f"{PW} {name[::-1]}"


class Clock:
    """Controllable UTC clock in the repository's timestamp format."""
    def __init__(self) -> None:
        self.t = datetime.now(timezone.utc)
        self.lock = threading.Lock()

    def __call__(self) -> str:
        with self.lock:
            return self.t.isoformat(timespec="microseconds")

    def advance(self, seconds: float) -> None:
        with self.lock:
            self.t += timedelta(seconds=seconds)


def exif_json(**extra) -> bytes:
    row = {"SourceFile": "/input/input.jpg", "ExifTool:ExifToolVersion": 13.59, "File:FileType": "JPEG", **extra}
    return json.dumps([row]).encode()


class FakeBackend:
    """TEST DOUBLE (not a sandbox, `is_sandbox` False): returns scripted results so queue/worker logic can be exercised
    deterministically. `on_run(input_dir, cancel)` runs inside run() and may return a RunResult override or raise."""
    name = "fake"
    is_sandbox = False
    uses_container_paths = True

    def __init__(self) -> None:
        self.ok = True
        self.calls = []
        self.stdout = exif_json(**{"IFD0:Make": "ARGUS-FAKE"})
        self.stderr = b""
        self.exit_code = 0
        self.timed_out = False
        self.output_limit = False
        self.signal = None
        self.on_run = None
        self.start_error = None

    def status(self, *, refresh: bool = False) -> BackendStatus:
        if not self.ok:
            return BackendStatus(False, self.name, ("fake backend switched off by the test",))
        return BackendStatus(True, self.name, (), {"fake": True}, "f" * 64, "fake-1", False)

    def argv_for(self, adapter, tool_info, input_dir, input_name):
        return adapter.container_argv(f"/input/{input_name}")

    def run(self, *, run_id, argv, input_dir, limits: Limits, cancel=None) -> SandboxRun:
        if argv[-1] == "--version" and argv[0].endswith("qpdf"):
            return SandboxRun(RunResult(argv, 0, None, b"qpdf version 11.9.0\n", b"", False, False, 0.0, True), {})
        if argv[-1] == "-V" and argv[0].endswith("fls"):
            return SandboxRun(RunResult(argv, 0, None, b"The Sleuth Kit ver 4.14.0\n", b"", False, False, 0.0, True), {})
        if argv[-1] == "-V" and argv[0].endswith("mmls"):
            return SandboxRun(RunResult(argv, 0, None, b"The Sleuth Kit ver 4.14.0\n", b"", False, False, 0.0, True), {})
        if argv[-1] == "-ver":
            return SandboxRun(RunResult(argv, 0, None, b"13.59\n", b"", False, False, 0.0, True), {})
        self.calls.append((run_id, input_dir))
        self.last_argv = list(argv)          # Phase 13: a job may execute the tool twice (second, independent rendering); scripted runs can look at argv
        if self.start_error:
            raise SandboxStartError(self.start_error)
        if self.on_run:
            override = self.on_run(input_dir, cancel)
            if override is not None:
                return override
        sig = self.signal
        res = RunResult(argv, None if sig else self.exit_code, sig, self.stdout, self.stderr, self.timed_out,
                        self.output_limit, 0.01, True)
        return SandboxRun(res, {"backend": self.name, "rootfs_sha256": "f" * 64, "network": "none (fake)"})


class WorkerCase(unittest.TestCase):
    """alice and bob are examiners, root.admin an admin. alice owns the case and has ingested one real JPEG."""
    max_attempts = 3
    registry = None   # tests may inject an AdapterRegistry (e.g. with scripted test tools)

    def setUp(self):
        support_files.require_exiftool()   # the parser and fixtures use real ExifTool-shaped data / real files
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-worker-test-"))
        self.addCleanup(force_remove, self.tmp)
        self.clock = Clock()
        self.hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        self.data = self.tmp / "data"
        self.svc = self.open_service()
        self.wsvc = self.open_worker_service()
        self.svc.authenticator.bootstrap_admin("root.admin", PW)
        self.admin = self.svc.authenticator.login("root.admin", PW).principal
        for n in ("alice", "bob"):
            self.svc.create_user(self.admin, n, upw(n), "examiner")
        self.alice = self.svc.authenticator.login("alice", upw("alice")).principal
        self.bob = self.svc.authenticator.login("bob", upw("bob")).principal
        self.case = self.svc.create_case(self.alice, "Worker case")
        self.photo = support_files.make_jpeg(self.tmp / "p.jpg", make="ARGUS-REAL")
        self.rec = self.svc.ingest(self.alice, self.case.id, self.photo)
        self.backend = FakeBackend()

    def open_service(self):  # SQLite; PostgreSQL variants override this (tests/worker/test_worker_postgres.py)
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        return EvidenceService.open(self.data, lambda repo: PasswordSessionAuthenticator(repo, hasher=self.hasher),
                                    clock=self.clock, job_max_attempts=self.max_attempts, inprocess_analysis=False,
                                    registry=self.registry)

    def open_worker_service(self):
        """The service the WORKER uses. Same object as the API's by default; split-role PostgreSQL tests return a separate one."""
        return self.svc

    def settings(self, wid="w1", **kw):
        from argus_worker.settings import WorkerSettings
        base = dict(worker_id=wid, backend="runc", rootfs_dir=None, runc=None, state_dir=self.tmp / "state",
                    work_dir=self.tmp / "work", raw_dir=self.tmp / "raw", lease_s=30, poll_s=0.2, status_s=5,
                    backoff_s=10, cpus=1.0, heartbeat_override=0.1)
        base.update(kw)
        return WorkerSettings(**base)

    def worker(self, backend=None, svc=None, **kw):
        from argus_worker.worker import Worker
        w = Worker(svc or self.wsvc, backend or self.backend, self.settings(**kw))
        w.report_status(force=True)
        return w

    def submit(self, who=None, rec=None, tool="exiftool"):
        return self.svc.submit_analysis(who or self.alice, (rec or self.rec).id, tool)

    def state(self, job_id):
        return self.svc.repo.get_job(job_id)

    def audit_actions(self):
        return [e.payload["action"] for e in self.svc.repo.audit_chain()]

    def new_evidence(self, name="q.jpg", **kw):
        p = support_files.make_jpeg(self.tmp / name, **kw)
        return self.svc.ingest(self.alice, self.case.id, p)
