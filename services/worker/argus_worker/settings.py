"""Worker settings from ARGUS_WORKER_* environment variables (fail closed). No secrets here; the database URL comes
from the core configuration (ARGUS_DATABASE_URL[_FILE]).

  ARGUS_WORKER_ID                  default <hostname>-<pid>. Shown in audit entries and provenance.
  ARGUS_WORKER_BACKEND             runc (default) | unsafe-local
  ARGUS_WORKER_ALLOW_UNSAFE=1      required for unsafe-local; refused unless ARGUS_ENV=development. unsafe-local is NOT a sandbox.
  ARGUS_WORKER_ROOTFS_DIR          directory holding MANIFEST.json and rootfs/ (built by `python -m argus_worker build-rootfs`)
  ARGUS_WORKER_USERNS              0|1 (default 0): run containers in a user namespace (host ids 100000..165535). Needs a rootfs path every
                                   host user can traverse; the container self-test fails (worker refuses to start) if it does not work
  ARGUS_WORKER_SECCOMP             denylist (default) | allowlist (opt-in, argus-allowlist-1: ExifTool-traced syscall list; see seccomp.py caveats)
  ARGUS_WORKER_RAW_QUOTA_MB        0..10000000 (default 10240; 0 = unlimited): total size of the raw-output store; a write beyond it fails the
                                   attempt as an infrastructure failure (retried, then final) and leaves nothing behind
  ARGUS_WORKER_SWEEP_MIN_AGE_SECONDS  60..604800 (default 3600): orphan raw outputs / stale job workspaces younger than this are never swept
  ARGUS_WORKER_RUNC                path of the runc binary (default: runc on PATH)
  ARGUS_WORKER_STATE_DIR           runc state and per-job bundles (default <data>/worker/state; created 0700)
  ARGUS_WORKER_WORK_DIR            private per-job workspaces (default <data>/worker/work; created 0700)
  ARGUS_WORKER_RAW_DIR             untrusted raw tool output store (default <data>/raw-output)
  ARGUS_WORKER_LEASE_SECONDS       15..3600 (default 60); heartbeat every lease/3
  ARGUS_WORKER_QUARANTINE_DAYS     1..365 (default 14): retention of raw output left by a dead attempt (Phase 17)
  ARGUS_RECONCILE_INTERVAL_SECONDS 0.5..3600 (default 10): period of `argus_worker reconcile --loop` (Phase 17)
  ARGUS_WORKER_POLL_SECONDS        0.2..60 (default 2)
  ARGUS_WORKER_STATUS_SECONDS      5..600 (default 30): how often tool/backend status is reported to the database
  ARGUS_WORKER_BACKOFF_SECONDS     1..3600 (default 15): base of the exponential retry delay
  ARGUS_WORKER_CPUS                0.1..64 (default 1.0): CPU quota of a job container
"""
from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from argus_core.errors import ConfigError

BACKENDS = ("runc", "unsafe-local")


@dataclass(frozen=True)
class WorkerSettings:
    worker_id: str
    backend: str
    rootfs_dir: Optional[str]
    runc: Optional[str]
    state_dir: Path
    work_dir: Path
    raw_dir: Path
    lease_s: int = 60
    poll_s: float = 2.0
    status_s: int = 30
    backoff_s: int = 15
    cpus: float = 1.0
    heartbeat_override: Optional[float] = None   # tests only; production heartbeats every lease/3
    raw_quota_bytes: Optional[int] = None
    sweep_min_age_s: float = 3600
    sweep_interval_s: float = 600
    quarantine_days: int = 14                    # Phase 17: retention of raw output left by a dead attempt (never deleted earlier)
    reconcile_interval_s: float = 10.0           # Phase 17: stand-alone reconciler loop period
    seccomp_mode: str = "denylist"
    user_namespace: bool = False                 # optional runc user namespace; the backend self-test fails closed if it cannot work

    @property
    def heartbeat_s(self) -> float:
        return self.heartbeat_override or self.lease_s / 3

    @classmethod
    def from_env(cls, data_dir: Path, env: str, e: Optional[Mapping[str, str]] = None) -> "WorkerSettings":
        e = os.environ if e is None else e

        def num(name, default, lo, hi, conv=int):
            raw = e.get(name)
            try:
                v = default if raw in (None, "") else conv(raw)
            except ValueError as ex:
                raise ConfigError(f"{name} must be a number") from ex
            if not lo <= v <= hi:
                raise ConfigError(f"{name} must be between {lo} and {hi}")
            return v

        backend = e.get("ARGUS_WORKER_BACKEND", "runc") or "runc"
        if backend not in BACKENDS:
            raise ConfigError(f"ARGUS_WORKER_BACKEND must be one of {BACKENDS}")
        if backend == "unsafe-local":
            if env != "development":
                raise ConfigError(f"ARGUS_WORKER_BACKEND=unsafe-local is refused when ARGUS_ENV={env} "
                                  "(it is not a sandbox)")
            if e.get("ARGUS_WORKER_ALLOW_UNSAFE") != "1":
                raise ConfigError("ARGUS_WORKER_BACKEND=unsafe-local needs ARGUS_WORKER_ALLOW_UNSAFE=1 "
                                  "(it is NOT a sandbox: development only)")
        rootfs = e.get("ARGUS_WORKER_ROOTFS_DIR") or None
        if backend == "runc" and not rootfs:
            raise ConfigError("ARGUS_WORKER_BACKEND=runc needs ARGUS_WORKER_ROOTFS_DIR "
                              "(build it with: python -m argus_worker build-rootfs)")
        wid = (e.get("ARGUS_WORKER_ID") or f"{socket.gethostname()}-{os.getpid()}").strip()
        if not wid or len(wid) > 100 or any(ord(c) < 32 or ord(c) == 127 for c in wid):
            raise ConfigError("ARGUS_WORKER_ID must be 1..100 printable characters")
        userns = e.get("ARGUS_WORKER_USERNS", "0") or "0"
        if userns not in ("0", "1"):
            raise ConfigError("ARGUS_WORKER_USERNS must be 0 or 1")
        if userns == "1" and backend != "runc":
            raise ConfigError("ARGUS_WORKER_USERNS=1 needs ARGUS_WORKER_BACKEND=runc")
        seccomp = e.get("ARGUS_WORKER_SECCOMP", "denylist") or "denylist"
        if seccomp not in ("denylist", "allowlist"):
            raise ConfigError("ARGUS_WORKER_SECCOMP must be denylist or allowlist")
        if seccomp == "allowlist" and backend != "runc":
            raise ConfigError("ARGUS_WORKER_SECCOMP=allowlist needs ARGUS_WORKER_BACKEND=runc")
        base = Path(data_dir)
        return cls(wid, backend, rootfs, e.get("ARGUS_WORKER_RUNC") or None,
                   Path(e.get("ARGUS_WORKER_STATE_DIR") or base / "worker" / "state"),
                   Path(e.get("ARGUS_WORKER_WORK_DIR") or base / "worker" / "work"),
                   Path(e.get("ARGUS_WORKER_RAW_DIR") or base / "raw-output"),
                   num("ARGUS_WORKER_LEASE_SECONDS", 60, 15, 3600),
                   num("ARGUS_WORKER_POLL_SECONDS", 2.0, 0.2, 60, float),
                   num("ARGUS_WORKER_STATUS_SECONDS", 30, 5, 600),
                   num("ARGUS_WORKER_BACKOFF_SECONDS", 15, 1, 3600),
                   num("ARGUS_WORKER_CPUS", 1.0, 0.1, 64, float),
                   user_namespace=userns == "1", seccomp_mode=seccomp,
                   raw_quota_bytes=(num("ARGUS_WORKER_RAW_QUOTA_MB", 10240, 0, 10_000_000) * 1024 * 1024) or None,
                   sweep_min_age_s=num("ARGUS_WORKER_SWEEP_MIN_AGE_SECONDS", 3600, 60, 604800),
                   quarantine_days=num("ARGUS_WORKER_QUARANTINE_DAYS", 14, 1, 365),
                   reconcile_interval_s=num("ARGUS_RECONCILE_INTERVAL_SECONDS", 10.0, 0.5, 3600, float))
