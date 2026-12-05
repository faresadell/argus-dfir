"""Builds (once per test process) a real runc backend over a real rootfs, or reports exactly why it cannot.
Tests that need it SKIP LOUDLY with that reason: a skipped isolation test means the boundary was NOT verified."""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Optional

import support  # noqa: F401
from support_files import exiftool_path, fls_path, mmls_path  # noqa: E402

from argus_core.sandbox.rootfs import build_exiftool_rootfs, write_manifest
from argus_core.sandbox.runc import RuncBackend

_cache: dict = {}


def runc_backend(user_namespace: bool = False, seccomp_mode: str = "denylist") -> tuple[Optional[RuncBackend], str]:
    """(backend, "") when the container self-test passes on this host, else (None, reason)."""
    key = ("u" if user_namespace else "r", seccomp_mode)
    if key in _cache:
        return _cache[key]
    reason = ""
    backend = None
    if os.geteuid() != 0:
        reason = "not running as root (rootful runc is the only configuration this build supports)"
    elif not shutil.which("runc"):
        reason = "runc is not installed"
    else:
        et = exiftool_path()
        if et is None:
            reason = "ExifTool is not available (needed to build the rootfs)"
        else:
            tmp = Path(tempfile.mkdtemp(prefix="argus-test-sbx-"))
            atexit.register(shutil.rmtree, tmp, True)
            tmp.chmod(0o755)  # a user-namespaced container's mapped root must be able to traverse to the rootfs
            base = tmp / "rootfs-base"
            base.mkdir()
            write_manifest(base, build_exiftool_rootfs(base / "rootfs", et, {k: v for k, v in (("qpdf", shutil.which("qpdf")), ("fls", fls_path()), ("mmls", mmls_path())) if v} or None))
            b = RuncBackend(base_dir=str(base), state_dir=str(tmp / "state"), user_namespace=user_namespace, seccomp_mode=seccomp_mode)
            st = b.status()
            if st.ok:
                backend = b
            else:
                reason = "runc container self-test failed: " + "; ".join(st.reasons)
    _cache[key] = (backend, reason)
    return _cache[key]


def require_runc(user_namespace: bool = False, seccomp_mode: str = "denylist") -> RuncBackend:
    b, reason = runc_backend(user_namespace, seccomp_mode)
    if b is None:
        raise unittest.SkipTest(f"CONTAINER BOUNDARY NOT VERIFIED (not run): {reason}")
    return b
