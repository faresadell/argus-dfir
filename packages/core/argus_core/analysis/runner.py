"""Controlled execution of external forensic tools.

What this provides (all verified by tests/unit/test_analysis_framework.py on this build):
  * no shell, absolute executable path, argv list only
  * a minimal fixed environment, empty stdin, a private working directory
  * RLIMIT_CPU / RLIMIT_AS / RLIMIT_FSIZE (which also caps stdout/stderr and any file the tool writes) / no core dumps
  * wall-clock timeout with SIGKILL of the whole process group
  * no network: the tool runs in a fresh network namespace (`unshare --net`); fail-closed if that is unavailable

What this is NOT: a full sandbox. There is no seccomp filter, no chroot/mount namespace, no separate user, no
RLIMIT_NPROC. A tool exploited by a hostile file still runs as the service user and can read what that user can
read. Production must add a container/VM/user boundary (see docs/spec/ANALYSIS.md). The evidence is never handed
to the tool: callers pass a private COPY.
"""
from __future__ import annotations

import os
import resource
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Optional, Sequence

from ..errors import ToolUnavailableError, ValidationError

GiB = 1024**3
MiB = 1024**2


@dataclass(frozen=True)
class Limits:
    timeout_s: float = 60.0
    cpu_s: int = 60
    memory_bytes: int = 2 * GiB
    max_output_bytes: int = 16 * MiB   # also RLIMIT_FSIZE
    pids: int = 64                     # container backend only (cgroup pids + RLIMIT_NPROC)
    work_bytes: int = 256 * MiB        # container backend only: size cap of the writable /work and /tmp tmpfs mounts

    def as_dict(self) -> dict:
        return {"timeout_s": self.timeout_s, "cpu_s": self.cpu_s, "memory_bytes": self.memory_bytes,
                "max_output_bytes": self.max_output_bytes, "pids": self.pids, "work_bytes": self.work_bytes}


@dataclass(frozen=True)
class RunResult:
    argv: list
    exit_code: Optional[int]
    signal: Optional[int]
    stdout: bytes
    stderr: bytes
    timed_out: bool
    output_limit: bool
    duration_s: float
    network_isolated: bool


_netns_ok: Optional[bool] = None


def network_isolation_available() -> bool:
    global _netns_ok
    if _netns_ok is None:
        exe = shutil.which("unshare")
        if not exe:
            _netns_ok = False
        else:
            try:
                r = subprocess.run([exe, "--net", "--", "/bin/true"], capture_output=True, timeout=10)
                _netns_ok = r.returncode == 0
            except (OSError, subprocess.SubprocessError):
                _netns_ok = False
    return _netns_ok


ENV_BIN = "/usr/bin/env"


def in_network_namespace(unshare: str, env: dict, argv: Sequence[str]) -> list:
    """`unshare --net` then the tool, with the environment set again INSIDE the namespace by /usr/bin/env -i.

    Where `unshare` works through a file capability (`setcap cap_sys_admin+ep`, a non-root host), the kernel runs it in secure-execution
    mode and glibc strips the "unsafe" variables (TMPDIR, LOCPATH, TZDIR, ...) before it execs the tool: the tool then ran without its private
    TMPDIR and fell back to the shared /tmp. env(1) carries no capability, so what it sets reaches the tool unchanged; `-i` keeps it exactly
    the given environment. An executable whose path contains '=' is refused, since env(1) would read it as an assignment."""
    argv = [str(a) for a in argv]
    if not argv or "=" in argv[0]:
        raise ValidationError("the executable path must not contain '=' (it would be read as an environment assignment)")
    if not os.access(ENV_BIN, os.X_OK):
        raise ToolUnavailableError(f"{ENV_BIN} is missing: the tool's environment cannot be set inside the network namespace")
    return [unshare, "--net", "--", ENV_BIN, "-i", *[f"{k}={v}" for k, v in sorted(env.items())], *argv]


def _limiter(limits: Limits):
    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_s, limits.cpu_s))
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.max_output_bytes, limits.max_output_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


def run_isolated(argv: Sequence[str], *, cwd: str, limits: Limits = Limits(),
                 require_network_isolation: bool = True) -> RunResult:
    argv = [str(a) for a in argv]
    if not argv or not os.path.isabs(argv[0]):
        raise ValidationError("the executable must be an absolute path (no PATH lookup, no shell)")
    if any("\x00" in a for a in argv):
        raise ValidationError("NUL byte in argument")
    isolated = network_isolation_available()
    if require_network_isolation and not isolated:
        raise ToolUnavailableError("network isolation (unshare --net) is not available here; refusing to run a "
                                   "forensic tool without it")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": cwd, "TMPDIR": cwd}
    full = in_network_namespace(shutil.which("unshare") or "unshare", env, argv) if isolated else argv
    started = time.monotonic()
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(full, stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=cwd, env=env,
                             preexec_fn=_limiter(limits), start_new_session=True, close_fds=True, shell=False)
        timed_out = False
        try:
            p.wait(timeout=limits.timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)  # the tool and anything it spawned
            except (ProcessLookupError, PermissionError):
                pass
            p.wait()
        duration = time.monotonic() - started
        out.seek(0)
        err.seek(0)
        stdout, stderr = out.read(limits.max_output_bytes + 1), err.read(64 * 1024)
    rc = p.returncode
    sig = -rc if rc is not None and rc < 0 else None
    return RunResult(argv, None if sig is not None else rc, sig, stdout[:limits.max_output_bytes], stderr, timed_out,
                     sig == signal.SIGXFSZ or len(stdout) >= limits.max_output_bytes, duration, isolated)
