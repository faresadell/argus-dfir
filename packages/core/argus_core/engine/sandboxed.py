"""Run ONE external, read-only analysis binary on a verified evidence path with hard limits. NOT the worker sandbox: it adds what a plain subprocess can
(no shell, scrubbed environment, rlimits for CPU/memory/file size/processes, wall-clock timeout with process-group kill, capped output, a private network
namespace when `unshare --net` works here) and REPORTS which of these applied, so a result never claims isolation that was not in force."""
from __future__ import annotations

import os
import resource
import shutil
import signal
import subprocess
import threading
from typing import Optional

MAX_OUT = 512 * 1024
_NET_OK: Optional[bool] = None


def net_isolation_available() -> bool:
    """True when `unshare --net` can start a process here (probed once, with a real run)."""
    global _NET_OK
    if _NET_OK is None:
        u = shutil.which("unshare")
        try:
            _NET_OK = u is not None and subprocess.run([u, "--net", "true"], capture_output=True, timeout=5).returncode == 0
        except (OSError, subprocess.SubprocessError):
            _NET_OK = False
    return _NET_OK


def run_bounded(argv: list, *, timeout_s: float = 60.0, max_out: int = MAX_OUT, mem_mb: int = 1024, cpu_s: int = 60, nproc: int = 64,
                want_net_isolation: bool = True, env_extra: "dict | None" = None, fsize_mb: int = 0) -> dict:
    """-> {exit_code, stdout, stderr, timed_out, truncated, isolation: {...}}. Never raises for a non-zero exit; raises OSError if the binary cannot start."""
    iso = {"shell": False, "env_scrubbed": True, "rlimits": {"as_mb": mem_mb, "cpu_s": cpu_s, "nproc": nproc, "fsize_mb": min(max(fsize_mb, 0), 64),
                                                                                                         "note": "no data can be written; empty files could still be created" if fsize_mb <= 0 else "file writes capped per file at fsize_mb"}, "timeout_s": timeout_s,
           "network_namespace": False}
    cmd = list(argv)
    if want_net_isolation and net_isolation_available():
        cmd = [shutil.which("unshare") or "unshare", "--net", *cmd]
        iso["network_namespace"] = True

    def limits() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (mem_mb << 20, mem_mb << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
        fs = min(max(fsize_mb, 0), 64) << 20
        resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))                         # by default the tool may not write files; a caller may allow a small cap (e.g. a private cache dir)
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", **(env_extra or {})}
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, preexec_fn=limits, start_new_session=True, close_fds=True)
    out: list = []
    err: list = []
    trunc = {"v": False}

    def pump(stream, sink: list) -> None:
        n = 0
        for chunk in iter(lambda: stream.read(8192), b""):
            if n < max_out:
                sink.append(chunk[:max_out - n])
            n += len(chunk)
            if n > max_out:
                trunc["v"] = True

    ts = [threading.Thread(target=pump, args=(p.stdout, out), daemon=True), threading.Thread(target=pump, args=(p.stderr, err), daemon=True)]
    for t in ts:
        t.start()
    timed_out = False
    try:
        p.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
    for t in ts:
        t.join(2)
    for s_ in (p.stdout, p.stderr):
        s_.close()
    return {"exit_code": p.returncode, "stdout": b"".join(out), "stderr": b"".join(err), "timed_out": timed_out, "truncated": trunc["v"], "isolation": iso}
