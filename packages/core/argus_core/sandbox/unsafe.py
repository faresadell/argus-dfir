"""NOT A SANDBOX. The Phase 3 execution path (rlimits + `unshare --net`) behind the backend interface so development
machines without runc can still run the worker. It runs the tool as the worker's own user with that user's
filesystem access, no seccomp, no mount/pid namespace, no cgroups. It is refused unless explicitly enabled and is
refused outright in production mode (worker settings)."""
from __future__ import annotations

import os
import tempfile
import threading
from typing import Optional

from ..analysis.runner import Limits, network_isolation_available, run_isolated
from .backend import BackendStatus, SandboxRun


class UnsafeLocalBackend:
    name = "unsafe-local"
    is_sandbox = False
    uses_container_paths = False

    def status(self, *, refresh: bool = False) -> BackendStatus:
        net = network_isolation_available()
        return BackendStatus(True, self.name, ("NOT a sandbox: no filesystem, process or syscall isolation",),
                             {"network_namespace": net}, "", "", False)

    def argv_for(self, adapter, tool_info, input_dir: str, input_name: str) -> list:
        return adapter.build_argv(tool_info, os.path.join(input_dir, input_name))

    def run(self, *, run_id: str, argv: list, input_dir: str, limits: Limits,
            cancel: Optional[threading.Event] = None) -> SandboxRun:
        with tempfile.TemporaryDirectory(prefix="argus-unsafe-") as cwd:
            r = run_isolated(argv, cwd=cwd, limits=limits)
        return SandboxRun(r, {"backend": self.name, "sandbox": False, "network_namespace": r.network_isolated,
                              "warning": "not a sandbox; runs as the worker user with its filesystem access"})
