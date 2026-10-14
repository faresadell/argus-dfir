from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Optional, Protocol

from ..analysis.runner import Limits, RunResult
from ..errors import ArgusError


class SandboxUnavailable(ArgusError):
    """Secure execution was requested but the host cannot provide (or prove) the required isolation. Fail closed."""


class SandboxStartError(ArgusError):
    """The runtime failed BEFORE the tool started (infrastructure problem, not a tool result): safe to retry."""


@dataclass(frozen=True)
class BackendStatus:
    ok: bool
    backend: str
    reasons: tuple = ()          # why it is NOT ok (empty when ok)
    checks: dict = field(default_factory=dict)   # name -> bool, only checks that actually ran
    rootfs_sha256: str = ""
    runtime_version: str = ""
    is_sandbox: bool = False


@dataclass(frozen=True)
class SandboxRun:
    result: RunResult
    isolation: dict              # what was actually applied to THIS run (recorded as provenance)


class Backend(Protocol):
    name: str
    is_sandbox: bool
    uses_container_paths: bool   # True: the tool runs in its own rootfs and sees /input/<name> (adapter.container_argv)

    def status(self, *, refresh: bool = False) -> BackendStatus: ...

    def argv_for(self, adapter, tool_info, input_dir: str, input_name: str) -> list: ...

    def run(self, *, run_id: str, argv: list, input_dir: str, limits: Limits,
            cancel: Optional[threading.Event] = None) -> SandboxRun: ...
