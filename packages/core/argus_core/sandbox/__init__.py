"""Execution backends for analysis tools. `RuncBackend` is the only one that is a sandbox (and only when its
self-test passes on the host); `UnsafeLocalBackend` is an explicitly labelled development fallback."""
from .backend import Backend, SandboxStartError, SandboxUnavailable, BackendStatus  # noqa: F401
