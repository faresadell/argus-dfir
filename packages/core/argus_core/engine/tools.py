"""Tool registry: the single place where forensic tools are described, discovered, health-checked and EXECUTED.

A tool is a typed function behind a schema, never a shell. Tools are executed only through `ToolRegistry.invoke(...)`, which (in order):
policy-checks (deny by default) -> validates input against the tool's schema -> runs the executor under a hard wall-clock limit and cooperative
cancel -> validates the output against the output schema -> returns a structured `ToolResult`. Every step, allow or deny, is audited via the
task's `emit` callback. A tool whose backing binary/service is missing is registered as `unavailable` and cannot be invoked; nothing is faked."""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from ..errors import ValidationError
from . import policy as pol
from .contracts import (CAPABILITY_RE, ID_RE, PERMISSION_RE, VERSION_RE, CancelToken, EngineError, Grant, OutputInvalid, PolicyDenied, Scope,
                        TaskCancelled, TaskTimedOut, ToolFailed, ToolUnavailable, check_id)
from .schema import check_schema, validate_instance

AVAILABLE = "available"
UNAVAILABLE = "unavailable"
DEGRADED = "degraded"
MISSING_DEPENDENCY = "missing_dependency"      # the binary/library the tool needs is not there
WORKER_UNAVAILABLE = "worker_unavailable"      # the tool runs in a worker and no fresh worker reports it
DISABLED_BY_POLICY = "disabled_by_policy"      # deployment policy switched this execution path off
STATUSES = (AVAILABLE, DEGRADED, UNAVAILABLE, MISSING_DEPENDENCY, WORKER_UNAVAILABLE, DISABLED_BY_POLICY)
MAX_TOOL_TIMEOUT_S = 600.0
CLEANUP_GRACE_S = 3.0      # how long a cancelled/timed-out executor may take to clean up before it is abandoned

MAX_ABANDONED_THREADS = 8          # tool executors that outlived their timeout and are still running; further calls are refused


@dataclass
class ToolCall:
    """What an executor receives besides its validated params."""
    invocation_id: str
    tool_id: str
    scope: Scope
    requested_by: str
    cancel: CancelToken
    deadline: float
    services: Any
    task_id: str = ""                                   # the engine task this call belongs to (idempotency across retries/recovery)
    emit: Optional[Callable[[str, dict], None]] = None  # task-scoped audit: executors may record `tool.*` events


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    version: str
    description: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    capabilities: frozenset
    executor: Callable[[ToolCall, Mapping[str, Any]], Mapping[str, Any]]
    permissions: frozenset = frozenset()              # permissions a task must hold to call it
    intrusive: bool = False
    target_params: tuple = ()                         # params that carry network/web targets (intrusive tools only)
    evidence_params: tuple = ()                       # params that carry evidence ids (must be inside the task scope)
    timeout_s: float = 60.0
    max_output_bytes: int = 256 * 1024
    availability: Optional[Callable[[], tuple]] = None    # () -> (status, detail)
    restrictions: Mapping[str, Any] = field(default_factory=dict)   # documented execution restrictions (e.g. {"network": "none", "shell": False})


@dataclass(frozen=True)
class ToolResult:
    invocation_id: str
    tool_id: str
    tool_version: str
    output: Mapping[str, Any]
    duration_s: float

    def provenance(self) -> dict:
        return {"tool": self.tool_id, "version": self.tool_version, "invocation": self.invocation_id}


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict = {}
        self._lock = threading.Lock()
        self._abandoned: list = []

    # -- registration -----------------------------------------------------------------------------------------------
    def register(self, spec: ToolSpec) -> None:
        check_id(spec.id, "tool id")
        if not VERSION_RE.match(spec.version):
            raise ValidationError(f"tool {spec.id}: bad version")
        if not spec.name.strip() or not spec.description.strip():
            raise ValidationError(f"tool {spec.id}: name and description are required")
        if not spec.capabilities:
            raise ValidationError(f"tool {spec.id}: declare at least one capability")
        for c in spec.capabilities:
            check_id(c, f"tool {spec.id} capability", CAPABILITY_RE)
        for p in spec.permissions:
            check_id(p, f"tool {spec.id} permission", PERMISSION_RE)
        if not callable(spec.executor):
            raise ValidationError(f"tool {spec.id}: executor must be callable")
        if not 0 < spec.timeout_s <= MAX_TOOL_TIMEOUT_S:
            raise ValidationError(f"tool {spec.id}: timeout must be in (0, {MAX_TOOL_TIMEOUT_S}]")
        check_schema(dict(spec.input_schema))
        check_schema(dict(spec.output_schema))
        props = spec.input_schema.get("properties", {})
        for name in tuple(spec.target_params) + tuple(spec.evidence_params):
            if name not in props:
                raise ValidationError(f"tool {spec.id}: parameter '{name}' is not in the input schema")
        if spec.intrusive and not spec.target_params:
            raise ValidationError(f"tool {spec.id}: an intrusive tool must declare target_params")
        with self._lock:
            if spec.id in self._tools:
                raise ValidationError(f"tool {spec.id} is already registered")
            self._tools[spec.id] = spec

    # -- lookup / discovery -----------------------------------------------------------------------------------------
    def get(self, tool_id: str) -> Optional[ToolSpec]:
        return self._tools.get(tool_id)

    def all(self) -> list:
        return [self._tools[k] for k in sorted(self._tools)]

    def lookup(self) -> Mapping[str, ToolSpec]:
        return dict(self._tools)

    def status(self, tool_id: str) -> dict:
        spec = self._tools.get(tool_id)
        if spec is None:
            return {"status": UNAVAILABLE, "detail": "not registered"}
        if spec.availability is None:
            return {"status": AVAILABLE, "detail": "in-process tool"}
        try:
            st, detail = spec.availability()
        except Exception as e:                      # a broken health probe means unavailable, never "assume fine"
            return {"status": UNAVAILABLE, "detail": f"health probe failed: {type(e).__name__}"}
        if st not in STATUSES:
            return {"status": UNAVAILABLE, "detail": "health probe returned an unknown status"}
        return {"status": st, "detail": str(detail)[:300]}

    def is_available(self, tool_id: str) -> bool:
        return self.status(tool_id)["status"] in (AVAILABLE, DEGRADED)

    def describe(self, spec: ToolSpec) -> dict:
        st = self.status(spec.id)
        return {"id": spec.id, "name": spec.name, "version": spec.version, "description": spec.description,
                "capabilities": sorted(spec.capabilities), "permissions": sorted(spec.permissions), "intrusive": spec.intrusive,
                "input_schema": dict(spec.input_schema), "output_schema": dict(spec.output_schema), "timeout_s": spec.timeout_s,
                "restrictions": dict(spec.restrictions), "availability": st["status"], "availability_detail": st["detail"],
                "validation_status": "schema_valid"}

    def discover(self, capability: Optional[str] = None, *, available_only: bool = False) -> list:
        out = []
        for s in self.all():
            if capability and capability not in s.capabilities:
                continue
            if available_only and not self.is_available(s.id):
                continue
            out.append(s)
        return out

    # -- execution --------------------------------------------------------------------------------------------------
    def _reap(self) -> int:
        self._abandoned = [t for t in self._abandoned if t.is_alive()]
        return len(self._abandoned)

    def invoke(self, tool_id: str, params: Mapping[str, Any], *, agent_permissions: frozenset, grant: Grant, scope: Scope, requested_by: str,
               cancel: CancelToken, deadline: float, services: Any, emit: Callable[[str, dict], None], task_id: str = "") -> ToolResult:
        inv = uuid.uuid4().hex[:16]
        spec = self._tools.get(tool_id)
        status = self.status(tool_id) if spec else {"status": UNAVAILABLE}
        decision = pol.decide_tool_call(tool=spec, agent_permissions=agent_permissions, grant=grant, scope=scope, params=params,
                                        available=status["status"] in (AVAILABLE, DEGRADED))
        emit("tool.authorization", {"tool": tool_id, "invocation": inv, "allowed": decision.allowed, "code": decision.code})
        if not decision.allowed:
            why = decision.reason + (f" ({status['status']}: {status.get('detail', '')})" if decision.code == "tool_unavailable" and spec else "")
            raise PolicyDenied(why[:300], code=decision.code)
        assert spec is not None
        cancel.raise_if_cancelled()
        errs = validate_instance(dict(spec.input_schema), params)
        if errs:
            emit("tool.rejected", {"tool": tool_id, "invocation": inv, "errors": errs})
            raise ValidationError(f"tool {tool_id} input invalid: " + "; ".join(errs))
        with self._lock:
            if self._reap() >= MAX_ABANDONED_THREADS:
                raise ToolUnavailable("too many tool executions are still running past their timeout", code="executor_saturated")
        budget = min(spec.timeout_s, max(0.0, deadline - time.monotonic()))
        if budget <= 0:
            raise TaskTimedOut("task deadline reached before tool start")
        child = CancelToken()                      # the executor gets ITS OWN token: a tool timeout must not cancel the whole task
        call = ToolCall(inv, tool_id, scope, requested_by, child, time.monotonic() + budget, services, task_id, emit)
        emit("tool.started", {"tool": tool_id, "version": spec.version, "invocation": inv, "timeout_s": round(budget, 3)})
        box: dict = {}

        def runner() -> None:
            try:
                box["out"] = spec.executor(call, dict(params))
            except BaseException as e:                              # noqa: BLE001 - captured and re-raised on the caller's thread
                box["err"] = e

        t0 = time.monotonic()
        th = threading.Thread(target=runner, name=f"tool-{tool_id}-{inv}", daemon=True)
        th.start()
        while th.is_alive():
            th.join(0.05)
            if cancel.cancelled:
                child.cancel(cancel.reason)
                th.join(CLEANUP_GRACE_S)                            # let the executor release what it holds (e.g. cancel its worker job)
                if th.is_alive():
                    self._abandoned.append(th)
                emit("tool.cancelled", {"tool": tool_id, "invocation": inv})
                raise TaskCancelled(cancel.reason or "cancelled")
            if time.monotonic() - t0 > budget:
                child.cancel("tool timeout")
                th.join(CLEANUP_GRACE_S)
                if th.is_alive():
                    self._abandoned.append(th)
                emit("tool.timed_out", {"tool": tool_id, "invocation": inv, "after_s": round(time.monotonic() - t0, 3)})
                raise TaskTimedOut(f"tool {tool_id} exceeded {budget:.1f}s")
        dur = time.monotonic() - t0
        if "err" in box:
            e = box["err"]
            if isinstance(e, EngineError):
                emit("tool.failed", {"tool": tool_id, "invocation": inv, "code": e.code})
                raise e
            emit("tool.failed", {"tool": tool_id, "invocation": inv, "code": "tool_exception", "exception": type(e).__name__})
            raise ToolFailed(f"tool {tool_id} raised {type(e).__name__}", code="tool_exception") from e
        out = box.get("out")
        errs = validate_instance(dict(spec.output_schema), out if isinstance(out, Mapping) else {"_": out}) if not isinstance(out, Mapping) \
            else validate_instance(dict(spec.output_schema), out)
        if not isinstance(out, Mapping) or errs:
            emit("tool.failed", {"tool": tool_id, "invocation": inv, "code": "output_invalid", "errors": errs[:3]})
            raise OutputInvalid(f"tool {tool_id} output violates its schema", code="output_invalid")
        emit("tool.completed", {"tool": tool_id, "invocation": inv, "duration_s": round(dur, 3)})
        return ToolResult(inv, tool_id, spec.version, dict(out), dur)
