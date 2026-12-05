"""Contracts shared by the orchestrator, the execution engine, agents and tools: identifiers, task states and the only legal transitions,
the error vocabulary, and the immutable `Task` an agent receives."""
from __future__ import annotations

import enum
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from ..errors import ArgusError, ValidationError

ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")                       # agent / tool ids
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$")   # e.g. file.metadata.extract
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")             # a task's name inside one request
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
PERMISSION_RE = re.compile(r"^[a-z][a-z0-9_.]*(:[A-Za-z0-9_.*-]{1,64})?$")   # evidence.read, tool.invoke:exiftool, tool.invoke:*

MAX_TASKS_PER_REQUEST = 72
SHUTDOWN_REASON = "runner shutdown"   # a cancel with this reason never cancels worker jobs: a restarted runner adopts them
MAX_ATTEMPTS_HARD_CAP = 3          # no request, agent or tool can raise this
MAX_TASK_TIMEOUT_HARD_CAP_S = 900.0


def check_id(value: Any, what: str, rx=ID_RE) -> str:
    if not isinstance(value, str) or not rx.match(value):
        raise ValidationError(f"{what} {value!r} is not valid")
    return value


class TaskState(str, enum.Enum):
    QUEUED = "queued"
    VALIDATED = "validated"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


S = TaskState
# The ONLY legal transitions. The database enforces the same table with a trigger (migration 0010 and the SQLite mirror), so a buggy or hostile
# writer cannot skip validation or resurrect a finished task. queued<-running/assigned/validated is a retry or crash recovery.
TASK_TRANSITIONS: Mapping[TaskState, frozenset] = {
    S.QUEUED: frozenset({S.VALIDATED, S.CANCELLED, S.FAILED}),
    S.VALIDATED: frozenset({S.ASSIGNED, S.QUEUED, S.CANCELLED, S.FAILED}),
    S.ASSIGNED: frozenset({S.RUNNING, S.QUEUED, S.CANCELLED, S.FAILED}),
    S.RUNNING: frozenset({S.COMPLETED, S.FAILED, S.CANCELLED, S.TIMED_OUT, S.QUEUED}),
    S.COMPLETED: frozenset(), S.FAILED: frozenset(), S.CANCELLED: frozenset(), S.TIMED_OUT: frozenset(),
}
TERMINAL = frozenset({S.COMPLETED, S.FAILED, S.CANCELLED, S.TIMED_OUT})
ACTIVE = frozenset({S.VALIDATED, S.ASSIGNED, S.RUNNING})

REQUEST_STATES = ("queued", "running", "completed", "failed", "cancelled")
REQUEST_TERMINAL = frozenset({"completed", "failed", "cancelled"})


def check_transition(old: TaskState, new: TaskState) -> None:
    if new not in TASK_TRANSITIONS[old]:
        raise ValidationError(f"illegal task transition {old.value} -> {new.value}")


# ---- errors an agent or tool may raise -------------------------------------------------------------------------------
class EngineError(ArgusError):
    """Base of engine failures. `code` is a stable machine-readable reason; `retryable` says whether a retry can help."""
    code = "engine_error"
    retryable = False

    def __init__(self, message: str = "", *, code: Optional[str] = None, retryable: Optional[bool] = None) -> None:
        super().__init__(message or self.code)
        if code:
            self.code = code
        if retryable is not None:
            self.retryable = retryable


class TaskRejected(EngineError):
    code = "task_rejected"


class TaskFailed(EngineError):
    """The agent ran and could not produce a result. Not retried unless `retryable=True` is stated explicitly."""
    code = "task_failed"


class TransientError(EngineError):
    """Environmental, expected to pass on retry (a lock, a briefly unavailable resource)."""
    code = "transient_error"
    retryable = True


class TaskCancelled(EngineError):
    code = "cancelled"


class TaskTimedOut(EngineError):
    code = "timed_out"


class PolicyDenied(EngineError):
    code = "policy_denied"


class ToolFailed(EngineError):
    code = "tool_failed"


class ToolUnavailable(EngineError):
    code = "tool_unavailable"
    retryable = False


class OutputInvalid(EngineError):
    code = "output_invalid"


class CancelToken:
    """Cooperative cancellation. Long-running agent/tool code polls `cancelled` or calls `raise_if_cancelled()`."""

    def __init__(self) -> None:
        self._ev = threading.Event()
        self.reason = ""

    def cancel(self, reason: str = "cancelled") -> None:
        self.reason = reason
        self._ev.set()

    @property
    def cancelled(self) -> bool:
        return self._ev.is_set()

    def wait(self, timeout: float) -> bool:
        return self._ev.wait(timeout)

    def raise_if_cancelled(self) -> None:
        if self._ev.is_set():
            raise TaskCancelled(self.reason or "cancelled")


@dataclass(frozen=True)
class Scope:
    """What a request is authorised to touch. Evidence ids are always inside `case_id`. `targets` are NETWORK/WEB targets (host names, IPs, CIDR,
    origins) for intrusive tools; empty means no intrusive operation is possible at all."""
    case_id: str
    evidence_ids: frozenset = frozenset()
    targets: frozenset = frozenset()

    def as_dict(self) -> dict:
        return {"case_id": self.case_id, "evidence_ids": sorted(self.evidence_ids), "targets": sorted(self.targets)}

    @staticmethod
    def from_dict(d: Mapping) -> "Scope":
        return Scope(d["case_id"], frozenset(d.get("evidence_ids", ())), frozenset(d.get("targets", ())))


@dataclass(frozen=True)
class Grant:
    """What one TASK may do, decided at planning time from the request (deny by default): the exact tool ids and permissions it holds, and whether
    the requester explicitly authorised intrusive operations."""
    tools: frozenset = frozenset()
    permissions: frozenset = frozenset()
    intrusive_authorized: bool = False
    authorization_reason: str = ""

    def as_dict(self) -> dict:
        return {"tools": sorted(self.tools), "permissions": sorted(self.permissions),
                "intrusive_authorized": self.intrusive_authorized, "authorization_reason": self.authorization_reason}

    @staticmethod
    def from_dict(d: Mapping) -> "Grant":
        return Grant(frozenset(d.get("tools", ())), frozenset(d.get("permissions", ())), bool(d.get("intrusive_authorized", False)),
                     str(d.get("authorization_reason", "")))


@dataclass(frozen=True)
class Task:
    """An immutable snapshot of one persisted task, as an agent sees it."""
    id: str
    request_id: str
    case_id: str
    node: str
    capability: str
    inputs: Mapping[str, Any]
    depends_on: tuple          # node names
    input_refs: Mapping[str, Mapping[str, str]]    # param -> {"node": ..., "path": ...}: values taken from earlier results, resolved at run time
    condition: Optional[Mapping[str, Any]]
    scope: Scope
    grant: Grant
    requested_by: str
    attempt: int
    max_attempts: int
    timeout_s: float
    agent_id: Optional[str] = None
    tool_id: Optional[str] = None
    state: TaskState = TaskState.QUEUED


@dataclass
class ExecutionContext:
    """Passed to an agent: everything it may use, and nothing else. Agents reach tools only through `tools.invoke(...)`."""
    task: Task
    cancel: CancelToken
    deadline: float                              # time.monotonic() value after which the task is timed out
    tools: Any                                   # ToolRegistry (bound to this task: every call is policy-checked and audited)
    deps: Mapping[str, Mapping[str, Any]]        # node -> that task's consolidated result dict (explicit structured references only)
    services: Any                                # EngineServices (evidence access for the requester's case), may be None in pure unit tests
    emit: Any                                    # callable(event: str, details: dict) -> None  (task-scoped audit)
    inputs: Mapping[str, Any] = field(default_factory=dict)   # task inputs with `input_refs` already resolved

    def remaining_s(self) -> float:
        import time
        return max(0.0, self.deadline - time.monotonic())
