"""Agent contract and registry.

An agent is a real implementation of `Agent.run(ctx)` plus an `AgentSpec` that declares what it can do. Selection is by DECLARED CAPABILITY only:
the orchestrator never names an agent class. Each capability carries its own input and output JSON schema; a task's inputs are validated against
the capability's input schema before assignment and the agent's `Result.output` against its output schema before the task can complete.
Agents may only call tools through `ctx.tools.invoke(...)`; the policy layer decides whether the call is allowed."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from ..errors import ValidationError
from .contracts import (CAPABILITY_RE, MAX_TASK_TIMEOUT_HARD_CAP_S, PERMISSION_RE, VERSION_RE, ExecutionContext, Task, TaskRejected, check_id)
from .results import Result
from .schema import check_schema, validate_instance


@dataclass(frozen=True)
class CapabilitySpec:
    name: str                                   # e.g. "file.metadata.extract"
    description: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    timeout_s: float = 60.0                     # default per-task timeout for this capability
    max_attempts: int = 1                       # default; the request may lower it, nothing may exceed the hard cap


@dataclass(frozen=True)
class AgentSpec:
    id: str
    name: str
    version: str
    description: str
    capabilities: tuple                         # of CapabilitySpec
    permissions: frozenset = frozenset()        # what the agent may do (tool.invoke:<id>, evidence.read, ...)
    ai_assisted: bool = False                   # True: results may contain hypotheses only (never findings)
    max_concurrency: int = 2                    # simultaneous tasks of this agent

    def capability(self, name: str) -> Optional[CapabilitySpec]:
        for c in self.capabilities:
            if c.name == name:
                return c
        return None

    def describe(self, status: str = "available") -> dict:
        return {"id": self.id, "name": self.name, "version": self.version, "description": self.description, "status": status,
                "ai_assisted": self.ai_assisted, "permissions": sorted(self.permissions), "max_concurrency": self.max_concurrency,
                "capabilities": [{"name": c.name, "description": c.description, "input_schema": dict(c.input_schema),
                                  "output_schema": dict(c.output_schema), "timeout_s": c.timeout_s, "max_attempts": c.max_attempts}
                                 for c in self.capabilities]}


class Agent:
    """Subclass, set `spec`, implement `run`. Override `accepts` to reject tasks the agent cannot take (raise TaskRejected) and `status` to
    report health. `run` must poll `ctx.cancel` in long loops and finish before `ctx.deadline`; it returns a `Result`."""
    spec: AgentSpec

    def accepts(self, task: Task) -> None:
        """Called after schema validation, before assignment. Raise TaskRejected to refuse."""
        return None

    def status(self) -> tuple:
        return ("available", "")

    def run(self, ctx: ExecutionContext) -> Result:           # pragma: no cover - interface
        raise NotImplementedError


def validate_spec(spec: AgentSpec) -> None:
    check_id(spec.id, "agent id")
    if not VERSION_RE.match(spec.version):
        raise ValidationError(f"agent {spec.id}: bad version")
    if not spec.name.strip() or not spec.description.strip():
        raise ValidationError(f"agent {spec.id}: name and description are required")
    if not spec.capabilities:
        raise ValidationError(f"agent {spec.id}: declare at least one capability")
    if not 1 <= spec.max_concurrency <= 16:
        raise ValidationError(f"agent {spec.id}: max_concurrency must be 1..16")
    seen = set()
    for c in spec.capabilities:
        check_id(c.name, f"agent {spec.id} capability", CAPABILITY_RE)
        if c.name in seen:
            raise ValidationError(f"agent {spec.id}: duplicate capability {c.name}")
        seen.add(c.name)
        if not c.description.strip():
            raise ValidationError(f"capability {c.name}: description required")
        check_schema(dict(c.input_schema))
        check_schema(dict(c.output_schema))
        if not 0 < c.timeout_s <= MAX_TASK_TIMEOUT_HARD_CAP_S:
            raise ValidationError(f"capability {c.name}: timeout out of range")
        if not 1 <= c.max_attempts <= 3:
            raise ValidationError(f"capability {c.name}: max_attempts must be 1..3")
    for p in spec.permissions:
        check_id(p, f"agent {spec.id} permission", PERMISSION_RE)


class AgentRegistry:
    def __init__(self) -> None:
        self._agents: dict = {}
        self._lock = threading.Lock()

    def register(self, agent: Agent) -> None:
        if not isinstance(agent, Agent) or not hasattr(agent, "spec"):
            raise ValidationError("not an Agent")
        validate_spec(agent.spec)
        with self._lock:
            if agent.spec.id in self._agents:
                raise ValidationError(f"agent {agent.spec.id} is already registered")
            self._agents[agent.spec.id] = agent

    def get(self, agent_id: str) -> Optional[Agent]:
        return self._agents.get(agent_id)

    def all(self) -> list:
        return [self._agents[k] for k in sorted(self._agents)]

    def status(self, agent: Agent) -> dict:
        try:
            st, detail = agent.status()
        except Exception as e:
            return {"status": "unavailable", "detail": f"status probe failed: {type(e).__name__}"}
        return {"status": st, "detail": str(detail)[:300]}

    def discover(self, capability: Optional[str] = None) -> list:
        return [a for a in self.all() if capability is None or a.spec.capability(capability) is not None]

    def select(self, capability: str, *, exclude: frozenset = frozenset()) -> Optional[Agent]:
        """Deterministic: among available agents declaring the capability, the highest version, then the lowest id."""
        cands = [a for a in self.discover(capability) if a.spec.id not in exclude and self.status(a)["status"] == "available"]
        if not cands:
            return None
        cands.sort(key=lambda a: (tuple(-int(x) for x in a.spec.version.split(".")), a.spec.id))
        return cands[0]

    def validate_task_input(self, agent: Agent, capability: str, inputs: Mapping[str, Any]) -> list:
        cap = agent.spec.capability(capability)
        if cap is None:
            return [f"agent does not declare capability {capability}"]
        return validate_instance(dict(cap.input_schema), inputs)
