"""Deny-by-default policy between agents, tasks, tools and the engine.

A tool call is allowed only if EVERY condition holds; the first failing one is the recorded reason:
  1. the tool exists and is available;
  2. the calling agent's declared permissions include `tool.invoke:<tool>` (or `tool.invoke:*`);
  3. the task's grant (fixed at planning time from the requester's request) lists the tool and holds every permission the tool requires;
  4. the tool's required permissions are also held by the agent;
  5. any evidence id in the parameters is inside the task's scope;
  6. an INTRUSIVE tool additionally needs an explicit authorisation on the grant (with a reason) and EVERY target parameter must lie inside the
     scope's target list - an empty target list means no intrusive operation can ever pass.
Decisions are returned as data so the caller can audit allow AND deny; the policy itself has no side effects."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .contracts import Grant, Scope


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str            # "allowed" or a stable denial code
    reason: str

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "code": self.code, "reason": self.reason}


def _allow() -> Decision:
    return Decision(True, "allowed", "all policy conditions satisfied")


def _deny(code: str, reason: str) -> Decision:
    return Decision(False, code, reason)


def agent_may_use(agent_permissions: frozenset, perm: str) -> bool:
    if perm in agent_permissions:
        return True
    if ":" in perm:
        return perm.split(":", 1)[0] + ":*" in agent_permissions
    return False


def target_in_scope(target: str, allowed: frozenset) -> bool:
    """Exact host/origin match, or an IP inside an allowed CIDR. No wildcard matching, no suffix matching, no DNS resolution: what the
    requester wrote is what is compared (case-insensitive for names)."""
    t = target.strip().lower()
    if not t:
        return False
    for a in allowed:
        al = a.strip().lower()
        if t == al:
            return True
        try:
            net = ipaddress.ip_network(al, strict=False)
            if ipaddress.ip_address(t) in net:
                return True
        except ValueError:
            continue
    return False


def _walk_strings(v: Any, depth: int = 0):
    if depth > 8:
        return
    if isinstance(v, str):
        yield v
    elif isinstance(v, Mapping):
        for x in v.values():
            yield from _walk_strings(x, depth + 1)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _walk_strings(x, depth + 1)


def decide_tool_call(*, tool: Any, agent_permissions: frozenset, grant: Grant, scope: Scope, params: Mapping[str, Any],
                     available: bool = True) -> Decision:
    """`tool` is a ToolSpec (duck-typed: id, permissions, intrusive, target_params, evidence_params)."""
    if tool is None:
        return _deny("unknown_tool", "tool is not registered")
    if not available:
        return _deny("tool_unavailable", f"tool {tool.id} is not available")
    if not agent_may_use(agent_permissions, f"tool.invoke:{tool.id}"):
        return _deny("agent_not_permitted", f"agent does not declare tool.invoke:{tool.id}")
    if tool.id not in grant.tools:
        return _deny("task_not_granted", f"task grant does not include tool {tool.id}")
    for p in tool.permissions:
        if p not in grant.permissions:
            return _deny("permission_missing", f"task grant lacks permission {p}")
        if not agent_may_use(agent_permissions, p):
            return _deny("agent_permission_missing", f"agent does not hold permission {p}")
    for name in tool.evidence_params:
        v = params.get(name)
        if v is None:
            continue
        vals = v if isinstance(v, (list, tuple)) else [v]
        for e in vals:
            if e not in scope.evidence_ids:
                return _deny("out_of_scope_evidence", f"evidence parameter '{name}' is outside the task scope")
    if tool.intrusive:
        if not grant.intrusive_authorized or not grant.authorization_reason.strip():
            return _deny("intrusive_not_authorized", "intrusive operation requires explicit authorisation with a reason")
        if not scope.targets:
            return _deny("no_target_scope", "no authorised targets: intrusive operations are impossible")
        if not tool.target_params:
            return _deny("intrusive_without_target_declaration", "intrusive tool does not declare its target parameters")
        for name in tool.target_params:
            v = params.get(name)
            vals = v if isinstance(v, (list, tuple)) else [v]
            if v is None or not vals:
                return _deny("target_missing", f"target parameter '{name}' is required")
            for t in vals:
                if not isinstance(t, str) or not target_in_scope(t, scope.targets):
                    return _deny("target_out_of_scope", f"target in '{name}' is outside the authorised scope")
    return _allow()


def decide_grant(*, requested_tools: frozenset, requested_permissions: frozenset, requester_permissions: frozenset,
                 intrusive_requested: bool, authorization_reason: str, scope: Scope, tools_lookup: Mapping[str, Any]) -> Decision:
    """Planning-time check for ONE task: may this requester delegate these tools/permissions at all? A requester cannot grant a task
    anything it does not hold itself, and intrusive grants need a reason plus a non-empty target scope."""
    for t in requested_tools:
        spec = tools_lookup.get(t)
        if spec is None:
            return _deny("unknown_tool", f"tool {t} is not registered")
        if spec.intrusive:
            if not intrusive_requested or not authorization_reason.strip():
                return _deny("intrusive_not_authorized", f"tool {t} is intrusive and the request does not authorise intrusive operations")
            if not scope.targets:
                return _deny("no_target_scope", f"tool {t} is intrusive and the request declares no targets")
    for p in requested_permissions:
        if p not in requester_permissions:
            return _deny("requester_lacks_permission", f"requester does not hold {p}")
    return _allow()
