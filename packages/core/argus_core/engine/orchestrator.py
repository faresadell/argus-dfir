"""The orchestrator: validates an investigation request, breaks it into a task DAG, selects what each task needs, decides each task's grant
(deny by default) and later consolidates results. It does no analysis itself and names no agent class: work is routed by DECLARED capability."""
from __future__ import annotations

import uuid
from collections import deque
from typing import Any, Mapping, Optional

from ..errors import ValidationError
from . import policy as pol
from .agents import AgentRegistry
from .contracts import (MAX_ATTEMPTS_HARD_CAP, MAX_TASK_TIMEOUT_HARD_CAP_S, MAX_TASKS_PER_REQUEST, NODE_RE, PERMISSION_RE, CAPABILITY_RE, Grant,
                        Scope, check_id)
from .tools import ToolRegistry

_TASK_KEYS = {"node", "capability", "inputs", "depends_on", "input_refs", "condition", "tools", "permissions", "timeout_s", "max_attempts"}
_REQ_KEYS = {"tasks", "evidence_ids", "targets", "authorize_intrusive", "authorization_reason"}
MAX_TARGETS = 64
MAX_EVIDENCE = 256
DEFAULT_TIMEOUT_S = 60.0


def _strs(v: Any, what: str, limit: int, rx=None) -> list:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > limit or not all(isinstance(x, str) and 0 < len(x) <= 253 for x in v):
        raise ValidationError(f"{what} must be a list of at most {limit} short strings")
    if rx is not None:
        for x in v:
            check_id(x, what, rx)
    return list(dict.fromkeys(v))


def _check_condition(cond: Any, depends: list) -> Optional[dict]:
    if cond is None:
        return None
    if not isinstance(cond, Mapping) or set(cond) - {"node", "path", "equals", "exists"} or "node" not in cond or "path" not in cond:
        raise ValidationError("condition must be {node, path, equals|exists}")
    if cond["node"] not in depends:
        raise ValidationError("a condition may only reference a dependency")
    if ("equals" in cond) == ("exists" in cond):
        raise ValidationError("condition needs exactly one of equals / exists")
    if not isinstance(cond["path"], str) or not (cond["path"] == "" or cond["path"].startswith("/")):
        raise ValidationError("condition path must be a JSON pointer")
    if "equals" in cond and not isinstance(cond["equals"], (str, int, float, bool, type(None))):
        raise ValidationError("condition 'equals' must be a scalar")
    return {k: cond[k] for k in cond}


def _check_dag(nodes: list, deps: Mapping[str, list]) -> None:
    indeg = {n: len(deps[n]) for n in nodes}
    out: dict = {n: [] for n in nodes}
    for n in nodes:
        for d in deps[n]:
            out[d].append(n)
    q = deque(n for n in nodes if indeg[n] == 0)
    seen = 0
    while q:
        n = q.popleft()
        seen += 1
        for m in out[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                q.append(m)
    if seen != len(nodes):
        raise ValidationError("task dependencies contain a cycle")


def plan(request: Mapping[str, Any], *, case_id: str, requester_permissions: frozenset, agents: AgentRegistry, tools: ToolRegistry,
         new_id=lambda: str(uuid.uuid4())) -> tuple:
    """Validate the request and return (normalised params to persist, [task dicts for create_engine_request]). Pure: no I/O.
    Raises ValidationError with a precise reason; nothing is partially accepted."""
    if not isinstance(request, Mapping) or set(request) - _REQ_KEYS:
        raise ValidationError("unknown request fields: " + ", ".join(sorted(set(request) - _REQ_KEYS)) if isinstance(request, Mapping) else "bad request")
    raw_tasks = request.get("tasks")
    if not isinstance(raw_tasks, list) or not 1 <= len(raw_tasks) <= MAX_TASKS_PER_REQUEST:
        raise ValidationError(f"tasks must be a list of 1..{MAX_TASKS_PER_REQUEST} entries")
    evidence = frozenset(_strs(request.get("evidence_ids"), "evidence_ids", MAX_EVIDENCE))
    targets = frozenset(t.strip().lower() for t in _strs(request.get("targets"), "targets", MAX_TARGETS))
    authorize = request.get("authorize_intrusive", False)
    if not isinstance(authorize, bool):
        raise ValidationError("authorize_intrusive must be a boolean")
    reason = request.get("authorization_reason", "")
    if not isinstance(reason, str) or len(reason) > 500:
        raise ValidationError("authorization_reason must be a string of at most 500 characters")
    scope = Scope(case_id, evidence, targets)
    nodes: list = []
    deps: dict = {}
    norm: list = []
    for i, t in enumerate(raw_tasks):
        if not isinstance(t, Mapping) or set(t) - _TASK_KEYS:
            raise ValidationError(f"task {i}: unknown fields")
        node = t.get("node")
        if not isinstance(node, str) or not NODE_RE.match(node):
            raise ValidationError(f"task {i}: invalid node name")
        if node in deps:
            raise ValidationError(f"duplicate node {node!r}")
        cap = t.get("capability")
        check_id(cap, f"task {node} capability", CAPABILITY_RE)
        inputs = t.get("inputs", {})
        if not isinstance(inputs, Mapping):
            raise ValidationError(f"task {node}: inputs must be an object")
        depends = _strs(t.get("depends_on"), f"task {node} depends_on", MAX_TASKS_PER_REQUEST)
        refs = t.get("input_refs", {}) or {}
        if not isinstance(refs, Mapping):
            raise ValidationError(f"task {node}: input_refs must be an object")
        for p, r in refs.items():
            if p in inputs:
                raise ValidationError(f"task {node}: parameter {p!r} is given both as a value and as a reference")
            if not isinstance(r, Mapping) or set(r) - {"node", "path"} or "node" not in r:
                raise ValidationError(f"task {node}: bad reference for {p!r}")
            if r["node"] not in depends:
                raise ValidationError(f"task {node}: reference to {r['node']!r} which is not a declared dependency")
            if not isinstance(r.get("path", ""), str):
                raise ValidationError(f"task {node}: bad reference path")
        cond = _check_condition(t.get("condition"), depends)
        tl = _strs(t.get("tools"), f"task {node} tools", 32)   # a size bound, as for permissions; every tool is still checked against the registry and its grants
        perms = _strs(t.get("permissions"), f"task {node} permissions", 32, PERMISSION_RE)
        nodes.append(node)
        deps[node] = depends
        norm.append((node, cap, dict(inputs), depends, {p: {"node": r["node"], "path": r.get("path", "")} for p, r in refs.items()}, cond, tl, perms,
                     t.get("timeout_s"), t.get("max_attempts")))
    for node in nodes:
        for d in deps[node]:
            if d not in deps:
                raise ValidationError(f"task {node}: unknown dependency {d!r}")
            if d == node:
                raise ValidationError(f"task {node} depends on itself")
    _check_dag(nodes, deps)

    lookup = tools.lookup()
    out_tasks: list = []
    for node, cap, inputs, depends, refs, cond, tl, perms, timeout, attempts in norm:
        cands = agents.discover(cap)
        if not cands:
            raise ValidationError(f"task {node}: no registered agent declares capability {cap!r}")
        cs = [a.spec.capability(cap) for a in cands]
        d = pol.decide_grant(requested_tools=frozenset(tl), requested_permissions=frozenset(perms), requester_permissions=requester_permissions,
                             intrusive_requested=authorize, authorization_reason=reason, scope=scope, tools_lookup=lookup)
        if not d.allowed:
            raise ValidationError(f"task {node}: grant refused ({d.code}): {d.reason}")
        cap_timeout = max(c.timeout_s for c in cs if c)
        cap_attempts = max(c.max_attempts for c in cs if c)
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= MAX_TASK_TIMEOUT_HARD_CAP_S:
                raise ValidationError(f"task {node}: timeout_s must be in (0, {MAX_TASK_TIMEOUT_HARD_CAP_S}]")
        if attempts is not None:
            if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= MAX_ATTEMPTS_HARD_CAP:
                raise ValidationError(f"task {node}: max_attempts must be 1..{MAX_ATTEMPTS_HARD_CAP}")
        eff_timeout = float(min(timeout if timeout is not None else cap_timeout, cap_timeout, MAX_TASK_TIMEOUT_HARD_CAP_S))
        eff_attempts = int(min(attempts if attempts is not None else cap_attempts, cap_attempts, MAX_ATTEMPTS_HARD_CAP))
        if not refs:                                       # fully literal inputs can be checked now; referenced ones are checked once resolved
            errs = [e for e in (agents.validate_task_input(a, cap, inputs) for a in cands)]
            if all(errs):
                raise ValidationError(f"task {node}: inputs invalid: " + "; ".join(errs[0]))
        grant = Grant(frozenset(tl), frozenset(perms), authorize and bool(tl) and any(lookup[x].intrusive for x in tl), reason if authorize else "")
        spec = {"inputs": inputs, "depends_on": depends, "input_refs": refs, "condition": cond, "scope": scope.as_dict(), "grant": grant.as_dict()}
        out_tasks.append({"id": new_id(), "node": node, "capability": cap, "spec": spec, "max_attempts": eff_attempts, "timeout_s": eff_timeout})
    params = {"tasks": [{"node": t["node"], "capability": t["capability"]} for t in out_tasks], "scope": scope.as_dict(),
              "authorize_intrusive": authorize, "authorization_reason": reason if authorize else ""}
    return params, out_tasks


SKIPPED = ("condition_not_met", "dependency_skipped")


def consolidate(request_status: str, tasks: list, *, request_id: str = "") -> dict:
    """One structured result for the whole request. Findings, hypotheses, observations and indicators are kept in separate lists and every item
    carries its source (node, task id, agent) so nothing is detached from where it came from.

    Aggregation rules (deterministic, order-independent):
      * items are de-duplicated by `item_id` (a content hash of kind, title, detail, severity, confidence, data and evidence basis): the same claim
        reported by several tasks is ONE item whose `source` is the first reporter (nodes sorted) and `also_from` lists the others. A finding and a
        hypothesis with the same wording are different items (the kind is part of the id); different data or different evidence are different items;
      * timeline events are de-duplicated by `event_id` the same way, then ordered by (normalized_utc, kind, event_id). Events whose timestamp could not
        be placed on the UTC timeline without an assumption go to `timeline_unplaced`, never into the ordered list;
      * a task the engine SKIPPED (its branch does not apply, or its dependency was skipped) is listed in `skipped`, not in `errors`."""
    out: dict = {"status": request_status, "tasks": {}, "findings": [], "hypotheses": [], "observations": [], "indicators": [],
                 "timeline": [], "timeline_unplaced": [], "correlations": [], "skipped": [], "evidence_refs": [], "warnings": [], "errors": [], "counts": {}}
    seen_refs = set()
    index: dict = {}
    counts: dict = {}
    events: dict = {}
    for t in sorted(tasks, key=lambda x: x["node"]):
        counts[t["state"]] = counts.get(t["state"], 0) + 1
        out["tasks"][t["node"]] = {"task_id": t["id"], "state": t["state"], "agent": t["agent_id"], "attempts": t["attempt"],
                                   "error_code": t["error_code"]}
        if t["state"] == "cancelled" and t["error_code"] in SKIPPED:
            out["skipped"].append({"node": t["node"], "reason": t["error_code"], "message": t["error_message"] or ""})
        elif t["error_code"] and t["state"] in ("failed", "timed_out", "cancelled"):
            out["errors"].append({"node": t["node"], "state": t["state"], "code": t["error_code"], "message": t["error_message"] or ""})
        res = (t.get("result") or {}).get("result")
        if not res:
            continue
        src = {"node": t["node"], "task_id": t["id"], "agent": t["agent_id"]}
        for it in res.get("items", []):
            bucket = {"finding": "findings", "hypothesis": "hypotheses", "observation": "observations"}[it["kind"]]
            key = it.get("item_id") or (bucket, it["title"])
            if key in index:
                index[key].setdefault("also_from", []).append(src)
                continue
            merged = {**it, "source": src}
            index[key] = merged
            out[bucket].append(merged)
        for ind in res.get("indicators", []):
            out["indicators"].append({**ind, "source": src})
        for ev in res.get("timeline", []):
            if ev["event_id"] in events:
                events[ev["event_id"]].setdefault("also_from", []).append(src)
            else:
                events[ev["event_id"]] = {**ev, "source": src}
        for ref in res.get("evidence_refs", []):
            k = (ref["evidence_id"], ref.get("sha256"), ref.get("locator"))
            if k not in seen_refs:
                seen_refs.add(k)
                out["evidence_refs"].append(ref)
        for w in res.get("warnings", []):
            out["warnings"].append({"node": t["node"], "warning": w})
    placed = sorted((e for e in events.values() if e["normalized_utc"] is not None), key=lambda e: (e["normalized_utc"], e["kind"], e["event_id"]))
    out["timeline"] = placed
    out["timeline_unplaced"] = sorted((e for e in events.values() if e["normalized_utc"] is None), key=lambda e: (e["source_timestamp"], e["event_id"]))
    out["counts"] = counts
    from .correlate import apply_correlations
    return apply_correlations(out, request_id=request_id)
