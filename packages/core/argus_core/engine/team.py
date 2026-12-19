"""A fixed, read-only review graph. Only completed dependencies supply records."""
from . import advisor
from .agents import Agent, AgentSpec, CapabilitySpec
from .results import Result
from .tools import ToolSpec
from ..hunting import IOC_TYPES

ROLES = {
    "hunting": ("Threat hunter", "Match library hunts to available record types."),
    "incident": ("Incident analyst", "Recommend response playbooks from recorded findings."),
    "endpoint": ("Endpoint analyst", "Propose approved collection profiles for observed platforms."),
    "intel": ("Indicator analyst", "Check offline indicator import eligibility without enrichment."),
}
JOIN_CAPS = frozenset({"review.dispatch", "review.brief"} | {"review." + k for k in ROLES})
EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}
OBJECT = {"type": "object", "additionalProperties": True}
TASK_RESULT = {"type": "object", "properties": {"count": {"type": "integer", "minimum": 0},
               "recommendations": {"type": "array", "items": OBJECT}}, "required": ["count", "recommendations"],
               "additionalProperties": False}


def review_tasks(analysis):
    deps = [t["node"] for t in analysis]
    tasks = [{"node": "team.dispatch", "capability": "review.dispatch", "depends_on": deps}]
    for role in ROLES:
        tasks.append({"node": "team." + role, "capability": "review." + role,
                      "tools": ["catalog." + role], "depends_on": ["team.dispatch", *deps],
                      "condition": {"node": "team.dispatch", "path": "/output/" + role, "equals": True}})
    tasks.append({"node": "team.brief", "capability": "review.brief", "depends_on": [t["node"] for t in tasks]})
    return tasks


def ready_to_review(task, dependencies):
    """Only the new read-only joins may ignore inapplicable branches. No failed, pending or referenced input qualifies."""
    if task["capability"] not in JOIN_CAPS or task["spec"]["input_refs"]:
        return False
    return any(t["state"] == "completed" for t in dependencies) and all(
        t["state"] == "completed" or (t["state"] == "cancelled" and t["error_code"] in ("condition_not_met", "dependency_skipped"))
        for t in dependencies)


def _records(ctx):
    result = {"findings": [], "observations": [], "indicators": [], "timeline": []}
    for dep in ctx.deps.values():
        for item in dep.get("items", []):
            if item["kind"] in ("finding", "observation"):
                result[item["kind"] + "s"].append(item)
        for key in ("timeline", "indicators"):
            result[key].extend(dep.get(key, []))
    return result


class Executive(Agent):
    spec = AgentSpec("executive.agent", "Executive coordinator", "1.0.0",
                     "Assigns applicable reviews and combines their proposals. Cannot authorize or run response actions.",
                     (CapabilitySpec("review.dispatch", "Assign review roles from recorded data", EMPTY,
                                     {"type": "object", "properties": {k: {"type": "boolean"} for k in ROLES},
                                      "required": list(ROLES), "additionalProperties": False}),
                      CapabilitySpec("review.brief", "Summarize review counts by role", EMPTY, OBJECT)))

    def run(self, ctx):
        if ctx.task.capability == "review.dispatch":
            data = _records(ctx)
            records = bool(data["findings"] or data["observations"] or data["timeline"])
            decisions = {"hunting": records, "incident": bool(data["findings"]),
                         "endpoint": records, "intel": bool(data["indicators"])}
            return Result("ok", "Rule-based specialist assignment", output=decisions)
        counts = {role: ctx.deps["team." + role]["output"]["count"] for role in ROLES if "team." + role in ctx.deps}
        return Result("ok", "Proposal counts only. No response actions executed.", output={"counts": counts})


class Specialist(Agent):
    def __init__(self, role):
        self.role = role
        title, desc = ROLES[role]
        self.spec = AgentSpec("review." + role + ".agent", title, "1.0.0", desc,
                              (CapabilitySpec("review." + role, desc, EMPTY, TASK_RESULT),),
                              frozenset({"tool.invoke:catalog." + role}))

    def run(self, ctx):
        data = _records(ctx)
        catalog = ctx.tools.invoke("catalog." + self.role, {}).output
        if self.role == "incident":
            rows = advisor.propose_playbooks(data, catalog)
        elif self.role == "intel":
            iocs = advisor.propose_iocs(data)
            rows = [{"kind": "offline_import", "indicators": iocs["count"], "truncated": iocs["truncated"],
                     "supported_types": catalog["types"], "proposed_only": True}] if iocs["count"] else []
        else:
            records = advisor._records(data, ctx.task.request_id)
            rows = advisor.propose_hunts(records, catalog) if self.role == "hunting" else advisor.propose_collections(records, catalog)
        return Result("ok", f"{len(rows)} proposal(s) for examiner review", output={"count": len(rows), "recommendations": rows})


def _catalog(svc, role):
    # Positive projection only. No profiles' acquisition paths, command lines, credentials or case data.
    if role == "intel":
        return {"types": list(IOC_TYPES)}
    if role == "hunting":
        return {k: {"hunt": {f: v["hunt"][f] for f in ("id", "title", "attack", "requires")}}
                for k, v in svc.hunt_library_entries().items()}
    if role == "incident":
        catalog = {}
        for k, v in svc.playbooks().items():
            pb = v["playbook"]
            catalog[k] = {"playbook": {**{f: pb[f] for f in ("id", "title", "categories")},
                                       "steps": [{"id": s["id"], "requires_approval": bool(s.get("requires_approval"))}
                                                 for s in pb["steps"]]}}
        return catalog
    fields = ("id", "title", "platform", "requires_approval", "max_files", "max_total_bytes")
    return {k: {"profile": {f: v["profile"][f] for f in fields}} for k, v in svc.collection_catalog().items()}


def register(agents, tools, svc):
    agents.register(Executive())
    for role, (name, desc) in ROLES.items():
        tools.register(ToolSpec("catalog." + role, name + " catalogue", "1.0.0", desc, EMPTY, OBJECT,
                                frozenset({"review." + role}), lambda call, params, key=role: _catalog(svc, key),
                                restrictions={"network": "none", "shell": False, "read_only": True}))
        agents.register(Specialist(role))
