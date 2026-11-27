"""The tools and agents that exist TODAY. Nothing here is a placeholder:
  tools   evidence.describe, evidence.verify (re-hash the stored evidence), and one tool per integrated analysis adapter (exiftool, qpdf, sleuthkit...)
          which runs the existing, isolated adapter pipeline (`EvidenceService._run_analysis_as`: verify -> private copy -> isolated run -> verify -> record).
  agents  evidence.agent (describe / verify integrity) and analysis.agent (runs the adapter that declares the requested capability).
Specialist agents named in the roadmap (memory, network, malware, threat-intel, timeline, web, code, reporting) are NOT here."""
from __future__ import annotations

import json
from typing import Any, Mapping

from ..errors import AuthorizationError, EvidenceIntegrityError, NotFoundError, ToolUnavailableError, ValidationError
from .agents import Agent, AgentRegistry, AgentSpec, CapabilitySpec
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed, ToolUnavailable
from .results import EvidenceRef, Result
from .tools import AVAILABLE, UNAVAILABLE, ToolCall, ToolRegistry, ToolSpec

# integrated adapter -> the capability it fulfils. A new adapter is exposed to the engine by adding one line here.
ADAPTER_CAPABILITIES = {
    "exiftool": "file.metadata.extract",
    "qpdf": "pdf.structure.inspect",
    "sleuthkit": "disk.filesystem.inspect",
    "sleuthkit_mmls": "disk.partitions.list",
    "sleuthkit_fls_partition": "disk.partition.entries.list",
}
MAX_OBS = 200
_ID = {"type": "string", "minLength": 1, "maxLength": 128}
_SHA = {"type": "string", "minLength": 64, "maxLength": 64}


def _obj(props: dict, required: list) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


DESCRIBE_IN = _obj({"evidence_id": _ID}, ["evidence_id"])
DESCRIBE_OUT = _obj({"evidence_id": _ID, "filename": {"type": "string", "maxLength": 255}, "size_bytes": {"type": "integer"}, "sha256": _SHA,
                     "state": {"type": "string"}, "uploaded_at": {"type": "string"}}, ["evidence_id", "filename", "size_bytes", "sha256", "state"])
VERIFY_OUT = _obj({"evidence_id": _ID, "result": {"type": "string"}, "expected_sha256": _SHA, "computed_sha256": {"type": ["string", "null"]},
                   "state_after": {"type": "string"}, "detail": {"type": "string", "maxLength": 300}},
                  ["evidence_id", "result", "expected_sha256", "state_after"])
ANALYSIS_IN = _obj({"evidence_id": _ID, "partition_artifact_id": {"type": "string", "maxLength": 128}}, ["evidence_id"])
ANALYSIS_OUT = _obj({"run_id": _ID, "tool": {"type": "string"}, "tool_version": {"type": "string", "maxLength": 200},
                     "evidence_sha256_before": _SHA, "evidence_sha256_after": _SHA, "observation_count": {"type": "integer"},
                     "truncated": {"type": "boolean"},
                     "observations": {"type": "array", "maxItems": MAX_OBS, "items": _obj({"kind": {"type": "string"}, "key": {"type": "string"},
                                                                                           "value": {"type": "string", "maxLength": 2000}},
                                                                                          ["kind", "key", "value"])}},
                    ["run_id", "tool", "tool_version", "evidence_sha256_before", "evidence_sha256_after", "observation_count", "observations", "truncated"])


def _actor(call: ToolCall) -> str:
    return f"engine:{call.requested_by}"[:120]


def _guard(fn):
    """Translate service-layer errors into engine errors with stable codes (messages are bounded, never raw exceptions)."""
    def run(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        try:
            return fn(call, p)
        except EvidenceIntegrityError as e:
            raise ToolFailed(str(e)[:200], code="evidence_integrity")
        except ToolUnavailableError as e:
            raise ToolUnavailable(str(e)[:200])
        except (NotFoundError, AuthorizationError):
            raise ToolFailed("evidence not found in this case", code="evidence_not_found")
        except ValidationError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
    return run


def _in_case(svc: Any, call: ToolCall, evidence_id: str):
    rec = svc.repo.get_evidence(evidence_id)
    if rec.case_id != call.scope.case_id:
        raise NotFoundError("evidence not found")
    return rec


def register_builtin_tools(tools: ToolRegistry, svc: Any) -> None:
    def describe(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        r = _in_case(svc, call, p["evidence_id"])
        return {"evidence_id": r.id, "filename": r.original_filename, "size_bytes": r.size_bytes, "sha256": r.sha256, "state": r.state,
                "uploaded_at": r.uploaded_at}

    def verify(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        res = svc.verify_as(_actor(call), p["evidence_id"], "manual")
        return {"evidence_id": res.evidence_id, "result": res.result, "expected_sha256": res.expected_sha256, "computed_sha256": res.computed_sha256,
                "state_after": res.state_after, "detail": (res.detail or "")[:300]}

    tools.register(ToolSpec("evidence.describe", "Describe evidence", "1.0.0", "Recorded metadata of one evidence item of the case (no content access).",
                            DESCRIBE_IN, DESCRIBE_OUT, frozenset({"evidence.describe"}), _guard(describe), permissions=frozenset({"case.read"}),
                            evidence_params=("evidence_id",), timeout_s=10, restrictions={"reads_content": False, "network": "none", "shell": False}))
    tools.register(ToolSpec("evidence.verify", "Verify evidence integrity", "1.0.0",
                            "Re-hashes the stored evidence and compares with the SHA-256 recorded at ingest; records the check and quarantines on mismatch.",
                            DESCRIBE_IN, VERIFY_OUT, frozenset({"evidence.verify_integrity"}), _guard(verify),
                            permissions=frozenset({"evidence.verify"}), evidence_params=("evidence_id",), timeout_s=120,
                            restrictions={"reads_content": True, "network": "none", "shell": False}))

    for name in svc.registry.names():
        cap = ADAPTER_CAPABILITIES.get(name)
        if cap is None:
            continue
        adapter = svc.registry.get(name)

        def availability(name=name, adapter=adapter):
            if not svc.inprocess_analysis:
                return (UNAVAILABLE, "engine adapter tools run in-process only; worker-job execution is not implemented")
            if adapter.partition_input:
                return (UNAVAILABLE, "partition adapters run only as worker jobs on a selected partition; not available to the engine")
            try:
                info = adapter.probe()
            except ToolUnavailableError as e:
                return (UNAVAILABLE, str(e)[:200])
            return (AVAILABLE, f"{name} {info.version}")

        def execute(call: ToolCall, p: Mapping[str, Any], name=name) -> Mapping[str, Any]:
            if "partition_artifact_id" in p:
                raise ToolFailed("partition input is not supported by the engine adapter tool", code="unsupported_input")
            _in_case(svc, call, p["evidence_id"])
            run = svc._run_analysis_as(_actor(call), p["evidence_id"], name)
            if run.status != "completed":
                raise ToolFailed(f"{name} run {run.status}: {run.error}"[:250], code=f"analysis_{run.status}")
            obs = svc.repo.observations_for_run(run.id)
            return {"run_id": run.id, "tool": name, "tool_version": run.tool_version, "evidence_sha256_before": run.evidence_sha256_before,
                    "evidence_sha256_after": run.evidence_sha256_after, "observation_count": len(obs), "truncated": len(obs) > MAX_OBS,
                    "observations": [{"kind": o.kind, "key": o.key, "value": o.value[:2000]} for o in obs[:MAX_OBS]]}

        tools.register(ToolSpec(f"analysis.{name}", f"{name} analysis", "1.0.0",
                                f"Runs the isolated {name} adapter on a private copy of the evidence (verify, copy, isolated run, verify, record).",
                                ANALYSIS_IN, ANALYSIS_OUT, frozenset({cap}), _guard(execute),
                                permissions=frozenset({"analysis.run", "evidence.open_for_analysis"}), evidence_params=("evidence_id",),
                                timeout_s=adapter.limits.timeout_s + 60, availability=availability,
                                restrictions={"isolated": True, "network": "none", "shell": False, "input": "private copy"}))


class EvidenceAgent(Agent):
    spec = AgentSpec(
        "evidence.agent", "Evidence Agent", "1.0.0", "Reports recorded evidence metadata and re-verifies stored evidence against its ingest hash.",
        (CapabilitySpec("evidence.describe", "Recorded metadata of an evidence item", DESCRIBE_IN, _obj({"evidence": {"type": "object", "additionalProperties": True}},
                                                                                                    ["evidence"]), timeout_s=30),
         CapabilitySpec("evidence.verify_integrity", "Re-hash stored evidence and compare with the recorded SHA-256", DESCRIBE_IN,
                        _obj({"result": {"type": "string"}, "state_after": {"type": "string"}}, ["result", "state_after"]), timeout_s=180)),
        frozenset({"tool.invoke:evidence.describe", "tool.invoke:evidence.verify", "case.read", "evidence.verify"}))

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        if ctx.task.capability == "evidence.describe":
            out = ctx.tools.invoke("evidence.describe", {"evidence_id": ev}).output
            ref = EvidenceRef(ev, out["sha256"])
            r = Result("ok", f"Recorded metadata for {out['filename']}", output={"evidence": dict(out)}, evidence_refs=[ref])
            r.observation("recorded evidence metadata", basis=[ref], data={"size_bytes": out["size_bytes"], "state": out["state"]})
            return r
        out = ctx.tools.invoke("evidence.verify", {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["expected_sha256"])
        r = Result("ok", f"Integrity check: {out['result']}", output={"result": out["result"], "state_after": out["state_after"]}, evidence_refs=[ref])
        if out["result"] == "match":
            r.finding("Stored evidence matches its recorded SHA-256", basis=[ref], severity="info", confidence=1.0,
                      data={"sha256": out["expected_sha256"], "state": out["state_after"]})
        else:
            r.finding(f"Stored evidence integrity check: {out['result']}", basis=[ref], severity="high", confidence=1.0,
                      data={"expected_sha256": out["expected_sha256"], "computed_sha256": out["computed_sha256"], "state": out["state_after"],
                            "detail": out["detail"]})
        return r


class AnalysisAgent(Agent):
    def __init__(self, svc: Any, tools: ToolRegistry) -> None:
        self._tools = tools
        caps = []
        perms = {"analysis.run", "evidence.open_for_analysis"}
        self._tool_for: dict = {}
        for name in svc.registry.names():
            cap = ADAPTER_CAPABILITIES.get(name)
            if cap is None or svc.registry.get(name).partition_input:
                continue
            adapter = svc.registry.get(name)
            caps.append(CapabilitySpec(cap, f"Run the {name} adapter and report what it extracted", _obj({"evidence_id": _ID}, ["evidence_id"]),
                                       _obj({"run_id": {"type": "string"}, "tool": {"type": "string"}, "observation_count": {"type": "integer"}},
                                            ["run_id", "tool", "observation_count"]), timeout_s=adapter.limits.timeout_s + 90))
            perms.add(f"tool.invoke:analysis.{name}")
            self._tool_for[cap] = f"analysis.{name}"
        if not caps:
            raise ValidationError("no integrated analysis adapter can be exposed to the engine")
        self.spec = AgentSpec("analysis.agent", "File Analysis Agent", "1.0.0",
                              "Runs the integrated, isolated analysis adapters and reports their observations with provenance.", tuple(caps),
                              frozenset(perms))

    def accepts(self, task: Task) -> None:
        tool = self._tool_for[task.capability]
        st = self._tools.status(tool)
        if st["status"] == UNAVAILABLE:
            raise TaskRejected(f"{tool} is unavailable: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        tool = self._tool_for[ctx.task.capability]
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke(tool, {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["evidence_sha256_before"])
        r = Result("ok" if not out["truncated"] else "partial", f"{out['tool']} reported {out['observation_count']} observations",
                   output={"run_id": out["run_id"], "tool": out["tool"], "observation_count": out["observation_count"]}, evidence_refs=[ref])
        for o in out["observations"]:
            r.observation(f"{o['kind']}: {o['key']}", basis=[ref], data={"kind": o["kind"], "key": o["key"], "value": o["value"]})
        if out["truncated"]:
            r.warnings.append(f"only the first {MAX_OBS} of {out['observation_count']} observations are included; the full set is in analysis run {out['run_id']}")
        if out["evidence_sha256_before"] != out["evidence_sha256_after"]:
            r.warnings.append("evidence hash differs before/after the run")
        return r


def default_engine(svc: Any) -> tuple:
    """(AgentRegistry, ToolRegistry) for a service: only what is really implemented; tools whose binary is missing show as unavailable."""
    tools = ToolRegistry()
    register_builtin_tools(tools, svc)
    agents = AgentRegistry()
    agents.register(EvidenceAgent())
    agents.register(AnalysisAgent(svc, tools))
    return agents, tools
