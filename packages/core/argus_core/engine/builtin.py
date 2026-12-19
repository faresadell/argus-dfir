"""The tools and agents that exist TODAY. Nothing here is a placeholder:
  tools   evidence.describe, evidence.verify (re-hash the stored evidence), and one tool per integrated analysis adapter (exiftool, qpdf, sleuthkit...)
          which runs the existing, isolated adapter pipeline (`EvidenceService._run_analysis_as`: verify -> private copy -> isolated run -> verify -> record).
  agents  evidence.agent (describe / verify integrity) and analysis.agent (runs the adapter that declares the requested capability).
Specialist agents named in the roadmap (memory, network, malware, threat-intel, timeline, web, code, reporting) are NOT here."""
from __future__ import annotations

import re
import time
from typing import Any, Mapping, Optional

from ..auth import Permission
from ..errors import AuthorizationError, EvidenceIntegrityError, NotFoundError, QueueFullError, ToolUnavailableError, ValidationError
from .classify import CLOUD_TYPES, DOCUMENT_TYPES, EMAIL_TYPES, EVIDENCE_TYPES, LINUX_TYPES, NETLOG_TYPES, WINDOWS_TYPES
from .agents import Agent, AgentRegistry, AgentSpec, CapabilitySpec
from .contracts import SHUTDOWN_REASON, ExecutionContext, Task, TaskCancelled, TaskRejected, TaskTimedOut, ToolFailed, ToolUnavailable, TransientError
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, UNAVAILABLE, ToolCall, ToolRegistry, ToolSpec

# integrated adapter -> the capability it fulfils. A new adapter is exposed to the engine by adding one line here.
ADAPTER_CAPABILITIES = {
    "exiftool": "file.metadata.extract",
    "qpdf": "pdf.structure.inspect",
    "sleuthkit": "disk.filesystem.inspect",
    "sleuthkit_mmls": "disk.partitions.list",
    "sleuthkit_fls_partition": "disk.partition.entries.list",
}
MAX_OBS = 200
MAX_PARTITIONS = 64
WORKER_WAIT_S = 300.0          # allowance for queueing on top of the adapter's own run limit(s)
POLL_MIN_S, POLL_MAX_S = 0.1, 1.0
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
CLASSIFY_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "size_bytes": {"type": "integer"}, "bytes_read": {"type": "integer"},
                     "evidence_type": {"type": "string", "enum": list(EVIDENCE_TYPES)}, "signature": {"type": "string", "maxLength": 60},
                     "detail": {"type": "string", "maxLength": 300}},
                    ["evidence_id", "evidence_sha256", "size_bytes", "bytes_read", "evidence_type", "signature", "detail"])
STAMPS_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "count": {"type": "integer"}, "truncated": {"type": "boolean"}, "graph_run_id": {"type": "string"},
                   "timestamps": {"type": "array", "maxItems": 200, "items": _obj({
                       "artifact_id": _ID, "type": {"type": "string"}, "run_id": {"type": "string"}, "freshness": {"type": "string"},
                       "tool": {"type": "string"}, "tool_version": {"type": "string"}, "record_ref": {"type": "string"},
                       "time": {"type": "object", "additionalProperties": True}, "attrs": {"type": "object", "additionalProperties": True}},
                       ["artifact_id", "type", "run_id", "freshness", "tool", "tool_version", "record_ref", "time", "attrs"])}},
                  ["evidence_id", "evidence_sha256", "count", "truncated", "graph_run_id", "timestamps"])
MAX_TIMESTAMPS = 200
ANALYSIS_IN = _obj({"evidence_id": _ID}, ["evidence_id"])
ANALYSIS_PART_IN = _obj({"evidence_id": _ID, "partition_artifact_id": {"type": "string", "minLength": 1, "maxLength": 128},
                         "partition_start_sector": {"type": "integer", "minimum": 0, "maximum": 4294967295}},
                        ["evidence_id", "partition_artifact_id"])
DISCOVER_IN = _obj({"evidence_id": _ID, "graph_run_id": {"type": "string", "minLength": 1, "maxLength": 128}}, ["evidence_id"])
GRAPH_IN = _obj({"evidence_id": _ID}, ["evidence_id"])
GRAPH_OUT = _obj({"request_id": _ID, "run_id": _ID, "state": {"type": "string"}, "case_id": _ID, "counts": {"type": "object"},
                  "input_digest": {"type": "string"}, "evidence_id": _ID, "evidence_sha256": {"type": "string"}, "evidence_partition_artifacts": {"type": "integer"}},
                 ["request_id", "run_id", "state", "case_id", "counts", "evidence_id", "evidence_sha256", "evidence_partition_artifacts"])
PARTITIONS_OUT = _obj({"evidence_id": _ID, "evidence_sha256": {"type": "string"}, "count": {"type": "integer"},
                       "graph_run_id": {"type": "string"}, "partitions": {"type": "array", "maxItems": 64, "items": _obj({
                           "artifact_id": _ID, "table": {"type": "integer"}, "entry": {"type": "integer"}, "start_sector": {"type": "integer"},
                           "length_sectors": {"type": "integer"}, "end_sector": {"type": "integer"}, "type_code": {"type": "integer"},
                           "freshness": {"type": "string"}, "run_id": {"type": "string"}},
                           ["artifact_id", "table", "entry", "start_sector", "length_sectors", "end_sector", "type_code", "freshness", "run_id"])}},
                      ["evidence_id", "evidence_sha256", "count", "partitions"])
ANALYSIS_OUT = _obj({"run_id": _ID, "tool": {"type": "string"}, "tool_version": {"type": "string", "maxLength": 200},
                     "evidence_sha256_before": _SHA, "evidence_sha256_after": _SHA, "observation_count": {"type": "integer"},
                     "truncated": {"type": "boolean"}, "execution": {"type": "string", "enum": ["inprocess", "worker"]}, "job_id": {"type": "string"},
                     "observations": {"type": "array", "maxItems": MAX_OBS, "items": _obj({"kind": {"type": "string"}, "key": {"type": "string"},
                                                                                           "value": {"type": "string", "maxLength": 2000}},
                                                                                          ["kind", "key", "value"])}},
                    ["run_id", "tool", "tool_version", "evidence_sha256_before", "evidence_sha256_after", "observation_count", "observations", "truncated", "execution"])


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
    def classify(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        return svc._classify_as(_actor(call), p["evidence_id"])

    tools.register(ToolSpec("evidence.classify", "Classify evidence type", "1.0.0",
                            "Names an evidence item's type (pdf, disk_image, unknown) from the signature in its first 2 KiB. Read-only, bounded, audited; "
                            "a signature is not an analysis: the type-specific tools remain the authority.",
                            DESCRIBE_IN, CLASSIFY_OUT, frozenset({"evidence.classify"}), _guard(classify),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=30,
                            restrictions={"reads_content": True, "max_bytes": 2048, "network": "none", "shell": False}))
    tools.register(ToolSpec("evidence.verify", "Verify evidence integrity", "1.0.0",
                            "Re-hashes the stored evidence and compares with the SHA-256 recorded at ingest; records the check and quarantines on mismatch.",
                            DESCRIBE_IN, VERIFY_OUT, frozenset({"evidence.verify_integrity"}), _guard(verify),
                            permissions=frozenset({"evidence.verify"}), evidence_params=("evidence_id",), timeout_s=120,
                            restrictions={"reads_content": True, "network": "none", "shell": False}))

    def partitions(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        """Usable `disk_partition` artifacts of one evidence item, read from the REAL evidence graph (written by the worker from mmls observations).
        Nothing is computed or invented here: no graph run / no artifact means an empty list."""
        from ..analysis import partition as P
        from ..graph.freshness import Freshness
        rec = _in_case(svc, call, p["evidence_id"])
        try:
            svc._actor_may(call.requested_by, Permission.GRAPH_READ, call.scope.case_id)
        except AuthorizationError as e:
            raise ToolFailed(str(e)[:200], code="requester_not_authorized")
        gid = p.get("graph_run_id", "")
        if gid:                                                      # a dependency's output reference: it must be a real, successful run of THIS case
            try:
                gr = svc.repo.get_graph_run(gid)
            except NotFoundError:
                raise ToolFailed("graph run not found", code="invalid_input")
            if gr.case_id != rec.case_id or gr.status != "succeeded":
                raise ToolFailed("graph run is not a successful run of this case", code="invalid_input")
        fresh = Freshness(svc.repo, rec.case_id)
        rows = []
        for a in svc.repo.artifacts_for_case(rec.case_id, type="disk_partition", evidence_id=rec.id):
            try:
                at = P.validate_attrs(a.attrs)
            except P.PartitionRejected:
                continue                                   # a malformed artifact is never offered for analysis
            st = fresh.artifact(a)["status"]
            if st not in ("current", "stale"):
                continue
            rows.append({"artifact_id": a.id, "table": at["table"], "entry": at["entry"], "start_sector": at["start_sector"],
                         "length_sectors": at["length_sectors"], "end_sector": at["end_sector"], "type_code": at["type_code"],
                         "freshness": st, "run_id": a.run_id or ""})
        rows.sort(key=lambda r: (r["table"], r["entry"], r["artifact_id"]))
        return {"evidence_id": rec.id, "evidence_sha256": rec.sha256, "count": len(rows), "graph_run_id": gid, "partitions": rows[:MAX_PARTITIONS]}

    tools.register(ToolSpec("graph.partitions", "List partition artifacts", "1.0.0",
                            "Lists the current, valid disk_partition artifacts of one evidence item from the evidence graph (read-only; no evidence content access).",
                            DISCOVER_IN, PARTITIONS_OUT, frozenset({"disk.partitions.discover"}), _guard(partitions),
                            permissions=frozenset({"graph.read"}), evidence_params=("evidence_id",), timeout_s=30,
                            restrictions={"reads_content": False, "network": "none", "shell": False}))

    def timestamps(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        """Artifacts that carry a time block (as normalised by the graph worker from real tool observations), current or stale only. Read-only: nothing is
        computed, parsed or invented here, and no evidence content is read."""
        from ..graph.freshness import Freshness
        rec = _in_case(svc, call, p["evidence_id"])
        try:
            svc._actor_may(call.requested_by, Permission.GRAPH_READ, call.scope.case_id)
        except AuthorizationError as e:
            raise ToolFailed(str(e)[:200], code="requester_not_authorized")
        gid = p.get("graph_run_id", "")
        if gid:
            try:
                gr = svc.repo.get_graph_run(gid)
            except NotFoundError:
                raise ToolFailed("graph run not found", code="invalid_input")
            if gr.case_id != rec.case_id or gr.status != "succeeded":
                raise ToolFailed("graph run is not a successful run of this case", code="invalid_input")
        fresh = Freshness(svc.repo, rec.case_id)
        rows = []
        for a in svc.repo.artifacts_for_case(rec.case_id, evidence_id=rec.id):
            if not a.time:
                continue
            st = fresh.artifact(a)["status"]
            if st not in ("current", "stale"):
                continue
            rows.append({"artifact_id": a.id, "type": a.type, "run_id": a.run_id or "", "freshness": st, "tool": a.tool, "tool_version": a.tool_version,
                         "record_ref": a.record_ref or "", "time": dict(a.time), "attrs": dict(a.attrs)})
        rows.sort(key=lambda r: (r["time"].get("utc") or "~", r["type"], r["artifact_id"]))
        return {"evidence_id": rec.id, "evidence_sha256": rec.sha256, "count": len(rows), "truncated": len(rows) > MAX_TIMESTAMPS, "graph_run_id": gid,
                "timestamps": rows[:MAX_TIMESTAMPS]}

    tools.register(ToolSpec("graph.timestamps", "List timestamp artifacts", "1.0.0",
                            "Lists the current timestamp-bearing artifacts of one evidence item from the evidence graph (read-only; no evidence content access).",
                            DISCOVER_IN, STAMPS_OUT, frozenset({"timeline.build"}), _guard(timestamps),
                            permissions=frozenset({"graph.read"}), evidence_params=("evidence_id",), timeout_s=30,
                            restrictions={"reads_content": False, "network": "none", "shell": False}))

    def graph_compute(call: ToolCall, p: Mapping[str, Any]) -> Mapping[str, Any]:
        """Asks the EXISTING graph pipeline to correlate the case (the API only records a request; the graph worker computes). Case-wide by nature;
        `evidence_id` scopes the engine task and the provenance. Adopts a request this task already made (retry/recovery) or an identical pending one."""
        rec = _in_case(svc, call, p["evidence_id"])
        actor, emit = call.requested_by, (call.emit or (lambda e, d: None))
        try:
            svc._actor_may(actor, Permission.GRAPH_REQUEST, rec.case_id)
        except AuthorizationError as e:
            raise ToolFailed(str(e)[:200], code="requester_not_authorized")
        rid = None
        prior = [e["details"] for e in (svc.repo.engine_task_events(call.task_id) if call.task_id else []) if e["event"] == "tool.graph_requested"]
        if prior:
            if svc.repo.graph_request_state(prior[-1]["request_id"])["state"] != "failed":
                rid = prior[-1]["request_id"]
                emit("tool.graph_adopted", {"request_id": rid})
        if rid is None:
            try:
                rid = svc._request_graph_as(actor, rec.case_id)["request"].id
            except QueueFullError as e:
                raise TransientError(str(e)[:200], code="queue_full")
            except (ValidationError, NotFoundError, AuthorizationError) as e:
                raise ToolFailed(str(e)[:200], code="invalid_input")
            emit("tool.graph_requested", {"request_id": rid, "case_id": rec.case_id})
        delay = POLL_MIN_S
        while True:
            if call.cancel.cancelled:
                emit("tool.graph_wait_abandoned", {"request_id": rid, "note": "graph requests are not cancellable: it stays queued and the worker may still run it"})
                raise TaskCancelled(call.cancel.reason or "cancelled")
            st = svc.repo.graph_request_state(rid)
            if st["state"] == "succeeded":
                break
            if st["state"] == "failed":
                errs = [r.error for r in svc.repo.graph_runs_for_case(rec.case_id) if r.request_id == rid and r.status == "failed"]
                raise ToolFailed(f"graph computation failed after {st['failed_attempts']} attempt(s): {(errs[-1] if errs else 'unknown')[:150]}", code="graph_failed")
            if time.monotonic() >= call.deadline - 0.5:
                emit("tool.graph_wait_abandoned", {"request_id": rid, "note": "timeout; the request stays queued"})
                raise TaskTimedOut(f"graph request {rid} did not finish in time")
            call.cancel.wait(delay)
            delay = min(delay * 1.5, POLL_MAX_S)
        run = st["run"]
        n = len(svc.repo.artifacts_for_case(rec.case_id, type="disk_partition", evidence_id=rec.id))
        return {"request_id": rid, "run_id": run.id, "state": "succeeded", "case_id": rec.case_id, "counts": {k: int(v) for k, v in run.counts.items() if isinstance(v, int)},
                "input_digest": run.input_digest, "evidence_id": rec.id, "evidence_sha256": rec.sha256, "evidence_partition_artifacts": n}

    tools.register(ToolSpec("graph.compute", "Compute the evidence graph", "1.0.0",
                            "Requests the case's evidence-graph computation from the existing graph pipeline and waits (bounded) for the worker's recorded run. "
                            "Requests are shared when an identical one is pending and cannot be cancelled once queued.",
                            GRAPH_IN, GRAPH_OUT, frozenset({"graph.compute"}), _guard(graph_compute), permissions=frozenset({"graph.request"}),
                            evidence_params=("evidence_id",), timeout_s=600,
                            availability=lambda: svc.engine_graph_state(),
                            restrictions={"reads_content": False, "network": "none", "shell": False, "execution": "graph worker"}))

    for name in svc.registry.names():
        cap = ADAPTER_CAPABILITIES.get(name)
        if cap is None:
            continue
        adapter = svc.registry.get(name)
        partition = bool(adapter.partition_input)

        def availability(name=name):
            return svc.engine_tool_state(name)

        def execute(call: ToolCall, p: Mapping[str, Any], name=name, partition=partition) -> Mapping[str, Any]:
            mode = svc.engine_adapter_mode
            if mode == "disabled":
                raise ToolUnavailable("engine adapter execution is disabled by deployment policy", code="disabled_by_policy")
            _in_case(svc, call, p["evidence_id"])
            if mode == "inprocess":
                if partition:
                    raise ToolFailed("partition adapters run only as worker jobs", code="unsupported_input")
                run = svc._run_analysis_as(_actor(call), p["evidence_id"], name)
                return _analysis_output(svc, run, name, "inprocess", None)
            return _via_worker(svc, call, p, name, partition)

        wait_s = adapter.limits.timeout_s * max(1, svc.job_max_attempts) + WORKER_WAIT_S
        tools.register(ToolSpec(f"analysis.{name}", f"{name} analysis", "1.1.0",
                                f"Runs the isolated {name} adapter on a private copy of the evidence: through the durable worker queue in API deployments, "
                                "in-process in CLI/dev deployments (verify, copy, isolated run, verify, record).",
                                ANALYSIS_PART_IN if partition else ANALYSIS_IN, ANALYSIS_OUT, frozenset({cap}), _guard(execute),
                                permissions=frozenset({"analysis.run", "evidence.open_for_analysis"}), evidence_params=("evidence_id",),
                                timeout_s=min(wait_s, 600.0), availability=availability,
                                restrictions={"isolated": True, "network": "none", "shell": False, "input": "private copy",
                                              "execution": "worker queue or in-process, by deployment"}))


def _analysis_output(svc: Any, run: Any, name: str, execution: str, job_id: Optional[str]) -> Mapping[str, Any]:
    if run.status != "completed":
        raise ToolFailed(f"{name} run {run.status}: {run.error}"[:250], code=f"analysis_{run.status}")
    obs = svc.repo.observations_for_run(run.id)
    out = {"run_id": run.id, "tool": name, "tool_version": run.tool_version, "evidence_sha256_before": run.evidence_sha256_before,
           "evidence_sha256_after": run.evidence_sha256_after, "observation_count": len(obs), "truncated": len(obs) > MAX_OBS,
           "observations": [{"kind": o.kind, "key": o.key, "value": o.value[:2000]} for o in obs[:MAX_OBS]], "execution": execution}
    if job_id:
        out["job_id"] = job_id
    return out


def _prior_job(svc: Any, call: ToolCall, name: str, evidence_id: str, partition: Optional[str]) -> Optional[dict]:
    """The latest job THIS task already submitted for the same (tool, evidence, partition): a retry or a recovery after a crash must adopt it,
    not start a second execution."""
    if not call.task_id:
        return None
    for e in reversed(svc.repo.engine_task_events(call.task_id)):
        d = e["details"]
        if e["event"] == "tool.job_submitted" and d.get("tool") == name and d.get("evidence_id") == evidence_id and d.get("partition") == partition:
            return d
    return None


def _via_worker(svc: Any, call: ToolCall, p: Mapping[str, Any], name: str, partition: bool) -> Mapping[str, Any]:
    ev, part = p["evidence_id"], p.get("partition_artifact_id")
    actor = call.requested_by                    # the JOB belongs to the requesting user: the worker re-verifies that user at its own boundary
    emit = call.emit or (lambda e, d: None)
    try:
        svc._actor_may(actor, Permission.ANALYSIS_RUN, call.scope.case_id)
    except AuthorizationError as e:
        raise ToolFailed(str(e)[:200], code="requester_not_authorized")
    job_id: Optional[str] = None
    ours = False
    prior = _prior_job(svc, call, name, ev, part)
    if prior is not None:
        view = svc.repo.get_job(prior["job_id"])
        if view.status in ("queued", "running", "cancelling", "succeeded"):
            job_id, ours = prior["job_id"], bool(prior.get("created"))
            emit("tool.job_adopted", {"tool": name, "job_id": job_id, "state": view.status})
    if job_id is None:
        try:
            view, created = svc._submit_analysis_as(actor, ev, name, part)
        except QueueFullError as e:
            raise TransientError(str(e)[:200], code="queue_full")
        except ToolUnavailableError as e:                                      # every worker reports the binary missing: nothing is queued
            raise ToolFailed(str(e)[:200], code="tool_unavailable")
        except (ValidationError, NotFoundError, AuthorizationError, EvidenceIntegrityError) as e:      # e.g. a partition artifact of another case / evidence / not current
            raise ToolFailed(str(e)[:200], code="invalid_input")
        job_id, ours = view.job.id, created
        emit("tool.job_submitted", {"tool": name, "job_id": job_id, "created": created, "evidence_id": ev, "partition": part})

    def cancel_ours(reason: str) -> None:
        if not ours or call.cancel.reason == SHUTDOWN_REASON:
            return                                # a runner shutdown leaves the job for the next runner to adopt; an identical job another request owns is never cancelled by us
        try:
            svc._cancel_job_as(f"engine:{actor}"[:120], job_id)
            emit("tool.job_cancel_requested", {"job_id": job_id, "reason": reason})
        except (ValidationError, NotFoundError):
            pass                                  # already finished

    delay = POLL_MIN_S
    stop_at = call.deadline - 0.5                 # leave time to cancel the job before the registry abandons this thread
    while True:
        if call.cancel.cancelled:
            cancel_ours("task cancelled")
            raise TaskCancelled(call.cancel.reason or "cancelled")
        view = svc.repo.get_job(job_id)
        if view.status == "succeeded":
            break
        if view.status in ("failed", "cancelled"):
            reason = str((view.detail or {}).get("reason", view.state))[:100]
            raise ToolFailed(f"worker job {view.status}: {reason}", code="worker_job_failed" if view.status == "failed" else "worker_job_cancelled")
        if time.monotonic() >= stop_at:
            cancel_ours("task timeout")
            raise TaskTimedOut(f"worker job {job_id} did not finish in time (state {view.status})")
        call.cancel.wait(delay)
        delay = min(delay * 1.5, POLL_MAX_S)
    if not view.run_id:
        raise ToolFailed("worker job succeeded without a recorded run", code="worker_job_incomplete")
    return _analysis_output(svc, svc.repo.get_run(view.run_id), name, "worker", job_id)


class EvidenceAgent(Agent):
    spec = AgentSpec(
        "evidence.agent", "Evidence Agent", "1.0.0", "Reports recorded evidence metadata and re-verifies stored evidence against its ingest hash.",
        (CapabilitySpec("evidence.describe", "Recorded metadata of an evidence item", DESCRIBE_IN, _obj({"evidence": {"type": "object", "additionalProperties": True}},
                                                                                                    ["evidence"]), timeout_s=30),
         CapabilitySpec("evidence.classify", "Name the evidence type (pdf / disk_image / unknown) from its signature", DESCRIBE_IN,
                        _obj({"evidence_type": {"type": "string", "enum": list(EVIDENCE_TYPES)}, "signature": {"type": "string"},
                              "detail": {"type": "string"}, "family": {"type": "string"}}, ["evidence_type", "signature", "detail"]), timeout_s=30),
         CapabilitySpec("evidence.verify_integrity", "Re-hash stored evidence and compare with the recorded SHA-256", DESCRIBE_IN,
                        _obj({"result": {"type": "string"}, "state_after": {"type": "string"}}, ["result", "state_after"]), timeout_s=180)),
        frozenset({"tool.invoke:evidence.describe", "tool.invoke:evidence.verify", "tool.invoke:evidence.classify", "case.read", "evidence.verify",
                   "evidence.open_for_analysis"}))

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        if ctx.task.capability == "evidence.describe":
            out = ctx.tools.invoke("evidence.describe", {"evidence_id": ev}).output
            ref = EvidenceRef(ev, out["sha256"])
            r = Result("ok", f"Recorded metadata for {out['filename']}", output={"evidence": dict(out)}, evidence_refs=[ref])
            r.observation("recorded evidence metadata", basis=[ref], data={"size_bytes": out["size_bytes"], "state": out["state"]})
            return r
        if ctx.task.capability == "evidence.classify":
            out = ctx.tools.invoke("evidence.classify", {"evidence_id": ev}).output
            ref = EvidenceRef(ev, out["evidence_sha256"])
            r = Result("ok", f"Signature classification: {out['evidence_type']}", output={"evidence_type": out["evidence_type"], "signature": out["signature"],
                                                                                         "detail": out["detail"], "family": "windows_artifact" if out["evidence_type"] in WINDOWS_TYPES else "document" if out["evidence_type"] in DOCUMENT_TYPES else "linux_artifact" if out["evidence_type"] in LINUX_TYPES else "cloud_log" if out["evidence_type"] in CLOUD_TYPES else "email" if out["evidence_type"] in EMAIL_TYPES else "network_log" if out["evidence_type"] in NETLOG_TYPES else out["evidence_type"]},
                       evidence_refs=[ref])
            r.observation(f"evidence signature: {out['evidence_type']} ({out['signature']})", basis=[ref],
                          data={"detail": out["detail"], "bytes_read": out["bytes_read"], "size_bytes": out["size_bytes"]})
            if out["evidence_type"] == "unknown":
                r.warnings.append("no supported signature: only metadata and integrity checks apply; no type-specific tool is planned for this item")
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
        self._partition_caps: set = set()
        for name in svc.registry.names():
            cap = ADAPTER_CAPABILITIES.get(name)
            if cap is None:
                continue
            adapter = svc.registry.get(name)
            part = bool(adapter.partition_input)
            caps.append(CapabilitySpec(cap, f"Run the {name} adapter and report what it extracted", ANALYSIS_PART_IN if part else ANALYSIS_IN,
                                       _obj({"run_id": {"type": "string"}, "tool": {"type": "string"}, "observation_count": {"type": "integer"},
                                             **({"partition_artifact_id": {"type": "string"}} if part else {})}, ["run_id", "tool", "observation_count"]),
                                       timeout_s=min(adapter.limits.timeout_s * max(1, svc.job_max_attempts) + WORKER_WAIT_S + 60, 900.0)))
            perms.add(f"tool.invoke:analysis.{name}")
            if part:
                perms.update({"tool.invoke:disk.recover_deleted", "tool.invoke:disk.preserve_deleted", "evidence.ingest"})
            self._tool_for[cap] = f"analysis.{name}"
            if part:
                self._partition_caps.add(cap)
        if tools.get("graph.partitions") is not None:
            caps.append(CapabilitySpec("disk.partitions.discover", "List the usable partition artifacts of an evidence item (from the evidence graph)",
                                       DISCOVER_IN, _obj({"count": {"type": "integer"}, "partitions": {"type": "array"}, "graph_run_id": {"type": "string"}}, ["count", "partitions", "graph_run_id"]),
                                       timeout_s=60))
            perms.update({"tool.invoke:graph.partitions", "graph.read"})
            self._tool_for["disk.partitions.discover"] = "graph.partitions"
        if not caps:
            raise ValidationError("no integrated analysis adapter can be exposed to the engine")
        self.spec = AgentSpec("analysis.agent", "File Analysis Agent", "1.1.0",
                              "Runs the integrated, isolated analysis adapters (including per-partition analysis) and reports their observations with provenance.",
                              tuple(caps), frozenset(perms))

    def accepts(self, task: Task) -> None:
        tool = self._tool_for[task.capability]
        st = self._tools.status(tool)
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"{tool} is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        cap = ctx.task.capability
        tool = self._tool_for[cap]
        ev = ctx.inputs["evidence_id"]
        if cap == "disk.partitions.discover":
            return self._discover(ctx, tool, ev)
        args = {"evidence_id": ev}
        if cap in self._partition_caps:
            args["partition_artifact_id"] = ctx.inputs["partition_artifact_id"]
        out = ctx.tools.invoke(tool, args).output
        ref = EvidenceRef(ev, out["evidence_sha256_before"])
        res = {"run_id": out["run_id"], "tool": out["tool"], "observation_count": out["observation_count"]}
        if cap in self._partition_caps:
            res["partition_artifact_id"] = args["partition_artifact_id"]
        r = Result("ok" if not out["truncated"] else "partial", f"{out['tool']} reported {out['observation_count']} observations", output=res,
                   evidence_refs=[ref])
        for o in out["observations"]:
            r.observation(f"{o['kind']}: {o['key']}", basis=[ref], data={"kind": o["kind"], "key": o["key"], "value": o["value"]})
        if cap == "disk.partition.entries.list":
            self._deleted_entries(r, out, ev, ref)
            self._recover(ctx, r, ev)
        if out["truncated"]:
            r.warnings.append(f"only the first {MAX_OBS} of {out['observation_count']} observations are included; the full set is in analysis run {out['run_id']}")
        if out["evidence_sha256_before"] != out["evidence_sha256_after"]:
            r.warnings.append("evidence hash differs before/after the run")
        return r

    def _recover(self, ctx: ExecutionContext, r: Result, ev: str) -> None:
        """Optional content triage of deleted files inside this partition (real fls/icat at the partition's start sector); only when the planner granted the tool."""
        tool = "disk.preserve_deleted" if "disk.preserve_deleted" in ctx.task.grant.tools else "disk.recover_deleted"
        if tool not in ctx.task.grant.tools or ctx.inputs.get("partition_start_sector") is None:
            r.warnings.append("deleted-file content triage was not run for this partition (tool not granted: TSK fls/icat unavailable or no partition offset)")
            return
        from .contracts import ToolFailed
        from .recovery import add_recovery_findings
        try:
            add_recovery_findings(r, ctx.tools.invoke(tool, {"evidence_id": ev, "offset_sectors": int(ctx.inputs["partition_start_sector"])}).output, ev)
        except ToolFailed as e:
            r.warnings.append(f"deleted-file content triage not performed: {e}")

    def _deleted_entries(self, r: Result, out: Mapping[str, Any], ev: str, ref: EvidenceRef) -> None:
        """Deleted-file METADATA from the real `fls` listing (names whose directory entry is unallocated). No content is read or recovered."""
        import json as _json
        deleted = []
        for o in out["observations"]:
            if not o["key"].startswith("fls:entry:"):
                continue
            try:
                e = _json.loads(o["value"])
            except ValueError:
                continue                                              # a value cut at the observation limit is not interpreted
            if e.get("allocation") in ("unallocated_name", "unallocated_name_inode_reallocated") and e.get("type") == "file":
                deleted.append((o["key"], e))
        if not deleted:
            return
        sus = [(k, e) for k, e in deleted if re.search(r"\.(exe|dll|ps1|bat|vbs|js|sh|scr|jar|zip|7z|rar)$", e.get("path", ""), re.I)]
        realloc = sum(1 for _k, e in deleted if e["allocation"] == "unallocated_name_inode_reallocated")
        r.finding(f"{len(deleted)} deleted file name(s) are listed in this filesystem" + (f", {len(sus)} with an executable/script/archive extension" if sus else ""),
                  basis=[EvidenceRef(ev, ref.sha256, f"{k}") for k, _e in deleted[:10]], severity="low", confidence=0.9,
                  detail="These names are unallocated in the directory (fls). The listing shows that entries existed and were removed; it does not show who removed them, when with certainty, or whether the content "
                         "is still recoverable. " + (f"{realloc} of them have an inode that has since been reused by another file, so their original metadata is no longer reliable. " if realloc else "")
                         + "No file content was read or recovered by this analysis.",
                  data={"rule": "deleted_entries_present", "count": len(deleted), "suspicious_extension_count": len(sus), "inode_reallocated": realloc})
        for k, e in deleted[:50]:
            r.observation(f"deleted file {e['path']} (inode {e['inode']}, {e['size']} bytes, {e['allocation'].replace('_', ' ')})", basis=[EvidenceRef(ev, ref.sha256, k)],
                          data={"artifact": "deleted_entry", "path": e["path"], "inode": e["inode"], "size": e["size"], "allocation": e["allocation"], "mtime": e.get("mtime"), "ctime": e.get("ctime"),
                                "crtime": e.get("crtime")})
            if e.get("ctime") and e["allocation"] == "unallocated_name":
                try:
                    r.timeline_event("fs.deleted_inode_change", f"inode change time of deleted file {e['path']}", e["ctime"], ts_kind="epoch_seconds", basis=[EvidenceRef(ev, ref.sha256, k)],
                                     source_field=f"fls:ctime:{e['inode']}", data={"path": e["path"], "inode": e["inode"]})
                except ValidationError:
                    pass
        r.warnings.append("the deleted-entry listing is metadata from fls (content triage, when run, is reported separately and stores nothing); an inode change time can reflect the deletion but also other changes")

    def _discover(self, ctx: ExecutionContext, tool: str, ev: str) -> Result:
        args = {"evidence_id": ev, **({"graph_run_id": ctx.inputs["graph_run_id"]} if ctx.inputs.get("graph_run_id") else {})}
        out = ctx.tools.invoke(tool, args).output
        ref = EvidenceRef(ev, out["evidence_sha256"])
        r = Result("ok" if out["count"] else "partial", f"{out['count']} usable partition artifact(s) in the evidence graph",
                   output={"count": out["count"], "partitions": list(out["partitions"]), "graph_run_id": out["graph_run_id"]}, evidence_refs=[ref])
        for pt in out["partitions"]:
            r.observation(f"partition table {pt['table']} entry {pt['entry']}: sectors {pt['start_sector']}-{pt['end_sector']} type {pt['type_code']:#04x}",
                          basis=[ref], data=dict(pt))
        if not out["count"]:
            r.warnings.append("no usable disk_partition artifact exists for this evidence: run disk.partitions.list and graph.compute first; a non-partitioned or unsupported (non-MBR) image yields none")
        return r


def default_engine(svc: Any) -> tuple:
    """(AgentRegistry, ToolRegistry) for a service: only what is really implemented; tools whose binary is missing show as unavailable."""
    tools = ToolRegistry()
    register_builtin_tools(tools, svc)
    from .forensics import register_forensic_tools
    register_forensic_tools(tools, svc)
    from .malware import register_malware_tools
    register_malware_tools(tools, svc)
    from .flare import register_flare_tools
    register_flare_tools(tools, svc)
    from .winagents import register_windows_tools
    register_windows_tools(tools, svc)
    from .sigma import register_sigma_tool
    register_sigma_tool(tools, svc)
    from .netanalysis import register_netanalysis_tools
    register_netanalysis_tools(tools, svc)
    from .memanalysis import register_memory_tools
    register_memory_tools(tools, svc)
    from .docagents import register_document_tools
    register_document_tools(tools, svc)
    from .linuxagents import register_linux_tools
    register_linux_tools(tools, svc)
    from .recovery import register_recovery_tools
    register_recovery_tools(tools, svc)
    from .cloudagents import register_cloud_tools
    register_cloud_tools(tools, svc)
    from .emailagents import register_email_tools
    register_email_tools(tools, svc)
    from .netlogagents import register_netlog_tools
    register_netlog_tools(tools, svc)
    agents = AgentRegistry()
    agents.register(EvidenceAgent())
    agents.register(AnalysisAgent(svc, tools))
    from .specialists import GraphAgent
    if tools.get("graph.compute") is not None:
        agents.register(GraphAgent(tools))
    if tools.get("analysis.qpdf") is not None:
        from .specialists import PdfTriageAgent
        agents.register(PdfTriageAgent(tools))
    if tools.get("graph.timestamps") is not None:
        from .specialists import TimelineAgent
        agents.register(TimelineAgent(tools))
    from .forensics import AuthLogAgent, BrowserAgent, ExtFsAgent, PcapAgent
    if tools.get("filesystem.ext_superblock") is not None:
        agents.register(ExtFsAgent(tools))
    if tools.get("browser.history") is not None:
        agents.register(BrowserAgent(tools))
    if tools.get("pcap.summary") is not None:
        agents.register(PcapAgent(tools))
    if tools.get("linux.auth_log") is not None:
        agents.register(AuthLogAgent(tools))
    from .malware import MalwareStaticAgent
    agents.register(MalwareStaticAgent(tools))
    from .winagents import WindowsArtifactsAgent
    agents.register(WindowsArtifactsAgent(tools))
    from .netanalysis import TsharkAgent
    agents.register(TsharkAgent(tools))
    from .memanalysis import MemoryAgent
    agents.register(MemoryAgent(tools))
    from .docagents import DocumentAgent
    agents.register(DocumentAgent(tools))
    from .linuxagents import LinuxArtifactsAgent
    agents.register(LinuxArtifactsAgent(tools))
    from .cloudagents import CloudLogAgent
    agents.register(CloudLogAgent(tools))
    from .emailagents import EmailAgent
    agents.register(EmailAgent(tools))
    from .netlogagents import NetworkLogAgent
    agents.register(NetworkLogAgent(tools))
    from .team import register as register_team
    register_team(agents, tools, svc)
    return agents, tools
