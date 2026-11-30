"""Specialist agents built ONLY on registered tools. Each states what it derives, from which tool observations, and what it does not look at."""
from __future__ import annotations

import json
from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .contracts import ExecutionContext, Task, TaskRejected
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry

_ID = {"type": "string", "minLength": 1, "maxLength": 128}
_IN = {"type": "object", "properties": {"evidence_id": _ID}, "required": ["evidence_id"], "additionalProperties": False}
_OUT = {"type": "object", "properties": {"pdf_version": {"type": "string"}, "encrypted": {"type": "boolean"}, "warning_count": {"type": "integer"},
                                         "info": {"type": "object", "additionalProperties": True}, "run_id": {"type": "string"}},
        "required": ["pdf_version", "encrypted", "warning_count", "info", "run_id"], "additionalProperties": False}
INFO_KEYS = ("Title", "Author", "Creator", "Producer", "CreationDate", "ModDate")
LIMITS = ("qpdf adapter reports only the trailer, the Info dictionary and qpdf's own warnings: page content, embedded files, scripts and "
          "actions were NOT examined by this capability")


def qpdf_text(v: Any) -> Any:
    """qpdf's JSON writes PDF strings as "u:<text>" (unicode text) or "b:<hex>" (binary); anything else is returned unchanged."""
    if isinstance(v, str) and v.startswith("u:"):
        return v[2:]
    if isinstance(v, str) and v.startswith("b:"):
        try:
            return bytes.fromhex(v[2:]).decode("latin-1")
        except ValueError:
            return v
    return v


def derive(observations: list) -> dict:
    """Pure function: qpdf observations -> facts. Every fact names the observation key it was read from."""
    by = {o["key"]: o["value"] for o in observations}

    def val(k: str):
        try:
            return json.loads(by[k])
        except (KeyError, ValueError):
            return None
    info = {k: val(f"Info:{k}") for k in INFO_KEYS if f"Info:{k}" in by}
    warn = val("qpdf:warnings") if "qpdf:warnings" in by else None
    return {"pdf_version": str(val("qpdf:pdfversion") or ""), "encrypted": "Trailer:Encrypt" in by, "info": info,
            "warning_count": len([x for x in str(warn).splitlines() if x.strip()]) if warn else 0, "warning_text": str(warn)[:500] if warn else "",
            "keys": {"version": "qpdf:pdfversion", "encrypted": "Trailer:Encrypt", "warnings": "qpdf:warnings"}}


class PdfTriageAgent(Agent):
    spec = AgentSpec("pdf.agent", "PDF Triage Agent", "1.0.0",
                     "Triages a PDF from the structure qpdf reports (version, encryption declaration, Info metadata, structural warnings). " + LIMITS + ".",
                     (CapabilitySpec("pdf.triage", "Facts about a PDF's declared structure, from a real qpdf run", _IN, _OUT, timeout_s=900),),
                     frozenset({"tool.invoke:analysis.qpdf", "analysis.run", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("analysis.qpdf")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"analysis.qpdf is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out: Mapping[str, Any] = ctx.tools.invoke("analysis.qpdf", {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["evidence_sha256_before"])
        d = derive(list(out["observations"]))
        r = Result("partial" if out["truncated"] else "ok",
                   f"PDF {d['pdf_version'] or '?'}; {'encryption declared' if d['encrypted'] else 'no encryption declared'}; {d['warning_count']} qpdf warning(s)",
                   output={"pdf_version": d["pdf_version"], "encrypted": d["encrypted"], "warning_count": d["warning_count"], "info": d["info"],
                           "run_id": out["run_id"]}, evidence_refs=[ref])
        r.observation(f"PDF version {d['pdf_version']}", basis=[ref], data={"source_key": d["keys"]["version"], "run_id": out["run_id"]})
        for k, v in d["info"].items():
            r.observation(f"Info {k} = {v}", basis=[ref], data={"source_key": f"Info:{k}", "run_id": out["run_id"]})
        for key, kind, what in (("CreationDate", "pdf.created", "creation"), ("ModDate", "pdf.modified", "modification")):
            raw = qpdf_text(d["info"].get(key))
            if not isinstance(raw, str) or not raw.strip():
                continue                                                  # no date in the file: no event is invented
            try:
                r.timeline_event(kind, f"PDF {what} date as declared in the document Info dictionary", raw, ts_kind="pdf", basis=[ref],
                                 source_field=f"Info:{key}", data={"run_id": out["run_id"]})
            except ValidationError:
                r.observation(f"Info {key} is present but is not a valid PDF date; no timeline event was created", basis=[ref],
                              data={"source_key": f"Info:{key}", "raw": raw[:100], "run_id": out["run_id"]})
        if d["encrypted"]:
            r.finding("The PDF declares encryption (trailer /Encrypt present)", basis=[ref], severity="info", confidence=1.0,
                      data={"source_key": d["keys"]["encrypted"], "run_id": out["run_id"]}, detail="Read from the qpdf trailer output; not an assessment of the content.")
        if d["warning_count"]:
            r.observation(f"qpdf reported {d['warning_count']} warning(s)", basis=[ref], data={"source_key": d["keys"]["warnings"], "text": d["warning_text"]})
            r.hypothesis("The file structure may be damaged or non-conformant (corruption or deliberate malformation are both possible)", confidence=0.4,
                         basis=[ref], data={"source_key": d["keys"]["warnings"]})
        r.warnings.append(LIMITS)
        if out["truncated"]:
            r.warnings.append("observations were truncated; facts above are from the included part only")
        return r


_GIN = {"type": "object", "properties": {"evidence_id": _ID}, "required": ["evidence_id"], "additionalProperties": False}
_GOUT = {"type": "object", "properties": {"request_id": {"type": "string"}, "run_id": {"type": "string"}, "counts": {"type": "object"},
                                          "evidence_partition_artifacts": {"type": "integer"}},
         "required": ["request_id", "run_id", "counts", "evidence_partition_artifacts"], "additionalProperties": False}


class GraphAgent(Agent):
    """Orchestrates the EXISTING evidence-graph pipeline as an engine task. It contains no correlation logic: the worker computes, this reports."""
    spec = AgentSpec("graph.agent", "Evidence Graph Agent", "1.0.0",
                     "Requests the case's evidence-graph computation from the graph pipeline and reports the recorded run (case-wide; scoped and attributed to one evidence item).",
                     (CapabilitySpec("graph.compute", "Compute/refresh the evidence graph of the case and report the recorded run", _GIN, _GOUT, timeout_s=900),),
                     frozenset({"tool.invoke:graph.compute", "graph.request"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("graph.compute")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"graph.compute is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("graph.compute", {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["evidence_sha256"])
        r = Result("ok", f"evidence graph computed (run {out['run_id'][:8]}); {out['evidence_partition_artifacts']} partition artifact(s) for this evidence",
                   output={"request_id": out["request_id"], "run_id": out["run_id"], "counts": out["counts"],
                           "evidence_partition_artifacts": out["evidence_partition_artifacts"]}, evidence_refs=[ref])
        r.observation("Graph run recorded", basis=[ref], data={"run_id": out["run_id"], "request_id": out["request_id"], "counts": out["counts"],
                                                              "input_digest": out["input_digest"]})
        r.warnings.append("the graph is computed for the whole case from recorded analysis runs; it is not a statement about this evidence item alone")
        return r


_TOUT = {"type": "object", "properties": {"events": {"type": "integer"}, "unplaced": {"type": "integer"}, "skipped": {"type": "integer"},
                                          "artifacts_seen": {"type": "integer"}, "truncated": {"type": "boolean"}},
         "required": ["events", "unplaced", "skipped", "artifacts_seen", "truncated"], "additionalProperties": False}


class TimelineAgent(Agent):
    """Turns the timestamp artifacts that the evidence graph ALREADY holds (normalised by the graph worker from real tool observations) into timeline
    events. It reads no evidence content and runs no tool of its own; it never guesses a zone or invents a time: an artifact whose time cannot be used
    becomes an observation, and a zone-less time becomes an UNPLACED event. It creates no findings."""
    spec = AgentSpec("timeline.agent", "Timeline Agent", "1.0.0",
                     "Builds evidence-linked timeline events from the graph's timestamp artifacts of one evidence item.",
                     (CapabilitySpec("timeline.build", "Build timeline events from the evidence graph's timestamp artifacts", _GIN, _TOUT, timeout_s=60),),
                     frozenset({"tool.invoke:graph.timestamps", "graph.read"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("graph.timestamps")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"graph.timestamps is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        from .timeline import TimestampError, event_from_graph_time
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("graph.timestamps", {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["evidence_sha256"])
        r = Result("ok", "", evidence_refs=[ref])
        made = skipped = 0
        for a in out["timestamps"]:
            attrs = a["attrs"]
            what = attrs.get("meaning") or attrs.get("field") or a["type"]
            prov = {"artifact_id": a["artifact_id"], "run_id": a["run_id"], "tool": a["tool"], "tool_version": a["tool_version"],
                    "record_ref": a["record_ref"], "freshness": a["freshness"]}
            try:
                e = event_from_graph_time(a["type"], f"{what} (recorded by {a['tool']})", a["time"], basis=[ref], data=prov)
            except (TimestampError, ValidationError) as ex:
                skipped += 1
                r.observation(f"Artifact {a['artifact_id'][:8]} has a timestamp that was not usable; no timeline event was created", basis=[ref],
                              detail=str(ex)[:200], data=prov)
                continue
            if not e.source_field:
                e.source_field = a["record_ref"]
            if a["freshness"] == "stale":
                e.uncertain = True
                e.notes.append("the artifact is stale: the graph was computed from earlier runs than the current ones")
            r.timeline.append(e)
            made += 1
        unplaced = sum(1 for e in r.timeline if not e.placed)
        r.output = {"events": made, "unplaced": unplaced, "skipped": skipped, "artifacts_seen": out["count"], "truncated": out["truncated"]}
        r.summary = f"{made} timeline event(s) from {out['count']} timestamp artifact(s); {unplaced} unplaced, {skipped} skipped"
        if out["truncated"]:
            r.warnings.append("more timestamp artifacts exist than the tool returns: the timeline is incomplete")
        if not out["count"]:
            r.status = "partial"
            r.warnings.append("no timestamp artifacts exist for this evidence: run graph.compute after the analysis tools first")
        return r
