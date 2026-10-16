"""Deterministic timeline over artifacts. Rule `timeline` v1.

Included, ordered by (UTC, artifact id): artifacts whose time block is ANCHORED (the source stated the offset). Everything else with a
time block is listed separately under `unanchored` (original text + basis, grouped by evidence, never ordered against anchored entries and
never assigned a zone). Artifacts without any time block are not part of the timeline.
Entries carry their kind of statement: `content_timestamp` artifacts are claims embedded in a file, not events observed by a tool.
Limitations: ordering by UTC does not imply causal order; clocks of different sources may be skewed; equal UTC values keep a stable
order by artifact id which carries no meaning.
"""
from __future__ import annotations

from .schema import Artifact

TIMELINE_RULE = {"id": "timeline", "version": "1"}


def _label(a: Artifact) -> str:
    x = a.attrs
    if a.type == "content_timestamp":
        return f"{x['field']}: {x['meaning']}"
    for k in ("name", "command_line", "message", "address", "hostname"):
        if k in x:
            return f"{a.type}: {x[k]}"
    return a.type


def build_timeline(arts: list, *, evidence_ids=None, start_utc=None, end_utc=None) -> dict:
    anchored, unanchored = [], []
    for a in sorted(arts, key=lambda a: a.id):
        if a.time is None or (evidence_ids is not None and a.evidence_id not in evidence_ids):
            continue
        entry = {"artifact_id": a.id, "type": a.type, "label": _label(a), "evidence_id": a.evidence_id, "run_id": a.run_id,
                 "tool": a.tool, "tool_version": a.tool_version, "original": a.time["original"], "basis": a.time["basis"],
                 "observation_ids": list(a.observation_ids), "statement": "embedded_claim" if a.type == "content_timestamp" else "record"}
        if a.time["utc"] is None:
            unanchored.append(entry)
            continue
        if (start_utc and a.time["utc"] < start_utc) or (end_utc and a.time["utc"] > end_utc):
            continue
        anchored.append({**entry, "utc": a.time["utc"]})
    anchored.sort(key=lambda e: (e["utc"], e["artifact_id"]))
    unanchored.sort(key=lambda e: (e["evidence_id"], e["artifact_id"]))
    return {"rule": TIMELINE_RULE, "entries": anchored, "unanchored": unanchored}
