"""Unified structured result format.

A `Result` carries findings (forensic facts backed by evidence references), hypotheses (AI/heuristic conclusions that are NEVER presented as
facts), observations, indicators, evidence references, warnings and provenance. Two rules are enforced in code, not by convention:
  * a `finding` must cite at least one evidence reference (`basis`) - a claim with no collected evidence behind it is rejected;
  * a `hypothesis` must say so (kind="hypothesis") and an `ai_assisted` agent may ONLY emit hypotheses (see agents.py).
Every evidence reference must point at evidence in the task's scope, so a result cannot claim evidence that was never in the case."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

from ..errors import ValidationError
from .schema import canonical

SEVERITIES = ("info", "low", "medium", "high", "critical")
KINDS = ("finding", "hypothesis", "observation")
MAX_ITEMS = 500
MAX_TEXT = 2000
MAX_RESULT_BYTES = 512 * 1024


def _text(v: Any, what: str, limit: int = MAX_TEXT) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValidationError(f"{what} must be a non-empty string")
    if len(v) > limit:
        raise ValidationError(f"{what} exceeds {limit} characters")
    return v


def _conf(v: Any) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0.0 <= float(v) <= 1.0:
        raise ValidationError("confidence must be a number in [0,1]")
    return float(v)


@dataclass(frozen=True)
class EvidenceRef:
    evidence_id: str
    sha256: Optional[str] = None       # content hash AS RECORDED by ARGUS at ingest, if known
    locator: Optional[str] = None      # e.g. "partition 2 / inode 15", "page 3"

    def as_dict(self) -> dict:
        d: dict = {"evidence_id": self.evidence_id}
        if self.sha256:
            d["sha256"] = self.sha256
        if self.locator:
            d["locator"] = self.locator
        return d


@dataclass(frozen=True)
class ResultRef:
    """Explicit pointer to another task's result (how later agents consume earlier ones)."""
    node: str
    path: str = ""          # JSON-pointer-like "/findings/0"; "" = whole result


@dataclass
class Item:
    kind: str                      # finding | hypothesis | observation
    title: str
    detail: str = ""
    severity: Optional[str] = None
    confidence: Optional[float] = None
    basis: list = field(default_factory=list)        # [EvidenceRef]  mandatory for findings
    derived_from: list = field(default_factory=list)   # [ResultRef]    hypotheses should cite what they were derived from
    data: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d: dict = {"kind": self.kind, "title": self.title}
        if self.detail:
            d["detail"] = self.detail
        if self.severity:
            d["severity"] = self.severity
        if self.confidence is not None:
            d["confidence"] = self.confidence
        if self.basis:
            d["basis"] = [b.as_dict() for b in self.basis]
        if self.derived_from:
            d["derived_from"] = [{"node": r.node, "path": r.path} for r in self.derived_from]
        if self.data:
            d["data"] = self.data
        return d


@dataclass
class Indicator:
    type: str      # sha256 | md5 | ip | domain | url | email | filename | registry_key | other
    value: str
    basis: list = field(default_factory=list)

    def as_dict(self) -> dict:
        d: dict = {"type": self.type, "value": self.value}
        if self.basis:
            d["basis"] = [b.as_dict() for b in self.basis]
        return d


@dataclass
class Result:
    status: str                              # ok | partial | error
    summary: str = ""
    items: list = field(default_factory=list)
    indicators: list = field(default_factory=list)
    evidence_refs: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    errors: list = field(default_factory=list)     # [{"code":..., "message":...}]
    provenance: list = field(default_factory=list)  # [{"tool": id, "version": v, "invocation": id}] filled by the engine, not by the agent
    output: dict = field(default_factory=dict)       # agent-specific structured output; validated against the agent's output_schema
    metadata: dict = field(default_factory=dict)

    # -- helpers agents use to build results ---------------------------------------------------------------------
    def finding(self, title: str, *, basis: Iterable[EvidenceRef], detail: str = "", severity: Optional[str] = None,
                confidence: Optional[float] = None, data: Optional[dict] = None) -> "Result":
        self.items.append(Item("finding", title, detail, severity, confidence, list(basis), [], data or {}))
        return self

    def hypothesis(self, title: str, *, confidence: float, derived_from: Iterable[ResultRef] = (), detail: str = "",
                   severity: Optional[str] = None, basis: Iterable[EvidenceRef] = (), data: Optional[dict] = None) -> "Result":
        self.items.append(Item("hypothesis", title, detail, severity, confidence, list(basis), list(derived_from), data or {}))
        return self

    def observation(self, title: str, *, detail: str = "", basis: Iterable[EvidenceRef] = (), data: Optional[dict] = None) -> "Result":
        self.items.append(Item("observation", title, detail, None, None, list(basis), [], data or {}))
        return self

    def as_dict(self) -> dict:
        return {"status": self.status, "summary": self.summary, "items": [i.as_dict() for i in self.items],
                "indicators": [i.as_dict() for i in self.indicators], "evidence_refs": [e.as_dict() for e in self.evidence_refs],
                "warnings": list(self.warnings), "errors": list(self.errors), "provenance": list(self.provenance),
                "output": self.output, "metadata": self.metadata}


def validate_result(res: Result, *, allowed_evidence: Optional[frozenset], ai_assisted: bool = False) -> dict:
    """Check a result against the rules above and return its canonical dict. `allowed_evidence` is the task scope's evidence-id set
    (None skips the scope check, only for pure unit tests). Raises ValidationError; the engine turns that into an `output_invalid` failure."""
    if not isinstance(res, Result):
        raise ValidationError("agent must return a Result")
    if res.status not in ("ok", "partial", "error"):
        raise ValidationError("result status must be ok, partial or error")
    if len(res.items) > MAX_ITEMS or len(res.indicators) > MAX_ITEMS or len(res.evidence_refs) > MAX_ITEMS:
        raise ValidationError(f"result exceeds {MAX_ITEMS} items")
    if res.summary:
        _text(res.summary, "summary")

    def check_refs(refs: list, what: str) -> None:
        for r in refs:
            if not isinstance(r, EvidenceRef) or not r.evidence_id:
                raise ValidationError(f"{what}: invalid evidence reference")
            if allowed_evidence is not None and r.evidence_id not in allowed_evidence:
                raise ValidationError(f"{what}: evidence {r.evidence_id!r} is outside the task scope")

    check_refs(res.evidence_refs, "result")
    for it in res.items:
        if it.kind not in KINDS:
            raise ValidationError(f"unknown item kind {it.kind!r}")
        _text(it.title, "item title", 300)
        if it.severity is not None and it.severity not in SEVERITIES:
            raise ValidationError(f"unknown severity {it.severity!r}")
        if it.confidence is not None:
            _conf(it.confidence)
        check_refs(it.basis, f"{it.kind} {it.title!r}")
        if it.kind == "finding":
            if not it.basis:
                raise ValidationError(f"finding {it.title!r} cites no evidence: a finding must be backed by collected evidence")
            if ai_assisted:
                raise ValidationError("an ai_assisted agent may only emit hypotheses, never findings")
        if it.kind == "hypothesis" and it.confidence is None:
            raise ValidationError(f"hypothesis {it.title!r} must state a confidence")
    for ind in res.indicators:
        _text(ind.type, "indicator type", 40)
        _text(ind.value, "indicator value", 1000)
        check_refs(ind.basis, "indicator")
        if not ind.basis:
            raise ValidationError("indicator must cite the evidence it was extracted from")
    if res.status == "error" and not res.errors:
        raise ValidationError("an error result must carry at least one error")
    d = res.as_dict()
    if len(canonical(d)) > MAX_RESULT_BYTES:
        raise ValidationError("result too large")
    return d


def resolve_ref(results_by_node: Mapping[str, Mapping[str, Any]], node: str, path: str) -> Any:
    """Resolve a `{"node":..., "path": "/a/0/b"}` reference against a completed task's result dict. Fails closed."""
    if node not in results_by_node:
        raise ValidationError(f"reference to node {node!r} which has no result")
    cur: Any = results_by_node[node]
    if path in ("", "/"):
        return cur
    if not path.startswith("/"):
        raise ValidationError("reference path must start with '/'")
    for part in path[1:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            raise ValidationError(f"reference {node}{path} does not resolve")
    return cur
