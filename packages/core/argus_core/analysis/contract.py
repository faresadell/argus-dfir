"""Analyzer contract v1: a DESCRIPTION of what an integrated adapter does, plus a conformance check.

This layer changes nothing at run time. It never wraps, replaces or re-implements `ToolAdapter` behaviour: parsers, argv builders and normalizers are
exactly the ones that ran before. The descriptor is what the Capability Registry keys its evidence on, so a change of what an adapter declares
(or derives: version, kinds, limits, profile, normalizers) invalidates the evidence recorded for it.

Run-time semantics the contract documents (they are enforced by the worker, not by this module; see services/worker/argus_worker/worker.py):
  * the adapter never sees case ids, evidence ids or the client; the worker ties every run to evidence, job, tool version, adapter version,
    rootfs digest and raw output (`/v1/artifacts/{id}/provenance`);
  * `parse` / `parse_with_input` are called only for a run that finished with exit status and no limit hit; a cancelled run, a lost lease and a
    worker shutdown record NO run, no observations and no raw output; `timeout`, `output_limit`, `killed` and `invalid_integrity` record a run with
    no observations, whose stdout/stderr are stored verbatim as raw output;
  * run statuses are the six values enforced by the database (`RUN_STATUSES`); this contract adds none;
  * a result is never complete just because the tool exited 0: `completeness_verified` stays false unless a tool states otherwise.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Optional

from .adapter import ToolAdapter
from .runner import Limits

CONTRACT_VERSION = "1"
RUN_STATUSES = ("completed", "failed", "timeout", "output_limit", "killed", "invalid_integrity")
OUTPUT_MODES = ("buffered",)       # "stream" (NDJSON) is NOT part of contract v1


@dataclass(frozen=True)
class ObservationDecl:
    kind: str
    key_pattern: str          # regular expression (fullmatch) over the observation key
    note: str = ""


@dataclass(frozen=True)
class AnalyzerDecl:
    """What an adapter DECLARES (the rest of the descriptor is derived from the adapter object itself, never copied)."""
    capabilities: tuple
    observations: tuple
    normalizers: tuple        # normalizer NAMES (versions are read from the normalizer classes)
    artifact_types: tuple
    output_mode: str = "buffered"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _defined_below_base(adapter: ToolAdapter, attr: str) -> bool:
    return any(attr in vars(c) for c in type(adapter).__mro__ if c not in (ToolAdapter, object))


def _normalizers() -> dict:
    from ..graph.normalize import default_normalizers
    return {n.name: n for n in default_normalizers()}


def describe(adapter: ToolAdapter, decl: AnalyzerDecl) -> dict:
    """The full descriptor: declared parts + values read from the adapter. Pure (no tool is executed)."""
    nz = _normalizers()
    cls = type(adapter)
    own_version = "adapter_version" in vars(cls)
    xc = adapter.crosscheck_container_argv("/input/x")
    return {
        "contract_version": CONTRACT_VERSION,
        "analyzer": adapter.name,
        "adapter_version": adapter.adapter_version,
        "adapter_version_source": "declared" if own_version else "inherited",
        "accepts": sorted(adapter.supported_kinds),
        "input_form": "partition_view" if adapter.partition_input else "evidence_copy",
        "view_name": getattr(adapter, "VIEW_NAME", None),
        "profile": adapter.profile,
        "limits": adapter.limits.as_dict(),
        "output_mode": decl.output_mode,
        "crosscheck": xc is not None,
        "observations": [{"kind": o.kind, "key_pattern": o.key_pattern} for o in decl.observations],
        "normalizers": [{"name": n, "version": nz[n].version if n in nz else None} for n in decl.normalizers],
        "artifact_types": sorted(decl.artifact_types),
        "capabilities": sorted(decl.capabilities),
        "run_statuses": list(RUN_STATUSES),
    }


def descriptor_sha256(descriptor: dict) -> str:
    return sha256_text(canonical(descriptor))


def check_conformance(adapter: ToolAdapter, decl: Optional[AnalyzerDecl]) -> list:
    """Problems (empty list = conforms). Inspects the adapter object and its declaration only; executes no tool."""
    p: list = []
    name = getattr(adapter, "name", None)
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", name or ""):
        return [f"adapter has no valid name: {name!r}"]
    if decl is None:
        return [f"{name}: no declaration (descriptors.py)"]
    if not isinstance(getattr(adapter, "adapter_version", None), str) or not adapter.adapter_version:
        p.append(f"{name}: adapter_version must be a non-empty string")
    kinds = getattr(adapter, "supported_kinds", None)
    if not isinstance(kinds, frozenset) or not kinds or not all(isinstance(k, str) and k for k in kinds):
        p.append(f"{name}: supported_kinds must be a non-empty frozenset of strings")
    lim = getattr(adapter, "limits", None)
    if not isinstance(lim, Limits) or lim.timeout_s <= 0 or lim.cpu_s <= 0 or lim.memory_bytes <= 0 or lim.max_output_bytes <= 0:
        p.append(f"{name}: limits must be a Limits with positive timeout, cpu, memory and output caps")
    if not isinstance(getattr(adapter, "profile", None), str) or not adapter.profile:
        p.append(f"{name}: profile must be a non-empty string (server-side execution profile)")
    for attr in ("container_argv", "container_version_argv"):
        if not _defined_below_base(adapter, attr):
            p.append(f"{name}: {attr} is not defined by the adapter class (the worker calls it)")
    try:
        argv = adapter.container_argv("/input/x")
        if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv) and argv[0].startswith("/") and "/input/x" in argv):
            p.append(f"{name}: container_argv must return a list of strings starting with an absolute path and containing the input path")
        vargv = adapter.container_version_argv()
        if not (isinstance(vargv, list) and vargv and all(isinstance(a, str) for a in vargv) and vargv[0].startswith("/")):
            p.append(f"{name}: container_version_argv must return a list of strings starting with an absolute path")
    except Exception as e:  # noqa: BLE001
        p.append(f"{name}: container argv methods raised {type(e).__name__}")
    if adapter.partition_input and not getattr(adapter, "VIEW_NAME", None):
        p.append(f"{name}: a partition_input adapter must define VIEW_NAME")
    if decl.output_mode not in OUTPUT_MODES:
        p.append(f"{name}: output_mode {decl.output_mode!r} is not part of contract v{CONTRACT_VERSION}")
    if not decl.capabilities or len(set(decl.capabilities)) != len(decl.capabilities):
        p.append(f"{name}: capabilities must be non-empty and unique")
    for c in decl.capabilities:
        if not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2}", c):
            p.append(f"{name}: capability id {c!r} is not <domain>.<subject>.<operation>")
    for o in decl.observations:
        try:
            re.compile(o.key_pattern)
        except re.error:
            p.append(f"{name}: invalid observation key pattern {o.key_pattern!r}")
        if o.kind not in ("metadata", "tool_message"):
            p.append(f"{name}: unknown observation kind {o.kind!r}")
    nz = _normalizers()
    declared = set(decl.normalizers)
    for n in decl.normalizers:
        if n not in nz:
            p.append(f"{name}: declared normalizer {n!r} does not exist")
        elif getattr(nz[n], "tool", None) != name:
            p.append(f"{name}: normalizer {n!r} belongs to tool {getattr(nz[n], 'tool', None)!r}")
    for n, obj in nz.items():
        if getattr(obj, "tool", None) == name and n not in declared:
            p.append(f"{name}: normalizer {n!r} consumes this tool's output but is not declared")
    return p


def check_golden_against_declaration(golden_adapter: dict, decl: AnalyzerDecl) -> list:
    """Every observation and artifact type that the recorded fixtures produce must be covered by the declaration."""
    p, name = [], golden_adapter["adapter"]
    pats = [(o.kind, re.compile(o.key_pattern)) for o in decl.observations]
    seen_types: set = set()
    for case, c in golden_adapter["cases"].items():
        for kind, key, _v in c["observations"]:
            if not any(k == kind and rx.fullmatch(key) for k, rx in pats):
                p.append(f"{name}/{case}: observation ({kind}, {key}) is not declared")
        for nz in c["normalized"].values():
            for a in nz.get("artifacts", []):
                seen_types.add(a["type"])
    undeclared = seen_types - set(decl.artifact_types)
    if undeclared:
        p.append(f"{name}: artifact types emitted but not declared: {sorted(undeclared)}")
    return p


def compute_coverage(run_status: str, truncated: bool, observations: list) -> dict:
    """Coverage derived from FACTS ALREADY RECORDED (nothing is stored, nothing is inferred): `observations` = [(kind, key, value_json), ...].
    `completeness_verified` is false unless a recorded quality record itself says otherwise (the current adapters always record false)."""
    quality: dict = {}
    crosscheck = None
    for _kind, key, value in observations:
        if key in ("fls:quality", "mmls:quality", "fls:states", "fls:crosscheck"):
            try:
                v = json.loads(value)
            except ValueError:
                continue
            if not isinstance(v, dict):
                continue
            if key == "fls:quality":
                quality["fls"] = {"listing_quality": v.get("listing_quality"), "completeness_verified": v.get("completeness_verified") is True,
                                  "reason_codes": sorted(r.get("code") for r in v.get("reasons", []) if isinstance(r, dict) and r.get("code"))}
            elif key == "mmls:quality":
                quality["mmls"] = {"table_quality": v.get("table_quality"), "completeness_verified": v.get("completeness_verified") is True,
                                   "reason_codes": sorted(r.get("code") for r in v.get("reasons", []) if isinstance(r, dict) and r.get("code"))}
            elif key == "fls:states":
                crosscheck = v.get("crosscheck")
    complete = any(q.get("completeness_verified") for q in quality.values())
    return {"basis": "derived_from_recorded_run", "run_status": run_status, "observations_recorded": len(observations),
            "truncated": bool(truncated), "quality": quality, "crosscheck": crosscheck, "completeness_verified": complete}
