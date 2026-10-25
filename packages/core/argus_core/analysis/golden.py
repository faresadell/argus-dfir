"""Golden outputs of the integrated adapters, computed from RECORDED real tool output (tests/fixtures/<tool>/).

BUILD-TIME / TEST-TIME ONLY: nothing in the API, the worker or the sandbox imports this module. It executes no tool: every input is a recorded
stdout/exit/stderr triple, so the result is a pure function of (adapter parser code, normalizer code, graph schema, fixture bytes).

What the golden captures, per adapter and per recorded fixture:
  * the parser result (`failed`, `error`, `truncated`, and every observation as (kind, key, value_json));
  * the artifacts every normalizer of the adapter emits from those observations (ids are computed over fixed test-local ids, so the
    artifact ids, fingerprints, types, attributes and time values are comparable between versions of the code).
Its digest is an input of the Capability Registry: a change of parser or normalizer behaviour that is not matched by a version bump changes the
digest and therefore invalidates the evidence of the affected capabilities. What it does NOT cover: behaviour on inputs outside the recorded
fixtures, and code paths that never run on them.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Optional

from ..graph.normalize import RunInput, default_normalizers
from ..models import AnalysisRun, EvidenceRecord, Observation
from .registry import default_registry
from .runner import RunResult

FIXTURES = Path(__file__).resolve().parents[4] / "tests" / "fixtures"

# adapter name -> (fixture directory, stdout extension). The fixture directories are shared where the same recorded tool output feeds several adapters
# (the partition adapter parses the same `fls` listing format as the whole-image adapter).
SPECS = {
    "exiftool": ("exiftool", ".json"),
    "qpdf": ("qpdf", ".json"),
    "sleuthkit": ("sleuthkit", ".body"),
    "sleuthkit_fls_partition": ("sleuthkit", ".body"),
    "sleuthkit_mmls": ("mmls", ".out"),
}


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fixture_names(adapter_name: str, root: Path = FIXTURES) -> list:
    d, _ext = SPECS[adapter_name]
    return sorted(p.stem for p in (root / d).glob("*.exit"))


def _run_result(adapter_name: str, name: str, root: Path) -> RunResult:
    d, ext = SPECS[adapter_name]
    base = root / d
    err = base / f"{name}.stderr"
    return RunResult([adapter_name], int((base / f"{name}.exit").read_text()), None, (base / f"{name}{ext}").read_bytes(),
                     err.read_bytes() if err.exists() else b"", False, False, 0.0, True)


def _normalize(adapter_name: str, obs_data: list) -> dict:
    out = {}
    obs = tuple(Observation(f"o-{i}", "run-1", "case-1", "ev-1", k, key, v, "t") for i, (k, key, v) in enumerate(obs_data))
    run = AnalysisRun("run-1", "case-1", "ev-1", adapter_name, "0", "/x", "0", "completed", "u", "t", "t", "0" * 64, "0" * 64, [], 0, {}, {},
                      "", "", None, len(obs), False)
    rec = EvidenceRecord("ev-1", "case-1", "f", "rel", 1, "a" * 64, "b" * 40, "c" * 32, "", {}, "u", "t", "available")
    for nz in default_normalizers():
        if getattr(nz, "tool", None) != adapter_name:
            continue
        try:
            arts, notes = nz.normalize(RunInput(run, rec, obs))
            out[f"{nz.name}/{nz.version}"] = {"artifacts": [dataclasses.asdict(a) for a in arts],
                                              "notes": [[n.reason, list(n.observation_ids)] for n in notes]}
        except Exception as e:  # noqa: BLE001 - a normalizer that raises on a recorded fixture is itself part of the golden
            out[f"{nz.name}/{nz.version}"] = {"raised": type(e).__name__}
    return out


def compute_adapter(adapter_name: str, root: Path = FIXTURES) -> dict:
    adapter = default_registry().get(adapter_name)
    cases = {}
    for name in fixture_names(adapter_name, root):
        p = adapter.parse(_run_result(adapter_name, name, root))
        data = [[o.kind, o.key, o.value_json] for o in p.observations]
        cases[name] = {"failed": bool(p.failed), "error": p.error, "truncated": bool(p.truncated), "observations": data,
                       "normalized": _normalize(adapter_name, data)}
    return {"adapter": adapter_name, "adapter_version": adapter.adapter_version, "cases": cases}


def compute_golden(adapter_names: Optional[list] = None, root: Path = FIXTURES) -> dict:
    """{adapter: {"digest": sha256, "adapter_version": ..., "cases": {...}}} for every integrated adapter (or the named ones)."""
    names = adapter_names or sorted(SPECS)
    out = {}
    for n in names:
        g = compute_adapter(n, root)
        out[n] = {**g, "digest": sha256_text(canonical(g))}
    return out
