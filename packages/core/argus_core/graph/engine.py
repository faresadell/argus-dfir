"""Graph computation for one case: read persisted data -> normalize -> correlate. Pure with respect to the repository (reads only);
the caller persists the result in one transaction. Runs in the WORKER, never in the API process.

Inputs: evidence items of the case that are `available` (quarantined evidence is excluded and reported), and for each the runs with
status `completed` plus their observations. Failed/partial runs never produce artifacts.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from .normalize import NormalizationNote, RunInput, default_normalizers
from .rules import DEFAULT_PARAMS, RULES, run_rules
from .schema import SCHEMA_VERSION, Artifact, canonical
from ..models import AnalysisRun, EvidenceRecord


@dataclass
class Computation:
    artifacts: list
    entities: list
    memberships: list
    relationships: list
    notes: list
    input_digest: str
    rule_versions: dict
    params: dict

    def counts(self) -> dict:
        by_type: dict = {}
        for a in self.artifacts:
            by_type[a.type] = by_type.get(a.type, 0) + 1
        return {"artifacts": len(self.artifacts), "artifacts_by_type": dict(sorted(by_type.items())), "entities": len(self.entities),
                "memberships": len(self.memberships), "relationships": len(self.relationships), "notes": len(self.notes)}


def rule_versions(normalizers: Optional[list] = None) -> dict:
    nz = normalizers if normalizers is not None else default_normalizers()
    return {"schema": SCHEMA_VERSION, "rules": {r.id: r.version for r in RULES.values()}, "timeline": "1",
            "normalizers": {n.name: n.version for n in nz}}


def current_input_digest(repo, case_id: str, params: dict, versions: dict) -> str:
    """The digest a computation over the CURRENT recorded data would have, with the parameters and rule/normalizer versions of an
    existing run (reads ids only). A stored graph run whose digest differs was computed from data that has since changed (new
    evidence/runs, quarantine): reports flag it as stale. A change of rule code is NOT detected here (the run records its versions)."""
    p = {**DEFAULT_PARAMS, **(params or {})}
    items: list = []
    for rec in repo.list_evidence(case_id):
        items.append(["evidence", rec.id, rec.sha256, rec.state])
        if rec.state != "available":
            continue
        for run in repo.runs_for_evidence(rec.id):
            if run.status == "completed":
                items.append(["run", run.id, run.tool, run.tool_version, [o.id for o in repo.observations_for_run(run.id)]])
    return hashlib.sha256(canonical([sorted(items, key=canonical), p, versions]).encode()).hexdigest()


def compute_case_graph(repo, case_id: str, *, normalizers: Optional[list] = None, params: Optional[dict] = None) -> Computation:
    nz = normalizers if normalizers is not None else default_normalizers()
    p = {**DEFAULT_PARAMS, **(params or {})}
    notes: list = []
    artifacts: list = []
    digest_items: list = []
    by_tool: dict = {}
    for n in nz:
        by_tool.setdefault(n.tool, []).append(n)
    for rec in repo.list_evidence(case_id):
        digest_items.append(["evidence", rec.id, rec.sha256, rec.state])
        if rec.state != "available":
            notes.append({"rule": "input", "reason": f"evidence {rec.id} is {rec.state}: excluded from the graph", "artifact_ids": []})
            continue
        for n in by_tool.get("", []):
            arts, nn = n.normalize(RunInput(None, rec, ()))   # type: ignore[arg-type]
            artifacts += arts
            notes += _norm_notes(nn)
        for run in repo.runs_for_evidence(rec.id):
            if run.status != "completed":
                notes.append({"rule": "input", "reason": f"run {run.id} ended '{run.status}': not used", "artifact_ids": []})
                continue
            obs = tuple(repo.observations_for_run(run.id))
            digest_items.append(["run", run.id, run.tool, run.tool_version, [o.id for o in obs]])
            for n in by_tool.get(run.tool, []):
                arts, nn = n.normalize(RunInput(run, rec, obs))
                artifacts += arts
                notes += _norm_notes(nn)
    artifacts = sorted({a.id: a for a in artifacts}.values(), key=lambda a: a.id)
    res = run_rules(case_id, artifacts, p)
    digest = hashlib.sha256(canonical([sorted(digest_items, key=canonical), p, rule_versions(nz)]).encode()).hexdigest()
    return Computation(artifacts, res.entities, res.memberships, res.relationships, notes + res.notes, digest, rule_versions(nz), p)


def _norm_notes(nn: list) -> list:
    return [{"rule": "normalize", "reason": n.reason, "artifact_ids": [], "run_id": n.run_id, "observation_ids": list(n.observation_ids)} for n in nn]


def duplicate_groups(artifacts: list) -> list:
    """Artifacts with the same type and fingerprint (same identity attributes) from DIFFERENT sources: duplicates are kept, only grouped."""
    groups: dict = {}
    for a in artifacts:
        groups.setdefault((a.type, a.fingerprint), []).append(a)
    return [{"type": t, "fingerprint": f, "artifact_ids": sorted(x.id for x in g), "evidence_ids": sorted({x.evidence_id for x in g})}
            for (t, f), g in sorted(groups.items()) if len(g) > 1]
