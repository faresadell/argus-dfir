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
from .timeline import TIMELINE_RULE
from .schema import SCHEMA_VERSION, TIME_REQUIRED, Artifact, canonical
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
    return {"schema": SCHEMA_VERSION, "rules": {r.id: r.version for r in RULES.values()}, "timeline": TIMELINE_RULE["version"],
            "normalizers": {n.name: n.version for n in nz}}


def usable_runs(repo, rec, notes: list) -> list:
    """[(run, observations)] of one evidence item that may feed the graph. Rows that are inconsistent about their case or evidence
    (possible in data written before migration 0006 added composite keys: an observation of case B attached to a run of case A, a run
    of case A on evidence of case B) are EXCLUDED and reported in `notes`; they are never silently attributed to a case."""
    out = []
    for run in repo.runs_for_evidence(rec.id):
        if run.case_id != rec.case_id or run.evidence_id != rec.id:
            notes.append({"rule": "input", "reason": f"run {run.id} belongs to case {run.case_id} / evidence {run.evidence_id}, not to "
                          f"evidence {rec.id} of case {rec.case_id}: excluded (inconsistent legacy row)", "artifact_ids": []})
            continue
        if run.status != "completed":
            notes.append({"rule": "input", "reason": f"run {run.id} ended '{run.status}': not used", "artifact_ids": []})
            continue
        obs = []
        for o in repo.observations_for_run(run.id):
            if o.case_id != run.case_id or o.evidence_id != run.evidence_id or o.run_id != run.id:
                notes.append({"rule": "input", "reason": f"observation {o.id} claims case {o.case_id} / evidence {o.evidence_id} but its run "
                              f"{run.id} is of case {run.case_id} / evidence {run.evidence_id}: excluded (inconsistent legacy row)",
                              "artifact_ids": []})
                continue
            obs.append(o)
        out.append((run, tuple(obs)))
    return out


def versions_outdated(run_versions: dict, normalizers: Optional[list] = None) -> list:
    """Reasons why a stored run was computed with other schema/rule/timeline/normalizer versions than the code that is running now
    (empty list = same versions). A normalizer the run used that is not installed now is not a difference (e.g. a test-only one)."""
    now = rule_versions(normalizers)
    why = []
    if run_versions.get("schema") != now["schema"]:
        why.append(f"artifact schema {run_versions.get('schema')} -> {now['schema']}")
    if run_versions.get("timeline") != now["timeline"]:
        why.append(f"timeline {run_versions.get('timeline')} -> {now['timeline']}")
    old_r = run_versions.get("rules", {})
    for rid in sorted(set(old_r) | set(now["rules"])):
        if old_r.get(rid) != now["rules"].get(rid):
            why.append(f"rule {rid} {old_r.get(rid)} -> {now['rules'].get(rid)}")
    old_n = run_versions.get("normalizers", {})
    for name, ver in sorted(now["normalizers"].items()):
        if name in old_n and old_n[name] != ver:
            why.append(f"normalizer {name} {old_n[name]} -> {ver}")
    return why


def current_input_digest(repo, case_id: str, params: dict, versions: dict) -> str:
    """The digest a computation over the CURRENT recorded data would have, with the parameters and versions of an existing run (reads
    ids only). A stored graph run whose digest differs was computed from data that has since changed (new evidence/runs, quarantine).
    A change of rule/schema/normalizer CODE is detected separately by `versions_outdated`."""
    p = {**DEFAULT_PARAMS, **(params or {})}
    items: list = []
    for rec in repo.list_evidence(case_id):
        items.append(["evidence", rec.id, rec.sha256, rec.state])
        if rec.state != "available":
            continue
        for run, obs in usable_runs(repo, rec, []):
            items.append(["run", run.id, run.tool, run.tool_version, [o.id for o in obs]])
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
        for run, obs in usable_runs(repo, rec, notes):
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
        # a timestamp claim is identified by its field AND its value: two files that both have a "creation date" field are not duplicates
        # unless they state the same date text
        value = a.time["original"] if a.type in TIME_REQUIRED and a.time else ""
        groups.setdefault((a.type, a.fingerprint, value), []).append(a)
    return [{"type": t, "fingerprint": f, "artifact_ids": sorted(x.id for x in g), "evidence_ids": sorted({x.evidence_id for x in g})}
            for (t, f, _v), g in sorted(groups.items()) if len(g) > 1]
