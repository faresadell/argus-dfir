"""Read-side helpers that expand graph rows into traceable views (used by the service, API and reports)."""
from __future__ import annotations


def graph_provenance(repo, a) -> dict:
    ev = repo.get_evidence(a.evidence_id)
    out = {"artifact_id": a.id, "case_id": a.case_id, "schema_version": a.schema_version, "type": a.type,
           "normalizer": {"name": a.normalizer, "version": a.normalizer_version},
           "tool": {"name": a.tool, "version": a.tool_version}, "record_ref": a.record_ref, "source_kind": a.source_kind,
           "evidence": {"id": ev.id, "original_filename": ev.original_filename, "sha256": ev.sha256, "size_bytes": ev.size_bytes,
                        "state": ev.state}, "run": None, "observations": [], "raw": list(a.raw), "time": a.time}
    if a.run_id:
        run = repo.get_run(a.run_id)
        out["run"] = {"id": run.id, "tool": run.tool, "tool_version": run.tool_version, "status": run.status,
                      "started_at": run.started_at, "finished_at": run.finished_at, "evidence_sha256_before": run.evidence_sha256_before,
                      "evidence_sha256_after": run.evidence_sha256_after}
        prov = repo.get_provenance(run.id)
        if prov is not None:
            out["run"]["provenance"] = {"job_id": prov.job_id, "worker": prov.worker, "attempt": prov.attempt, "backend": prov.backend,
                                        "rootfs_sha256": prov.rootfs_sha256}
        out["observations"] = [{"id": o.id, "key": o.key, "kind": o.kind, "value": o.value} for o in repo.observations_by_ids(list(a.observation_ids))]
    return out


def relationship_view(repo, r) -> dict:
    """A relationship with its supporting artifacts. `independent_sources` = number of DISTINCT evidence items among the supports
    (computed on read, never stored: two artifacts from one evidence item are one source)."""
    arts = [repo.get_artifact(i) for i in r.supports]
    return {"relationship": r, "supports": arts,
            "independent_sources": len({a.evidence_id for a in arts}),
            "source_observation_ids": sorted({o for a in arts for o in a.observation_ids}),
            "interpretation": ASSURANCE_MEANING[r.assurance], "epistemic": EPISTEMIC[r.assurance]}


ASSURANCE_MEANING = {
    "exact_identity": "The rule's identity key matched exactly. The records describe the same thing under that key; this is not a statement about causation.",
    "bounded_inference": "Matched under the documented conditions of the rule, which are not identity. Circumstantial, not proof.",
    "conflict": "The records disagree; the disagreement is recorded and not resolved.",
}

# The plain verified / inferred label every graph consumer shows next to a link. `verified`: an exact identity key matched (the same hash, the
# same listing key), which is a fact about the records. `inferred`: the documented conditions of a rule matched, which is circumstantial.
EPISTEMIC = {"exact_identity": "verified", "bounded_inference": "inferred", "conflict": "conflict"}


def membership_epistemic(rule_id: str) -> str:
    """Label of an entity membership, from the assurance its rule declares (unknown rules are never called verified)."""
    from .rules import RULES
    info = RULES.get(rule_id)
    return EPISTEMIC.get(info.assurance[0], "inferred") if info and info.assurance else "inferred"
