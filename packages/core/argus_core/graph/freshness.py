"""Freshness of stored graph results. Graph rows are append-only history; this module says, at READ time, which of them describe the
case as the latest correlation run left it and which do not, so an API consumer or a report cannot mistake an old relationship for a
current one. Nothing here writes or deletes.

Run status (per succeeded run of a case):
  current     the latest run; its input digest equals the digest of the data now, and it was computed with the schema/rule/normalizer
              versions this server runs
  stale       the latest run, but the recorded data changed since (evidence, analysis runs, evidence state) and/or the server now runs other
              versions. Its rows are what was true when it ran; they are NOT confirmed for the data now. Reasons are listed.
  superseded  an earlier run: a later succeeded run exists (`superseded_by`)

Row status (artifact / membership / relationship / entity), judged against the LATEST run:
  source_unavailable  a source evidence item is no longer `available` (e.g. quarantined after an integrity failure)
  superseded          written under another rule/normalizer/schema version than the latest run used
  stale               matches the latest run's versions, but the latest run is stale
  current             matches the latest run's versions and the latest run is current
Precedence when several apply: source_unavailable, superseded, stale, current. A case with no succeeded run has no rows.

Limits (stated, not hidden): "data changed" is detected through the run's input digest, so the reason says only that inputs changed (plus
which evidence is unavailable now), not exactly what; a change of rule LOGIC without a version bump is not detected.
"""
from __future__ import annotations

from typing import Optional

from .engine import current_input_digest, rule_versions, versions_outdated
from .schema import TYPES, type_version

STATUSES = ("current", "stale", "superseded", "source_unavailable")
VISIBLE_BY_DEFAULT = ("current", "stale")


def latest_run(runs: list):
    """The latest succeeded run = the one recorded LAST (`seq`, assigned under the graph lock, i.e. commit order). Clock values are only a
    fallback for rows recorded before `seq` existed (seq 0), then the id, so the choice is always deterministic."""
    ok = [r for r in runs if r.status == "succeeded"]
    if not ok:
        return None
    return sorted(ok, key=lambda r: (r.seq, r.finished_at, r.id))[-1]


class Freshness:
    def __init__(self, repo, case_id: str) -> None:
        self.case_id = case_id
        self.runs = [r for r in repo.graph_runs_for_case(case_id) if r.status == "succeeded"]
        self.latest = latest_run(self.runs)
        self.unavailable = sorted(e.id for e in repo.list_evidence(case_id) if e.state != "available")
        self._arts: dict = {}
        self.latest_status: Optional[dict] = None
        if self.latest is not None:
            r = self.latest
            self.nver = r.rule_versions.get("normalizers", {})
            self.rver = r.rule_versions.get("rules", {})
            self.schema = r.rule_versions.get("schema")
            self.data_changed = current_input_digest(repo, case_id, r.params, r.rule_versions) != r.input_digest
            self.version_changes = versions_outdated(r.rule_versions)
            self.latest_status = self._run_status(r)
        self._load = lambda: {a.id: a for a in repo.artifacts_for_case(case_id)}

    # ---- runs -------------------------------------------------------------------------------------------------------
    def _reasons(self) -> list:
        why = []
        if self.data_changed:
            why.append({"code": "input_data_changed", "detail": "evidence, analysis runs or evidence state changed after this run computed"
                        + (f"; not available now: {', '.join(self.unavailable)}" if self.unavailable else "")})
        for v in self.version_changes:
            why.append({"code": "version_changed", "detail": v})
        return why

    def _run_status(self, run) -> dict:
        base = {"run_id": run.id, "rule_versions": run.rule_versions, "current_versions": rule_versions(), "superseded_by": None,
                "latest_run_id": self.latest.id}
        if run.id == self.latest.id:
            why = self._reasons()
            return {**base, "status": "stale" if why else "current", "reasons": why}
        return {**base, "status": "superseded", "superseded_by": self.latest.id,
                "reasons": [{"code": "newer_run_exists", "detail": f"run {self.latest.id} finished later"}]}

    def run(self, run) -> dict:
        if self.latest is None:
            return {"run_id": run.id, "status": "superseded", "reasons": [], "latest_run_id": None, "superseded_by": None,
                    "rule_versions": run.rule_versions, "current_versions": rule_versions()}
        return self._run_status(run)

    # ---- rows -------------------------------------------------------------------------------------------------------
    def _artifacts(self) -> dict:
        if not self._arts:
            self._arts = self._load()
        return self._arts

    def _row(self, status: str, reasons: list, **extra) -> dict:
        return {"status": status, "reasons": reasons, "latest_run_id": self.latest.id if self.latest else None, **extra}

    def _inherit(self, reasons_of_latest: list) -> tuple:
        if self.latest_status and self.latest_status["status"] == "stale":
            return "stale", [{"code": r["code"], "detail": r["detail"]} for r in self.latest_status["reasons"]]
        return "current", []

    def artifact(self, a) -> dict:
        return self.artifact_head(a.evidence_id, a.normalizer, a.normalizer_version, a.type, a.schema_version)

    def artifact_head(self, evidence_id: str, normalizer: str, normalizer_version: str, type_: str, schema_version: int) -> dict:
        """Freshness of an artifact from the fields that decide it (never its attributes)."""
        if self.latest is None:
            return self._row("superseded", [{"code": "no_run", "detail": "no succeeded correlation run exists"}])
        if evidence_id in self.unavailable:
            return self._row("source_unavailable", [{"code": "evidence_not_available", "detail": f"evidence {evidence_id} is not available"}],
                             normalizer_version=normalizer_version)
        used = self.nver.get(normalizer, normalizer_version)
        # a row is judged against the schema version that introduced ITS type (a global bump for a new type must not demote old types' rows)
        expected = type_version(type_) if type_ in TYPES else self.schema
        if used != normalizer_version or (expected is not None and schema_version != expected):
            return self._row("superseded", [{"code": "version_superseded", "detail": f"normalizer {normalizer} {normalizer_version}, schema "
                             f"{schema_version}; latest run used {used}, schema of type {type_} is {expected}"}],
                             normalizer_version=normalizer_version)
        st, why = self._inherit([])
        return self._row(st, why, normalizer_version=normalizer_version)

    def visible_sql(self) -> tuple:
        """The SQL form of "this artifact row's freshness is current or stale" (`artifact_head` is the authority; tests compare the two on
        the same data). A predicate over the columns of `artifacts` (table name `artifacts`) and its parameters. `0=1` when no run exists."""
        if self.latest is None:
            return "0=1", ()
        parts = ["NOT EXISTS (SELECT 1 FROM evidence_items ev WHERE ev.id=artifacts.evidence_id AND ev.case_id=artifacts.case_id "
                 "AND ev.state<>'available')"]
        params: list = []
        for name, ver in sorted(self.nver.items()):
            parts.append("NOT (artifacts.normalizer=? AND artifacts.normalizer_version<>?)")
            params += [name, str(ver)]
        for t in sorted(TYPES):
            parts.append("NOT (artifacts.type=? AND artifacts.schema_version<>?)")
            params += [t, type_version(t)]
        if self.schema is not None:       # a type unknown to this code is judged against the run's global schema version
            parts.append("(artifacts.type IN (" + ",".join("?" for _ in TYPES) + ") OR artifacts.schema_version=?)")
            params += sorted(TYPES) + [self.schema]
        return "(" + " AND ".join(parts) + ")", tuple(params)

    def membership(self, m) -> dict:
        arts = self._artifacts()
        a = arts.get(m.artifact_id)
        if self.latest is None:
            return self._row("superseded", [{"code": "no_run", "detail": "no succeeded correlation run exists"}])
        if self.rver.get(m.rule_id, m.rule_version) != m.rule_version:
            return self._row("superseded", [{"code": "version_superseded", "detail": f"rule {m.rule_id} {m.rule_version}; latest run used "
                             f"{self.rver.get(m.rule_id)}"}], rule_version=m.rule_version)
        if a is not None:
            f = self.artifact(a)
            if f["status"] in ("source_unavailable", "superseded"):
                return {**f, "rule_version": m.rule_version}
            return {**f, "rule_version": m.rule_version}
        return self._row("superseded", [{"code": "artifact_missing", "detail": "member artifact not found"}], rule_version=m.rule_version)

    def relationship(self, r) -> dict:
        if self.latest is None:
            return self._row("superseded", [{"code": "no_run", "detail": "no succeeded correlation run exists"}])
        if self.rver.get(r.rule_id, r.rule_version) != r.rule_version:
            return self._row("superseded", [{"code": "version_superseded", "detail": f"rule {r.rule_id} {r.rule_version}; latest run used "
                             f"{self.rver.get(r.rule_id)}"}], rule_version=r.rule_version)
        arts = self._artifacts()
        worst = None
        for sid in r.supports:
            a = arts.get(sid)
            f = self.artifact(a) if a is not None else self._row("superseded", [{"code": "artifact_missing", "detail": sid}])
            if f["status"] == "source_unavailable":
                return {**f, "rule_version": r.rule_version, "reasons": f["reasons"]}
            if f["status"] == "superseded" and worst is None:
                worst = f
        if worst:
            return {**worst, "rule_version": r.rule_version}
        st, why = self._inherit([])
        return self._row(st, why, rule_version=r.rule_version)

    def entity(self, e, memberships: list) -> dict:
        """An entity is as fresh as its best membership; with no membership at all it is `superseded` (nothing currently supports it)."""
        if self.latest is None:
            return self._row("superseded", [{"code": "no_run", "detail": "no succeeded correlation run exists"}])
        best, rank = None, {"current": 0, "stale": 1, "superseded": 2, "source_unavailable": 3}
        for m in memberships:
            f = self.membership(m)
            if best is None or rank[f["status"]] < rank[best["status"]]:
                best = f
        if best is None:
            return self._row("superseded", [{"code": "no_membership", "detail": "no stored membership supports this entity"}])
        return best
