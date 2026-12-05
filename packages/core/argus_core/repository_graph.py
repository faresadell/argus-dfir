"""Persistence of the evidence graph (migration 0006). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

`record_graph_result` is ONE transaction: the graph run row, artifacts (+ their source observations), entities, memberships,
relationships (+ their support) and the audit entry commit together or not at all. Every reference is validated against the persisted
rows (run in case and evidence, observation in that run, evidence in case, entities/artifacts in case) before anything is written; the
database repeats these checks with composite foreign keys and triggers (PostgreSQL migration 0006).
Ids are deterministic, so a repeated computation inserts nothing new (ON CONFLICT DO NOTHING) and an id that exists with different
content is an error, never silently kept.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from .errors import NotFoundError, QueueFullError, ValidationError
from .graph.model import Entity, GraphRequest, GraphRun, Membership, Relationship
from .graph.schema import Artifact
from .repository_api import Appended

MAX_GRAPH_ATTEMPTS = 3


def _d(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_ART_COLS = ("id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,raw_json,normalizer,normalizer_version,"
             "tool,tool_version,record_ref,fingerprint")


class GraphRepositoryMixin:
    # ---- requests (the API's only write) ----------------------------------------------------------------------------
    def request_graph(self, req: GraphRequest, *, max_pending: int) -> tuple:
        """(Appended, request id): the id of an identical PENDING request when there is one (nothing is written then), else req.id."""
        with self._tx() as tx:
            self._lock_graph(tx.conn)
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (req.case_id,)).fetchone() is None:
                raise NotFoundError("case not found")
            # one pending request per (case, parameters), decided INSIDE the lock: concurrent identical requests share one request
            for q in tx.execute(
                    "SELECT q.id,q.params_json FROM graph_requests q WHERE q.case_id=? AND NOT EXISTS (SELECT 1 FROM graph_runs r WHERE "
                    "r.request_id=q.id AND r.status='succeeded') AND (SELECT COUNT(*) FROM graph_runs r WHERE r.request_id=q.id AND "
                    "r.status='failed')<? AND NOT EXISTS (SELECT 1 FROM graph_runs r WHERE r.request_id=q.id AND substr(r.error,1,6)='final:')"
                    " ORDER BY q.requested_at,q.id", (req.case_id, MAX_GRAPH_ATTEMPTS)).fetchall():
                if json.loads(q[1]) == req.params:
                    return tx.appended, q[0]
            pending = tx.execute(
                "SELECT COUNT(*) FROM graph_requests q WHERE NOT EXISTS (SELECT 1 FROM graph_runs r WHERE r.request_id=q.id AND r.status='succeeded')"
                " AND (SELECT COUNT(*) FROM graph_runs r WHERE r.request_id=q.id AND r.status='failed')<?"
                " AND NOT EXISTS (SELECT 1 FROM graph_runs r WHERE r.request_id=q.id AND substr(r.error,1,6)='final:')", (MAX_GRAPH_ATTEMPTS,)).fetchone()[0]
            if pending >= max_pending:
                raise QueueFullError("too many pending graph requests")
            tx.execute("INSERT INTO graph_requests(id,case_id,requested_by,requested_at,params_json) VALUES (?,?,?,?,?)",
                       (req.id, req.case_id, req.requested_by, req.requested_at, _d(req.params)))
            tx.audit(req.requested_at, req.requested_by, "graph_requested", "case", req.case_id, {"request_id": req.id, "params": req.params})
        return tx.appended, req.id

    def get_graph_request(self, request_id: str) -> GraphRequest:
        r = self._fetchone("SELECT id,case_id,requested_by,requested_at,params_json FROM graph_requests WHERE id=?", (request_id,))
        if r is None:
            raise NotFoundError("graph request not found")
        return GraphRequest(r[0], r[1], r[2], r[3], json.loads(r[4]))

    def pending_graph_requests(self, limit: int = 10) -> list:
        rows = self._fetchall(
            "SELECT q.id,q.case_id,q.requested_by,q.requested_at,q.params_json FROM graph_requests q WHERE NOT EXISTS "
            "(SELECT 1 FROM graph_runs r WHERE r.request_id=q.id AND r.status='succeeded') AND "
            "(SELECT COUNT(*) FROM graph_runs r WHERE r.request_id=q.id AND r.status='failed')<? AND NOT EXISTS "
            "(SELECT 1 FROM graph_runs r WHERE r.request_id=q.id AND substr(r.error,1,6)='final:') ORDER BY q.requested_at,q.id LIMIT ?",
            (MAX_GRAPH_ATTEMPTS, limit))
        return [GraphRequest(r[0], r[1], r[2], r[3], json.loads(r[4])) for r in rows]

    def graph_request_state(self, request_id: str) -> dict:
        req = self.get_graph_request(request_id)
        runs = [self._graph_run(r) for r in self._fetchall(self._GRUN_SQL + " WHERE request_id=? ORDER BY finished_at,id", (request_id,))]
        ok = [r for r in runs if r.status == "succeeded"]
        failed = [r for r in runs if r.status == "failed"]
        final = any(r.error.startswith("final:") for r in failed)
        state = "succeeded" if ok else ("failed" if final or len(failed) >= MAX_GRAPH_ATTEMPTS else "pending")
        return {"request": req, "state": state, "run": ok[0] if ok else None, "failed_attempts": len(failed)}

    # ---- the worker's write ------------------------------------------------------------------------------------------
    def record_graph_failure(self, run: GraphRun) -> Appended:
        with self._tx() as tx:
            self._lock_graph(tx.conn)
            self._insert_graph_run(tx, run)
            tx.audit(run.finished_at, run.worker, "graph_run_failed", "case", run.case_id, {"request_id": run.request_id, "run_id": run.id, "error": run.error[:500]})
        return tx.appended

    def _insert_graph_run(self, tx, run: GraphRun) -> None:
        req = tx.execute("SELECT case_id FROM graph_requests WHERE id=?", (run.request_id,)).fetchone()
        if req is None or req[0] != run.case_id:
            raise ValidationError("graph request does not exist in this case")
        # recording order: assigned here, inside the graph lock, so it is the COMMIT order (clock skew between workers cannot reorder runs)
        seq = tx.execute("SELECT COALESCE(MAX(seq),0)+1 FROM graph_runs").fetchone()[0]
        tx.execute("INSERT INTO graph_runs(id,request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,"
                   "rule_versions_json,counts_json,notes_json,error,seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (run.id, run.request_id, run.case_id, run.worker, run.status, run.started_at, run.finished_at, _d(run.params),
                    run.input_digest, _d(run.rule_versions), _d(run.counts), _d(run.notes), run.error, seq))

    def record_graph_result(self, run: GraphRun, artifacts: list, entities: list, memberships: list, relationships: list) -> Appended:
        if run.status != "succeeded":
            raise ValidationError("record_graph_result records succeeded runs; use record_graph_failure")
        case = run.case_id
        with self._tx() as tx:
            self._lock_graph(tx.conn)
            if tx.execute("SELECT 1 FROM graph_runs WHERE request_id=? AND status='succeeded'", (run.request_id,)).fetchone():
                raise ValidationError("graph request already has a succeeded run")
            self._insert_graph_run(tx, run)
            known_art, known_ent = set(), set()
            for a in artifacts:
                self._insert_artifact(tx, run, a)
                known_art.add(a.id)
            for e in entities:
                if e.case_id != case:
                    raise ValidationError("entity belongs to another case")
                cur = tx.execute("INSERT INTO entities(id,case_id,type,key,key_json,graph_run_id,created_at) VALUES (?,?,?,?,?,?,?) "
                                 "ON CONFLICT DO NOTHING", (e.id, case, e.type, e.key, e.key_json, run.id, run.finished_at))
                if cur.rowcount == 0:
                    row = tx.execute("SELECT case_id,type,key,key_json FROM entities WHERE id=?", (e.id,)).fetchone()
                    if row is None or tuple(row) != (case, e.type, e.key, e.key_json):
                        raise ValidationError("entity id exists with different content")
                known_ent.add(e.id)
            for m in memberships:
                if m.entity_id not in known_ent or not (m.artifact_id in known_art or self._exists(tx, "artifacts", m.artifact_id, case)):
                    raise ValidationError("membership references an unknown entity or artifact in this case")
                tx.execute("INSERT INTO entity_artifacts(entity_id,artifact_id,case_id,rule_id,rule_version,basis,graph_run_id) VALUES (?,?,?,?,?,?,?) "
                           "ON CONFLICT DO NOTHING", (m.entity_id, m.artifact_id, case, m.rule_id, m.rule_version, m.basis, run.id))
            for r in relationships:
                self._insert_relationship(tx, run, r, known_art, known_ent)
            tx.audit(run.finished_at, run.worker, "graph_run_recorded", "case", case,
                     {"request_id": run.request_id, "run_id": run.id, "input_digest": run.input_digest, "rule_versions": run.rule_versions,
                      "counts": run.counts})
        return tx.appended

    @staticmethod
    def _exists(tx, table: str, id_: str, case: str) -> bool:
        return tx.execute(f"SELECT 1 FROM {table} WHERE id=? AND case_id=?", (id_, case)).fetchone() is not None

    def _insert_artifact(self, tx, run: GraphRun, a: Artifact) -> None:
        case = run.case_id
        if a.case_id != case:
            raise ValidationError("artifact belongs to another case")
        ev = tx.execute("SELECT case_id FROM evidence_items WHERE id=?", (a.evidence_id,)).fetchone()
        if ev is None or ev[0] != case:
            raise ValidationError("artifact evidence item does not exist in this case")
        if a.source_kind == "observation":
            rr = tx.execute("SELECT case_id,evidence_id,status FROM analysis_runs WHERE id=?", (a.run_id,)).fetchone()
            if rr is None or rr[0] != case or rr[1] != a.evidence_id:
                raise ValidationError("artifact run does not exist for this evidence item in this case")
            if rr[2] != "completed":
                raise ValidationError("artifacts may only be derived from completed runs")
            if not a.observation_ids:
                raise ValidationError("artifact has no source observation")
            for oid in a.observation_ids:
                o = tx.execute("SELECT case_id,run_id,evidence_id FROM observations WHERE id=?", (oid,)).fetchone()
                if o is None or tuple(o) != (case, a.run_id, a.evidence_id):
                    raise ValidationError(f"source observation {oid} does not belong to the artifact's run")
        cur = tx.execute(f"INSERT INTO artifacts({_ART_COLS},graph_run_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                         (a.id, case, a.evidence_id, a.run_id, a.source_kind, a.schema_version, a.type, _d(a.attrs),
                          None if a.time is None else _d(a.time), _d(list(a.raw)), a.normalizer, a.normalizer_version, a.tool,
                          a.tool_version, a.record_ref, a.fingerprint, run.id, run.finished_at))
        if cur.rowcount == 0:
            old = self.get_artifact_in(tx, a.id)
            if old != a:
                raise ValidationError("artifact id exists with different content")
            return
        for oid in a.observation_ids:
            tx.execute("INSERT INTO artifact_sources(artifact_id,observation_id,case_id) VALUES (?,?,?)", (a.id, oid, case))

    def _insert_relationship(self, tx, run: GraphRun, r: Relationship, known_art: set, known_ent: set) -> None:
        case = run.case_id
        if r.case_id != case:
            raise ValidationError("relationship belongs to another case")
        for eid in (r.src_entity_id, r.dst_entity_id):
            if eid not in known_ent and not self._exists(tx, "entities", eid, case):
                raise ValidationError("relationship endpoint is not an entity of this case")
        if not r.supports:
            raise ValidationError("a relationship needs at least one supporting artifact (no unsupported claims)")
        for aid in r.supports:
            if aid not in known_art and not self._exists(tx, "artifacts", aid, case):
                raise ValidationError("relationship support is not an artifact of this case")
        cur = tx.execute("INSERT INTO relationships(id,case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,"
                         "explanation_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                         (r.id, case, run.id, r.rule_id, r.rule_version, r.rel_type, r.src_entity_id, r.dst_entity_id, r.assurance,
                          _d(r.explanation), run.finished_at))
        if cur.rowcount == 0:
            return
        for aid in r.supports:
            tx.execute("INSERT INTO relationship_support(relationship_id,artifact_id,case_id) VALUES (?,?,?)", (r.id, aid, case))

    # ---- reads (always filtered by case_id: callers pass the authorized case) ---------------------------------------------
    _GRUN_SQL = ("SELECT id,request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,rule_versions_json,counts_json,"
                 "notes_json,error,seq FROM graph_runs")

    @staticmethod
    def _graph_run(r) -> GraphRun:
        return GraphRun(r[0], r[1], r[2], r[3], r[4], r[5], r[6], json.loads(r[7]), r[8], json.loads(r[9]), json.loads(r[10]),
                        json.loads(r[11]), r[12], r[13])

    def graph_runs_for_case(self, case_id: str) -> list:
        return [self._graph_run(r) for r in self._fetchall(self._GRUN_SQL + " WHERE case_id=? ORDER BY seq,finished_at,id", (case_id,))]

    def get_graph_run(self, run_id: str) -> GraphRun:
        r = self._fetchone(self._GRUN_SQL + " WHERE id=?", (run_id,))
        if r is None:
            raise NotFoundError("graph run not found")
        return self._graph_run(r)

    def _artifact(self, r, obs_ids) -> Artifact:
        return Artifact(r[0], r[1], r[2], r[3], r[4], tuple(sorted(obs_ids)), r[5], r[6], json.loads(r[7]),
                        None if r[8] is None else json.loads(r[8]), tuple(json.loads(r[9])), r[10], r[11], r[12], r[13], r[14], r[15])

    _ART_SEL = ("SELECT id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,raw_json,normalizer,"
                "normalizer_version,tool,tool_version,record_ref,fingerprint FROM artifacts")

    def get_artifact_in(self, tx, artifact_id: str) -> Optional[Artifact]:
        r = tx.execute(self._ART_SEL + " WHERE id=?", (artifact_id,)).fetchone()
        if r is None:
            return None
        obs = [x[0] for x in tx.execute("SELECT observation_id FROM artifact_sources WHERE artifact_id=?", (artifact_id,)).fetchall()]
        return self._artifact(r, obs)

    def _artifacts(self, where: str, params: tuple) -> list:
        rows = self._fetchall(self._ART_SEL + where + " ORDER BY id", params)
        if not rows:
            return []
        out = []
        for r in rows:
            obs = [x[0] for x in self._fetchall("SELECT observation_id FROM artifact_sources WHERE artifact_id=?", (r[0],))]
            out.append(self._artifact(r, obs))
        return out

    def artifacts_for_case(self, case_id: str, *, type: Optional[str] = None, evidence_id: Optional[str] = None) -> list:
        where, params = " WHERE case_id=?", [case_id]
        if type:
            where, params = where + " AND type=?", params + [type]
        if evidence_id:
            where, params = where + " AND evidence_id=?", params + [evidence_id]
        return self._artifacts(where, tuple(params))

    # ---- timeline queries (Phase 15): filtering, ordering and bounding happen in the database ----------------------------------
    # The two sections of the timeline as SQL conditions over `artifacts` (mirrors graph/timeline.py: an artifact with a UTC value is
    # dated; an artifact with a time block but no UTC value, or a filesystem_entry with no time block, is undated; the rest is not listed).
    def _tl_where(self, section: str, case_id: str, evidence_id, start, end, visible) -> tuple:
        utc = self._json_text("artifacts.time_json", "utc")
        where, params = ["artifacts.case_id=?"], [case_id]
        if evidence_id:
            where.append("artifacts.evidence_id=?")
            params.append(evidence_id)
        if section == "entries":
            where.append(f"artifacts.time_json IS NOT NULL AND {utc} IS NOT NULL")
            if start:
                where.append(self._bin(utc) + " >= ?")
                params.append(start)
            if end:
                where.append(self._bin(utc) + " <= ?")
                params.append(end)
        else:
            where.append(f"((artifacts.time_json IS NULL AND artifacts.type='filesystem_entry') OR "
                         f"(artifacts.time_json IS NOT NULL AND {utc} IS NULL))")
        if visible is not None:
            where.append(visible[0])
            params += list(visible[1])
        return " AND ".join(where), params

    def _tl_interp(self) -> str:
        return (f"(CASE WHEN artifacts.time_json IS NULL THEN 'no_time_attributed' WHEN {self._json_text('artifacts.time_json', 'basis')}"
                f"='no_timezone' THEN 'ambiguous_no_timezone' ELSE 'uninterpretable' END)")

    def timeline_page(self, case_id: str, section: str, *, evidence_id=None, start=None, end=None, visible=None, after=None,
                      limit: int, offset: int = 0) -> list:
        """At most `limit` artifacts of one timeline section in the section's order, after the keyset position `after` (or after `offset`
        rows when no position is given). The caller asks for limit+1 to learn whether more follow. `visible` is Freshness.visible_sql()
        or None (history included). Only the columns the timeline needs are read (the raw source records are not)."""
        if section not in ("entries", "unanchored") or not (isinstance(limit, int) and 1 <= limit <= 1001) or offset < 0:
            raise ValidationError("bad timeline page request")
        where, params = self._tl_where(section, case_id, evidence_id, start, end, visible)
        utc = self._json_text("artifacts.time_json", "utc")
        if section == "entries":
            keys = [self._bin(utc), self._bin("artifacts.id")]
        else:
            keys = [self._bin("artifacts.evidence_id"), self._bin(self._tl_interp()), self._bin("artifacts.id")]
        if after is not None:
            if len(after) != len(keys):
                raise ValidationError("bad timeline position")
            ors = []
            for i in range(len(keys)):       # lexicographic "greater than": key0>a0 OR (key0=a0 AND key1>a1) OR ...
                ors.append("(" + " AND ".join([f"{keys[j]}=?" for j in range(i)] + [f"{keys[i]}>?"]) + ")")
                params += list(after[:i + 1])
            where += " AND (" + " OR ".join(ors) + ")"
        sql = (f"SELECT id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,'[]',normalizer,normalizer_version,tool,"
               f"tool_version,record_ref,fingerprint FROM artifacts WHERE {where} ORDER BY {', '.join(keys)} LIMIT ? OFFSET ?")
        rows = self._fetchall(sql, tuple(params) + (limit, 0 if after is not None else offset))
        return self._artifacts_from_rows(rows)

    def _artifacts_from_rows(self, rows: list) -> list:
        """Artifacts for already selected rows with their source observation ids, read in a few batched queries (not one per row)."""
        if not rows:
            return []
        obs: dict = {r[0]: [] for r in rows}
        ids = list(obs)
        conn = self._connect()
        try:
            for i in range(0, len(ids), 400):
                chunk = ids[i:i + 400]
                for aid, oid in conn.execute(self._q("SELECT artifact_id,observation_id FROM artifact_sources WHERE artifact_id IN ("
                                                    + ",".join("?" for _ in chunk) + ")"), tuple(chunk)).fetchall():
                    obs[aid].append(oid)
        finally:
            conn.close()
        return [self._artifact(r, obs[r[0]]) for r in rows]

    def timeline_count(self, case_id: str, section: str, *, evidence_id=None, start=None, end=None, visible=None) -> int:
        where, params = self._tl_where(section, case_id, evidence_id, start, end, visible)
        return int(self._fetchone(f"SELECT COUNT(*) FROM artifacts WHERE {where}", tuple(params))[0])

    def timeline_instant_counts(self, case_id: str, utcs: list, *, evidence_id=None, visible=None) -> dict:
        """How many dated entries (same filters, no time bounds needed: equal instants are inside or outside together) share each instant."""
        if not utcs:
            return {}
        where, params = self._tl_where("entries", case_id, evidence_id, None, None, visible)
        utc = self._json_text("artifacts.time_json", "utc")
        out: dict = {}
        for i in range(0, len(utcs), 400):
            chunk = utcs[i:i + 400]
            rows = self._fetchall(f"SELECT {utc}, COUNT(*) FROM artifacts WHERE {where} AND {utc} IN (" + ",".join("?" for _ in chunk)
                                  + f") GROUP BY {utc}", tuple(params) + tuple(chunk))
            out.update({r[0]: int(r[1]) for r in rows})
        return out

    def count_hidden_artifacts(self, case_id: str, visible, *, evidence_id=None) -> int:
        """All artifacts of the case (timed or not) whose freshness is superseded or source_unavailable (= NOT visible)."""
        sql, params = "SELECT COUNT(*) FROM artifacts WHERE case_id=?", [case_id]
        if evidence_id:
            sql, params = sql + " AND evidence_id=?", params + [evidence_id]
        sql += f" AND NOT {visible[0]}"
        return int(self._fetchone(sql, tuple(params) + tuple(visible[1]))[0])

    def get_artifact(self, artifact_id: str) -> Artifact:
        found = self._artifacts(" WHERE id=?", (artifact_id,))
        if not found:
            raise NotFoundError("artifact not found")
        return found[0]

    @staticmethod
    def _entity(r) -> Entity:
        return Entity(r[0], r[1], r[2], r[3], r[4])

    def entities_for_case(self, case_id: str, *, type: Optional[str] = None) -> list:
        sql, params = "SELECT id,case_id,type,key,key_json FROM entities WHERE case_id=?", [case_id]
        if type:
            sql, params = sql + " AND type=?", params + [type]
        return [self._entity(r) for r in self._fetchall(sql + " ORDER BY id", tuple(params))]

    def get_entity(self, entity_id: str) -> Entity:
        r = self._fetchone("SELECT id,case_id,type,key,key_json FROM entities WHERE id=?", (entity_id,))
        if r is None:
            raise NotFoundError("entity not found")
        return self._entity(r)

    def memberships_for_case(self, case_id: str, *, entity_id: Optional[str] = None) -> list:
        sql, params = "SELECT entity_id,artifact_id,rule_id,rule_version,basis FROM entity_artifacts WHERE case_id=?", [case_id]
        if entity_id:
            sql, params = sql + " AND entity_id=?", params + [entity_id]
        return [Membership(*r) for r in self._fetchall(sql + " ORDER BY entity_id,artifact_id,rule_id", tuple(params))]

    def relationships_for_case(self, case_id: str, *, rel_type: Optional[str] = None, entity_id: Optional[str] = None) -> list:
        sql = ("SELECT id,case_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,explanation_json FROM relationships "
               "WHERE case_id=?")
        params = [case_id]
        if rel_type:
            sql, params = sql + " AND rel_type=?", params + [rel_type]
        if entity_id:
            sql, params = sql + " AND (src_entity_id=? OR dst_entity_id=?)", params + [entity_id, entity_id]
        out = []
        for r in self._fetchall(sql + " ORDER BY id", tuple(params)):
            sup = tuple(x[0] for x in self._fetchall("SELECT artifact_id FROM relationship_support WHERE relationship_id=? ORDER BY artifact_id", (r[0],)))
            out.append(Relationship(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], json.loads(r[8]), sup))
        return out

    def get_relationship(self, relationship_id: str) -> Relationship:
        r = self._fetchone("SELECT case_id FROM relationships WHERE id=?", (relationship_id,))
        if r is None:
            raise NotFoundError("relationship not found")
        for rel in self.relationships_for_case(r[0]):
            if rel.id == relationship_id:
                return rel
        raise NotFoundError("relationship not found")
