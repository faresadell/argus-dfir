"""Backend-independent repository logic.

All statements use `?` placeholders (translated by `_q` for dialects that need another style),
explicit column lists, and parameter binding only: no value is ever interpolated into SQL text.
Chain hashes are computed here, in application code, identically for every backend.
Dialect hooks (connection, BEGIN, locking, placeholder style) are the only backend-specific parts.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Iterator, Optional

from .errors import AuthorizationError, LeaseLostError, NotFoundError, QueueFullError, ValidationError
from .hashchain import GENESIS, ChainEntry, compute_entry_hash
from datetime import datetime, timedelta

from .models import (JOB_ACTIVE, JOB_TERMINAL, JOB_TRANSITIONS, AnalysisJob, AnalysisRun, Case, CustodyEvent,
                     EvidenceRecord, Finding, FindingReview, JobView, Observation, RawOutput, ReportRecord,
                     RunProvenance, SessionRecord, UserRecord, retry_delay)
from .repository_api import Appended
from .repository_engine import EngineRepositoryMixin
from .repository_case import CaseRepositoryMixin
from .repository_license import LicenseRepositoryMixin
from .repository_incident import IncidentRepositoryMixin
from .repository_retention import RetentionRepositoryMixin
from .repository_hunt import HuntRepositoryMixin
from .repository_fleet import FleetRepositoryMixin
from .repository_identity import IdentityRepositoryMixin
from .repository_graph import GraphRepositoryMixin


def _dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def custody_payload(evidence_id: str, action: str, actor: str, at: str, details: dict) -> dict:
    return {"evidence_id": evidence_id, "action": action, "actor": actor, "at": at, "details": details}


def audit_payload(at: str, actor: str, action: str, object_type: str, object_id: str, details: dict) -> dict:
    return {"at": at, "actor": actor, "action": action, "object_type": object_type,
            "object_id": object_id, "details": details}


class _Tx:
    def __init__(self, repo: "SqlRepositoryBase", conn: Any) -> None:
        self.repo = repo
        self.conn = conn
        self.appended: Appended = []

    def execute(self, sql: str, params: tuple = ()):
        return self.conn.execute(self.repo._q(sql), params)

    def custody(self, evidence_id: str, action: str, actor: str, at: str, details: dict) -> None:
        self.repo._lock_custody(self.conn, evidence_id)
        row = self.execute("SELECT seq, entry_hash FROM custody_events WHERE evidence_id=? "
                           "ORDER BY seq DESC LIMIT 1", (evidence_id,)).fetchone()
        seq, prev = (1, GENESIS) if row is None else (row[0] + 1, row[1])
        h = compute_entry_hash(seq, prev, custody_payload(evidence_id, action, actor, at, details))
        self.execute("INSERT INTO custody_events(evidence_id,seq,at,actor,action,details_json,prev_hash,entry_hash)"
                     " VALUES (?,?,?,?,?,?,?,?)",
                     (evidence_id, seq, at, actor, action, _dumps(details), prev, h))
        self.appended.append((f"custody-{evidence_id}", seq, h))

    def audit(self, at: str, actor: str, action: str, object_type: str, object_id: str, details: dict) -> None:
        self.repo._lock_audit(self.conn)
        row = self.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (1, GENESIS) if row is None else (row[0] + 1, row[1])
        h = compute_entry_hash(seq, prev, audit_payload(at, actor, action, object_type, object_id, details))
        self.execute("INSERT INTO audit_log(seq,at,actor,action,object_type,object_id,details_json,prev_hash,entry_hash)"
                     " VALUES (?,?,?,?,?,?,?,?,?)",
                     (seq, at, actor, action, object_type, object_id, _dumps(details), prev, h))
        self.appended.append(("audit", seq, h))


class SqlRepositoryBase(GraphRepositoryMixin, EngineRepositoryMixin, CaseRepositoryMixin, LicenseRepositoryMixin,
                        IncidentRepositoryMixin, RetentionRepositoryMixin, HuntRepositoryMixin, FleetRepositoryMixin,
                        IdentityRepositoryMixin):
    # ---- dialect hooks -----------------------------------------------------
    def _connect(self) -> Any:  # returns a connection in autocommit mode
        raise NotImplementedError

    def _begin_sql(self) -> str:
        raise NotImplementedError

    def _q(self, sql: str) -> str:
        return sql

    def _json_text(self, column: str, key: str) -> str:
        """SQL expression: the text value of a top-level key of a JSON text column (NULL when the key or the column is NULL). `key` is a
        literal chosen by the code, never client input."""
        return f"json_extract({column},'$.{key}')"

    def _bin(self, expr: str) -> str:
        """The expression compared/ordered byte-wise (the order Python's string comparison gives)."""
        return expr

    def _lock_custody(self, conn: Any, evidence_id: str) -> None:
        """Serialize appends to one evidence's custody chain (no-op if the transaction already does)."""

    def _lock_audit(self, conn: Any) -> None:
        """Serialize appends to the global audit chain."""

    def _lock_jobs(self, conn: Any) -> None:
        """Serialize queue state changes (claim, recovery, cancel, completion)."""

    def _lock_graph(self, conn: Any) -> None:
        """Serialize graph requests and graph result writes."""

    # ---- transaction ----------------------------------------------------------
    @contextmanager
    def _tx(self) -> Iterator[_Tx]:
        conn = self._connect()
        tx = _Tx(self, conn)
        try:
            conn.execute(self._begin_sql())
            yield tx
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001 - connection may already be dead; original error wins
                pass
            raise
        finally:
            conn.close()

    def _fetchall(self, sql: str, params: tuple = ()) -> list:
        conn = self._connect()
        try:
            return conn.execute(self._q(sql), params).fetchall()
        finally:
            conn.close()

    def _fetchone(self, sql: str, params: tuple = ()):
        rows = self._fetchall(sql, params)
        return rows[0] if rows else None

    # ---- writes ---------------------------------------------------------------------
    def create_case(self, case: Case) -> Appended:
        with self._tx() as tx:
            tx.execute("INSERT INTO cases(id,name,description,created_by,created_at) VALUES (?,?,?,?,?)",
                       (case.id, case.name, case.description, case.created_by, case.created_at))
            tx.audit(case.created_at, case.created_by, "case_created", "case", case.id, {"name": case.name})
            tx.execute("INSERT INTO case_access_events(case_id,subject,action,by_actor,at) VALUES (?,?,?,?,?)",
                       (case.id, case.created_by, "grant", case.created_by, case.created_at))
        return tx.appended

    def register_evidence(self, rec: EvidenceRecord) -> Appended:
        with self._tx() as tx:
            tx.execute(
                "INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,"
                "source_description,acquisition_json,uploaded_by,uploaded_at,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rec.id, rec.case_id, rec.original_filename, rec.storage_relpath, rec.size_bytes, rec.sha256,
                 rec.sha1, rec.md5, rec.source_description, _dumps(rec.acquisition), rec.uploaded_by,
                 rec.uploaded_at, rec.state))
            details = {"sha256": rec.sha256, "size_bytes": rec.size_bytes, "original_filename": rec.original_filename,
                       "source_description": rec.source_description, "acquisition": rec.acquisition}
            tx.custody(rec.id, "uploaded", rec.uploaded_by, rec.uploaded_at, details)
            tx.audit(rec.uploaded_at, rec.uploaded_by, "evidence_ingested", "evidence", rec.id,
                     {"case_id": rec.case_id, "sha256": rec.sha256})
        return tx.appended

    def record_verification(self, *, evidence_id: str, expected: str, computed: Optional[str], result: str,
                            context: str, actor: str, at: str, detail: str, quarantine: bool) -> Appended:
        with self._tx() as tx:
            tx.execute(
                "INSERT INTO integrity_checks(evidence_id,algo,expected,computed,result,context,actor,at,detail)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (evidence_id, "sha256", expected, computed, result, context, actor, at, detail))
            d = {"result": result, "context": context, "expected_sha256": expected, "computed_sha256": computed}
            tx.custody(evidence_id, "verified" if result == "match" else "integrity_failure", actor, at,
                       {**d, "detail": detail})
            if quarantine:
                cur = tx.execute("UPDATE evidence_items SET state='quarantined' WHERE id=? AND state='available'",
                                 (evidence_id,))
                if cur.rowcount:
                    tx.custody(evidence_id, "quarantined", actor, at, {"reason": result})
            tx.audit(at, actor, "evidence_verified", "evidence", evidence_id, d)
        return tx.appended

    def append_audit(self, at: str, actor: str, action: str, object_type: str, object_id: str,
                     details: dict) -> Appended:
        with self._tx() as tx:
            tx.audit(at, actor, action, object_type, object_id, details)
        return tx.appended

    # ---- reads --------------------------------------------------------------------------
    def get_case(self, case_id: str) -> Case:
        r = self._fetchone("SELECT id,name,description,created_by,created_at FROM cases WHERE id=?", (case_id,))
        if r is None:
            raise NotFoundError(f"case not found: {case_id}")
        return Case(*r)

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        r = self._fetchone(
            "SELECT id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,"
            "source_description,acquisition_json,uploaded_by,uploaded_at,state FROM evidence_items WHERE id=?",
            (evidence_id,))
        if r is None:
            raise NotFoundError(f"evidence not found: {evidence_id}")
        return EvidenceRecord(*r[:9], json.loads(r[9]), *r[10:])

    def custody_events(self, evidence_id: str) -> list[CustodyEvent]:
        rows = self._fetchall("SELECT evidence_id,seq,at,actor,action,details_json,prev_hash,entry_hash "
                              "FROM custody_events WHERE evidence_id=? ORDER BY seq", (evidence_id,))
        return [CustodyEvent(r[0], r[1], r[2], r[3], r[4], json.loads(r[5]), r[6], r[7]) for r in rows]

    def custody_chain(self, evidence_id: str) -> list[ChainEntry]:
        return [ChainEntry(e.seq, e.prev_hash,
                           custody_payload(e.evidence_id, e.action, e.actor, e.at, e.details), e.entry_hash)
                for e in self.custody_events(evidence_id)]

    def audit_chain(self) -> list[ChainEntry]:
        rows = self._fetchall("SELECT seq,at,actor,action,object_type,object_id,details_json,prev_hash,entry_hash "
                              "FROM audit_log ORDER BY seq")
        return [ChainEntry(r[0], r[7], audit_payload(r[1], r[2], r[3], r[4], r[5], json.loads(r[6])), r[8])
                for r in rows]

    def integrity_checks(self, evidence_id: str) -> list[dict]:
        rows = self._fetchall("SELECT result,context,expected,computed,actor,at,detail FROM integrity_checks "
                              "WHERE evidence_id=? ORDER BY id", (evidence_id,))
        keys = ("result", "context", "expected", "computed", "actor", "at", "detail")
        return [dict(zip(keys, r)) for r in rows]

    # ---- case membership --------------------------------------------------------------------------------
    def record_case_access(self, *, case_id: str, subject: str, action: str, by_actor: str, at: str) -> Appended:
        if action not in ("grant", "revoke"):
            raise ValidationError("action must be grant or revoke")
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
                raise NotFoundError(f"case not found: {case_id}")
            tx.execute("INSERT INTO case_access_events(case_id,subject,action,by_actor,at) VALUES (?,?,?,?,?)",
                       (case_id, subject, action, by_actor, at))
            tx.audit(at, by_actor, "case_access_granted" if action == "grant" else "case_access_revoked", "case", case_id,
                     {"subject": subject})
        return tx.appended

    def has_case_access(self, case_id: str, subject: str) -> bool:
        r = self._fetchone("SELECT action FROM case_access_events WHERE case_id=? AND subject=? "
                           "ORDER BY id DESC LIMIT 1", (case_id, subject))
        return r is not None and r[0] == "grant"

    def case_members(self, case_id: str) -> list[str]:
        state: dict[str, str] = {}
        for subject, action in self._fetchall("SELECT subject,action FROM case_access_events WHERE case_id=? "
                                              "ORDER BY id", (case_id,)):
            state[subject] = action
        return sorted(s for s, a in state.items() if a == "grant")

    def cases_for(self, subject: str) -> list[Case]:
        state: dict[str, str] = {}
        for case_id, action in self._fetchall("SELECT case_id,action FROM case_access_events WHERE subject=? "
                                              "ORDER BY id", (subject,)):
            state[case_id] = action
        return [self.get_case(c) for c in sorted(c for c, a in state.items() if a == "grant")]

    def all_evidence(self) -> list[EvidenceRecord]:
        """Every evidence row of every case, oldest first (Phase 18: node-level store reconciliation; read-only)."""
        rows = self._fetchall("SELECT id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,"
                              "source_description,acquisition_json,uploaded_by,uploaded_at,state FROM evidence_items ORDER BY uploaded_at,id")
        return [EvidenceRecord(*r[:9], json.loads(r[9]), *r[10:]) for r in rows]

    def list_evidence(self, case_id: str) -> list[EvidenceRecord]:
        rows = self._fetchall("SELECT id FROM evidence_items WHERE case_id=? ORDER BY uploaded_at,id", (case_id,))
        return [self.get_evidence(r[0]) for r in rows]

    # ---- analysis ------------------------------------------------------------------------------------------
    _RUN_COLS = ("id,case_id,evidence_id,tool,tool_version,tool_path,adapter_version,status,requested_by,started_at,"
                 "finished_at,evidence_sha256_before,evidence_sha256_after,command_json,exit_code,detected_type_json,"
                 "limits_json,stderr_excerpt,error,raw_output_sha256,observation_count,truncated")

    def _insert_run(self, tx, run: AnalysisRun, observations: list[Observation]) -> None:
        if run.observation_count != len(observations):
            raise ValidationError("run.observation_count does not match the observations supplied")
        tx.execute(f"INSERT INTO analysis_runs({self._RUN_COLS}) VALUES ({','.join('?' * 22)})",
                   (run.id, run.case_id, run.evidence_id, run.tool, run.tool_version, run.tool_path,
                    run.adapter_version, run.status, run.requested_by, run.started_at, run.finished_at,
                    run.evidence_sha256_before, run.evidence_sha256_after, _dumps(run.command), run.exit_code,
                    _dumps(run.detected_type), _dumps(run.limits), run.stderr_excerpt, run.error,
                    run.raw_output_sha256, run.observation_count, int(run.truncated)))
        for o in observations:
            if (o.run_id, o.case_id, o.evidence_id) != (run.id, run.case_id, run.evidence_id):
                raise ValidationError("observation does not belong to this run")
            tx.execute("INSERT INTO observations(id,run_id,case_id,evidence_id,kind,key,value,created_at)"
                       " VALUES (?,?,?,?,?,?,?,?)",
                       (o.id, o.run_id, o.case_id, o.evidence_id, o.kind, o.key, o.value, o.created_at))
        d = {"run_id": run.id, "tool": run.tool, "tool_version": run.tool_version, "status": run.status,
             "observation_count": run.observation_count, "sha256_before": run.evidence_sha256_before,
             "sha256_after": run.evidence_sha256_after}
        tx.custody(run.evidence_id, "analyzed", run.requested_by, run.finished_at, d)
        tx.audit(run.finished_at, run.requested_by, "analysis_recorded", "evidence", run.evidence_id, d)

    def record_analysis(self, run: AnalysisRun, observations: list[Observation]) -> Appended:
        with self._tx() as tx:
            self._insert_run(tx, run, observations)
        return tx.appended

    def _run(self, r) -> AnalysisRun:
        return AnalysisRun(*r[:13], json.loads(r[13]), r[14], json.loads(r[15]), json.loads(r[16]), r[17], r[18],
                           r[19], r[20], bool(r[21]))

    def get_run(self, run_id: str) -> AnalysisRun:
        r = self._fetchone(f"SELECT {self._RUN_COLS} FROM analysis_runs WHERE id=?", (run_id,))
        if r is None:
            raise NotFoundError(f"analysis run not found: {run_id}")
        return self._run(r)

    def runs_for_evidence(self, evidence_id: str) -> list[AnalysisRun]:
        return [self._run(r) for r in self._fetchall(
            f"SELECT {self._RUN_COLS} FROM analysis_runs WHERE evidence_id=? ORDER BY started_at,id", (evidence_id,))]

    _OBS_COLS = "id,run_id,case_id,evidence_id,kind,key,value,created_at"

    def observations_for_run(self, run_id: str) -> list[Observation]:
        return [Observation(*r) for r in self._fetchall(
            f"SELECT {self._OBS_COLS} FROM observations WHERE run_id=? ORDER BY key,id", (run_id,))]

    def observations_by_ids(self, ids: list[str]) -> list[Observation]:
        out = []
        for i in ids:
            r = self._fetchone(f"SELECT {self._OBS_COLS} FROM observations WHERE id=?", (i,))
            if r is not None:
                out.append(Observation(*r))
        return out

    # ---- findings -------------------------------------------------------------------------------------------
    def create_finding(self, f: Finding) -> Appended:
        with self._tx() as tx:
            for oid in f.observation_ids:
                r = tx.execute("SELECT case_id FROM observations WHERE id=?", (oid,)).fetchone()
                if r is None or r[0] != f.case_id:
                    raise ValidationError(f"observation {oid} does not exist in case {f.case_id}")
            tx.execute("INSERT INTO findings(id,case_id,title,description,classification,author,created_at)"
                       " VALUES (?,?,?,?,?,?,?)",
                       (f.id, f.case_id, f.title, f.description, f.classification, f.author, f.created_at))
            for oid in f.observation_ids:
                tx.execute("INSERT INTO finding_observations(finding_id,observation_id) VALUES (?,?)", (f.id, oid))
            tx.audit(f.created_at, f.author, "finding_created", "case", f.case_id,
                     {"finding_id": f.id, "classification": f.classification, "observations": len(f.observation_ids)})
        return tx.appended

    def get_finding(self, finding_id: str) -> Finding:
        r = self._fetchone("SELECT id,case_id,title,description,classification,author,created_at FROM findings "
                           "WHERE id=?", (finding_id,))
        if r is None:
            raise NotFoundError(f"finding not found: {finding_id}")
        obs = self._fetchall("SELECT observation_id FROM finding_observations WHERE finding_id=? "
                             "ORDER BY observation_id", (finding_id,))
        return Finding(*r, tuple(o[0] for o in obs))

    def findings_for_case(self, case_id: str) -> list[Finding]:
        rows = self._fetchall("SELECT id FROM findings WHERE case_id=? ORDER BY created_at,id", (case_id,))
        return [self.get_finding(r[0]) for r in rows]

    def review_finding(self, rv: FindingReview) -> Appended:
        with self._tx() as tx:
            r = tx.execute("SELECT author,case_id FROM findings WHERE id=?", (rv.finding_id,)).fetchone()
            if r is None:
                raise NotFoundError(f"finding not found: {rv.finding_id}")
            if r[0] == rv.reviewer:
                raise AuthorizationError("a finding cannot be reviewed by its author")
            tx.execute("INSERT INTO finding_reviews(finding_id,reviewer,decision,comment,at) VALUES (?,?,?,?,?)",
                       (rv.finding_id, rv.reviewer, rv.decision, rv.comment, rv.at))
            tx.audit(rv.at, rv.reviewer, "finding_reviewed", "case", r[1],
                     {"finding_id": rv.finding_id, "decision": rv.decision})
        return tx.appended

    def reviews_for_finding(self, finding_id: str) -> list[FindingReview]:
        return [FindingReview(str(r[0]), *r[1:]) for r in self._fetchall(
            "SELECT id,finding_id,reviewer,decision,comment,at FROM finding_reviews WHERE finding_id=? ORDER BY id",
            (finding_id,))]

    # ---- reports ---------------------------------------------------------------------------------------------
    def record_report(self, rp: ReportRecord) -> Appended:
        with self._tx() as tx:
            tx.execute("INSERT INTO reports(id,case_id,generated_by,generated_at,content_json,content_sha256)"
                       " VALUES (?,?,?,?,?,?)",
                       (rp.id, rp.case_id, rp.generated_by, rp.generated_at, rp.content_json, rp.content_sha256))
            tx.audit(rp.generated_at, rp.generated_by, "report_generated", "case", rp.case_id,
                     {"report_id": rp.id, "content_sha256": rp.content_sha256})
        return tx.appended

    def get_report(self, report_id: str) -> ReportRecord:
        r = self._fetchone("SELECT id,case_id,generated_by,generated_at,content_json,content_sha256 FROM reports "
                           "WHERE id=?", (report_id,))
        if r is None:
            raise NotFoundError(f"report not found: {report_id}")
        return ReportRecord(*r)

    def reports_for_case(self, case_id: str) -> list[ReportRecord]:
        return [ReportRecord(*r) for r in self._fetchall(
            "SELECT id,case_id,generated_by,generated_at,content_json,content_sha256 FROM reports WHERE case_id=? "
            "ORDER BY generated_at,id", (case_id,))]

    # ---- authentication store ----------------------------------------------------------------------------------
    INVALIDATING = ("set_password", "set_roles", "disable", "revoke_sessions")

    def create_user(self, *, subject_id: str, username: str, username_norm: str, roles: tuple, password_hash: str,
                    at: str, by_actor: str, bootstrap: bool = False) -> Appended:
        with self._tx() as tx:
            if bootstrap:
                self._lock_audit(tx.conn)  # PostgreSQL: serialises concurrent bootstraps (SQLite: BEGIN IMMEDIATE already does)
            if bootstrap and tx.execute("SELECT 1 FROM auth_users LIMIT 1").fetchone() is not None:
                raise ValidationError("bootstrap refused: users already exist")
            if tx.execute("SELECT 1 FROM auth_users WHERE username_norm=?", (username_norm,)).fetchone() is not None:
                raise ValidationError("username already exists")
            tx.execute("INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES (?,?,?,?,?)",
                       (subject_id, username, username_norm, at, by_actor))
            tx.execute("INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor)"
                       " VALUES (?,?,?,?,?,?)", (subject_id, "set_password", password_hash, None, at, by_actor))
            tx.execute("INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor)"
                       " VALUES (?,?,?,?,?,?)", (subject_id, "set_roles", None, _dumps(sorted(roles)), at, by_actor))
            tx.audit(at, by_actor, "user_created", "user", subject_id,
                     {"username": username, "roles": sorted(roles), "bootstrap": bootstrap})
        return tx.appended

    def _user(self, row) -> UserRecord:
        subject_id, username, created_at = row
        pw, roles, disabled, last = "", (), False, 0
        for eid, action, ph, rj in self._fetchall(
                "SELECT id,action,password_hash,roles_json FROM auth_user_events WHERE subject_id=? ORDER BY id",
                (subject_id,)):
            last = eid
            if action == "set_password":
                pw = ph
            elif action == "set_roles":
                roles = tuple(json.loads(rj))
            elif action == "disable":
                disabled = True
            elif action == "enable":
                disabled = False
        return UserRecord(subject_id, username, roles, pw, disabled, last, created_at)

    def get_user_by_name(self, username_norm: str) -> UserRecord:
        r = self._fetchone("SELECT subject_id,username,created_at FROM auth_users WHERE username_norm=?", (username_norm,))
        if r is None:
            raise NotFoundError("user not found")
        return self._user(r)

    def get_user(self, subject_id: str) -> UserRecord:
        r = self._fetchone("SELECT subject_id,username,created_at FROM auth_users WHERE subject_id=?", (subject_id,))
        if r is None:
            raise NotFoundError("user not found")
        return self._user(r)

    def user_authz_state(self, subject_id: str) -> tuple[tuple, bool]:
        """(roles, disabled) of a user WITHOUT touching the password verifier: the analysis worker re-authorizes with
        this and its database role has no privilege on auth_user_events.password_hash."""
        if self._fetchone("SELECT 1 FROM auth_users WHERE subject_id=?", (subject_id,)) is None:
            raise NotFoundError("user not found")
        roles, disabled = (), False
        for action, rj in self._fetchall(
                "SELECT action,roles_json FROM auth_user_events WHERE subject_id=? AND action IN ('set_roles','disable','enable') "
                "ORDER BY id", (subject_id,)):
            if action == "set_roles":
                roles = tuple(json.loads(rj))
            else:
                disabled = action == "disable"
        return roles, disabled

    def list_users(self) -> list[UserRecord]:
        return [self._user(r) for r in self._fetchall(
            "SELECT subject_id,username,created_at FROM auth_users ORDER BY username_norm")]

    _EVENT_AUDIT = {"set_password": "user_password_changed", "set_roles": "user_roles_changed",
                    "disable": "user_disabled", "enable": "user_enabled", "revoke_sessions": "user_sessions_revoked"}

    def append_user_event(self, *, subject_id: str, action: str, by_actor: str, at: str,
                          password_hash: Optional[str] = None, roles: Optional[tuple] = None) -> Appended:
        if action not in self._EVENT_AUDIT:
            raise ValidationError(f"unknown user event: {action}")
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM auth_users WHERE subject_id=?", (subject_id,)).fetchone() is None:
                raise NotFoundError("user not found")
            tx.execute("INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor)"
                       " VALUES (?,?,?,?,?,?)",
                       (subject_id, action, password_hash, None if roles is None else _dumps(sorted(roles)), at, by_actor))
            details = {"roles": sorted(roles)} if roles is not None else {}
            tx.audit(at, by_actor, self._EVENT_AUDIT[action], "user", subject_id, details)  # never the hash
        return tx.appended

    def invalidating_events_since(self, subject_id: str, event_id: int) -> int:
        ph = ",".join("?" * len(self.INVALIDATING))
        r = self._fetchone(f"SELECT count(*) FROM auth_user_events WHERE subject_id=? AND id>? AND action IN ({ph})",
                           (subject_id, event_id, *self.INVALIDATING))
        return int(r[0])

    def record_login(self, *, username_norm: str, subject_id: Optional[str], success: bool, at: str, detail: str,
                     session: Optional[SessionRecord] = None) -> Appended:
        """Unknown usernames are recorded in auth_login_attempts only (so unauthenticated floods cannot grow the
        tamper-evident audit chain); logins for existing users are audited."""
        with self._tx() as tx:
            tx.execute("INSERT INTO auth_login_attempts(username_norm,subject_id,success,at,detail) VALUES (?,?,?,?,?)",
                       (username_norm[:64], subject_id, int(success), at, detail[:200]))
            if success:
                if session is None or subject_id is None:
                    raise ValidationError("a successful login needs a session")
                tx.execute("INSERT INTO auth_sessions(token_hash,subject_id,issued_at,expires_at,event_watermark)"
                           " VALUES (?,?,?,?,?)", (session.token_hash, session.subject_id, session.issued_at,
                                                   session.expires_at, session.event_watermark))
                tx.audit(at, f"user:{subject_id}", "login_succeeded", "user", subject_id,
                         {"session": session.token_hash[:12], "expires_at": session.expires_at})
            elif subject_id is not None:
                tx.audit(at, f"user:{subject_id}", "login_failed", "user", subject_id, {"reason": detail[:100]})
        return tx.appended

    def recent_logins(self, username_norm: str, limit: int) -> list[tuple]:
        return [(bool(r[0]), r[1]) for r in self._fetchall(
            "SELECT success,at FROM auth_login_attempts WHERE username_norm=? ORDER BY id DESC LIMIT ?",
            (username_norm[:64], limit))]

    def get_session(self, token_hash: str) -> SessionRecord:
        r = self._fetchone(
            "SELECT s.token_hash,s.subject_id,s.issued_at,s.expires_at,s.event_watermark,"
            "(SELECT 1 FROM auth_session_revocations v WHERE v.token_hash=s.token_hash) "
            "FROM auth_sessions s WHERE s.token_hash=?", (token_hash,))
        if r is None:
            raise NotFoundError("session not found")
        return SessionRecord(*r[:5], revoked=r[5] is not None)

    def revoke_session(self, *, token_hash: str, at: str, reason: str, actor: str) -> Appended:
        with self._tx() as tx:
            row = tx.execute("SELECT subject_id FROM auth_sessions WHERE token_hash=?", (token_hash,)).fetchone()
            if row is None:
                raise NotFoundError("session not found")
            if tx.execute("SELECT 1 FROM auth_session_revocations WHERE token_hash=?", (token_hash,)).fetchone():
                return []  # already revoked: idempotent
            tx.execute("INSERT INTO auth_session_revocations(token_hash,at,reason) VALUES (?,?,?)",
                       (token_hash, at, reason))
            tx.audit(at, actor, "session_revoked", "user", row[0], {"session": token_hash[:12], "reason": reason})
        return tx.appended

    # ======================================================================================================================
    # Durable analysis queue (migration 0004)
    # State of a job = the LAST row of analysis_job_events. All queue changes run under one lock (advisory lock on
    # PostgreSQL, BEGIN IMMEDIATE on SQLite) and validate the transition before appending. Timestamps are compared as
    # strings: they are always UTC ISO-8601 with microseconds and +00:00 (service clock), which sorts chronologically.
    # ======================================================================================================================
    _JOB_COLS = "id,case_id,evidence_id,tool,profile,requested_by,created_at,max_attempts"
    _JOB_READ = _JOB_COLS + ",(SELECT i.partition_artifact_id FROM analysis_job_inputs i WHERE i.job_id=analysis_jobs.id)"
    _EV_COLS = "state,at,worker,attempt,lease_expires_at,available_at,run_id,detail_json"
    _LATEST = "(SELECT MAX(x.id) FROM analysis_job_events x WHERE x.job_id=e.job_id)"

    def _view(self, tx, job_id: str) -> JobView:
        j = tx.execute(f"SELECT {self._JOB_READ} FROM analysis_jobs WHERE id=?", (job_id,)).fetchone()
        if j is None:
            raise NotFoundError(f"job not found: {job_id}")
        e = tx.execute(f"SELECT {self._EV_COLS} FROM analysis_job_events WHERE job_id=? ORDER BY id DESC LIMIT 1",
                       (job_id,)).fetchone()
        return JobView(AnalysisJob(*j), e[0], e[3], e[2], e[4], e[5], e[6], e[1], json.loads(e[7]))

    def _event(self, tx, prev: Optional[JobView], job_id: str, state: str, at: str, actor: str, *,
               worker: Optional[str] = None, attempt: int = 0, lease: Optional[str] = None,
               available: Optional[str] = None, run_id: Optional[str] = None, detail: Optional[dict] = None) -> None:
        before = prev.state if prev else None
        if state not in JOB_TRANSITIONS.get(before, frozenset()):
            raise ValidationError(f"illegal job transition {before} -> {state}")
        tx.execute("INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,"
                   "available_at,run_id,detail_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (job_id, state, at, actor, worker, attempt, lease, available, run_id, _dumps(detail or {})))

    @staticmethod
    def _plus(ts: str, seconds: int) -> str:
        return (datetime.fromisoformat(ts) + timedelta(seconds=seconds)).isoformat(timespec="microseconds")

    def _holder(self, tx, job_id: str, worker: str, now: str, attempt: Optional[int] = None) -> JobView:
        """The job's current state, if `worker` holds its lease. `attempt` is a FENCING token (Phase 16): a worker that lost the job and (e.g. after a
        restart with the same worker id) sees a NEWER attempt of it running must not act on it, so a given attempt that differs from the current
        one is refused as a lost lease. Callers that do not pass it keep the Phase 15 behaviour."""
        v = self._view(tx, job_id)
        if v.state not in JOB_ACTIVE or v.worker != worker or (v.lease_expires_at and v.lease_expires_at <= now) \
                or (attempt is not None and v.attempt != attempt):
            raise LeaseLostError(f"worker {worker!r} does not hold job {job_id}")
        return v

    def submit_job(self, job: AnalysisJob, *, max_queued: int) -> tuple[JobView, bool, Appended]:
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            ev = tx.execute("SELECT case_id FROM evidence_items WHERE id=?", (job.evidence_id,)).fetchone()
            if ev is None or ev[0] != job.case_id:
                raise NotFoundError("evidence not found in this case")
            if job.partition_artifact_id is not None:
                art = tx.execute("SELECT case_id,evidence_id,type FROM artifacts WHERE id=?", (job.partition_artifact_id,)).fetchone()
                if art is None or art[0] != job.case_id or art[1] != job.evidence_id or art[2] != "disk_partition":
                    raise NotFoundError("partition artifact not found in this evidence item")      # same answer for missing and cross-case
            for (jid,) in tx.execute("SELECT id FROM analysis_jobs WHERE evidence_id=? AND tool=?",
                                     (job.evidence_id, job.tool)).fetchall():
                v = self._view(tx, jid)
                if v.state not in JOB_TERMINAL and v.job.partition_artifact_id == job.partition_artifact_id:
                    return v, False, []  # one active job per (evidence, tool, partition): no duplicate execution
            active = tx.execute(
                "SELECT COUNT(*) FROM analysis_jobs j WHERE (SELECT e.state FROM analysis_job_events e WHERE "
                "e.job_id=j.id ORDER BY e.id DESC LIMIT 1) NOT IN ('cancelled','succeeded','failed')").fetchone()[0]
            if active >= max_queued:
                raise QueueFullError("too many analysis jobs are queued or running")
            tx.execute(f"INSERT INTO analysis_jobs({self._JOB_COLS}) VALUES (?,?,?,?,?,?,?,?)",
                       (job.id, job.case_id, job.evidence_id, job.tool, job.profile, job.requested_by, job.created_at,
                        job.max_attempts))
            if job.partition_artifact_id is not None:
                tx.execute("INSERT INTO analysis_job_inputs(job_id,case_id,evidence_id,partition_artifact_id) VALUES (?,?,?,?)",
                           (job.id, job.case_id, job.evidence_id, job.partition_artifact_id))
            self._event(tx, None, job.id, "queued", job.created_at, job.requested_by, available=job.created_at)
            tx.audit(job.created_at, job.requested_by, "job_submitted", "evidence", job.evidence_id,
                     {"job_id": job.id, "tool": job.tool, "profile": job.profile,
                      **({"partition_artifact_id": job.partition_artifact_id} if job.partition_artifact_id else {})})
            view = self._view(tx, job.id)
        return view, True, tx.appended

    def _expire_leases(self, tx, now: str, backoff_base_s: int) -> None:
        rows = tx.execute(
            "SELECT e.job_id FROM analysis_job_events e WHERE e.id=" + self._LATEST +
            " AND e.state IN ('running','heartbeat','cancel_requested') AND e.lease_expires_at <= ?", (now,)).fetchall()
        for (jid,) in rows:
            v = self._view(tx, jid)
            actor = f"system:recovery"
            if v.state == "cancel_requested":
                self._event(tx, v, jid, "cancelled", now, actor, worker=v.worker, attempt=v.attempt,
                            detail={"reason": "lease_expired_while_cancelling", "previous_worker": v.worker})
                tx.audit(now, actor, "job_cancelled", "evidence", v.job.evidence_id,
                         {"job_id": jid, "reason": "lease_expired_while_cancelling"})
            elif v.attempt < v.job.max_attempts:
                self._event(tx, v, jid, "queued", now, actor, attempt=v.attempt,
                            available=self._plus(now, retry_delay(v.attempt, backoff_base_s)),
                            detail={"reason": "lease_expired", "previous_worker": v.worker})
                tx.audit(now, actor, "job_requeued", "evidence", v.job.evidence_id,
                         {"job_id": jid, "reason": "lease_expired", "attempt": v.attempt})
            else:
                self._event(tx, v, jid, "failed", now, actor, worker=v.worker, attempt=v.attempt,
                            detail={"reason": "lease_expired_max_attempts", "previous_worker": v.worker})
                tx.audit(now, actor, "job_failed", "evidence", v.job.evidence_id,
                         {"job_id": jid, "reason": "lease_expired_max_attempts", "attempt": v.attempt})

    def claim_job(self, worker: str, now: str, lease_s: int, *, backoff_base_s: int = 15) -> tuple[Optional[JobView], Appended]:
        if not worker or lease_s < 5:
            raise ValidationError("worker id required and lease must be >= 5 s")
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            self._expire_leases(tx, now, backoff_base_s)
            row = tx.execute(
                "SELECT e.job_id FROM analysis_job_events e JOIN analysis_jobs j ON j.id=e.job_id WHERE e.id=" +
                self._LATEST + " AND e.state='queued' AND e.available_at <= ? ORDER BY j.created_at, j.id LIMIT 1",
                (now,)).fetchone()
            if row is None:
                return None, tx.appended
            v = self._view(tx, row[0])
            actor = f"worker:{worker}"
            self._event(tx, v, v.job.id, "running", now, actor, worker=worker, attempt=v.attempt + 1,
                        lease=self._plus(now, lease_s), detail={"claimed": True})
            tx.audit(now, actor, "job_claimed", "evidence", v.job.evidence_id,
                     {"job_id": v.job.id, "attempt": v.attempt + 1})
            claimed = self._view(tx, v.job.id)
        return claimed, tx.appended

    def heartbeat_job(self, job_id: str, worker: str, now: str, lease_s: int, *, attempt: Optional[int] = None) -> JobView:
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._holder(tx, job_id, worker, now, attempt)
            if v.state == "cancel_requested":
                return v  # the lease is not extended: the worker must stop promptly
            self._event(tx, v, job_id, "heartbeat", now, f"worker:{worker}", worker=worker, attempt=v.attempt,
                        lease=self._plus(now, lease_s))
            return self._view(tx, job_id)

    def request_cancel(self, job_id: str, actor: str, now: str) -> tuple[JobView, Appended]:
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._view(tx, job_id)
            if v.state in JOB_TERMINAL:
                raise ValidationError(f"job already finished ({v.state})")
            if v.state == "cancel_requested":
                return v, []
            if v.state == "queued":
                self._event(tx, v, job_id, "cancelled", now, actor, attempt=v.attempt, detail={"reason": "cancelled_while_queued"})
                tx.audit(now, actor, "job_cancelled", "evidence", v.job.evidence_id, {"job_id": job_id, "while": "queued"})
            else:
                self._event(tx, v, job_id, "cancel_requested", now, actor, worker=v.worker, attempt=v.attempt,
                            lease=v.lease_expires_at, detail={})
                tx.audit(now, actor, "job_cancel_requested", "evidence", v.job.evidence_id, {"job_id": job_id})
            out = self._view(tx, job_id)
        return out, tx.appended

    def finish_cancelled(self, job_id: str, worker: str, now: str, detail: dict, *, attempt: Optional[int] = None) -> Appended:
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._holder(tx, job_id, worker, now, attempt)
            actor = f"worker:{worker}"
            self._event(tx, v, job_id, "cancelled", now, actor, worker=worker, attempt=v.attempt, detail=detail)
            tx.audit(now, actor, "job_cancelled", "evidence", v.job.evidence_id, {"job_id": job_id, "while": "running"})
        return tx.appended

    def release_job(self, job_id: str, worker: str, now: str, *, retryable: bool, reason: str, detail: dict,
                    backoff_base_s: int = 15, attempt: Optional[int] = None) -> tuple[JobView, Appended]:
        """Infrastructure failure or shutdown: back to the queue if attempts remain (and retryable), else failed."""
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._holder(tx, job_id, worker, now, attempt)
            actor = f"worker:{worker}"
            d = {**detail, "reason": reason}
            if v.state == "cancel_requested":
                self._event(tx, v, job_id, "cancelled", now, actor, worker=worker, attempt=v.attempt, detail=d)
                tx.audit(now, actor, "job_cancelled", "evidence", v.job.evidence_id, {"job_id": job_id, "reason": reason})
            elif retryable and v.attempt < v.job.max_attempts:
                self._event(tx, v, job_id, "queued", now, actor, attempt=v.attempt,
                            available=self._plus(now, retry_delay(v.attempt, backoff_base_s)), detail=d)
                tx.audit(now, actor, "job_requeued", "evidence", v.job.evidence_id,
                         {"job_id": job_id, "reason": reason, "attempt": v.attempt})
            else:
                self._event(tx, v, job_id, "failed", now, actor, worker=worker, attempt=v.attempt, detail=d)
                tx.audit(now, actor, "job_failed", "evidence", v.job.evidence_id,
                         {"job_id": job_id, "reason": reason, "attempt": v.attempt})
            out = self._view(tx, job_id)
        return out, tx.appended

    def fail_job(self, job_id: str, worker: str, now: str, reason: str, detail: dict, *, attempt: Optional[int] = None) -> Appended:
        """Terminal failure that must not be retried (not authorized, integrity failure, unsupported type...)."""
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._holder(tx, job_id, worker, now, attempt)
            actor = f"worker:{worker}"
            self._event(tx, v, job_id, "failed", now, actor, worker=worker, attempt=v.attempt,
                        detail={**detail, "reason": reason})
            tx.audit(now, actor, "job_failed", "evidence", v.job.evidence_id,
                     {"job_id": job_id, "reason": reason, "attempt": v.attempt})
        return tx.appended

    def record_job_result(self, job_id: str, worker: str, now: str, run: AnalysisRun, observations: list[Observation],
                          provenance: RunProvenance, raw_outputs: list[RawOutput]) -> Appended:
        """The ONLY way a job produces a run: lease holder check, run + observations + custody + provenance + raw
        output index + the final job event, all in one transaction (a second result for a job violates a UNIQUE key)."""
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            v = self._holder(tx, job_id, worker, now, provenance.attempt)      # fenced by the attempt the result was produced for
            if (run.case_id, run.evidence_id) != (v.job.case_id, v.job.evidence_id) or provenance.run_id != run.id \
                    or provenance.job_id != job_id:
                raise ValidationError("result does not belong to this job")
            self._insert_run(tx, run, observations)
            tx.execute("INSERT INTO analysis_run_provenance(run_id,job_id,worker,attempt,backend,rootfs_sha256,profile,"
                       "isolation_json) VALUES (?,?,?,?,?,?,?,?)",
                       (provenance.run_id, job_id, provenance.worker, provenance.attempt, provenance.backend,
                        provenance.rootfs_sha256, provenance.profile, _dumps(provenance.isolation)))
            for r in raw_outputs:
                if r.run_id != run.id:
                    raise ValidationError("raw output does not belong to this run")
                tx.execute("INSERT INTO run_raw_outputs(run_id,stream,relpath,size_bytes,sha256,truncated) "
                           "VALUES (?,?,?,?,?,?)", (r.run_id, r.stream, r.relpath, r.size_bytes, r.sha256, int(r.truncated)))
            ok = run.status == "completed"
            state = "succeeded" if ok else "failed"
            actor = f"worker:{worker}"
            self._event(tx, v, job_id, state, now, actor, worker=worker, attempt=v.attempt, run_id=run.id,
                        detail={"run_status": run.status})
            tx.audit(now, actor, "job_succeeded" if ok else "job_failed", "evidence", run.evidence_id,
                     {"job_id": job_id, "run_id": run.id, "run_status": run.status, "attempt": v.attempt})
        return tx.appended

    def get_job(self, job_id: str) -> JobView:
        conn = self._connect()
        try:
            class _R:  # read-only helper with the same execute() shape as a transaction
                def execute(_s, sql, params=()):
                    return conn.execute(self._q(sql), params)
            return self._view(_R(), job_id)
        finally:
            conn.close()

    def jobs_for_evidence(self, evidence_id: str) -> list[JobView]:
        rows = self._fetchall("SELECT id FROM analysis_jobs WHERE evidence_id=? ORDER BY created_at,id", (evidence_id,))
        return [self.get_job(r[0]) for r in rows]

    def job_events(self, job_id: str) -> list[dict]:
        rows = self._fetchall("SELECT state,at,actor,worker,attempt,lease_expires_at,available_at,run_id,detail_json "
                              "FROM analysis_job_events WHERE job_id=? ORDER BY id", (job_id,))
        keys = ("state", "at", "actor", "worker", "attempt", "lease_expires_at", "available_at", "run_id")
        return [{**dict(zip(keys, r[:8])), "detail": json.loads(r[8])} for r in rows]

    def get_provenance(self, run_id: str) -> Optional[RunProvenance]:
        r = self._fetchone("SELECT run_id,job_id,worker,attempt,backend,rootfs_sha256,profile,isolation_json FROM "
                           "analysis_run_provenance WHERE run_id=?", (run_id,))
        return None if r is None else RunProvenance(*r[:7], json.loads(r[7]))

    def raw_outputs_for_run(self, run_id: str) -> list[RawOutput]:
        return [RawOutput(r[0], r[1], r[2], r[3], r[4], bool(r[5])) for r in self._fetchall(
            "SELECT run_id,stream,relpath,size_bytes,sha256,truncated FROM run_raw_outputs WHERE run_id=? ORDER BY stream",
            (run_id,))]

    def record_worker_status(self, worker: str, at: str, status: dict) -> None:
        with self._tx() as tx:
            tx.execute("INSERT INTO worker_status_events(worker,at,status_json) VALUES (?,?,?)", (worker, at, _dumps(status)))

    def latest_worker_statuses(self) -> list[dict]:
        rows = self._fetchall(
            "SELECT w.worker,w.at,w.status_json FROM worker_status_events w WHERE w.id=(SELECT MAX(x.id) FROM "
            "worker_status_events x WHERE x.worker=w.worker) ORDER BY w.worker")
        return [{"worker": r[0], "at": r[1], "status": json.loads(r[2])} for r in rows]
