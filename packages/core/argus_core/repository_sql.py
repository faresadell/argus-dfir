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

from .errors import NotFoundError
from .hashchain import GENESIS, ChainEntry, compute_entry_hash
from .models import Case, CustodyEvent, EvidenceRecord
from .repository_api import Appended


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


class SqlRepositoryBase:
    # ---- dialect hooks -----------------------------------------------------
    def _connect(self) -> Any:  # returns a connection in autocommit mode
        raise NotImplementedError

    def _begin_sql(self) -> str:
        raise NotImplementedError

    def _q(self, sql: str) -> str:
        return sql

    def _lock_custody(self, conn: Any, evidence_id: str) -> None:
        """Serialize appends to one evidence's custody chain (no-op if the transaction already does)."""

    def _lock_audit(self, conn: Any) -> None:
        """Serialize appends to the global audit chain."""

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
