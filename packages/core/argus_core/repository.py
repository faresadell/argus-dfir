"""Persistence layer.

DEVELOPMENT-ONLY BACKEND: SQLite (stdlib). The intended production store is PostgreSQL
(ADR 0002, docs/spec/DATA_MODEL.md). It is not used here because no PostgreSQL driver can be
installed in the current build environment (PyPI blocked). Keep all SQL inside this module so a
PostgresRepository with the same public methods can replace it. Integrity rules (append-only
tables, immutable evidence columns, lineage all-or-nothing) are enforced by database triggers/
constraints, not only by application code.

Every write method returns the chain entries it appended as (chain_name, seq, entry_hash) so the
caller can record external anchors after the transaction committed.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator, Optional

from .errors import NotFoundError
from .hashchain import GENESIS, ChainEntry, compute_entry_hash
from .models import Case, CustodyEvent, EvidenceRecord

Appended = list[tuple[str, int, str]]

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, name TEXT NOT NULL CHECK(length(name)>0), description TEXT NOT NULL,
  created_by TEXT NOT NULL CHECK(length(created_by)>0), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS evidence_items(
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  parent_evidence_id TEXT REFERENCES evidence_items(id),
  derivation_kind TEXT, derivation_job_id TEXT, derived_path TEXT,
  original_filename TEXT NOT NULL, storage_relpath TEXT NOT NULL UNIQUE,
  size_bytes INTEGER NOT NULL CHECK(size_bytes>=0),
  sha256 TEXT NOT NULL CHECK(length(sha256)=64), sha1 TEXT NOT NULL, md5 TEXT NOT NULL,
  source_description TEXT NOT NULL, acquisition_json TEXT NOT NULL,
  uploaded_by TEXT NOT NULL CHECK(length(uploaded_by)>0), uploaded_at TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('available','quarantined')),
  CHECK((parent_evidence_id IS NULL AND derivation_kind IS NULL AND derivation_job_id IS NULL AND derived_path IS NULL)
     OR (parent_evidence_id IS NOT NULL AND derivation_kind IS NOT NULL AND derivation_job_id IS NOT NULL AND derived_path IS NOT NULL)));

CREATE TABLE IF NOT EXISTS integrity_checks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
  algo TEXT NOT NULL, expected TEXT NOT NULL, computed TEXT,
  result TEXT NOT NULL CHECK(result IN ('match','mismatch','missing','error')),
  context TEXT NOT NULL CHECK(context IN ('pre_job','post_job','periodic','manual')),
  actor TEXT NOT NULL, at TEXT NOT NULL, detail TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS custody_events(
  evidence_id TEXT NOT NULL REFERENCES evidence_items(id),
  seq INTEGER NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  details_json TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
  PRIMARY KEY(evidence_id, seq));

CREATE TABLE IF NOT EXISTS audit_log(
  seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  object_type TEXT NOT NULL, object_id TEXT NOT NULL, details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);

CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody_events
  BEGIN SELECT RAISE(ABORT,'custody_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody_events
  BEGIN SELECT RAISE(ABORT,'custody_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS checks_no_update BEFORE UPDATE ON integrity_checks
  BEGIN SELECT RAISE(ABORT,'integrity_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS checks_no_delete BEFORE DELETE ON integrity_checks
  BEGIN SELECT RAISE(ABORT,'integrity_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence_items
  BEGIN SELECT RAISE(ABORT,'evidence_items rows cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS evidence_immutable BEFORE UPDATE ON evidence_items
  WHEN OLD.id IS NOT NEW.id OR OLD.case_id IS NOT NEW.case_id
    OR OLD.parent_evidence_id IS NOT NEW.parent_evidence_id OR OLD.derivation_kind IS NOT NEW.derivation_kind
    OR OLD.derivation_job_id IS NOT NEW.derivation_job_id OR OLD.derived_path IS NOT NEW.derived_path
    OR OLD.original_filename IS NOT NEW.original_filename OR OLD.storage_relpath IS NOT NEW.storage_relpath
    OR OLD.size_bytes IS NOT NEW.size_bytes OR OLD.sha256 IS NOT NEW.sha256 OR OLD.sha1 IS NOT NEW.sha1
    OR OLD.md5 IS NOT NEW.md5 OR OLD.source_description IS NOT NEW.source_description
    OR OLD.acquisition_json IS NOT NEW.acquisition_json OR OLD.uploaded_by IS NOT NEW.uploaded_by
    OR OLD.uploaded_at IS NOT NEW.uploaded_at
    OR (OLD.state='quarantined' AND NEW.state<>'quarantined')
  BEGIN SELECT RAISE(ABORT,'evidence_items: immutable column or illegal state change'); END;
"""


def _dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def custody_payload(evidence_id: str, action: str, actor: str, at: str, details: dict) -> dict:
    return {"evidence_id": evidence_id, "action": action, "actor": actor, "at": at, "details": details}


def audit_payload(at: str, actor: str, action: str, object_type: str, object_id: str, details: dict) -> dict:
    return {"at": at, "actor": actor, "action": action, "object_type": object_type,
            "object_id": object_id, "details": details}


class _Tx:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.appended: Appended = []

    def custody(self, evidence_id: str, action: str, actor: str, at: str, details: dict) -> None:
        row = self.conn.execute(
            "SELECT seq, entry_hash FROM custody_events WHERE evidence_id=? ORDER BY seq DESC LIMIT 1",
            (evidence_id,)).fetchone()
        seq, prev = (1, GENESIS) if row is None else (row[0] + 1, row[1])
        h = compute_entry_hash(seq, prev, custody_payload(evidence_id, action, actor, at, details))
        self.conn.execute("INSERT INTO custody_events VALUES (?,?,?,?,?,?,?,?)",
                          (evidence_id, seq, at, actor, action, _dumps(details), prev, h))
        self.appended.append((f"custody-{evidence_id}", seq, h))

    def audit(self, at: str, actor: str, action: str, object_type: str, object_id: str, details: dict) -> None:
        row = self.conn.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (1, GENESIS) if row is None else (row[0] + 1, row[1])
        h = compute_entry_hash(seq, prev, audit_payload(at, actor, action, object_type, object_id, details))
        self.conn.execute("INSERT INTO audit_log VALUES (?,?,?,?,?,?,?,?,?)",
                          (seq, at, actor, action, object_type, object_id, _dumps(details), prev, h))
        self.appended.append(("audit", seq, h))


class SqliteRepository:
    def __init__(self, db_path) -> None:
        self.db_path = str(db_path)
        c = self._connect()
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
        finally:
            c.close()

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        c.execute("PRAGMA foreign_keys=ON")
        return c

    @contextmanager
    def _tx(self) -> Iterator[_Tx]:
        conn = self._connect()
        tx = _Tx(conn)
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield tx
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    # ---- writes ----------------------------------------------------------
    def create_case(self, case: Case) -> Appended:
        with self._tx() as tx:
            tx.conn.execute("INSERT INTO cases VALUES (?,?,?,?,?)",
                            (case.id, case.name, case.description, case.created_by, case.created_at))
            tx.audit(case.created_at, case.created_by, "case_created", "case", case.id, {"name": case.name})
        return tx.appended

    def register_evidence(self, rec: EvidenceRecord) -> Appended:
        with self._tx() as tx:
            tx.conn.execute(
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
            tx.conn.execute(
                "INSERT INTO integrity_checks(evidence_id,algo,expected,computed,result,context,actor,at,detail)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (evidence_id, "sha256", expected, computed, result, context, actor, at, detail))
            d = {"result": result, "context": context, "expected_sha256": expected, "computed_sha256": computed}
            tx.custody(evidence_id, "verified" if result == "match" else "integrity_failure", actor, at,
                       {**d, "detail": detail})
            if quarantine:
                cur = tx.conn.execute("UPDATE evidence_items SET state='quarantined' WHERE id=? AND state='available'",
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

    # ---- reads -------------------------------------------------------------
    def get_case(self, case_id: str) -> Case:
        c = self._connect()
        try:
            r = c.execute("SELECT id,name,description,created_by,created_at FROM cases WHERE id=?",
                          (case_id,)).fetchone()
        finally:
            c.close()
        if r is None:
            raise NotFoundError(f"case not found: {case_id}")
        return Case(*r)

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        c = self._connect()
        try:
            r = c.execute("SELECT id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,"
                          "source_description,acquisition_json,uploaded_by,uploaded_at,state "
                          "FROM evidence_items WHERE id=?", (evidence_id,)).fetchone()
        finally:
            c.close()
        if r is None:
            raise NotFoundError(f"evidence not found: {evidence_id}")
        return EvidenceRecord(*r[:9], json.loads(r[9]), *r[10:])

    def custody_events(self, evidence_id: str) -> list[CustodyEvent]:
        c = self._connect()
        try:
            rows = c.execute("SELECT evidence_id,seq,at,actor,action,details_json,prev_hash,entry_hash "
                             "FROM custody_events WHERE evidence_id=? ORDER BY seq", (evidence_id,)).fetchall()
        finally:
            c.close()
        return [CustodyEvent(r[0], r[1], r[2], r[3], r[4], json.loads(r[5]), r[6], r[7]) for r in rows]

    def custody_chain(self, evidence_id: str) -> list[ChainEntry]:
        return [ChainEntry(e.seq, e.prev_hash,
                           custody_payload(e.evidence_id, e.action, e.actor, e.at, e.details), e.entry_hash)
                for e in self.custody_events(evidence_id)]

    def audit_chain(self) -> list[ChainEntry]:
        c = self._connect()
        try:
            rows = c.execute("SELECT seq,at,actor,action,object_type,object_id,details_json,prev_hash,entry_hash "
                             "FROM audit_log ORDER BY seq").fetchall()
        finally:
            c.close()
        return [ChainEntry(r[0], r[7], audit_payload(r[1], r[2], r[3], r[4], r[5], json.loads(r[6])), r[8])
                for r in rows]

    def integrity_checks(self, evidence_id: str) -> list[dict]:
        c = self._connect()
        try:
            rows = c.execute("SELECT result,context,expected,computed,actor,at,detail FROM integrity_checks "
                             "WHERE evidence_id=? ORDER BY id", (evidence_id,)).fetchall()
        finally:
            c.close()
        keys = ("result", "context", "expected", "computed", "actor", "at", "detail")
        return [dict(zip(keys, r)) for r in rows]
