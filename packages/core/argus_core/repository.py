"""SQLite repository: DEVELOPMENT AND TESTS ONLY.

The production backend is PostgreSQL (ADR 0002, docs/spec/POSTGRES.md). SQLite is kept so the
test suite runs anywhere with no services. Integrity rules (append-only tables, immutable evidence
columns, sticky quarantine, lineage all-or-nothing) are enforced by triggers/constraints below,
mirroring packages/core/migrations/postgres/0001_initial.sql.
"""
from __future__ import annotations

import sqlite3

from .repository_api import Appended  # noqa: F401  (re-exported for existing importers)
from .repository_sql import SqlRepositoryBase, audit_payload, custody_payload  # noqa: F401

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


class SqliteRepository(SqlRepositoryBase):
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

    def _begin_sql(self) -> str:
        return "BEGIN IMMEDIATE"  # takes the write lock up front: appends are serialized
