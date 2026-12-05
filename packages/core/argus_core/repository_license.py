"""Licence installations (migration 0012). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

`license_installs` is APPEND-ONLY: installing a licence adds a row (the full signed document, its SHA-256 and who installed it) and an
audit-chain entry in the same transaction. The current licence is the newest row. Nothing is ever deleted, so the licence history of an
instance stays reviewable."""
from __future__ import annotations

import hashlib
from typing import Any, Callable, Optional

LICENSE_DDL = """
CREATE TABLE IF NOT EXISTS license_installs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id TEXT NOT NULL CHECK(length(license_id) BETWEEN 1 AND 128),
  document TEXT NOT NULL CHECK(length(document) BETWEEN 2 AND 65536),
  document_sha256 TEXT NOT NULL CHECK(length(document_sha256) = 64),
  installed_by TEXT NOT NULL CHECK(length(installed_by) > 0),
  installed_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS license_installs_no_update BEFORE UPDATE ON license_installs
  BEGIN SELECT RAISE(ABORT,'license_installs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS license_installs_no_delete BEFORE DELETE ON license_installs
  BEGIN SELECT RAISE(ABORT,'license_installs is append-only'); END;
"""


class LicenseRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    def record_license_install(self, *, license_id: str, document: str, actor: str, at: str, details: dict):
        digest = hashlib.sha256(document.encode("utf-8")).hexdigest()
        with self._tx() as tx:
            tx.execute("INSERT INTO license_installs(license_id,document,document_sha256,installed_by,installed_at) VALUES (?,?,?,?,?)",
                       (license_id, document, digest, actor, at))
            tx.audit(at, actor, "license_installed", "license", license_id, {**details, "document_sha256": digest})
        return tx.appended

    def latest_license(self) -> Optional[dict]:
        rows = self._fetchall("SELECT id,license_id,document,document_sha256,installed_by,installed_at FROM license_installs ORDER BY id DESC LIMIT 1")
        if not rows:
            return None
        r = rows[0]
        return {"id": r[0], "license_id": r[1], "document": r[2], "document_sha256": r[3], "installed_by": r[4], "installed_at": r[5]}

    def license_history(self) -> list:
        return [{"id": r[0], "license_id": r[1], "document_sha256": r[2], "installed_by": r[3], "installed_at": r[4]} for r in
                self._fetchall("SELECT id,license_id,document_sha256,installed_by,installed_at FROM license_installs ORDER BY id DESC")]

    def newest_audit_at(self) -> Optional[str]:
        rows = self._fetchall("SELECT at FROM audit_log ORDER BY seq DESC LIMIT 1")
        return rows[0][0] if rows else None

    def count_cases(self) -> int:
        return int(self._fetchall("SELECT count(*) FROM cases")[0][0])
