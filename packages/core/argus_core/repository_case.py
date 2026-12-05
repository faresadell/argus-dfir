"""Case lifecycle and audit browsing (migration 0011). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

* `case_events` is APPEND-ONLY: a case row is never changed. Its current status/name/description are the latest values recorded in
  `case_events` over the original `cases` row, and the full history stays visible. Every change is mirrored into the audit chain in
  the same transaction.
* Audit browsing is read-only and bounded (keyset paging on `seq`). Filters are fixed SQL with bound parameters; values chosen by a client
  are never interpolated.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .errors import NotFoundError, ValidationError

CASE_STATUSES = ("open", "in_progress", "on_hold", "closed")

CASE_DDL = """
CREATE TABLE IF NOT EXISTS case_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id),
  status TEXT CHECK(status IS NULL OR status IN ('open','in_progress','on_hold','closed')),
  name TEXT CHECK(name IS NULL OR length(trim(name)) > 0),
  description TEXT,
  note TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL,
  CHECK(status IS NOT NULL OR name IS NOT NULL OR description IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS case_events_case ON case_events(case_id, id);
CREATE INDEX IF NOT EXISTS audit_log_object_idx ON audit_log(object_type, object_id);
CREATE TRIGGER IF NOT EXISTS case_events_no_update BEFORE UPDATE ON case_events
  BEGIN SELECT RAISE(ABORT,'case_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS case_events_no_delete BEFORE DELETE ON case_events
  BEGIN SELECT RAISE(ABORT,'case_events is append-only'); END;
"""

_AUDIT_COLS = "seq,at,actor,action,object_type,object_id,details_json,prev_hash,entry_hash"


def _audit_row(r) -> dict:
    try:
        details = json.loads(r[6])
    except ValueError:
        details = {}
    return {"seq": r[0], "at": r[1], "actor": r[2], "action": r[3], "object_type": r[4], "object_id": r[5], "details": details,
            "prev_hash": r[7], "entry_hash": r[8]}


class CaseRepositoryMixin:
    # Provided by SqlRepositoryBase (declared for the type checker).
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]
    _json_text: Callable[[str, str], str]
    get_case: Callable[[str], Any]

    # ---- case lifecycle -------------------------------------------------------------------------------------------
    def record_case_event(self, *, case_id: str, actor: str, at: str, status: Optional[str] = None, name: Optional[str] = None,
                          description: Optional[str] = None, note: str = ""):
        if status is None and name is None and description is None:
            raise ValidationError("nothing to change")
        if status is not None and status not in CASE_STATUSES:
            raise ValidationError(f"status must be one of {', '.join(CASE_STATUSES)}")
        if name is not None and not name.strip():
            raise ValidationError("case name must not be empty")
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
                raise NotFoundError(f"case not found: {case_id}")
            tx.execute("INSERT INTO case_events(case_id,status,name,description,note,actor,at) VALUES (?,?,?,?,?,?,?)",
                       (case_id, status, name.strip() if name is not None else None, description, note, actor, at))
            changed = {k: v for k, v in (("status", status), ("name", name), ("description", description)) if v is not None}
            details = {"case_id": case_id, "changed": sorted(changed)}
            if status is not None:
                details["status"] = status
            if note:
                details["note"] = note[:500]
            tx.audit(at, actor, "case_updated", "case", case_id, details)
        return tx.appended

    def case_events(self, case_id: str) -> list:
        rows = self._fetchall("SELECT id,status,name,description,note,actor,at FROM case_events WHERE case_id=? ORDER BY id", (case_id,))
        return [{"id": r[0], "status": r[1], "name": r[2], "description": r[3], "note": r[4], "actor": r[5], "at": r[6]} for r in rows]

    def case_state(self, case_id: str) -> dict:
        """The current view of a case: the original row with the latest recorded status/name/description applied."""
        c = self.get_case(case_id)
        cur = {"id": c.id, "name": c.name, "description": c.description, "created_by": c.created_by, "created_at": c.created_at,
               "status": "open", "updated_at": c.created_at, "updated_by": c.created_by}
        for e in self.case_events(case_id):
            for k in ("status", "name", "description"):
                if e[k] is not None:
                    cur[k] = e[k]
            cur["updated_at"], cur["updated_by"] = e["at"], e["actor"]
        return cur

    # ---- audit browsing -------------------------------------------------------------------------------------------
    def audit_events(self, *, limit: int, before_seq: Optional[int] = None, action: Optional[str] = None,
                     object_type: Optional[str] = None, actor: Optional[str] = None) -> list:
        where: list[str] = []
        params: list[Any] = []
        if before_seq is not None:
            where.append("seq < ?")
            params.append(before_seq)
        if action:
            where.append("action = ?")
            params.append(action)
        if object_type:
            where.append("object_type = ?")
            params.append(object_type)
        if actor:
            where.append("actor = ?")
            params.append(actor)
        sql = f"SELECT {_AUDIT_COLS} FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY seq DESC LIMIT ?"
        return [_audit_row(r) for r in self._fetchall(sql, tuple(params) + (limit,))]

    def object_audit_events(self, object_type: str, object_id: str, action: str) -> list:
        """Every audit entry of one action on one object, oldest first (uses the (object_type, object_id) index)."""
        rows = self._fetchall(f"SELECT {_AUDIT_COLS} FROM audit_log WHERE object_type=? AND object_id=? AND action=? ORDER BY seq",
                              (object_type, object_id, action))
        return [_audit_row(r) for r in rows]

    def case_audit_events(self, case_id: str, *, limit: int, before_seq: Optional[int] = None, hide_engine_steps: bool = False) -> list:
        """Audit entries that concern ONE case: the case itself, its evidence and engine requests, and entries whose details name the case.
        hide_engine_steps: leave out per-task / per-tool engine entries (engine.task.*, engine.tool.*) IN THE QUERY, so a page of `limit` rows is
        a page of the remaining entries (filtering a fetched page instead could return an empty page while older entries exist)."""
        ev = [r[0] for r in self._fetchall("SELECT id FROM evidence_items WHERE case_id=?", (case_id,))]
        rq = [r[0] for r in self._fetchall("SELECT id FROM engine_requests WHERE case_id=?", (case_id,))]
        objs = ev + rq
        cond = ["(object_type='case' AND object_id=?)", f"{self._json_text('details_json', 'case_id')} = ?"]
        params: list = [case_id, case_id]
        if objs:
            cond.append("object_id IN (" + ",".join("?" * len(objs)) + ")")
            params.extend(objs)
        sql = f"SELECT {_AUDIT_COLS} FROM audit_log WHERE (" + " OR ".join(cond) + ")"
        if hide_engine_steps:
            sql += " AND action NOT LIKE 'engine.task.%' AND action NOT LIKE 'engine.tool.%'"
        if before_seq is not None:
            sql += " AND seq < ?"
            params.append(before_seq)
        sql += " ORDER BY seq DESC LIMIT ?"
        params.append(limit)
        return [_audit_row(r) for r in self._fetchall(sql, tuple(params))]
