"""Incident response storage (migration 0013). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Four APPEND-ONLY tables: `incidents` (the creation record), `incident_events` (updates, playbook applications, lessons), `incident_tasks`
(response tasks created from playbook steps or by hand) and `incident_task_events` (status, approvals, execution, verification, links,
notes). Current state is derived from the events (incidents.py). Every write appends an audit-chain entry in the same transaction."""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .errors import NotFoundError

INCIDENT_DDL = """
CREATE TABLE IF NOT EXISTS incidents(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  case_id TEXT NOT NULL REFERENCES cases(id),
  title TEXT NOT NULL CHECK(length(trim(title)) > 0),
  category TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
  priority TEXT NOT NULL CHECK(priority IN ('p1','p2','p3','p4')),
  detected_at TEXT,
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_case ON incidents(case_id);
CREATE TABLE IF NOT EXISTS incident_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  kind TEXT NOT NULL CHECK(kind IN ('update','playbook','lesson','followup')),
  payload_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_events_incident ON incident_events(incident_id, id);
CREATE TABLE IF NOT EXISTS incident_tasks(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  playbook_id TEXT,
  step_id TEXT,
  title TEXT NOT NULL CHECK(length(trim(title)) > 0),
  phase TEXT NOT NULL,
  kind TEXT NOT NULL,
  action TEXT,
  requires_approval INTEGER NOT NULL CHECK(requires_approval IN (0,1)),
  guidance TEXT NOT NULL DEFAULT '',
  success TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_tasks_incident ON incident_tasks(incident_id);
CREATE TABLE IF NOT EXISTS incident_task_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES incident_tasks(id),
  kind TEXT NOT NULL CHECK(kind IN ('status','note','link','approval_requested','approved','rejected','executed','verified')),
  payload_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_task_events_task ON incident_task_events(task_id, id);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
""" for t in ("incidents", "incident_events", "incident_tasks", "incident_task_events"))

_INC = "id,case_id,title,category,summary,severity,priority,detected_at,created_by,created_at"
_TASK = "id,incident_id,playbook_id,step_id,title,phase,kind,action,requires_approval,guidance,success,created_by,created_at"


def _row(cols: str, r) -> dict:
    return dict(zip(cols.split(","), r))


def _ev(r) -> dict:
    return {"id": r[0], "kind": r[1], "payload": json.loads(r[2]), "actor": r[3], "at": r[4]}


class IncidentRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    def create_incident(self, row: dict, audit_details: dict):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (row["case_id"],)).fetchone() is None:
                raise NotFoundError("case not found")
            tx.execute(f"INSERT INTO incidents({_INC}) VALUES ({','.join('?' * 10)})", tuple(row[c] for c in _INC.split(",")))
            tx.audit(row["created_at"], row["created_by"], "incident.created", "incident", row["id"], {"case_id": row["case_id"], **audit_details})
        return tx.appended

    def get_incident_row(self, incident_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_INC} FROM incidents WHERE id=?", (incident_id,))
        if not rows:
            raise NotFoundError("incident not found")
        return _row(_INC, rows[0])

    def incidents_of_cases(self, case_ids: list) -> list:
        if not case_ids:
            return []
        q = ",".join("?" * len(case_ids))
        return [_row(_INC, r) for r in self._fetchall(f"SELECT {_INC} FROM incidents WHERE case_id IN ({q}) ORDER BY created_at DESC, id", tuple(case_ids))]

    def append_incident_event(self, incident_id: str, kind: str, payload: dict, actor: str, at: str, case_id: str):
        with self._tx() as tx:
            tx.execute("INSERT INTO incident_events(incident_id,kind,payload_json,actor,at) VALUES (?,?,?,?,?)",
                       (incident_id, kind, json.dumps(payload, sort_keys=True), actor, at))
            tx.audit(at, actor, f"incident.{kind}", "incident", incident_id, {"case_id": case_id, **{k: v for k, v in payload.items() if k != "text"}})
        return tx.appended

    def incident_events(self, incident_id: str) -> list:
        return [_ev(r) for r in self._fetchall("SELECT id,kind,payload_json,actor,at FROM incident_events WHERE incident_id=? ORDER BY id", (incident_id,))]

    def create_incident_tasks(self, rows: list, playbook_event: Optional[dict], actor: str, at: str, case_id: str):
        """Tasks (and optionally the playbook-applied event) in ONE transaction: a playbook applies completely or not at all."""
        with self._tx() as tx:
            for r in rows:
                tx.execute(f"INSERT INTO incident_tasks({_TASK}) VALUES ({','.join('?' * 13)})", tuple(r[c] for c in _TASK.split(",")))
                tx.audit(at, actor, "incident.task_created", "incident_task", r["id"], {"case_id": case_id, "incident_id": r["incident_id"],
                                                                                       "title": r["title"][:200], "requires_approval": bool(r["requires_approval"])})
            if playbook_event:
                tx.execute("INSERT INTO incident_events(incident_id,kind,payload_json,actor,at) VALUES (?,?,?,?,?)",
                           (playbook_event["incident_id"], "playbook", json.dumps(playbook_event["payload"], sort_keys=True), actor, at))
                tx.audit(at, actor, "incident.playbook", "incident", playbook_event["incident_id"], {"case_id": case_id, **playbook_event["payload"]})
        return tx.appended

    def get_incident_task_row(self, task_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_TASK} FROM incident_tasks WHERE id=?", (task_id,))
        if not rows:
            raise NotFoundError("task not found")
        return _row(_TASK, rows[0])

    def incident_task_rows(self, incident_id: str) -> list:
        return [_row(_TASK, r) for r in self._fetchall(f"SELECT {_TASK} FROM incident_tasks WHERE incident_id=? ORDER BY created_at, id", (incident_id,))]

    def append_task_event(self, task_id: str, kind: str, payload: dict, actor: str, at: str, case_id: str, incident_id: str):
        with self._tx() as tx:
            tx.execute("INSERT INTO incident_task_events(task_id,kind,payload_json,actor,at) VALUES (?,?,?,?,?)",
                       (task_id, kind, json.dumps(payload, sort_keys=True), actor, at))
            tx.audit(at, actor, f"incident.task.{kind}", "incident_task", task_id,
                     {"case_id": case_id, "incident_id": incident_id, **{k: v for k, v in payload.items() if k != "note"}})
        return tx.appended

    def incident_task_events(self, task_id: str) -> list:
        return [_ev(r) for r in self._fetchall("SELECT id,kind,payload_json,actor,at FROM incident_task_events WHERE task_id=? ORDER BY id", (task_id,))]
