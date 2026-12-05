"""Threat hunting storage (migration 0015). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Four APPEND-ONLY tables: `ioc_sets` (imported indicator sets, with the SHA-256 of the source text), `hunts` (definitions), `hunt_events`
(notes, conclusions, escalations) and `hunt_runs` (each execution with its full result). Every write appends an audit entry in the same
transaction."""
from __future__ import annotations

import json
from typing import Any, Callable

from .errors import NotFoundError

HUNT_DDL = """
CREATE TABLE IF NOT EXISTS ioc_sets(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  case_id TEXT NOT NULL REFERENCES cases(id),
  name TEXT NOT NULL CHECK(length(trim(name)) > 0),
  format TEXT NOT NULL CHECK(format IN ('csv','stix','misp')),
  source_sha256 TEXT NOT NULL CHECK(length(source_sha256) = 64),
  iocs_json TEXT NOT NULL,
  unsupported_json TEXT NOT NULL,
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ioc_sets_case ON ioc_sets(case_id);
CREATE TABLE IF NOT EXISTS hunts(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  case_id TEXT NOT NULL REFERENCES cases(id),
  title TEXT NOT NULL CHECK(length(trim(title)) > 0),
  kind TEXT NOT NULL CHECK(kind IN ('library','query','ioc')),
  hypothesis TEXT NOT NULL DEFAULT '',
  definition_json TEXT NOT NULL,
  attack_json TEXT NOT NULL,
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hunts_case ON hunts(case_id);
CREATE TABLE IF NOT EXISTS hunt_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hunt_id TEXT NOT NULL REFERENCES hunts(id),
  kind TEXT NOT NULL CHECK(kind IN ('note','concluded','reopened','escalated')),
  payload_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hunt_events_hunt ON hunt_events(hunt_id, id);
CREATE TABLE IF NOT EXISTS hunt_runs(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  hunt_id TEXT NOT NULL REFERENCES hunts(id),
  case_id TEXT NOT NULL REFERENCES cases(id),
  status TEXT NOT NULL CHECK(status IN ('matches','no_matches','no_data')),
  match_count INTEGER NOT NULL CHECK(match_count >= 0),
  examined INTEGER NOT NULL CHECK(examined >= 0),
  result_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hunt_runs_hunt ON hunt_runs(hunt_id, at);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
""" for t in ("ioc_sets", "hunts", "hunt_events", "hunt_runs"))

_IOC = "id,case_id,name,format,source_sha256,iocs_json,unsupported_json,created_by,created_at"
_HUNT = "id,case_id,title,kind,hypothesis,definition_json,attack_json,created_by,created_at"
_RUN = "id,hunt_id,case_id,status,match_count,examined,result_json,actor,at"


def _ioc(r) -> dict:
    d = dict(zip(_IOC.split(","), r))
    d["iocs"], d["unsupported"] = json.loads(d.pop("iocs_json")), json.loads(d.pop("unsupported_json"))
    return d


def _hunt(r) -> dict:
    d = dict(zip(_HUNT.split(","), r))
    d["definition"], d["attack"] = json.loads(d.pop("definition_json")), json.loads(d.pop("attack_json"))
    return d


def _run(r, full: bool = True) -> dict:
    d = dict(zip(_RUN.split(","), r))
    res = json.loads(d.pop("result_json"))
    d["result"] = res if full else {k: v for k, v in res.items() if k != "matches"}
    return d


class HuntRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    def _case_exists(self, tx, case_id: str) -> None:
        if tx.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
            raise NotFoundError("case not found")

    def create_ioc_set(self, row: dict):
        with self._tx() as tx:
            self._case_exists(tx, row["case_id"])
            tx.execute(f"INSERT INTO ioc_sets({_IOC}) VALUES (?,?,?,?,?,?,?,?,?)",
                       (row["id"], row["case_id"], row["name"], row["format"], row["source_sha256"], json.dumps(row["iocs"], sort_keys=True),
                        json.dumps(row["unsupported"], sort_keys=True), row["created_by"], row["created_at"]))
            tx.audit(row["created_at"], row["created_by"], "hunt.ioc_set_imported", "ioc_set", row["id"],
                     {"case_id": row["case_id"], "format": row["format"], "iocs": len(row["iocs"]), "unsupported": len(row["unsupported"]),
                      "source_sha256": row["source_sha256"]})
        return tx.appended

    def get_ioc_set_row(self, set_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_IOC} FROM ioc_sets WHERE id=?", (set_id,))
        if not rows:
            raise NotFoundError("IOC set not found")
        return _ioc(rows[0])

    def ioc_sets_of_case(self, case_id: str) -> list:
        return [_ioc(r) for r in self._fetchall(f"SELECT {_IOC} FROM ioc_sets WHERE case_id=? ORDER BY created_at DESC, id", (case_id,))]

    def create_hunt(self, row: dict):
        with self._tx() as tx:
            self._case_exists(tx, row["case_id"])
            tx.execute(f"INSERT INTO hunts({_HUNT}) VALUES (?,?,?,?,?,?,?,?,?)",
                       (row["id"], row["case_id"], row["title"], row["kind"], row["hypothesis"], json.dumps(row["definition"], sort_keys=True),
                        json.dumps(row["attack"]), row["created_by"], row["created_at"]))
            tx.audit(row["created_at"], row["created_by"], "hunt.created", "hunt", row["id"],
                     {"case_id": row["case_id"], "kind": row["kind"], "attack": row["attack"]})
        return tx.appended

    def get_hunt_row(self, hunt_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_HUNT} FROM hunts WHERE id=?", (hunt_id,))
        if not rows:
            raise NotFoundError("hunt not found")
        return _hunt(rows[0])

    def hunts_of_cases(self, case_ids: list) -> list:
        if not case_ids:
            return []
        q = ",".join("?" * len(case_ids))
        return [_hunt(r) for r in self._fetchall(f"SELECT {_HUNT} FROM hunts WHERE case_id IN ({q}) ORDER BY created_at DESC, id", tuple(case_ids))]

    def append_hunt_event(self, hunt_id: str, kind: str, payload: dict, actor: str, at: str, case_id: str):
        with self._tx() as tx:
            tx.execute("INSERT INTO hunt_events(hunt_id,kind,payload_json,actor,at) VALUES (?,?,?,?,?)",
                       (hunt_id, kind, json.dumps(payload, sort_keys=True), actor, at))
            tx.audit(at, actor, f"hunt.{kind}", "hunt", hunt_id, {"case_id": case_id, **{k: v for k, v in payload.items() if k != "text"}})
        return tx.appended

    def hunt_events(self, hunt_id: str) -> list:
        return [{"id": r[0], "kind": r[1], "payload": json.loads(r[2]), "actor": r[3], "at": r[4]}
                for r in self._fetchall("SELECT id,kind,payload_json,actor,at FROM hunt_events WHERE hunt_id=? ORDER BY id", (hunt_id,))]

    def record_hunt_run(self, row: dict):
        with self._tx() as tx:
            tx.execute(f"INSERT INTO hunt_runs({_RUN}) VALUES (?,?,?,?,?,?,?,?,?)",
                       (row["id"], row["hunt_id"], row["case_id"], row["status"], row["match_count"], row["examined"],
                        json.dumps(row["result"], sort_keys=True, default=str), row["actor"], row["at"]))
            tx.audit(row["at"], row["actor"], "hunt.run", "hunt_run", row["id"],
                     {"case_id": row["case_id"], "hunt_id": row["hunt_id"], "status": row["status"], "match_count": row["match_count"],
                      "examined": row["examined"]})
        return tx.appended

    def get_hunt_run_row(self, run_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_RUN} FROM hunt_runs WHERE id=?", (run_id,))
        if not rows:
            raise NotFoundError("hunt run not found")
        return _run(rows[0])

    def hunt_runs_of(self, hunt_id: str) -> list:
        return [_run(r, full=False) for r in self._fetchall(f"SELECT {_RUN} FROM hunt_runs WHERE hunt_id=? ORDER BY at DESC, id", (hunt_id,))]

    def latest_hunt_runs_of_case(self, case_id: str) -> list:
        out: dict = {}
        for r in self._fetchall(f"SELECT {_RUN} FROM hunt_runs WHERE case_id=? ORDER BY at, id", (case_id,)):
            d = _run(r, full=False)
            out[d["hunt_id"]] = d
        return list(out.values())
