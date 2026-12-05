"""Legal hold, retention and disposal storage (migration 0014). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Four APPEND-ONLY tables:
- `legal_holds`: place/release events per case. A case is on hold when its latest event is `place`.
- `disposal_requests`: a request to dispose of a case's evidence bytes under the retention policy.
- `disposal_events`: approval, rejection and execution of a request.
- `evidence_disposals`: one row per disposed evidence item, written BEFORE its bytes are removed, so bytes are never gone without a record.

Every write appends an audit-chain entry in the same transaction."""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .errors import NotFoundError, ValidationError

RETENTION_DDL = """
CREATE TABLE IF NOT EXISTS legal_holds(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id),
  action TEXT NOT NULL CHECK(action IN ('place','release')),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  matter_ref TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS legal_holds_case ON legal_holds(case_id, id);
CREATE TABLE IF NOT EXISTS disposal_requests(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  case_id TEXT NOT NULL REFERENCES cases(id),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  basis_json TEXT NOT NULL,
  requested_by TEXT NOT NULL CHECK(length(requested_by) > 0),
  requested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS disposal_requests_case ON disposal_requests(case_id);
CREATE TABLE IF NOT EXISTS disposal_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES disposal_requests(id),
  kind TEXT NOT NULL CHECK(kind IN ('approved','rejected','executed','bytes_removed')),
  note TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS disposal_events_request ON disposal_events(request_id, id);
CREATE TABLE IF NOT EXISTS evidence_disposals(
  evidence_id TEXT PRIMARY KEY REFERENCES evidence_items(id),
  case_id TEXT NOT NULL REFERENCES cases(id),
  request_id TEXT NOT NULL REFERENCES disposal_requests(id),
  sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
  size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
  disposed_by TEXT NOT NULL CHECK(length(disposed_by) > 0),
  disposed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_disposals_case ON evidence_disposals(case_id);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
""" for t in ("legal_holds", "disposal_requests", "disposal_events", "evidence_disposals"))

RETENTION_TABLES = ("legal_holds", "disposal_requests", "disposal_events", "evidence_disposals")
_REQ = "id,case_id,reason,basis_json,requested_by,requested_at"
_DISP = "evidence_id,case_id,request_id,sha256,size_bytes,disposed_by,disposed_at"


def _req(r) -> dict:
    d = dict(zip(_REQ.split(","), r))
    d["basis"] = json.loads(d.pop("basis_json"))
    return d


class RetentionRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    # ---- legal holds ---------------------------------------------------------------------------------------------
    def append_legal_hold(self, case_id: str, action: str, reason: str, matter_ref: str, actor: str, at: str):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
                raise NotFoundError("case not found")
            last = tx.execute("SELECT action FROM legal_holds WHERE case_id=? ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
            held = bool(last) and last[0] == "place"
            if action == "place" and held:
                raise ValidationError("the case is already on legal hold")
            if action == "release" and not held:
                raise ValidationError("the case is not on legal hold")
            tx.execute("INSERT INTO legal_holds(case_id,action,reason,matter_ref,actor,at) VALUES (?,?,?,?,?,?)",
                       (case_id, action, reason, matter_ref, actor, at))
            tx.audit(at, actor, f"legal_hold.{action}", "case", case_id, {"case_id": case_id, "matter_ref": matter_ref})
        return tx.appended

    def legal_hold_events(self, case_id: str) -> list:
        return [{"id": r[0], "action": r[1], "reason": r[2], "matter_ref": r[3], "actor": r[4], "at": r[5]}
                for r in self._fetchall("SELECT id,action,reason,matter_ref,actor,at FROM legal_holds WHERE case_id=? ORDER BY id", (case_id,))]

    def held_case_ids(self) -> set:
        held: dict = {}
        for case_id, action in self._fetchall("SELECT case_id,action FROM legal_holds ORDER BY id"):
            held[case_id] = action == "place"
        return {c for c, h in held.items() if h}

    # ---- disposal requests ---------------------------------------------------------------------------------------
    def create_disposal_request(self, row: dict):
        with self._tx() as tx:
            tx.execute(f"INSERT INTO disposal_requests({_REQ}) VALUES (?,?,?,?,?,?)",
                       (row["id"], row["case_id"], row["reason"], json.dumps(row["basis"], sort_keys=True), row["requested_by"], row["requested_at"]))
            tx.audit(row["requested_at"], row["requested_by"], "retention.disposal_requested", "disposal", row["id"],
                     {"case_id": row["case_id"], **row["basis"]})
        return tx.appended

    def get_disposal_request(self, request_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_REQ} FROM disposal_requests WHERE id=?", (request_id,))
        if not rows:
            raise NotFoundError("disposal request not found")
        return _req(rows[0])

    def disposal_requests(self, case_id: Optional[str] = None) -> list:
        if case_id is None:
            return [_req(r) for r in self._fetchall(f"SELECT {_REQ} FROM disposal_requests ORDER BY requested_at DESC, id")]
        return [_req(r) for r in self._fetchall(f"SELECT {_REQ} FROM disposal_requests WHERE case_id=? ORDER BY requested_at DESC, id", (case_id,))]

    def append_disposal_event(self, request_id: str, kind: str, note: str, detail: dict, actor: str, at: str, case_id: str):
        with self._tx() as tx:
            tx.execute("INSERT INTO disposal_events(request_id,kind,note,detail_json,actor,at) VALUES (?,?,?,?,?,?)",
                       (request_id, kind, note, json.dumps(detail, sort_keys=True), actor, at))
            tx.audit(at, actor, f"retention.disposal_{kind}", "disposal", request_id, {"case_id": case_id, **detail})
        return tx.appended

    def disposal_events(self, request_id: str) -> list:
        return [{"id": r[0], "kind": r[1], "note": r[2], "detail": json.loads(r[3]), "actor": r[4], "at": r[5]}
                for r in self._fetchall("SELECT id,kind,note,detail_json,actor,at FROM disposal_events WHERE request_id=? ORDER BY id", (request_id,))]

    def record_disposal(self, request_id: str, case_id: str, items: list, detail: dict, actor: str, at: str):
        """Record every item as disposed AND the `executed` event in ONE transaction, before any byte is removed. An item already recorded (a
        retry) is skipped, never rewritten."""
        with self._tx() as tx:
            for it in items:
                if tx.execute("SELECT 1 FROM evidence_disposals WHERE evidence_id=?", (it["evidence_id"],)).fetchone():
                    continue
                tx.execute(f"INSERT INTO evidence_disposals({_DISP}) VALUES (?,?,?,?,?,?,?)",
                           (it["evidence_id"], case_id, request_id, it["sha256"], it["size_bytes"], actor, at))
                tx.audit(at, actor, "evidence.disposed", "evidence", it["evidence_id"],
                         {"case_id": case_id, "request_id": request_id, "sha256": it["sha256"], "size_bytes": it["size_bytes"]})
            tx.execute("INSERT INTO disposal_events(request_id,kind,note,detail_json,actor,at) VALUES (?,?,?,?,?,?)",
                       (request_id, "executed", "", json.dumps(detail, sort_keys=True), actor, at))
            tx.audit(at, actor, "retention.disposal_executed", "disposal", request_id, {"case_id": case_id, **detail})
        return tx.appended

    def evidence_disposal(self, evidence_id: str) -> Optional[dict]:
        rows = self._fetchall(f"SELECT {_DISP} FROM evidence_disposals WHERE evidence_id=?", (evidence_id,))
        return dict(zip(_DISP.split(","), rows[0])) if rows else None

    def evidence_disposals_of(self, request_id: str) -> list:
        return [dict(zip(_DISP.split(","), r)) for r in
                self._fetchall(f"SELECT {_DISP} FROM evidence_disposals WHERE request_id=? ORDER BY evidence_id", (request_id,))]

    def disposed_evidence_ids(self) -> set:
        return {r[0] for r in self._fetchall("SELECT evidence_id FROM evidence_disposals")}

    def all_case_ids(self) -> list:
        return [r[0] for r in self._fetchall("SELECT id FROM cases ORDER BY created_at, id")]

    def disposed_case_ids(self) -> set:
        return {r[0] for r in self._fetchall("SELECT DISTINCT case_id FROM evidence_disposals")}
