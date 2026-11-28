"""Persistence of the Phase 23 engine (migration 0010). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Three tables: `engine_requests` (one investigation request and its lease/cancel flags), `engine_tasks` (one row per task; the only mutable
columns are state/attempt/agent/result/error/timestamps) and `engine_task_events` (append-only, per-task hash chain). Every state change is a
compare-and-set inside ONE transaction that also appends the task event AND mirrors it into the global hash-chained audit log, so history
cannot diverge from state. The database enforces the transition table and terminal immutability with triggers (the same table as
`engine.contracts.TASK_TRANSITIONS`; a test fails if the two drift)."""
from __future__ import annotations

import json
from typing import Any, Mapping, Optional

from .engine.contracts import ACTIVE, TASK_TRANSITIONS, TERMINAL, TaskState, check_transition
from .errors import LeaseLostError, NotFoundError, QueueFullError, ValidationError
from .hashchain import GENESIS, compute_entry_hash
from .repository_api import Appended

MAX_PENDING_REQUESTS = 200
MAX_PENDING_PER_CASE = 25
_SETTABLE = ("agent_id", "attempt", "result_json", "error_code", "error_message", "started_at", "finished_at")


def _d(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def transition_sql_condition() -> str:
    by: dict = {}
    for o, vs in TASK_TRANSITIONS.items():
        for n in vs:
            by.setdefault(o.value, []).append(n.value)
    return " OR ".join("(OLD.state='%s' AND NEW.state IN (%s))" % (o, ",".join("'%s'" % x for x in sorted(ns))) for o, ns in sorted(by.items()))


_STATES = ",".join("'%s'" % s.value for s in TaskState)
_TERMINAL = ",".join("'%s'" % s.value for s in sorted(TERMINAL, key=lambda x: x.value))

ENGINE_DDL = f"""
CREATE TABLE IF NOT EXISTS engine_requests(
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), requested_by TEXT NOT NULL, requested_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','cancelled')),
  params_json TEXT NOT NULL, result_json TEXT, finished_at TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)), lease_owner TEXT, lease_expires_at TEXT,
  UNIQUE(id, case_id));
CREATE INDEX IF NOT EXISTS engine_requests_case ON engine_requests(case_id, requested_at);
CREATE TABLE IF NOT EXISTS engine_tasks(
  id TEXT PRIMARY KEY, request_id TEXT NOT NULL, case_id TEXT NOT NULL, node TEXT NOT NULL, capability TEXT NOT NULL, spec_json TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ({_STATES})), attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt >= 0),
  max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 3), timeout_s REAL NOT NULL CHECK(timeout_s > 0 AND timeout_s <= 900),
  agent_id TEXT, result_json TEXT, error_code TEXT, error_message TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  started_at TEXT, finished_at TEXT, UNIQUE(request_id, node), UNIQUE(id, case_id),
  FOREIGN KEY(request_id, case_id) REFERENCES engine_requests(id, case_id));
CREATE INDEX IF NOT EXISTS engine_tasks_request ON engine_tasks(request_id);
CREATE TABLE IF NOT EXISTS engine_task_events(
  task_id TEXT NOT NULL REFERENCES engine_tasks(id), seq INTEGER NOT NULL CHECK(seq >= 1), at TEXT NOT NULL, actor TEXT NOT NULL,
  event TEXT NOT NULL, details_json TEXT NOT NULL, prev_hash TEXT NOT NULL CHECK(length(prev_hash)=64),
  entry_hash TEXT NOT NULL CHECK(length(entry_hash)=64), PRIMARY KEY(task_id, seq));
CREATE TRIGGER IF NOT EXISTS engine_tasks_transition BEFORE UPDATE ON engine_tasks WHEN NEW.state<>OLD.state AND NOT ({transition_sql_condition()})
  BEGIN SELECT RAISE(ABORT,'illegal engine task transition'); END;
CREATE TRIGGER IF NOT EXISTS engine_tasks_terminal BEFORE UPDATE ON engine_tasks WHEN OLD.state IN ({_TERMINAL})
  BEGIN SELECT RAISE(ABORT,'engine task is terminal'); END;
CREATE TRIGGER IF NOT EXISTS engine_tasks_immutable BEFORE UPDATE ON engine_tasks WHEN NEW.id<>OLD.id OR NEW.request_id<>OLD.request_id OR
  NEW.case_id<>OLD.case_id OR NEW.node<>OLD.node OR NEW.capability<>OLD.capability OR NEW.spec_json<>OLD.spec_json OR NEW.created_at<>OLD.created_at
  OR NEW.max_attempts<>OLD.max_attempts OR NEW.timeout_s<>OLD.timeout_s
  BEGIN SELECT RAISE(ABORT,'engine task definition is immutable'); END;
CREATE TRIGGER IF NOT EXISTS engine_tasks_no_delete BEFORE DELETE ON engine_tasks BEGIN SELECT RAISE(ABORT,'engine_tasks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engine_task_events_no_update BEFORE UPDATE ON engine_task_events
  BEGIN SELECT RAISE(ABORT,'engine_task_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engine_task_events_no_delete BEFORE DELETE ON engine_task_events
  BEGIN SELECT RAISE(ABORT,'engine_task_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engine_requests_immutable BEFORE UPDATE ON engine_requests WHEN NEW.id<>OLD.id OR NEW.case_id<>OLD.case_id OR
  NEW.requested_by<>OLD.requested_by OR NEW.requested_at<>OLD.requested_at OR NEW.params_json<>OLD.params_json
  BEGIN SELECT RAISE(ABORT,'engine request definition is immutable'); END;
CREATE TRIGGER IF NOT EXISTS engine_requests_terminal BEFORE UPDATE ON engine_requests WHEN OLD.status IN ('completed','failed','cancelled')
  BEGIN SELECT RAISE(ABORT,'engine request is terminal'); END;
CREATE TRIGGER IF NOT EXISTS engine_requests_no_delete BEFORE DELETE ON engine_requests BEGIN SELECT RAISE(ABORT,'engine_requests is append-only'); END;
"""


def _task_row(r: Any) -> dict:
    spec = json.loads(r[5])
    return {"id": r[0], "request_id": r[1], "case_id": r[2], "node": r[3], "capability": r[4], "spec": spec, "state": r[6], "attempt": r[7],
            "max_attempts": r[8], "timeout_s": r[9], "agent_id": r[10], "result": json.loads(r[11]) if r[11] else None, "error_code": r[12],
            "error_message": r[13], "created_at": r[14], "updated_at": r[15], "started_at": r[16], "finished_at": r[17]}


_TASK_COLS = ("id,request_id,case_id,node,capability,spec_json,state,attempt,max_attempts,timeout_s,agent_id,result_json,error_code,error_message,"
              "created_at,updated_at,started_at,finished_at")
_REQ_COLS = "id,case_id,requested_by,requested_at,status,params_json,result_json,finished_at,cancel_requested,lease_owner,lease_expires_at"


def _req_row(r: Any) -> dict:
    return {"id": r[0], "case_id": r[1], "requested_by": r[2], "requested_at": r[3], "status": r[4], "params": json.loads(r[5]),
            "result": json.loads(r[6]) if r[6] else None, "finished_at": r[7], "cancel_requested": bool(r[8]), "lease_owner": r[9],
            "lease_expires_at": r[10]}


class EngineRepositoryMixin:
    # ---- internal: one chained event + its audit mirror, inside the caller's transaction ----------------------------
    def _engine_event(self, tx: Any, task_id: str, at: str, actor: str, event: str, details: Mapping[str, Any], case_id: str) -> None:
        row = tx.execute("SELECT seq, entry_hash FROM engine_task_events WHERE task_id=? ORDER BY seq DESC LIMIT 1", (task_id,)).fetchone()
        seq, prev = (1, GENESIS) if row is None else (row[0] + 1, row[1])
        payload = {"task_id": task_id, "at": at, "actor": actor, "event": event, "details": dict(details)}
        h = compute_entry_hash(seq, prev, payload)
        tx.execute("INSERT INTO engine_task_events(task_id,seq,at,actor,event,details_json,prev_hash,entry_hash) VALUES (?,?,?,?,?,?,?,?)",
                   (task_id, seq, at, actor, event, _d(dict(details)), prev, h))
        tx.audit(at, actor, "engine." + event, "engine_task", task_id, {"case_id": case_id, **dict(details)})

    # ---- requests -----------------------------------------------------------------------------------------------------
    def create_engine_request(self, *, request_id: str, case_id: str, requested_by: str, at: str, params: Mapping[str, Any],
                              tasks: list, max_pending: int = MAX_PENDING_REQUESTS,
                              max_pending_case: int = MAX_PENDING_PER_CASE) -> Appended:
        """`tasks`: [{"id","node","capability","spec":{...},"max_attempts","timeout_s"}]. All rows, task.created events and the audit entry
        commit together."""
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
                raise NotFoundError("case not found")
            pend = tx.execute("SELECT COUNT(*) FROM engine_requests WHERE status IN ('queued','running')").fetchone()[0]
            if pend >= max_pending:
                raise QueueFullError("too many pending engine requests")
            if tx.execute("SELECT COUNT(*) FROM engine_requests WHERE case_id=? AND status IN ('queued','running')", (case_id,)).fetchone()[0] >= max_pending_case:
                raise QueueFullError("too many pending engine requests for this case")        # one case cannot fill the whole queue
            tx.execute("INSERT INTO engine_requests(id,case_id,requested_by,requested_at,status,params_json) VALUES (?,?,?,?,'queued',?)",
                       (request_id, case_id, requested_by, at, _d(params)))
            tx.audit(at, requested_by, "engine_request_created", "engine_request", request_id,
                     {"case_id": case_id, "tasks": len(tasks), "capabilities": sorted({t["capability"] for t in tasks})})
            for t in tasks:
                tx.execute("INSERT INTO engine_tasks(id,request_id,case_id,node,capability,spec_json,state,attempt,max_attempts,timeout_s,"
                           "created_at,updated_at) VALUES (?,?,?,?,?,?,'queued',0,?,?,?,?)",
                           (t["id"], request_id, case_id, t["node"], t["capability"], _d(t["spec"]), t["max_attempts"], t["timeout_s"], at, at))
                self._engine_event(tx, t["id"], at, requested_by, "task.created",
                                   {"request_id": request_id, "node": t["node"], "capability": t["capability"]}, case_id)
        return tx.appended

    def get_engine_request(self, request_id: str) -> dict:
        r = self._fetchone(f"SELECT {_REQ_COLS} FROM engine_requests WHERE id=?", (request_id,))
        if r is None:
            raise NotFoundError("engine request not found")
        return _req_row(r)

    def list_engine_requests(self, case_id: str, limit: int = 50) -> list:
        rows = self._fetchall(f"SELECT {_REQ_COLS} FROM engine_requests WHERE case_id=? ORDER BY requested_at DESC, id LIMIT ?", (case_id, limit))
        return [_req_row(r) for r in rows]

    def list_engine_tasks(self, request_id: str) -> list:
        rows = self._fetchall(f"SELECT {_TASK_COLS} FROM engine_tasks WHERE request_id=? ORDER BY created_at, node", (request_id,))
        return [_task_row(r) for r in rows]

    def get_engine_task(self, task_id: str) -> dict:
        r = self._fetchone(f"SELECT {_TASK_COLS} FROM engine_tasks WHERE id=?", (task_id,))
        if r is None:
            raise NotFoundError("engine task not found")
        return _task_row(r)

    def engine_task_events(self, task_id: str) -> list:
        rows = self._fetchall("SELECT seq,at,actor,event,details_json,prev_hash,entry_hash FROM engine_task_events WHERE task_id=? ORDER BY seq",
                              (task_id,))
        return [{"seq": r[0], "at": r[1], "actor": r[2], "event": r[3], "details": json.loads(r[4]), "prev_hash": r[5], "entry_hash": r[6]}
                for r in rows]

    def verify_engine_task_chain(self, task_id: str) -> bool:
        prev = GENESIS
        for e in self.engine_task_events(task_id):
            payload = {"task_id": task_id, "at": e["at"], "actor": e["actor"], "event": e["event"], "details": e["details"]}
            if e["prev_hash"] != prev or compute_entry_hash(e["seq"], prev, payload) != e["entry_hash"]:
                return False
            prev = e["entry_hash"]
        return True

    # ---- cancellation flag (API side) -----------------------------------------------------------------------------------
    def request_engine_cancel(self, request_id: str, *, at: str, actor: str) -> str:
        """Marks a request for cancellation; the runner performs the task cancellations. Returns the request status."""
        with self._tx() as tx:
            r = tx.execute("SELECT status,case_id FROM engine_requests WHERE id=?", (request_id,)).fetchone()
            if r is None:
                raise NotFoundError("engine request not found")
            if r[0] in ("completed", "failed", "cancelled"):
                return r[0]
            tx.execute("UPDATE engine_requests SET cancel_requested=1 WHERE id=?", (request_id,))
            tx.audit(at, actor, "engine_request_cancel_requested", "engine_request", request_id, {"case_id": r[1]})
            return r[0]

    # ---- runner side ------------------------------------------------------------------------------------------------------
    def claim_engine_request(self, owner: str, *, now: str, expires_at: str, request_id: Optional[str] = None) -> Optional[str]:
        """Next claimable request. Fairness: the case with the FEWEST currently-leased requests goes first (then oldest), so one busy case cannot
        starve the others. A request whose lease expired (dead runner) is claimable again; the claimer then recovers its stuck tasks."""
        with self._tx() as tx:
            self._lock_jobs(tx.conn)
            sql = ("SELECT id,case_id FROM engine_requests WHERE status IN ('queued','running') AND (lease_owner IS NULL OR lease_expires_at<?)"
                   + (" AND id=?" if request_id else "")
                   + " ORDER BY (SELECT COUNT(*) FROM engine_requests q WHERE q.case_id=engine_requests.case_id AND q.status='running'"
                     " AND q.lease_owner IS NOT NULL AND q.lease_expires_at>=?), requested_at, id LIMIT 1")
            r = tx.execute(sql, (now, request_id, now) if request_id else (now, now)).fetchone()
            if r is None:
                return None
            tx.execute("UPDATE engine_requests SET status='running', lease_owner=?, lease_expires_at=? WHERE id=?", (owner, expires_at, r[0]))
            tx.audit(now, owner, "engine_request_claimed", "engine_request", r[0], {"case_id": r[1]})
            return r[0]

    def release_engine_lease(self, request_id: str, owner: str, *, at: str) -> bool:
        """Graceful shutdown: give the request back WITHOUT finishing it, so another runner claims it at once (instead of after lease expiry) and
        recovers its unfinished tasks. Only the current holder can release."""
        with self._tx() as tx:
            cur = tx.execute("UPDATE engine_requests SET lease_owner=NULL, lease_expires_at=NULL WHERE id=? AND lease_owner=? AND status='running'",
                             (request_id, owner))
            if cur.rowcount == 1:
                tx.audit(at, owner, "engine_request_released", "engine_request", request_id, {})
            return cur.rowcount == 1

    def renew_engine_lease(self, request_id: str, owner: str, *, expires_at: str) -> bool:
        with self._tx() as tx:
            cur = tx.execute("UPDATE engine_requests SET lease_expires_at=? WHERE id=? AND lease_owner=? AND status='running'",
                             (expires_at, request_id, owner))
            return cur.rowcount == 1

    def _check_lease(self, tx: Any, request_id: str, owner: Optional[str]) -> None:
        if owner is None:
            return
        r = tx.execute("SELECT lease_owner,status FROM engine_requests WHERE id=?", (request_id,)).fetchone()
        if r is None or r[0] != owner or r[1] != "running":
            raise LeaseLostError("engine request lease lost")

    def finish_engine_request(self, request_id: str, owner: str, *, status: str, result: Mapping[str, Any], at: str) -> None:
        if status not in ("completed", "failed", "cancelled"):
            raise ValidationError("bad terminal request status")
        with self._tx() as tx:
            self._check_lease(tx, request_id, owner)
            open_tasks = tx.execute("SELECT COUNT(*) FROM engine_tasks WHERE request_id=? AND state NOT IN (" + _TERMINAL + ")",
                                    (request_id,)).fetchone()[0]
            if open_tasks:
                raise ValidationError("request still has non-terminal tasks")
            case_id = tx.execute("SELECT case_id FROM engine_requests WHERE id=?", (request_id,)).fetchone()[0]
            tx.execute("UPDATE engine_requests SET status=?, result_json=?, finished_at=?, lease_owner=NULL, lease_expires_at=NULL WHERE id=?",
                       (status, _d(result), at, request_id))
            tx.audit(at, owner, "engine_request_" + status, "engine_request", request_id, {"case_id": case_id})

    def engine_transition(self, task_id: str, to: TaskState, *, expect: TaskState, at: str, actor: str, event: str,
                          details: Optional[Mapping[str, Any]] = None, owner: Optional[str] = None, **fields: Any) -> bool:
        """Compare-and-set: moves the task from `expect` to `to` only if it is still in `expect`. Returns False when it is not (someone else
        moved it); raises on an illegal transition or a lost lease. The event and its audit mirror commit with the change."""
        check_transition(expect, to)
        bad = set(fields) - set(_SETTABLE)
        if bad:
            raise ValidationError(f"cannot set {sorted(bad)}")
        with self._tx() as tx:
            row = tx.execute("SELECT request_id,case_id FROM engine_tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise NotFoundError("engine task not found")
            self._check_lease(tx, row[0], owner)
            sets = ["state=?", "updated_at=?"] + [f"{k}=?" for k in fields]
            cur = tx.execute(f"UPDATE engine_tasks SET {', '.join(sets)} WHERE id=? AND state=?",
                             (to.value, at, *fields.values(), task_id, expect.value))
            if cur.rowcount != 1:
                return False
            self._engine_event(tx, task_id, at, actor, event, {"from": expect.value, "to": to.value, **dict(details or {})}, row[1])
            return True

    def engine_log_event(self, task_id: str, *, at: str, actor: str, event: str, details: Mapping[str, Any], owner: Optional[str] = None) -> None:
        with self._tx() as tx:
            row = tx.execute("SELECT request_id,case_id FROM engine_tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise NotFoundError("engine task not found")
            self._check_lease(tx, row[0], owner)
            self._engine_event(tx, task_id, at, actor, event, details, row[1])

    def recover_engine_tasks(self, request_id: str, owner: str, *, at: str) -> int:
        """After a runner crash: tasks left validated/assigned/running by a dead runner go back to `queued` (a retry, consuming an attempt that
        already started) or fail as `runner_lost` when no attempt is left. Returns the number of tasks touched."""
        n = 0
        for t in self.list_engine_tasks(request_id):
            st = TaskState(t["state"])
            if st not in ACTIVE:
                continue
            if t["attempt"] >= t["max_attempts"]:
                if self.engine_transition(t["id"], TaskState.FAILED, expect=st, at=at, actor=owner, event="task.failed",
                                          details={"code": "runner_lost"}, owner=owner, error_code="runner_lost",
                                          error_message="the runner stopped during the last allowed attempt", finished_at=at):
                    n += 1
                continue
            if self.engine_transition(t["id"], TaskState.QUEUED, expect=st, at=at, actor=owner, event="task.recovered",
                                      details={"reason": "runner_lost"}, owner=owner):
                n += 1
        return n
