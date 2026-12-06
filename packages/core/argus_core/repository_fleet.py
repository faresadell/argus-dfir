"""Endpoint fleet storage (migration 0016). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Append-only: enrollment tokens and their revocations, endpoints and their revocations, collection jobs and their events. The one mutable
table is `endpoint_status` (last heartbeat), which is operational state, not a record. Single use of an enrollment token is enforced by a
UNIQUE constraint on `endpoints.enrollment_token_id`, so two concurrent enrollments with one token cannot both succeed."""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .errors import NotFoundError, ValidationError

_APPEND_ONLY = ("endpoint_enrollment_tokens", "endpoint_token_revocations", "endpoints", "endpoint_revocations", "collection_jobs",
                "collection_job_events")

FLEET_DDL = """
CREATE TABLE IF NOT EXISTS endpoint_enrollment_tokens(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  token_sha256 TEXT NOT NULL UNIQUE CHECK(length(token_sha256) = 64),
  label TEXT NOT NULL CHECK(length(trim(label)) > 0),
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoint_token_revocations(
  token_id TEXT PRIMARY KEY REFERENCES endpoint_enrollment_tokens(id),
  revoked_by TEXT NOT NULL CHECK(length(revoked_by) > 0),
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  enrollment_token_id TEXT NOT NULL UNIQUE REFERENCES endpoint_enrollment_tokens(id),
  credential_sha256 TEXT NOT NULL UNIQUE CHECK(length(credential_sha256) = 64),
  hostname TEXT NOT NULL CHECK(length(trim(hostname)) > 0),
  os TEXT NOT NULL CHECK(os IN ('linux','windows','macos')),
  arch TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  enrolled_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoint_revocations(
  endpoint_id TEXT PRIMARY KEY REFERENCES endpoints(id),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  revoked_by TEXT NOT NULL CHECK(length(revoked_by) > 0),
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoint_status(
  endpoint_id TEXT PRIMARY KEY REFERENCES endpoints(id),
  last_seen TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  info_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS collection_jobs(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  case_id TEXT NOT NULL REFERENCES cases(id),
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  profile_id TEXT NOT NULL,
  profile_version TEXT NOT NULL,
  profile_sha256 TEXT NOT NULL CHECK(length(profile_sha256) = 64),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  requires_approval INTEGER NOT NULL CHECK(requires_approval IN (0,1)),
  requested_by TEXT NOT NULL CHECK(length(requested_by) > 0),
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  signed_json TEXT NOT NULL,
  signature TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS collection_jobs_case ON collection_jobs(case_id);
CREATE INDEX IF NOT EXISTS collection_jobs_endpoint ON collection_jobs(endpoint_id);
CREATE TABLE IF NOT EXISTS collection_job_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES collection_jobs(id),
  kind TEXT NOT NULL CHECK(kind IN ('approved','rejected','cancelled','delivered','artifact','completed','failed')),
  detail_json TEXT NOT NULL,
  actor TEXT NOT NULL CHECK(length(actor) > 0),
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS collection_job_events_job ON collection_job_events(job_id, id);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
""" for t in _APPEND_ONLY)

_TOK = "id,token_sha256,label,created_by,created_at,expires_at"
_EP = "id,enrollment_token_id,credential_sha256,hostname,os,arch,agent_version,enrolled_at"
_JOB = ("id,case_id,endpoint_id,profile_id,profile_version,profile_sha256,reason,requires_approval,requested_by,requested_at,expires_at,"
        "signed_json,signature")


def _job(r) -> dict:
    d = dict(zip(_JOB.split(","), r))
    d["requires_approval"] = bool(d["requires_approval"])
    d["signed"] = json.loads(d.pop("signed_json"))
    return d


class FleetRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    # ---- enrollment tokens ------------------------------------------------------------------------------------------------------------
    def create_enrollment_token(self, row: dict):
        with self._tx() as tx:
            tx.execute(f"INSERT INTO endpoint_enrollment_tokens({_TOK}) VALUES (?,?,?,?,?,?)",
                       (row["id"], row["token_sha256"], row["label"], row["created_by"], row["created_at"], row["expires_at"]))
            tx.audit(row["created_at"], row["created_by"], "endpoint.enrollment_token_created", "enrollment_token", row["id"],
                     {"label": row["label"], "expires_at": row["expires_at"]})
        return tx.appended

    def enrollment_tokens(self) -> list:
        rows = self._fetchall(f"SELECT {', '.join('t.' + c for c in _TOK.split(','))}, r.at, e.id FROM endpoint_enrollment_tokens t "
                              "LEFT JOIN endpoint_token_revocations r ON r.token_id=t.id LEFT JOIN endpoints e ON e.enrollment_token_id=t.id "
                              "ORDER BY t.created_at DESC, t.id")
        out = []
        for r in rows:
            d = dict(zip(_TOK.split(","), r[:6]))
            d.pop("token_sha256")
            d["revoked_at"], d["used_by_endpoint"] = r[6], r[7]
            out.append(d)
        return out

    def enrollment_token_by_hash(self, token_sha256: str) -> Optional[dict]:
        rows = self._fetchall(f"SELECT {_TOK} FROM endpoint_enrollment_tokens WHERE token_sha256=?", (token_sha256,))
        if not rows:
            return None
        d = dict(zip(_TOK.split(","), rows[0]))
        d["revoked"] = bool(self._fetchall("SELECT 1 FROM endpoint_token_revocations WHERE token_id=?", (d["id"],)))
        d["used"] = bool(self._fetchall("SELECT 1 FROM endpoints WHERE enrollment_token_id=?", (d["id"],)))
        return d

    def revoke_enrollment_token(self, token_id: str, actor: str, at: str):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM endpoint_enrollment_tokens WHERE id=?", (token_id,)).fetchone() is None:
                raise NotFoundError("enrollment token not found")
            if tx.execute("SELECT 1 FROM endpoint_token_revocations WHERE token_id=?", (token_id,)).fetchone() is not None:
                raise ValidationError("the enrollment token is already revoked")
            tx.execute("INSERT INTO endpoint_token_revocations(token_id,revoked_by,at) VALUES (?,?,?)", (token_id, actor, at))
            tx.audit(at, actor, "endpoint.enrollment_token_revoked", "enrollment_token", token_id, {})
        return tx.appended

    # ---- endpoints --------------------------------------------------------------------------------------------------------------------
    def enroll_endpoint(self, row: dict):
        """Single use is enforced by the UNIQUE enrollment_token_id: a second enrollment with the same token fails here."""
        try:
            with self._tx() as tx:
                tx.execute(f"INSERT INTO endpoints({_EP}) VALUES (?,?,?,?,?,?,?,?)",
                           (row["id"], row["enrollment_token_id"], row["credential_sha256"], row["hostname"], row["os"], row["arch"],
                            row["agent_version"], row["enrolled_at"]))
                tx.execute("INSERT INTO endpoint_status(endpoint_id,last_seen,agent_version,info_json) VALUES (?,?,?,?)",
                           (row["id"], row["enrolled_at"], row["agent_version"], "{}"))
                tx.audit(row["enrolled_at"], f"endpoint:{row['id']}", "endpoint.enrolled", "endpoint", row["id"],
                         {"hostname": row["hostname"], "os": row["os"], "arch": row["arch"], "agent_version": row["agent_version"],
                          "enrollment_token_id": row["enrollment_token_id"]})
        except Exception as e:  # noqa: BLE001 - both drivers raise their own IntegrityError for the UNIQUE constraint
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                raise ValidationError("the enrollment token was already used") from None
            raise
        return tx.appended

    def _endpoint_rows(self, where: str = "", args: tuple = ()) -> list:
        rows = self._fetchall(f"SELECT {', '.join('e.' + c for c in _EP.split(','))}, s.last_seen, s.agent_version, s.info_json, r.at, r.reason, "
                              f"r.revoked_by FROM endpoints e LEFT JOIN endpoint_status s ON s.endpoint_id=e.id "
                              f"LEFT JOIN endpoint_revocations r ON r.endpoint_id=e.id {where} ORDER BY e.enrolled_at DESC, e.id", args)
        out = []
        for r in rows:
            d = dict(zip(_EP.split(","), r[:8]))
            d.update(last_seen=r[8], reported_agent_version=r[9], info=json.loads(r[10]) if r[10] else {}, revoked_at=r[11],
                     revocation_reason=r[12], revoked_by=r[13])
            out.append(d)
        return out

    def list_endpoints(self) -> list:
        return [{k: v for k, v in d.items() if k != "credential_sha256"} for d in self._endpoint_rows()]

    def get_endpoint_row(self, endpoint_id: str) -> dict:
        rows = self._endpoint_rows("WHERE e.id=?", (endpoint_id,))
        if not rows:
            raise NotFoundError("endpoint not found")
        return rows[0]

    def endpoint_by_credential(self, credential_sha256: str) -> Optional[dict]:
        rows = self._endpoint_rows("WHERE e.credential_sha256=?", (credential_sha256,))
        return rows[0] if rows else None

    def revoke_endpoint(self, endpoint_id: str, reason: str, actor: str, at: str):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM endpoints WHERE id=?", (endpoint_id,)).fetchone() is None:
                raise NotFoundError("endpoint not found")
            if tx.execute("SELECT 1 FROM endpoint_revocations WHERE endpoint_id=?", (endpoint_id,)).fetchone() is not None:
                raise ValidationError("the endpoint is already revoked")
            tx.execute("INSERT INTO endpoint_revocations(endpoint_id,reason,revoked_by,at) VALUES (?,?,?,?)", (endpoint_id, reason, actor, at))
            tx.audit(at, actor, "endpoint.revoked", "endpoint", endpoint_id, {"reason": reason})
        return tx.appended

    def record_heartbeat(self, endpoint_id: str, at: str, agent_version: str, info: dict) -> None:
        """Operational state only (not audited per heartbeat: it would flood the chain)."""
        with self._tx() as tx:
            tx.execute("UPDATE endpoint_status SET last_seen=?, agent_version=?, info_json=? WHERE endpoint_id=?",
                       (at, agent_version, json.dumps(info, sort_keys=True), endpoint_id))

    # ---- collection jobs --------------------------------------------------------------------------------------------------------------
    def create_collection_job(self, row: dict):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM cases WHERE id=?", (row["case_id"],)).fetchone() is None:
                raise NotFoundError("case not found")
            tx.execute(f"INSERT INTO collection_jobs({_JOB}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (row["id"], row["case_id"], row["endpoint_id"], row["profile_id"], row["profile_version"], row["profile_sha256"],
                        row["reason"], 1 if row["requires_approval"] else 0, row["requested_by"], row["requested_at"], row["expires_at"],
                        json.dumps(row["signed"], sort_keys=True), row["signature"]))
            tx.audit(row["requested_at"], row["requested_by"], "endpoint.collection_requested", "collection", row["id"],
                     {"case_id": row["case_id"], "endpoint_id": row["endpoint_id"], "profile_id": row["profile_id"],
                      "profile_sha256": row["profile_sha256"], "requires_approval": row["requires_approval"]})
        return tx.appended

    def get_collection_job_row(self, job_id: str) -> dict:
        rows = self._fetchall(f"SELECT {_JOB} FROM collection_jobs WHERE id=?", (job_id,))
        if not rows:
            raise NotFoundError("collection not found")
        return _job(rows[0])

    def collection_jobs_of_cases(self, case_ids: list) -> list:
        if not case_ids:
            return []
        q = ",".join("?" * len(case_ids))
        return [_job(r) for r in self._fetchall(f"SELECT {_JOB} FROM collection_jobs WHERE case_id IN ({q}) ORDER BY requested_at DESC, id",
                                                tuple(case_ids))]

    def collection_jobs_of_endpoint(self, endpoint_id: str) -> list:
        return [_job(r) for r in self._fetchall(f"SELECT {_JOB} FROM collection_jobs WHERE endpoint_id=? ORDER BY requested_at, id", (endpoint_id,))]

    def append_collection_event(self, job_id: str, kind: str, detail: dict, actor: str, at: str, case_id: str, audit_action: Optional[str] = None):
        with self._tx() as tx:
            tx.execute("INSERT INTO collection_job_events(job_id,kind,detail_json,actor,at) VALUES (?,?,?,?,?)",
                       (job_id, kind, json.dumps(detail, sort_keys=True), actor, at))
            tx.audit(at, actor, audit_action or f"endpoint.collection_{kind}", "collection", job_id,
                     {"case_id": case_id, **{k: v for k, v in detail.items() if k not in ("manifest", "note")}})
        return tx.appended

    def collection_events(self, job_id: str) -> list:
        return [{"id": r[0], "kind": r[1], "detail": json.loads(r[2]), "actor": r[3], "at": r[4]}
                for r in self._fetchall("SELECT id,kind,detail_json,actor,at FROM collection_job_events WHERE job_id=? ORDER BY id", (job_id,))]
