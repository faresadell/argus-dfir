"""Second factor and single sign-on storage (migration 0017). Mixed into SqlRepositoryBase; shared by SQLite and PostgreSQL.

Every table is append-only:
  auth_mfa_events                       enroll | activate | reset. The current state is the last event. Secrets are stored sealed (mfa.SecretBox)
                                        and recovery codes only as SHA-256.
  auth_mfa_uses                         one row per accepted TOTP step or recovery code. UNIQUE(subject_id, kind, ref) makes acceptance single use
                                        even under concurrent logins.
  auth_external_identities (+ revocations)  an administrator links (issuer, subject) of an OpenID Connect provider to ONE local account. Roles
                                        stay local: the provider proves who the person is, never what they may do.
  oidc_auth_requests (+ uses)           login state, nonce and PKCE verifier. Each state is consumed at most once (PRIMARY KEY on the use row) and
                                        expires after 10 minutes.

Activating or resetting a factor also appends a `revoke_sessions` user event in the same transaction, so every existing session ends."""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .errors import NotFoundError, ValidationError

_APPEND_ONLY = ("auth_mfa_events", "auth_mfa_uses", "auth_external_identities", "auth_external_identity_revocations", "oidc_auth_requests",
                "oidc_auth_request_uses")

IDENTITY_DDL = """
CREATE TABLE IF NOT EXISTS auth_mfa_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id TEXT NOT NULL REFERENCES auth_users(subject_id),
  action TEXT NOT NULL CHECK(action IN ('enroll','activate','reset')),
  secret_enc TEXT CHECK(secret_enc IS NULL OR secret_enc LIKE 'v1:%'),
  recovery_json TEXT,
  at TEXT NOT NULL,
  by_actor TEXT NOT NULL CHECK(length(by_actor) > 0),
  CHECK((action = 'enroll') = (secret_enc IS NOT NULL)),
  CHECK((action = 'activate') = (recovery_json IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS auth_mfa_events_subject ON auth_mfa_events(subject_id, id);
CREATE TABLE IF NOT EXISTS auth_mfa_uses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id TEXT NOT NULL REFERENCES auth_users(subject_id),
  kind TEXT NOT NULL CHECK(kind IN ('totp','recovery')),
  ref TEXT NOT NULL CHECK(length(ref) BETWEEN 1 AND 64),
  at TEXT NOT NULL,
  UNIQUE(subject_id, kind, ref)
);
CREATE TABLE IF NOT EXISTS auth_external_identities(
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 64),
  subject_id TEXT NOT NULL REFERENCES auth_users(subject_id),
  issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 512),
  external_subject TEXT NOT NULL CHECK(length(external_subject) BETWEEN 1 AND 255),
  created_by TEXT NOT NULL CHECK(length(created_by) > 0),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_external_identities_key ON auth_external_identities(issuer, external_subject);
CREATE TABLE IF NOT EXISTS auth_external_identity_revocations(
  identity_id TEXT PRIMARY KEY REFERENCES auth_external_identities(id),
  revoked_by TEXT NOT NULL CHECK(length(revoked_by) > 0),
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_auth_requests(
  state_sha256 TEXT PRIMARY KEY CHECK(length(state_sha256) = 64),
  nonce TEXT NOT NULL CHECK(length(nonce) BETWEEN 16 AND 128),
  code_verifier TEXT NOT NULL CHECK(length(code_verifier) BETWEEN 43 AND 128),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_auth_request_uses(
  state_sha256 TEXT PRIMARY KEY REFERENCES oidc_auth_requests(state_sha256),
  at TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'{t} is append-only'); END;
""" for t in _APPEND_ONLY)

_MFA_AUDIT = {"enroll": "user_mfa_enrolment_started", "activate": "user_mfa_activated", "reset": "user_mfa_reset"}


def _unique(e: Exception) -> bool:
    s = str(e).lower()
    return "unique" in s or "duplicate" in s or "primary key" in s


class IdentityRepositoryMixin:
    _tx: Callable[..., Any]
    _fetchall: Callable[..., list]

    # ---- second factor ---------------------------------------------------------------------------------------------------------------
    def mfa_state(self, subject_id: str) -> dict:
        """{status: none|pending|active, secret_enc, recovery (hashes), used_recovery, last_totp, since}. Never returned by an API as is."""
        st: dict = {"status": "none", "secret_enc": None, "recovery": [], "since": None}
        for action, secret, rec, at in self._fetchall(
                "SELECT action,secret_enc,recovery_json,at FROM auth_mfa_events WHERE subject_id=? ORDER BY id", (subject_id,)):
            if action == "enroll":
                st = {"status": "pending", "secret_enc": secret, "recovery": [], "since": at}
            elif action == "activate" and st["status"] == "pending":
                st = {"status": "active", "secret_enc": st["secret_enc"], "recovery": json.loads(rec or "[]"), "since": at}
            elif action == "reset":
                st = {"status": "none", "secret_enc": None, "recovery": [], "since": at}
        used = self._fetchall("SELECT kind,ref FROM auth_mfa_uses WHERE subject_id=?", (subject_id,))
        st["used_recovery"] = {r for k, r in used if k == "recovery"}
        st["last_totp"] = max([int(r) for k, r in used if k == "totp"] or [-1])
        return st

    def mfa_statuses(self) -> dict:
        out: dict = {}
        for sid, action in self._fetchall("SELECT subject_id,action FROM auth_mfa_events ORDER BY id"):
            cur = out.get(sid, "none")
            out[sid] = {"enroll": "pending", "activate": "active" if cur == "pending" else cur, "reset": "none"}[action]
        return out

    def mfa_append(self, *, subject_id: str, action: str, by_actor: str, at: str, secret_enc: Optional[str] = None,
                   recovery_hashes: Optional[list] = None, expect: Optional[str] = None):
        if action not in _MFA_AUDIT:
            raise ValidationError(f"unknown MFA event: {action}")
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM auth_users WHERE subject_id=?", (subject_id,)).fetchone() is None:
                raise NotFoundError("user not found")
            if expect is not None:
                last = tx.execute("SELECT action FROM auth_mfa_events WHERE subject_id=? ORDER BY id DESC LIMIT 1", (subject_id,)).fetchone()
                cur = {None: "none", "enroll": "pending", "activate": "active", "reset": "none"}[last[0] if last else None]
                if cur != expect:
                    raise ValidationError(f"the second factor is {cur}, expected {expect}")
            tx.execute("INSERT INTO auth_mfa_events(subject_id,action,secret_enc,recovery_json,at,by_actor) VALUES (?,?,?,?,?,?)",
                       (subject_id, action, secret_enc, None if recovery_hashes is None else json.dumps(recovery_hashes), at, by_actor))
            tx.audit(at, by_actor, _MFA_AUDIT[action], "user", subject_id, {})        # never the secret or the hashes
            if action in ("activate", "reset"):
                tx.execute("INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor) VALUES (?,?,?,?,?,?)",
                           (subject_id, "revoke_sessions", None, None, at, by_actor))
                tx.audit(at, by_actor, "user_sessions_revoked", "user", subject_id, {"reason": f"mfa_{action}"})
        return tx.appended

    def mfa_use(self, *, subject_id: str, kind: str, ref: str, at: str) -> bool:
        """Records an accepted TOTP step or recovery code. False if it was already used (or, for TOTP, an equal or later step was)."""
        try:
            with self._tx() as tx:
                if kind == "totp":
                    r = tx.execute("SELECT ref FROM auth_mfa_uses WHERE subject_id=? AND kind='totp'", (subject_id,)).fetchall()
                    if any(int(x[0]) >= int(ref) for x in r):
                        return False
                tx.execute("INSERT INTO auth_mfa_uses(subject_id,kind,ref,at) VALUES (?,?,?,?)", (subject_id, kind, ref, at))
                if kind == "recovery":
                    tx.audit(at, f"user:{subject_id}", "user_mfa_recovery_code_used", "user", subject_id, {})
        except Exception as e:  # noqa: BLE001 - both drivers raise their own IntegrityError for the UNIQUE constraint
            if _unique(e):
                return False
            raise
        return True

    # ---- external identities (OpenID Connect) ----------------------------------------------------------------------------------------
    def link_external_identity(self, *, identity_id: str, subject_id: str, issuer: str, external_subject: str, by_actor: str, at: str):
        with self._tx() as tx:
            if tx.execute("SELECT 1 FROM auth_users WHERE subject_id=?", (subject_id,)).fetchone() is None:
                raise NotFoundError("user not found")
            if tx.execute("SELECT 1 FROM auth_external_identities i WHERE issuer=? AND external_subject=? AND NOT EXISTS "
                          "(SELECT 1 FROM auth_external_identity_revocations r WHERE r.identity_id=i.id)",
                          (issuer, external_subject)).fetchone() is not None:
                raise ValidationError("this external identity is already linked to an account")
            tx.execute("INSERT INTO auth_external_identities(id,subject_id,issuer,external_subject,created_by,created_at) VALUES (?,?,?,?,?,?)",
                       (identity_id, subject_id, issuer, external_subject, by_actor, at))
            tx.audit(at, by_actor, "user_external_identity_linked", "user", subject_id, {"identity_id": identity_id, "issuer": issuer})
        return tx.appended

    def external_identities(self, subject_id: Optional[str] = None) -> list:
        where, args = ("WHERE i.subject_id=?", (subject_id,)) if subject_id else ("", ())
        rows = self._fetchall("SELECT i.id,i.subject_id,i.issuer,i.external_subject,i.created_by,i.created_at,r.at FROM auth_external_identities i "
                              f"LEFT JOIN auth_external_identity_revocations r ON r.identity_id=i.id {where} ORDER BY i.created_at, i.id", args)
        return [dict(zip(("id", "subject_id", "issuer", "external_subject", "created_by", "created_at", "revoked_at"), r)) for r in rows]

    def find_external_identity(self, issuer: str, external_subject: str) -> Optional[dict]:
        rows = self._fetchall("SELECT i.id,i.subject_id FROM auth_external_identities i WHERE issuer=? AND external_subject=? AND NOT EXISTS "
                              "(SELECT 1 FROM auth_external_identity_revocations r WHERE r.identity_id=i.id)", (issuer, external_subject))
        return {"id": rows[0][0], "subject_id": rows[0][1]} if rows else None

    def revoke_external_identity(self, *, identity_id: str, by_actor: str, at: str):
        with self._tx() as tx:
            r = tx.execute("SELECT subject_id FROM auth_external_identities WHERE id=?", (identity_id,)).fetchone()
            if r is None:
                raise NotFoundError("external identity not found")
            if tx.execute("SELECT 1 FROM auth_external_identity_revocations WHERE identity_id=?", (identity_id,)).fetchone() is not None:
                raise ValidationError("the external identity is already unlinked")
            tx.execute("INSERT INTO auth_external_identity_revocations(identity_id,revoked_by,at) VALUES (?,?,?)", (identity_id, by_actor, at))
            tx.audit(at, by_actor, "user_external_identity_unlinked", "user", r[0], {"identity_id": identity_id})
        return tx.appended

    # ---- OIDC login state ------------------------------------------------------------------------------------------------------------
    def oidc_request_create(self, *, state_sha256: str, nonce: str, code_verifier: str, created_at: str, expires_at: str) -> None:
        with self._tx() as tx:
            tx.execute("INSERT INTO oidc_auth_requests(state_sha256,nonce,code_verifier,created_at,expires_at) VALUES (?,?,?,?,?)",
                       (state_sha256, nonce, code_verifier, created_at, expires_at))

    def oidc_request_consume(self, *, state_sha256: str, at: str) -> Optional[dict]:
        """Returns the request once; None if unknown or already consumed. The caller checks expiry."""
        try:
            with self._tx() as tx:
                r = tx.execute("SELECT nonce,code_verifier,created_at,expires_at FROM oidc_auth_requests WHERE state_sha256=?",
                               (state_sha256,)).fetchone()
                if r is None:
                    return None
                if tx.execute("SELECT 1 FROM oidc_auth_request_uses WHERE state_sha256=?", (state_sha256,)).fetchone() is not None:
                    return None
                tx.execute("INSERT INTO oidc_auth_request_uses(state_sha256,at) VALUES (?,?)", (state_sha256, at))
        except Exception as e:  # noqa: BLE001
            if _unique(e):
                return None
            raise
        return {"nonce": r[0], "code_verifier": r[1], "created_at": r[2], "expires_at": r[3]}
