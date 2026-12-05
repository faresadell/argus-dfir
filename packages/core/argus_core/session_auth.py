"""Password + server-side session authentication (the real `Authenticator`).

Flow
  login(username, password)  -> verifies Argon2id hash, applies lockout, creates a session, returns an opaque token
                                (shown ONCE). Only SHA-256(token) is stored.
  authenticate({"token": t}) -> looks the session up, returns a fresh Principal whose roles come from the database.
  is_current(principal)      -> re-checked on EVERY service call: session not revoked/expired, user not disabled,
                                no password/role/disable/revoke event since the session was issued, roles unchanged.
  logout(principal)          -> revokes the session immediately (append-only revocation row).

Tokens are random 256-bit values (secrets.token_urlsafe); there is no JWT and no client-readable claim: identity,
roles and validity are always decided by the server from its own records. The client never supplies a user id.

Limits (documented, not hidden): absolute lifetime only (no idle timeout); lockout is per username and can be
used to lock a known account out for `lockout_s` (availability trade-off); no MFA; no password breach check.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping, Optional

from .auth import Authenticator, Principal, Role, issue_principal
from .errors import AuthenticationError, NotFoundError, ValidationError
from .models import SessionRecord, UserRecord
from .passwords import Argon2idHasher, PasswordPolicy
from .repository_api import Appended, EvidenceRepository

TOKEN_PREFIX = "argus1_"
TOKEN_LEN = len(TOKEN_PREFIX) + 43  # token_urlsafe(32) is 43 chars
_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$")
_GENERIC = "invalid credentials"  # the same text for unknown user, wrong password, disabled and locked accounts


def utc_dt() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def norm_username(name) -> str:
    if not isinstance(name, str) or not _USERNAME.match(name.strip()):
        raise ValidationError("username must be 3-64 chars of letters, digits, . _ @ - and start alphanumeric")
    return name.strip().lower()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class LoginResult:
    """The only place the raw token exists. `repr` never shows it."""
    __slots__ = ("token", "expires_at", "principal")

    def __init__(self, token: str, expires_at: str, principal: Principal) -> None:
        self.token, self.expires_at, self.principal = token, expires_at, principal

    def __repr__(self) -> str:
        return f"LoginResult(principal={self.principal!r}, expires_at={self.expires_at!r}, token=<hidden>)"


class PasswordSessionAuthenticator:
    def __init__(self, repo: EvidenceRepository, *, hasher: Optional[Argon2idHasher] = None,
                 policy: PasswordPolicy = PasswordPolicy(), now: Callable[[], datetime] = utc_dt,
                 session_ttl_s: int = 8 * 3600, max_failures: int = 5, lockout_s: int = 900,
                 anchor: Optional[Callable[[Appended], None]] = None) -> None:
        if not (60 <= session_ttl_s <= 24 * 3600):
            raise ValidationError("session_ttl_s must be between 60 s and 24 h")
        if max_failures < 3 or lockout_s < 60:
            raise ValidationError("lockout must allow >= 3 attempts and last >= 60 s")
        self.repo, self.hasher, self.policy, self.now = repo, hasher or Argon2idHasher(), policy, now
        self.session_ttl_s, self.max_failures, self.lockout_s = session_ttl_s, max_failures, lockout_s
        self._anchor = anchor or (lambda appended: None)  # EvidenceService wires the anchor log in here

    def set_anchor(self, anchor: Callable[[Appended], None]) -> None:
        self._anchor = anchor

    # ---- helpers ------------------------------------------------------------------------------------------
    def _at(self) -> str:
        return iso(self.now())

    def _locked(self, username_norm: str) -> bool:
        recent = self.repo.recent_logins(username_norm, self.max_failures)
        if len(recent) < self.max_failures or any(ok for ok, _ in recent):
            return False
        last_failure = datetime.fromisoformat(recent[0][1])
        return self.now() < last_failure + timedelta(seconds=self.lockout_s)

    def _fail(self, username_norm: str, subject_id: Optional[str], reason: str) -> None:
        self._anchor(self.repo.record_login(username_norm=username_norm, subject_id=subject_id, success=False,
                                            at=self._at(), detail=reason))
        raise AuthenticationError(_GENERIC)

    # ---- bootstrap and user administration (callers authorize; see EvidenceService.create_user etc.) --------
    def bootstrap_admin(self, username: str, password: str) -> UserRecord:
        """Creates the FIRST user, an admin. Refused once any user exists."""
        return self._create(username, password, (Role.ADMIN.value,), "system:bootstrap", bootstrap=True)

    def create_user(self, by_actor: str, username: str, password: str, roles) -> UserRecord:
        return self._create(username, password, tuple(roles), by_actor)

    def _create(self, username, password, roles, by_actor, bootstrap=False) -> UserRecord:
        norm = norm_username(username)
        roles = self.validate_roles(roles)
        pw = self.policy.check(password, norm)
        sid = str(uuid.uuid4())
        self._anchor(self.repo.create_user(subject_id=sid, username=username.strip(), username_norm=norm, roles=roles,
                                           password_hash=self.hasher.hash(pw), at=self._at(), by_actor=by_actor,
                                           bootstrap=bootstrap))
        return self.repo.get_user(sid)

    @staticmethod
    def validate_roles(roles) -> tuple:
        rs = tuple(sorted(set(roles)))
        # Separation of duties: exactly one role per account (an admin cannot also be an examiner).
        if len(rs) != 1:
            raise ValidationError("exactly one role per user is allowed")
        try:
            return (Role(rs[0]).value,)
        except ValueError:
            raise ValidationError(f"unknown role: {rs[0]!r}") from None

    def set_roles(self, by_actor: str, subject_id: str, roles) -> None:
        self._anchor(self.repo.append_user_event(subject_id=subject_id, action="set_roles", by_actor=by_actor,
                                                 at=self._at(), roles=self.validate_roles(roles)))

    def set_disabled(self, by_actor: str, subject_id: str, disabled: bool) -> None:
        self._anchor(self.repo.append_user_event(subject_id=subject_id, action="disable" if disabled else "enable",
                                                 by_actor=by_actor, at=self._at()))

    def revoke_user_sessions(self, by_actor: str, subject_id: str) -> None:
        self._anchor(self.repo.append_user_event(subject_id=subject_id, action="revoke_sessions", by_actor=by_actor,
                                                 at=self._at()))

    def reset_password(self, by_actor: str, subject_id: str, new_password: str) -> None:
        user = self.repo.get_user(subject_id)
        pw = self.policy.check(new_password, user.username)
        self._anchor(self.repo.append_user_event(subject_id=subject_id, action="set_password", by_actor=by_actor,
                                                 at=self._at(), password_hash=self.hasher.hash(pw)))

    def change_own_password(self, principal: Principal, old_password: str, new_password: str) -> None:
        if not self.is_current(principal):
            raise AuthenticationError("principal is not current")
        user = self.repo.get_user(principal.subject_id)
        norm = norm_username(user.username)
        if self._locked(norm) or not self.hasher.verify(self.policy.normalize(old_password), user.password_hash):
            self._fail(norm, user.subject_id, "password_change_wrong_password")
        self.reset_password(principal.actor_id, user.subject_id, new_password)  # invalidates ALL sessions

    # ---- login / token -----------------------------------------------------------------------------------
    def login(self, username: str, password: str) -> LoginResult:
        try:
            norm = norm_username(username)
            pw = self.policy.normalize(password)
            if len(pw) > self.policy.max_length:
                raise ValidationError("too long")
        except ValidationError:
            self.hasher.verify_dummy("x")
            raise AuthenticationError(_GENERIC) from None
        if self._locked(norm):
            self.hasher.verify_dummy(pw)  # same cost whether or not the account exists or is locked
            raise AuthenticationError(_GENERIC)
        try:
            user = self.repo.get_user_by_name(norm)
        except NotFoundError:
            self.hasher.verify_dummy(pw)
            self._fail(norm, None, "unknown_user")
        ok = self.hasher.verify(pw, user.password_hash)
        if not ok:
            self._fail(norm, user.subject_id, "wrong_password")
        if user.disabled:
            self._fail(norm, user.subject_id, "account_disabled")
        if not user.roles:
            self._fail(norm, user.subject_id, "no_roles")
        if self.hasher.needs_rehash(user.password_hash):  # transparently upgrade weaker parameters
            self._anchor(self.repo.append_user_event(subject_id=user.subject_id, action="set_password",
                                                     by_actor=f"user:{user.subject_id}", at=self._at(),
                                                     password_hash=self.hasher.hash(pw)))
            user = self.repo.get_user(user.subject_id)  # new watermark includes that event
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        issued = self.now()
        sess = SessionRecord(hash_token(token), user.subject_id, iso(issued),
                             iso(issued + timedelta(seconds=self.session_ttl_s)), user.last_event_id)
        self._anchor(self.repo.record_login(username_norm=norm, subject_id=user.subject_id, success=True,
                                            at=sess.issued_at, detail="ok", session=sess))
        return LoginResult(token, sess.expires_at, issue_principal(self, user.subject_id, user.username, user.roles,
                                                                   session_id=sess.token_hash))

    def _valid_session(self, token_hash: str) -> Optional[tuple]:
        try:
            s = self.repo.get_session(token_hash)
            user = self.repo.get_user(s.subject_id)
        except NotFoundError:
            return None
        if s.revoked or user.disabled or not user.roles:
            return None
        if self.now() >= datetime.fromisoformat(s.expires_at):
            return None
        if self.repo.invalidating_events_since(s.subject_id, s.event_watermark):
            return None
        return s, user

    def authenticate(self, credentials: Mapping[str, str]) -> Principal:
        token = credentials.get("token") if isinstance(credentials, Mapping) else None
        if not isinstance(token, str) or len(token) != TOKEN_LEN or not token.startswith(TOKEN_PREFIX) \
                or not token.isascii():
            raise AuthenticationError("invalid or expired session")
        found = self._valid_session(hash_token(token))
        if found is None:
            raise AuthenticationError("invalid or expired session")
        s, user = found
        return issue_principal(self, user.subject_id, user.username, user.roles, session_id=s.token_hash)

    def is_current(self, principal: Principal) -> bool:
        if not isinstance(principal, Principal) or principal.issued_by is not self or not principal.session_id:
            return False
        found = self._valid_session(principal.session_id)
        return bool(found) and found[1].subject_id == principal.subject_id \
            and tuple(sorted(r.value for r in principal.roles)) == tuple(sorted(found[1].roles))

    def logout(self, principal: Principal) -> None:
        if not self.is_current(principal):
            raise AuthenticationError("principal is not current")
        self._anchor(self.repo.revoke_session(token_hash=principal.session_id, at=self._at(), reason="logout",
                                              actor=principal.actor_id))


