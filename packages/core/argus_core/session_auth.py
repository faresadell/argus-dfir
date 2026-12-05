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
used to lock a known account out for `lockout_s` (availability trade-off); no password breach check.

Second factor (docs/MFA_SSO.md): when an account has an active TOTP factor, `login` also needs `otp` (a 6-digit code or a recovery code).
A correct password without it raises SecondFactorRequired; a wrong code is a failed login like a wrong password and counts towards the
lockout. Single sign-on sessions are issued by `issue_session` after argus_core.oidc has verified the provider's ID token.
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
from . import mfa as M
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


class SecondFactorRequired(AuthenticationError):
    """The password was correct and the account has an active second factor: send the code. Nothing was issued."""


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
                 anchor: Optional[Callable[[Appended], None]] = None, mfa_box: Optional[M.SecretBox] = None) -> None:
        if not (60 <= session_ttl_s <= 24 * 3600):
            raise ValidationError("session_ttl_s must be between 60 s and 24 h")
        if max_failures < 3 or lockout_s < 60:
            raise ValidationError("lockout must allow >= 3 attempts and last >= 60 s")
        self.repo, self.hasher, self.policy, self.now = repo, hasher or Argon2idHasher(), policy, now
        self.session_ttl_s, self.max_failures, self.lockout_s = session_ttl_s, max_failures, lockout_s
        self._anchor = anchor or (lambda appended: None)  # EvidenceService wires the anchor log in here
        self.mfa_box = mfa_box                            # None: enrolment refused; accounts with an active factor cannot sign in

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
    def login(self, username: str, password: str, otp: Optional[str] = None) -> LoginResult:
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
        st = self.repo.mfa_state(user.subject_id)
        if st["status"] == "active":
            if self.mfa_box is None:
                self._fail(norm, user.subject_id, "mfa_key_not_configured")   # fail closed: never skip a factor the user set up
            if not otp:
                self._anchor(self.repo.record_login(username_norm=norm, subject_id=user.subject_id, success=False, at=self._at(),
                                                    detail="second_factor_required"))
                raise SecondFactorRequired("a second factor is required")
            if not self._second_factor_ok(user.subject_id, st, otp):
                self._fail(norm, user.subject_id, "wrong_second_factor")
        if self.hasher.needs_rehash(user.password_hash):  # transparently upgrade weaker parameters
            self._anchor(self.repo.append_user_event(subject_id=user.subject_id, action="set_password",
                                                     by_actor=f"user:{user.subject_id}", at=self._at(),
                                                     password_hash=self.hasher.hash(pw)))
            user = self.repo.get_user(user.subject_id)  # new watermark includes that event
        return self.issue_session(user, norm, "ok" if st["status"] != "active" else "ok_mfa")

    def issue_session(self, user: UserRecord, norm: str, detail: str) -> LoginResult:
        """Creates a session for an account whose credentials were already verified (password [+ factor], or a verified OIDC ID token)."""
        if user.disabled or not user.roles:
            self._fail(norm, user.subject_id, "account_disabled" if user.disabled else "no_roles")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        issued = self.now()
        sess = SessionRecord(hash_token(token), user.subject_id, iso(issued),
                             iso(issued + timedelta(seconds=self.session_ttl_s)), user.last_event_id)
        self._anchor(self.repo.record_login(username_norm=norm, subject_id=user.subject_id, success=True,
                                            at=sess.issued_at, detail=detail, session=sess))
        return LoginResult(token, sess.expires_at, issue_principal(self, user.subject_id, user.username, user.roles,
                                                                   session_id=sess.token_hash))

    # ---- second factor -------------------------------------------------------------------------------------------------------------
    def _second_factor_ok(self, subject_id: str, st: dict, code: str) -> bool:
        if M.looks_like_recovery(code):
            h = M.recovery_hash(code)
            return h in st["recovery"] and h not in st["used_recovery"] and \
                self.repo.mfa_use(subject_id=subject_id, kind="recovery", ref=h, at=self._at())
        secret = self.mfa_box.open(subject_id, st["secret_enc"])
        c = M.verify_totp(secret, code, self.now().timestamp(), st["last_totp"])
        return c is not None and self.repo.mfa_use(subject_id=subject_id, kind="totp", ref=str(c), at=self._at())

    def _require_current(self, principal: Principal) -> UserRecord:
        if not self.is_current(principal):
            raise AuthenticationError("principal is not current")
        return self.repo.get_user(principal.subject_id)

    def _check_password(self, user: UserRecord, password: str, why: str) -> None:
        norm = norm_username(user.username)
        if self._locked(norm) or not self.hasher.verify(self.policy.normalize(password or ""), user.password_hash):
            self._refuse(norm, user.subject_id, why, "the password is not correct (or the account is locked)")

    def _refuse(self, norm: str, subject_id: str, why: str, message: str) -> None:
        """Counts a failed check of a SIGNED-IN user against the lockout, but answers 422, not 401: the session itself is still valid."""
        try:
            self._fail(norm, subject_id, why)
        except AuthenticationError:
            raise ValidationError(message) from None

    def mfa_status(self, subject_id: str) -> dict:
        st = self.repo.mfa_state(subject_id)
        return {"status": st["status"], "since": st["since"], "configured": self.mfa_box is not None,
                "recovery_codes_left": len(set(st["recovery"]) - st["used_recovery"]) if st["status"] == "active" else 0}

    def mfa_enroll(self, principal: Principal, password: str) -> dict:
        """Starts (or restarts) enrolment. Returns the secret ONCE; it is stored only sealed."""
        user = self._require_current(principal)
        if self.mfa_box is None:
            raise ValidationError("two-factor authentication is not configured on this server (ARGUS_MFA_KEY_FILE)")
        self._check_password(user, password, "mfa_enrol_wrong_password")
        if self.repo.mfa_state(user.subject_id)["status"] == "active":
            raise ValidationError("a second factor is already active; disable it first")
        secret = M.new_secret()
        self._anchor(self.repo.mfa_append(subject_id=user.subject_id, action="enroll", by_actor=principal.actor_id, at=self._at(),
                                          secret_enc=self.mfa_box.seal(user.subject_id, secret)))
        return {"secret": secret, "otpauth_uri": M.otpauth_uri(secret, user.username), "digits": M.DIGITS, "period": M.STEP_S}

    def mfa_activate(self, principal: Principal, code: str) -> list:
        """Confirms enrolment with a current code. Returns the recovery codes ONCE and ends every session of the account."""
        user = self._require_current(principal)
        if self.mfa_box is None:
            raise ValidationError("two-factor authentication is not configured on this server (ARGUS_MFA_KEY_FILE)")
        st = self.repo.mfa_state(user.subject_id)
        if st["status"] != "pending":
            raise ValidationError("no enrolment is pending; start one first")
        secret = self.mfa_box.open(user.subject_id, st["secret_enc"])
        c = M.verify_totp(secret, code, self.now().timestamp(), st["last_totp"])
        if c is None or not self.repo.mfa_use(subject_id=user.subject_id, kind="totp", ref=str(c), at=self._at()):
            raise ValidationError("the code is not valid; check the authenticator app's clock and try the next code")
        codes = M.new_recovery_codes()
        self._anchor(self.repo.mfa_append(subject_id=user.subject_id, action="activate", by_actor=principal.actor_id, at=self._at(),
                                          recovery_hashes=[M.recovery_hash(x) for x in codes], expect="pending"))
        return codes

    def mfa_disable_own(self, principal: Principal, password: str, code: str) -> None:
        user = self._require_current(principal)
        st = self.repo.mfa_state(user.subject_id)
        if st["status"] == "none":
            raise ValidationError("no second factor is set up")
        self._check_password(user, password, "mfa_disable_wrong_password")
        if st["status"] == "active":
            if self.mfa_box is None or not self._second_factor_ok(user.subject_id, st, code or ""):
                self._refuse(norm_username(user.username), user.subject_id, "mfa_disable_wrong_code", "the code is not correct")
        self._anchor(self.repo.mfa_append(subject_id=user.subject_id, action="reset", by_actor=principal.actor_id, at=self._at()))

    def mfa_reset(self, by_actor: str, subject_id: str) -> None:
        """Administrator recovery for a lost device: removes the factor and ends the account's sessions."""
        if self.repo.mfa_state(subject_id)["status"] == "none":
            raise ValidationError("the account has no second factor")
        self._anchor(self.repo.mfa_append(subject_id=subject_id, action="reset", by_actor=by_actor, at=self._at()))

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


