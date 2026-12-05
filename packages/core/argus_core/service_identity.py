"""Second factor and single sign-on (mixed into EvidenceService). docs/MFA_SSO.md.

Rules (each one is tested):
- Each user manages their own factor: enrolment needs the current password; activation needs a valid code and ends every session.
  Disabling needs the password and a current code or recovery code.
- An administrator can reset another account's factor (lost device), which ends that account's sessions. An administrator cannot reset
  their own factor this way.
- Single sign-on signs in only accounts that an administrator linked to the provider's (issuer, subject). A disabled or locked account is
  refused. Roles always come from ARGUS, never from the provider."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from .auth import Permission, Principal
from .authz_gate import requires
from .errors import AuthenticationError, ValidationError


class IdentityServiceMixin:
    oidc: Any = None            # argus_core.oidc.OidcClient, or None when single sign-on is not configured

    def _sessions(self):
        a = self.authenticator
        if not hasattr(a, "mfa_enroll"):
            raise ValidationError("this authenticator has no account management (development identities are file-based)")
        return a

    # ---- own second factor ----------------------------------------------------------------------------------------------------------
    @requires(Permission.SELF_SERVICE, "user")
    def mfa_status(self, principal: Principal) -> dict:
        return self._sessions().mfa_status(principal.subject_id)

    @requires(Permission.SELF_SERVICE, "user")
    def mfa_enroll(self, principal: Principal, password: str) -> dict:
        return self._sessions().mfa_enroll(principal, password)

    @requires(Permission.SELF_SERVICE, "user")
    def mfa_activate(self, principal: Principal, code: str) -> dict:
        codes = self._sessions().mfa_activate(principal, code)
        return {"recovery_codes": codes, "sessions_revoked": True}

    @requires(Permission.SELF_SERVICE, "user")
    def mfa_disable(self, principal: Principal, password: str, code: str) -> None:
        self._sessions().mfa_disable_own(principal, password, code)

    # ---- administration -------------------------------------------------------------------------------------------------------------
    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def admin_mfa_reset(self, principal: Principal, subject_id: str) -> None:
        self._not_self(principal, subject_id, "use_own_mfa_settings")
        self.repo.get_user(subject_id)
        self._sessions().mfa_reset(principal.actor_id, subject_id)

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def link_external_identity(self, principal: Principal, subject_id: str, external_subject: str, issuer: Optional[str] = None) -> dict:
        self.repo.get_user(subject_id)
        if not isinstance(external_subject, str) or not 0 < len(external_subject.strip()) <= 255:
            raise ValidationError("external_subject must be 1-255 characters (the provider's `sub` claim)")
        iss = (issuer or (self.oidc.s.issuer if self.oidc else "")).strip().rstrip("/")
        if not iss or len(iss) > 512 or not iss.startswith(("https://", "http://")):
            raise ValidationError("issuer is required (no single sign-on provider is configured) and must be a URL")
        iid = str(uuid.uuid4())
        self._anchor(self.repo.link_external_identity(identity_id=iid, subject_id=subject_id, issuer=iss,
                                                      external_subject=external_subject.strip(), by_actor=principal.actor_id, at=self.clock()))
        return next(i for i in self.repo.external_identities(subject_id) if i["id"] == iid)

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def list_external_identities(self, principal: Principal, subject_id: str) -> list:
        self.repo.get_user(subject_id)
        return self.repo.external_identities(subject_id)

    @requires(Permission.USER_MANAGE, "user")
    def unlink_external_identity(self, principal: Principal, identity_id: str) -> None:
        self._anchor(self.repo.revoke_external_identity(identity_id=identity_id, by_actor=principal.actor_id, at=self.clock()))

    # ---- single sign-on (unauthenticated entry points; rate-limited by the API) -----------------------------------------------------
    def oidc_public_config(self) -> dict:
        if self.oidc is None:
            return {"enabled": False}
        return {"enabled": True, "name": self.oidc.s.name, "issuer": self.oidc.s.issuer, "requires_provider_mfa": self.oidc.s.require_mfa}

    def _require_oidc(self):
        if self.oidc is None:
            raise ValidationError("single sign-on is not configured")
        return self.oidc

    def oidc_start(self) -> dict:
        return {"authorization_url": self._require_oidc().start(self.repo, datetime.now(timezone.utc))}

    def oidc_finish(self, code: str, state: str):
        """Returns a LoginResult. Every refusal is an AuthenticationError with a reason safe to show."""
        client, auth = self._require_oidc(), self._sessions()
        claims = client.finish(self.repo, code, state, datetime.now(timezone.utc))
        link = self.repo.find_external_identity(claims["iss"], claims["sub"])
        if link is None:
            self.repo.record_login(username_norm="oidc-unlinked", subject_id=None, success=False, at=self.clock(), detail="oidc_unlinked")
            raise AuthenticationError("this sign-in is not linked to an ARGUS account; ask an administrator to link it")
        user = self.repo.get_user(link["subject_id"])
        from .session_auth import norm_username
        norm = norm_username(user.username)
        if auth._locked(norm):
            raise AuthenticationError("the account is temporarily locked after failed sign-ins")
        try:
            return auth.issue_session(user, norm, "ok_oidc")
        except AuthenticationError:
            raise AuthenticationError("the linked account is disabled") from None
