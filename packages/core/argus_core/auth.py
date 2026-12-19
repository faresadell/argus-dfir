"""Principals and role-based access control (RBAC). Authorization only: this module does NOT authenticate anyone.

What exists here
  * `Principal`: the identity every service operation requires. It is immutable and can only be created by an
    `Authenticator` implementation (through `issue_principal`). The audit/custody `actor` is derived from it.
  * `Role` / `Permission` / `ROLE_PERMISSIONS`: a static, deny-by-default policy. A role grants only what is listed;
    unknown roles grant nothing; a principal with no roles can do nothing.
  * `Authenticator` protocol: the seam where a real login backend (OIDC/SSO, or a maintained password-hashing
    library plus a maintained token library) must plug in. `UnconfiguredAuthenticator` rejects everything.

What does NOT exist (do not assume)
  * Password verification, sessions, token issue/validation, MFA, lockout, user management. No maintained
    password-hashing library (argon2/bcrypt) is installable in the build environment, and credential code is not
    hand-rolled here. Until a real `Authenticator` ships, the only working one is the development-only
    `devauth.DevIdentityAuthenticator`, which ASSERTS identity and is refused in production.
  * Authentication. Case membership exists (append-only grant/revoke events, see service.py) but who is who is
    still asserted by the development authenticator.

Limit of the Principal seal: it stops accidental or API-level forgery (passing a string, a dict, or an object built
by the caller). Code running inside the same Python process can still call `issue_principal`; in-process code is
inside the trust boundary. The remote boundary must be an authenticated API, which does not exist yet.
"""
from __future__ import annotations

import enum
import re
from types import MappingProxyType
from typing import Iterable, Mapping, Protocol, runtime_checkable

from .errors import AuthenticationError, ValidationError

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class Role(str, enum.Enum):
    ADMIN = "admin"
    EXAMINER = "examiner"
    SERVICE = "service"      # the analysis runner's account: no case work, no seat (it executes each request as its requester)


# Roles that do not occupy a licensed examiner seat.
NON_SEAT_ROLES = frozenset({"admin", "service"})


class Permission(str, enum.Enum):
    CASE_CREATE = "case.create"
    EVIDENCE_INGEST = "evidence.ingest"
    EVIDENCE_VERIFY = "evidence.verify"
    EVIDENCE_OPEN = "evidence.open_for_analysis"
    CUSTODY_READ = "custody.read"
    CUSTODY_VERIFY = "custody.verify"
    AUDIT_VERIFY = "audit.verify"
    AUDIT_READ = "audit.read"
    CASE_READ = "case.read"
    CASE_UPDATE = "case.update"
    CASE_ACCESS_MANAGE = "case.access.manage"
    ANALYSIS_RUN = "analysis.run"
    ANALYSIS_READ = "analysis.read"
    FINDING_CREATE = "finding.create"
    FINDING_REVIEW = "finding.review"
    FINDING_READ = "finding.read"
    REPORT_GENERATE = "report.generate"
    REPORT_READ = "report.read"
    GRAPH_REQUEST = "graph.request"
    GRAPH_READ = "graph.read"
    ENGINE_SUBMIT = "engine.submit"
    ENGINE_READ = "engine.read"
    USER_MANAGE = "user.manage"
    LICENSE_MANAGE = "license.manage"
    INCIDENT_READ = "incident.read"
    INCIDENT_WRITE = "incident.write"
    INCIDENT_APPROVE = "incident.approve"
    LEGAL_HOLD_READ = "legal_hold.read"
    LEGAL_HOLD_MANAGE = "legal_hold.manage"
    RETENTION_MANAGE = "retention.manage"
    HUNT_READ = "hunt.read"
    HUNT_WRITE = "hunt.write"
    HUNT_RUN = "hunt.run"
    ENDPOINT_READ = "endpoint.read"
    ENDPOINT_MANAGE = "endpoint.manage"
    ENDPOINT_COLLECT = "endpoint.collect"
    COLLECTION_READ = "collection.read"          # collections are case content: examiners only
    CASE_EXPORT = "case.export"                  # signed export of a case's records (members only)
    SUPPORT_BUNDLE = "support.bundle"           # diagnostics without evidence or case content: administrators only
    AI_MANAGE = "ai.manage"
    SELF_SERVICE = "account.self"


# Separation of duties: the examiner does evidence work; the admin oversees integrity but cannot create cases,
# add evidence, or open evidence for analysis. Neither role can edit history (the database forbids it for all).
ROLE_PERMISSIONS: Mapping[Role, frozenset] = MappingProxyType({
    Role.EXAMINER: frozenset({Permission.CASE_CREATE, Permission.EVIDENCE_INGEST, Permission.EVIDENCE_VERIFY,
                              Permission.EVIDENCE_OPEN, Permission.CUSTODY_READ, Permission.CUSTODY_VERIFY,
                              Permission.CASE_READ, Permission.CASE_UPDATE, Permission.CASE_ACCESS_MANAGE, Permission.ANALYSIS_RUN,
                              Permission.ANALYSIS_READ, Permission.FINDING_CREATE, Permission.FINDING_REVIEW,
                              Permission.FINDING_READ, Permission.REPORT_GENERATE, Permission.REPORT_READ, Permission.GRAPH_REQUEST,
                              Permission.GRAPH_READ, Permission.ENGINE_SUBMIT, Permission.ENGINE_READ, Permission.SELF_SERVICE,
                              Permission.INCIDENT_READ, Permission.INCIDENT_WRITE, Permission.INCIDENT_APPROVE, Permission.LEGAL_HOLD_READ,
                              Permission.HUNT_READ, Permission.HUNT_WRITE, Permission.HUNT_RUN,
                              Permission.ENDPOINT_READ, Permission.ENDPOINT_COLLECT, Permission.COLLECTION_READ, Permission.CASE_EXPORT}),
    # The runner logs in as a service account and needs engine.submit to take requests; every request then runs as ITS REQUESTER, whose
    # case access is re-checked. A service account can never be granted case access (service._change_access), so it cannot do case work.
    Role.SERVICE: frozenset({Permission.ENGINE_SUBMIT, Permission.ENGINE_READ, Permission.SELF_SERVICE}),
    Role.ADMIN: frozenset({Permission.EVIDENCE_VERIFY, Permission.CUSTODY_READ, Permission.CUSTODY_VERIFY,
                           Permission.AUDIT_VERIFY, Permission.AUDIT_READ, Permission.CASE_ACCESS_MANAGE, Permission.USER_MANAGE,
                           Permission.LICENSE_MANAGE, Permission.SELF_SERVICE, Permission.LEGAL_HOLD_READ, Permission.LEGAL_HOLD_MANAGE,
                           Permission.RETENTION_MANAGE, Permission.ENDPOINT_READ, Permission.ENDPOINT_MANAGE, Permission.AI_MANAGE, Permission.SUPPORT_BUNDLE}),
})

# Permissions an admin may use on ANY case (integrity oversight and access administration). Every other permission
# on a case-scoped object additionally requires explicit case membership, for examiners and admins alike.
ADMIN_OVERSIGHT = frozenset({Permission.EVIDENCE_VERIFY, Permission.CUSTODY_READ, Permission.CUSTODY_VERIFY,
                             Permission.AUDIT_VERIFY, Permission.CASE_ACCESS_MANAGE, Permission.LEGAL_HOLD_READ, Permission.LEGAL_HOLD_MANAGE,
                             Permission.RETENTION_MANAGE})

_ISSUER = object()  # module-private seal; see the limit documented above


def _ident(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 128 or _CTRL.search(value):
        raise ValidationError(f"{what} must be a non-empty printable string (max 128 chars)")
    return value.strip()


class Principal:
    """An authenticated identity. Immutable. Build only via `issue_principal` (authenticators)."""
    __slots__ = ("_subject_id", "_username", "_roles", "_issued_by", "_session_id")

    def __init__(self, subject_id: str, username: str, roles: Iterable, issued_by, *, _issuer=None,
                 session_id=None) -> None:
        if _issuer is not _ISSUER:
            raise AuthenticationError("a Principal can only be issued by an Authenticator")
        rs = set()
        for r in roles:
            try:
                rs.add(Role(r))
            except ValueError:
                raise ValidationError(f"unknown role: {r!r}") from None  # unknown role never silently dropped
        object.__setattr__(self, "_subject_id", _ident(subject_id, "subject_id"))
        object.__setattr__(self, "_username", _ident(username, "username"))
        object.__setattr__(self, "_roles", frozenset(rs))
        object.__setattr__(self, "_issued_by", issued_by)
        object.__setattr__(self, "_session_id", session_id)

    def __setattr__(self, name, value):
        raise AttributeError("Principal is immutable")

    def __delattr__(self, name):
        raise AttributeError("Principal is immutable")

    @property
    def issued_by(self):
        """The Authenticator instance that issued this principal (authenticators check it in `is_current`)."""
        return self._issued_by

    @property
    def session_id(self):
        """Identifier (SHA-256 of the token, never the token) of the session behind this principal, if any."""
        return self._session_id

    @property
    def subject_id(self) -> str:
        return self._subject_id

    @property
    def username(self) -> str:
        return self._username

    @property
    def roles(self) -> frozenset:
        return self._roles

    @property
    def actor_id(self) -> str:
        """Value written to audit/custody `actor`. Derived from the authenticated subject, never caller-supplied."""
        return f"user:{self._subject_id}"

    def has_oversight(self, permission: Permission) -> bool:
        """True if an ADMIN role grants `permission` on every case without membership."""
        return Role.ADMIN in self._roles and permission in ADMIN_OVERSIGHT

    def can(self, permission: Permission) -> bool:
        return any(permission in ROLE_PERMISSIONS.get(r, frozenset()) for r in self._roles)

    def __repr__(self) -> str:
        return f"Principal({self.actor_id}, roles={sorted(r.value for r in self._roles)})"

    def __eq__(self, other) -> bool:
        return isinstance(other, Principal) and (self._subject_id, self._roles) == (other._subject_id, other._roles)

    def __hash__(self) -> int:
        return hash((self._subject_id, self._roles))


def issue_principal(issuer, subject_id: str, username: str, roles: Iterable, *, session_id=None) -> Principal:
    """For `Authenticator` implementations only, after they have actually authenticated the subject.
    `issuer` is the authenticator itself; a principal is never current for any other authenticator instance."""
    return Principal(subject_id, username, roles, issuer, _issuer=_ISSUER, session_id=session_id)


@runtime_checkable
class Authenticator(Protocol):
    def authenticate(self, credentials: Mapping[str, str]) -> Principal:
        """Verify credentials and return a Principal, or raise AuthenticationError."""

    def is_current(self, principal: Principal) -> bool:
        """True only if this principal is still valid (not revoked/disabled/expired). Checked on every operation."""


class UnconfiguredAuthenticator:
    """Fail-closed default: no authentication backend exists, so nothing can be authenticated."""

    def authenticate(self, credentials: Mapping[str, str]) -> Principal:
        raise AuthenticationError("no authentication backend is configured")

    def is_current(self, principal: Principal) -> bool:
        return False
