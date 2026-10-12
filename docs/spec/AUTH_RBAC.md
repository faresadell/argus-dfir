# Authentication seam and RBAC (Phase 2)

> **Update (Phase 4): password + server-side session authentication now exists; see docs/spec/AUTHENTICATION.md. The
> "Authentication is NOT implemented" statements below describe the Phase 2 state and are kept as history.**

## Status in one paragraph
**Authorization is implemented and tested. Authentication is NOT implemented.** There is no login, no password
verification, no session or token handling. The service now refuses to act without an authenticated `Principal`,
and derives every audit/custody `actor` from it, but the only thing that can currently produce a `Principal` is the
development-only `DevIdentityAuthenticator`, which trusts the username it is given. It is refused when
`ARGUS_ENV=production`. No network interface exists (see "Network access").

## Library check (what was available, what was decided)
Checked in the build environment on 2026-10-10:

| Need | Found | Decision |
|---|---|---|
| Password hashing (Argon2id/bcrypt) | `argon2-cffi`, `bcrypt`, `passlib`: **not installed, not installable** (PyPI returns 403) | Not implemented. Python's `hashlib.scrypt` exists, but composing salts, parameters and storage into a password scheme is exactly the hand-rolled credential code we were told not to write |
| Tokens / sessions | `PyJWT 2.14.0`, `cryptography 50.0.1`, `itsdangerous 2.2.0` are installed (system packages, not declared dependencies; licenses and maintenance status not reviewed) | Not used. Without a verified issuer/key-management/revocation design and password verification, wiring JWT would only create the appearance of authentication |
| OIDC/SSO client (`authlib` etc.) | not installed (`oauthlib` is, not reviewed) | Not used |

So only the principal and permission layers were built. A real backend plugs into the `Authenticator` protocol
(`authenticate(credentials) -> Principal`, `is_current(principal) -> bool`) and must call `issue_principal(self, ...)`.
Candidate approaches for later, none chosen or verified: OIDC against an external IdP; or a maintained
Argon2id library plus a maintained session/token library. Required tests are listed under "Before authentication can be called done".

## Model
- `Principal`: immutable; `subject_id`, `username`, `roles`, `issued_by`. `actor_id = "user:<subject_id>"` is what is
  written to `audit_log.actor`, `custody_events.actor` and `evidence_items.uploaded_by`.
  `EvidenceService` methods have **no `actor` parameter**; their first argument is the principal.
- Every service call: (1) must be a real `Principal` instance, else `AuthenticationError`; (2) `authenticator.is_current()`
  must be true (revocation/disable takes effect immediately, and a principal from a different authenticator is never
  current), else `AuthenticationError`; (3) the role policy must grant the permission, else `AuthorizationError`.
  Denials by an authenticated principal are written to the audit chain (`authz_denied`, with permission and roles;
  the target id is control-character-stripped and capped at 128 chars). Unauthenticated attempts are rejected but not
  audited (no identity to attribute; flooding the tamper-evident log is an attack). Rate-limited logging belongs to the future API layer.
- Deny by default: no roles means no permissions; an unknown role string is rejected at principal creation;
  a service method without `@requires` fails the structural test.

## Roles and permissions (separation of duties)
| Permission / operation | examiner | admin |
|---|---|---|
| `case.create` create_case | allow | **deny** |
| `evidence.ingest` ingest | allow | **deny** |
| `evidence.open_for_analysis` | allow | **deny** |
| `evidence.verify` verify | allow | allow |
| `custody.read` custody_log | allow | allow |
| `custody.verify` verify_custody_chain | allow | allow |
| `audit.verify` verify_audit_chain | **deny** | allow |

Policy rationale: the admin oversees integrity (verify, read custody, verify audit) but cannot add or open evidence;
the examiner does evidence work but cannot attest the global audit log. This is a proposed policy for review, not a
legal or organisational requirement. Test: `tests/security/test_authorization.py` runs all 7 operations x
{examiner, admin, no-role} (21 cases) against an independently written expectation table.

CLI: `verify-chain --evidence ID` checks that item's custody chain (`custody.verify`); without `--evidence` it checks the
audit chain (`audit.verify`, admin only). Exit codes: 4 not authenticated, 5 permission denied.

## Network access
Remains closed: the package contains no listener, web framework or HTTP client, enforced by a static import test and a
config test (no bind address). Do not add an API until the "done" list below is satisfied.

## Known limitations (not hidden)
- **No real authentication** (above). `DevIdentityAuthenticator` asserts identity; CLI dev mode is `ARGUS_DEV_AUTH=1` plus a JSON identities file.
- **The Principal seal is not a security boundary against in-process code**: `issue_principal` is a normal function.
  It prevents forged strings/dicts/lookalikes and accidental misuse only. The real boundary must be an authenticated API.
- **No case-level isolation** (threat T7): any examiner can reach any case/evidence. Needs a membership table and migration.
- **No user, role or credential management**, no MFA, lockout, session expiry (T8 unmitigated).
- Successful read operations (`custody_log`, chain verification) are not audited; only denials and state changes are.
- Role assignment lives in the (dev) identity file; there is no audited role-change workflow.
- Postgres schema is unchanged: no users table. Nothing here was run against PostgreSQL beyond what Phase 1 verified.

## Before authentication can be called done
Real credential verification or OIDC validation; token/session lifetime and revocation; lockout and rate limits;
MFA decision; role-change audit; case-membership checks; TLS in front of any API; negative tests for each
(expired, replayed, tampered, wrong audience, revoked, brute-force). None of these exist yet.

## Update (Phase 3): case membership
Case-level membership now exists (append-only grant/revoke events; see docs/spec/ANALYSIS.md). The statement above that
every examiner can reach every case no longer holds. New permissions: case.read, case.access.manage, analysis.run/read,
finding.create/review/read, report.generate/read. Admin oversight (`auth.ADMIN_OVERSIGHT`): verify, custody read/verify,
audit verify, access administration - on any case; everything else needs membership. Authentication is still NOT implemented.
