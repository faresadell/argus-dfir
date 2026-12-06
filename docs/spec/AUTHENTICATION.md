# Authentication (Phase 4)

## Status
Real password authentication with server-side sessions is implemented and tested (CLI-driven; there is still **no network
listener**). It is **not declared production-ready**: see "Remaining limitations" and "Deployment requirements".
Development identity mode (`ARGUS_DEV_AUTH=1`) still exists, is mutually exclusive with `ARGUS_AUTH=session`, and is
refused when `ARGUS_ENV=production`.

## Flow
1. `bootstrap-admin --username U` creates the first account, an **admin**, and only while no user exists (serialised
   by the database transaction; a second attempt is refused). The password comes from a secret source, never argv.
2. An admin creates accounts: `user-create --username U --role examiner|admin`. Exactly one role per account
   (separation of duties: an admin cannot also be an examiner).
3. `login --username U` verifies the Argon2id hash, applies lockout, creates a session and writes a random token to a
   `0600` session file. The token is **never printed**; the database stores only `SHA-256(token)`.
4. Every later command presents the token. The server (not the client) loads the session and the user, and builds a
   fresh `Principal` from **database** records. Nothing the caller supplies (user id, role, `--as`) is trusted;
   `--as` is rejected in session mode.
5. `EvidenceService` re-checks `authenticator.is_current(principal)` on **every call** (session not revoked/expired,
   user not disabled, roles unchanged, no password/role/disable/revoke event since issue), then role permission, then
   case membership. Unknown ids and non-member cases give the same "access denied".
6. `logout` revokes the session immediately (append-only revocation row). `passwd` verifies the old password
   (counted toward lockout), sets the new one and invalidates **all** of that user's sessions.

## Security controls (each has a test; see tests/security/test_authentication.py, tests/e2e/test_cli_authentication.py)
| Control | Detail |
|---|---|
| Password hashing | Argon2id from the `cryptography` package (OpenSSL-backed, maintained). Defaults m=64 MiB, t=3, p=4; production floor m>=19 MiB, t>=2 (config refuses lower). Stored-hash parameters are bounded on read (DoS guard). Not hand-written crypto; the stored-string format around the primitive is ours |
| Password policy | NFKC-normalised, 12-256 chars, no NUL, not repetitive, must not contain the username. No breach-list check |
| Session tokens | 256-bit random (`secrets.token_urlsafe(32)`) with an `argus1_` prefix; opaque, **not a JWT**; only the SHA-256 is stored; absolute expiry (`ARGUS_SESSION_TTL_SECONDS`, 60 s-24 h, default 8 h) |
| Revocation | logout, admin revoke, disable, role change, password change/reset: effective on the next call, from any process |
| Brute force | per-username lockout after `ARGUS_LOGIN_MAX_FAILURES` (default 5) for `ARGUS_LOGIN_LOCKOUT_SECONDS` (default 900). Same generic error and equalised hashing work for unknown user, wrong password, disabled and locked accounts |
| Authorization | deny-by-default roles; case membership on every case/evidence/run/finding/report operation; admin oversight limited to integrity and access administration; user administration is admin-only; admins cannot change/disable/reset themselves; a finding cannot be reviewed by its author |
| Audit | account creation, role changes, disable/enable, password changes, session revocation and login failures for existing users are appended to the hash-chained audit log (no secrets); the anchor log covers them |
| Storage | migration `0003_authentication.sql`: users, user events, sessions, revocations, login attempts; all append-only (row and TRUNCATE triggers); app role has SELECT/INSERT only (`deploy/postgres/grants.sql`) |
| Secrets | none in git or env defaults. Passwords via `ARGUS_PASSWORD_FILE`/`ARGUS_OLD_PASSWORD_FILE`/`ARGUS_NEW_PASSWORD_FILE` (regular file, owner-only, no symlink), stdin, or a no-echo prompt. Token via `ARGUS_SESSION_TOKEN` or the session file (same checks) |
| Preserved guarantees | evidence immutability, SHA-256 verification, custody chains, finding provenance and report integrity are unchanged; the full Phase 1-3 suite runs on top |

## Configuration (see `.env.example`)
`ARGUS_AUTH=none|session` (default `none`: nothing can authenticate), `ARGUS_SESSION_TTL_SECONDS`,
`ARGUS_LOGIN_MAX_FAILURES`, `ARGUS_LOGIN_LOCKOUT_SECONDS`, `ARGUS_ARGON2_MEMORY_KIB|ITERATIONS|LANES`,
`ARGUS_SESSION_FILE`, `ARGUS_MFA_KEY_FILE` (second factor) and `ARGUS_OIDC_*` (single sign-on, docs/MFA_SSO.md). Dependency: `requirements/auth.txt` (`cryptography`, tested only with 50.0.1).

## Deployment requirements (before anyone relies on this)
1. PostgreSQL backend only (`ARGUS_DB_BACKEND=postgres`, TLS `sslmode=verify-full`); run `scripts/pg_migrate.sh` (0001-0003), then `deploy/postgres/grants.sql` for the app role. SQLite is refused in production.
2. `ARGUS_ENV=production`, `ARGUS_AUTH=session`; do **not** set `ARGUS_DEV_AUTH`.
3. Install `psycopg` (`requirements/postgres.txt`): `PostgresRepository` has **not** been run against a real driver in the build environment.
4. Create the first admin with `bootstrap-admin` using a password from a secret file, then rotate it.
5. Keep `ARGUS_DATA_DIR` and session files on private storage (0700/0600). Run the service as a dedicated unprivileged user; analysis tools additionally need a container/VM boundary (docs/spec/ANALYSIS.md).
6. If a network API is added later it must sit behind TLS and add rate limiting; none exists now.

## Remaining limitations (not hidden)
- **No network API/UI yet**; the surface is the CLI and the Python service. Transport security and HTTP-level rate limiting are therefore untested.
- TOTP second factor and OpenID Connect single sign-on exist (docs/MFA_SSO.md). There is no policy that FORCES a second factor on a
  role, no WebAuthn/passkeys, no breached-password check, no idle timeout (absolute lifetime only) and no password-expiry policy.
- Lockout is per username: a known account can be locked out for the lockout period (availability trade-off). Unknown usernames are not written to the audit chain (log-flooding choice) but are not rate-limited at the network level.
- Token theft from a user's session file is possible for anyone running as that OS user.
- The first-admin bootstrap trusts whoever can reach the database and CLI first; do it on a private host.
- In-process code can still call `issue_principal`: the boundary is the authenticated service/API, not the Python object.
- `PostgresRepository` Python class not exercised with psycopg here (SQL, triggers and grants are verified on real PostgreSQL 16 via psql).
- `cryptography`'s Argon2id support: tested only with 50.0.1; the `>=44` lower bound is an unverified belief. License verdict OPEN.
