# Two-factor authentication and single sign-on

ARGUS supports two optional additions to password sign-in:
- a **second factor**: a TOTP code from an authenticator app, or a single-use recovery code;
- **single sign-on** with an OpenID Connect identity provider (Microsoft Entra ID, Okta, Google, Keycloak and others).

Both are tested through the real HTTP API. Single sign-on is tested against a loopback test provider. It has **not** been tested against a
named commercial identity provider, because that needs a customer or development tenant. This is an open item in `LAUNCH_PROGRAM.md`.

## Second factor (TOTP)

### Setting up the server

Create a 32-byte key, readable only by the ARGUS service user, and point `ARGUS_MFA_KEY_FILE` at it:

```sh
(umask 077; openssl rand -hex 32 > /etc/argus/mfa.key)
export ARGUS_MFA_KEY_FILE=/etc/argus/mfa.key
```

- The key seals each user's TOTP secret with AES-256-GCM. The user's id is the associated data, so a sealed secret copied to another account
  does not decrypt.
- The key is never stored in the database. A database copy alone does not reveal any secret.
- Back the key up separately from the database. If it is lost, accounts with a second factor cannot sign in until an administrator resets
  their factor.
- The server refuses a key file that is a symlink, is readable by group or others, or is not exactly 64 hex characters.

Without a key, users cannot set up a factor. An account that **already** has an active factor cannot sign in while the key is missing,
even with a correct code. ARGUS fails closed: it never skips a factor the user set up.

### For users (Account page)

1. Enter your password and choose **Set up an authenticator app**.
2. Add the key shown to your authenticator app (time-based, 6 digits, 30 seconds), or open the link on a phone. The key is shown only once.
3. Enter a code from the app to turn the factor on.
4. Save the 10 recovery codes. They are shown only once, and each one works once.
5. All your sessions end. Sign in again with your password and a code.

To turn the factor off, you need your password and a current code or recovery code.

### Rules

| Rule | Detail |
|---|---|
| Codes | RFC 6238, SHA-1, 6 digits, 30 s step. One step either side is accepted for clock drift |
| Replay | A step is accepted at most once per user, and never a step at or before the last accepted one. A UNIQUE row per accepted step enforces this, even for concurrent logins |
| Recovery codes | 80 random bits each, stored only as SHA-256, single use (also a UNIQUE row) |
| Wrong code | A failed sign-in, like a wrong password: it counts towards the lockout. The answer is the same generic "invalid credentials" |
| Missing code | After a correct password, the API answers `401 mfa_required`, and the console shows the code field |
| Changes | Activation, self-disable and an administrator reset each end every session of the account, in the same transaction |
| Audit | Enrolment, activation, reset and recovery-code use are in the hash-chained audit log, never with the secret or the codes |

### For administrators

- The Accounts page shows each account's two-factor state.
- **2FA** resets a lost or replaced device: the factor and its recovery codes are removed, and the account's sessions end. Confirm the
  person's identity out of band first.
- An administrator cannot reset their own factor this way. They must use their own Account page, or ask another administrator.

## Single sign-on (OpenID Connect)

### Configuration

| Variable | Meaning |
|---|---|
| `ARGUS_OIDC_ISSUER` | The provider's issuer URL. Its `/.well-known/openid-configuration` is fetched, and its `issuer` must match exactly |
| `ARGUS_OIDC_CLIENT_ID` | The client id registered at the provider |
| `ARGUS_OIDC_CLIENT_SECRET_FILE` | Optional, owner-only file. If set, the client authenticates with HTTP Basic (confidential client); otherwise it is a public client with PKCE |
| `ARGUS_OIDC_REDIRECT_URI` | `https://<console>/auth/oidc/callback`. It must be registered at the provider, and must be https in production |
| `ARGUS_OIDC_SCOPES` | Default `openid email profile`. Must include `openid` |
| `ARGUS_OIDC_NAME` | The label on the sign-in button |
| `ARGUS_OIDC_REQUIRE_MFA=1` | Refuse a sign-in whose ID token's `amr` does not show multi-factor authentication (`mfa`, `otp`, `hwk`, `fido`, `swk`, `sc`) |

A half-configured provider stops the API from starting. So does a non-https issuer or endpoint (loopback http is allowed only outside
production, with `ARGUS_OIDC_ALLOW_HTTP_LOOPBACK=1`, for tests).

### Linking accounts

ARGUS does **not** create accounts from single sign-on, and claims from the provider **never** grant roles:
1. An administrator creates the account and gives it its single role, as usual.
2. On the Accounts page, **SSO** links the provider's subject (the `sub` claim) to the account.
3. A sign-in for a subject that is not linked is refused, with a message telling the user to ask an administrator.

One provider identity can be linked to only one active account. Unlinking is recorded and takes effect immediately for new sign-ins.

### Flow and checks

1. The console's **Sign in with …** button calls the API.
2. The API stores the state as SHA-256, with a nonce and a PKCE verifier, for 10 minutes. It returns the provider URL.
3. The console also keeps the state in a short-lived httpOnly cookie, and refuses a callback whose state this browser did not start
   (login CSRF).
4. The provider redirects to `/auth/oidc/callback`. The API consumes the state once, then exchanges the code with the verifier, and with
   the client secret if one is configured.
5. The API verifies the ID token:
   - the signature against the provider's published JWKS. Only RS256, PS256 and ES256 are accepted (never `none` or HMAC), and RSA keys
     must be at least 2048 bits;
   - `iss` exactly matches the issuer;
   - `aud` contains the client id, and `azp` must equal it if there are several audiences;
   - `exp` and `iat` are valid within 60 s of skew;
   - `nonce` matches;
   - `amr` shows multi-factor authentication, if that is required.
6. The linked account must exist and be neither disabled nor locked. The session is the same kind as a password session, with the same
   lifetime, revocation and audit (`login_succeeded`).

The session token never reaches browser JavaScript. The console's API proxy refuses the token-issuing operations (`auth/login`,
`auth/oidc/callback`), and dedicated routes move the token into the httpOnly cookie.

The HTTP calls to the provider (discovery, JWKS, token exchange) are made by `services/api/argus_api/oidc_http.py`: no redirects
are followed, the timeout is 10 s and a response is capped at 1 MiB. The core package (`argus_core.oidc`) receives this transport
by injection and imports no network module itself, which `tests/security` checks.

Single sign-on sessions do not ask for the ARGUS TOTP factor. Second-factor policy for these users belongs to the provider. Use
`ARGUS_OIDC_REQUIRE_MFA=1` to have ARGUS check it.

## Storage (migration 0017)

All six tables are append-only, with triggers on SQLite and PostgreSQL:

| Table | Contents |
|---|---|
| `auth_mfa_events` | Enrolment, activation and reset events. Secrets are stored only sealed (the database rejects a value without the `v1:` prefix), and recovery codes only as hashes |
| `auth_mfa_uses` | One row per accepted step or recovery code. UNIQUE |
| `auth_external_identities` and `auth_external_identity_revocations` | Provider identities linked to accounts, and their unlinking |
| `oidc_auth_requests` and `oidc_auth_request_uses` | Sign-in state, consumed once |

Grants: the API role may read and insert all six tables. The engine runner may read the two second-factor tables, because its login reads
the account's factor state. Runner accounts should not have a factor.

## Not built

- A policy that **requires** a second factor for a role (for example, every administrator). Today each user opts in.
- WebAuthn / passkeys, and push approval.
- A QR code on the setup screen. The key is shown as text, together with an `otpauth://` link.
- SAML. Automatic provisioning (SCIM) and group-to-role mapping are deliberately not built: roles stay local.
- Single sign-on for the CLI. The CLI uses password sign-in, with `otp` when the account has a factor.
- Testing against a real tenant of a named identity provider.
