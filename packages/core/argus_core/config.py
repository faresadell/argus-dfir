"""Configuration from environment variables. No credentials are ever hardcoded or defaulted.

Variables (see .env.example):
  ARGUS_ENV                 development (default) | production | workstation
                            workstation = one examiner on their own machine: every production rule except that SQLite is allowed;
                            accounts (ARGUS_AUTH=session) and a licence are required, and the API must bind to loopback (docs/WORKSTATION.md)
  ARGUS_DB_BACKEND          sqlite | postgres   (required in production; sqlite is refused there)
  ARGUS_DATA_DIR            evidence store + anchors (+ SQLite file in development)  [required]
  ARGUS_DATABASE_URL        postgresql://user@host:port/db?sslmode=verify-full
  ARGUS_DATABASE_URL_FILE   path to a file containing the URL (secret mounts); exclusive with the above
  ARGUS_MAX_UPLOAD_BYTES    positive integer ceiling for one ingest (default 64 GiB)
  ARGUS_AUTH                none (default: nothing can authenticate) | session (password + server-side sessions)
  ARGUS_DEV_AUTH=1          development identities (asserted, NOT authenticated); refused in production
  ARGUS_SESSION_TTL_SECONDS 60..86400 (default 28800)      ARGUS_LOGIN_MAX_FAILURES >=3 (default 5)
  ARGUS_LOGIN_LOCKOUT_SECONDS >=60 (default 900)
  ARGUS_ARGON2_MEMORY_KIB / ARGUS_ARGON2_ITERATIONS / ARGUS_ARGON2_LANES   (defaults 65536 / 3 / 4; production floor 19456 KiB, t>=2)

  ARGUS_LICENSE_PUBLIC_KEYS licence verification keys (development/test builds only; a release build embeds the vendor key)
  ARGUS_RETENTION_DAYS      days a closed case is kept before its evidence may be disposed of (1..36500). Unset: disposal is disabled.

Passwords should come from PGPASSFILE / PGPASSWORD / the secret file, not from the repository.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional
from urllib.parse import parse_qs, urlsplit, urlunsplit

from .errors import ConfigError

ENVS = ("development", "production", "workstation")


def strict(env: str) -> bool:
    """Production and workstation share every security rule; only development relaxes them."""
    return env != "development"
BACKENDS = ("sqlite", "postgres")
SECURE_SSLMODES = ("require", "verify-ca", "verify-full")
DEFAULT_MAX_UPLOAD = 64 * 1024**3


def redact_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.password is None:
        return url
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{parts.username or ''}:***@{host}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


@dataclass(frozen=True)
class AuthSettings:
    mode: str = "none"           # none | session | dev
    session_ttl_s: int = 8 * 3600
    max_failures: int = 5
    lockout_s: int = 900
    argon2_memory_kib: int = 64 * 1024
    argon2_iterations: int = 3
    argon2_lanes: int = 4
    mfa_key_file: Optional[str] = None     # ARGUS_MFA_KEY_FILE: 64 hex chars, chmod 600; enables TOTP enrolment

    @classmethod
    def from_env(cls, e: Mapping[str, str], env: str) -> "AuthSettings":
        mode = e.get("ARGUS_AUTH", "none") or "none"
        if mode not in ("none", "session"):
            raise ConfigError("ARGUS_AUTH must be 'none' or 'session'")
        if e.get("ARGUS_DEV_AUTH") == "1":
            if strict(env):
                raise ConfigError("development identity authentication (ARGUS_DEV_AUTH=1) is refused when "
                                  f"ARGUS_ENV={env}")
            if mode == "session":
                raise ConfigError("ARGUS_DEV_AUTH=1 and ARGUS_AUTH=session are mutually exclusive")
            mode = "dev"

        def num(name: str, default: int, lo: int, hi: int) -> int:
            raw = e.get(name)
            try:
                v = default if raw in (None, "") else int(raw)
            except ValueError as ex:
                raise ConfigError(f"{name} must be an integer") from ex
            if not lo <= v <= hi:
                raise ConfigError(f"{name} must be between {lo} and {hi}")
            return v

        d = cls()
        out = cls(mode, num("ARGUS_SESSION_TTL_SECONDS", d.session_ttl_s, 60, 86400),
                  num("ARGUS_LOGIN_MAX_FAILURES", d.max_failures, 3, 100),
                  num("ARGUS_LOGIN_LOCKOUT_SECONDS", d.lockout_s, 60, 86400),
                  num("ARGUS_ARGON2_MEMORY_KIB", d.argon2_memory_kib, 64, 1024 * 1024),
                  num("ARGUS_ARGON2_ITERATIONS", d.argon2_iterations, 1, 10),
                  num("ARGUS_ARGON2_LANES", d.argon2_lanes, 1, 16),
                  e.get("ARGUS_MFA_KEY_FILE") or None)
        if env == "workstation" and mode != "session":
            raise ConfigError("ARGUS_ENV=workstation requires ARGUS_AUTH=session (accounts and passwords)")
        if strict(env) and (out.argon2_memory_kib < 19 * 1024 or out.argon2_iterations < 2):
            raise ConfigError("Argon2 parameters are below the production floor (memory >= 19456 KiB, iterations >= 2)")
        return out


@dataclass(frozen=True)
class Config:
    env: str
    backend: str
    data_dir: Path
    database_url: Optional[str] = field(default=None, repr=False)
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD
    auth: AuthSettings = field(default_factory=AuthSettings)
    license_keys_file: Optional[str] = None
    retention_days: Optional[int] = None
    export_key_file: Optional[str] = None

    def __repr__(self) -> str:  # never print credentials
        url = redact_url(self.database_url) if self.database_url else None
        return (f"Config(env={self.env!r}, backend={self.backend!r}, data_dir={str(self.data_dir)!r}, "
                f"database_url={url!r}, max_upload_bytes={self.max_upload_bytes}, auth_mode={self.auth.mode!r})")

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> "Config":
        e = os.environ if environ is None else environ
        env = e.get("ARGUS_ENV", "development")
        if env not in ENVS:
            raise ConfigError(f"ARGUS_ENV must be one of {ENVS}")

        backend = e.get("ARGUS_DB_BACKEND")
        if backend is None:
            if env == "production":
                raise ConfigError("ARGUS_DB_BACKEND must be set explicitly in production")
            backend = "sqlite"
        if backend not in BACKENDS:
            raise ConfigError(f"ARGUS_DB_BACKEND must be one of {BACKENDS}")
        if env == "production" and backend == "sqlite":
            raise ConfigError("the SQLite backend is development-only and is refused when ARGUS_ENV=production")

        data_dir = e.get("ARGUS_DATA_DIR")
        if not data_dir:
            raise ConfigError("ARGUS_DATA_DIR is required")

        raw = e.get("ARGUS_MAX_UPLOAD_BYTES")
        try:
            max_bytes = DEFAULT_MAX_UPLOAD if raw in (None, "") else int(raw)
        except ValueError as ex:
            raise ConfigError("ARGUS_MAX_UPLOAD_BYTES must be an integer") from ex
        if max_bytes <= 0:
            raise ConfigError("ARGUS_MAX_UPLOAD_BYTES must be positive")

        url = None
        if backend == "postgres":
            url = cls._database_url(e)
            cls._check_url(url, env)
        return cls(env, backend, Path(data_dir), url, max_bytes, AuthSettings.from_env(e, env), e.get("ARGUS_LICENSE_PUBLIC_KEYS") or None,
                   cls._retention_days(e.get("ARGUS_RETENTION_DAYS")), e.get("ARGUS_EXPORT_SIGNING_KEY_FILE") or None)

    @staticmethod
    def _retention_days(v: Optional[str]) -> Optional[int]:
        if v is None or v.strip() == "":
            return None
        if not v.strip().isdigit() or not 1 <= int(v) <= 36500:
            raise ConfigError("ARGUS_RETENTION_DAYS must be a whole number of days between 1 and 36500")
        return int(v)

    @staticmethod
    def _database_url(e: Mapping[str, str]) -> str:
        direct, path = e.get("ARGUS_DATABASE_URL"), e.get("ARGUS_DATABASE_URL_FILE")
        if direct and path:
            raise ConfigError("set only one of ARGUS_DATABASE_URL and ARGUS_DATABASE_URL_FILE")
        if path:
            try:
                direct = Path(path).read_text(encoding="utf-8").strip()
            except OSError as ex:
                raise ConfigError(f"cannot read ARGUS_DATABASE_URL_FILE: {ex.strerror}") from ex
        if not direct:
            raise ConfigError("ARGUS_DATABASE_URL (or ARGUS_DATABASE_URL_FILE) is required for postgres")
        return direct

    @staticmethod
    def _check_url(url: str, env: str) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("postgresql", "postgres"):
            raise ConfigError("database URL must use the postgresql:// scheme")
        if not parts.path.strip("/"):
            raise ConfigError("database URL must name a database")
        if strict(env):
            q = parse_qs(parts.query)
            unix_socket = any(h.startswith("/") for h in q.get("host", [])) or (parts.hostname or "").startswith("/")
            if not unix_socket and q.get("sslmode", [""])[0] not in SECURE_SSLMODES:
                raise ConfigError(f"production database URL must set sslmode to one of {SECURE_SSLMODES}")
