"""API transport settings from environment variables (fail closed). No secret is read from or written to git.

  ARGUS_API_HOST / ARGUS_API_PORT        bind address (default 127.0.0.1:8000). Plain HTTP is accepted ONLY on loopback.
  ARGUS_API_TLS_CERT_FILE / _KEY_FILE    serve HTTPS directly (the key file must not be group/other readable)
  ARGUS_API_TLS_TERMINATED_UPSTREAM=1    a trusted reverse proxy terminates TLS (requires ARGUS_TRUSTED_PROXIES)
  ARGUS_TRUSTED_PROXIES                  comma list of IPs/CIDRs allowed to set X-Forwarded-For (rightmost-untrusted wins)
  ARGUS_ALLOWED_HOSTS                    comma list of accepted Host names (required, no '*', in production)
  ARGUS_CORS_ORIGINS                     comma list of allowed browser origins (default none; https only in production)
  ARGUS_RATE_LOGIN_IP_PER_MIN (10) / ARGUS_RATE_LOGIN_USER_PER_MIN (5) / ARGUS_RATE_SENSITIVE_PER_MIN (30) /
  ARGUS_RATE_GLOBAL_IP_PER_MIN (600)
  ARGUS_API_MAX_JSON_BYTES (1 MiB) / ARGUS_API_JOB_QUEUE_MAX (50: queued+running jobs, back-pressure) /
  ARGUS_API_MAX_CONCURRENT_LOGINS (4) / ARGUS_API_UPLOAD_TMP_DIR (default <data dir>/upload-tmp)
  ARGUS_API_OPENAPI=0                    do not serve /v1/openapi.json
"""
from __future__ import annotations

import ipaddress
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from argus_core.errors import ConfigError

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _list(raw: Optional[str]) -> tuple:
    return tuple(x.strip() for x in (raw or "").split(",") if x.strip())


@dataclass(frozen=True)
class ApiSettings:
    host: str = "127.0.0.1"
    port: int = 8000
    tls_cert_file: Optional[str] = None
    tls_key_file: Optional[str] = None
    tls_terminated_upstream: bool = False
    trusted_proxies: tuple = ()
    allowed_hosts: tuple = ("localhost", "127.0.0.1", "[::1]")
    cors_origins: tuple = ()
    rate_login_ip_per_min: int = 10
    rate_login_user_per_min: int = 5
    rate_sensitive_per_min: int = 30
    rate_agent_per_min: int = 600
    rate_global_ip_per_min: int = 600
    max_json_bytes: int = 1024 * 1024
    job_queue_max: int = 50
    max_concurrent_logins: int = 4
    upload_tmp_dir: Optional[str] = None
    expose_openapi: bool = True

    @property
    def tls_direct(self) -> bool:
        return bool(self.tls_cert_file and self.tls_key_file)

    @property
    def secure_transport(self) -> bool:
        return self.tls_direct or self.tls_terminated_upstream

    def trusted_networks(self) -> list:
        return [ipaddress.ip_network(p, strict=False) for p in self.trusted_proxies]

    @classmethod
    def from_env(cls, e: Optional[Mapping[str, str]] = None, env: Optional[str] = None) -> "ApiSettings":
        e = os.environ if e is None else e
        env = env or e.get("ARGUS_ENV", "development")
        d = cls()

        def num(name: str, default: int, lo: int, hi: int) -> int:
            raw = e.get(name)
            try:
                v = default if raw in (None, "") else int(raw)
            except ValueError as ex:
                raise ConfigError(f"{name} must be an integer") from ex
            if not lo <= v <= hi:
                raise ConfigError(f"{name} must be between {lo} and {hi}")
            return v

        proxies = _list(e.get("ARGUS_TRUSTED_PROXIES"))
        for p in proxies:
            try:
                ipaddress.ip_network(p, strict=False)
            except ValueError as ex:
                raise ConfigError(f"ARGUS_TRUSTED_PROXIES entry is not an IP/CIDR: {p!r}") from ex
        hosts = _list(e.get("ARGUS_ALLOWED_HOSTS")) or (d.allowed_hosts if env != "production" else ())
        origins = _list(e.get("ARGUS_CORS_ORIGINS"))
        s = cls(host=e.get("ARGUS_API_HOST", d.host) or d.host, port=num("ARGUS_API_PORT", d.port, 1, 65535),
                tls_cert_file=e.get("ARGUS_API_TLS_CERT_FILE") or None, tls_key_file=e.get("ARGUS_API_TLS_KEY_FILE") or None,
                tls_terminated_upstream=e.get("ARGUS_API_TLS_TERMINATED_UPSTREAM") == "1",
                trusted_proxies=proxies, allowed_hosts=hosts, cors_origins=origins,
                rate_login_ip_per_min=num("ARGUS_RATE_LOGIN_IP_PER_MIN", d.rate_login_ip_per_min, 1, 10000),
                rate_login_user_per_min=num("ARGUS_RATE_LOGIN_USER_PER_MIN", d.rate_login_user_per_min, 1, 10000),
                rate_sensitive_per_min=num("ARGUS_RATE_SENSITIVE_PER_MIN", d.rate_sensitive_per_min, 1, 100000),
                rate_agent_per_min=num("ARGUS_RATE_AGENT_PER_MIN", d.rate_agent_per_min, 1, 100000),
                rate_global_ip_per_min=num("ARGUS_RATE_GLOBAL_IP_PER_MIN", d.rate_global_ip_per_min, 1, 1000000),
                max_json_bytes=num("ARGUS_API_MAX_JSON_BYTES", d.max_json_bytes, 1024, 16 * 1024 * 1024),
                job_queue_max=num("ARGUS_API_JOB_QUEUE_MAX", d.job_queue_max, 1, 10000),
                max_concurrent_logins=num("ARGUS_API_MAX_CONCURRENT_LOGINS", d.max_concurrent_logins, 1, 64),
                upload_tmp_dir=e.get("ARGUS_API_UPLOAD_TMP_DIR") or None,
                expose_openapi=e.get("ARGUS_API_OPENAPI", "1") != "0")
        s.validate(env)
        return s

    def validate(self, env: str) -> None:
        if bool(self.tls_cert_file) != bool(self.tls_key_file):
            raise ConfigError("ARGUS_API_TLS_CERT_FILE and ARGUS_API_TLS_KEY_FILE must be set together")
        if self.tls_key_file:
            try:
                st = os.stat(self.tls_key_file)
            except OSError as ex:
                raise ConfigError(f"cannot read TLS key file: {ex.strerror}") from ex
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
                raise ConfigError("the TLS key file must be a regular file with no group/other access (chmod 600)")
            if not os.path.isfile(self.tls_cert_file):
                raise ConfigError("TLS certificate file not found")
        if self.tls_terminated_upstream and not self.trusted_proxies:
            raise ConfigError("ARGUS_API_TLS_TERMINATED_UPSTREAM=1 requires ARGUS_TRUSTED_PROXIES (the proxy boundary)")
        if self.host not in LOOPBACK and not self.secure_transport:
            raise ConfigError("plain HTTP is only allowed on a loopback address; configure TLS "
                              "(ARGUS_API_TLS_*) or a trusted TLS-terminating proxy (ARGUS_API_TLS_TERMINATED_UPSTREAM=1)")
        if any(h == "*" for h in self.allowed_hosts) or any(o == "*" for o in self.cors_origins):
            raise ConfigError("wildcards are not allowed in ARGUS_ALLOWED_HOSTS or ARGUS_CORS_ORIGINS")
        for o in self.cors_origins:
            if not (o.startswith("https://") or o.startswith("http://")) or o.endswith("/"):
                raise ConfigError(f"CORS origin must look like https://host[:port] without a path: {o!r}")
        if env == "workstation":
            if self.host not in LOOPBACK or self.tls_terminated_upstream or self.trusted_proxies:
                raise ConfigError("ARGUS_ENV=workstation serves this machine only: bind the API to a loopback address, "
                                  "without proxies")
            if any(not (o.startswith("http://127.0.0.1:") or o.startswith("http://localhost:")) for o in self.cors_origins):
                raise ConfigError("workstation CORS origins must be loopback")
        if env == "production":
            if not self.secure_transport:
                raise ConfigError("production requires TLS: ARGUS_API_TLS_CERT_FILE/KEY_FILE, or "
                                  "ARGUS_API_TLS_TERMINATED_UPSTREAM=1 behind a trusted proxy")
            if not self.allowed_hosts:
                raise ConfigError("ARGUS_ALLOWED_HOSTS is required in production")
            if any(not o.startswith("https://") for o in self.cors_origins):
                raise ConfigError("production CORS origins must be https://")

    def upload_dir(self, data_dir) -> Path:
        return Path(self.upload_tmp_dir) if self.upload_tmp_dir else Path(data_dir) / "upload-tmp"
