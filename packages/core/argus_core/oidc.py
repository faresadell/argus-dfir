"""OpenID Connect single sign-on: the authorization code flow with PKCE (S256), as a confidential or public client.

  start   -> random state (stored as SHA-256), nonce and PKCE verifier are stored server-side for 10 minutes; returns the provider's
             authorization URL.
  finish  -> the state is consumed once. The code is exchanged at the token endpoint (with the verifier and, if configured, the client
             secret by HTTP Basic). The ID token is then verified:
               * signature against the provider's JWKS (RS256, PS256 or ES256 only; never `none` or HMAC);
               * `iss` equals the configured issuer exactly;
               * `aud` contains the client id (and `azp` equals it when there are several audiences);
               * `exp` and `iat` within 60 s of skew;
               * `nonce` matches;
               * optionally `amr` shows multi-factor authentication.
             Then (iss, sub) must be LINKED by an administrator to an existing local account. There is no automatic provisioning and no role
             mapping from claims: the provider proves identity, ARGUS decides authorisation.

Network: argus_core has no network stack (tests/security NoNetworkSurface). The HTTP transport is injected by the API service
(argus_api.oidc_http.fetch_json). Discovery, JWKS and token requests go only to the configured issuer's published endpoints, over HTTPS. Plain
HTTP is accepted only for a loopback issuer outside production (tests), with ARGUS_OIDC_ALLOW_HTTP_LOOPBACK=1. Every URL is checked here
before the transport is called.
The access token is not stored or used; only the ID token's claims are."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Mapping, Optional

from .errors import AuthenticationError, ConfigError, ValidationError

ALLOWED_ALGS = ("RS256", "PS256", "ES256")
MFA_AMR = frozenset({"mfa", "otp", "hwk", "fido", "swk", "sc"})
STATE_TTL_S = 600
SKEW_S = 60
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def state_hash(state: str) -> str:
    return hashlib.sha256(state.encode("ascii", "ignore")).hexdigest()


@dataclass(frozen=True)
class OidcSettings:
    issuer: str
    client_id: str
    redirect_uri: str
    client_secret: Optional[str] = field(default=None, repr=False)
    scopes: str = "openid email profile"
    name: str = "Single sign-on"
    require_mfa: bool = False
    allow_http_loopback: bool = False

    @classmethod
    def from_env(cls, e: Mapping[str, str], env: str, read_secret: Callable[[str, str], str]) -> Optional["OidcSettings"]:
        issuer = (e.get("ARGUS_OIDC_ISSUER") or "").strip().rstrip("/")
        if not issuer:
            return None
        client_id = (e.get("ARGUS_OIDC_CLIENT_ID") or "").strip()
        redirect = (e.get("ARGUS_OIDC_REDIRECT_URI") or "").strip()
        if not client_id or not redirect:
            raise ConfigError("ARGUS_OIDC_ISSUER requires ARGUS_OIDC_CLIENT_ID and ARGUS_OIDC_REDIRECT_URI")
        allow_http = e.get("ARGUS_OIDC_ALLOW_HTTP_LOOPBACK") == "1"
        if allow_http and env != "development":
            raise ConfigError(f"ARGUS_OIDC_ALLOW_HTTP_LOOPBACK is refused when ARGUS_ENV={env}")
        secret = None
        if e.get("ARGUS_OIDC_CLIENT_SECRET_FILE"):
            secret = read_secret(e["ARGUS_OIDC_CLIENT_SECRET_FILE"], "ARGUS_OIDC_CLIENT_SECRET_FILE").strip()
        scopes = e.get("ARGUS_OIDC_SCOPES") or "openid email profile"
        if "openid" not in scopes.split():
            raise ConfigError("ARGUS_OIDC_SCOPES must include 'openid'")
        s = cls(issuer, client_id, redirect, secret, scopes, (e.get("ARGUS_OIDC_NAME") or "Single sign-on")[:60],
                e.get("ARGUS_OIDC_REQUIRE_MFA") == "1", allow_http)
        s.check_url(issuer, "ARGUS_OIDC_ISSUER")
        if env != "development" and not redirect.startswith("https://"):
            raise ConfigError(f"ARGUS_OIDC_REDIRECT_URI must be https:// when ARGUS_ENV={env}")
        return s

    def check_url(self, url: str, what: str) -> None:
        u = urllib.parse.urlsplit(url)
        if u.scheme == "https" and u.hostname:
            return
        if u.scheme == "http" and self.allow_http_loopback and u.hostname in LOOPBACK:
            return
        raise ConfigError(f"{what} must be an https:// URL" + (" (or loopback http with ARGUS_OIDC_ALLOW_HTTP_LOOPBACK=1)"
                                                                if u.scheme == "http" else ""))


def _public_key(jwk: dict):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    kty = jwk.get("kty")
    if kty == "RSA":
        n = int.from_bytes(b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(b64url_decode(jwk["e"]), "big")
        if n.bit_length() < 2048:
            raise AuthenticationError("the provider's RSA key is shorter than 2048 bits")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC" and jwk.get("crv") == "P-256":
        x = int.from_bytes(b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(b64url_decode(jwk["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise AuthenticationError("unsupported key type in the provider's JWKS")


def verify_signature(alg: str, key, signing_input: bytes, sig: bytes) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        if alg == "RS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, signing_input, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey) and len(sig) == 64:
            key.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), signing_input,
                       ec.ECDSA(hashes.SHA256()))
        else:
            raise AuthenticationError("the ID token's algorithm does not match the provider's key")
    except InvalidSignature:
        raise AuthenticationError("the ID token signature is invalid") from None


class OidcClient:
    def __init__(self, settings: OidcSettings, http: Callable[..., dict], clock: Callable[[], float] = time.time) -> None:
        """`http(url, data=None, headers=None) -> dict` performs ONE request and returns the JSON object, raising AuthenticationError."""
        self.s, self._raw_http, self._clock = settings, http, clock
        self._lock = threading.Lock()
        self._meta: Optional[dict] = None
        self._jwks: dict = {}
        self._jwks_at = 0.0

    def _http(self, url: str, data: Optional[bytes] = None, headers: Optional[dict] = None) -> dict:
        try:
            self.s.check_url(url, "provider URL")
        except ConfigError as ex:
            raise AuthenticationError(str(ex)) from None
        return self._raw_http(url, data, headers)

    def __repr__(self) -> str:
        return f"OidcClient(issuer={self.s.issuer!r}, client_id={self.s.client_id!r})"

    def metadata(self) -> dict:
        with self._lock:
            if self._meta is None:
                m = self._http(self.s.issuer + "/.well-known/openid-configuration")
                if m.get("issuer", "").rstrip("/") != self.s.issuer:
                    raise AuthenticationError("the provider's discovery document names a different issuer")
                for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                    if not isinstance(m.get(k), str):
                        raise AuthenticationError(f"the provider's discovery document has no {k}")
                    try:
                        self.s.check_url(m[k], k)
                    except ConfigError as ex:
                        raise AuthenticationError(str(ex)) from None
                if "S256" not in (m.get("code_challenge_methods_supported") or ["S256"]):
                    raise AuthenticationError("the provider does not support PKCE S256")
                self._meta = m
            return self._meta

    def _key(self, kid: Optional[str], alg: str):
        for refresh in (False, True):
            with self._lock:
                stale = self._clock() - self._jwks_at > 600
                may_refresh = self._clock() - self._jwks_at > 30
            if refresh and not may_refresh:
                break
            if stale or refresh or not self._jwks:
                doc = self._http(self.metadata()["jwks_uri"])
                with self._lock:
                    self._jwks = {k.get("kid"): k for k in doc.get("keys", []) if isinstance(k, dict) and k.get("use", "sig") == "sig"}
                    self._jwks_at = self._clock()
            jwk = self._jwks.get(kid) if kid else (next(iter(self._jwks.values())) if len(self._jwks) == 1 else None)
            if jwk is not None and jwk.get("alg") in (None, alg):
                return _public_key(jwk)
        raise AuthenticationError("the ID token was signed with a key the provider does not publish")

    # ---- flow ------------------------------------------------------------------------------------------------------------------------
    def start(self, repo, now: datetime) -> str:
        m = self.metadata()
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        repo.oidc_request_create(state_sha256=state_hash(state), nonce=nonce, code_verifier=verifier, created_at=now.isoformat(),
                                 expires_at=(now + timedelta(seconds=STATE_TTL_S)).isoformat())
        q = {"response_type": "code", "client_id": self.s.client_id, "redirect_uri": self.s.redirect_uri, "scope": self.s.scopes,
             "state": state, "nonce": nonce, "code_challenge": b64url(hashlib.sha256(verifier.encode("ascii")).digest()),
             "code_challenge_method": "S256"}
        sep = "&" if "?" in m["authorization_endpoint"] else "?"
        return m["authorization_endpoint"] + sep + urllib.parse.urlencode(q)

    def finish(self, repo, code: str, state: str, now: datetime) -> dict:
        if not (isinstance(code, str) and 0 < len(code) <= 2048 and isinstance(state, str) and 0 < len(state) <= 256):
            raise AuthenticationError("invalid sign-in response")
        req = repo.oidc_request_consume(state_sha256=state_hash(state), at=now.isoformat())
        if req is None:
            raise AuthenticationError("unknown or already used sign-in state")
        if now >= datetime.fromisoformat(req["expires_at"]):
            raise AuthenticationError("the sign-in took too long; start again")
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.s.redirect_uri, "code_verifier": req["code_verifier"]}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self.s.client_secret:
            cred = urllib.parse.quote(self.s.client_id, safe="") + ":" + urllib.parse.quote(self.s.client_secret, safe="")
            headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode("ascii")
        else:
            form["client_id"] = self.s.client_id
        tok = self._http(self.metadata()["token_endpoint"], urllib.parse.urlencode(form).encode("ascii"), headers)
        idt = tok.get("id_token")
        if not isinstance(idt, str):
            raise AuthenticationError("the provider returned no ID token")
        return self.verify_id_token(idt, req["nonce"], now.timestamp())

    def verify_id_token(self, token: str, nonce: str, now_unix: float) -> dict:
        parts = token.split(".")
        if len(parts) != 3 or len(token) > 16384:
            raise AuthenticationError("malformed ID token")
        try:
            header, claims, sig = json.loads(b64url_decode(parts[0])), json.loads(b64url_decode(parts[1])), b64url_decode(parts[2])
        except (ValueError, TypeError):
            raise AuthenticationError("malformed ID token") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AuthenticationError("malformed ID token")
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS or header.get("crit"):
            raise AuthenticationError(f"ID token algorithm {alg!r} is not accepted")
        verify_signature(alg, self._key(header.get("kid"), alg), (parts[0] + "." + parts[1]).encode("ascii"), sig)
        if claims.get("iss") != self.s.issuer:
            raise AuthenticationError("the ID token was issued by a different provider")
        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if self.s.client_id not in auds or (len(auds) > 1 and claims.get("azp") != self.s.client_id):
            raise AuthenticationError("the ID token is not intended for this application")
        exp, iat = claims.get("exp"), claims.get("iat")
        if not isinstance(exp, (int, float)) or now_unix > exp + SKEW_S:
            raise AuthenticationError("the ID token has expired")
        if not isinstance(iat, (int, float)) or iat > now_unix + SKEW_S:
            raise AuthenticationError("the ID token is not yet valid")
        if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"], nonce):
            raise AuthenticationError("the ID token does not belong to this sign-in")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not 0 < len(sub) <= 255:
            raise AuthenticationError("the ID token has no valid subject")
        if self.s.require_mfa and not (MFA_AMR & set(claims.get("amr") or [])):
            raise AuthenticationError("the provider did not report multi-factor authentication for this sign-in")
        return {"iss": claims["iss"], "sub": sub, "email": claims.get("email") if isinstance(claims.get("email"), str) else None,
                "amr": [a for a in (claims.get("amr") or []) if isinstance(a, str)][:10]}


def read_secret_file(path: str, what: str) -> str:
    """Small secret file: no symlink, regular, owner-only (chmod 600)."""
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise ConfigError(f"cannot open {what}: {e.strerror}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > 4096:
            raise ConfigError(f"{what} must be a regular file (<= 4 KiB) with no group/other access (chmod 600)")
        return os.read(fd, 4096).decode("utf-8")
    finally:
        os.close(fd)


__all__ = ["OidcClient", "OidcSettings", "ValidationError", "read_secret_file", "state_hash"]
