"""Second factor: TOTP (RFC 6238) and single-use recovery codes.

  * The TOTP secret is 160 random bits. It is shown ONCE at enrolment and stored only encrypted with AES-256-GCM. The key is a 32-byte key
    read from ARGUS_MFA_KEY_FILE (64 hex characters, chmod 600), never from the database or git. The subject id is the associated data,
    so a ciphertext copied to another user's row does not decrypt.
  * Codes are 6 digits with a 30 s step. One step either side is accepted for clock drift. A step is accepted at most once per user and never
    a step at or before the last accepted one (replay protection). The repository enforces this with a UNIQUE row per accepted step.
  * Recovery codes are 10 codes of 80 random bits each. They are shown ONCE at activation, and only their SHA-256 is stored. 80 bits makes
    an offline search of a leaked hash infeasible, so a slow hash is not needed. Each code is accepted once.
  * Without a configured key, enrolment is refused. A user who already has an active factor cannot sign in: it fails closed, never open.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
from typing import Optional
from urllib.parse import quote

from .errors import ConfigError, ValidationError

STEP_S = 30
DIGITS = 6
WINDOW = 1
RECOVERY_COUNT = 10
ISSUER = "ARGUS"


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key_bytes(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32: str, at_unix: float, digits: int = DIGITS) -> str:
    return hotp(_key_bytes(secret_b32), int(at_unix // STEP_S), digits)


def verify_totp(secret_b32: str, code: str, at_unix: float, last_counter: int = -1) -> Optional[int]:
    """Returns the accepted step counter, or None. Compares in constant time per candidate step."""
    if not isinstance(code, str):
        return None
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    key, now = _key_bytes(secret_b32), int(at_unix // STEP_S)
    hit = None
    for c in range(now - WINDOW, now + WINDOW + 1):
        if hmac.compare_digest(hotp(key, c), code) and c > last_counter and hit is None:
            hit = c
    return hit


def otpauth_uri(secret_b32: str, account: str) -> str:
    label = quote(f"{ISSUER}:{account}", safe="")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_S}"


# ---- recovery codes ----------------------------------------------------------------------------------------------------------------------
def _norm_recovery(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def recovery_hash(code: str) -> str:
    return hashlib.sha256(("argus-recovery-v1:" + _norm_recovery(code)).encode("ascii", "ignore")).hexdigest()


def new_recovery_codes(n: int = RECOVERY_COUNT) -> list:
    out = []
    for _ in range(n):
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii")   # 16 chars, 80 bits
        out.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)).lower())
    return out


def looks_like_recovery(code: str) -> bool:
    return isinstance(code, str) and len(_norm_recovery(code)) == 16


# ---- secret encryption -----------------------------------------------------------------------------------------------------------------
class SecretBox:
    """AES-256-GCM with the subject id as associated data. `repr` never shows the key."""
    PREFIX = "v1:"

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ConfigError("the MFA key must be exactly 32 bytes (64 hex characters)")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return "SecretBox(<key hidden>)"

    @classmethod
    def from_file(cls, path: str) -> "SecretBox":
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            raise ConfigError(f"cannot open ARGUS_MFA_KEY_FILE: {e.strerror}") from e
        try:
            import stat
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > 256:
                raise ConfigError("ARGUS_MFA_KEY_FILE must be a small regular file with no group/other access (chmod 600)")
            raw = os.read(fd, 256).decode("ascii", "replace").strip()
        finally:
            os.close(fd)
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            raise ConfigError("ARGUS_MFA_KEY_FILE must contain 64 hex characters") from None
        return cls(key)

    def seal(self, subject_id: str, secret_b32: str) -> str:
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, secret_b32.encode("ascii"), subject_id.encode("utf-8"))
        return self.PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def open(self, subject_id: str, sealed: str) -> str:
        if not isinstance(sealed, str) or not sealed.startswith(self.PREFIX):
            raise ValidationError("unsupported MFA secret format")
        blob = base64.b64decode(sealed[len(self.PREFIX):])
        try:
            return self._aead.decrypt(blob[:12], blob[12:], subject_id.encode("utf-8")).decode("ascii")
        except Exception:  # noqa: BLE001 - InvalidTag: wrong key, wrong subject or tampered row
            raise ValidationError("the MFA secret cannot be decrypted with the configured key") from None
