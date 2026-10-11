"""Password verifiers: Argon2id from the `cryptography` package (OpenSSL-backed, maintained). No hand-written hash.

What is ours: the stored-string format and the parameter handling around the library primitive. Format (PHC-like):
    argon2id$v=1$m=<KiB>,t=<iterations>,p=<lanes>$<salt b64>$<hash b64>
Verification re-derives with the parameters in the stored string (bounded, so a tampered record cannot demand
unbounded memory/time) and compares with the library's constant-time `verify`. `needs_rehash` lets parameters be
raised later. REQUIREMENT: cryptography with Argon2id support (tested only with 50.0.1; Argon2id appeared in
cryptography 44.0 as far as we know - requirements/auth.txt pins it, unverified for other versions).

Not provided: breached-password lists, pepper/HSM, MFA. See docs/spec/AUTHENTICATION.md.
"""
from __future__ import annotations

import base64
import os
import re
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .errors import ValidationError

PREFIX = "argon2id$v=1$"
SALT_BYTES = 16
HASH_BYTES = 32
# Ceilings applied when READING a stored hash (DoS guard) and floors enforced on NEW hashes in production.
MAX_MEMORY_KIB, MAX_ITERATIONS, MAX_LANES = 1024 * 1024, 10, 16
_FORMAT = re.compile(r"^argon2id\$v=1\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$")


@dataclass(frozen=True)
class Argon2Params:
    memory_kib: int = 64 * 1024   # 64 MiB (OWASP's minimum guidance is 19 MiB with t=2; this is deliberately higher)
    iterations: int = 3
    lanes: int = 4

    def validate(self, *, production: bool) -> "Argon2Params":
        if not (8 * self.lanes <= self.memory_kib <= MAX_MEMORY_KIB and 1 <= self.iterations <= MAX_ITERATIONS
                and 1 <= self.lanes <= MAX_LANES):
            raise ValidationError("argon2 parameters out of range")
        if production and (self.memory_kib < 19 * 1024 or self.iterations < 2):
            raise ValidationError("argon2 parameters below the production floor (m>=19 MiB, t>=2)")
        return self


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


class Argon2idHasher:
    def __init__(self, params: Argon2Params = Argon2Params(), *, production: bool = True) -> None:
        self.params = params.validate(production=production)
        self._dummy = None

    def _derive(self, password: str, salt: bytes, p: Argon2Params) -> bytes:
        return Argon2id(salt=salt, length=HASH_BYTES, iterations=p.iterations, lanes=p.lanes,
                        memory_cost=p.memory_kib).derive(password.encode("utf-8"))

    def hash(self, password: str) -> str:
        salt = os.urandom(SALT_BYTES)
        p = self.params
        return f"{PREFIX}m={p.memory_kib},t={p.iterations},p={p.lanes}${_b64(salt)}${_b64(self._derive(password, salt, p))}"

    def _parse(self, stored: str):
        m = _FORMAT.match(stored or "")
        if not m:
            return None
        p = Argon2Params(int(m[1]), int(m[2]), int(m[3]))
        try:
            p.validate(production=False)
            return p, base64.b64decode(m[4], validate=True), base64.b64decode(m[5], validate=True)
        except (ValidationError, ValueError):
            return None

    def verify(self, password: str, stored: str) -> bool:
        parsed = self._parse(stored)
        if parsed is None:
            self.verify_dummy(password)  # equalise timing for malformed records too
            return False
        p, salt, expected = parsed
        try:
            Argon2id(salt=salt, length=len(expected), iterations=p.iterations, lanes=p.lanes,
                     memory_cost=p.memory_kib).verify(password.encode("utf-8"), expected)
            return True
        except InvalidKey:
            return False

    def verify_dummy(self, password: str) -> None:
        """Spend the same work as a real verification (used for unknown users) to avoid a timing oracle."""
        if self._dummy is None:
            self._dummy = self.hash("argus-dummy-password-never-valid")
        parsed = self._parse(self._dummy)
        p, salt, expected = parsed  # type: ignore[misc]
        try:
            self._derive(password, salt, p)
        except Exception:  # noqa: BLE001 - only the time matters
            pass

    def needs_rehash(self, stored: str) -> bool:
        parsed = self._parse(stored)
        return parsed is None or parsed[0] != self.params


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 12
    max_length: int = 256   # bounds hashing cost

    def normalize(self, password) -> str:
        if not isinstance(password, str):
            raise ValidationError("password must be a string")
        return unicodedata.normalize("NFKC", password)

    def check(self, password: str, username: str = "") -> str:
        pw = self.normalize(password)
        if not (self.min_length <= len(pw) <= self.max_length):
            raise ValidationError(f"password must be {self.min_length}-{self.max_length} characters")
        if "\x00" in pw:
            raise ValidationError("password contains a NUL character")
        if len(set(pw)) < 5:
            raise ValidationError("password is too repetitive")
        if username and (pw.lower() == username.lower() or username.lower() in pw.lower() and len(username) >= 5):
            raise ValidationError("password must not contain the username")
        return pw
