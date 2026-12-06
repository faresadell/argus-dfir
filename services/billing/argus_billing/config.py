"""Configuration from the environment. Secrets are read from owner-only files, never from variables or the command line.

  ARGUS_BILLING_DB                     path of the SQLite ledger (created 0600)
  ARGUS_BILLING_PADDLE_SECRETS_FILE    Paddle notification secret key(s), one per line (two during rotation); mode 0600
  ARGUS_BILLING_VENDOR_KEY_FILE        the vendor licence-signing key: ENCRYPTED PKCS#8 PEM (scripts/license_issue.py keygen)
  ARGUS_BILLING_VENDOR_KEY_PASSPHRASE_FILE   its passphrase; mode 0600
  ARGUS_BILLING_VENDOR_KEY_ID          the key id published in license_keys.txt
  ARGUS_BILLING_PRICE_MAP              JSON file: provider price id -> plan (see billing.load_price_map)
  ARGUS_BILLING_GRACE_DAYS             default 7
  ARGUS_BILLING_SIGNATURE_TOLERANCE_S  default 300 (Paddle's SDK uses 5; allow for clock skew, keep it small)"""
from __future__ import annotations

import json
import os
import stat


class BillingConfigError(Exception):
    pass


def read_secret_file(path: str, what: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise BillingConfigError(f"{what} ({path}) cannot be opened: {type(e).__name__}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BillingConfigError(f"{what} must be a regular file")
        if st.st_mode & 0o077:
            raise BillingConfigError(f"{what} must not be readable by group or others (chmod 600)")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(65536)
    finally:
        os.close(fd)


def _req(env, name):
    v = env.get(name)
    if not v:
        raise BillingConfigError(f"{name} is required")
    return v


def build(env=os.environ):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    from .billing import Billing, Issuer, load_price_map
    from .paddle import PaddleProvider
    from .store import Ledger

    secrets = [s.strip() for s in read_secret_file(_req(env, "ARGUS_BILLING_PADDLE_SECRETS_FILE"), "Paddle secrets file").decode().splitlines()]
    secrets = [s for s in secrets if s and not s.startswith("#")]
    pem = read_secret_file(_req(env, "ARGUS_BILLING_VENDOR_KEY_FILE"), "vendor key file")
    if b"ENCRYPTED" not in pem:
        raise BillingConfigError("the vendor key file must be an ENCRYPTED PKCS#8 key (create it with scripts/license_issue.py keygen)")
    passphrase = read_secret_file(_req(env, "ARGUS_BILLING_VENDOR_KEY_PASSPHRASE_FILE"), "vendor key passphrase file").rstrip(b"\r\n")
    try:
        key = load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError) as e:
        raise BillingConfigError("the vendor key cannot be decrypted with the given passphrase") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise BillingConfigError("the vendor key must be Ed25519")
    with open(_req(env, "ARGUS_BILLING_PRICE_MAP"), encoding="utf-8") as f:
        price_map = load_price_map(json.load(f))
    if not price_map:
        raise BillingConfigError("the price map is empty")
    provider = PaddleProvider(secrets, tolerance_s=int(env.get("ARGUS_BILLING_SIGNATURE_TOLERANCE_S", "300")))
    billing = Billing(Ledger(_req(env, "ARGUS_BILLING_DB")), Issuer(key, _req(env, "ARGUS_BILLING_VENDOR_KEY_ID")), price_map,
                      grace_days=int(env.get("ARGUS_BILLING_GRACE_DAYS", "7")))
    return provider, billing
