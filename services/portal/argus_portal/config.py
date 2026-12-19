"""Configuration from the environment. Secrets come from owner-only files (chmod 600), never from variables or the command line.

  ARGUS_PORTAL_DB                         SQLite database path (created 0600)
  ARGUS_PORTAL_BASE_URL                   public URL of the portal, e.g. https://portal.ravnir.org (used in email links and CSRF checks)
  ARGUS_PORTAL_SITE_URL                   public website, e.g. https://ravnir.org (links to terms, privacy, contact)
  ARGUS_PORTAL_TRIAL_KEY_FILE             TRIAL-ONLY signing key: encrypted PKCS#8 PEM (scripts/license_issue.py keygen)
  ARGUS_PORTAL_TRIAL_KEY_PASSPHRASE_FILE  its passphrase
  ARGUS_PORTAL_TRIAL_KEY_ID               must start with "trial-"; its public key goes into license_keys.txt of a release build
  ARGUS_PORTAL_MFA_KEY_FILE               64 hex characters: encrypts admins' authenticator secrets
  ARGUS_PORTAL_MAIL                       "resend", "smtp" or "outbox:<directory>"
  ARGUS_PORTAL_RESEND_KEY_FILE            Resend API key (re_...), owner-only file, used when ARGUS_PORTAL_MAIL=resend
  ARGUS_PORTAL_MAIL_FROM                  sender address, e.g. no-reply@ravnir.org
  ARGUS_PORTAL_SMTP_HOST / _PORT / _USER  SMTP server (port 587 STARTTLS, or 465 implicit TLS)
  ARGUS_PORTAL_SMTP_PASSWORD_FILE         SMTP password or API key
  ARGUS_PORTAL_RELEASE_MANIFEST           optional JSON {"files": [{"name", "platform", "url" (https), "sha256"}]}
  ARGUS_PORTAL_CHECKOUT                   optional JSON with the PUBLIC Paddle checkout settings (client-side token, price and discount ids;
                                          see checkout.py). Without it /portal/buy answers "not open yet".
  ARGUS_PORTAL_TRUSTED_PROXIES            reverse proxy address(es) whose X-Forwarded-For is trusted (default 127.0.0.1)
  ARGUS_PORTAL_INSECURE_COOKIES=1         ONLY for http://localhost development: cookies without Secure"""
from __future__ import annotations

import json
import os
import re
import stat
from urllib.parse import urlsplit

_SHA = re.compile(r"^[0-9a-f]{64}$")


class PortalConfigError(Exception):
    pass


def read_secret_file(path: str, what: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise PortalConfigError(f"{what} ({path}) cannot be opened: {type(e).__name__}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PortalConfigError(f"{what} must be a regular file")
        if st.st_mode & 0o077:
            raise PortalConfigError(f"{what} must not be readable by group or others (chmod 600)")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(65536)
    finally:
        os.close(fd)


def _req(env, name):
    v = env.get(name)
    if not v:
        raise PortalConfigError(f"{name} is required")
    return v


def load_manifest(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    files = []
    for x in doc.get("files", []):
        if not (isinstance(x, dict) and str(x.get("url", "")).startswith("https://") and _SHA.match(str(x.get("sha256", "")))
                and re.match(r"^[A-Za-z0-9._-]{1,120}$", str(x.get("name", "")))):
            raise PortalConfigError(f"release manifest entry {x!r} needs a safe name, an https url and a sha256")
        files.append({"name": x["name"], "platform": str(x.get("platform", "")), "url": x["url"], "sha256": x["sha256"]})
    return files


def build(env=os.environ):
    from argus_core.mfa import SecretBox
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    from .app import Portal
    from .checkout import CheckoutConfigError, load as load_checkout
    from .mail import OutboxMailer, ResendMailer, SmtpMailer
    from .store import Store
    from .trials import TrialIssuer

    base = _req(env, "ARGUS_PORTAL_BASE_URL").rstrip("/")
    insecure = env.get("ARGUS_PORTAL_INSECURE_COOKIES") == "1"
    u = urlsplit(base)
    if u.scheme != "https" and not (insecure and u.hostname in ("localhost", "127.0.0.1")):
        raise PortalConfigError("ARGUS_PORTAL_BASE_URL must be https (http only for localhost with ARGUS_PORTAL_INSECURE_COOKIES=1)")
    pem = read_secret_file(_req(env, "ARGUS_PORTAL_TRIAL_KEY_FILE"), "trial key file")
    if b"ENCRYPTED" not in pem:
        raise PortalConfigError("the trial key file must be an ENCRYPTED PKCS#8 key (scripts/license_issue.py keygen)")
    pw = read_secret_file(_req(env, "ARGUS_PORTAL_TRIAL_KEY_PASSPHRASE_FILE"), "trial key passphrase file").rstrip(b"\r\n")
    try:
        key = load_pem_private_key(pem, password=pw)
    except (ValueError, TypeError) as e:
        raise PortalConfigError("the trial key cannot be decrypted with the given passphrase") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise PortalConfigError("the trial key must be Ed25519")
    try:
        issuer = TrialIssuer(key, _req(env, "ARGUS_PORTAL_TRIAL_KEY_ID"))
    except ValueError as e:
        raise PortalConfigError(str(e)) from e
    mode = _req(env, "ARGUS_PORTAL_MAIL")
    if mode.startswith("outbox:"):
        mailer = OutboxMailer(mode.split(":", 1)[1])
    elif mode == "resend":
        try:
            mailer = ResendMailer(read_secret_file(_req(env, "ARGUS_PORTAL_RESEND_KEY_FILE"), "Resend key file").decode().strip())
        except ValueError as ex:
            raise PortalConfigError(str(ex)) from ex
    elif mode == "smtp":
        mailer = SmtpMailer(_req(env, "ARGUS_PORTAL_SMTP_HOST"), int(env.get("ARGUS_PORTAL_SMTP_PORT", "587")),
                            env.get("ARGUS_PORTAL_SMTP_USER", ""),
                            read_secret_file(_req(env, "ARGUS_PORTAL_SMTP_PASSWORD_FILE"), "SMTP password file").decode().strip(),
                            implicit_tls=env.get("ARGUS_PORTAL_SMTP_PORT") == "465")
    else:
        raise PortalConfigError('ARGUS_PORTAL_MAIL must be "resend", "smtp" or "outbox:<directory>"')
    box = SecretBox.from_file(env["ARGUS_PORTAL_MFA_KEY_FILE"]) if env.get("ARGUS_PORTAL_MFA_KEY_FILE") else None
    files = load_manifest(env["ARGUS_PORTAL_RELEASE_MANIFEST"]) if env.get("ARGUS_PORTAL_RELEASE_MANIFEST") else []
    try:
        checkout = load_checkout(env["ARGUS_PORTAL_CHECKOUT"]) if env.get("ARGUS_PORTAL_CHECKOUT") else None
    except CheckoutConfigError as ex:
        raise PortalConfigError(str(ex)) from ex
    return Portal(store=Store(_req(env, "ARGUS_PORTAL_DB")), mailer=mailer, issuer=issuer, mfa_box=box, base_url=base,
                  site_url=env.get("ARGUS_PORTAL_SITE_URL", ""), sender=_req(env, "ARGUS_PORTAL_MAIL_FROM"), secure_cookies=not insecure,
                  files=files, checkout=checkout)
