"""Commercial licensing: signed offline licences, plans, a 7-day trial, seats and feature entitlements, all enforced on the SERVER.

Trust model
  * A licence is a JSON document `{"format": "argus-license/1", "key_id", "payload": {...}, "signature": base64}`. The signature is Ed25519
    over the canonical JSON of the payload (sorted keys, no whitespace, UTF-8).
  * The verifying PUBLIC keys come from configuration (`ARGUS_LICENSE_PUBLIC_KEYS`: a file of `key_id <base64 raw 32-byte key>` lines).
    The vendor's PRIVATE key never enters this repository, a deployment or CI: it lives with the vendor's licence-issuing service, the same
    rule as the release owner key. Tests use ephemeral keys.
  * No phone-home: verification is offline, which suits air-gapped labs. A trial is a vendor-signed licence of plan `trial` whose validity
    may not exceed 7 days (checked here, so a trial cannot be stretched by whoever signs it by mistake). There is no self-issued trial:
    a client-side trial counter would be trivially reset.

Enforcement (decided here, applied by `EvidenceService._authorize`, so the CLI and the API cannot diverge)
  * state `active`: the plan's entitlements apply.
  * state `expired`, `clock_rollback`, `unlicensed` (production without a valid licence), `invalid`: READ-ONLY. Evidence, custody, audit,
    findings and reports stay readable and verifiable. Nothing is ever deleted or hidden because of licensing.
  * state `development` (ARGUS_ENV=development with no licence): every feature is enabled and the state says plainly that this instance is
    unlicensed and not for production use. Production configuration (TLS, PostgreSQL, real authentication) refuses development mode.
  * Seats: enabled accounts holding a non-admin role count against `seats`. Creating or enabling one more is refused. Existing accounts are
    never disabled by licensing.
  * Clock rollback: if the clock is more than 24 h behind the newest audit-chain entry, the licence is treated as not verifiable (read-only)
    until the clock is fixed. This blunts "set the clock back to keep an expired licence".
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from .errors import ArgusError, ConfigError, ValidationError

FORMAT = "argus-license/1"
TRIAL_MAX = timedelta(days=7)
CLOCK_SKEW = timedelta(hours=24)

# Features are coarse product modules. Every permission that needs one is mapped in auth.PERMISSION_FEATURE.
FEATURES = ("dfir", "malware", "reporting", "incident_response", "threat_hunting", "endpoints", "cloud_logs", "multi_user",
            "sso", "api", "branding", "orgs")

PLANS: Mapping[str, Mapping[str, Any]] = {
    # seats: max enabled non-admin accounts (None = as licensed). max_cases: None = unlimited.
    "trial":        {"features": FEATURES, "seats": 3, "max_cases": 10},
    "individual":   {"features": ("dfir", "malware", "reporting", "incident_response", "threat_hunting"), "seats": 1, "max_cases": None},
    "professional": {"features": ("dfir", "malware", "reporting", "incident_response", "threat_hunting", "endpoints", "cloud_logs", "api",
                                  "branding"), "seats": 1, "max_cases": None},
    "team":         {"features": ("dfir", "malware", "reporting", "incident_response", "threat_hunting", "endpoints", "cloud_logs", "api",
                                  "branding", "multi_user"), "seats": 10, "max_cases": None},
    "enterprise":   {"features": FEATURES, "seats": None, "max_cases": None},
}
DEPLOYMENTS = ("self_hosted", "cloud", "workstation")
STATES = ("active", "expired", "clock_rollback", "unlicensed", "invalid", "development")
WRITABLE_STATES = ("active", "development")

_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LIC_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_DOC = 64 * 1024


class LicenseError(ArgusError):
    """The operation is not permitted by the current licence (read-only state, missing entitlement, seat or case limit)."""

    def __init__(self, message: str, code: str = "license") -> None:
        super().__init__(message)
        self.code = code


def canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ts(v: Any, what: str) -> datetime:
    if not isinstance(v, str):
        raise ValidationError(f"licence {what} must be an ISO-8601 UTC timestamp")
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"licence {what} is not a timestamp") from None
    if d.tzinfo is None:
        raise ValidationError(f"licence {what} must carry a time zone")
    return d.astimezone(timezone.utc)


def parse_now(now: str) -> datetime:
    return _ts(now, "clock")


def load_public_keys(path: Optional[str]) -> dict:
    """`key_id base64key` per line, `#` comments. Raises ConfigError on anything malformed: a bad trust file must not degrade silently."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not path:
        return {}
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"cannot read licence public keys {path}: {type(e).__name__}") from None
    keys = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or not _KEY_ID.match(parts[0]):
            raise ConfigError(f"{path}:{n}: expected '<key_id> <base64 Ed25519 public key>'")
        try:
            raw = base64.b64decode(parts[1], validate=True)
            keys[parts[0]] = Ed25519PublicKey.from_public_bytes(raw)
        except (binascii.Error, ValueError):
            raise ConfigError(f"{path}:{n}: not a base64 32-byte Ed25519 public key") from None
    return keys


@dataclass(frozen=True)
class License:
    license_id: str
    customer: str
    plan: str
    deployment: str
    seats: Optional[int]
    max_cases: Optional[int]
    features: tuple
    issued_at: datetime
    not_before: datetime
    not_after: datetime
    key_id: str
    raw: Mapping[str, Any] = field(repr=False, compare=False, default_factory=dict)

    def public(self) -> dict:
        return {"license_id": self.license_id, "customer": self.customer, "plan": self.plan, "deployment": self.deployment,
                "seats": self.seats, "max_cases": self.max_cases, "features": list(self.features),
                "issued_at": self.issued_at.isoformat(), "not_before": self.not_before.isoformat(), "not_after": self.not_after.isoformat(),
                "key_id": self.key_id}


def verify(document: Any, keys: Mapping[str, Any]) -> License:
    """Verify signature and structure. Raises ValidationError with a specific reason; never returns a partially trusted licence.
    Time validity is NOT decided here (see `evaluate`), so an expired licence can still be shown to the administrator."""
    from cryptography.exceptions import InvalidSignature
    if isinstance(document, (bytes, str)):
        if len(document) > MAX_DOC:
            raise ValidationError("licence document too large")
        try:
            document = json.loads(document)
        except ValueError:
            raise ValidationError("licence is not JSON") from None
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise ValidationError(f"not an {FORMAT} document")
    if set(document) != {"format", "key_id", "payload", "signature"}:
        raise ValidationError("licence document has unexpected or missing fields")
    kid, payload, sig = document["key_id"], document["payload"], document["signature"]
    if not isinstance(kid, str) or kid not in keys:
        raise ValidationError("licence is signed by a key this instance does not trust")
    if not isinstance(payload, dict) or not isinstance(sig, str):
        raise ValidationError("malformed licence")
    try:
        keys[kid].verify(base64.b64decode(sig, validate=True), canonical(payload))
    except (InvalidSignature, binascii.Error, ValueError):
        raise ValidationError("licence signature is invalid") from None
    # Only after the signature holds is the content interpreted.
    allowed = {"license_id", "customer", "plan", "deployment", "seats", "max_cases", "features", "issued_at", "not_before", "not_after"}
    if not set(payload) <= allowed or not {"license_id", "customer", "plan", "deployment", "issued_at", "not_before", "not_after"} <= set(payload):
        raise ValidationError("licence payload has unexpected or missing fields")
    plan = payload["plan"]
    if plan not in PLANS:
        raise ValidationError(f"unknown plan {plan!r}")
    if payload["deployment"] not in DEPLOYMENTS:
        raise ValidationError("unknown deployment type")
    if not isinstance(payload["license_id"], str) or not _LIC_ID.match(payload["license_id"]):
        raise ValidationError("bad license_id")
    if not isinstance(payload["customer"], str) or not 1 <= len(payload["customer"].strip()) <= 200:
        raise ValidationError("bad customer")
    defaults = PLANS[plan]
    feats = payload.get("features", list(defaults["features"]))
    if not isinstance(feats, list) or any(f not in FEATURES for f in feats):
        raise ValidationError("licence names an unknown feature")
    seats = payload.get("seats", defaults["seats"])
    max_cases = payload.get("max_cases", defaults["max_cases"])
    for name, v in (("seats", seats), ("max_cases", max_cases)):
        if v is not None and (not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 1_000_000):
            raise ValidationError(f"bad {name}")
    issued, nb, na = _ts(payload["issued_at"], "issued_at"), _ts(payload["not_before"], "not_before"), _ts(payload["not_after"], "not_after")
    if not nb < na:
        raise ValidationError("licence validity window is empty")
    if plan == "trial":
        if na - nb > TRIAL_MAX:
            raise ValidationError("a trial licence may not be valid for more than 7 days")
        if seats is None:
            raise ValidationError("a trial licence must be seat-limited")
    return License(payload["license_id"], payload["customer"].strip(), plan, payload["deployment"], seats, max_cases,
                   tuple(sorted(set(feats))), issued, nb, na, kid, payload)


def evaluate(lic: Optional[License], *, now: str, newest_audit_at: Optional[str], production: bool,
             error: Optional[str] = None) -> dict:
    """Licence state at `now`. Pure: the caller supplies the newest audit-chain timestamp for the rollback check."""
    t = parse_now(now)
    base = {"state": None, "writable": False, "features": [], "license": lic.public() if lic else None, "reason": "",
            "checked_at": t.isoformat()}
    if error:
        return {**base, "state": "invalid", "reason": error}
    if newest_audit_at:
        try:
            if t + CLOCK_SKEW < _ts(newest_audit_at, "audit time"):
                return {**base, "state": "clock_rollback",
                        "reason": "the system clock is more than 24 h behind the newest audit entry; fix the clock to re-enable writes"}
        except ValidationError:
            pass
    if lic is None:
        if production:
            return {**base, "state": "unlicensed", "reason": "no licence is installed; the instance is read-only until one is"}
        return {**base, "state": "development", "writable": True, "features": list(FEATURES),
                "reason": "development mode without a licence: all features enabled, not for production use"}
    if t < lic.not_before:
        return {**base, "state": "invalid", "reason": "licence is not valid yet"}
    if t >= lic.not_after:
        return {**base, "state": "expired", "reason": f"licence expired at {lic.not_after.isoformat()}; data stays readable, writes are disabled"}
    days_left = (lic.not_after - t).total_seconds() / 86400
    return {**base, "state": "active", "writable": True, "features": list(lic.features), "days_left": round(days_left, 2),
            "reason": "trial" if lic.plan == "trial" else ""}


# ---- vendor side (issuing). Used by scripts/license_issue.py with a private key the vendor supplies; never by the product. ----
def sign(payload: Mapping[str, Any], private_key, key_id: str) -> dict:
    if not _KEY_ID.match(key_id):
        raise ValidationError("bad key id")
    sig = private_key.sign(canonical(payload))
    return {"format": FORMAT, "key_id": key_id, "payload": dict(payload), "signature": base64.b64encode(sig).decode("ascii")}


def public_key_line(key_id: str, public_key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return f"{key_id} {base64.b64encode(raw).decode('ascii')}"


# ---- trust anchors and enforcement tables -------------------------------------------------------------------------------------------
EMBEDDED_KEYS = Path(__file__).with_name("license_keys.txt")


def trusted_keys(env_path: Optional[str]) -> dict:
    """The vendor keys shipped IN THE BUILD (`license_keys.txt`) are authoritative. When that file holds a key (a release build), an
    operator-supplied key file is REFUSED: otherwise anyone could trust a key of their own and sign themselves a licence. Builds without an
    embedded key (development, CI) accept `ARGUS_LICENSE_PUBLIC_KEYS` so tests can use ephemeral keys."""
    embedded = load_public_keys(str(EMBEDDED_KEYS)) if EMBEDDED_KEYS.exists() else {}
    if embedded:
        if env_path:
            raise ConfigError("this build embeds the vendor licence key; ARGUS_LICENSE_PUBLIC_KEYS is refused")
        return embedded
    return load_public_keys(env_path)


# Permissions that create or change case data. In a read-only licence state they are refused; everything else (reading, verifying integrity,
# administering accounts and case access, self-service, installing a licence) stays available so a lapsed licence never locks data away.
WRITE_PERMISSIONS = frozenset({
    "case.create", "case.update", "evidence.ingest", "evidence.open_for_analysis", "analysis.run", "finding.create", "finding.review",
    "report.generate", "graph.request", "engine.submit",
    "incident.write", "incident.approve", "hunt.write", "hunt.run", "endpoint.manage", "endpoint.collect", "endpoint.action",
})
# Permission (string value) or prefix -> feature it needs. Unlisted permissions need no feature.
PERMISSION_FEATURE = {
    "case.create": "dfir", "evidence.ingest": "dfir", "evidence.open_for_analysis": "dfir", "analysis.run": "dfir", "engine.submit": "dfir",
    "graph.request": "dfir", "finding.create": "dfir", "report.generate": "reporting",
    "incident.": "incident_response", "hunt.": "threat_hunting", "endpoint.": "endpoints",
}


def feature_for(permission_value: str) -> Optional[str]:
    if permission_value in PERMISSION_FEATURE:
        return PERMISSION_FEATURE[permission_value]
    for k, v in PERMISSION_FEATURE.items():
        if k.endswith(".") and permission_value.startswith(k):
            return v
    return None


def check(state: Mapping[str, Any], permission_value: str) -> None:
    """Raise LicenseError if `state` (from `evaluate`) does not allow `permission_value`."""
    if permission_value not in WRITE_PERMISSIONS:
        return
    if not state.get("writable"):
        raise LicenseError(f"read-only: licence state is {state.get('state')} ({state.get('reason')})", code=f"license_{state.get('state')}")
    feat = feature_for(permission_value)
    if feat and feat not in state.get("features", ()):
        plan = (state.get("license") or {}).get("plan", "?")
        raise LicenseError(f"the {plan} plan does not include {feat}", code="license_feature")
