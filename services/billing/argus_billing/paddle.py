"""Paddle Billing webhooks.

Signature (checked against Paddle's official Python SDK, paddle-python-sdk 1.20.0, Notifications/PaddleSignature.py):
  header  Paddle-Signature: ts=<unix seconds>;h1=<hex>[;h1=<hex>...]   (several h1 values while a secret is being rotated)
  signed  HMAC-SHA256, key = the notification destination's secret key (UTF-8), message = "<ts>:<raw body>", hex digest
The SDK's default timestamp tolerance is 5 seconds; it is configurable here because the check must allow for clock skew.
Several secrets may be configured, also for rotation. Comparison is constant-time. Signatures are never logged."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Mapping, Sequence

from .provider import BillingEvent, PayloadError, SignatureError, Subscription

HEADER = "paddle-signature"
SUBSCRIPTION_EVENTS = {"subscription.created", "subscription.activated", "subscription.updated", "subscription.canceled",
                       "subscription.paused", "subscription.resumed", "subscription.past_due", "subscription.trialing"}


def parse_header(value: str) -> tuple[int, list[str]]:
    ts, sigs = None, []
    for part in value.split(";"):
        key, sep, val = part.strip().partition("=")
        if not sep:
            raise SignatureError("malformed Paddle-Signature header")
        if key == "ts":
            if ts is not None or not val.isdigit():
                raise SignatureError("malformed Paddle-Signature timestamp")
            ts = int(val)
        elif key == "h1":
            sigs.append(val)
        else:
            raise SignatureError("unrecognised Paddle-Signature key")
    if ts is None or not sigs:
        raise SignatureError("Paddle-Signature lacks ts or h1")
    return ts, sigs


def sign(secret: str, ts: int, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), str(ts).encode() + b":" + body, hashlib.sha256).hexdigest()


def verify(headers: Mapping[str, str], body: bytes, secrets: Sequence[str], now: float, tolerance_s: int) -> None:
    value = next((v for k, v in headers.items() if k.lower() == HEADER), None)
    if not value:
        raise SignatureError("missing Paddle-Signature header")
    ts, sigs = parse_header(value)
    if abs(now - ts) > tolerance_s:
        raise SignatureError("Paddle-Signature timestamp outside the tolerance (replay or clock skew)")
    expected = [sign(s, ts, body) for s in secrets]
    if not any(hmac.compare_digest(e, s) for e in expected for s in sigs):
        raise SignatureError("Paddle-Signature does not match")


class PaddleProvider:
    name = "paddle"

    def __init__(self, secrets: Sequence[str], tolerance_s: int = 300) -> None:
        if not secrets or any(not s for s in secrets):
            raise ValueError("at least one Paddle notification secret is required")
        if not 1 <= tolerance_s <= 900:
            raise ValueError("tolerance must be 1..900 seconds")
        self._secrets, self.tolerance_s = list(secrets), tolerance_s

    def __repr__(self) -> str:
        return f"PaddleProvider(secrets={len(self._secrets)}, tolerance_s={self.tolerance_s})"

    def parse(self, headers: Mapping[str, str], body: bytes, now: float) -> BillingEvent:
        verify(headers, body, self._secrets, now, self.tolerance_s)          # authenticity BEFORE parsing
        try:
            ev = json.loads(body)
            event_id, event_type, occurred_at, data = ev["event_id"], ev["event_type"], ev["occurred_at"], ev["data"]
        except (ValueError, KeyError, TypeError) as e:
            raise PayloadError(f"not a Paddle event envelope ({type(e).__name__})") from e
        if not all(isinstance(x, str) and x for x in (event_id, event_type, occurred_at)) or not isinstance(data, dict):
            raise PayloadError("Paddle event envelope has wrong field types")
        sub = None
        if event_type in SUBSCRIPTION_EVENTS:
            try:
                period = data.get("current_billing_period") or {}
                sub = Subscription(id=data["id"], status=data["status"], customer_id=data.get("customer_id"),
                                   items=tuple(sorted((i["price"]["id"], int(i.get("quantity", 1))) for i in data.get("items", [])
                                                     if i.get("status", "active") == "active")),
                                   period_ends_at=period.get("ends_at"), custom_data=data.get("custom_data") or {})
            except (KeyError, TypeError, ValueError) as e:
                raise PayloadError(f"subscription event without the expected fields ({type(e).__name__})") from e
        return BillingEvent("paddle", event_id, event_type, occurred_at, sub, hashlib.sha256(body).hexdigest())
