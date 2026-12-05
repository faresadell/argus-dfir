"""Decide what an authentic billing event means, record it, and issue a licence when (and only when) it is unambiguous.

Rules (docs/BILLING.md):
- Only subscription events with status `active` issue a licence. A licence covers the paid period: not_after = the period end plus a
  configured grace (default 7 days), so a renewal that is a little late does not lock a customer out.
- The plan comes ONLY from the price map (provider price id -> plan, seats). An unmapped price, or more than one mapped price on one
  subscription, is recorded as `unmapped` / `ambiguous` and nothing is issued: the service never guesses an entitlement.
- canceled / paused / past_due / trialing and non-subscription events are recorded only. Licences are offline documents: nothing is
  revoked remotely; an unrenewed licence simply expires at its not_after.
- The same (subscription, period end, plan, seats, deployment) always yields the same licence id, so retried and duplicate deliveries
  issue at most one licence. A repeated event id is answered `duplicate` and changes nothing."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping

from argus_core import licensing

from .provider import BillingEvent
from .store import Ledger

_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _utc(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("timestamp without a time zone")
    return d.astimezone(timezone.utc)


def load_price_map(doc: Mapping) -> dict:
    """{"pri_...": {"plan": "team", "seats": 10, "seats_per_unit": 1, "max_cases": null, "deployment": "self_hosted"}}"""
    out = {}
    for pid, m in doc.items():
        if not isinstance(pid, str) or not _ID.match(pid) or not isinstance(m, dict):
            raise ValueError(f"price map: bad entry {pid!r}")
        unknown = set(m) - {"plan", "seats", "seats_per_unit", "max_cases", "deployment"}
        if unknown:
            raise ValueError(f"price map {pid}: unknown keys {sorted(unknown)}")
        if m.get("plan") not in licensing.PLANS or m["plan"] == "trial":
            raise ValueError(f"price map {pid}: plan must be one of {[p for p in licensing.PLANS if p != 'trial']}")
        if m.get("deployment", "self_hosted") not in licensing.DEPLOYMENTS:
            raise ValueError(f"price map {pid}: unknown deployment")
        for k in ("seats", "seats_per_unit", "max_cases"):
            if m.get(k) is not None and (not isinstance(m[k], int) or isinstance(m[k], bool) or m[k] < 1):
                raise ValueError(f"price map {pid}: {k} must be a positive integer")
        if m.get("seats") is not None and m.get("seats_per_unit") is not None:
            raise ValueError(f"price map {pid}: give seats or seats_per_unit, not both")
        out[pid] = dict(m)
    return out


@dataclass
class Issuer:
    private_key: object
    key_id: str

    def sign(self, payload: dict) -> dict:
        doc = licensing.sign(payload, self.private_key, self.key_id)
        licensing.verify(doc, {self.key_id: self.private_key.public_key()})      # never store a document that does not verify
        return doc

    def __repr__(self) -> str:
        return f"Issuer(key_id={self.key_id!r})"


class Billing:
    def __init__(self, ledger: Ledger, issuer: Issuer, price_map: Mapping, *, grace_days: int = 7,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if not 0 <= grace_days <= 60:
            raise ValueError("grace_days must be 0..60")
        self.ledger, self.issuer, self.price_map, self.grace, self.clock = ledger, issuer, dict(price_map), timedelta(days=grace_days), clock

    def handle(self, ev: BillingEvent, body: bytes) -> dict:
        with self.ledger.lock:
            prior = self.ledger.seen(ev.provider, ev.event_id)
            if prior:
                return {"outcome": "duplicate", "detail": f"already processed: {prior['outcome']}"}
            now = self.clock().replace(microsecond=0)
            outcome, detail, licence = self._decide(ev, now)
            self.ledger.record(provider=ev.provider, event_id=ev.event_id, event_type=ev.event_type, occurred_at=ev.occurred_at,
                               received_at=now.isoformat(), body_sha256=ev.raw_sha256, body=body,
                               subscription_id=ev.subscription.id if ev.subscription else None, outcome=outcome, detail=detail,
                               licence=licence)
            out = {"outcome": outcome, "detail": detail}
            if licence:
                out["license_id"] = licence["license_id"]
            return out

    def _decide(self, ev: BillingEvent, now: datetime):
        s = ev.subscription
        if s is None:
            return "recorded", f"{ev.event_type}: no licence action", None
        if s.status != "active":
            return "recorded", f"subscription {s.status}: no licence issued (existing licences expire at their not_after)", None
        mapped = [(pid, q) for pid, q in s.items if pid in self.price_map]
        unmapped = sorted(pid for pid, _ in s.items if pid not in self.price_map)
        if not mapped:
            return "unmapped", f"no price on this subscription is in the price map ({', '.join(unmapped) or 'no items'})", None
        if len(mapped) > 1:
            return "ambiguous", f"more than one mapped price ({', '.join(p for p, _ in mapped)}): issue manually", None
        if not s.period_ends_at:
            return "rejected", "active subscription without a current billing period", None
        try:
            ends = _utc(s.period_ends_at)
        except ValueError:
            return "rejected", "unreadable billing period end", None
        not_after = ends + self.grace
        if not_after <= now:
            return "stale", "the billing period (plus grace) has already ended", None
        pid, qty = mapped[0]
        m = self.price_map[pid]
        seats = m.get("seats") or (m["seats_per_unit"] * qty if m.get("seats_per_unit") else None)
        deployment = m.get("deployment", "self_hosted")
        customer = s.custom_data.get("argus_customer") if isinstance(s.custom_data, Mapping) else None
        if not (isinstance(customer, str) and 1 <= len(customer.strip()) <= 200):
            customer = s.customer_id or s.id
        customer = customer.strip()
        terms = json.dumps([m["plan"], seats, m.get("max_cases"), deployment], sort_keys=True)
        license_id = f"P-{s.id}-{ends:%Y%m%d}-{hashlib.sha256(terms.encode()).hexdigest()[:8]}"[:128]
        if self.ledger.licence_exists(license_id):
            return "recorded", f"licence {license_id} already issued for these terms", None
        payload = {"license_id": license_id, "customer": customer, "plan": m["plan"], "deployment": deployment,
                   "issued_at": now.isoformat(), "not_before": now.isoformat(), "not_after": not_after.replace(microsecond=0).isoformat()}
        if seats is not None:
            payload["seats"] = seats
        if m.get("max_cases") is not None:
            payload["max_cases"] = m["max_cases"]
        doc = self.issuer.sign(payload)
        return ("issued", f"{m['plan']} until {payload['not_after']}",
                {"license_id": license_id, "customer": customer, "plan": m["plan"], "not_after": payload["not_after"],
                 "document": json.dumps(doc, sort_keys=True)})
