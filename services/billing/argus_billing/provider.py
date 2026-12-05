"""Provider-neutral billing events. An adapter (paddle.py) verifies a webhook and normalises it into a BillingEvent; nothing else in
this package knows which provider sent it."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional, Protocol


class SignatureError(Exception):
    """The webhook is not authentic (bad or missing signature, or outside the timestamp tolerance). Answer 401, record nothing."""


class PayloadError(Exception):
    """Authentic but not understood. Answer 400; the provider will retry and an operator must look."""


@dataclass(frozen=True)
class Subscription:
    id: str
    status: str                       # active | trialing | past_due | paused | canceled
    customer_id: Optional[str]
    items: tuple                      # ((price_id, quantity), ...) of the active items, sorted
    period_ends_at: Optional[str]     # ISO 8601 end of the paid period
    custom_data: Mapping = field(default_factory=dict)


@dataclass(frozen=True)
class BillingEvent:
    provider: str
    event_id: str
    event_type: str                   # the provider's own name, e.g. subscription.activated
    occurred_at: str
    subscription: Optional[Subscription]
    raw_sha256: str                   # hash of the exact body received (the body itself is stored too, for audit)


class Provider(Protocol):
    name: str

    def parse(self, headers: Mapping[str, str], body: bytes, now: float) -> BillingEvent: ...
