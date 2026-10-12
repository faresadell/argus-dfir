"""In-memory sliding-window rate limiter (per process). Bounded memory: at most `max_keys` tracked keys.
LIMITATION: counters are per process and reset on restart; behind several workers each has its own budget.
Put a shared limiter (reverse proxy / gateway) in front for multi-process deployments."""
from __future__ import annotations

import collections
import ipaddress
import threading
import time
from typing import Callable, Optional


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic, max_keys: int = 20000) -> None:
        self._clock, self._max = clock, max_keys
        self._hits: "collections.OrderedDict[tuple, collections.deque]" = collections.OrderedDict()
        self._lock = threading.Lock()

    def check(self, bucket: str, key: str, limit: int, window: float = 60.0) -> Optional[int]:
        """Counts one attempt. Returns None if allowed, else the whole seconds to wait (Retry-After)."""
        now = self._clock()
        k = (bucket, key)
        with self._lock:
            q = self._hits.get(k)
            if q is None:
                if len(self._hits) >= self._max:
                    self._evict(now, window)
                q = self._hits[k] = collections.deque()
            while q and now - q[0] >= window:
                q.popleft()
            if len(q) >= limit:
                return max(1, int(window - (now - q[0])) + 1)
            q.append(now)
            self._hits.move_to_end(k)
            return None

    def _evict(self, now: float, window: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= window]:
            del self._hits[k]
        while len(self._hits) >= self._max:
            self._hits.popitem(last=False)


def client_ip(peer: Optional[str], forwarded_for: Optional[str], trusted: list) -> str:
    """The peer address, unless the peer is a trusted proxy: then the right-most X-Forwarded-For hop that is not itself
    a trusted proxy (a client cannot forge hops to its right). Unparseable values fall back to the peer."""
    def parse(s):
        try:
            return ipaddress.ip_address(s.strip())
        except ValueError:
            return None
    p = parse(peer or "")
    if p is None:
        return "unknown"
    if not trusted or not any(p in n for n in trusted) or not forwarded_for:
        return str(p)
    for hop in reversed([h for h in forwarded_for.split(",")]):
        a = parse(hop)
        if a is None:
            return str(p)
        if not any(a in n for n in trusted):
            return str(a)
    return str(p)
