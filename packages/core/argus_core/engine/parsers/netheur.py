"""Deterministic network heuristics over an already-parsed capture (pure functions, no I/O): periodic connections ("beaconing") and DNS names that look like data carriers.
Both are HEURISTICS: periodic polling is normal for many legitimate clients and long DNS labels occur in CDNs and security products; findings state that."""
from __future__ import annotations

import statistics

MIN_BEACONS = 6
MAX_CV = 0.10
MIN_PERIOD_S = 1.0


def beacons(flows: list) -> list:
    """TCP flows grouped by (src, dst, dport); >= 6 flows whose start times are regularly spaced (coefficient of variation <= 0.10, mean >= 1 s)."""
    g: dict = {}
    for f in flows:
        if f.get("proto") == "tcp" and isinstance(f.get("first_ts"), (int, float)):
            g.setdefault((f["src"], f["dst"], f["dport"]), []).append(float(f["first_ts"]))
    out = []
    for (src, dst, dport), ts in sorted(g.items()):
        ts.sort()
        if len(ts) < MIN_BEACONS:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.fmean(gaps)
        if mean < MIN_PERIOD_S:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv <= MAX_CV:
            out.append({"src": src, "dst": dst, "dport": dport, "connections": len(ts), "period_s": round(mean, 2), "cv": round(cv, 3), "first_ts": ts[0], "last_ts": ts[-1]})
    return out


def dns_carriers(qnames: list) -> list:
    """Parent domains (last two labels) with >= 10 distinct queries whose first label is >= 20 chars, or any single name with a label >= 50 chars / total >= 100 chars."""
    by: dict = {}
    single = []
    for q in qnames:
        ls = q.lower().rstrip(".").split(".")
        if len(ls) < 3:
            continue
        parent = ".".join(ls[-2:])
        if len(ls[0]) >= 20:
            by.setdefault(parent, set()).add(q.lower())
        if max(len(x) for x in ls) >= 50 or len(q) >= 100:
            single.append(q.lower())
    out = [{"parent": p, "distinct_queries": len(s), "sample": sorted(s)[:3], "kind": "many_long_subdomains"} for p, s in sorted(by.items()) if len(s) >= 10]
    if single:
        out.append({"parent": None, "distinct_queries": len(set(single)), "sample": sorted(set(single))[:3], "kind": "very_long_name"})
    return out
