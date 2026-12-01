"""Chromium / Firefox history databases, read from BYTES with the stdlib sqlite3 (in-memory `deserialize`, `query_only`): no file is opened or written, no
journal is replayed, nothing is executed. Only history/visit/download tables are read; cookie, login, autofill and session tables are NEVER touched.
URLs are reduced to scheme://host/path (query string and fragment dropped, because they routinely carry tokens); the fact that a query existed is kept."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

MAX_VISITS = 500
MAX_DOWNLOADS = 100
WEBKIT_EPOCH_S = 11644473600
MIN_TS, MAX_TS = 631152000.0, 4102444800.0            # 1990-01-01 .. 2100-01-01: anything else is reported invalid, not converted


def _utc(sec: float) -> Optional[str]:
    if not MIN_TS <= sec <= MAX_TS:
        return None
    return datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ").replace(".000000Z", "Z")


def _chromium_time(v) -> Optional[str]:
    return _utc(v / 1e6 - WEBKIT_EPOCH_S) if isinstance(v, int) else None


def _prtime(v) -> Optional[str]:
    return _utc(v / 1e6) if isinstance(v, int) else None


def clean_url(u) -> dict:
    s = str(u or "")
    try:
        p = urlsplit(s)
        base = f"{p.scheme}://{p.hostname or ''}{p.path}" if p.scheme and p.hostname else s.split("?")[0].split("#")[0]
        return {"url": base[:300], "host": (p.hostname or "")[:253], "had_query": bool(p.query), "had_fragment": bool(p.fragment)}
    except ValueError:
        return {"url": "[unparseable]", "host": "", "had_query": False, "had_fragment": False}


def parse(data: bytes) -> dict:
    if data[:16] != b"SQLite format 3\x00":
        raise ValueError("not a SQLite database")
    con = sqlite3.connect(":memory:")
    try:
        con.deserialize(data)
        con.execute("PRAGMA query_only=ON")
        try:
            tables = sorted(r[0] for r in con.execute("select name from sqlite_master where type='table'"))
        except sqlite3.DatabaseError as e:
            raise ValueError(f"unreadable SQLite database: {e}")
        out: dict = {"flavor": "unknown", "tables": tables[:60], "visits": [], "downloads": [], "counts": {}, "invalid_timestamps": 0, "visits_truncated": False}
        T = set(tables)
        try:
            if {"urls", "visits"} <= T:
                out["flavor"] = "chromium"
                out["counts"] = {"urls": con.execute("select count(*) from urls").fetchone()[0], "visits": con.execute("select count(*) from visits").fetchone()[0]}
                rows = con.execute("select u.url, u.title, v.visit_time from visits v join urls u on u.id=v.url order by v.visit_time desc limit ?", (MAX_VISITS + 1,)).fetchall()
                conv = _chromium_time
                if "downloads" in T:
                    cols = {r[1] for r in con.execute("pragma table_info(downloads)")}
                    want = [c for c in ("target_path", "tab_url", "start_time", "total_bytes", "danger_type") if c in cols]
                    if "target_path" in want and "start_time" in want:
                        out["counts"]["downloads"] = con.execute("select count(*) from downloads").fetchone()[0]
                        for r in con.execute(f"select {','.join(want)} from downloads order by start_time desc limit ?", (MAX_DOWNLOADS,)):
                            d = dict(zip(want, r))
                            t = conv(d.get("start_time"))
                            out["invalid_timestamps"] += t is None
                            out["downloads"].append({"target_path": str(d["target_path"])[:300], "source": clean_url(d.get("tab_url")), "when_utc": t, "bytes": d.get("total_bytes"),
                                                     "danger_type": d.get("danger_type")})
            elif {"moz_places", "moz_historyvisits"} <= T:
                out["flavor"] = "firefox"
                out["counts"] = {"urls": con.execute("select count(*) from moz_places").fetchone()[0], "visits": con.execute("select count(*) from moz_historyvisits").fetchone()[0]}
                rows = con.execute("select p.url, p.title, v.visit_date from moz_historyvisits v join moz_places p on p.id=v.place_id order by v.visit_date desc limit ?", (MAX_VISITS + 1,)).fetchall()
                conv = _prtime
            else:
                return out
        except sqlite3.DatabaseError as e:
            raise ValueError(f"damaged or unexpected history schema: {e}")
        out["visits_truncated"] = len(rows) > MAX_VISITS
        for url, title, t in rows[:MAX_VISITS]:
            when = conv(t)
            out["invalid_timestamps"] += when is None
            out["visits"].append({**clean_url(url), "title": (str(title) if title else "")[:200], "when_utc": when})
        return out
    finally:
        con.close()
