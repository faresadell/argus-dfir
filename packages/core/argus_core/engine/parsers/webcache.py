"""Windows WebCache (%LOCALAPPDATA%\\Microsoft\\Windows\\WebCache\\WebCacheV01.dat): the WinINet cache database of Internet Explorer 10/11,
legacy Edge and applications that use WinINet, over the ESE reader in parsers/ese.py. PURE: opened database in, summary out; read-only and
bounded.

The Containers table names each Container_N table (History, MSHist*, Content, Cookies, iedownload, DOMStore, ...) and its directory, which
names the user profile. Read here: browsing history (URL, user, access count, accessed/modified FILETIMEs), downloads, cookie domains and
cache entry counts. URLs are stored with their query strings removed (they often carry tokens and search terms).

Download records (iedownload containers) keep their details in a binary ResponseHeaders value whose layout is not publicly documented. The
UTF-16 strings in it are extracted; a string is called the source URL, referring page or saved path only by its shape (a URL scheme or a
drive path) and its order, as observed in one real database: this is reported as an inference, never as a decoded field.

Times: the History and download containers' AccessedTime is a FILETIME in UTC. The daily and weekly MSHist containers are known to store
local time in some fields; their times are not placed on the timeline. The database may lag the browser: changes still in its transaction
logs (V01*.log) are not applied."""
from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit

from . import ese
from .linuxart import redact

MAX_HISTORY = 2000
MAX_ROWS = 300_000
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")
_VISITED = re.compile(r"^(?:Visited: |:\d{16}: )([^@]*)@(.*)$", re.S)
_DRIVE = re.compile(r"^[A-Za-z]:\\")


def is_webcache(db: ese.Database) -> bool:
    t = db.tables.get("Containers")
    return bool(t) and {"ContainerId", "Name", "Directory"} <= {c["name"] for c in t["columns"]} and any(n.startswith("Container_") for n in db.tables)


def _url(u: str) -> str:
    return redact(u, 600)


def host(u: str) -> Optional[str]:
    try:
        h = urlsplit(u).hostname
    except ValueError:
        return None
    return h.lower() if h else None


def download_strings(b) -> dict:
    """Strings of an iedownload ResponseHeaders value, with roles inferred from shape and order (see the module notes)."""
    if not isinstance(b, (bytes, bytearray)):
        return {"strings": [], "source_url": None, "referrer": None, "saved_to": None, "mime": None}
    ss = [m.group().decode("utf-16-le") for m in _UTF16.finditer(b)][:16]
    urls = [s for s in ss if re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I)]
    paths = [s for s in ss if _DRIVE.match(s)]
    mime = next((s for s in ss if re.fullmatch(r"[a-z]+/[a-z0-9.+-]+", s, re.I)), None)
    return {"strings": [_url(s) if s in urls else s[:400] for s in ss], "source_url": _url(urls[-1]) if urls else None,
            "referrer": _url(urls[0]) if len(urls) > 1 else None, "saved_to": paths[-1][:400] if paths else None, "mime": mime}


def summarize(db: ese.Database) -> dict:
    out = {"kind": "webcache", "database": {"format_version": f"0x{db.version:x}", "format_revision": f"0x{db.revision:x}", "page_size": db.page_size,
                                            "state": db.state_name},
           "containers": [], "history": [], "history_total": 0, "downloads": [], "cookie_domains": [], "errors": [], "truncated": False}
    budget = MAX_ROWS
    conts = []
    for r in db.rows("Containers", 10_000):
        conts.append({"id": r.get("ContainerId"), "name": (r.get("Name") or "")[:120], "directory": (r.get("Directory") or "")[:400]})
    profiles = sorted({m.group(1) for c in conts for m in [re.search(r"\\Users\\([^\\]+)\\", c["directory"], re.I)] if m})
    out["profiles"] = profiles[:20]
    history, cookies = [], set()
    for c in conts:
        tname = f"Container_{c['id']}"
        c["entries"] = 0
        if tname not in db.tables or budget <= 0:
            c["entries"] = None
            continue
        kind = ("history" if c["name"] == "History" else "history_period" if c["name"].startswith("MSHist") else "download" if c["name"] == "iedownload"
                else "cookies" if c["name"] == "Cookies" else "content" if c["name"] == "Content" else "other")
        c["kind"] = kind
        try:
            for r in db.rows(tname, budget):
                c["entries"] += 1
                if "_errors" in r:
                    out["errors"].extend(r["_errors"][:2])
                url = r.get("Url") or ""
                if kind in ("history", "history_period"):
                    m = _VISITED.match(url)
                    if not m:
                        continue
                    u = m.group(2)
                    history.append({"url": _url(u), "host": host(u), "user": m.group(1)[:64], "container": c["id"], "period": kind == "history_period",
                                    "access_count": r.get("AccessCount"), "accessed": ese.filetime(r.get("AccessedTime") or 0),
                                    "modified": ese.filetime(r.get("ModifiedTime") or 0)})
                elif kind == "download":
                    d = download_strings(r.get("ResponseHeaders"))
                    out["downloads"].append({**d, "container": c["id"], "entry": r.get("EntryId"), "accessed": ese.filetime(r.get("AccessedTime") or 0),
                                             "access_count": r.get("AccessCount")})
                elif kind == "cookies":
                    m = re.match(r"^Cookie:[^@]*@([^/]+)", url)
                    if m:
                        cookies.add(m.group(1).lower()[:200])
        except ValueError as e:
            out["errors"].append(f"{tname}: {e}"[:200])
        budget -= c["entries"] or 0
        if budget <= 0:
            out["truncated"] = True
        out["containers"].append(c)
    history.sort(key=lambda h: (h["accessed"] or "", h["url"]), reverse=True)
    out["history_total"] = len(history)
    out["history"] = history[:MAX_HISTORY]
    out["cookie_domains"] = sorted(cookies)[:500]
    out["downloads"] = out["downloads"][:500]
    del out["errors"][50:]
    return out
