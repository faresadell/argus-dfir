"""Windows System Resource Usage Monitor (SRUM, %SystemRoot%\\System32\\sru\\SRUDB.dat) over the ESE reader in parsers/ese.py. PURE: bytes in,
summary out; read-only and bounded.

SRUM writes hourly aggregates per application and user: bytes sent and received per network interface, CPU cycles and disk bytes in the
foreground and background, network connection durations. Applications and users are numbers resolved through SruDbIdMapTable (IdType 0:
application path, 1: service name, 2: application or package name, 3: user SID). Table identities and column names follow the extension
GUIDs SRUM registers (as documented by libyal and the SRUM research by Yogesh Khatri); a table this reader does not recognise is listed by
its GUID and row count, never interpreted.

What SRUM shows: that the application was active (and, for the network table, moved bytes) in the hour the record was written. It does not
show which host was contacted, which file was read or which user typed. TimeStamp is when SRUM wrote the record, as SRUM stores it (an
OLE date read as UTC, which is how Windows writes it; minute resolution); records still in memory when the system stopped were never
written. A database that was not cleanly shut down may lack its latest changes: the transaction logs (SRUtmp.log, SRUxxxxx.log) are not
applied."""
from __future__ import annotations

import struct
from typing import Optional

from . import ese

NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APP_RESOURCE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
CONNECTIVITY = "{DD6636C4-8929-4683-974E-22C046A43763}"
TABLES = {NETWORK: "network data usage", APP_RESOURCE: "application resource usage", CONNECTIVITY: "network connectivity",
          "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": "push notifications", "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "energy usage",
          "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT": "energy usage (long term)", "{5C8CF1C7-7257-4F13-B223-970EF5939312}": "application timeline",
          "SruDbIdMapTable": "application and user id map"}
MAX_ROWS = 500_000
MAX_APPS = 500
_SYSTEM = ("MSys",)


def sid(b: bytes) -> Optional[str]:
    """Binary SID to S-1-... text, or None when it does not fit its own sub-authority count."""
    if len(b) < 8 or b[0] != 1 or len(b) < 8 + 4 * b[1]:
        return None
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack_from("<" + "I" * b[1], b, 8)
    return "S-1-" + "-".join(str(x) for x in (auth, *subs))


def _name(t: int, blob) -> Optional[str]:
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return None
    if t == 3:
        return sid(blob)
    s = blob.decode("utf-16-le", "replace").rstrip("\0")
    return "".join(c if c.isprintable() else "?" for c in s)[:1024] or None


def is_srum(db: ese.Database) -> bool:
    return "SruDbIdMapTable" in db.tables and (NETWORK in db.tables or APP_RESOURCE in db.tables)


def _agg(rows, idmap, fields, errors) -> tuple:
    apps: dict = {}
    n = 0
    for r in rows:
        n += 1
        if "_errors" in r:
            errors.extend(r["_errors"][:2])
        app = idmap.get(r.get("AppId"), {"name": None})["name"] or f"(app id {r.get('AppId')})"
        user = idmap.get(r.get("UserId"), {"name": None})["name"] or f"(user id {r.get('UserId')})"
        a = apps.setdefault((app, user), {"app": app, "user": user, "records": 0, "first": None, "last": None, **{k: 0 for k in fields.values()}})
        a["records"] += 1
        ts = r.get("TimeStamp")
        if ts:
            a["first"] = ts if a["first"] is None or ts < a["first"] else a["first"]
            a["last"] = ts if a["last"] is None or ts > a["last"] else a["last"]
        for col, k in fields.items():
            v = r.get(col)
            if isinstance(v, int):
                a[k] += v
    return list(apps.values()), n


def parse(data: bytes) -> dict:
    return summarize(ese.Database(data))


def summarize(db: ese.Database) -> dict:
    """SRUM summary of an opened database; any other ESE database comes back as kind 'unrecognised' with its tables listed."""
    out = {"kind": "srum" if is_srum(db) else "unrecognised", "database": {"format_version": f"0x{db.version:x}", "format_revision": f"0x{db.revision:x}",
                                                                          "page_size": db.page_size, "state": db.state_name},
           "tables": [], "errors": [], "truncated": False}
    budget = MAX_ROWS
    for name, t in db.tables.items():
        if name.startswith(_SYSTEM):
            continue
        out["tables"].append({"name": name, "label": TABLES.get(name), "columns": [c["name"] for c in t["columns"]][:64]})
    if out["kind"] != "srum":
        return out
    idmap: dict = {}
    for r in db.rows("SruDbIdMapTable", budget):
        t = r.get("IdType")
        idmap[r.get("IdIndex")] = {"type": t, "name": _name(t, r.get("IdBlob"))}
    budget -= len(idmap)
    out["id_map"] = {"entries": len(idmap), "users": sorted({v["name"] for v in idmap.values() if v["type"] == 3 and v["name"]})[:200]}
    errors = out["errors"]
    sections = ((NETWORK, "network_usage", {"BytesSent": "bytes_sent", "BytesRecvd": "bytes_received"}, "bytes_sent"),
                (APP_RESOURCE, "app_usage", {"ForegroundBytesRead": "fg_bytes_read", "ForegroundBytesWritten": "fg_bytes_written",
                                             "BackgroundBytesRead": "bg_bytes_read", "BackgroundBytesWritten": "bg_bytes_written",
                                             "ForegroundCycleTime": "fg_cycles", "BackgroundCycleTime": "bg_cycles", "FaceTime": "face_time"}, "fg_cycles"))
    for guid, key, fields, order in sections:
        if guid not in db.tables:
            continue
        try:
            apps, n = _agg(db.rows(guid, max(budget, 0)), idmap, fields, errors)
        except ValueError as e:
            errors.append(f"{TABLES[guid]}: {e}"[:200])
            continue
        budget -= n
        apps.sort(key=lambda a: (-a[order], a["app"]))
        out[key] = {"records": n, "apps_total": len(apps), "apps": apps[:MAX_APPS],
                    "first": min((a["first"] for a in apps if a["first"]), default=None), "last": max((a["last"] for a in apps if a["last"]), default=None)}
        if budget <= 0:
            out["truncated"] = True
    for t in out["tables"]:
        if t["name"] in db.tables and t["name"] not in (NETWORK, APP_RESOURCE) and budget > 0:
            try:
                t["rows"] = sum(1 for _ in db.leaf_entries(db.tables[t["name"]]["root"]))
            except ValueError as e:
                errors.append(f"{t['name']}: {e}"[:200])
    del out["errors"][50:]
    return out
