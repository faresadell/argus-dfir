"""User and program activity recorded in registry hives. PURE over an opened hive (parsers/regf.Hive): read-only, bounded.

NTUSER.DAT
  UserAssist (Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count): programs and shortcuts started from the
  Explorer shell. Value names are ROT13-encoded; a leading known-folder GUID is shown as its folder name (%System32%, ...). Data: 72-byte
  records (Windows 7 and later: run count at 4, focus count at 8, focus time in ms at 12, last run FILETIME at 60) or 16-byte records
  (Windows XP: run count at 4, offset by 5, last run FILETIME at 8). Layouts per libyal winreg-kb "User Assist".
  RunMRU (...\\Explorer\\RunMRU): commands typed in the Run dialog, ordered by MRUList; the key's last-write time is when the most recent
  one was entered. TypedPaths (...\\Explorer\\TypedPaths): paths typed into the Explorer address bar.
SYSTEM
  BAM/DAM (ControlSetNNN\\Services\\bam|dam\\State\\UserSettings\\<SID>, or ...\\bam\\UserSettings\\<SID> before Windows 10 1809): the last
  execution FILETIME (first 8 bytes of each value) per program path and user SID, kept by the Background Activity Moderator; entries age out
  after about a week and are written on shutdown. Services (ControlSetNNN\\Services\\*): ImagePath, Start, Type, ObjectName.
The current control set is the one Select\\Current names (ControlSet001 if Select is missing)."""
from __future__ import annotations

import codecs
import re
import struct
from datetime import datetime, timedelta, timezone
from typing import Optional

MAX_ENTRIES = 5000
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
KNOWN_FOLDERS = {"1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "System32", "d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27": "SysWOW64",
                 "f38bf404-1d43-42f2-9305-67de0b28fc23": "Windows", "6d809377-6af0-444b-8957-a3773f02200e": "ProgramFiles",
                 "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "ProgramFilesX86", "0139d44e-6afe-49f2-8690-3dafcae6ffb8": "CommonPrograms",
                 "a77f5d77-2e2b-44c3-a6a2-aba601054a51": "Programs", "9e3995ab-1f9c-4f13-b827-48b24b6c7174": "UserPinned",
                 "374de290-123f-4565-9164-39c4925e467b": "Downloads", "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
                 "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents", "f1b32785-6fba-4fcf-9d55-7b8e7f157091": "LocalAppData",
                 "3eb685db-65f9-4cf6-a03a-e3ef65729f3d": "RoamingAppData", "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": "ProgramData"}
USER_FOLDERS = ("%Downloads%", "%Desktop%", "%Documents%", "%LocalAppData%", "%RoamingAppData%", "%ProgramData%")
UA_GUIDS = {"cebff5cd-ace2-4f4f-9178-9926f41749ea": "executable", "f4e57c4b-2036-45f0-a9ab-443bcfe33d9f": "shortcut",
            "75048700-ef1f-11d0-9888-006097deacf9": "executable (XP)", "5e6ab780-7743-11cf-a12b-00aa004ae837": "shortcut (XP)"}
_GUID = re.compile(r"^\{([0-9a-fA-F-]{36})\}")


def filetime(v: int) -> Optional[str]:
    if not 0 < v < 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        t = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)
    except OverflowError:
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _clean(s: str, n: int = 600) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)[:n]


def ua_name(raw: str) -> str:
    """ROT13-decoded UserAssist value name with a leading known-folder GUID shown as %Folder%."""
    s = codecs.decode(raw, "rot13")
    m = _GUID.match(s)
    if m and m.group(1).lower() in KNOWN_FOLDERS:
        s = f"%{KNOWN_FOLDERS[m.group(1).lower()]}%" + s[m.end():]
    return _clean(s)


def ua_record(b: bytes) -> Optional[dict]:
    if len(b) >= 68:
        count, focus, focus_ms = struct.unpack_from("<III", b, 4)
        return {"run_count": count, "focus_count": focus, "focus_ms": focus_ms, "last_run": filetime(struct.unpack_from("<Q", b, 60)[0])}
    if len(b) == 16:
        count, = struct.unpack_from("<I", b, 4)
        return {"run_count": max(count - 5, 0), "focus_count": None, "focus_ms": None, "last_run": filetime(struct.unpack_from("<Q", b, 8)[0])}
    return None


def userassist(h) -> list:
    ua = h.find(f"{EXPLORER}\\UserAssist")
    out: list = []
    if ua is None:
        return out
    for g in h.children(ua):
        cnt = h.find("Count", g)
        if cnt is None:
            continue
        kind = UA_GUIDS.get(g["name"].strip("{}").lower(), "other")
        for v in h.values(cnt):
            if v["type"] != "REG_BINARY" or len(out) >= MAX_ENTRIES:
                continue
            rec = ua_record(h.raw_value(cnt, v["name"], 4096) or b"")
            if rec is None:
                continue
            name = ua_name(v["name"])
            if name.upper().startswith("UEME_"):                       # session/control entries, not programs
                continue
            out.append({"name": name, "kind": kind, "guid": g["name"], **rec})
    return out


def mru(h, rel: str) -> list:
    k = h.find(rel)
    if k is None:
        return []
    vals = {v["name"]: v["data"] for v in h.values(k) if isinstance(v["data"], str)}
    order = list(vals.pop("MRUList", ""))
    names = order + sorted(n for n in vals if n not in order)
    return [{"value": n, "position": i, "command": _clean(vals[n].removesuffix("\\1")), "key_last_written": k["last_written"] if i == 0 else None}
            for i, n in enumerate(names) if n in vals]


def typed_paths(h) -> list:
    k = h.find(f"{EXPLORER}\\TypedPaths")
    if k is None:
        return []
    vals = [(v["name"], v["data"]) for v in h.values(k) if isinstance(v["data"], str)]
    vals.sort(key=lambda nv: int(re.sub(r"\D", "", nv[0]) or 0))
    return [{"value": n, "path": _clean(d), "key_last_written": k["last_written"] if i == 0 else None} for i, (n, d) in enumerate(vals)]


def control_set(h) -> Optional[dict]:
    sel = h.find("Select")
    cur = None
    if sel is not None:
        cur = next((v["data"] for v in h.values(sel) if v["name"].lower() == "current" and isinstance(v["data"], int)), None)
    return h.find(f"ControlSet{cur:03d}") if cur else h.find("ControlSet001")


def bam(h, cs) -> list:
    out: list = []
    for svc in ("bam", "dam"):
        for rel in ("State\\UserSettings", "UserSettings"):
            us = h.find(f"Services\\{svc}\\{rel}", cs)
            if us is None:
                continue
            for sid in h.children(us):
                for v in h.values(sid):
                    if v["type"] != "REG_BINARY" or v["name"].lower() in ("version", "sequencenumber") or len(out) >= MAX_ENTRIES:
                        continue
                    raw = h.raw_value(sid, v["name"], 4096) or b""
                    if len(raw) < 8:
                        continue
                    out.append({"source": svc, "sid": sid["name"], "path": _clean(v["name"]), "last_run": filetime(struct.unpack_from("<Q", raw, 0)[0])})
            break
    return out


def services(h, cs) -> list:
    root = h.find("Services", cs)
    if root is None:
        return []
    out = []
    for k in h.children(root)[:MAX_ENTRIES]:
        vals = {v["name"].lower(): v["data"] for v in h.values(k)}
        img = vals.get("imagepath")
        if not isinstance(img, str) or not img:
            continue
        out.append({"name": _clean(k["name"], 200), "image_path": _clean(img, 1024), "start": vals.get("start"), "type": vals.get("type"),
                    "account": vals.get("objectname") if isinstance(vals.get("objectname"), str) else None, "key_last_written": k["last_written"]})
    return out


def from_hive(h) -> Optional[dict]:
    """{userassist, run_mru, typed_paths, bam, services, control_set} for what the hive holds, or None when it holds none of them."""
    out = {"userassist": userassist(h), "run_mru": mru(h, f"{EXPLORER}\\RunMRU"), "typed_paths": typed_paths(h), "bam": [], "services": [], "control_set": None}
    cs = control_set(h)
    if cs is not None:
        out["control_set"] = cs["name"]
        out["bam"] = bam(h, cs)
        out["services"] = services(h, cs)
    return out if any(out[k] for k in ("userassist", "run_mru", "typed_paths", "bam", "services")) else None
