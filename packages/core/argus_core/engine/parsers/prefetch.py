"""Windows Prefetch (.pf, 'SCCA') parser for UNCOMPRESSED v17 (XP/2003), v23 (Vista/7) and v26 (8/8.1). Reports executable name, path hash, run count, last run time(s), referenced file names
and volumes. Windows 10 files (v30) are usually MAM-compressed ('MAM\\x04'): they are rejected with a precise reason, not guessed. A prefetch file shows that the loader prepared an execution trace."""
from __future__ import annotations

from .winutil import filetime, u, utf16

MAX_NAMES = 2000


def kind_of(head: bytes) -> str:
    if head[:3] == b"MAM" and len(head) >= 4:
        return "mam"
    if len(head) >= 8 and head[4:8] == b"SCCA":
        return "scca"
    return ""


def parse(data: bytes) -> dict:
    k = kind_of(data[:8])
    if k == "mam":
        raise ValueError("Windows 10 compressed prefetch (MAM) is not supported by this parser")
    if k != "scca" or len(data) < 0x98:
        raise ValueError("not a Windows prefetch file (no SCCA header)")
    ver = u(data, 0, "<I")
    if ver not in (17, 23, 26):
        raise ValueError(f"unsupported prefetch version {ver}")
    out: dict = {"version": ver, "executable": utf16(data, 0x10, 60), "path_hash": f"{u(data, 0x4C, '<I'):08X}", "file_size": u(data, 0x0C, "<I"), "errors": []}
    n_off, n_size, v_off, v_cnt, v_size = (u(data, o, "<I") for o in (0x64, 0x68, 0x6C, 0x70, 0x74))
    if ver == 17:
        out["last_runs"], out["run_count"], vstride = [filetime(u(data, 0x78, "<Q"))], u(data, 0x90, "<I"), 40
    elif ver == 23:
        out["last_runs"], out["run_count"], vstride = [filetime(u(data, 0x80, "<Q"))], u(data, 0x98, "<I"), 104
    else:
        if len(data) < 0xD4:
            raise ValueError("truncated v26 header")
        out["last_runs"], out["run_count"], vstride = [filetime(u(data, 0x80 + 8 * i, "<Q")) for i in range(8)], u(data, 0xD0, "<I"), 104
    out["last_runs"] = [t for t in out["last_runs"] if t]
    try:
        if n_off + n_size > len(data):
            raise ValueError("file-name strings past end")
        names = [s for s in data[n_off:n_off + n_size].decode("utf-16-le", "replace").split("\x00") if s]
        out["files_referenced"] = names[:MAX_NAMES]
        out["files_truncated"] = len(names) > MAX_NAMES
        vols = []
        for i in range(min(v_cnt, 64)):
            b = v_off + i * vstride
            vols.append({"device": utf16(data, v_off + u(data, b, "<I"), u(data, b + 4, "<I") * 2), "created": filetime(u(data, b + 8, "<Q")), "serial": f"{u(data, b + 16, '<I'):08X}"})
        out["volumes"] = vols
    except ValueError as e:
        out["errors"].append(str(e)[:120])
        out.setdefault("files_referenced", [])
        out.setdefault("volumes", [])
    return out
