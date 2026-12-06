"""Windows registry hive (regf) reader: base block, key tree (nk, lf/lh/li/ri subkey lists), values (vk) incl. inline data. Read-only, bounded, no write path.
Big-data (db) values are read by `raw_value` for the values that need them (AppCompatCache); `values()` still reports them as skipped.
Not supported (reported, never guessed): transaction logs (.LOG1/.LOG2: a dirty hive may lack the newest changes), deleted/unallocated cell recovery."""
from __future__ import annotations

from typing import Iterator, Optional

from .winutil import filetime, u

HBIN0 = 0x1000
MAX_KEYS = 200_000
MAX_VALUE = 1 << 20
MAX_DEPTH = 64
TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}


class Hive:
    def __init__(self, data: bytes) -> None:
        if len(data) < HBIN0 or data[:4] != b"regf":
            raise ValueError("not a registry hive (no regf header)")
        self.d = data
        self.seq1, self.seq2 = u(data, 4, "<I"), u(data, 8, "<I")
        self.last_written = filetime(u(data, 0x0C, "<Q"))
        self.version = f"{u(data, 0x14, '<I')}.{u(data, 0x18, '<I')}"
        self.root_off = u(data, 0x24, "<I")
        self.hbin_size = u(data, 0x28, "<I")
        self.name = data[0x30:0x70].decode("utf-16-le", "replace").split("\x00", 1)[0]
        x = 0
        for i in range(127):
            x ^= u(data, i * 4, "<I")
        stored = u(data, 0x1FC, "<I")
        x = 0xFFFFFFFE if x == 0xFFFFFFFF else (1 if x == 0 else x)
        self.checksum_ok = x == stored
        self.dirty = self.seq1 != self.seq2           # sequence numbers differ: unflushed changes live in the .LOG files, which are NOT applied here
        self.keys_seen = 0

    def cell(self, off: int) -> bytes:
        pos = HBIN0 + off
        size = u(self.d, pos, "<i")
        n = -size if size < 0 else size
        if n < 8 or pos + n > len(self.d):
            raise ValueError("bad cell size")
        return self.d[pos + 4:pos + n]

    def key(self, off: int) -> dict:
        c = self.cell(off)
        if c[:2] != b"nk":
            raise ValueError("cell is not a key")
        flags = u(c, 2, "<H")
        nlen = u(c, 0x48, "<H")
        raw = c[0x4C:0x4C + nlen]
        if len(raw) != nlen:
            raise ValueError("key name past cell")
        name = raw.decode("ascii" if flags & 0x20 else "utf-16-le", "replace")
        return {"off": off, "name": name, "last_written": filetime(u(c, 4, "<Q")), "subkeys": u(c, 0x14, "<I"), "sub_off": u(c, 0x1C, "<I"), "values": u(c, 0x24, "<I"),
                "val_off": u(c, 0x28, "<I")}

    def _subkey_offsets(self, off: int, depth: int = 0) -> list:
        c = self.cell(off)
        sig, cnt = c[:2], u(c, 2, "<H")
        if sig in (b"lf", b"lh"):
            return [u(c, 4 + i * 8, "<I") for i in range(cnt)]
        if sig == b"li":
            return [u(c, 4 + i * 4, "<I") for i in range(cnt)]
        if sig == b"ri" and depth == 0:
            out: list = []
            for i in range(cnt):
                out += self._subkey_offsets(u(c, 4 + i * 4, "<I"), 1)
            return out
        raise ValueError("unknown subkey list")

    def children(self, k: dict) -> list:
        if not k["subkeys"] or k["sub_off"] in (0xFFFFFFFF, 0):
            return []
        if k["subkeys"] > 100_000:
            raise ValueError("implausible subkey count")
        return [self.key(o) for o in self._subkey_offsets(k["sub_off"])[:k["subkeys"]]]

    def root(self) -> dict:
        return self.key(self.root_off)

    def find(self, path: str, start: Optional[dict] = None) -> Optional[dict]:
        k: Optional[dict] = start or self.root()
        for part in [p for p in path.split("\\") if p]:
            assert k is not None
            k = next((c for c in self.children(k) if c["name"].lower() == part.lower()), None)
            if k is None:
                return None
        return k

    def values(self, k: dict) -> list:
        n = k["values"]
        if not n or k["val_off"] in (0xFFFFFFFF, 0):
            return []
        if n > 20_000:
            raise ValueError("implausible value count")
        lst = self.cell(k["val_off"])
        out = []
        for i in range(n):
            c = self.cell(u(lst, i * 4, "<I"))
            if c[:2] != b"vk":
                raise ValueError("cell is not a value")
            nlen, dsize, doff, typ, flags = u(c, 2, "<H"), u(c, 4, "<I"), u(c, 8, "<I"), u(c, 0xC, "<I"), u(c, 0x10, "<H")
            raw = c[0x14:0x14 + nlen]
            name = raw.decode("ascii" if flags & 1 else "utf-16-le", "replace") or "(default)"
            inline = bool(dsize & 0x80000000)
            size = dsize & 0x7FFFFFFF
            if size > MAX_VALUE:
                out.append({"name": name, "type": TYPES.get(typ, f"0x{typ:x}"), "size": size, "data": None, "skipped": "too large"})
                continue
            if inline:
                blob = u(c, 8, "<I").to_bytes(4, "little")[:size] if size <= 4 else b""
            elif size == 0:
                blob = b""
            else:
                cd = self.cell(doff)
                if cd[:2] == b"db":
                    out.append({"name": name, "type": TYPES.get(typ, f"0x{typ:x}"), "size": size, "data": None, "skipped": "big-data (db) value not supported"})
                    continue
                blob = cd[:size]
                if len(blob) < size:
                    raise ValueError("value data past cell")
            out.append({"name": name, "type": TYPES.get(typ, f"0x{typ:x}"), "size": size, "data": decode_value(typ, blob)})
        return out

    def raw_value(self, k: dict, name: str, limit: int = 8 << 20) -> Optional[bytes]:
        """The raw data of one value (case-insensitive name), including big-data (db) values, or None when the value does not exist.
        Bounded by `limit`; raises ValueError on a structure that does not fit the hive."""
        n = k["values"]
        if not n or k["val_off"] in (0xFFFFFFFF, 0):
            return None
        if n > 20_000:
            raise ValueError("implausible value count")
        lst = self.cell(k["val_off"])
        for i in range(n):
            c = self.cell(u(lst, i * 4, "<I"))
            if c[:2] != b"vk":
                raise ValueError("cell is not a value")
            nlen, dsize, doff, flags = u(c, 2, "<H"), u(c, 4, "<I"), u(c, 8, "<I"), u(c, 0x10, "<H")
            vname = c[0x14:0x14 + nlen].decode("ascii" if flags & 1 else "utf-16-le", "replace")
            if vname.lower() != name.lower():
                continue
            size = dsize & 0x7FFFFFFF
            if size > limit:
                raise ValueError("value larger than the read limit")
            if dsize & 0x80000000:
                return doff.to_bytes(4, "little")[:min(size, 4)]
            if size == 0:
                return b""
            cd = self.cell(doff)
            if cd[:2] == b"db" and size > 16344:
                segs, list_off = u(cd, 2, "<H"), u(cd, 4, "<I")
                if not 1 <= segs <= 1024:
                    raise ValueError("implausible big-data segment count")
                sl = self.cell(list_off)
                out = bytearray()
                for j in range(segs):
                    seg = self.cell(u(sl, j * 4, "<I"))
                    out += seg[:min(16344, size - len(out))]
                    if len(out) >= size:
                        break
                if len(out) < size:
                    raise ValueError("big-data value shorter than declared")
                return bytes(out)
            if len(cd) < size:
                raise ValueError("value data past cell")
            return cd[:size]
        return None

    def walk(self, k: dict, path: str = "", depth: int = 0) -> Iterator[tuple]:
        if depth > MAX_DEPTH:
            raise ValueError("key tree too deep")
        self.keys_seen += 1
        if self.keys_seen > MAX_KEYS:
            raise ValueError("too many keys")
        yield path + k["name"], k
        for c in self.children(k):
            yield from self.walk(c, path + k["name"] + "\\", depth + 1)


def decode_value(typ: int, blob: bytes):
    if typ in (1, 2, 6):
        return blob.decode("utf-16-le", "replace").rstrip("\x00")
    if typ == 7:
        return [s for s in blob.decode("utf-16-le", "replace").split("\x00") if s]
    if typ == 4 and len(blob) >= 4:
        return int.from_bytes(blob[:4], "little")
    if typ == 5 and len(blob) >= 4:
        return int.from_bytes(blob[:4], "big")
    if typ == 11 and len(blob) >= 8:
        return int.from_bytes(blob[:8], "little")
    return blob[:64].hex() + ("…" if len(blob) > 64 else "")


RUN_KEYS = ("Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce", "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")


def parse(data: bytes) -> dict:
    h = Hive(data)
    root = h.root()
    out: dict = {"hive_name": h.name, "version": h.version, "last_written": h.last_written, "checksum_ok": h.checksum_ok, "dirty": h.dirty, "root_key": root["name"],
                 "root_subkeys": [c["name"] for c in h.children(root)][:200], "amcache": None, "autoruns": [], "shimcache": None, "shellbags": None, "user_activity": None, "errors": []}
    try:
        for rel in RUN_KEYS:
            k = h.find(rel)
            if k is not None:
                for v in h.values(k):
                    out["autoruns"].append({"key": rel, "name": v["name"], "type": v["type"], "data": v["data"] if isinstance(v["data"], str) else None, "key_last_written": k["last_written"]})
        inv = h.find("Root\\InventoryApplicationFile") or h.find("InventoryApplicationFile")
        if inv is not None:
            files = []
            for c in h.children(inv)[:5000]:
                vals = {v["name"]: v["data"] for v in h.values(c)}
                files.append({"key": c["name"], "key_last_written": c["last_written"], "path": vals.get("LowerCaseLongPath"), "name": vals.get("Name"), "publisher": vals.get("Publisher"),
                              "version": vals.get("Version"), "sha1": (vals.get("FileId") or "")[4:] if isinstance(vals.get("FileId"), str) and str(vals.get("FileId")).startswith("0000") else None,
                              "size": vals.get("Size"), "link_date": vals.get("LinkDate"), "product": vals.get("ProductName")})
            out["amcache"] = {"entries": files}
    except ValueError as e:
        out["errors"].append(str(e)[:120])
    try:
        from . import shimcache
        out["shimcache"] = shimcache.from_hive(h)
    except ValueError as e:
        out["errors"].append(f"AppCompatCache: {str(e)[:120]}")
    try:
        from . import shellbags
        sb = shellbags.from_hive(h)
        if sb is not None:
            pick = sorted(range(len(sb["entries"])), key=lambda i: sb["entries"][i]["item"]["kind"] != "network")[:500]
            keep = [sb["entries"][i] for i in sorted(pick)]                  # network locations first into the 500, original order kept
            out["shellbags"] = {"root": sb["root"], "errors": sb["errors"], "truncated": sb["truncated"], "entries_total": len(sb["entries"]),
                                "entries": [{"path": e["path"], "kind": e["item"]["kind"], "key_path": e["key_path"], "key_last_written": e["key_last_written"],
                                             "parent_last_written": e["parent_last_written"], "modified": e["item"].get("modified"),
                                             "created": e["item"].get("created"), "accessed": e["item"].get("accessed"),
                                             "mft_entry": e["item"].get("mft_entry")} for e in keep]}
    except ValueError as e:
        out["errors"].append(f"ShellBags: {str(e)[:120]}")
    try:
        from . import useract
        ua = useract.from_hive(h)
        if ua is not None:
            out["user_activity"] = {**ua, "userassist": ua["userassist"][:1000], "bam": ua["bam"][:1000], "services": ua["services"][:1500],
                                    "totals": {k: len(ua[k]) for k in ("userassist", "run_mru", "typed_paths", "bam", "services")}}
    except ValueError as e:
        out["errors"].append(f"User activity: {str(e)[:120]}")
    out["autoruns"] = out["autoruns"][:500]
    return out
