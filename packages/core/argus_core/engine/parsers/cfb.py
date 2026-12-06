"""Compound File Binary format (MS-CFB: "OLE2" structured storage) reader. PURE: bytes in, objects out; bounded, read-only, no recursion.

Used by legacy Office documents (.doc/.xls/.ppt), Jump Lists (.automaticDestinations-ms), MSI packages and others. Reads the header,
the FAT (through the header DIFAT and DIFAT sectors), the directory, the mini FAT and the mini stream. Every chain walk is bounded by the
number of sectors and stops on a cycle; every structure that does not fit raises ValueError, never IndexError or struct.error.
Nothing in a stream is interpreted here."""
from __future__ import annotations

import struct

MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
ENDOFCHAIN, FREESECT, FATSECT, DIFSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF
MAX_DIR_ENTRIES = 65_536
MAX_STREAM = 64 * 1024 * 1024
TYPES = {1: "storage", 2: "stream", 5: "root"}


def detect(head: bytes) -> bool:
    return len(head) >= 512 and head[:8] == MAGIC and head[28:30] == b"\xfe\xff"


class CFB:
    def __init__(self, data: bytes):
        if not detect(data):
            raise ValueError("not a compound file (signature or byte order)")
        (_minor, major, _bo, sshift, mshift) = struct.unpack_from("<HHHHH", data, 24)
        if (major, sshift) not in ((3, 9), (4, 12)) or mshift != 6:
            raise ValueError(f"unsupported compound file version {major} / sector shift {sshift} / mini shift {mshift}")
        self.data, self.ss, self.mss = data, 1 << sshift, 64
        (_ndir, nfat, self.first_dir, _tx, self.cutoff, self.first_minifat, nminifat, first_difat, ndifat) = struct.unpack_from("<IIIIIIIII", data, 40)
        if self.cutoff != 4096:
            raise ValueError("unexpected mini stream cutoff")
        self.nsect = max(0, (len(data) - self.ss) // self.ss)
        # FAT sector list: 109 entries in the header, then DIFAT sectors (each: ss/4 - 1 entries and a next pointer)
        fat_secs = [x for x in struct.unpack_from("<109I", data, 76) if x < FATSECT]
        d, seen = first_difat, set()
        while d < FATSECT and len(seen) <= ndifat and d not in seen:
            seen.add(d)
            ent = struct.unpack_from(f"<{self.ss // 4}I", self._sector(d))
            fat_secs += [x for x in ent[:-1] if x < FATSECT]
            d = ent[-1]
        if len(fat_secs) < min(nfat, 1):
            raise ValueError("compound file has no FAT")
        fat_secs = fat_secs[:nfat] if nfat else fat_secs
        self.fat = []
        for s in fat_secs:
            self.fat.extend(struct.unpack_from(f"<{self.ss // 4}I", self._sector(s)))
        self.entries = self._directory()
        root = self.entries[0]
        if root["type"] != "root":
            raise ValueError("first directory entry is not the root storage")
        self.ministream = self._chain_bytes(root["start"], root["size"], self.fat, self.ss, self._sector) if root["size"] else b""
        self.minifat = []
        if nminifat and self.first_minifat < FATSECT:
            raw = self._chain_bytes(self.first_minifat, None, self.fat, self.ss, self._sector)
            self.minifat = list(struct.unpack_from(f"<{len(raw) // 4}I", raw))

    def _sector(self, n: int) -> bytes:
        off = (n + 1) * self.ss
        if n >= self.nsect + 1 or off + self.ss > len(self.data) + self.ss:       # a short last sector is read as far as the data goes
            raise ValueError(f"sector {n} outside the file")
        b = self.data[off:off + self.ss]
        if not b:
            raise ValueError(f"sector {n} outside the file")
        return b.ljust(self.ss, b"\0")

    def _mini(self, n: int) -> bytes:
        off = n * self.mss
        if off + self.mss > len(self.ministream) + self.mss or off >= len(self.ministream):
            raise ValueError(f"mini sector {n} outside the mini stream")
        return self.ministream[off:off + self.mss].ljust(self.mss, b"\0")

    @staticmethod
    def _chain_bytes(start: int, size, table: list, unit: int, read) -> bytes:
        out, s, seen = [], start, set()
        limit = (size + unit - 1) // unit if size is not None else len(table)
        while s < FATSECT and len(out) < limit:
            if s in seen or s >= len(table):
                raise ValueError("broken or cyclic sector chain")
            seen.add(s)
            out.append(read(s))
            s = table[s]
        b = b"".join(out)
        if size is not None:
            if len(b) < size:
                raise ValueError("sector chain shorter than the stream size")
            b = b[:size]
        return b

    def _directory(self) -> list:
        raw = self._chain_bytes(self.first_dir, None, self.fat, self.ss, self._sector)
        out = []
        for i in range(min(len(raw) // 128, MAX_DIR_ENTRIES)):
            e = raw[i * 128:(i + 1) * 128]
            nlen, typ = struct.unpack_from("<HB", e, 64)
            left, right, child = struct.unpack_from("<III", e, 68)
            ctime, mtime = struct.unpack_from("<QQ", e, 100)
            start, size = struct.unpack_from("<IQ", e, 116)
            if self.ss == 512:
                size &= 0xFFFFFFFF                                          # version 3: high 32 bits may be garbage
            name = e[:max(0, min(nlen, 64) - 2)].decode("utf-16-le", "replace") if typ else ""
            out.append({"id": i, "name": name, "type": TYPES.get(typ, "unused"), "left": left, "right": right, "child": child,
                        "clsid": e[80:96].hex(), "ctime": ctime, "mtime": mtime, "start": start, "size": size})
        if not out:
            raise ValueError("empty directory")
        return out

    def children(self, sid: int) -> list:
        """Entries directly under a storage (an iterative walk of its red-black sibling tree), in directory order."""
        out, stack, seen = [], [self.entries[sid]["child"]], set()
        while stack:
            n = stack.pop()
            if n == NOSTREAM or n in seen or n >= len(self.entries):
                continue
            seen.add(n)
            e = self.entries[n]
            out.append(e)
            stack += [e["left"], e["right"]]
        return sorted(out, key=lambda e: e["id"])

    def walk(self) -> list:
        """(path, entry) for every storage and stream reachable from the root; paths use '/'."""
        out, stack, seen = [], [(0, "")], {0}
        while stack:
            sid, path = stack.pop()
            for e in self.children(sid):
                if e["id"] in seen:
                    continue
                seen.add(e["id"])
                p = f"{path}/{e['name']}" if path else e["name"]
                out.append((p, e))
                if e["type"] == "storage":
                    stack.append((e["id"], p))
        return sorted(out, key=lambda pe: pe[0])

    def read(self, entry: dict) -> bytes:
        if entry["type"] != "stream":
            raise ValueError("not a stream")
        if entry["size"] > MAX_STREAM:
            raise ValueError("stream larger than the 64 MiB limit")
        if entry["size"] < self.cutoff:
            return self._chain_bytes(entry["start"], entry["size"], self.minifat, self.mss, self._mini)
        return self._chain_bytes(entry["start"], entry["size"], self.fat, self.ss, self._sector)

    def find(self, path: str):
        for p, e in self.walk():
            if p.lower() == path.lower():
                return e
        return None
