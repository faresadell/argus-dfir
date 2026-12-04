"""Windows EVTX (ElfFile) reader: file/chunk headers with CRC32 checks, record framing, and a bounded binary-XML decoder (templates, substitutions, name/definition back-references)
that yields normalised events (provider, EventID, level, channel, computer, TimeCreated, record id, EventData fields). Read-only; no message-DLL rendering (event message text is NOT
produced: only the raw fields). Records in damaged chunks are skipped and counted, never repaired."""
from __future__ import annotations

import struct
import uuid
import zlib
from typing import Any, Optional

from .winutil import filetime, u

CHUNK = 0x10000
MAX_RECORDS = 50_000
MAX_NODES = 4000
MAX_DEPTH = 24
MAX_VALUE_CHARS = 32768        # a Windows command line is at most 32,767 chars; a record is < 64 KiB, so real values are never cut


class _Dec:
    def __init__(self, chunk: bytes) -> None:
        self.c = chunk
        self.nodes = 0

    def name_at(self, off: int) -> tuple:
        """-> (name, size_of_struct)"""
        n = u(self.c, off + 6, "<H")
        if n > 256:
            raise ValueError("element name too long")
        b = self.c[off + 8:off + 8 + n * 2]
        if len(b) != n * 2:
            raise ValueError("name past chunk")
        return b.decode("utf-16-le", "replace"), 8 + n * 2 + 2

    def read_name(self, pos: int) -> tuple:
        """name offset field at `pos`: -> (name, position after the field and any inline struct)"""
        off = u(self.c, pos, "<I")
        nm, size = self.name_at(off)
        return nm, (pos + 4 + size if off == pos + 4 else pos + 4)

    def value(self, typ: int, raw: bytes, depth: int, off: Optional[int] = None) -> Any:
        arr = bool(typ & 0x80)
        t = typ & 0x7F
        if t == 0:
            return ""
        if t == 1 or arr and t == 1:
            s = raw.decode("utf-16-le", "replace").rstrip("\x00")
            return s.replace("\x00", "|")[:MAX_VALUE_CHARS] if arr else s[:MAX_VALUE_CHARS]
        if t == 2:
            return raw.decode("cp1252", "replace").rstrip("\x00")[:MAX_VALUE_CHARS]
        sizes = {3: ("<b", 1), 4: ("<B", 1), 5: ("<h", 2), 6: ("<H", 2), 7: ("<i", 4), 8: ("<I", 4), 9: ("<q", 8), 10: ("<Q", 8)}
        if t in sizes and len(raw) >= sizes[t][1] and not arr:
            return struct.unpack_from(sizes[t][0], raw)[0]
        if t == 13 and len(raw) >= 4:
            return bool(struct.unpack_from("<I", raw)[0])
        if t == 14:
            return raw.hex()[:MAX_VALUE_CHARS]
        if t == 15 and len(raw) >= 16:
            return "{" + str(uuid.UUID(bytes_le=raw[:16])).upper() + "}"   # rendered as Windows does: {XXXXXXXX-...}
        if t == 16 and len(raw) in (4, 8):
            return int.from_bytes(raw, "little")
        if t == 17 and len(raw) >= 8:
            ft = struct.unpack_from("<Q", raw)[0]
            return filetime(ft) or ("1601-01-01T00:00:00Z" if ft == 0 else f"0x{ft:016x}")   # zero = the FILETIME epoch; out-of-window shown raw, never guessed
        if t == 18 and len(raw) >= 16:
            y, mo, _dw, d, h, mi, s, ms = struct.unpack_from("<8H", raw)
            return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}Z"
        if t == 19 and len(raw) >= 8:
            rev, cnt = raw[0], raw[1]
            if len(raw) < 8 + 4 * cnt:
                raise ValueError("SID past value")
            auth = int.from_bytes(raw[2:8], "big")
            return f"S-{rev}-{auth}" + "".join(f"-{struct.unpack_from('<I', raw, 8 + 4 * i)[0]}" for i in range(cnt))
        if t in (20, 21):
            return "0x" + int.from_bytes(raw, "little").to_bytes(len(raw), "big").hex().lstrip("0").rjust(1, "0")
        if t == 0x21:
            # Embedded BinXml: its name/template offsets are CHUNK-relative, so it is decoded in place inside the chunk when its offset is known.
            if off is not None and self.c[off:off + len(raw)] == raw:
                return {"binxml": self.fragment(self.c, off, off + len(raw), [], depth + 1)}
            return {"binxml": self.fragment(raw, 0, len(raw), [], depth + 1, standalone=True)}
        return raw[:32].hex()

    # --- token stream ---------------------------------------------------------------------------------------------------------------
    def fragment(self, buf: bytes, pos: int, end: int, subs: list, depth: int, standalone: bool = False) -> list:
        """Decode tokens in `buf[pos:end]`; positions inside chunk-relative back-references always use self.c, so embedded binxml (own buffer) must not use them."""
        if depth > MAX_DEPTH:
            raise ValueError("binary xml nested too deep")
        saved = self.c
        try:
            if standalone:
                self.c = buf
            out, _ = self._content(pos, end, subs, depth, top=True)
            return out
        finally:
            self.c = saved

    def _content(self, pos: int, end: int, subs: list, depth: int, top: bool = False) -> tuple:
        c = self.c
        out: list = []
        while pos < end:
            tok = u(c, pos, "<B")
            kind = tok & 0x3F
            if tok == 0x00:
                pos += 1
                if top:
                    break
                continue
            if tok == 0x0F:
                pos += 4
            elif kind == 0x01:
                node, pos = self._element(pos, subs, depth)
                out.append(node)
            elif tok == 0x04:
                return out, pos + 1
            elif kind == 0x05:
                n = u(c, pos + 2, "<H")
                out.append(c[pos + 4:pos + 4 + n * 2].decode("utf-16-le", "replace")[:MAX_VALUE_CHARS])
                pos += 4 + n * 2
            elif tok in (0x0D, 0x0E):
                idx, typ = u(c, pos + 1, "<H"), u(c, pos + 3, "<B")
                v = subs[idx] if idx < len(subs) else None
                if v is None and tok == 0x0D:
                    raise ValueError("substitution index out of range")
                if v is not None and not (tok == 0x0E and v[0] == 0):
                    val = self.value(v[0], v[1], depth, v[2] if len(v) > 2 else None)
                    if isinstance(val, dict) and "binxml" in val:
                        out += val["binxml"]                    # embedded XML becomes child nodes, as in the rendered event
                    else:
                        out.append(val)
                pos += 4
            elif tok == 0x0C:
                nodes, pos = self._template(pos, depth)
                out += nodes
            elif kind == 0x08:
                out.append(chr(u(c, pos + 1, "<H")))
                pos += 3
            elif kind == 0x09:
                _nm, pos = self.read_name(pos + 1)
                out.append("&")
            elif kind == 0x07:
                n = u(c, pos + 2, "<H")
                out.append(c[pos + 4:pos + 4 + n * 2].decode("utf-16-le", "replace")[:MAX_VALUE_CHARS])
                pos += 4 + n * 2
            else:
                raise ValueError(f"unsupported binary xml token 0x{tok:02x}")
        return out, pos

    def _element(self, pos: int, subs: list, depth: int) -> tuple:
        c = self.c
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise ValueError("too many xml nodes")
        tok = u(c, pos, "<B")
        name, p = self.read_name(pos + 7)
        attrs: dict = {}
        if tok & 0x40:
            asz = u(c, p, "<I")
            p += 4
            aend = p + asz
            while p < aend:
                if (u(c, p, "<B") & 0x3F) != 0x06:
                    raise ValueError("bad attribute token")
                an, p = self.read_name(p + 1)
                vals, p = self._attr_value(p, subs, depth)
                attrs[an] = vals
        close = u(c, p, "<B")
        if close == 0x03:
            return {"n": name, "a": attrs, "c": []}, p + 1
        if close != 0x02:
            raise ValueError("bad start-element terminator")
        kids, p = self._content(p + 1, len(c), subs, depth + 1)
        return {"n": name, "a": attrs, "c": kids}, p

    def _attr_value(self, p: int, subs: list, depth: int) -> tuple:
        c = self.c
        tok = u(c, p, "<B")
        if tok & 0x3F == 0x05:
            n = u(c, p + 2, "<H")
            return c[p + 4:p + 4 + n * 2].decode("utf-16-le", "replace"), p + 4 + n * 2
        if tok in (0x0D, 0x0E):
            idx = u(c, p + 1, "<H")
            v = subs[idx] if idx < len(subs) else None
            if v is None:
                if tok == 0x0D:
                    raise ValueError("substitution index out of range")
                return "", p + 4
            val = self.value(v[0], v[1], depth, v[2] if len(v) > 2 else None)
            return (_text({"c": val["binxml"]}) if isinstance(val, dict) and "binxml" in val else val), p + 4
        raise ValueError("unsupported attribute value token")

    def _template(self, pos: int, depth: int) -> tuple:
        c = self.c
        defoff = u(c, pos + 6, "<I")
        p = pos + 10
        if defoff == p:                                           # definition inline
            size = u(c, p + 20, "<I")
            body_start, after = p + 24, p + 24 + size
        else:
            if defoff >= len(c) or defoff > pos:
                raise ValueError("template back-reference out of range")
            size = u(c, defoff + 20, "<I")
            body_start, after = defoff + 24, p
        cnt = u(c, after, "<I")
        if cnt > 512:
            raise ValueError("implausible substitution count")
        q = after + 4
        descs = [(u(c, q + 4 * i, "<H"), u(c, q + 4 * i + 2, "<B")) for i in range(cnt)]
        q += 4 * cnt
        subs = []
        for sz, typ in descs:
            if q + sz > len(c):
                raise ValueError("substitution value past chunk")
            subs.append((typ, c[q:q + sz], q))
            q += sz
        if body_start + size > len(c):
            raise ValueError("template body past chunk")
        nodes, _ = self._content(body_start, body_start + size, subs, depth + 1, top=True)
        return nodes, q


def _text(n: Any) -> str:
    if n is None:
        return ""
    if isinstance(n, dict):
        return "".join(_text(k) for k in n["c"])
    return str(n)


def _find(node: dict, name: str) -> Optional[dict]:
    for k in node["c"]:
        if isinstance(k, dict) and k["n"] == name:
            return k
    return None


def to_event(nodes: list) -> dict:
    ev = next((n for n in nodes if isinstance(n, dict) and n["n"] == "Event"), None)
    if ev is None:
        raise ValueError("no Event element")
    sy = _find(ev, "System") or {"c": [], "a": {}, "n": "System"}
    g = lambda nm: _find(sy, nm)  # noqa: E731
    prov, tc, ex, sec = g("Provider"), g("TimeCreated"), g("Execution"), g("Security")
    eid = g("EventID")
    out: dict = {"provider": prov["a"].get("Name") if prov else None, "event_id": int(_text(eid)) if eid and _text(eid).isdigit() else None,
                 "level": int(_text(g("Level"))) if g("Level") and _text(g("Level")).isdigit() else None, "time_created": tc["a"].get("SystemTime") if tc else None,
                 "record_id": int(_text(g("EventRecordID"))) if g("EventRecordID") and _text(g("EventRecordID")).isdigit() else None,
                 "channel": _text(g("Channel")) if g("Channel") else None, "computer": _text(g("Computer")) if g("Computer") else None,
                 "process_id": ex["a"].get("ProcessID") if ex else None, "thread_id": ex["a"].get("ThreadID") if ex else None, "user_sid": sec["a"].get("UserID") if sec else None,
                 "data": {}, "data_unnamed": []}
    for part in ("EventData", "UserData"):
        ed = _find(ev, part)
        if ed is None:
            continue
        stack = [ed]
        while stack:
            cur = stack.pop(0)
            for k in cur["c"]:
                if not isinstance(k, dict):
                    continue
                if k["n"] == "Data":
                    nm = k["a"].get("Name")
                    (out["data"].__setitem__(str(nm), _text(k)[:MAX_VALUE_CHARS]) if nm else out["data_unnamed"].append(_text(k)[:MAX_VALUE_CHARS]))
                elif part == "UserData":
                    if k["c"] and all(not isinstance(x, dict) for x in k["c"]):
                        out["data"][k["n"]] = _text(k)[:MAX_VALUE_CHARS]
                    else:
                        stack.append(k)
    out["data_unnamed"] = out["data_unnamed"][:20]
    return out


def parse(data: bytes, max_records: int = MAX_RECORDS) -> dict:
    if len(data) < 4096 or data[:8] != b"ElfFile\x00":
        raise ValueError("not an EVTX file (no ElfFile header)")
    hdr_crc_ok = zlib.crc32(data[:120]) & 0xFFFFFFFF == u(data, 0x7C, "<I")
    out: dict = {"version": f"{u(data, 0x26, '<H')}.{u(data, 0x24, '<H')}", "chunks_declared": u(data, 0x2A, "<H"), "header_crc_ok": hdr_crc_ok, "dirty": bool(u(data, 0x78, "<I") & 1),
                 "chunks": 0, "chunks_bad": 0, "records_total": 0, "records_decoded": 0, "records_failed": 0, "truncated": False, "events": [], "errors": []}
    pos = 0x1000
    while pos + 0x200 <= len(data):
        ch = data[pos:pos + CHUNK]
        if ch[:8] != b"ElfChnk\x00":
            if ch[:8] == b"\x00" * 8 or len(ch) < 0x200:
                pos += CHUNK
                continue
            out["chunks_bad"] += 1
            pos += CHUNK
            continue
        out["chunks"] += 1
        free = u(ch, 0x30, "<I")
        data_crc = u(ch, 0x34, "<I")
        if free < 0x200 or free > len(ch):
            out["chunks_bad"] += 1
            out["errors"].append(f"chunk at 0x{pos:x}: free-space offset out of range")
            pos += CHUNK
            continue
        crc_ok = (zlib.crc32(ch[0x200:free]) & 0xFFFFFFFF) == data_crc and (zlib.crc32(ch[:0x78] + ch[0x80:0x200]) & 0xFFFFFFFF) == u(ch, 0x7C, "<I")
        if not crc_ok:
            out["chunks_bad"] += 1
            out["errors"].append(f"chunk at 0x{pos:x}: CRC mismatch (records still decoded where framing is valid; treat with caution)")
        rp = 0x200
        dec = _Dec(ch)
        while rp + 24 <= free:
            if ch[rp:rp + 4] != b"\x2a\x2a\x00\x00":
                break
            size = u(ch, rp + 4, "<I")
            if size < 28 or rp + size > free or u(ch, rp + size - 4, "<I") != size:
                out["errors"].append(f"chunk at 0x{pos:x}: bad record framing at 0x{rp:x}")
                break
            out["records_total"] += 1
            if out["records_total"] > max_records:
                out["truncated"] = True
                return out
            rid, ts = u(ch, rp + 8, "<Q"), u(ch, rp + 16, "<Q")
            try:
                dec.nodes = 0
                nodes = dec.fragment(ch, rp + 24, rp + size - 4, [], 0)
                ev = to_event(nodes)
                ev["record_id"] = ev["record_id"] if ev["record_id"] is not None else rid
                ev["record_timestamp"] = filetime(ts)
                ev["record_number"] = rid                      # record-header number (may differ from EventRecordID in exported/merged logs)
                out["events"].append(ev)
                out["records_decoded"] += 1
            except ValueError as e:
                out["records_failed"] += 1
                if len(out["errors"]) < 20:
                    out["errors"].append(f"record {rid}: {str(e)[:80]}")
            rp += size
        pos += CHUNK
    return out
