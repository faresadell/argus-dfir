"""VBA project reader for legacy Office compound files ([MS-OVBA]). PURE: bytes in, dict out; bounded; nothing is executed or compiled.

decompress(): the MS-OVBA 2.4.1 RLE-style decompression (container signature 0x01; 2-byte chunk headers with size, signature 0b011 and a
compressed flag; token sequences of literals and copy tokens whose offset/length split depends on the position within the chunk).
read_project(): finds the VBA storage (Word: Macros/VBA, Excel: _VBA_PROJECT_CUR/VBA, or any */VBA holding a "dir" stream), decompresses the
dir stream, reads MODULENAME / MODULESTREAMNAME / MODULEOFFSET records, and decompresses each module's source from its offset.
P-code and the performance cache are not read; source text can differ from what runs if a project was "stomped" (p-code without
matching source), which is reported as a limitation, not detected."""
from __future__ import annotations

import struct

MAX_OUT = 8 * 1024 * 1024
MAX_MODULES = 500


def decompress(data: bytes, max_out: int = MAX_OUT) -> bytes:
    if not data or data[0] != 0x01:
        raise ValueError("not a compressed VBA container (signature byte is not 0x01)")
    out = bytearray()
    pos = 1
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError("truncated chunk header")
        hdr, = struct.unpack_from("<H", data, pos)
        size, sig, flag = (hdr & 0x0FFF) + 3, (hdr >> 12) & 0x7, hdr >> 15
        if sig != 0b011:
            raise ValueError("bad chunk signature")
        end = min(pos + size, len(data))
        start = len(out)
        p = pos + 2
        if not flag:
            out += data[p:p + 4096]
            pos += 2 + 4096
        else:
            while p < end:
                fb = data[p]
                p += 1
                for bit in range(8):
                    if p >= end:
                        break
                    if not (fb >> bit) & 1:
                        out.append(data[p])
                        p += 1
                        continue
                    if p + 2 > end:
                        raise ValueError("truncated copy token")
                    tok, = struct.unpack_from("<H", data, p)
                    p += 2
                    diff = len(out) - start
                    bc = max((diff - 1).bit_length(), 4)
                    lmask = 0xFFFF >> bc
                    length = (tok & lmask) + 3
                    off = (tok >> (16 - bc)) + 1
                    if off > diff:
                        raise ValueError("copy token points before the chunk")
                    src = len(out) - off
                    for i in range(length):                              # overlapping copies repeat bytes, byte by byte
                        out.append(out[src + i])
            pos = end
        if len(out) > max_out:
            raise ValueError("decompressed VBA data exceeds the limit")
    return bytes(out)


def _records(d: bytes):
    pos = 0
    while pos + 6 <= len(d):
        rid, size = struct.unpack_from("<HI", d, pos)
        if rid == 0x0009:                                              # PROJECTVERSION: Size is 4 but 6 bytes of data follow
            size = 6
        if pos + 6 + size > len(d):
            raise ValueError("dir record runs past the stream")
        yield rid, d[pos + 6:pos + 6 + size]
        pos += 6 + size


def parse_dir(d: bytes) -> dict:
    codepage, modules, cur = 1252, [], None
    for rid, val in _records(d):
        if rid == 0x0003 and len(val) == 2:
            codepage, = struct.unpack("<H", val)
        elif rid == 0x0019:                                            # MODULENAME starts a module
            cur = {"name": val.decode(f"cp{codepage}", "replace"), "stream": None, "offset": None}
            modules.append(cur)
        elif rid == 0x001A and cur is not None:
            cur["stream"] = val.decode(f"cp{codepage}", "replace")
        elif rid == 0x0031 and cur is not None and len(val) == 4:
            cur["offset"], = struct.unpack("<I", val)
        if len(modules) > MAX_MODULES:
            raise ValueError("too many modules")
    return {"codepage": codepage, "modules": modules}


AUTOEXEC = ("autoopen", "autoexec", "autoclose", "auto_open", "auto_close", "document_open", "document_close", "documentopen", "document_new",
            "workbook_open", "workbook_activate", "workbook_close", "auto_exec", "presentationopen")
SUSPICIOUS = {"shell": r"\bshell\s*\(|\bshell\s+\"|wscript\.shell|shellexecute", "process_creation": r"win32_process|\.create\s*\(|createprocess",
              "download": r"urldownloadtofile|xmlhttp|winhttp|msxml2|adodb\.stream|\.savetofile", "powershell": r"powershell|pwsh",
              "script_object": r"createobject\s*\(|getobject\s*\(", "api_declare": r"\bdeclare\s+(ptrsafe\s+)?(function|sub)\b.*\blib\b",
              "obfuscation": r"(chr[bw]?\s*\(\s*\d+\s*\)\s*&\s*){6,}|strreverse\s*\(|frombase64|\bbase64\b",
              "environment": r"\benviron\s*\(|%appdata%|%temp%", "url": r"https?://[a-z0-9.\-]+(?::\d+)?"}


def find_vba(c) -> list:
    """Paths of VBA storages: a storage named VBA that holds a 'dir' stream."""
    paths = {p for p, e in c.walk() if e["type"] == "stream"}
    return sorted({p.rsplit("/", 1)[0] for p in paths if p.lower().endswith("vba/dir") and "/" in p})


def read_project(c, vba_path: str) -> dict:
    import re
    d = parse_dir(decompress(c.read(c.find(vba_path + "/dir"))))
    mods, errors = [], []
    for m in d["modules"][:MAX_MODULES]:
        ent = c.find(f"{vba_path}/{m['stream']}") if m["stream"] else None
        if ent is None or m["offset"] is None:
            errors.append(f"module {m['name']}: stream or offset missing")
            continue
        try:
            raw = c.read(ent)
            if m["offset"] > len(raw):
                raise ValueError("source offset past the stream")
            src = decompress(raw[m["offset"]:]).decode(f"cp{d['codepage']}", "replace")
        except ValueError as e:
            errors.append(f"module {m['name']}: {e}"[:200])
            continue
        low = src.lower()
        procs = {x.lower() for x in re.findall(r"^\s*(?:public\s+|private\s+)?(?:sub|function)\s+([A-Za-z_][A-Za-z0-9_]*)", src, re.M | re.I)}
        hits = {k: sorted({x if isinstance(x, str) else x[0] for x in re.findall(rx, low)})[:5] for k, rx in SUSPICIOUS.items()}
        mods.append({"name": m["name"][:100], "stream": m["stream"][:100], "lines": src.count("\n") + 1, "chars": len(src),
                     "autoexec": sorted(p for p in procs if p in AUTOEXEC), "indicators": {k: v for k, v in hits.items() if v},
                     "code_lines": sum(1 for ln in src.splitlines() if ln.strip() and not ln.lstrip().lower().startswith("attribute ")),
                     "preview": src[:2000]})
    return {"path": vba_path, "codepage": d["codepage"], "modules": mods, "declared_modules": len(d["modules"]), "errors": errors}
