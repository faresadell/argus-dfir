"""Document / file metadata from raw bytes, in process, bounded, NO decompression of document streams and NO execution: PDF (header, literal Info strings, risky-name counts),
OOXML (docx/xlsx/pptx: core/app properties, macro project, external relationships, embedded objects) and JPEG EXIF (camera/software/times/GPS).
It reports what the bytes literally contain. Whatever hides inside compressed PDF object streams is NOT seen: the result says so (`objstm`). Hostile input raises ValueError only."""
from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from typing import Optional

MAX_ZIP_ENTRIES = 5000
MAX_XML = 1 << 20
MAX_URIS = 50
_PDF_RISK = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/URI", b"/AcroForm", b"/Encrypt", b"/ObjStm", b"/RichMedia", b"/XFA", b"/SubmitForm")
_PDF_DATE = re.compile(rb"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([Zz+-])(\d{2})?'?(\d{2})?'?)?")
_INFO_KEYS = (b"Title", b"Author", b"Subject", b"Creator", b"Producer", b"CreationDate", b"ModDate")


def _printable(b: bytes, n: int = 200) -> str:
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in b[:n].decode("latin-1"))


def pdf_date(raw: bytes) -> Optional[str]:
    m = _PDF_DATE.match(raw.strip())
    if not m:
        return None
    try:
        y, mo, d, h, mi, s = (int(x) if x else (1 if i in (1, 2) else 0) for i, x in enumerate(m.groups()[:6], start=0))
        off = timedelta(0)
        if m.group(7) in (b"+", b"-"):
            off = timedelta(hours=int(m.group(8) or 0), minutes=int(m.group(9) or 0)) * (1 if m.group(7) == b"+" else -1)
        t = datetime(y, mo or 1, d or 1, h, mi, s, tzinfo=timezone.utc) - off
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return None


def _clean_uri(u: bytes) -> str:
    s = _printable(u, 300)
    for sep in ("?", "#"):
        s = s.split(sep, 1)[0]
    return s


def parse_pdf(data: bytes) -> dict:
    head = data[:1024]
    at = head.find(b"%PDF-")
    if at < 0:
        raise ValueError("not a PDF (no %PDF- header in the first KiB)")
    ver = _printable(data[at + 5:at + 12]).split("\n")[0].split("\r")[0].strip()
    risk = {k.decode()[1:]: len(re.findall(re.escape(k) + rb"(?![A-Za-z0-9])", data)) for k in _PDF_RISK}
    info: dict = {}
    for k in _INFO_KEYS:
        m = re.search(rb"/" + k + rb"\s*\(((?:[^()\\]|\\.){0,300})\)", data)
        if m:
            raw = re.sub(rb"\\(.)", rb"\1", m.group(1))
            info[k.decode()] = pdf_date(raw) if k.endswith(b"Date") else _printable(raw)
    uris = []
    for m in re.finditer(rb"/URI\s*\(((?:[^()\\]|\\.){1,300})\)", data):
        u = _clean_uri(m.group(1))
        if u not in uris:
            uris.append(u)
        if len(uris) >= MAX_URIS:
            break
    return {"format": "pdf", "version": ver, "size": len(data), "eof_markers": data.count(b"%%EOF"), "risk_names": risk, "info": info, "uris": uris,
            "objstm": risk["ObjStm"] > 0, "limitation": "compressed object streams are not decompressed: names or strings inside them are not counted"}


def _zip_text(z: zipfile.ZipFile, name: str) -> Optional[str]:
    try:
        zi = z.getinfo(name)
    except KeyError:
        return None
    if zi.file_size > MAX_XML:
        return None
    try:
        with z.open(zi) as f:
            return f.read(MAX_XML + 1)[:MAX_XML].decode("utf-8", "replace")      # decompressed output is capped, so a zip bomb cannot expand
    except (zlib.error, zipfile.BadZipFile, EOFError, RuntimeError, OSError, NotImplementedError, ValueError):
        return None                                                              # a corrupt or encrypted part is skipped, never trusted


MAX_VBA_BIN = 16 * 1024 * 1024


def _zip_bytes(z: zipfile.ZipFile, name: str, cap: int) -> Optional[bytes]:
    try:
        zi = z.getinfo(name)
        if zi.file_size > cap:
            return None
        with z.open(zi) as f:
            b = f.read(cap + 1)
        return b if len(b) <= cap else None                                      # capped read: a lying header cannot expand past the cap
    except (KeyError, zlib.error, zipfile.BadZipFile, EOFError, RuntimeError, OSError, NotImplementedError, ValueError):
        return None


def _vba_from_bin(b: Optional[bytes]) -> dict:
    """Source-level view of an OOXML vbaProject.bin (itself a compound file): module names, auto-run entry points, indicator classes."""
    from .cfb import CFB
    from .ovba import find_vba, read_project
    if b is None:
        return {"read": False, "modules": [], "errors": ["vbaProject.bin larger than 16 MiB, encrypted or corrupt: not read"]}
    try:
        c = CFB(b)
        paths = find_vba(c)
        if not paths:
            return {"read": False, "modules": [], "errors": ["vbaProject.bin has no VBA/dir stream"]}
        p = read_project(c, paths[0])
    except ValueError as e:
        return {"read": False, "modules": [], "errors": [f"vbaProject.bin not read: {e}"[:200]]}
    return {"read": True, "modules": [{k: m[k] for k in ("name", "code_lines", "autoexec", "indicators")} for m in p["modules"]][:100], "errors": p["errors"][:20]}


def _tag(xml: Optional[str], tag: str) -> Optional[str]:
    if not xml:
        return None
    m = re.search(r"<(?:[\w.-]+:)?" + tag + r"(?:\s[^>]*)?>([^<]{0,300})</", xml)
    return m.group(1).strip() if m and m.group(1).strip() else None


def parse_ooxml(data: bytes) -> dict:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError) as e:
        raise ValueError(f"not a readable zip container: {type(e).__name__}")
    infos = z.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ValueError(f"zip has {len(infos)} entries (> {MAX_ZIP_ENTRIES})")
    names = [i.filename for i in infos]
    if "[Content_Types].xml" not in names:
        raise ValueError("zip without [Content_Types].xml: not an OOXML document")
    kind = next((k for k, pre in (("docx", "word/"), ("xlsx", "xl/"), ("pptx", "ppt/")) if any(n.startswith(pre) for n in names)), "unknown")
    ct = _zip_text(z, "[Content_Types].xml") or ""
    core, app = _zip_text(z, "docProps/core.xml"), _zip_text(z, "docProps/app.xml")
    props = {"creator": _tag(core, "creator"), "last_modified_by": _tag(core, "lastModifiedBy"), "created": _tag(core, "created"), "modified": _tag(core, "modified"),
             "title": _tag(core, "title"), "revision": _tag(core, "revision"), "application": _tag(app, "Application"), "app_version": _tag(app, "AppVersion"), "company": _tag(app, "Company")}
    ext: list = []
    for n in names:
        if n.endswith(".rels") and len(ext) < MAX_URIS:
            x = _zip_text(z, n) or ""
            for m in re.finditer(r"<Relationship\s[^>]*>", x):
                tag = m.group(0)
                if re.search(r'TargetMode="External"', tag):
                    tgt = re.search(r'Target="([^"]{1,300})"', tag)
                    typ = re.search(r'Type="([^"]{1,200})"', tag)
                    if tgt:
                        ext.append({"part": n, "type": (typ.group(1).rsplit("/", 1)[-1] if typ else ""), "target": _clean_uri(tgt.group(1).encode())})
                        if len(ext) >= MAX_URIS:
                            break
    vba_bin = next((n for n in names if n.lower().endswith("vbaproject.bin")), None)
    vba = _vba_from_bin(_zip_bytes(z, vba_bin, MAX_VBA_BIN)) if vba_bin else None
    declared = sum(i.file_size for i in infos)
    comp = sum(i.compress_size for i in infos) or 1
    return {"format": "ooxml", "kind": kind, "entries": len(infos), "declared_uncompressed": declared, "compression_ratio": round(declared / comp, 1), "properties": props,
            "macro_project": vba_bin is not None, "macro_enabled_type": "macroEnabled" in ct, "vba": vba,
            "embedded_objects": [n for n in names if "/embeddings/" in n][:20], "activex": any("/activeX/" in n for n in names), "external_relationships": ext,
            "encrypted_entries": sum(1 for i in infos if i.flag_bits & 1)}


_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _ifd(tiff: bytes, off: int, e: str, depth: int = 0) -> dict:
    out: dict = {}
    if off + 2 > len(tiff) or depth > 2:
        return out
    n = struct.unpack_from(e + "H", tiff, off)[0]
    for k in range(min(n, 200)):
        p = off + 2 + 12 * k
        if p + 12 > len(tiff):
            break
        tag, typ, cnt = struct.unpack_from(e + "HHI", tiff, p)
        size = _TYPES.get(typ, 1) * cnt
        voff = p + 8 if size <= 4 else struct.unpack_from(e + "I", tiff, p + 8)[0]
        if size > 1 << 16 or voff + size > len(tiff):
            continue
        raw = tiff[voff:voff + size]
        if typ == 2:
            out[tag] = _printable(raw.split(b"\x00")[0], 120)
        elif typ == 3 and cnt >= 1:
            out[tag] = struct.unpack_from(e + "H", raw)[0]
        elif typ == 4 and cnt >= 1:
            out[tag] = struct.unpack_from(e + "I", raw)[0]
        elif typ == 5 and cnt >= 1:
            vals = [struct.unpack_from(e + "II", raw, 8 * j) for j in range(min(cnt, 3))]
            out[tag] = [(a / b if b else None) for a, b in vals]
    return out


def _gps(v, ref) -> Optional[float]:
    if not v or len(v) < 3 or any(x is None for x in v) or ref not in ("N", "S", "E", "W"):
        return None
    d = v[0] + v[1] / 60 + v[2] / 3600
    return round(-d if ref in ("S", "W") else d, 6)


def parse_jpeg(data: bytes) -> dict:
    if data[:3] != b"\xff\xd8\xff":
        raise ValueError("not a JPEG")
    pos, tiff = 2, None
    while pos + 4 <= len(data) and tiff is None:
        if data[pos] != 0xFF:
            break
        mk, ln = data[pos + 1], struct.unpack_from(">H", data, pos + 2)[0]
        if mk == 0xDA or ln < 2:
            break
        seg = data[pos + 4:pos + 2 + ln]
        if mk == 0xE1 and seg[:6] == b"Exif\x00\x00":
            tiff = seg[6:]
        pos += 2 + ln
    res: dict = {"format": "jpeg", "size": len(data), "exif": tiff is not None}
    if tiff is None:
        return res
    if len(tiff) < 8 or tiff[:2] not in (b"II", b"MM"):
        raise ValueError("EXIF TIFF header is invalid")
    e = "<" if tiff[:2] == b"II" else ">"
    try:
        i0 = _ifd(tiff, struct.unpack_from(e + "I", tiff, 4)[0], e)
        ex = _ifd(tiff, i0[0x8769], e, 1) if 0x8769 in i0 else {}
        gp = _ifd(tiff, i0[0x8825], e, 1) if 0x8825 in i0 else {}
    except (struct.error, IndexError, ZeroDivisionError, OverflowError) as err:
        raise ValueError(f"EXIF structure invalid: {type(err).__name__}")
    res.update({"make": i0.get(0x010F), "model": i0.get(0x0110), "software": i0.get(0x0131), "datetime": i0.get(0x0132), "datetime_original": ex.get(0x9003),
                "gps": None})
    lat, lon = _gps(gp.get(2), gp.get(1)), _gps(gp.get(4), gp.get(3))
    if lat is not None and lon is not None:
        res["gps"] = {"lat": lat, "lon": lon}
    return res


def parse(data: bytes) -> dict:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("bytes expected")
    data = bytes(data)
    if data.find(b"%PDF-", 0, 1024) >= 0:
        return parse_pdf(data)
    if data[:2] == b"PK":
        return parse_ooxml(data)
    if data[:3] == b"\xff\xd8\xff":
        return parse_jpeg(data)
    raise ValueError("unsupported document type (PDF, OOXML zip and JPEG are handled)")
