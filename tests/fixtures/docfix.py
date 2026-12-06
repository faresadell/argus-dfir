"""SYNTHETIC document fixtures built from public formats (PDF, OOXML zip, JPEG/EXIF). Deterministic, no real documents, no third-party content."""
import io
import struct
import zipfile


def pdf(info=None, extra=b"", eofs=1):
    body = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R " + extra + b" >>\nendobj\n"
    if info:
        body += b"3 0 obj\n<< " + b" ".join(b"/" + k.encode() + b" (" + v.encode() + b")" for k, v in info.items()) + b" >>\nendobj\n"
    return body + b"trailer\n<< /Root 1 0 R >>\n" + b"%%EOF\n" * eofs


def ooxml(kind="docx", core=None, app=None, macro=False, ct_extra="", rels=None, embeddings=(), fixed_time=(2024, 1, 1, 0, 0, 0)):
    b = io.BytesIO()
    pre = {"docx": "word", "xlsx": "xl", "pptx": "ppt"}[kind]
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        def put(n, t):
            zi = zipfile.ZipInfo(n, fixed_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, t)
        put("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' + ct_extra + "</Types>")
        put("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>')
        put(f"{pre}/document.xml", "<doc/>")
        if core:
            put("docProps/core.xml", "<cp:coreProperties xmlns:cp='x' xmlns:dc='y' xmlns:dcterms='z'>" + "".join(f"<{k}>{v}</{k}>" for k, v in core.items()) + "</cp:coreProperties>")
        if app:
            put("docProps/app.xml", "<Properties>" + "".join(f"<{k}>{v}</{k}>" for k, v in app.items()) + "</Properties>")
        if macro:
            put(f"{pre}/vbaProject.bin", macro if isinstance(macro, bytes) else "synthetic-not-a-real-macro")
        if rels:
            put(f"{pre}/_rels/document.xml.rels", '<Relationships>' + "".join(f'<Relationship Id="r{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{t}" Target="{tg}" TargetMode="External"/>' for i, (t, tg) in enumerate(rels)) + "</Relationships>")
        for e in embeddings:
            put(f"{pre}/embeddings/{e}", "x")
    return b.getvalue()


def _entry(tag, typ, cnt, val, e="<"):
    return struct.pack(e + "HHI", tag, typ, cnt) + val


def jpeg(make="SyntheticCam", model="SC-1", software="synth 1.0", dt="2024:03:05 12:00:00", gps=None, e="<"):
    """Minimal EXIF: IFD0 {make, model, software, datetime, ExifIFD ptr?, GPS ptr?}. GPS = (lat, lon) decimal degrees."""
    def s(v):
        return v.encode() + b"\x00"
    strs = [(0x010F, s(make)), (0x0110, s(model)), (0x0131, s(software)), (0x0132, s(dt))]
    n = len(strs) + (1 if gps else 0)
    ifd0_len = 2 + 12 * n + 4
    base = 8 + ifd0_len
    blob = b""
    ents = []
    for tag, v in strs:
        ents.append(_entry(tag, 2, len(v), struct.pack(e + "I", base + len(blob)), e))
        blob += v
    if gps:
        def rat(x):
            d = int(abs(x)); m = int((abs(x) - d) * 60); sec = (abs(x) - d - m / 60) * 3600
            return struct.pack(e + "IIIIII", d, 1, m, 1, int(round(sec * 1000)), 1000)
        gps_off = base + len(blob)
        g_ents = [_entry(1, 2, 2, (b"N" if gps[0] >= 0 else b"S") + b"\x00\x00\x00", e), _entry(2, 5, 3, struct.pack(e + "I", gps_off + 2 + 12 * 4 + 4), e),
                  _entry(3, 2, 2, (b"E" if gps[1] >= 0 else b"W") + b"\x00\x00\x00", e), _entry(4, 5, 3, struct.pack(e + "I", gps_off + 2 + 12 * 4 + 4 + 24), e)]
        gifd = struct.pack(e + "H", 4) + b"".join(g_ents) + struct.pack(e + "I", 0) + rat(gps[0]) + rat(gps[1])
        ents.append(_entry(0x8825, 4, 1, struct.pack(e + "I", gps_off), e))
        blob += gifd
    ifd0 = struct.pack(e + "H", n) + b"".join(sorted(ents, key=lambda x: struct.unpack(e + "H", x[:2])[0])) + struct.pack(e + "I", 0)
    tiff = (b"II" if e == "<" else b"MM") + struct.pack(e + "HI", 42, 8) + ifd0 + blob
    seg = b"Exif\x00\x00" + tiff
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(seg) + 2) + seg + b"\xff\xd9"
