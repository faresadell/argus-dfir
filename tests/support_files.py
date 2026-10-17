"""Real (synthetic) files for analysis tests, produced with PIL / reportlab. They are test data, never evidence.
`require_exiftool()` skips (loudly) when ExifTool is not installed: the adapter is then NOT exercised."""
from __future__ import annotations

import io
import os
import shutil
import unittest
from pathlib import Path

import support  # noqa: F401  (sys.path)

THIRD_PARTY_EXIFTOOL = Path("/home/claude/thirdparty/exiftool/exiftool")


def exiftool_path():
    p = os.environ.get("ARGUS_EXIFTOOL_PATH")
    if p and os.path.isfile(p):
        return p
    if shutil.which("exiftool"):
        return shutil.which("exiftool")
    if THIRD_PARTY_EXIFTOOL.is_file():
        return str(THIRD_PARTY_EXIFTOOL)
    return None


def require_exiftool() -> str:
    p = exiftool_path()
    if p is None or not shutil.which("perl") and not os.access(p, os.X_OK):
        raise unittest.SkipTest("ExifTool NOT available (set ARGUS_EXIFTOOL_PATH): adapter tests were NOT run")
    os.environ["ARGUS_EXIFTOOL_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p


def make_jpeg(path: Path, *, comment: str = "", make: str = "", size=(16, 12)) -> Path:
    from PIL import Image
    im = Image.new("RGB", size, (120, 30, 200))
    exif = Image.Exif()
    if make:
        exif[0x010F] = make  # Make
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes() if make else b"", comment=comment.encode() if comment else b"")
    path.write_bytes(buf.getvalue())
    return path


def make_png(path: Path, size=(10, 10)) -> Path:
    from PIL import Image
    Image.new("RGB", size, (1, 2, 3)).save(path, "PNG")
    return path


def make_pdf(path: Path, title="Synthetic PDF", author="Synthetic Author") -> Path:
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(str(path))
    c.setTitle(title)
    c.setAuthor(author)
    c.drawString(72, 720, "ARGUS-SYNTHETIC-TEST-DATA")
    c.save()
    return path


def make_info_pdf(path: Path, info: dict) -> Path:
    """A minimal, valid, byte-for-byte REPRODUCIBLE PDF whose Info dictionary holds exactly `info` (raw PDF string text, e.g.
    {"CreationDate": "D:20240501100000+02'00'"}). Written by hand so the date strings reach the tool exactly as given."""
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>"]
    objs.append(("<< " + " ".join(f"/{k} ({v})" for k, v in info.items()) + " >>").encode("latin-1"))
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode() + b"0000000000 65535 f \n"
    for o in offs:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(bytes(out))
    return path


def qpdf_path():
    p = os.environ.get("ARGUS_QPDF_PATH")
    if p and os.path.isfile(p):
        return p
    return shutil.which("qpdf")


def require_qpdf() -> str:
    """The path of the real qpdf. Skips LOUDLY when it is missing, unless ARGUS_REQUIRE_QPDF=1 (CI), which turns the skip into a failure."""
    p = qpdf_path()
    if p is None:
        msg = "qpdf is NOT installed (set ARGUS_QPDF_PATH): tests of the real qpdf integration were NOT run"
        if os.environ.get("ARGUS_REQUIRE_QPDF") == "1":
            raise AssertionError(msg)
        raise unittest.SkipTest(msg)
    os.environ["ARGUS_QPDF_PATH"] = p
    from argus_core.analysis.runner import network_isolation_available
    if not network_isolation_available():
        raise unittest.SkipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
    return p
