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
