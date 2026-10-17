"""Safe file-type identification: magic bytes only, bounded reads, nothing is parsed or executed.

Evidence is untrusted. The result drives which tool may run (an adapter declares the kinds it accepts); the
declared file name is never trusted for that decision, only compared for a mismatch note.
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Optional

HEAD_BYTES = 64 * 1024
TAIL_BYTES = 1024


@dataclass(frozen=True)
class FileType:
    kind: str                      # jpeg | png | gif | tiff | webp | pdf | zip | ... | unknown
    mime: str
    description: str
    size: int
    extension_matches: Optional[bool]  # None when the kind has no known extensions or none was given
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


_EXT = {"jpeg": {".jpg", ".jpeg", ".jpe"}, "png": {".png"}, "gif": {".gif"}, "tiff": {".tif", ".tiff"},
        "webp": {".webp"}, "pdf": {".pdf"}, "zip": {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"},
        "gzip": {".gz", ".tgz"}, "ext_fs": {".img", ".dd", ".raw", ".ext2", ".ext3", ".ext4", ".bin"}, "elf": {".elf", ".so", ".bin", ".o"}, "pe": {".exe", ".dll", ".sys"}}
KIND_EXT = {"jpeg": ".jpg", "png": ".png", "gif": ".gif", "tiff": ".tif", "webp": ".webp", "pdf": ".pdf",
            "zip": ".zip", "gzip": ".gz", "ext_fs": ".img", "elf": ".bin", "pe": ".bin", "unknown": ".bin"}
_MIME = {"jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif", "tiff": "image/tiff", "webp": "image/webp",
         "pdf": "application/pdf", "zip": "application/zip", "gzip": "application/gzip", "ext_fs": "application/x-raw-disk-image",
         "elf": "application/x-executable", "pe": "application/vnd.microsoft.portable-executable",
         "unknown": "application/octet-stream"}


def _kind(head: bytes) -> str:
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return "ext_fs"                      # raw ext2/3/4 filesystem starting at byte 0: superblock magic 0xEF53 at offset 1080
    return "unknown"


def identify(path, original_filename: str = "") -> FileType:
    """Identify `path` by content. Reads at most HEAD_BYTES + TAIL_BYTES; never follows the name."""
    p = os.fspath(path)
    st = os.stat(p)
    with open(p, "rb") as f:
        head = f.read(HEAD_BYTES)
        tail = b""
        if st.st_size > HEAD_BYTES:
            f.seek(max(0, st.st_size - TAIL_BYTES))
            tail = f.read(TAIL_BYTES)
        else:
            tail = head[-TAIL_BYTES:]
    kind = _kind(head)
    notes: list[str] = []
    if st.st_size == 0:
        notes.append("empty file")
    if kind == "jpeg" and not tail.rstrip(b"\x00").endswith(b"\xff\xd9"):
        notes.append("JPEG end-of-image marker not found at the end (truncated or has trailing data)")
    if kind == "png":
        if head[12:16] != b"IHDR":
            notes.append("PNG: first chunk is not IHDR (malformed)")
        if b"IEND" not in tail:
            notes.append("PNG: IEND chunk not found at the end (truncated or has trailing data)")
    if kind == "pdf" and b"%%EOF" not in tail:
        notes.append("PDF: %%EOF marker not found at the end (truncated or has trailing data)")
    ext = os.path.splitext(original_filename)[1].lower() if original_filename else ""
    matches: Optional[bool] = None
    if ext and kind in _EXT:
        matches = ext in _EXT[kind]
        if not matches:
            notes.append(f"file extension {ext!r} does not match detected type {kind}")
    elif ext and kind == "unknown":
        notes.append("content does not match any known signature")
    return FileType(kind, _MIME[kind], f"identified by magic bytes: {kind}", st.st_size, matches, notes)
