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
        "gzip": {".gz", ".tgz"}, "ext_fs": {".img", ".dd", ".raw", ".ext2", ".ext3", ".ext4", ".bin"}, "mbr_disk": {".img", ".dd", ".raw", ".bin"}, "elf": {".elf", ".so", ".bin", ".o"}, "pe": {".exe", ".dll", ".sys"}}
KIND_EXT = {"jpeg": ".jpg", "png": ".png", "gif": ".gif", "tiff": ".tif", "webp": ".webp", "pdf": ".pdf",
            "zip": ".zip", "gzip": ".gz", "ext_fs": ".img", "mbr_disk": ".img", "elf": ".bin", "pe": ".bin", "unknown": ".bin"}
_MIME = {"jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif", "tiff": "image/tiff", "webp": "image/webp",
         "pdf": "application/pdf", "zip": "application/zip", "gzip": "application/gzip", "ext_fs": "application/x-raw-disk-image", "mbr_disk": "application/x-raw-disk-image",
         "elf": "application/x-executable", "pe": "application/vnd.microsoft.portable-executable",
         "unknown": "application/octet-stream"}


MBR_PARTITION_TYPES_NOT_CLAIMED = {0xEE: "GPT protective MBR (a GPT disk is NOT supported)"}
_EXTENDED_TYPES = (0x05, 0x0F, 0x85)


def mbr_entries(head: bytes):
    """Four primary entries of a DOS/MBR table as (boot_flag, type, start_lba, sectors); None when `head` is not a plausible MBR. A plausible MBR:
    0x55AA at 510, every boot flag 0x00 or 0x80, at least one entry with a type and a non-zero size, no GPT-protective entry, and the sector is
    not a FAT or NTFS boot sector (those carry the same 0x55AA signature). It is a plausibility test, NOT a proof that a partition table is
    intact; the tool and the quality checks decide what is listed."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return None
    if head[3:11] == b"NTFS    " or head[54:59] == b"FAT12" or head[54:59] == b"FAT16" or head[82:87] == b"FAT32" or head[3:8] == b"EXFAT":
        return None
    ents = []
    for i in range(4):
        o = 446 + 16 * i
        boot, typ = head[o], head[o + 4]
        start, n = int.from_bytes(head[o + 8:o + 12], "little"), int.from_bytes(head[o + 12:o + 16], "little")
        if boot not in (0, 0x80):
            return None
        ents.append((boot, typ, start, n))
    if any(t == 0xEE for _b, t, _s, _n in ents) or not any(t != 0 and n > 0 for _b, t, _s, n in ents):
        return None
    return ents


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
    if mbr_entries(head) is not None:
        return "mbr_disk"                    # DOS/MBR partition table at sector 0 (see mbr_entries for what is and is not claimed)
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
    if kind == "ext_fs" and mbr_entries(head) is not None:
        notes.append("AMBIGUOUS: the first sector also looks like a DOS/MBR partition table; it is treated as a bare ext filesystem")
    if kind == "unknown" and head[510:512] == b"\x55\xaa" and any(head[446 + 16 * i + 4] == 0xEE for i in range(4)):
        notes.append("GPT protective MBR detected: GPT disks are NOT supported")
    if kind == "unknown" and head[510:512] == b"\x55\xaa" and mbr_entries(head) is None and (head[3:11] == b"NTFS    " or head[54:57] == b"FAT" or head[82:85] == b"FAT"):
        notes.append("FAT/NTFS boot sector detected: those filesystems are NOT supported")
    ext = os.path.splitext(original_filename)[1].lower() if original_filename else ""
    matches: Optional[bool] = None
    if ext and kind in _EXT:
        matches = ext in _EXT[kind]
        if not matches:
            notes.append(f"file extension {ext!r} does not match detected type {kind}")
    elif ext and kind == "unknown":
        notes.append("content does not match any known signature")
    return FileType(kind, _MIME[kind], f"identified by magic bytes: {kind}", st.st_size, matches, notes)
