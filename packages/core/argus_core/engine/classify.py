"""Evidence type classification from a file's first bytes. PURE and deterministic: no I/O, no tool. It reports what the SIGNATURE shows, nothing more:
the result chooses which analyses are worth planning; it is not a finding, and the analysis tools remain the authority (mmls decides whether a partition
table is really there, qpdf whether the PDF parses). `unknown` is a valid, honest answer and plans no type-specific tool."""
from __future__ import annotations

HEAD_BYTES = 2048
SECTOR = 512
_FS_BOOT_MARKS = ((3, 8, b"NTFS    "), (3, 8, b"EXFAT   "), (3, 8, b"MSDOS5.0"), (3, 8, b"MSWIN4.1"), (82, 8, b"FAT32   "), (54, 8, b"FAT16   "),
                  (54, 8, b"FAT12   "))
EVIDENCE_TYPES = ("pdf", "disk_image", "unknown")


def _mbr_entries(sector: bytes) -> list:
    out = []
    for i in range(4):
        e = sector[446 + 16 * i: 462 + 16 * i]
        flag, ptype = e[0], e[4]
        start, length = int.from_bytes(e[8:12], "little"), int.from_bytes(e[12:16], "little")
        out.append({"index": i, "flag": flag, "type": ptype, "start_lba": start, "sectors": length})
    return out


def classify_head(head: bytes, size: int) -> dict:
    """{evidence_type, signature, detail}. `signature` names exactly which bytes were matched (a fact the caller can re-check)."""
    pdf_at = head[:1024].find(b"%PDF-")
    if pdf_at >= 0:
        return {"evidence_type": "pdf", "signature": "pdf_header", "detail": f"'%PDF-' at offset {pdf_at}"}
    if size >= 2 * SECTOR and head[SECTOR:SECTOR + 8] == b"EFI PART":
        return {"evidence_type": "disk_image", "signature": "gpt_header", "detail": "'EFI PART' at LBA 1 (GPT header)"}
    if size >= SECTOR and len(head) >= SECTOR and head[510:512] == b"\x55\xaa":
        boot = head[:SECTOR]
        for off, n, mark in _FS_BOOT_MARKS:
            if boot[off:off + n] == mark:
                return {"evidence_type": "unknown", "signature": "filesystem_boot_sector",
                        "detail": f"0x55AA boot signature but a filesystem boot sector ({mark.decode().strip()}), not a partition table"}
        ents = _mbr_entries(boot)
        sane = [e for e in ents if e["type"] != 0 and e["sectors"] > 0 and e["flag"] in (0, 0x80)]
        if sane and all(e["flag"] in (0, 0x80) for e in ents if e["type"] != 0):
            return {"evidence_type": "disk_image", "signature": "mbr_partition_table",
                    "detail": f"0x55AA signature with {len(sane)} plausible partition entr{'y' if len(sane) == 1 else 'ies'}"}
    return {"evidence_type": "unknown", "signature": "none", "detail": "no supported signature in the first bytes"}
