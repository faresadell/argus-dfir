"""Evidence type classification from a file's first bytes. PURE and deterministic: no I/O, no tool. It reports what the SIGNATURE shows, nothing more:
the result chooses which analyses are worth planning; it is not a finding, and the analysis tools remain the authority (mmls decides whether a partition
table is really there, qpdf whether the PDF parses). `unknown` is a valid, honest answer and plans no type-specific tool."""
from __future__ import annotations

import re

from .parsers.mft import detect as _mft_detect
from .parsers.netconns import detect as _netconns_detect
from .parsers.proclist import detect as _proclist_detect
from .parsers.usnjrnl import detect as _usn_detect
from .parsers.cfb import detect as _cfb_detect
from .parsers.customdest import detect as _customdest_detect
from .parsers.ese import detect as _ese_detect
from .parsers.recyclebin import detect as _recycle_detect
from .parsers.schtask import detect as _task_detect
from .parsers.utmp import detect as _utmp_detect

HEAD_BYTES = 2048
SECTOR = 512
_FS_BOOT_MARKS = ((3, 8, b"NTFS    "), (3, 8, b"EXFAT   "), (3, 8, b"MSDOS5.0"), (3, 8, b"MSWIN4.1"), (82, 8, b"FAT32   "), (54, 8, b"FAT16   "),
                  (54, 8, b"FAT12   "))
EVIDENCE_TYPES = ("pdf", "disk_image", "pcap", "evtx", "registry_hive", "archive", "executable", "sqlite_db", "image", "filesystem_image", "linux_auth_log",
                  "windows_lnk", "windows_prefetch", "memory_image", "office_document", "linux_passwd", "linux_crontab", "linux_shell_history", "process_list", "network_connections", "linux_utmp", "cloud_audit_log",
                  "email_message", "email_mbox", "network_log", "ntfs_mft", "ntfs_usnjrnl", "windows_recycle_bin", "windows_scheduled_task", "ole_compound_file", "windows_custom_destinations", "windows_powershell_history", "ese_database", "unknown")

WINDOWS_TYPES = ("evtx", "registry_hive", "windows_lnk", "windows_prefetch", "ntfs_mft", "ntfs_usnjrnl", "windows_recycle_bin", "windows_scheduled_task", "ole_compound_file", "windows_custom_destinations", "windows_powershell_history", "ese_database")
LINUX_TYPES = ("linux_auth_log", "linux_passwd", "linux_crontab", "linux_shell_history", "process_list", "network_connections", "linux_utmp")
DOCUMENT_TYPES = ("pdf", "office_document", "image")
CLOUD_TYPES = ("cloud_audit_log",)
EMAIL_TYPES = ("email_message", "email_mbox")
NETLOG_TYPES = ("network_log",)


def _mbr_entries(sector: bytes) -> list:
    out = []
    for i in range(4):
        e = sector[446 + 16 * i: 462 + 16 * i]
        flag, ptype = e[0], e[4]
        start, length = int.from_bytes(e[8:12], "little"), int.from_bytes(e[12:16], "little")
        out.append({"index": i, "flag": flag, "type": ptype, "start_lba": start, "sectors": length})
    return out


_AUTH_LINE = re.compile(rb"^(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*|[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+(?:sshd|sudo|su|login|useradd|passwd|systemd-logind|CRON)(?:\[\d+\])?:\s", re.M)


def _sig(head: bytes, size: int):
    """Container/format signatures other than PDF and disk: (type, signature, detail) or None. Extension is never consulted."""
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") and len(head) >= 24:
        return "pcap", "pcap_magic", "libpcap global header"
    if head[:4] == b"\x0a\x0d\x0d\x0a" and head[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        return "pcap", "pcapng_section_header", "pcapng section header block"
    if head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == bytes.fromhex("0114020000000000c000000000000046"):
        return "windows_lnk", "lnk_header", "Shell Link header (CLSID 00021401-0000-0000-C000-000000000046)"
    if head[4:8] == b"SCCA" and int.from_bytes(head[:4], "little") in (17, 23, 26, 30) or head[:3] == b"MAM" and len(head) > 8 and head[3] == 4:
        return "windows_prefetch", "prefetch_header", "Windows Prefetch 'SCCA' header or MAM-compressed prefetch"
    if head[:4] == b"EMiL" or head[:8] in (b"PAGEDU64", b"PAGEDUMP"):
        return "memory_image", "memory_dump_header", "LiME ('EMiL') or Windows crash-dump ('PAGEDU64/PAGEDUMP') header; raw memory dumps without a header cannot be recognised by signature"
    if head[:8] == b"ElfFile\x00":
        return "evtx", "evtx_file_header", "'ElfFile' header (Windows event log)"
    if _cfb_detect(head):
        return "ole_compound_file", "cfb_header", "Compound File Binary header (D0CF11E0A1B11AE1, byte order FFFE): its kind (Jump List, legacy Office, MSI, ...) is decided from its streams by the analysing tool"
    if _task_detect(head):
        return "windows_scheduled_task", "task_scheduler_xml", "Task Scheduler task definition (XML <Task> in the 2004/02/mit/task namespace)"
    if _customdest_detect(head, size):
        return "windows_custom_destinations", "custom_destinations_header", "Custom destinations Jump List (format version 2 header, a known first category type, and an LNK entry or category footer 0xBABFFBAB in the first bytes)"
    if _recycle_detect(head, size):
        return "windows_recycle_bin", "recycle_bin_index", "Recycle Bin $I file (version 1 or 2 header, a valid deletion time and path, and the exact size its version implies)"
    if _utmp_detect(head, size):
        return "linux_utmp", "utmp_records", "glibc utmp/wtmp/btmp records (384-byte records, a valid first record, size a multiple of 384)"
    if _netconns_detect(head):
        return "network_connections", "argus_network_connections", "ARGUS network-connections snapshot ('argus.network_connections/1' JSON written by the endpoint agent from /proc/net)"
    if _proclist_detect(head):
        return "process_list", "argus_process_list", "ARGUS process-list snapshot ('argus.process_list/1' JSON written by the endpoint agent from /proc)"
    if _usn_detect(head):
        return "ntfs_usnjrnl", "usn_record", "USN_RECORD_V2/V3 at offset 0 (an extracted NTFS change journal $UsnJrnl:$J without its sparse region)"
    if _mft_detect(head[:1024]):
        return "ntfs_mft", "mft_file_record", "NTFS 'FILE' record header with a consistent update-sequence array at offset 0 (an extracted $MFT)"
    if _ese_detect(head):
        return "ese_database", "ese_header", "Extensible Storage Engine database header (signature 0x89ABCDEF at offset 4, format version 0x620): its kind (SRUM, WebCache, ...) is decided from its tables by the analysing tool"
    if head[:4] == b"regf":
        return "registry_hive", "regf_header", "'regf' header (Windows registry hive)"
    if head[:16] == b"SQLite format 3\x00":
        return "sqlite_db", "sqlite_header", "SQLite 3 database header"
    if head[:4] == b"PK\x03\x04" and int.from_bytes(head[26:28], "little") == 19 and head[30:49] == b"[Content_Types].xml":
        return "office_document", "ooxml_content_types", "zip whose first entry is '[Content_Types].xml' (OOXML package: docx/xlsx/pptx); not opened by the classifier"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or head[:2] == b"\x1f\x8b" or head[:6] == b"7z\xbc\xaf\x27\x1c" or head[257:262] == b"ustar":
        return "archive", "archive_magic", "zip / gzip / 7z / tar container signature (not opened)"
    if head[:4] == b"\x7fELF":
        return "executable", "elf_header", "ELF header"
    if head[:2] == b"MZ" and len(head) >= 64:
        pe = int.from_bytes(head[60:64], "little")
        if 64 <= pe <= len(head) - 4 and head[pe:pe + 4] == b"PE\x00\x00":
            return "executable", "pe_header", f"MZ header with PE signature at offset {pe}"
    if head[:3] == b"\xff\xd8\xff" or head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image", "image_magic", "JPEG or PNG signature"
    if size >= 1082 and len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return "filesystem_image", "ext_superblock_magic", "ext2/3/4 superblock magic 0xEF53 at offset 1080"
    if head and b"\x00" not in head[:512] and len(_AUTH_LINE.findall(head)) >= 2:
        return "linux_auth_log", "auth_log_lines", "at least two syslog-style sshd/sudo/login lines in the first 2 KiB"
    if head and b"\x00" not in head[:512]:
        from .parsers import cloudlogs
        c = cloudlogs.detect(head)
        if c:
            return c
        from .parsers import mailmsg, netlogs
        c = mailmsg.detect(head) or netlogs.detect(head)
        if c:
            return c
        from .parsers import pshistory
        c = pshistory.detect(head)
        if c:
            return c
    return _linux_text(head)


def _linux_text(head: bytes):
    from .parsers import linuxart
    return linuxart.detect(head)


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
    sig = _sig(head, size)
    if sig:
        return {"evidence_type": sig[0], "signature": sig[1], "detail": sig[2]}
    return {"evidence_type": "unknown", "signature": "none", "detail": "no supported signature in the first bytes"}
