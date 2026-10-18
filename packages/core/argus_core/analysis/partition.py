"""Partition selection and the bounded, read-only partition view (Phase 12).

A job for the tool `sleuthkit_fls_partition` names ONE `disk_partition` artifact (produced by the `sleuthkit_mmls` workflow on a DOS/MBR image). Before
`fls` runs, the worker re-derives everything from the evidence COPY it is about to use; the artifact is only a request, never an authority:

  1. the artifact attributes are validated strictly (types, ranges, consistency start+length-1 == end, 512-byte sectors, scheme dos, primary table 0);
  2. the MBR in the copy is read again, independently of mmls, and the entry named by the artifact must carry exactly the same start and length;
  3. the partition must lie inside the evidence (checked with Python integers and explicit bounds; start beyond the end and end beyond the end are
     distinct rejections), must not touch sector 0, must not overlap ANY other non-empty MBR entry (extended containers included);
  4. the partition type must be 0x83 AND the first superblock of the partition must carry the ext magic 0xEF53 (the type code is a label, not proof);
  5. only then a view file holding exactly the partition's bytes is written (new file, O_EXCL, mode 0444); `fls` sees nothing else: it cannot read
     the neighbouring partitions or the MBR, and it needs no offset option. The original evidence and the working copy are only read.

Units: Sleuth Kit 4.14.0 `fls -o` counts SECTORS of the size given with `-b` (default 512), measured with the real tool in tests/integration/
test_partition_real.py: `fls -o <start_sector>` on the whole disk prints exactly what `fls` prints on the extracted view. The view makes the offset
irrelevant, so no user-controlled number ever reaches a command line.

Every rejection is a PartitionRejected with a stable machine code (listed in REJECTION_CODES and documented in docs/spec/ANALYSIS.md).
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass

SECTOR = 512
MAX_SECTORS = 2**48                       # far above any real disk; keeps every product below 2**57
MAX_VIEW_BYTES = 8 * 1024**3              # the view is a copy: bounded by what the worker is willing to write
CHUNK = 1024 * 1024
EXTENDED_TYPES = (0x05, 0x0F, 0x85)
SUPPORTED_TYPE = 0x83

REJECTION_CODES = {
    "bad_partition_metadata": "an attribute is missing, has the wrong type, is out of range or is inconsistent",
    "unsupported_scheme_or_sector_size": "only the DOS scheme with 512-byte sectors is supported",
    "logical_partition_unsupported": "only primary partitions (table 0, entries 0-3) are supported",
    "partition_in_mbr": "the partition starts at sector 0",
    "partition_start_beyond_evidence": "the partition starts at or beyond the end of the evidence",
    "partition_end_beyond_evidence": "the partition ends beyond the end of the evidence",
    "partition_too_large": "the partition is larger than the view limit",
    "mbr_unreadable": "the copy has no valid MBR at sector 0",
    "mbr_mismatch": "the MBR of the evidence does not describe this partition",
    "overlapping_partitions": "the partition overlaps another entry of the table",
    "unsupported_partition_type": "the partition type is not 0x83",
    "not_ext_filesystem": "no ext superblock magic at the start of the partition",
    "evidence_read_failed": "the evidence copy could not be read completely",
}


class PartitionRejected(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        assert code in REJECTION_CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class PartitionSelection:
    artifact_id: str
    table: int
    entry: int
    slot: str
    type_code: int
    start_sector: int
    length_sectors: int
    end_sector: int
    start_byte: int
    length_bytes: int
    evidence_size_bytes: int

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _int(attrs: dict, key: str, lo: int, hi: int) -> int:
    v = attrs.get(key)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise PartitionRejected("bad_partition_metadata", f"{key} must be an integer in {lo}..{hi}")
    return v


def validate_attrs(attrs) -> dict:
    """Strict validation of the `disk_partition` attributes. Returns plain ints. Pure function (also used at submission time)."""
    if not isinstance(attrs, dict):
        raise PartitionRejected("bad_partition_metadata", "attributes are not an object")
    if attrs.get("scheme") != "dos" or attrs.get("sector_size_bytes") != SECTOR or isinstance(attrs.get("sector_size_bytes"), bool):
        raise PartitionRejected("unsupported_scheme_or_sector_size", f"scheme={attrs.get('scheme')!r} sector_size={attrs.get('sector_size_bytes')!r}")
    table = _int(attrs, "table", 0, 255)
    entry = _int(attrs, "entry", 0, 255)
    if table != 0 or entry > 3:
        raise PartitionRejected("logical_partition_unsupported", f"table {table} entry {entry}")
    start = _int(attrs, "start_sector", 0, MAX_SECTORS)
    length = _int(attrs, "length_sectors", 1, MAX_SECTORS)
    end = _int(attrs, "end_sector", 0, 2 * MAX_SECTORS)
    if start + length - 1 != end:
        raise PartitionRejected("bad_partition_metadata", "start_sector + length_sectors - 1 != end_sector")
    return {"table": table, "entry": entry, "start_sector": start, "length_sectors": length, "end_sector": end,
            "type_code": _int(attrs, "type_code", 0, 255)}


def _read_mbr(path: str) -> list:
    try:
        with open(path, "rb") as f:
            sec = f.read(SECTOR)
    except OSError as e:
        raise PartitionRejected("evidence_read_failed", type(e).__name__) from None
    if len(sec) != SECTOR or sec[510:512] != b"\x55\xaa":
        raise PartitionRejected("mbr_unreadable", "no 0x55AA signature at sector 0")
    return [struct.unpack_from("<B3xB3xII", sec, 446 + 16 * i) for i in range(4)]       # (boot, type, start, sectors)


def resolve(artifact_id: str, attrs, evidence_path: str) -> PartitionSelection:
    """Validate the request against the actual evidence file. Reads 512 bytes at the start and 2 bytes at the partition start; nothing else."""
    a = validate_attrs(attrs)
    try:
        size = os.stat(evidence_path).st_size
    except OSError as e:
        raise PartitionRejected("evidence_read_failed", type(e).__name__) from None
    start, length, end = a["start_sector"], a["length_sectors"], a["end_sector"]
    if start == 0:
        raise PartitionRejected("partition_in_mbr")
    start_b, length_b = start * SECTOR, length * SECTOR
    if start_b >= size:
        raise PartitionRejected("partition_start_beyond_evidence", f"starts at byte {start_b}, evidence has {size}")
    if start_b + length_b > size:
        raise PartitionRejected("partition_end_beyond_evidence", f"ends at byte {start_b + length_b}, evidence has {size}")
    if length_b > MAX_VIEW_BYTES:
        raise PartitionRejected("partition_too_large", f"{length_b} bytes")
    entries = _read_mbr(evidence_path)
    boot, typ, e_start, e_len = entries[a["entry"]]
    if (e_start, e_len, typ) != (start, length, a["type_code"]):
        raise PartitionRejected("mbr_mismatch", f"entry {a['entry']} of the MBR holds start={e_start} sectors={e_len} type={typ:#04x}")
    for i, (_b, t, s, n) in enumerate(entries):
        if i == a["entry"] or t == 0 or n == 0:
            continue
        if s <= end and start <= s + n - 1:
            raise PartitionRejected("overlapping_partitions", f"entry {i} ({s}..{s + n - 1}) overlaps {start}..{end}")
    if typ in EXTENDED_TYPES:
        raise PartitionRejected("logical_partition_unsupported", "extended container")
    if typ != SUPPORTED_TYPE:
        raise PartitionRejected("unsupported_partition_type", f"type {typ:#04x}")
    try:
        with open(evidence_path, "rb") as f:
            f.seek(start_b + 1080)
            magic = f.read(2)
    except OSError as e:
        raise PartitionRejected("evidence_read_failed", type(e).__name__) from None
    if magic != b"\x53\xef":
        raise PartitionRejected("not_ext_filesystem", "superblock magic 0xEF53 not found at the start of the partition")
    return PartitionSelection(artifact_id, a["table"], a["entry"], f"{a['table']:03d}:{a['entry']:03d}", typ, start, length, end,
                              start_b, length_b, size)


def make_view(evidence_path: str, sel: PartitionSelection, dest_path: str) -> str:
    """Write exactly sel.length_bytes bytes from sel.start_byte into a NEW file (never overwrites), mode 0444. Returns its sha256."""
    h = hashlib.sha256()
    left = sel.length_bytes
    try:
        with open(evidence_path, "rb") as src, open(dest_path, "xb") as dst:
            if os.fstat(src.fileno()).st_size < sel.start_byte + sel.length_bytes:
                raise PartitionRejected("partition_end_beyond_evidence", "the evidence changed size")
            src.seek(sel.start_byte)
            while left:
                blk = src.read(min(CHUNK, left))
                if not blk:
                    raise PartitionRejected("evidence_read_failed", "short read")
                h.update(blk)
                dst.write(blk)
                left -= len(blk)
    except OSError as e:
        raise PartitionRejected("evidence_read_failed", type(e).__name__) from None
    os.chmod(dest_path, 0o444)
    return h.hexdigest()
