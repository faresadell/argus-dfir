"""The Sleuth Kit `mmls` adapter (Phase 11): lists the partition table of ONE raw disk image whose sector 0 holds a DOS/MBR table.

Command (explicit argv, no shell, volume-system and image type forced so auto-detection cannot choose another driver):
    mmls -t dos -i raw <image>
What this adapter does: it records what `mmls` printed (rows with slot, start, end, length, description) and a quality record (`mmls:quality`)
that compares the listing with an independent read of the four primary entries of the MBR and says which checks fired. What it does NOT do:
it does not list the files inside any partition (an `ext_fs` image is the only filesystem input this project supports), it does not
support GPT, BSD/Sun/Mac labels, 4096-byte sectors, E01/other image containers, or deleted/hidden partitions.

Facts measured with the real tool (tests/fixtures/mmls, built by tests/support_mmls_fixtures.py) that drive the parser and the checks:
  * output is a fixed header ("DOS Partition Table", "Offset Sector: 0", "Units are in 512-byte sectors") and rows
    `NNN:  <slot>  <start>  <end>  <length>  <description>`; slot is `Meta` (table / extended container), `-------` (unallocated space) or
    `<table>:<entry>` (a partition); there is no machine-readable mode, so the text is parsed strictly and anything else is rejected;
  * a partition that starts beyond the end of the image, an invalid MBR signature and a truncated image are FATAL (exit 1, nothing on stdout);
  * two overlapping primary partitions are listed as two rows, exit 0, empty stderr; a table entry with type 0x83 and length 0 is silently
    NOT listed, exit 0, empty stderr; a partition whose end lies beyond the end of the image is listed normally. These are the cases the
    quality record exists for. Exit status 0 therefore proves only that mmls ran to the end without a fatal error.
The partition type (e.g. `0x83`) is a label stored in the table, not proof of what the partition contains.
Persisted observations (kind `metadata`): `mmls:header`, `mmls:row:NNN`, `mmls:summary`, `mmls:quality`; stderr text is kept as `mmls:warnings`.
The adapter never vendors Sleuth Kit; it runs the `mmls` named by ARGUS_MMLS_PATH or found on PATH. Licence: docs/LICENSE_MATRIX.md.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import tempfile

from ..errors import ToolUnavailableError
from .adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo
from .runner import Limits, RunResult, run_isolated
from .sleuthkit import EXIT_STATUS_MEANING, parse_version

MAX_ROWS = 512
MAX_VALUE_CHARS = 4096
_EXTENDED = (0x05, 0x0F, 0x85)
_ROW = re.compile(rb"^(\d{3}):\s+(Meta|-------|\d{3}:\d{3})\s+(\d{10})\s+(\d{10})\s+(\d{10})\s+(\S.*)$")
_HEADER_COLS = re.compile(rb"^\s+Slot\s+Start\s+End\s+Length\s+Description$")
_TYPE = re.compile(r"\(0x([0-9a-f]{2})\)$")
QUALITY_VALUES = ("no_issue_detected", "uncertain", "known_incomplete")


def _locate() -> str:
    configured = os.environ.get("ARGUS_MMLS_PATH") or shutil.which("mmls")
    if not configured:
        raise ToolUnavailableError("mmls (The Sleuth Kit) is not installed (set ARGUS_MMLS_PATH or put mmls on PATH)")
    path = os.path.realpath(configured)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ToolUnavailableError(f"mmls path is not an executable file: {configured}")
    return path


class MmlsFormatError(ValueError):
    pass


def parse_row(raw: bytes) -> dict:
    """One table row -> dict. Raises MmlsFormatError. Pure function."""
    m = _ROW.match(raw)
    if not m:
        raise MmlsFormatError("row does not match the mmls table format")
    idx, slot, start, end, length, desc = m.groups()
    slot_s, start_i, end_i, length_i = slot.decode("ascii"), int(start), int(end), int(length)
    try:
        desc_s = desc.decode("utf-8")
    except UnicodeDecodeError:
        raise MmlsFormatError("description is not valid UTF-8") from None
    if len(desc_s) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in desc_s):
        raise MmlsFormatError("description is too long or has control characters")
    if end_i < start_i or length_i != end_i - start_i + 1:
        raise MmlsFormatError("start/end/length are not consistent")
    row = {"index": int(idx), "slot": slot_s, "start_sector": start_i, "end_sector": end_i, "length_sectors": length_i, "description": desc_s}
    if slot_s == "Meta":
        row["kind"] = "meta"
    elif slot_s == "-------":
        row["kind"] = "unallocated"
    else:
        row["kind"] = "partition"
        row["table"], row["entry"] = (int(x) for x in slot_s.split(":"))
    t = _TYPE.search(desc_s)
    if t:
        row["type_code"] = int(t.group(1), 16)
    return row


def inspect_mbr(path: str) -> dict:
    """Independent read of the four primary entries at sector 0 (bounded read, struct unpack only)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            sec = f.read(512)
            parts = []
            if len(sec) == 512 and sec[510:512] == b"\x55\xaa":
                for i in range(4):
                    boot, typ, start, n = struct.unpack_from("<B3xB3xII", sec, 446 + 16 * i)
                    ext_magic = None
                    if typ == 0x83 and n > 0 and start * 512 + 1082 <= size:
                        f.seek(start * 512 + 1080)
                        ext_magic = f.read(2) == b"\x53\xef"
                    parts.append({"entry": i, "boot_flag": boot, "type_code": typ, "start_sector": start, "sectors": n, "ext_magic": ext_magic})
    except OSError as e:
        return {"readable": False, "error": f"could not read the image: {type(e).__name__}"}
    if not parts:
        return {"readable": False, "error": "sector 0 does not carry the 0x55AA MBR signature", "image_size_bytes": size}
    return {"readable": True, "image_size_bytes": size, "entries": parts}


def assess_quality(rows: list, mbr: dict, *, exit_code, stderr: str) -> dict:
    """Pure function. Severity: info / uncertain / incomplete (see sleuthkit.assess_quality). `no_issue_detected` is NOT a statement that
    the disk has no other partitions: mmls reads only the tables it can reach."""
    reasons: list = []

    def add(code, sev, detail):
        reasons.append({"code": code, "severity": sev, "detail": detail})

    add("sector_size_assumed_512", "info", "mmls reported 512-byte sectors; the image's real sector size is not checked (a 4096-byte-sector disk would be misdescribed)")
    parts = [r for r in rows if r["kind"] == "partition"]
    checks: dict = {"rows_recorded": len(rows), "partitions_listed": len(parts)}
    if stderr.strip():
        add("tool_warnings", "uncertain", "mmls wrote to stderr (kept in mmls:warnings)")
    if not mbr.get("readable"):
        add("mbr_unreadable", "uncertain", mbr.get("error", "unknown"))
    else:
        ents = mbr["entries"]
        used = [e for e in ents if e["type_code"] != 0 and e["type_code"] not in _EXTENDED and e["sectors"] > 0]
        primary = {(p["start_sector"], p["length_sectors"]) for p in parts if p.get("table") == 0}
        expected = {(e["start_sector"], e["sectors"]) for e in used}
        checks.update({"mbr_primary_partitions": len(used), "mbr_entries": ents})
        if primary != expected:
            miss, extra = sorted(expected - primary), sorted(primary - expected)
            add("table_disagreement", "incomplete", f"the MBR holds primary entries that mmls did not list {miss} / mmls listed entries the MBR does not hold {extra} "
                "(start sector, sectors)")
        for e in ents:
            if e["type_code"] != 0 and e["type_code"] not in _EXTENDED and e["sectors"] == 0:
                add("zero_length_entry", "uncertain", f"MBR entry {e['entry']} has type {e['type_code']:#04x} and length 0: mmls does not list it")
            if e["type_code"] in _EXTENDED:
                add("extended_partition", "uncertain", "an extended partition is present: its logical partitions come from mmls's own walk of the chain, which this "
                    "project did not validate independently (the chain, not the primary entries, can hide or invent partitions)")
        ranges = sorted((p["start_sector"], p["end_sector"], p["slot"]) for p in parts)
        for (s1, e1, a), (s2, e2, b) in zip(ranges, ranges[1:]):
            if s2 <= e1:
                add("partition_overlap", "uncertain", f"partitions {a} ({s1}-{e1}) and {b} ({s2}-{e2}) overlap")
        img_sectors = mbr["image_size_bytes"] // 512
        for p in parts:
            if p["end_sector"] >= img_sectors:
                add("partition_beyond_image", "uncertain", f"partition {p['slot']} ends at sector {p['end_sector']}, the image has {img_sectors} sectors: its content is incomplete")
        if mbr["image_size_bytes"] % 512:
            add("image_not_sector_aligned", "info", f"image size {mbr['image_size_bytes']} is not a multiple of 512")
        for e in ents:
            if e["type_code"] == 0x83 and e["sectors"] > 0 and e["ext_magic"] is False:
                add("linux_type_without_ext_magic", "info", f"MBR entry {e['entry']} is typed 0x83 (Linux) but has no ext superblock magic at its start: the type is a label, not proof of content")
    sev = {r["severity"] for r in reasons}
    quality = "known_incomplete" if "incomplete" in sev else "uncertain" if "uncertain" in sev else "no_issue_detected"
    return {"table_quality": quality, "completeness_verified": False, "exit_code": exit_code, "exit_status_meaning": EXIT_STATUS_MEANING,
            "reasons": reasons, "checks": checks,
            "not_covered": ["partitions not described by the MBR/extended chain (deleted, hidden, other tables)", "filesystem contents of any partition",
                            "GPT / other partitioning schemes", "sector sizes other than 512"]}


class SleuthKitMmlsAdapter(ToolAdapter):
    name = "sleuthkit_mmls"
    adapter_version = "1"
    supported_kinds = frozenset({"mbr_disk"})
    limits = Limits(timeout_s=60, cpu_s=60, memory_bytes=1024**3, max_output_bytes=1024**2)
    profile = "sleuthkit-mmls"
    license_note = "mixed per component (Apache-2.0 / CPL / IBM PL / GPLv2); run as a separate process; see docs/LICENSE_MATRIX.md"

    ARGS = ("-t", "dos", "-i", "raw")

    def probe(self) -> ToolInfo:
        path = _locate()
        with tempfile.TemporaryDirectory(prefix="argus-probe-") as d:
            r = run_isolated([path, "-V"], cwd=d, limits=Limits(timeout_s=20, cpu_s=20))
        version = parse_version(r.stdout)
        if r.exit_code != 0 or not version:
            raise ToolUnavailableError(f"mmls did not report a version (exit={r.exit_code}, stderr={r.stderr[:200]!r})")
        return ToolInfo(path, version, (path,))

    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        return [*info.argv_prefix, *self.ARGS, input_path]

    def container_argv(self, input_path: str) -> list:
        return ["/opt/mmls/mmls", *self.ARGS, input_path]

    def container_version_argv(self) -> list:
        return ["/opt/mmls/mmls", "-V"]

    @staticmethod
    def parse_version(stdout: bytes) -> str:
        return parse_version(stdout)

    def parse_with_input(self, result: RunResult, input_path: str, crosscheck=None):
        p = self.parse(result)
        if p.failed:
            return p
        rows = [json.loads(o.value_json) for o in p.observations if o.key.startswith("mmls:row:")]
        q = assess_quality(rows, inspect_mbr(input_path), exit_code=result.exit_code, stderr=result.stderr.decode("utf-8", "replace"))
        return ParsedOutput([*p.observations, ObservationData("metadata", "mmls:quality", json.dumps(q, sort_keys=True))], False, "", False)

    def parse(self, result: RunResult) -> ParsedOutput:
        warn = result.stderr.decode("utf-8", "replace").strip()
        if result.exit_code != 0:
            return ParsedOutput([], True, f"mmls exit code {result.exit_code}: {warn[:300]}")
        data = result.stdout
        if not data.strip():
            return ParsedOutput([], True, "mmls printed nothing")
        if not data.endswith(b"\n"):
            return ParsedOutput([], True, "mmls output does not end with a newline (cut off)")
        lines = data.split(b"\n")[:-1]
        if len(lines) < 6 or lines[0] != b"DOS Partition Table" or lines[1] != b"Offset Sector: 0" or lines[2] != b"Units are in 512-byte sectors" \
                or lines[3] != b"" or not _HEADER_COLS.match(lines[4]):
            return ParsedOutput([], True, "mmls header is not the expected DOS table header (scheme, offset sector 0, 512-byte sectors)")
        body = lines[5:]
        while body and body[-1] == b"":
            body.pop()
        if not body:
            return ParsedOutput([], True, "mmls listed no rows")
        if len(body) > MAX_ROWS:
            return ParsedOutput([], True, f"mmls listed more than {MAX_ROWS} rows")
        out = [ObservationData("metadata", "mmls:header", json.dumps({"scheme": "DOS", "offset_sector": 0, "sector_size_bytes": 512}, sort_keys=True))]
        for n, raw in enumerate(body):
            try:
                row = parse_row(raw)
            except MmlsFormatError as e:
                return ParsedOutput([], True, f"mmls row {n} rejected: {e}")
            if row["index"] != n:
                return ParsedOutput([], True, f"mmls row {n} rejected: index {row['index']} out of sequence")
            out.append(ObservationData("metadata", f"mmls:row:{n:03d}", json.dumps(row, sort_keys=True)))
        out.append(ObservationData("metadata", "mmls:summary", json.dumps({"rows_recorded": len(body), "scheme": "DOS"}, sort_keys=True)))
        if warn:
            out.append(ObservationData("tool_message", "mmls:warnings", json.dumps(warn[:MAX_VALUE_CHARS], ensure_ascii=False)))
        return ParsedOutput(out, False, "", False)
