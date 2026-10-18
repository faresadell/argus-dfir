"""The Sleuth Kit `fls` adapter (Phase 10): lists the directory tree of ONE raw ext2/3/4 filesystem image, allocated and deleted entries,
with the four filesystem timestamps, without mounting anything.

Command (explicit argv, no shell, filesystem type forced so auto-detection cannot choose another driver):
    fls -f ext -r -p -m / <image>
`-m /` prints the "body file" format: `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime` (times are epoch seconds). Facts about
that format that were observed with the real tool (tests/fixtures/sleuthkit) and drive the parser:
  * the name can contain `|` (a file really named `odd|name dir` was listed), so each line is split from the RIGHT: the nine trailing
    fields are fixed and only the head (`MD5|name`) is split on its first `|`;
  * the MD5 column is `0` because no hashing was requested; anything else is treated as malformed;
  * control characters in names are printed by TSK as `^` (lossy, cannot be undone); names that are not valid UTF-8 are printed as raw bytes;
  * unallocated entries get the suffix ` (deleted)` appended to the name, symlinks ` -> target`; an allocated entry whose own name happens to end
    the same way cannot be told apart (documented limitation, surfaced as `deleted_marker`, never as a verified state);
  * a time of 0 means "not recorded by this filesystem" (e.g. crtime on ext2/3); a genuine 1970-01-01 is indistinguishable and is omitted;
  * a truncated or partly destroyed image can still list a partial tree with exit code 0 and an EMPTY stderr: measured in Phase 11 (tests/fixtures/
    sleuthkit): a zeroed directory block silently drops its entries, a zeroed root directory lists nothing but `$OrphanFiles`, both exit 0.
    Exit status 0 therefore establishes ONLY that fls ran to the end without a fatal error. It does not establish that the listing is complete,
    that names are intact, or that any timestamp is right. See `assess_quality` and docs/spec/ANALYSIS.md ("What exit 0 does and does not establish").
The parser REJECTS the whole output (run `failed`) on any line that does not fit the format; it never skips a line silently.

Persisted observations (kind `metadata`): `fls:entry:<n>` one JSON object per entry, `fls:summary`, and `fls:warnings` (kind tool_message).
The complete raw stdout is kept by the worker as the run's raw output. The adapter never vendors Sleuth Kit; it runs the `fls` named by
ARGUS_FLS_PATH or found on PATH. Licence: see docs/LICENSE_MATRIX.md (mixed, per component; `fls` is run as a separate process).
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

MAX_ENTRIES = 10000
MAX_VALUE_CHARS = 8192
_VERSION = re.compile(r"^The Sleuth Kit ver (\d+\.\d+\.\d+)\s*$")
_MODE = re.compile(r"^[a-zA-Z\-]/[a-zA-Z\-]{10}$")
_INT = re.compile(r"^\d{1,20}$")
_SIGNED = re.compile(r"^-?\d{1,20}$")
_DELETED = (" (deleted-realloc)", " (deleted)")
TYPES = {"r": "file", "d": "directory", "l": "symlink", "V": "virtual"}
TIME_FIELDS = ("atime", "mtime", "ctime", "crtime")


def _locate() -> str:
    configured = os.environ.get("ARGUS_FLS_PATH") or shutil.which("fls")
    if not configured:
        raise ToolUnavailableError("fls (The Sleuth Kit) is not installed (set ARGUS_FLS_PATH or put fls on PATH)")
    path = os.path.realpath(configured)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ToolUnavailableError(f"fls path is not an executable file: {configured}")
    return path


def parse_version(stdout: bytes) -> str:
    """`fls -V` prints 'The Sleuth Kit ver X.Y.Z'."""
    first = stdout.decode("utf-8", "replace").splitlines()[0] if stdout.strip() else ""
    m = _VERSION.match(first.strip())
    return m.group(1) if m else ""


class BodyFileError(ValueError):
    pass


def parse_line(raw: bytes) -> dict:
    """One body-file line (without newline) -> entry dict. Raises BodyFileError. Pure function, used by the adapter and the tests."""
    parts = raw.rsplit(b"|", 9)
    if len(parts) != 10:
        raise BodyFileError("fewer than 11 fields")
    head, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = parts
    md5, sep, name_b = head.partition(b"|")
    if not sep or md5 != b"0":
        raise BodyFileError("MD5 column is not 0 (no hashing was requested)")
    try:
        fields = [x.decode("ascii") for x in (inode, mode, uid, gid, size, atime, mtime, ctime, crtime)]
    except UnicodeDecodeError:
        raise BodyFileError("non-ASCII in a numeric field") from None
    inode_s, mode_s, uid_s, gid_s, size_s, *times = fields
    if not (_INT.match(inode_s) and _MODE.match(mode_s) and _INT.match(uid_s) and _INT.match(gid_s) and _INT.match(size_s)
            and all(_SIGNED.match(t) for t in times)):
        raise BodyFileError("a fixed field has an unexpected format")
    entry: dict = {"inode": int(inode_s), "mode": mode_s, "type": TYPES.get(mode_s[0], "other"), "uid": int(uid_s), "gid": int(gid_s),
                   "size": int(size_s)}
    for k, t in zip(TIME_FIELDS, times):
        v = int(t)
        if abs(v) > 2**40:
            raise BodyFileError(f"{k} out of range")
        if v != 0:
            entry[k] = v                                   # 0 = not recorded: omitted, never replaced by a value
    try:
        name = name_b.decode("utf-8")
        entry["name_encoding"] = "utf-8"
    except UnicodeDecodeError:
        name = name_b.decode("utf-8", "backslashreplace")
        entry["name_encoding"] = "invalid_utf8_escaped"
    printed = name
    deleted = False
    for suf in _DELETED:
        if name.endswith(suf):
            name, deleted = name[: -len(suf)], True
            break
    if deleted:
        entry["deleted_marker"] = True
    if entry["type"] == "symlink" and name.count(" -> ") == 1:
        name, entry["link_target"] = name.split(" -> ")
    elif entry["type"] == "symlink" and " -> " in name:
        entry["link_ambiguous"] = True
    if not name.startswith("/"):
        raise BodyFileError("path does not start with /")
    entry["path"] = name
    if name != printed:
        entry["printed_name"] = printed                   # exactly what TSK printed, kept because the suffix/target split is an interpretation
    return entry


# ---- result quality (Phase 11) ------------------------------------------------------------------------------------------------------------
# ARGUS never labels a listing "complete": fls has no completeness check and exit 0 proves little. What it CAN do is run checks of its own that
# are deterministic and documented, and say which ones fired. `completeness_verified` is therefore always false.
QUALITY_VALUES = ("no_issue_detected", "uncertain", "known_incomplete")
_INCOMPAT_NAMES = {0x1: "compression", 0x2: "filetype", 0x4: "needs_recovery", 0x8: "journal_dev", 0x10: "meta_bg", 0x40: "extents",
                   0x80: "64bit", 0x100: "mmp", 0x200: "flex_bg", 0x400: "ea_inode", 0x1000: "dirdata", 0x2000: "csum_seed",
                   0x4000: "largedir", 0x8000: "inline_data", 0x10000: "encrypt", 0x20000: "casefold"}
# features this project has NOT exercised against a real image: a listing of such an image is reported `uncertain`, not trusted silently
_UNVALIDATED = {0x1, 0x8, 0x400, 0x1000, 0x4000, 0x8000, 0x10000, 0x20000}
EXIT_STATUS_MEANING = ("fls ran to the end without a fatal error. It does NOT establish that the listing is complete, that every directory was "
                       "readable, that names are intact or that any timestamp is correct.")


def inspect_ext_superblock(path: str) -> dict:
    """Facts from the ext superblock (bytes 1024..2047) and the file size. Bounded read, struct unpack only; never raises on hostile content."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            f.seek(1024)
            sb = f.read(1024)
    except OSError as e:
        return {"readable": False, "error": f"could not read the image: {type(e).__name__}"}
    if len(sb) < 1024:
        return {"readable": False, "error": "image shorter than 2048 bytes", "image_size_bytes": size}
    magic = struct.unpack_from("<H", sb, 56)[0]
    if magic != 0xEF53:
        return {"readable": False, "error": "superblock magic is not 0xEF53", "image_size_bytes": size}
    inodes, blocks_lo = struct.unpack_from("<2I", sb, 0)
    free_inodes, log_bs = struct.unpack_from("<I", sb, 16)[0], struct.unpack_from("<I", sb, 24)[0]
    state, = struct.unpack_from("<H", sb, 58)
    rev, = struct.unpack_from("<I", sb, 76)
    first_ino = struct.unpack_from("<I", sb, 84)[0] if rev >= 1 else 11
    compat, incompat, ro_compat = struct.unpack_from("<3I", sb, 92)
    blocks = blocks_lo | ((struct.unpack_from("<I", sb, 336)[0] << 32) if incompat & 0x80 else 0)
    if log_bs > 6 or free_inodes > inodes or not 1 <= first_ino <= max(inodes, 1) or blocks == 0:
        return {"readable": False, "error": "superblock fields are inconsistent (block size, inode counters or block count)",
                "image_size_bytes": size}
    names = [n for bit, n in sorted(_INCOMPAT_NAMES.items()) if incompat & bit]
    unknown = incompat & ~sum(_INCOMPAT_NAMES)
    return {"readable": True, "image_size_bytes": size, "block_size": 1024 << log_bs, "blocks_count": blocks,
            "declared_size_bytes": blocks * (1024 << log_bs), "inodes_count": inodes, "free_inodes_count": free_inodes, "first_ino": first_ino,
            "revision": rev, "state": state, "feature_compat": compat, "feature_incompat": incompat, "feature_ro_compat": ro_compat,
            "incompat_names": names, "incompat_unknown_mask": unknown}


def assess_quality(entries: list, sb: dict, *, truncated_by_cap: bool, exit_code, stderr: str) -> dict:
    """Result-quality record for one listing. Pure function. Severity: `info` (recorded, does not change the quality), `uncertain`, `incomplete`.
    quality = known_incomplete if any `incomplete`, else uncertain if any `uncertain`, else no_issue_detected (= none of THESE checks fired; it is
    NOT a statement of completeness)."""
    reasons: list = []

    def add(code, severity, detail):
        reasons.append({"code": code, "severity": severity, "detail": detail})

    reached = {e["inode"] for e in entries if e.get("type") != "virtual" and not e.get("deleted_marker")}
    checks: dict = {"entries_recorded": len(entries), "allocated_inodes_reached": len(reached)}
    if truncated_by_cap:
        add("listing_truncated_by_cap", "incomplete", f"more than {MAX_ENTRIES} entries: the rest were validated but not recorded")
    orphans = sum(1 for e in entries if e.get("path", "").startswith("/$OrphanFiles/"))
    if orphans:
        checks["orphan_entries"] = orphans
        add("orphan_entries", "uncertain", f"{orphans} unallocated inode(s) are listed under /$OrphanFiles without their original name or "
            "directory (their directory entry is gone or unreachable); their paths are TSK's placeholders, not real paths")
    if stderr.strip():
        add("tool_warnings", "uncertain", "fls wrote to stderr (kept in fls:warnings)")
    if not sb.get("readable"):
        add("superblock_unreadable", "uncertain", sb.get("error", "unknown"))
    else:
        used, reserved = sb["inodes_count"] - sb["free_inodes_count"], sb["first_ino"] - 1
        expected = used - reserved
        checks.update({"inodes_in_use_per_superblock": used, "reserved_inodes": reserved, "expected_reachable_inodes": expected})
        if not truncated_by_cap:
            if len(reached) < expected:
                add("inode_shortfall", "incomplete", f"the superblock counts {expected} allocated non-reserved inodes, the listing reaches "
                    f"{len(reached)}: {expected - len(reached)} allocated inode(s) are not in the listing (unreadable directory, orphaned inode, "
                    "or stale counters)")
            elif len(reached) > expected:
                add("inode_excess", "uncertain", f"the listing reaches {len(reached)} allocated inodes but the superblock counts {expected} "
                    "(stale counters, or allocated-looking entries that are not allocated)")
        if sb["image_size_bytes"] < sb["declared_size_bytes"]:
            add("image_shorter_than_declared", "uncertain", f"image is {sb['image_size_bytes']} bytes, the superblock declares "
                f"{sb['declared_size_bytes']}: content beyond the end is missing (the listing itself can still be complete)")
        elif sb["image_size_bytes"] > sb["declared_size_bytes"]:
            add("image_longer_than_declared", "info", f"image is {sb['image_size_bytes']} bytes, the superblock declares {sb['declared_size_bytes']}")
        if sb["feature_incompat"] & 0x4:
            add("journal_needs_recovery", "uncertain", "the filesystem has an unreplayed journal: fls reads the on-disk state without replaying it")
        if sb["state"] & 0x2:
            add("fs_error_state", "uncertain", "the superblock records that the filesystem has errors")
        if sb["state"] & 0x4:
            add("orphan_processing", "uncertain", "the superblock records orphan inode processing in progress")
        flagged = [n for bit, n in _INCOMPAT_NAMES.items() if sb["feature_incompat"] & bit and bit in _UNVALIDATED]
        if flagged or sb["incompat_unknown_mask"]:
            add("feature_not_validated", "uncertain", f"incompat features {flagged} / unknown mask {sb['incompat_unknown_mask']:#x} were never "
                "exercised against a real image by this project")
        checks["superblock"] = {k: sb[k] for k in ("image_size_bytes", "declared_size_bytes", "block_size", "inodes_count", "free_inodes_count",
                                                  "first_ino", "revision", "state", "feature_incompat", "incompat_names")}
    sev = {r["severity"] for r in reasons}
    quality = "known_incomplete" if "incomplete" in sev else "uncertain" if "uncertain" in sev else "no_issue_detected"
    return {"listing_quality": quality, "completeness_verified": False, "exit_code": exit_code, "exit_status_meaning": EXIT_STATUS_MEANING,
            "reasons": reasons, "checks": checks}


class SleuthKitFlsAdapter(ToolAdapter):
    name = "sleuthkit"
    adapter_version = "2"
    supported_kinds = frozenset({"ext_fs"})
    limits = Limits(timeout_s=120, cpu_s=120, memory_bytes=2 * 1024**3, max_output_bytes=64 * 1024**2)
    profile = "sleuthkit-fls"
    license_note = "mixed per component (Apache-2.0 / CPL / IBM PL / GPLv2); run as a separate process; see docs/LICENSE_MATRIX.md"

    ARGS = ("-f", "ext", "-r", "-p", "-m", "/")

    def probe(self) -> ToolInfo:
        path = _locate()
        with tempfile.TemporaryDirectory(prefix="argus-probe-") as d:
            r = run_isolated([path, "-V"], cwd=d, limits=Limits(timeout_s=20, cpu_s=20))
        version = parse_version(r.stdout)
        if r.exit_code != 0 or not version:
            raise ToolUnavailableError(f"fls did not report a version (exit={r.exit_code}, stderr={r.stderr[:200]!r})")
        return ToolInfo(path, version, (path,))

    def build_argv(self, info: ToolInfo, input_path: str) -> list[str]:
        return [*info.argv_prefix, *self.ARGS, input_path]

    def container_argv(self, input_path: str) -> list:
        return ["/opt/fls/fls", *self.ARGS, input_path]

    def container_version_argv(self) -> list:
        return ["/opt/fls/fls", "-V"]

    @staticmethod
    def parse_version(stdout: bytes) -> str:
        return parse_version(stdout)

    def parse_with_input(self, result: RunResult, input_path: str) -> ParsedOutput:
        """`parse` plus the `fls:quality` observation (see assess_quality), which needs the superblock of the image itself."""
        p = self.parse(result)
        if p.failed:
            return p
        entries = [json.loads(o.value_json) for o in p.observations if o.key.startswith("fls:entry:")]
        q = assess_quality(entries, inspect_ext_superblock(input_path), truncated_by_cap=p.truncated, exit_code=result.exit_code,
                           stderr=result.stderr.decode("utf-8", "replace"))
        return ParsedOutput([*p.observations, ObservationData("metadata", "fls:quality", json.dumps(q, sort_keys=True))], False, "", p.truncated)

    def parse(self, result: RunResult) -> ParsedOutput:
        warn = result.stderr.decode("utf-8", "replace").strip()
        if result.exit_code != 0:
            return ParsedOutput([], True, f"fls exit code {result.exit_code}: {warn[:300]}")
        data = result.stdout
        if not data.strip():
            return ParsedOutput([], True, "fls printed no entries (an empty listing is not a valid result for a filesystem)")
        if not data.endswith(b"\n"):
            return ParsedOutput([], True, "fls output does not end with a newline (cut off)")
        out: list[ObservationData] = []
        truncated = False
        n = 0
        for lineno, raw in enumerate(data.split(b"\n")[:-1], 1):
            try:
                entry = parse_line(raw)
            except BodyFileError as e:
                return ParsedOutput([], True, f"fls line {lineno} rejected: {e}")
            if n >= MAX_ENTRIES:
                truncated = True
                continue                                  # keep validating the remaining lines, record none
            n += 1
            text = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            if len(text) > MAX_VALUE_CHARS:
                return ParsedOutput([], True, f"fls line {lineno}: entry larger than {MAX_VALUE_CHARS} characters")
            out.append(ObservationData("metadata", f"fls:entry:{n:06d}", text))
        out.append(ObservationData("metadata", "fls:summary", json.dumps({"entries_recorded": n, "truncated": truncated, "filesystem": "ext"},
                                                                          sort_keys=True)))
        if warn:
            out.append(ObservationData("tool_message", "fls:warnings", json.dumps(warn[:MAX_VALUE_CHARS], ensure_ascii=False)))
        return ParsedOutput(out, False, "", truncated)


class SleuthKitPartitionFlsAdapter(SleuthKitFlsAdapter):
    """Phase 12: the SAME `fls` invocation, but on a bounded read-only VIEW holding exactly one validated ext partition of a DOS/MBR disk image
    (see partition.py). The view is a separate file, so no offset option exists: the command line is identical to the whole-image one. The kind it
    accepts is the disk (`mbr_disk`); the worker, not this class, resolves the partition and builds the view. Parsing and result-quality checks are
    inherited unchanged and run against the view (its superblock and its size, i.e. the partition's size)."""
    name = "sleuthkit_fls_partition"
    supported_kinds = frozenset({"mbr_disk"})
    profile = "sleuthkit-fls-partition"
    partition_input = True
    VIEW_NAME = "partition.img"
