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

import hashlib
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
# Phase 13: the body file's mode column is `<type from the DIRECTORY ENTRY>/<type from the INODE><9 permission characters>` (tsk_fs_name_print_mac /
# tsk_fs_meta_make_ls in sleuthkit-4.14.0). The two letters come from different structures and can disagree; both are kept.
_KIND = {"r": "file", "d": "directory", "l": "symlink", "V": "virtual", "v": "virtual", "-": "unknown"}
_SPECIAL = frozenset("pcbshw")                        # fifo, char device, block device, socket, shadow, whiteout
ALLOCATIONS = ("allocated_name", "unallocated_name", "unallocated_name_inode_reallocated", "ambiguous")
ORPHAN_DIR = "/$OrphanFiles"
_ORPHAN = re.compile(r"^/\$OrphanFiles/OrphanFile-(\d{1,20})$")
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
    suffix = ""
    for suf in _DELETED:
        if name.endswith(suf):
            name, suffix = name[: -len(suf)], suf
            break
    if suffix:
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
    entry.update(classify(entry, suffix))
    return entry


def _kind(ch: str) -> str:
    return _KIND.get(ch) or ("special" if ch in _SPECIAL else "unknown")


def classify(entry: dict, suffix: str) -> dict:
    """Phase 13: the states TSK's printed text supports, nothing more. Pure function (also used for observations recorded before Phase 13, whose
    `deleted_marker` / `printed_name` carry the same information).
      allocation `allocated_name`: no suffix, i.e. the DIRECTORY ENTRY is allocated. fls does not say whether the inode is allocated.
      `unallocated_name`: suffix ` (deleted)`: the directory entry is unallocated and the inode is not allocated (or has no readable metadata).
      `unallocated_name_inode_reallocated`: suffix ` (deleted-realloc)`: the entry is unallocated but its inode number is allocated NOW, so size,
      owner and times belong to whatever uses the inode today, not to the deleted name.
    Neither state establishes that file content exists or is recoverable."""
    mode = entry["mode"]
    name_kind, meta_kind = _kind(mode[0]), _kind(mode[2])
    alloc = {"": "allocated_name", " (deleted)": "unallocated_name", " (deleted-realloc)": "unallocated_name_inode_reallocated"}[suffix]
    out = {"name_type": name_kind, "meta_type": meta_kind, "allocation": alloc, "name_origin": "directory_entry"}
    ambiguity = []
    unavailable = (mode[2:] == "-" * 10 and entry["uid"] == 0 and entry["gid"] == 0 and entry["size"] == 0
                   and not any(k in entry for k in TIME_FIELDS))
    out["metadata"] = "unavailable" if unavailable else "available"
    if unavailable:
        out["metadata_attribution"] = "none"
        for k in ("uid", "gid", "size"):
            entry.pop(k)                                    # TSK prints zeros when it has no inode: not a statement about the file
    elif alloc == "unallocated_name_inode_reallocated":
        out["metadata_attribution"] = "reallocated_inode"
    elif alloc == "unallocated_name":
        out["metadata_attribution"] = "unallocated_inode"
    else:
        out["metadata_attribution"] = "inode_of_entry"
    if name_kind not in ("unknown",) and meta_kind not in ("unknown",) and name_kind != meta_kind:
        ambiguity.append("type_mismatch")
    if mode[2] == "-" and not unavailable:
        ambiguity.append("inode_type_unknown")
    if entry.get("link_ambiguous"):
        ambiguity.append("link_target_ambiguous")
    if entry["name_encoding"] != "utf-8":
        ambiguity.append("invalid_utf8_name")
    if ambiguity:
        out["ambiguity"] = ambiguity
    return out


def annotate_listing(entries: list) -> None:
    """Phase 13, whole-listing facts (mutates the entry dicts). (1) A TSK ORPHAN PLACEHOLDER is an unallocated inode that no directory entry reaches;
    TSK lists it as `/$OrphanFiles/OrphanFile-<inode>`. That name is TSK's own: it is NOT the file's name. It is recognised only when ALL of these
    hold: the path has exactly that shape, the number equals the inode, the name type is unknown, the entry is `unallocated_name`, and exactly one
    entry `/$OrphanFiles` of virtual type exists (a real directory with that name would not be virtual). (2) Parent: derived from the PRINTED paths of
    this listing, not reported by fls; resolved only when exactly one directory entry has the parent's path."""
    virt = [e for e in entries if e["path"] == ORPHAN_DIR and e["name_type"] == "virtual" and e["meta_type"] == "virtual"]
    for e in entries:
        m = _ORPHAN.match(e["path"])
        if m and len(virt) == 1 and int(m.group(1)) == e["inode"] and e["name_type"] == "unknown" and e["allocation"] == "unallocated_name":
            e["name_origin"] = "tsk_orphan_placeholder"
        elif e["path"].startswith(ORPHAN_DIR + "/"):
            e.setdefault("ambiguity", []).append("orphan_namespace_unconfirmed")
    dirs: dict = {}
    for e in entries:
        if e["meta_type"] == "directory" or e["name_type"] == "directory":
            dirs.setdefault(e["path"], []).append(e)
    for e in entries:
        if e["path"] == ORPHAN_DIR and e["name_type"] == "virtual":
            continue
        if e["name_origin"] == "tsk_orphan_placeholder":
            e["parent_resolution"] = "orphan_placeholder"
            continue
        parent = e["path"].rsplit("/", 1)[0] or "/"
        e["derived_parent_path"] = parent
        if parent == "/":
            e["parent_resolution"] = "root"
            continue
        cands = [d for d in dirs.get(parent, ()) if d is not e]
        if len(cands) == 1:
            e["parent_resolution"], e["derived_parent_inode"] = "unique_path_match", cands[0]["inode"]
        else:
            e["parent_resolution"] = "ambiguous_path_match" if cands else "not_in_listing"


# ---- cross-check (Phase 13): a SECOND, independent rendering of the same listing -------------------------------------------------------------
# `fls -l` prints the deletion flag (`*`) and the realloc flag as separate fields, not as a suffix of the name, so a file whose own name ends in
# " (deleted)" cannot be confused with a deleted one. Entry i of the long listing must describe entry i of the body listing.
_LONG = re.compile(rb"^([a-zA-Z\-])/([a-zA-Z\-]) (\* )?(\d{1,20})(\(realloc\))?:\t(.*)$", re.S)


def parse_long_line(raw: bytes) -> dict:
    m = _LONG.match(raw)
    if not m:
        raise BodyFileError("not a long-format fls line")
    fields = m.group(6).split(b"\t")
    if len(fields) != 8 or not all(re.fullmatch(rb"\d{1,20}", x) for x in fields[5:]):
        raise BodyFileError("long-format line without the expected 8 tab-separated fields")
    return {"name_char": m.group(1).decode(), "meta_char": m.group(2).decode(), "deleted": m.group(3) is not None, "inode": int(m.group(4)),
            "realloc": m.group(5) is not None, "path": fields[0].decode("utf-8", "backslashreplace")}


def apply_crosscheck(entries: list, total_body_lines: int, long_stdout: bytes) -> dict:
    """Compare the long listing with the recorded body entries; sets `crosscheck` (+ `crosscheck_detail`) on every entry and turns an entry whose
    flags disagree into `allocation: ambiguous`. Returns the listing-level record. Never raises on hostile output."""
    lines = long_stdout.split(b"\n")
    if not long_stdout.endswith(b"\n"):
        return _xc_unavailable(entries, "the long listing does not end with a newline (cut off)")
    lines = lines[:-1]
    if len(lines) != total_body_lines:
        return _xc_unavailable(entries, f"the long listing has {len(lines)} lines, the body listing {total_body_lines}")
    mismatches: list = []
    for i, e in enumerate(entries):
        try:
            L = parse_long_line(lines[i])
        except BodyFileError as err:
            e["crosscheck"], e["crosscheck_detail"] = "disagrees", f"long line {i + 1}: {err}"
            e["allocation"], e["metadata_attribution"] = "ambiguous", "none" if e["metadata"] == "unavailable" else "unverified"
            e.setdefault("ambiguity", []).append("flags_disagree")
            mismatches.append(i + 1)
            continue
        why = []
        if L["inode"] != e["inode"]:
            why.append("inode")
        if L["name_char"] != e["mode"][0] or L["meta_char"] != e["mode"][2]:
            why.append("types")
        if L["deleted"] != (e["allocation"] != "allocated_name"):
            why.append("deleted flag")
        if L["realloc"] != (e["allocation"] == "unallocated_name_inode_reallocated"):
            why.append("realloc flag")
        suffix_in_name = "printed_name" in e and L["path"] == e["printed_name"][1:] and not L["deleted"]
        if not e.get("link_ambiguous") and L["path"] != e["path"][1:] and not suffix_in_name:
            why.append("path")
        if why or suffix_in_name:
            e["crosscheck"], e["crosscheck_detail"] = "disagrees", "differs in " + ", ".join(why + (["deleted flag"] if suffix_in_name and "deleted flag" not in why else []))
            if suffix_in_name:    # the long listing carries the FULL printed text as the name and no deletion flag: the suffix may be part of the name
                e["path"] = e["printed_name"]
                e["crosscheck_detail"] += " (the long listing shows the full text as the name and no deletion flag: the suffix may be part of the file name)"
            e["allocation"], e["metadata_attribution"] = "ambiguous", "none" if e["metadata"] == "unavailable" else "unverified"
            e.setdefault("ambiguity", []).append("flags_disagree")
            mismatches.append(i + 1)
        else:
            e["crosscheck"] = "confirmed"
    return {"status": "disagreement" if mismatches else "confirmed", "compared": len(entries), "long_lines": len(lines),
            "mismatching_lines": mismatches[:20], "mismatch_count": len(mismatches)}


def _xc_unavailable(entries: list, why: str) -> dict:
    for e in entries:
        e["crosscheck"] = "not_available"
    return {"status": "not_available", "reason": why, "compared": 0}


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


def state_counts(entries: list) -> dict:
    """Counts per state for the `fls:states` observation and the report. Counts of what the tool printed; none of them says anything about content."""
    out = {"entries": len(entries), "allocation": {}, "name_origin": {}, "metadata": {}, "crosscheck": {}, "ambiguity": {}, "types": {}}
    for e in entries:
        for key, val in (("allocation", e["allocation"]), ("name_origin", e["name_origin"]), ("metadata", e["metadata"]),
                         ("crosscheck", e.get("crosscheck", "not_performed")), ("types", e["meta_type"])):
            out[key][val] = out[key].get(val, 0) + 1
        for a in e.get("ambiguity", ()):
            out["ambiguity"][a] = out["ambiguity"].get(a, 0) + 1
    out["content_recovered"] = 0                              # fls reads no file content; nothing here is a recovered file
    return out


def assess_quality(entries: list, sb: dict, *, truncated_by_cap: bool, exit_code, stderr: str, crosscheck=None) -> dict:
    """Result-quality record for one listing. Pure function. Severity: `info` (recorded, does not change the quality), `uncertain`, `incomplete`.
    quality = known_incomplete if any `incomplete`, else uncertain if any `uncertain`, else no_issue_detected (= none of THESE checks fired; it is
    NOT a statement of completeness)."""
    reasons: list = []

    def add(code, severity, detail):
        reasons.append({"code": code, "severity": severity, "detail": detail})

    # an `ambiguous` entry (its two renderings disagree) may be allocated: it is counted, so a disagreement never shows up as a missing inode
    reached = {e["inode"] for e in entries if e.get("type") != "virtual" and e.get("name_type") != "virtual"
               and (e["allocation"] in ("allocated_name", "ambiguous") if "allocation" in e else not e.get("deleted_marker"))}
    checks: dict = {"entries_recorded": len(entries), "allocated_inodes_reached": len(reached)}
    if crosscheck is not None:
        checks["crosscheck_status"] = crosscheck["status"]
        if crosscheck["status"] == "not_available":
            add("crosscheck_not_available", "uncertain", "the independent long-format comparison could not be made (" + crosscheck.get("reason", "") +
                "): allocation states rest on the name suffix alone")
        elif crosscheck["status"] == "disagreement":
            add("crosscheck_disagreement", "uncertain", f"{crosscheck['mismatch_count']} entry/entries differ between the two renderings of the same "
                "listing (those entries are `ambiguous`)")
    else:
        checks["crosscheck_status"] = "not_performed"          # no second rendering was compared: states rest on the name suffix alone (see fls:states)
    n_real = sum(1 for e in entries if e.get("allocation") == "unallocated_name_inode_reallocated")
    n_unal = sum(1 for e in entries if e.get("allocation") == "unallocated_name")
    if n_real or n_unal:
        checks.update({"unallocated_name_entries": n_unal, "reallocated_inode_entries": n_real})   # counts only: metadata, no content examined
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
    adapter_version = "3"
    supported_kinds = frozenset({"ext_fs"})
    limits = Limits(timeout_s=120, cpu_s=120, memory_bytes=2 * 1024**3, max_output_bytes=64 * 1024**2)
    profile = "sleuthkit-fls"
    license_note = "mixed per component (Apache-2.0 / CPL / IBM PL / GPLv2); run as a separate process; see docs/LICENSE_MATRIX.md"

    ARGS = ("-f", "ext", "-r", "-p", "-m", "/")
    CROSSCHECK_ARGS = ("-f", "ext", "-r", "-p", "-l")     # Phase 13: same traversal, long format (flags as separate fields)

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

    def crosscheck_container_argv(self, input_path: str):
        return ["/opt/fls/fls", *self.CROSSCHECK_ARGS, input_path]

    def crosscheck_build_argv(self, info: ToolInfo, input_path: str):
        return [*info.argv_prefix, *self.CROSSCHECK_ARGS, input_path]

    def _scan(self, result: RunResult):
        """Strict scan of the body listing -> (entries, total_lines, truncated, warning, error). At most MAX_ENTRIES entries are kept (the rest is still
        validated line by line); the whole stdout is bounded by the runner's output cap, never larger."""
        warn = result.stderr.decode("utf-8", "replace").strip()
        if result.exit_code != 0:
            return None, 0, False, warn, f"fls exit code {result.exit_code}: {warn[:300]}"
        data = result.stdout
        if not data.strip():
            return None, 0, False, warn, "fls printed no entries (an empty listing is not a valid result for a filesystem)"
        if not data.endswith(b"\n"):
            return None, 0, False, warn, "fls output does not end with a newline (cut off)"
        entries: list = []
        truncated = False
        total = 0
        for lineno, raw in enumerate(data.split(b"\n")[:-1], 1):
            total = lineno
            try:
                entry = parse_line(raw)
            except BodyFileError as e:
                return None, 0, False, warn, f"fls line {lineno} rejected: {e}"
            if len(entries) >= MAX_ENTRIES:
                truncated = True
                continue                                  # keep validating the remaining lines, record none
            if len(json.dumps(entry, ensure_ascii=False, sort_keys=True)) > MAX_VALUE_CHARS:
                return None, 0, False, warn, f"fls line {lineno}: entry larger than {MAX_VALUE_CHARS} characters"
            entries.append(entry)
        return entries, total, truncated, warn, ""

    def _observations(self, entries: list, truncated: bool, warn: str, extra: list) -> list:
        out = []
        for n, entry in enumerate(entries, 1):
            text = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            if len(text) > MAX_VALUE_CHARS:                # annotation can grow an entry: re-check the bound
                raise BodyFileError(f"entry {n} larger than {MAX_VALUE_CHARS} characters")
            out.append(ObservationData("metadata", f"fls:entry:{n:06d}", text))
        out.append(ObservationData("metadata", "fls:summary", json.dumps({"entries_recorded": len(entries), "truncated": truncated,
                                                                          "filesystem": "ext"}, sort_keys=True)))
        out.extend(extra)
        if warn:
            out.append(ObservationData("tool_message", "fls:warnings", json.dumps(warn[:MAX_VALUE_CHARS], ensure_ascii=False)))
        return out

    def parse_with_input(self, result: RunResult, input_path: str, crosscheck=None) -> ParsedOutput:
        """`parse` plus the Phase 11 `fls:quality` record (needs the superblock of the image itself) and the Phase 13 records: `fls:states` (counts per
        state) and `fls:crosscheck` (the independent long-format comparison; `crosscheck` is the RunResult of that second execution or None)."""
        entries, total, truncated, warn, error = self._scan(result)
        if error:
            return ParsedOutput([], True, error)
        annotate_listing(entries)
        xc = None
        if crosscheck is not None:
            xc = self._crosscheck_record(entries, total, crosscheck, truncated)
        q = assess_quality(entries, inspect_ext_superblock(input_path), truncated_by_cap=truncated, exit_code=result.exit_code,
                           stderr=warn, crosscheck=xc)
        extra = [ObservationData("metadata", "fls:quality", json.dumps(q, sort_keys=True)),
                 ObservationData("metadata", "fls:states", json.dumps(state_counts(entries), sort_keys=True))]
        if xc is not None:
            extra.append(ObservationData("metadata", "fls:crosscheck", json.dumps(xc, sort_keys=True)))
        try:
            return ParsedOutput(self._observations(entries, truncated, warn, extra), False, "", truncated)
        except BodyFileError as e:
            return ParsedOutput([], True, str(e))

    @staticmethod
    def _crosscheck_record(entries: list, total: int, xres: RunResult, truncated: bool) -> dict:
        base = {"argv": [str(a) for a in xres.argv], "exit_code": xres.exit_code, "stdout_sha256": hashlib.sha256(xres.stdout).hexdigest(),
                "stdout_bytes": len(xres.stdout)}
        if xres.timed_out or xres.output_limit or xres.signal is not None or xres.exit_code != 0:
            rec = _xc_unavailable(entries, f"the second execution did not finish normally (exit={xres.exit_code}, timed_out={xres.timed_out}, "
                                           f"output_limit={xres.output_limit}, signal={xres.signal})")
        else:
            rec = apply_crosscheck(entries, total, xres.stdout)
        if truncated and rec["status"] != "not_available":
            rec["note"] = "only the recorded entries were compared; the rest of a listing larger than the cap was not"
        return {**base, **rec}

    def parse(self, result: RunResult) -> ParsedOutput:
        entries, _total, truncated, warn, error = self._scan(result)
        if error:
            return ParsedOutput([], True, error)
        annotate_listing(entries)
        try:
            return ParsedOutput(self._observations(entries, truncated, warn, []), False, "", truncated)
        except BodyFileError as e:
            return ParsedOutput([], True, str(e))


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
