"""Normalized artifact model, schema version 6 (2 added `filesystem_timestamp` and the basis `epoch_utc`; 3 added its attribute `listing`, the quality of the filesystem listing it came from; 4 added `disk_partition`; 5 added the partition attributes of `filesystem_timestamp`; 6 added `filesystem_entry` and the state attributes of `filesystem_timestamp`).

An artifact is ONE normalized statement derived from recorded evidence ("this record says X"), never a conclusion. Rules:
  * Only the attribute names listed per type exist; unknown names are refused (no invented fields). A value that is not known is
    OMITTED, never filled with a default, "unknown" or a guess.
  * Values are validated strictly (type, range, format); a value that does not validate makes the whole artifact invalid (the
    normalizer must then emit nothing for that record, and the raw observation stays available unchanged).
  * `raw` keeps the verbatim source observations (key + JSON value). `time` keeps the original timestamp text, the UTC value only
    when the source states the offset, and the basis (see timeutil).
  * `fingerprint` hashes (type, identity attributes) so duplicates are detectable; it is NOT an identity claim across cases.
Adding a type or attribute = new `SCHEMA_VERSION`; old rows keep the version they were written with. Each type records the version that
introduced it (`since`); `schema_version` of a row, its fingerprint and therefore the ids of EXISTING types do not change when the global
version is bumped (otherwise a recompute would collide with the stored rows: "artifact id exists with different content").
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..errors import ValidationError
from .timeutil import BASES

SCHEMA_VERSION = 6
_NS = uuid.UUID("6b1d1e8e-5a8c-4b0e-9a55-0a4c1e6f8d11")   # fixed: ids are reproducible across runs and hosts
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HEX = {"sha256": re.compile(r"^[0-9a-f]{64}$"), "sha1": re.compile(r"^[0-9a-f]{40}$"), "md5": re.compile(r"^[0-9a-f]{32}$")}


def _text(maxlen: int) -> Callable[[Any], str]:
    def v(x):
        if not isinstance(x, str) or not x.strip() or len(x) > maxlen or _CTRL.search(x):
            raise ValidationError(f"text 1..{maxlen} chars without control characters required")
        return x
    return v


def _int(lo: int, hi: int) -> Callable[[Any], int]:
    def v(x):
        if isinstance(x, bool) or not isinstance(x, int) or not lo <= x <= hi:
            raise ValidationError(f"integer {lo}..{hi} required")
        return x
    return v


def _hex(kind: str) -> Callable[[Any], str]:
    def v(x):
        if not isinstance(x, str) or not _HEX[kind].match(x):
            raise ValidationError(f"lowercase hex {kind} required")
        return x
    return v


def _ip(x: Any) -> str:
    try:
        return str(ipaddress.ip_address(x))   # canonical text (compressed IPv6, no zone ids, no embedded netmask)
    except (ValueError, TypeError) as e:
        raise ValidationError("valid IP address required") from e


def _enum(*allowed: str) -> Callable[[Any], str]:
    def v(x):
        if x not in allowed:
            raise ValidationError(f"one of {allowed} required")
        return x
    return v


def _csv_enum(*allowed: str) -> Callable[[Any], str]:
    """Comma-separated, sorted, duplicate-free codes from a fixed set (a list-valued attribute without a list type)."""
    def v(x):
        parts = x.split(",") if isinstance(x, str) and x else None
        if not parts or any(p not in allowed for p in parts) or parts != sorted(set(parts)):
            raise ValidationError(f"sorted, unique, comma-separated codes from {allowed} required")
        return x
    return v


def _enum_int(*allowed: int) -> Callable[[Any], int]:
    def v(x):
        if isinstance(x, bool) or x not in allowed:
            raise ValidationError(f"one of {allowed} required")
        return x
    return v


_ALLOCATIONS = ("allocated_name", "unallocated_name", "unallocated_name_inode_reallocated", "ambiguous")
_ORIGINS = ("directory_entry", "tsk_orphan_placeholder")
_ATTRIBUTIONS = ("inode_of_entry", "unallocated_inode", "reallocated_inode", "unverified", "none")
_CROSSCHECKS = ("confirmed", "disagrees", "not_available")
_KINDS = ("file", "directory", "symlink", "special", "virtual", "unknown")
_AMBIGUITY = ("flags_disagree", "inode_type_unknown", "invalid_utf8_name", "link_target_ambiguous", "orphan_namespace_unconfirmed", "type_mismatch")
_PARENTS = ("root", "unique_path_match", "ambiguous_path_match", "not_in_listing", "orphan_placeholder")

# type -> (attribute validators, identity attributes used for the fingerprint, required attributes)
TYPES: dict[str, dict] = {
    "file": {"attrs": {"sha256": _hex("sha256"), "sha1": _hex("sha1"), "md5": _hex("md5"), "size_bytes": _int(0, 2**63 - 1),
                       "name": _text(1024), "path": _text(4096), "mime_type": _text(255), "file_type": _text(64)},
             "identity": ("sha256", "path", "name"), "required": ()},
    "process": {"attrs": {"host": _text(255), "pid": _int(0, 2**32 - 1), "ppid": _int(0, 2**32 - 1), "name": _text(1024),
                          "image_path": _text(4096), "command_line": _text(32768), "user": _text(512)},
                "identity": ("host", "pid", "name"), "required": ("pid",)},
    "network_connection": {"attrs": {"host": _text(255), "protocol": _enum("tcp", "udp", "icmp", "other"),
                                     "local_ip": _ip, "local_port": _int(0, 65535), "remote_ip": _ip, "remote_port": _int(0, 65535),
                                     "state": _text(64), "pid": _int(0, 2**32 - 1), "process_name": _text(1024)},
                           "identity": ("host", "protocol", "local_ip", "local_port", "remote_ip", "remote_port", "pid"),
                           "required": ("local_ip", "remote_ip")},
    "ip_address": {"attrs": {"address": _ip, "role": _text(64)}, "identity": ("address",), "required": ("address",)},
    "user_account": {"attrs": {"name": _text(512), "sid": _text(256), "domain": _text(512), "host": _text(255)},
                     "identity": ("host", "domain", "name", "sid"), "required": ()},
    "host": {"attrs": {"hostname": _text(255), "host_id": _text(256)}, "identity": ("hostname", "host_id"), "required": ()},
    "host_event": {"attrs": {"host": _text(255), "event_id": _int(0, 2**32 - 1), "provider": _text(512), "channel": _text(512),
                             "record_id": _int(0, 2**63 - 1), "message": _text(32768)},
                   "identity": ("host", "provider", "event_id", "record_id"), "required": ()},
    "device": {"attrs": {"make": _text(255), "model": _text(255), "serial_number": _text(255)},
               "identity": ("make", "model", "serial_number"), "required": ()},
    "content_timestamp": {"attrs": {"field": _text(255), "meaning": _text(255)}, "identity": ("field",), "required": ("field", "meaning")},
    # a timestamp recorded by a FILESYSTEM for an entry inside a disk image (not a claim written into a file's own content)
    "filesystem_timestamp": {"attrs": {"path": _text(4096), "inode": _int(0, 2**63 - 1), "entry_type": _enum("file", "directory", "symlink", "other"),
                                        "meaning": _text(255), "size_bytes": _int(0, 2**63 - 1), "fs_type": _enum("ext"),
                                        "state": _enum("listed", "deleted_marker"),
                                        "listing": _enum("no_issue_detected", "uncertain", "known_incomplete"),
                                        # Phase 13 (optional; absent on artifacts made before it): what the listing says about the entry
                                        "allocation": _enum(*_ALLOCATIONS), "name_origin": _enum(*_ORIGINS),
                                        "metadata_attribution": _enum(*_ATTRIBUTIONS), "crosscheck": _enum(*_CROSSCHECKS),
                                        # Phase 12: set only for entries listed inside ONE partition of a disk image
                                        "partition_artifact_id": _text(128), "partition_slot": _text(16),
                                        "partition_start_sector": _int(1, 2**48)},
                             "identity": ("path", "inode", "meaning", "partition_start_sector"), "required": ("path", "inode", "meaning"),
                             "since": 5},
    # Phase 13: ONE directory entry / inode observation of a filesystem listing (what fls printed, not a file, not recovered content). Unlike
    # `filesystem_timestamp` it exists for every listed entry, allocated or not, and says what the listing does and does not establish about it.
    "filesystem_entry": {"attrs": {"path": _text(4096), "inode": _int(0, 2**63 - 1), "entry_type": _enum("file", "directory", "symlink", "other"),
                                    "name_type": _enum(*_KINDS), "meta_type": _enum(*_KINDS),
                                    "allocation": _enum(*_ALLOCATIONS), "name_origin": _enum(*_ORIGINS),
                                    "metadata": _enum("available", "unavailable"), "metadata_attribution": _enum(*_ATTRIBUTIONS),
                                    "size_bytes": _int(0, 2**63 - 1), "ambiguity": _csv_enum(*_AMBIGUITY), "crosscheck": _enum(*_CROSSCHECKS),
                                    "derived_parent_path": _text(4096), "derived_parent_inode": _int(0, 2**63 - 1),
                                    "parent_resolution": _enum(*_PARENTS), "fs_type": _enum("ext"),
                                    "content": _enum("not_examined"),
                                    "listing": _enum("no_issue_detected", "uncertain", "known_incomplete"),
                                    "partition_artifact_id": _text(128), "partition_slot": _text(16),
                                    "partition_start_sector": _int(1, 2**48)},
                         "identity": ("path", "inode", "allocation", "partition_start_sector"), "required": ("path", "inode", "allocation"),
                         "since": 6},
    # one row of a partition table as printed by mmls for a raw disk image (the table's statement, not a verified partition or filesystem)
    "disk_partition": {"attrs": {"scheme": _enum("dos"), "table": _int(0, 255), "entry": _int(0, 255), "type_code": _int(0, 255),
                                  "description": _text(200), "start_sector": _int(0, 2**48), "end_sector": _int(0, 2**48),
                                  "length_sectors": _int(1, 2**48), "sector_size_bytes": _enum_int(512),
                                  "table_quality": _enum("no_issue_detected", "uncertain", "known_incomplete")},
                       "identity": ("scheme", "table", "entry", "start_sector", "length_sectors"),
                       "required": ("scheme", "table", "entry", "start_sector", "end_sector", "length_sectors", "sector_size_bytes"), "since": 4},
}
# types for which a `time` block is mandatory (the record IS a time statement) / optional for the rest
TIME_REQUIRED = frozenset({"content_timestamp", "filesystem_timestamp"})


def type_version(type_: str) -> int:
    """Schema version that introduced `type_` (1 unless the type says otherwise)."""
    return TYPES[type_].get("since", 1)


@dataclass(frozen=True)
class Artifact:
    id: str
    case_id: str
    evidence_id: str
    run_id: Optional[str]               # None only for source_kind 'evidence_record'
    source_kind: str                    # 'observation' | 'evidence_record'
    observation_ids: tuple              # sorted; empty only for 'evidence_record'
    schema_version: int
    type: str
    attrs: dict
    time: Optional[dict]                # {original, utc|None, basis, field?, offset_minutes?}
    raw: tuple                          # ({"key":..., "value": <json>}, ...) verbatim source observations
    normalizer: str
    normalizer_version: str
    tool: str
    tool_version: str
    record_ref: Optional[str]           # source location / record identifier when the source provides one
    fingerprint: str

    def time_utc(self) -> Optional[str]:
        return self.time["utc"] if self.time else None


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_attrs(type_: str, attrs: dict) -> dict:
    spec = TYPES.get(type_)
    if spec is None:
        raise ValidationError(f"unknown artifact type {type_!r}")
    if not isinstance(attrs, dict):
        raise ValidationError("attrs must be an object")
    unknown = sorted(set(attrs) - set(spec["attrs"]))
    if unknown:
        raise ValidationError(f"unknown attributes for {type_}: {unknown}")
    out = {}
    for k, v in attrs.items():
        if v is None:
            raise ValidationError(f"{type_}.{k}: unknown values must be omitted, not null")
        try:
            out[k] = spec["attrs"][k](v)
        except ValidationError as e:
            raise ValidationError(f"{type_}.{k}: {e}") from None
    missing = [k for k in spec["required"] if k not in out]
    if missing:
        raise ValidationError(f"{type_} requires {missing}")
    if not out:
        raise ValidationError(f"{type_} with no attributes carries no information")
    return out


def validate_time(time: Optional[dict]) -> Optional[dict]:
    if time is None:
        return None
    if set(time) - {"original", "utc", "basis", "field", "offset_minutes"} or "original" not in time or "basis" not in time:
        raise ValidationError("malformed time block")
    if time["basis"] not in BASES:
        raise ValidationError("unknown time basis")
    anchored = time["basis"] in ("explicit_offset", "companion_offset", "epoch_utc")
    if anchored != (time.get("utc") is not None):
        raise ValidationError("a UTC value is allowed exactly when the offset was stated by the source")
    if not isinstance(time["original"], str):
        raise ValidationError("original timestamp text required")
    return dict(time)


def fingerprint(type_: str, attrs: dict) -> str:
    ident = {k: attrs[k] for k in TYPES[type_]["identity"] if k in attrs}
    return hashlib.sha256(canonical([type_version(type_), type_, ident]).encode()).hexdigest()


def artifact_id(case_id: str, source_kind: str, sources: tuple, normalizer: str, version: str, type_: str, index: int) -> str:
    return str(uuid.uuid5(_NS, canonical([case_id, source_kind, sorted(sources), normalizer, version, type_, index])))


def build_artifact(*, case_id: str, evidence_id: str, run_id: Optional[str], source_kind: str, observation_ids, type_: str,
                   attrs: dict, time: Optional[dict], raw, normalizer: str, normalizer_version: str, tool: str, tool_version: str,
                   record_ref: Optional[str] = None, index: int = 0) -> Artifact:
    if source_kind == "observation":
        if not observation_ids or run_id is None:
            raise ValidationError("an observation-sourced artifact needs a run and at least one observation")
    elif source_kind == "evidence_record":
        if observation_ids or run_id is not None:
            raise ValidationError("an evidence-record artifact has no run and no observations")
    else:
        raise ValidationError("unknown source kind")
    attrs = validate_attrs(type_, attrs)
    time = validate_time(time)
    if type_ in TIME_REQUIRED and time is None:
        raise ValidationError(f"{type_} requires a time block")
    obs = tuple(sorted(set(observation_ids or ())))
    src = obs if source_kind == "observation" else (evidence_id,)
    return Artifact(artifact_id(case_id, source_kind, src, normalizer, normalizer_version, type_, index), case_id, evidence_id,
                    run_id, source_kind, obs, type_version(type_), type_, attrs, time, tuple(raw), normalizer, normalizer_version,
                    tool, tool_version, record_ref, fingerprint(type_, attrs))
