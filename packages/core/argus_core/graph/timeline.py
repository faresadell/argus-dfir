"""Deterministic timeline over artifacts. Rule `timeline` v2 (Phase 14).

WHAT IS LISTED
  * `entries`   artifacts whose time block is ANCHORED (utc is not None): ordered by (UTC instant, artifact id).
  * `unanchored` everything else that says something about time, never ordered against anchored entries and never given a zone or a
    substitute time: artifacts with a time block but no UTC value (basis `no_timezone` or `unparseable`: the raw text is kept), and
    `filesystem_entry` artifacts, which carry NO time at all (so a listing entry whose times were withheld because they cannot be attributed
    to the name, or which has no recorded time, is visible as "no time attributed" instead of silently missing).
    Other artifacts without a time block are not part of the timeline.

INTERPRETATION (`interpretation`, always present; never a guess)
  reported_with_offset      the source text itself states the UTC offset: the UTC value is a deterministic conversion of text the source wrote.
  derived_epoch             the source value is a count of seconds since the POSIX epoch, an absolute instant by the format's definition;
                            the UTC calendar text is a deterministic conversion (ext2/3/4 inode times through fls).
  derived_companion_offset  the UTC value combines the text with an offset stated by a companion field of the same record.
  ambiguous_no_timezone     local time of UNKNOWN zone: not placed on the UTC axis, never assumed UTC or the examiner's zone.
  uninterpretable           not a valid calendar timestamp (e.g. EXIF 0000:00:00 ...): the raw text is kept.
  no_time_attributed        a `filesystem_entry`: the record carries no time.
`recorded_resolution` is derived from the RECORDED TEXT only (`whole_seconds` or `fraction_digits:N`). It is not the resolution of the source
clock or filesystem, which can be coarser or finer and is not known from the text.

ORDER (explicit)
  anchored: ascending UTC instant (fixed-width text, so text order = time order), then artifact id. The artifact id is a deterministic
  tie-break that carries NO meaning; entries with the same instant are marked with `same_instant_count` (> 1). Undated: evidence id, then
  interpretation, then artifact id. Paging is by keyset `cursor` (position after the last returned row; preferred) or `limit`/`offset` (bounded); `totals` always says how many exist now.

LIMITATIONS (also returned with every response, per entry where they depend on the entry)
  Ordering by UTC does not imply causal order. Clocks of different sources can be skewed; a filesystem time is whatever the system clock
  or a tool wrote, can be changed by software and is not a deletion time. A correlation or an ordering is NOT proof of causation.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ..errors import ValidationError
from .schema import Artifact

TIMELINE_RULE = {"id": "timeline", "version": "2"}
DEFAULT_LIMIT, MAX_LIMIT, MAX_OFFSET = 200, 1000, 100000
SORTING = {"anchored": "utc ascending, then artifact_id (tie-break without meaning)",
           "undated": "evidence_id, interpretation, artifact_id",
           "paging": "keyset cursor (preferred) or limit/offset over the order above; totals count all matches; pages are not a snapshot"}
GENERAL_LIMITATIONS = (
    "Ordering by UTC does not imply causal order, and a correlation is not causation.",
    "Clocks of different sources can be skewed; no skew is modelled or corrected.",
    "Entries without a UTC value are listed apart and are never given a substitute time (no 'now', no epoch, no assumed UTC).",
)
_INTERP = {"explicit_offset": "reported_with_offset", "epoch_utc": "derived_epoch", "companion_offset": "derived_companion_offset",
           "no_timezone": "ambiguous_no_timezone", "unparseable": "uninterpretable"}
_FS_MEANING_NOTE = (
    ("(mtime)", "mtime: last content modification as recorded; software can set it to any value."),
    ("(atime)", "atime: last access as recorded; may not be updated on every access (mount options such as relatime/noatime) and is not proof of a read."),
    ("(ctime)", "ctime: inode change time, NOT a creation time."),
    ("(crtime)", "crtime: creation time recorded by the filesystem (ext4); absent on ext2/ext3."),
)
_UTC_CANON = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$")


def canon_utc(text: str) -> str:
    """A query bound in the same fixed-width text as stored UTC values (text order = time order). Raises ValidationError when invalid."""
    m = _UTC_CANON.match(text) if isinstance(text, str) else None
    if not m:
        raise ValidationError("time bound must be UTC like 2024-01-31T12:00:00Z")
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    try:
        dt = datetime(y, mo, d, h, mi, s, int((m.group(7) or "0").ljust(6, "0")), tzinfo=timezone.utc)
    except ValueError:
        raise ValidationError("time bound is not a valid calendar time") from None
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _label(a: Artifact) -> str:
    x = a.attrs
    if a.type == "content_timestamp":
        return f"{x['field']}: {x['meaning']}"
    if a.type in ("filesystem_timestamp", "filesystem_entry"):
        return f"{a.type}: {x.get('path', '')}" + (f" ({x['meaning']})" if "meaning" in x else "")
    for k in ("name", "command_line", "message", "address", "hostname"):
        if k in x:
            return f"{a.type}: {x[k]}"
    return a.type


def _resolution(original: str) -> str:
    m = re.search(r"\d{2}:\d{2}:\d{2}(?:[.,](\d+))?", original)
    if m is not None:
        return f"fraction_digits:{len(m.group(1))}" if m.group(1) else "whole_seconds"
    return "whole_seconds" if original.strip().lstrip("-").isdigit() else "unknown"


def _limitations(a: Artifact, interp: str) -> list:
    out = []
    x = a.attrs
    if interp == "ambiguous_no_timezone":
        out.append("The source states no UTC offset: the time is local time of unknown zone and is not placed on the UTC axis.")
    elif interp == "uninterpretable":
        out.append("The value is not a valid timestamp; the raw text is preserved unchanged and no time is derived.")
    elif interp == "no_time_attributed":
        out.append("This listing entry carries no time" + (f" ({x['allocation']})" if "allocation" in x else "")
                   + ": a time shown for an unallocated name can belong to another file, so none is attributed.")
    if a.type == "content_timestamp":
        out.append("An embedded claim written into a file: editable, not an observation of when anything happened.")
    if a.type == "filesystem_timestamp":
        for tag, note in _FS_MEANING_NOTE:
            if tag in x.get("meaning", ""):
                out.append(note)
        if x.get("state") == "deleted_marker":
            out.append("The entry has a deletion marker; this time is NOT a deletion time and no deletion time is claimed.")
        if x.get("listing") in ("uncertain", "known_incomplete"):
            out.append(f"The listing it came from was assessed '{x['listing']}'; see its quality observation.")
    return out


def entry_for(a: Artifact) -> dict:
    """The timeline entry of one artifact (no position-dependent fields: `utc` and `same_instant_count` are added by the caller)."""
    return _entry(a)


def _entry(a: Artifact) -> dict:
    t = a.time
    x = a.attrs
    interp = "no_time_attributed" if t is None else _INTERP.get(t["basis"], "uninterpretable")
    e = {"artifact_id": a.id, "type": a.type, "label": _label(a), "evidence_id": a.evidence_id, "run_id": a.run_id,
         "tool": a.tool, "tool_version": a.tool_version, "normalizer": a.normalizer, "normalizer_version": a.normalizer_version,
         "original": None if t is None else t["original"], "basis": None if t is None else t["basis"], "interpretation": interp,
         "observation_ids": list(a.observation_ids), "statement": "embedded_claim" if a.type == "content_timestamp" else "record",
         "limitations": _limitations(a, interp)}
    if t is not None:
        e["recorded_resolution"] = _resolution(t["original"])
        if t.get("field"):
            e["field"] = t["field"]
        if t.get("offset_minutes") is not None:
            e["offset_minutes"] = t["offset_minutes"]
    for k_out, k_in in (("partition_start_sector", "partition_start_sector"), ("partition_artifact_id", "partition_artifact_id"),
                        ("quality", "listing"), ("allocation", "allocation"), ("meaning", "meaning")):
        if k_in in x:
            e[k_out] = x[k_in]
    return e


def _page(n: int, limit: int, offset: int) -> dict:
    return {"limit": limit, "offset": offset, "next_offset": offset + limit if offset + limit < n else None}


def check_paging(limit, offset, name: str = "") -> tuple:
    for v, what, hi in ((limit, f"{name}limit", MAX_LIMIT), (offset, f"{name}offset", MAX_OFFSET)):
        if isinstance(v, bool) or not isinstance(v, int) or v < (1 if what.endswith("limit") else 0) or v > hi:
            raise ValidationError(f"{what} must be an integer {1 if what.endswith('limit') else 0}..{hi}")
    return limit, offset


def build_timeline(arts: list, *, evidence_ids=None, start_utc=None, end_utc=None, limit: int = DEFAULT_LIMIT, offset: int = 0,
                   undated_limit: int = DEFAULT_LIMIT, undated_offset: int = 0) -> dict:
    check_paging(limit, offset)
    check_paging(undated_limit, undated_offset, "undated_")
    start_utc = canon_utc(start_utc) if start_utc else None
    end_utc = canon_utc(end_utc) if end_utc else None
    if start_utc and end_utc and start_utc > end_utc:
        raise ValidationError("start must not be after end")
    anchored, undated = [], []
    for a in sorted(arts, key=lambda a: a.id):
        if evidence_ids is not None and a.evidence_id not in evidence_ids:
            continue
        if a.time is None and a.type != "filesystem_entry":
            continue
        e = _entry(a)
        if a.time is None or a.time["utc"] is None:
            undated.append(e)
            continue
        if (start_utc and a.time["utc"] < start_utc) or (end_utc and a.time["utc"] > end_utc):
            continue
        anchored.append({**e, "utc": a.time["utc"]})
    anchored.sort(key=lambda e: (e["utc"], e["artifact_id"]))
    undated.sort(key=lambda e: (e["evidence_id"], e["interpretation"], e["artifact_id"]))
    count: dict = {}
    for e in anchored:
        count[e["utc"]] = count.get(e["utc"], 0) + 1
    for e in anchored:
        e["same_instant_count"] = count[e["utc"]]
    n_a, n_u = len(anchored), len(undated)
    return {"rule": TIMELINE_RULE, "sorting": SORTING, "limitations": list(GENERAL_LIMITATIONS),
            "entries": anchored[offset:offset + limit], "unanchored": undated[undated_offset:undated_offset + undated_limit],
            "totals": {"anchored": n_a, "unanchored": n_u},
            "paging": {"entries": _page(n_a, limit, offset), "unanchored": _page(n_u, undated_limit, undated_offset)}}
