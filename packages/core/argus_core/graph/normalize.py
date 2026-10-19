"""Normalizers turn recorded observations into artifacts (schema.py). They are pure functions of persisted data.

Rules shared by all normalizers: a record that does not validate yields NO artifact (the raw observation stays untouched and a
`NormalizationNote` is returned so the graph run can report what was skipped and why); nothing is inferred, defaulted or
reinterpreted; ambiguous values are preserved as they are or skipped.

Shipped normalizers:
  * EvidenceRecordNormalizer (v1): one `file` artifact from the immutable evidence record (hashes computed at ingest, size, original
    filename). Source kind 'evidence_record'; no tool run is involved.
  * QpdfNormalizer (v1): `content_timestamp` for the PDF Info dictionary's CreationDate/ModDate as qpdf reports them RAW (see parse_pdf_date:
    a date without a stated zone is no_timezone, an incomplete date is unparseable; nothing is completed or assumed).
  * ExifToolNormalizer (v1): `device` (IFD0:Make, IFD0:Model, ExifIFD:BodySerialNumber) and `content_timestamp` for the embedded date
    fields in EXIFTOOL_TIME_FIELDS. These are CLAIMS written into the file, not forensic facts about when anything happened.
    Explicitly IGNORED: File:FileModifyDate/FileAccessDate/FileInodeChangeDate/FilePermissions... They describe the working copy the
    tool was given inside the analysis sandbox, not the original evidence, and must never enter a timeline.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Optional, Protocol

from ..errors import ValidationError
from ..models import AnalysisRun, EvidenceRecord, Observation
from .schema import Artifact, build_artifact
from .timeutil import TimeValue, parse_timestamp

# (observation key, companion offset key or None, meaning)
EXIFTOOL_TIME_FIELDS = (
    ("ExifIFD:DateTimeOriginal", "ExifIFD:OffsetTimeOriginal", "embedded capture time claim (EXIF DateTimeOriginal)"),
    ("ExifIFD:CreateDate", "ExifIFD:OffsetTimeDigitized", "embedded digitization time claim (EXIF CreateDate)"),
    ("IFD0:ModifyDate", "ExifIFD:OffsetTime", "embedded modification time claim (EXIF ModifyDate)"),
    ("PDF:CreateDate", None, "embedded creation time claim (PDF CreateDate)"),
    ("PDF:ModifyDate", None, "embedded modification time claim (PDF ModifyDate)"),
)
EXIFTOOL_IGNORED_PREFIXES = ("File:FileModifyDate", "File:FileAccessDate", "File:FileInodeChangeDate", "File:FilePermissions",
                             "File:Directory", "File:FileName")


@dataclass(frozen=True)
class RunInput:
    run: AnalysisRun
    evidence: EvidenceRecord
    observations: tuple


@dataclass(frozen=True)
class NormalizationNote:
    run_id: Optional[str]
    observation_ids: tuple
    reason: str


class Normalizer(Protocol):
    name: str
    version: str
    tool: str            # the analysis tool whose runs it understands; "" for the evidence-record normalizer

    def normalize(self, item: RunInput) -> tuple[list[Artifact], list[NormalizationNote]]: ...


def _value(o: Observation):
    try:
        return json.loads(o.value)
    except ValueError:
        return None


class EvidenceRecordNormalizer:
    name, version, tool = "evidence-record", "1", ""

    def normalize(self, item: RunInput):
        rec = item.evidence
        attrs = {"sha256": rec.sha256, "sha1": rec.sha1, "md5": rec.md5, "size_bytes": rec.size_bytes, "name": rec.original_filename}
        raw = ({"key": "evidence_record", "value": {"id": rec.id, "sha256": rec.sha256, "sha1": rec.sha1, "md5": rec.md5,
                                                    "size_bytes": rec.size_bytes, "original_filename": rec.original_filename,
                                                    "uploaded_at": rec.uploaded_at}},)
        try:
            a = build_artifact(case_id=rec.case_id, evidence_id=rec.id, run_id=None, source_kind="evidence_record",
                               observation_ids=(), type_="file", attrs=attrs, time=None, raw=raw, normalizer=self.name,
                               normalizer_version=self.version, tool="argus-ingest", tool_version="-",
                               record_ref=f"evidence:{rec.id}")
        except ValidationError as e:
            return [], [NormalizationNote(None, (), f"evidence record {rec.id}: {e}")]
        return [a], []


class ExifToolNormalizer:
    name, version, tool = "exiftool-metadata", "1", "exiftool"

    def normalize(self, item: RunInput):
        run, obs = item.run, {o.key: o for o in item.observations if o.kind == "metadata"}
        arts: list[Artifact] = []
        notes: list[NormalizationNote] = []

        def emit(type_, attrs, time, used, idx, ref):
            try:
                arts.append(build_artifact(
                    case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation",
                    observation_ids=tuple(o.id for o in used), type_=type_, attrs=attrs, time=time,
                    raw=tuple({"key": o.key, "value": _value(o)} for o in sorted(used, key=lambda o: o.key)),
                    normalizer=self.name, normalizer_version=self.version, tool=run.tool, tool_version=run.tool_version,
                    record_ref=ref, index=idx))
            except ValidationError as e:
                notes.append(NormalizationNote(run.id, tuple(o.id for o in used), f"{type_}: {e}"))

        dev_keys = {"make": "IFD0:Make", "model": "IFD0:Model", "serial_number": "ExifIFD:BodySerialNumber"}
        dev_attrs, dev_used = {}, []
        for attr, key in dev_keys.items():
            o = obs.get(key)
            if o is not None:
                v = _value(o)
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    dev_attrs[attr] = str(v).strip()
                    dev_used.append(o)
                else:
                    notes.append(NormalizationNote(run.id, (o.id,), f"{key}: not a scalar value"))
        dev_attrs = {k: v for k, v in dev_attrs.items() if v}
        if dev_attrs:
            emit("device", dev_attrs, None, dev_used, 0, "exif:device")
        for i, (key, off_key, meaning) in enumerate(EXIFTOOL_TIME_FIELDS):
            o = obs.get(key)
            if o is None:
                continue
            v = _value(o)
            if not isinstance(v, str):
                notes.append(NormalizationNote(run.id, (o.id,), f"{key}: timestamp is not text"))
                continue
            used, companion = [o], None
            off_obs = obs.get(off_key) if off_key else None
            if off_obs is not None:
                ov = _value(off_obs)
                if isinstance(ov, str):
                    companion = ov
                    used.append(off_obs)
            tv = parse_timestamp(v, field=key, companion_offset=companion)
            emit("content_timestamp", {"field": key, "meaning": meaning}, tv.as_dict(), used, i + 1, f"exif:{key}")
        return arts, notes


# (observation key, meaning). The meaning texts are the SAME as the ExifTool normalizer's for the same PDF Info fields on purpose: a creation
# date claimed by one file and read by qpdf, and the same date claimed by another file and read by ExifTool, are the same kind of claim.
QPDF_TIME_FIELDS = (
    ("Info:CreationDate", "embedded creation time claim (PDF CreateDate)"),
    ("Info:ModDate", "embedded modification time claim (PDF ModifyDate)"),
)
# PDF date string (ISO 32000-1, 7.9.4): D:YYYYMMDDHHmmSS followed by Z, +HH'mm' or -HH'mm' (the trailing apostrophe and the minutes are optional).
# Only a COMPLETE date-time is accepted: the spec lets writers drop trailing fields and defines defaults for them, but a default would be a
# value the file never stated, so an incomplete date is kept as unparseable text instead of being completed.
_PDF_DATE = re.compile(r"^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|[+-]\d{2}(?:'?\d{2}'?|'?)?)?$")


def parse_pdf_date(raw: str, *, field: str = "") -> TimeValue:
    """`raw` is the PDF string exactly as in the file. `original` of the result is that raw text, never a rewritten one."""
    m = _PDF_DATE.match(raw.strip())
    if not m:
        return TimeValue(raw, None, "unparseable", field)
    y, mo, d, h, mi, s, tz = m.groups()
    base = f"{y}-{mo}-{d}T{h}:{mi}:{s}"
    if tz is None:
        text = base                                            # no zone stated: parse_timestamp yields basis no_timezone, utc None
    elif tz == "Z":
        text = base + "Z"
    else:
        digits = re.sub(r"[^0-9]", "", tz[1:])
        text = f"{base}{tz[0]}{digits[:2]}:{digits[2:4] or '00'}"
    tv = parse_timestamp(text, field=field)
    return replace(tv, original=raw)


class QpdfNormalizer:
    name, version, tool = "qpdf-structure", "1", "qpdf"

    def normalize(self, item: RunInput):
        run, obs = item.run, {o.key: o for o in item.observations if o.kind == "metadata"}
        arts: list[Artifact] = []
        notes: list[NormalizationNote] = []
        for i, (key, meaning) in enumerate(QPDF_TIME_FIELDS):
            o = obs.get(key)
            if o is None:
                continue
            v = _value(o)
            # qpdf prefixes decoded text strings with "u:" (the characters), binary strings with "b:"; only text is a date
            if not isinstance(v, str) or not v.startswith("u:"):
                notes.append(NormalizationNote(run.id, (o.id,), f"{key}: not a text string"))
                continue
            tv = parse_pdf_date(v[2:], field=key)
            try:
                arts.append(build_artifact(
                    case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation",
                    observation_ids=(o.id,), type_="content_timestamp", attrs={"field": key, "meaning": meaning}, time=tv.as_dict(),
                    raw=({"key": o.key, "value": v},), normalizer=self.name, normalizer_version=self.version, tool=run.tool,
                    tool_version=run.tool_version, record_ref=f"qpdf:{key}", index=i))
            except ValidationError as e:
                notes.append(NormalizationNote(run.id, (o.id,), f"content_timestamp: {e}"))
        return arts, notes


# (observation field, meaning). ext2/3/4 inode times are POSIX epoch seconds = absolute instants by the format's definition (basis epoch_utc).
FLS_TIME_FIELDS = (
    ("atime", "filesystem access time (atime)"),
    ("mtime", "filesystem modification time (mtime)"),
    ("ctime", "filesystem inode change time (ctime)"),
    ("crtime", "filesystem creation time (crtime)"),
)
_FLS_TYPES = ("file", "directory", "symlink", "other")


def epoch_time(seconds: int, field: str) -> Optional[TimeValue]:
    """Seconds since the POSIX epoch -> TimeValue(basis epoch_utc); None when the value is not representable (year outside 1..9999)."""
    try:
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return TimeValue(str(seconds), dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "epoch_utc", field)


def _entry_type(e: dict) -> str:
    """Entry type for the artifacts: the INODE's type when the inode says one; when the directory entry says something else the two disagree
    and the type is `other` (not guessed). Legacy field `type` is the directory entry's type and is no longer used."""
    m, n = e.get("meta_type", "unknown"), e.get("name_type", "unknown")
    if m in ("file", "directory", "symlink") and n in (m, "unknown"):
        return m
    if m == "unknown" and n in ("file", "directory", "symlink"):
        return n
    return "other"


def _upgrade_legacy(rows: list) -> bool:
    """Observations recorded before Phase 13 carry no state fields; derive them from what they do carry (mode, deleted_marker, printed_name),
    exactly as the parser would have. Returns True when any row needed it. Mutates the dicts in `rows` ([(observation, dict)])."""
    from ..analysis import sleuthkit as sk
    legacy = False
    done = []
    for _o, e in rows:
        if "allocation" in e:
            done.append(e)
            continue
        legacy = True
        printed = e.get("printed_name", "")
        suffix = " (deleted-realloc)" if printed.endswith(" (deleted-realloc)") else " (deleted)" if e.get("deleted_marker") else ""
        try:
            e.update(sk.classify(e, suffix))
        except (KeyError, IndexError, TypeError):
            e["allocation"] = "ambiguous"
            e["_unclassifiable"] = True
        for k in ("uid", "gid", "size"):
            if e.get("metadata") == "unavailable":
                e.pop(k, None)
        done.append(e)
    if legacy:
        try:
            sk.annotate_listing(done)
        except (KeyError, TypeError):
            pass
    return legacy


class SleuthKitFlsNormalizer:
    """Turns persisted `fls:entry:*` observations into (a) `filesystem_entry` artifacts, one per listed entry (Phase 13) and (b)
    `filesystem_timestamp` artifacts, one per time the filesystem actually recorded.
    Rules (docs/spec/GRAPH.md 8d, 8g): a time field that is absent (TSK printed 0) yields NOTHING; `virtual` entries ($OrphanFiles) are not files
    and yield nothing; entries whose name was not valid UTF-8 yield nothing (the escaped text is not the path); an entry whose inode was
    REALLOCATED (`unallocated_name_inode_reallocated`) or whose two renderings disagree (`ambiguous`) yields NO timestamp artifact (its times
    belong to another file, or cannot be attributed) but still a `filesystem_entry` that says so; `state` is `deleted_marker` for every
    unallocated name; the entry type, size and inode are copied, never derived; no deletion time is ever stated; no content is examined."""
    name, version, tool = "sleuthkit-fls", "4", "sleuthkit"

    def normalize(self, item: RunInput):
        run = item.run
        arts: list[Artifact] = []
        notes: list[NormalizationNote] = []
        quality, qobs = None, None                                  # v2: every artifact says how trustworthy the LISTING it came from is
        for o in item.observations:
            if o.key == "fls:quality" and o.kind == "metadata":
                q = _value(o)
                if isinstance(q, dict) and q.get("listing_quality") in ("no_issue_detected", "uncertain", "known_incomplete"):
                    quality, qobs = q["listing_quality"], o
                else:
                    notes.append(NormalizationNote(run.id, (o.id,), "fls:quality is not a valid quality record: artifacts carry no listing quality"))
        part, pobs = None, None                                      # v3: entries listed inside one partition say which one
        for o in item.observations:
            if o.key == "fs:partition" and o.kind == "metadata":
                q = _value(o)
                if isinstance(q, dict) and isinstance(q.get("artifact_id"), str) and isinstance(q.get("slot"), str) \
                        and isinstance(q.get("start_sector"), int) and not isinstance(q.get("start_sector"), bool):
                    part, pobs = q, o
                else:
                    notes.append(NormalizationNote(run.id, (o.id,), "fs:partition is not a valid record: no entry is emitted for this run"))
                    return [], notes
        if self.tool == "sleuthkit_fls_partition" and part is None:
            notes.append(NormalizationNote(run.id, (), "partition run without a valid fs:partition observation: no entry is emitted"))
            return [], notes
        if qobs is None and not any(n.reason.startswith("fls:quality") for n in notes):
            notes.append(NormalizationNote(run.id, (), "run has no fls:quality observation (recorded before Phase 11?): artifacts carry no listing "
                                                      "quality, treat the listing as not assessed"))
        xobs = next((o for o in item.observations if o.key == "fls:crosscheck" and o.kind == "metadata"), None)
        rows = []
        for o in item.observations:
            if o.kind != "metadata" or not o.key.startswith("fls:entry:"):
                continue
            try:
                e = json.loads(o.value)
            except ValueError:
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: not JSON"))
                continue
            if isinstance(e, dict):
                rows.append((o, e, json.loads(o.value)))        # third element: the verbatim record, kept as `raw`
        if _upgrade_legacy([(o, e) for o, e, _r in rows]):
            notes.append(NormalizationNote(run.id, (), "run recorded before Phase 13: allocation states are derived from the recorded name suffix; "
                                                      "no cross-check was performed and no parent was derived"))
        seen: set = set()
        for o, e, rawval in rows:
            if e.get("type") == "virtual" or e.get("name_type") == "virtual" or e.get("_unclassifiable") and e.get("type") == "virtual":
                continue
            if e.get("name_encoding") != "utf-8":
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: name is not valid UTF-8; no artifacts emitted for it"))
                continue
            alloc = e.get("allocation", "ambiguous")
            attribution = e.get("metadata_attribution", "none")
            common = {"path": e.get("path"), "inode": e.get("inode"), "fs_type": "ext"}
            if quality is not None:
                common["listing"] = quality
            if part is not None:
                common.update(partition_artifact_id=part["artifact_id"], partition_slot=part["slot"], partition_start_sector=part["start_sector"])
            cited = (o.id,) + ((qobs.id,) if qobs is not None else ()) + ((pobs.id,) if pobs is not None else ()) \
                + ((xobs.id,) if xobs is not None and "crosscheck" in e else ())
            # ---- filesystem_entry (Phase 13)
            ent = {**common, "entry_type": _entry_type(e), "name_type": e.get("name_type"), "meta_type": e.get("meta_type"), "allocation": alloc,
                   "name_origin": e.get("name_origin"), "metadata": e.get("metadata"), "metadata_attribution": attribution,
                   "crosscheck": e.get("crosscheck"), "derived_parent_path": e.get("derived_parent_path"),
                   "derived_parent_inode": e.get("derived_parent_inode"), "parent_resolution": e.get("parent_resolution"),
                   "content": "not_examined"}
            if attribution in ("inode_of_entry", "unallocated_inode") and e.get("metadata") == "available":
                ent["size_bytes"] = e.get("size")                    # a reallocated inode's size belongs to another file: not attached
            if e.get("ambiguity"):
                ent["ambiguity"] = ",".join(sorted(set(e["ambiguity"])))
            ent = {k: x for k, x in ent.items() if x is not None}
            key = (ent["path"] if "path" in ent else None, ent.get("inode"), alloc)
            if key in seen:
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: duplicate entry identity (same path, inode and state): not emitted twice"))
                continue
            seen.add(key)
            try:
                arts.append(build_artifact(
                    case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation", observation_ids=cited,
                    type_="filesystem_entry", attrs=ent, time=None, raw=({"key": o.key, "value": rawval},),
                    normalizer=self.name, normalizer_version=self.version, tool=run.tool, tool_version=run.tool_version,
                    record_ref=f"fls:inode:{e.get('inode')}", index=0))
            except ValidationError as err:
                notes.append(NormalizationNote(run.id, (o.id,), f"filesystem_entry: {err}"))
            # ---- filesystem_timestamp
            if alloc in ("unallocated_name_inode_reallocated", "ambiguous"):
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: {alloc}: its recorded times cannot be attributed to this name; "
                                                              "no timestamp artifact (see its filesystem_entry)"))
                continue
            for i, (field, meaning) in enumerate(FLS_TIME_FIELDS):
                if field not in e:
                    continue
                v = e[field]
                tv = epoch_time(v, field) if isinstance(v, int) and not isinstance(v, bool) else None
                if tv is None:
                    notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: {field} is not a representable time"))
                    continue
                attrs = {**common, "entry_type": _entry_type(e), "meaning": meaning, "size_bytes": e.get("size"),
                         "state": "deleted_marker" if alloc == "unallocated_name" else "listed", "allocation": alloc,
                         "name_origin": e.get("name_origin"), "metadata_attribution": attribution, "crosscheck": e.get("crosscheck")}
                attrs = {k: x for k, x in attrs.items() if x is not None}
                try:
                    arts.append(build_artifact(
                        case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation", observation_ids=cited,
                        type_="filesystem_timestamp", attrs=attrs, time=tv.as_dict(), raw=({"key": o.key, "value": rawval},),
                        normalizer=self.name, normalizer_version=self.version, tool=run.tool, tool_version=run.tool_version,
                        record_ref=f"fls:inode:{e.get('inode')}", index=i))
                except ValidationError as err:
                    notes.append(NormalizationNote(run.id, (o.id,), f"filesystem_timestamp: {err}"))
        return arts, notes


class SleuthKitFlsPartitionNormalizer(SleuthKitFlsNormalizer):
    """Same rules as `sleuthkit-fls` for the runs of `sleuthkit_fls_partition`; every artifact also carries the partition it was listed in (the
    `fs:partition` observation is cited, and is required: without it nothing is emitted)."""
    name, version, tool = "sleuthkit-fls-partition", "2", "sleuthkit_fls_partition"


class SleuthKitMmlsNormalizer:
    """Turns persisted `mmls:row:*` observations into `disk_partition` artifacts: one per row whose slot is `<table>:<entry>`. Rows for the table
    itself (`Meta`), the extended-partition container and unallocated space are NOT partitions and yield nothing. Values are copied, never
    derived. Every artifact carries the run's `table_quality` (from `mmls:quality`) and cites that observation; a run without a valid quality
    record yields artifacts without `table_quality` plus a note (treat the table as not assessed)."""
    name, version, tool = "sleuthkit-mmls", "1", "sleuthkit_mmls"

    def normalize(self, item: RunInput):
        run = item.run
        arts: list[Artifact] = []
        notes: list[NormalizationNote] = []
        quality, qobs = None, None
        for o in item.observations:
            if o.key == "mmls:quality" and o.kind == "metadata":
                q = _value(o)
                if isinstance(q, dict) and q.get("table_quality") in ("no_issue_detected", "uncertain", "known_incomplete"):
                    quality, qobs = q["table_quality"], o
        if qobs is None:
            notes.append(NormalizationNote(run.id, (), "run has no valid mmls:quality observation: artifacts carry no table quality, treat the table as not assessed"))
        for o in item.observations:
            if o.kind != "metadata" or not o.key.startswith("mmls:row:"):
                continue
            try:
                r = json.loads(o.value)
            except ValueError:
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: not JSON"))
                continue
            if not isinstance(r, dict) or r.get("kind") != "partition":
                continue
            attrs = {"scheme": "dos", "table": r.get("table"), "entry": r.get("entry"), "type_code": r.get("type_code"),
                     "description": r.get("description"), "start_sector": r.get("start_sector"), "end_sector": r.get("end_sector"),
                     "length_sectors": r.get("length_sectors"), "sector_size_bytes": 512}
            if quality is not None:
                attrs["table_quality"] = quality
            attrs = {k: x for k, x in attrs.items() if x is not None}
            try:
                arts.append(build_artifact(
                    case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation",
                    observation_ids=(o.id,) + ((qobs.id,) if qobs is not None else ()), type_="disk_partition", attrs=attrs, time=None,
                    raw=({"key": o.key, "value": r},), normalizer=self.name, normalizer_version=self.version, tool=run.tool,
                    tool_version=run.tool_version, record_ref=f"mmls:slot:{r.get('slot')}", index=int(r.get("index", 0))))
            except ValidationError as err:
                notes.append(NormalizationNote(run.id, (o.id,), f"disk_partition: {err}"))
        return arts, notes


def default_normalizers() -> list:
    return [EvidenceRecordNormalizer(), ExifToolNormalizer(), QpdfNormalizer(), SleuthKitFlsNormalizer(), SleuthKitMmlsNormalizer(), SleuthKitFlsPartitionNormalizer()]
