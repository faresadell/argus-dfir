"""Normalizers turn recorded observations into artifacts (schema.py). They are pure functions of persisted data.

Rules shared by all normalizers: a record that does not validate yields NO artifact (the raw observation stays untouched and a
`NormalizationNote` is returned so the graph run can report what was skipped and why); nothing is inferred, defaulted or
reinterpreted; ambiguous values are preserved as they are or skipped.

Shipped normalizers:
  * EvidenceRecordNormalizer (v1): one `file` artifact from the immutable evidence record (hashes computed at ingest, size, original
    filename). Source kind 'evidence_record'; no tool run is involved.
  * ExifToolNormalizer (v1): `device` (IFD0:Make, IFD0:Model, ExifIFD:BodySerialNumber) and `content_timestamp` for the embedded date
    fields in EXIFTOOL_TIME_FIELDS. These are CLAIMS written into the file, not forensic facts about when anything happened.
    Explicitly IGNORED: File:FileModifyDate/FileAccessDate/FileInodeChangeDate/FilePermissions... They describe the working copy the
    tool was given inside the analysis sandbox, not the original evidence, and must never enter a timeline.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional, Protocol

from ..errors import ValidationError
from ..models import AnalysisRun, EvidenceRecord, Observation
from .schema import Artifact, build_artifact
from .timeutil import parse_timestamp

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


def default_normalizers() -> list:
    return [EvidenceRecordNormalizer(), ExifToolNormalizer()]
